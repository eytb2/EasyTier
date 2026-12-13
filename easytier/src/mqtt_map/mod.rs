//! A process-wide, opt-in source of TCP addresses for two exact TXT names.
//! The broker transports opaque ETB1 envelopes. Only authenticated data can
//! affect dialing, and it never supplies a URL, credentials or retry policy.
use base64::{Engine, engine::general_purpose::URL_SAFE};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use url::Url;

pub mod managed;
mod subscriber;
const MAX_AGE: u64 = 86400;
const MIN_EARLY: Duration = Duration::from_secs(5);
static MAP: LazyLock<watch::Sender<Option<Arc<Routes>>>> = LazyLock::new(|| watch::channel(None).0);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    host: String,
    port: u16,
    client_id: String,
    username: Option<String>,
    password: Option<String>,
    // Opt in to the vendor-specific cold-start API. Generic brokers use retain.
    bemfa_uid: Option<String>,
    topic: String,
    key: String,
    node: String,
    conf: String,
}

impl Config {
    fn validate(&self) -> Option<[u8; 32]> {
        let name = |s: &str| {
            !s.is_empty()
                && s.len() <= 253
                && s.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        };
        if !name(&self.host)
            || self.port == 0
            || !name(&self.node)
            || !name(&self.conf)
            || self.node.eq_ignore_ascii_case(&self.conf)
            || self.client_id.is_empty()
            || self.client_id.len() > 128
            || self.client_id.contains('\0')
            || self.topic.is_empty()
            || self.topic.len() > 256
            || self.topic.contains(['+', '#', '\0'])
            || self.username.is_some() != self.password.is_some()
            || self.key.len() != 64
            || !self.key.is_ascii()
        {
            return None;
        }
        if let Some(uid) = &self.bemfa_uid {
            if !(self.host == "bemfa.com" || self.host.ends_with(".bemfa.com"))
                || !(16..=80).contains(&uid.len())
                || !uid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return None;
            }
        }
        let mut key = [0; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::from_str_radix(&self.key[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(key)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Snapshot {
    revision: u64,
    issued: u64,
    node: SocketAddrV4,
    conf: SocketAddrV4,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [198, 18..=19, ..]
        )
}

impl Snapshot {
    fn fresh(&self, at: u64) -> bool {
        self.issued <= at.saturating_add(60) && at.saturating_sub(self.issued) <= MAX_AGE
    }

    fn open(raw: &[u8], key: &[u8; 32], topic: &str) -> Option<Self> {
        if raw.len() != 77 {
            return None;
        }
        let mut data = URL_SAFE.decode(raw.strip_prefix(b"ETB1.")?).ok()?;
        if data.len() != 52 {
            return None;
        }
        let (iv, body) = data.split_at_mut(12);
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).ok()?);
        let plain = cipher
            .open_in_place(
                Nonce::try_assume_unique_for_key(iv).ok()?,
                Aad::from(format!("{topic}/ETB1.").as_bytes()),
                body,
            )
            .ok()?;
        let revision = u64::from_be_bytes(plain[..8].try_into().ok()?);
        let issued = u64::from_be_bytes(plain[8..16].try_into().ok()?);
        let ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
        let node = u16::from_be_bytes([plain[20], plain[21]]);
        let conf = u16::from_be_bytes([plain[22], plain[23]]);
        if !public(ip) || revision == 0 || node == 0 || conf == 0 || node == conf {
            return None;
        }
        Some(Self {
            revision,
            issued,
            node: SocketAddrV4::new(ip, node),
            conf: SocketAddrV4::new(ip, conf),
        })
    }
}

struct Routes {
    node: String,
    conf: String,
    latest: watch::Sender<Option<Snapshot>>,
}

impl Routes {
    fn endpoint(&self, url: &Url) -> Option<SocketAddrV4> {
        if url.scheme() != "txt" || url.port().is_some() {
            return None;
        }
        let host = url.host_str()?.trim_end_matches('.');
        let data = (*self.latest.borrow())?;
        if !data.fresh(now()) {
            return None;
        }
        if host.eq_ignore_ascii_case(&self.node) {
            Some(data.node)
        } else if host.eq_ignore_ascii_case(&self.conf) {
            Some(data.conf)
        } else {
            None
        }
    }

    fn accept(&self, raw: &[u8], cfg: &Config, key: &[u8; 32], cache: &Path, via: &'static str) {
        let Some(map) = Snapshot::open(raw, key, &cfg.topic) else {
            return;
        };
        if !map.fresh(now())
            || self
                .latest
                .borrow()
                .is_some_and(|old| old.revision >= map.revision)
        {
            return;
        }
        if save(cache, raw).is_err() {
            tracing::warn!("MQTT map checkpoint unavailable; update ignored");
            return;
        }
        self.latest.send_replace(Some(map));
        MAP.send_modify(|_| {});
        tracing::info!(via, "MQTT map authenticated");
    }
}

fn save(path: &Path, raw: &[u8]) -> std::io::Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    f.write_all(raw)?;
    f.persist(path)?;
    Ok(())
}

fn load(path: PathBuf) -> Option<(Config, [u8; 32], PathBuf, Routes)> {
    let stat = fs::symlink_metadata(&path).ok()?;
    if !stat.is_file() || stat.len() > 16384 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if stat.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let cfg: Config = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
    let key = cfg.validate()?;
    prepare(cfg, key, path)
}

fn prepare(
    cfg: Config,
    key: [u8; 32],
    path: PathBuf,
) -> Option<(Config, [u8; 32], PathBuf, Routes)> {
    let mut cache = path.into_os_string();
    cache.push(".etb1");
    let cache = PathBuf::from(cache);
    // Keep expired revisions as a replay floor, never as a dial target.
    let initial = match fs::symlink_metadata(&cache) {
        Ok(m) if m.is_file() && m.len() == 77 => {
            Some(Snapshot::open(&fs::read(&cache).ok()?, &key, &cfg.topic)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        _ => return None,
    };
    let routes = Routes {
        node: cfg.node.clone(),
        conf: cfg.conf.clone(),
        latest: watch::channel(initial).0,
    };
    Some((cfg, key, cache, routes))
}

fn launch(
    (cfg, key, cache, routes): (Config, [u8; 32], PathBuf, Routes),
) -> tokio::task::JoinHandle<()> {
    let routes = Arc::new(routes);
    MAP.send_replace(Some(routes.clone()));
    tokio::spawn(subscriber::run(cfg, key, cache, routes))
}

pub(crate) fn start(server: Option<&str>, machine: Option<&str>) {
    let Some(path) = std::env::var_os("EASYTIER_MQTT_CONFIG") else {
        if let Some(server) = server {
            managed::start(server, machine);
        }
        return;
    };
    let Some(settings) = load(PathBuf::from(path)) else {
        tracing::warn!("MQTT map configuration or checkpoint invalid; using DNS");
        return;
    };
    drop(launch(settings));
}

// A failed authenticated address (including a handshake failure) gets a DNS
// turn on the next scheduled attempt. Never race two dials or reset backoff.
#[derive(Default)]
pub(crate) struct Retry {
    seen: Option<SocketAddrV4>,
    last_dial: Option<SocketAddrV4>,
    early: Option<Instant>,
}

impl Retry {
    fn current(url: &Url) -> Option<SocketAddrV4> {
        MAP.borrow().as_ref()?.endpoint(url)
    }
    pub(crate) fn stable(&mut self) {
        self.last_dial = None;
    }
    pub(crate) fn begin(&mut self, url: &Url) -> Option<SocketAddrV4> {
        self.choose(Self::current(url))
    }
    fn choose(&mut self, current: Option<SocketAddrV4>) -> Option<SocketAddrV4> {
        self.seen = current;
        self.last_dial = current.filter(|addr| Some(*addr) != self.last_dial);
        self.last_dial
    }
    fn allow(&mut self, candidate: Option<SocketAddrV4>, at: Instant) -> bool {
        if candidate.is_none()
            || candidate == self.seen
            || self
                .early
                .is_some_and(|last| at.duration_since(last) < MIN_EARLY)
        {
            return false;
        }
        self.early = Some(at);
        self.seen = candidate;
        true
    }
    pub(crate) fn changed(&mut self, url: &Url) -> bool {
        self.allow(Self::current(url), Instant::now())
    }
    pub(crate) async fn wait(&mut self, url: &Url, delay: Duration) {
        let mut updates = MAP.subscribe();
        let _ = tokio::time::timeout(delay, async {
            // Do not bypass the original first-retry floor.
            let remaining = self
                .early
                .map(|t| MIN_EARLY.saturating_sub(t.elapsed()))
                .unwrap_or_default();
            tokio::time::sleep(Duration::from_secs(1).max(remaining)).await;
            loop {
                if self.changed(url) {
                    return;
                }
                if updates.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
    }
}

#[cfg(test)]
mod tests;
