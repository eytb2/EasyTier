//! One encrypted profile per Web account/device binding. Only the receiving
//! installation keeps the private key. No plaintext credentials in the database,
//! RPC response, checkpoint, logs or network configuration export.
use super::*;
use crate::proto::web::{HeartbeatResponse, MqttReport};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use ring::{digest, hkdf};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
use tokio::{sync::Mutex, task::JoinHandle};
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) static SUBSCRIBED: AtomicBool = AtomicBool::new(false);
static DEVICE: OnceLock<Mutex<Device>> = OnceLock::new();

pub fn revision(blob: &str) -> String {
    URL_SAFE.encode(digest::digest(&digest::SHA256, blob.as_bytes()))
}

fn cipher(
    secret: &StaticSecret,
    peer: &PublicKey,
    ephemeral: &PublicKey,
    recipient: &PublicKey,
) -> Option<LessSafeKey> {
    let shared = secret.diffie_hellman(peer);
    if !shared.was_contributory() {
        return None;
    }
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"ET-Web-MQTT-v1");
    let prk = salt.extract(shared.as_bytes());
    let info = [
        ephemeral.as_bytes().as_slice(),
        recipient.as_bytes().as_slice(),
    ];
    let key = prk.expand(&info, &AES_256_GCM).ok()?;
    Some(LessSafeKey::new(key.into()))
}

pub fn valid_recipient(encoded: &str) -> bool {
    recipient(encoded).is_some()
}

fn recipient(encoded: &str) -> Option<PublicKey> {
    let bytes: [u8; 32] = URL_SAFE.decode(encoded).ok()?.try_into().ok()?;
    Some(PublicKey::from(bytes))
}

impl Config {
    /// Generic MQTT brokers disconnect clients with duplicate IDs. Bemfa
    /// requires its UID verbatim, including on multi-device deployments.
    pub fn seal_for(&self, encoded: &str) -> Option<String> {
        let recipient = recipient(encoded)?;
        let mut cfg = self.clone();
        if let Some(uid) = &cfg.bemfa_uid {
            cfg.client_id = uid.clone();
        } else {
            if cfg.client_id.is_empty() {
                return None;
            }
            cfg.client_id.push('-');
            cfg.client_id.push_str(&encoded[..12]);
        }
        cfg.validate()?;
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let ephemeral = PublicKey::from(&secret);
        let aead = cipher(&secret, &recipient, &ephemeral, &recipient)?;
        let mut body = serde_json::to_vec(&cfg).ok()?;
        if body.len() > 8192 {
            return None;
        }
        // Fresh ephemeral key per envelope, exactly one use per key.
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::empty(),
            &mut body,
        )
        .ok()?;
        Some(URL_SAFE.encode([ephemeral.as_bytes().as_slice(), &body].concat()))
    }

    pub fn description(&self) -> serde_json::Value {
        serde_json::json!({"host": self.host, "port": self.port, "topic": self.topic,
            "node": self.node, "conf": self.conf, "bemfa": self.bemfa_uid.is_some()})
    }
}

fn open(secret: &StaticSecret, blob: &str) -> Option<Config> {
    if !(64..=12288).contains(&blob.len()) {
        return None;
    }
    let mut data = URL_SAFE.decode(blob).ok()?;
    let (public, body) = data.split_at_mut(32);
    let ephemeral = PublicKey::from(<[u8; 32]>::try_from(&*public).ok()?);
    let aead = cipher(secret, &ephemeral, &ephemeral, &PublicKey::from(secret))?;
    let plain = aead
        .open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::empty(), body)
        .ok()?;
    serde_json::from_slice(plain).ok()
}

struct Device {
    secret: StaticSecret,
    dir: PathBuf,
    revision: String,
    task: Option<JoinHandle<()>>,
}

fn private_read(path: &Path) -> std::io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    let mut private = meta.is_file() && meta.len() <= 12288;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        private &= meta.permissions().mode() & 0o077 == 0;
    }
    if !private {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    fs::read(path)
}

impl Device {
    fn load(dir: PathBuf) -> std::io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            builder.mode(0o700).create(&dir)?;
            let meta = fs::symlink_metadata(&dir)?;
            if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
        }
        #[cfg(not(unix))]
        builder.create(&dir)?;
        let key_path = dir.join("device.key");
        let bytes: [u8; 32] = match private_read(&key_path) {
            Ok(bytes) => bytes
                .try_into()
                .map_err(|_| std::io::ErrorKind::InvalidData)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
                let mut f = tempfile::NamedTempFile::new_in(&dir)?;
                f.write_all(secret.as_bytes())?;
                f.persist_noclobber(key_path)?;
                secret.to_bytes()
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            secret: StaticSecret::from(bytes),
            dir,
            revision: String::new(),
            task: None,
        })
    }

    fn profile(&self) -> PathBuf {
        self.dir.join("profile.sealed")
    }

    fn settings(&self, blob: &str) -> Option<(Config, [u8; 32], PathBuf, Routes)> {
        let cfg = open(&self.secret, blob)?;
        let key = cfg.validate()?;
        // Keep the replay floor across credential updates and explicit disable.
        let id = revision(&format!("{}:{}", cfg.key.to_ascii_lowercase(), cfg.topic));
        prepare(cfg, key, self.dir.join(id))
    }
}

pub(super) fn start(server: &str, machine: Option<&str>) {
    let Some(mut device) = crate::common::machine_id::default_machine_id_state_dir()
        .ok()
        .and_then(|base| {
            Device::load(base.join("mqtt").join(revision(&format!(
                "{}\0{}",
                server,
                machine.unwrap_or_default()
            ))))
            .ok()
        })
    else {
        tracing::warn!("MQTT managed storage unavailable; using DNS");
        return;
    };
    let public = URL_SAFE.encode(PublicKey::from(&device.secret).as_bytes());
    tracing::info!(%public, "MQTT device key for Web approval");
    if let Ok(raw) = private_read(&device.profile()) {
        let blob = String::from_utf8_lossy(&raw);
        if let Some(settings) = device.settings(&blob) {
            device.revision = revision(&blob);
            device.task = Some(launch(settings));
            tracing::info!("MQTT Web profile restored");
        } else {
            tracing::warn!("Invalid MQTT Web profile or checkpoint; using DNS");
        }
    }
    let _ = DEVICE.set(Mutex::new(device));
}

// A device proves possession of its existing X25519 key. Bind the proof
// to the Noise transcript so a captured heartbeat cannot register elsewhere.
static VERIFIER: LazyLock<StaticSecret> =
    LazyLock::new(|| StaticSecret::random_from_rng(rand::rngs::OsRng));

pub fn proof_key() -> String {
    URL_SAFE.encode(PublicKey::from(&*VERIFIER).as_bytes())
}

fn proof(
    secret: &StaticSecret,
    peer: &str,
    binding: &[u8],
    token: &str,
    machine: uuid::Uuid,
    r: &MqttReport,
) -> Option<(ring::hmac::Key, Vec<u8>)> {
    if binding.len() != 32 {
        return None;
    }
    let shared = secret.diffie_hellman(&recipient(peer)?);
    if !shared.was_contributory() {
        return None;
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, shared.as_bytes());
    let input = serde_json::to_vec(&(
        "ET-Web-Device-v1",
        binding,
        token,
        machine,
        &r.public_key,
        &r.challenge,
        &r.revision,
        r.subscribed,
        r.fresh_map,
        r.pinned,
    ))
    .ok()?;
    Some((key, input))
}

pub fn verified(binding: &[u8], token: &str, machine: uuid::Uuid, r: &MqttReport) -> bool {
    let Some((key, input)) = proof(&VERIFIER, &r.public_key, binding, token, machine, r) else {
        return false;
    };
    URL_SAFE
        .decode(&r.device_proof)
        .is_ok_and(|tag| ring::hmac::verify(&key, &input, &tag).is_ok())
}

pub(crate) async fn report(
    encrypted: bool,
    binding: &[u8],
    peer: &str,
    token: &str,
    machine: uuid::Uuid,
) -> Option<MqttReport> {
    if !encrypted {
        return None;
    }
    let device = DEVICE.get()?.lock().await;
    let fresh_map = MAP
        .borrow()
        .as_ref()
        .is_some_and(|r| r.latest.borrow().is_some_and(|s| s.fresh(now())));
    let mut report = MqttReport {
        public_key: URL_SAFE.encode(PublicKey::from(&device.secret).as_bytes()),
        revision: device.revision.clone(),
        subscribed: SUBSCRIBED.load(Ordering::Relaxed),
        fresh_map,
        challenge: uuid::Uuid::new_v4().to_string(),
        pinned: device.dir.join("web.pub").exists(),
        ..Default::default()
    };
    if let Some((key, input)) = proof(&device.secret, peer, binding, token, machine, &report) {
        report.device_proof = URL_SAFE.encode(ring::hmac::sign(&key, &input).as_ref());
    }
    Some(report)
}

// The same Web signer serves multiple tenants. Bind each challenge to
// the independently resolved account and machine on both sides.
pub fn bind_challenge(report: &mut MqttReport, token: &str, machine: uuid::Uuid) {
    report.challenge = revision(&format!("{machine}:{}:{token}", report.challenge));
}

fn signed_data(report: &MqttReport, blob: Option<&str>) -> Vec<u8> {
    serde_json::to_vec(&(
        "ET-Web-MQTT-v1",
        &report.public_key,
        &report.challenge,
        &report.revision,
        blob,
    ))
    .unwrap()
}

pub fn signed_response(
    seed: &[u8],
    report: &MqttReport,
    blob: Option<String>,
) -> Option<HeartbeatResponse> {
    let signer = Ed25519KeyPair::from_seed_unchecked(seed).ok()?;
    let sig = signer.sign(&signed_data(report, blob.as_deref()));
    Some(HeartbeatResponse {
        mqtt_envelope: blob,
        mqtt_signer: URL_SAFE.encode(signer.public_key().as_ref()),
        mqtt_signature: URL_SAFE.encode(sig.as_ref()),
    })
}

fn verify(dir: &Path, report: &MqttReport, response: &HeartbeatResponse) -> Option<()> {
    let key = URL_SAFE.decode(&response.mqtt_signer).ok()?;
    let signature = URL_SAFE.decode(&response.mqtt_signature).ok()?;
    UnparsedPublicKey::new(&ED25519, &key)
        .verify(
            &signed_data(report, response.mqtt_envelope.as_deref()),
            &signature,
        )
        .ok()?;
    let path = dir.join("web.pub");
    match private_read(&path) {
        Ok(pin) if pin == key => Some(()),
        Err(e) if !report.pinned && e.kind() == std::io::ErrorKind::NotFound => {
            save(&path, &key).ok()
        }
        _ => None,
    }
}

pub(crate) async fn receive(report: &MqttReport, response: &HeartbeatResponse) {
    if response.mqtt_signer.is_empty() && response.mqtt_envelope.is_none() {
        return;
    }
    let Some(device) = DEVICE.get() else { return };
    let mut d = device.lock().await;
    if verify(&d.dir, report, response).is_none() {
        tracing::warn!("MQTT Web signature or pinned server key mismatch");
        return;
    }
    let Some(blob) = response.mqtt_envelope.as_deref() else {
        return;
    };
    let settings = if blob.is_empty() {
        if let Err(e) = fs::remove_file(d.profile())
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("MQTT Web cache removal failed");
            return;
        }
        None
    } else {
        if revision(blob) == d.revision {
            return;
        }
        let Some(settings) = d.settings(blob) else {
            tracing::warn!("MQTT Web profile or checkpoint rejected");
            return;
        };
        if save(&d.profile(), blob.as_bytes()).is_err() {
            tracing::warn!("MQTT Web profile save failed");
            return;
        }
        Some(settings)
    };
    if let Some(task) = d.task.take() {
        task.abort();
        let _ = task.await;
    }
    SUBSCRIBED.store(false, Ordering::Relaxed);
    MAP.send_replace(None);
    d.revision.clear();
    if let Some(settings) = settings {
        d.task = Some(launch(settings));
        d.revision = revision(blob);
        tracing::info!("MQTT Web profile applied");
    } else {
        tracing::info!("MQTT Web profile revoked");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_proof_is_bound_to_the_encrypted_session() {
        let secret = StaticSecret::from([42; 32]);
        let mid = uuid::Uuid::new_v4();
        let mut report = MqttReport {
            public_key: URL_SAFE.encode(PublicKey::from(&secret).as_bytes()),
            ..Default::default()
        };
        let (key, input) = proof(&secret, &proof_key(), &[1; 32], "account", mid, &report).unwrap();
        report.device_proof = URL_SAFE.encode(ring::hmac::sign(&key, &input).as_ref());
        assert!(verified(&[1; 32], "account", mid, &report));
        assert!(!verified(&[2; 32], "account", mid, &report));
        assert!(!verified(&[1; 32], "other", mid, &report));
        assert!(!verified(
            &[1; 32],
            "account",
            uuid::Uuid::new_v4(),
            &report
        ));
        report.public_key = proof_key();
        assert!(!verified(&[1; 32], "account", mid, &report));
    }

    #[test]
    fn sealed_profile_is_bound_to_device_and_never_exposes_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let d = Device::load(tmp.path().join("test")).unwrap();
        let public = URL_SAFE.encode(PublicKey::from(&d.secret).as_bytes());
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "host":"broker.example", "port":8883, "client_id":"et",
            "username":"private-user", "password":"private-password", "topic":"test",
            "node":"node.example", "conf":"conf.example", "key":"0b".repeat(32)
        }))
        .unwrap();
        let blob = cfg.seal_for(&public).unwrap();
        assert!(!cfg.description().to_string().contains("private"));
        let restored = Device::load(d.dir.clone()).unwrap();
        let (cfg, _, _, _) = restored.settings(&blob).unwrap();
        assert_eq!(cfg.client_id, format!("et-{}", &public[..12]));
        assert_eq!(cfg.password.as_deref(), Some("private-password"));
        assert!(open(&StaticSecret::from([5; 32]), &blob).is_none());
        let mut bytes = URL_SAFE.decode(blob).unwrap();
        bytes[33] ^= 1;
        assert!(open(&d.secret, &URL_SAFE.encode(bytes)).is_none());
        assert!(cfg.seal_for(&URL_SAFE.encode([0; 32])).is_none());
    }

    #[test]
    fn reject_replay_tamper_and_changed_signer() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut r = MqttReport {
            challenge: "test".into(),
            ..Default::default()
        };
        let mut resp = signed_response(&[7; 32], &r, None).unwrap();
        assert!(verify(dir, &r, &resp).is_some());
        r.pinned = true;
        assert!(verify(dir, &r, &signed_response(&[8; 32], &r, None).unwrap()).is_none());
        resp.mqtt_envelope = Some(String::new());
        assert!(verify(dir, &r, &resp).is_none());
        let resp = signed_response(&[7; 32], &r, Some(String::new())).unwrap();
        assert!(verify(dir, &r, &resp).is_some());
        r.challenge = "new".into();
        assert!(verify(dir, &r, &resp).is_none());
    }
}
