use super::{Config, Routes, managed::SUBSCRIBED};
use rumqttc::{AsyncClient, Event, Incoming, MqttOptions, QoS, SubscribeReasonCode, Transport};
use std::sync::atomic::Ordering;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout};

// No arbitrary endpoint, redirects, system proxy or logging of request URLs.
// The Kwrt HTTPS publisher doesn't promise that MQTT RETAIN is set.
async fn readback(cfg: &Config) -> Option<String> {
    let uid = cfg.bemfa_uid.as_deref()?;
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .ok()?;
    let mut response = client
        .get("https://apis.bemfa.com/va/getmsg")
        .query(&[
            ("uid", uid),
            ("type", "1"),
            ("topic", cfg.topic.as_str()),
            ("num", "1"),
        ])
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > 16384 {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let json: serde_json::Value = serde_json::from_slice(&body).ok()?;
    if json["code"] != 0 && json["code"] != "0" {
        return None;
    }
    Some(json["data"][0]["msg"].as_str()?.to_owned())
}

async fn session(
    routes: &Routes,
    cfg: &Config,
    key: &[u8; 32],
    cache: &Path,
    subscribed: &mut Option<Instant>,
    next_read: &mut Instant,
) -> Result<(), ()> {
    let mut options = MqttOptions::new(&cfg.client_id, &cfg.host, cfg.port);
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| ())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    options
        .set_transport(Transport::tls_with_config(tls.into()))
        .set_clean_session(true)
        .set_keep_alive(Duration::from_secs(120))
        .set_max_packet_size(4096, 4096);
    if let (Some(user), Some(password)) = (&cfg.username, &cfg.password) {
        options.set_credentials(user, password);
    }
    let (client, mut events) = AsyncClient::new(options, 4);
    events.network_options.set_connection_timeout(10);
    client
        .try_subscribe(&cfg.topic, QoS::AtLeastOnce)
        .map_err(|_| ())?;
    timeout(Duration::from_secs(15), async {
        loop {
            match events.poll().await.map_err(|_| ())? {
                Event::Incoming(Incoming::SubAck(ack)) => {
                    return match ack.return_codes.as_slice() {
                        [SubscribeReasonCode::Success(QoS::AtLeastOnce | QoS::AtMostOnce)] => {
                            Ok(())
                        }
                        _ => Err(()),
                    };
                }
                Event::Incoming(Incoming::Publish(p)) if p.topic == cfg.topic => {
                    routes.accept(&p.payload, cfg, key, cache, "mqtt")
                }
                Event::Incoming(Incoming::Disconnect) => return Err(()),
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| ())??;
    *subscribed = Some(Instant::now());
    SUBSCRIBED.store(true, Ordering::Relaxed);
    tracing::info!("MQTT map subscribed");
    let mut fetch = cfg.bemfa_uid.is_some() && Instant::now() >= *next_read;
    if fetch {
        *next_read = Instant::now() + Duration::from_secs(30);
    }
    let latest = readback(cfg);
    tokio::pin!(latest);
    // Probe the new session for 30s, without changing the negotiated idle
    // interval or opening a second connection. Stop on a missing PINGRESP.
    let probe = Duration::from_secs(5);
    let until = Instant::now() + Duration::from_secs(30);
    let mut due = Instant::now() + probe;
    let mut awaiting = false;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(due), if awaiting || due <= until => {
                if awaiting { return Err(()); }
                if Instant::now() <= until {
                    events.pending.push_back(rumqttc::Request::PingReq(rumqttc::PingReq));
                    awaiting = true;
                }
                due = Instant::now() + probe;
            }
            result = &mut latest, if fetch => {
                fetch = false;
                if let Some(msg) = result {
                    routes.accept(msg.as_bytes(), cfg, key, cache, "bemfa");
                } else {
                    tracing::warn!("MQTT map readback unavailable; listening for updates");
                }
            }
            event = events.poll() => match event.map_err(|_| ())? {
                Event::Incoming(Incoming::Publish(p)) if p.topic == cfg.topic =>
                    routes.accept(&p.payload, cfg, key, cache, "mqtt"),
                Event::Outgoing(rumqttc::Outgoing::PingReq) => {
                    awaiting = true;
                    due = Instant::now() + probe;
                }
                Event::Incoming(Incoming::PingResp) => awaiting = false,
                Event::Incoming(Incoming::Disconnect) => return Err(()),
                _ => {}
            }
        }
    }
}

pub(super) async fn run(cfg: Config, key: [u8; 32], cache: PathBuf, routes: Arc<Routes>) {
    let mut fails = 0usize;
    let mut next_read = Instant::now();
    loop {
        let mut subscribed = None;
        let _ = session(&routes, &cfg, &key, &cache, &mut subscribed, &mut next_read).await;
        SUBSCRIBED.store(false, Ordering::Relaxed);
        if subscribed.is_some_and(|t| t.elapsed() >= Duration::from_secs(60)) {
            fails = 0;
        }
        let seconds = [5, 10, 20, 40, 80, 160, 300][fails] + rand::random::<u64>() % 4;
        fails = (fails + 1).min(6);
        tracing::warn!(seconds, "MQTT map offline; retry scheduled");
        sleep(Duration::from_secs(seconds)).await;
    }
}
