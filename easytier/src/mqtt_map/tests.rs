use super::*;
use ring::aead::AES_256_GCM;
const KEY: [u8; 32] = [9; 32];
fn config() -> Config {
    Config {
        host: "broker.example".into(),
        port: 8883,
        client_id: "unique".into(),
        username: None,
        password: None,
        bemfa_uid: None,
        topic: "home/map".into(),
        key: "09".repeat(32),
        node: "node.example".into(),
        conf: "conf.example".into(),
    }
}
fn encode(revision: u64, ts: u64, ip: [u8; 4], ports: [u16; 2]) -> String {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &KEY).unwrap());
    let mut body = Vec::new();
    body.extend(revision.to_be_bytes());
    body.extend(ts.to_be_bytes());
    body.extend(ip);
    for port in ports {
        body.extend(port.to_be_bytes());
    }
    let nonce = rand::random::<[u8; 12]>();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(b"home/map/ETB1."),
        &mut body,
    )
    .unwrap();
    format!(
        "ETB1.{}",
        URL_SAFE.encode([nonce.as_slice(), body.as_slice()].concat())
    )
}
fn open(s: &str) -> Option<Snapshot> {
    Snapshot::open(s.as_bytes(), &KEY, "home/map")
}
fn good(seq: u64) -> String {
    encode(seq, now(), [9, 9, 9, 9], [32001, 32002])
}
#[test]
fn verify_envelope_and_topic() {
    let msg = good(1);
    assert_eq!(open(&msg).unwrap().node.port(), 32001);
    assert!(Snapshot::open(msg.as_bytes(), &KEY, "other").is_none());
    assert!(Snapshot::open(msg.as_bytes(), &[0; 32], "home/map").is_none());
    assert!(open(&msg[..70]).is_none());
    let mut tampered = msg.into_bytes();
    tampered[42] ^= 1;
    assert!(Snapshot::open(&tampered, &KEY, "home/map").is_none());
}
#[test]
fn reject_invalid_endpoints() {
    for ip in [
        [0, 0, 0, 0],
        [127, 0, 0, 1],
        [192, 168, 1, 1],
        [169, 254, 0, 1],
        [100, 64, 1, 1],
        [198, 18, 1, 1],
        [192, 0, 2, 1],
        [224, 0, 0, 1],
        [255; 4],
    ] {
        assert!(open(&encode(1, now(), ip, [1, 2])).is_none());
    }
    for p in [[0, 1], [1, 0], [22, 22]] {
        assert!(open(&encode(1, now(), [9; 4], p)).is_none());
    }
    assert!(open(&good(0)).is_none());
}
#[test]
fn broker_options_are_explicit() {
    let mut c = config();
    assert_eq!(c.validate(), Some(KEY));
    c.bemfa_uid = Some("0".repeat(32));
    assert!(c.validate().is_none());
    c.host = "bemfa.com".into();
    assert!(c.validate().is_some());
    c.topic = "home/#".into();
    assert!(c.validate().is_none());
    c.topic = "home/+".into();
    assert!(c.validate().is_none());
}
#[test]
fn exact_txt_names_and_expiry() {
    let mut s = open(&good(6)).unwrap();
    let c = config();
    let r = Routes {
        node: c.node,
        conf: c.conf,
        latest: watch::channel(Some(s)).0,
    };
    let endpoint = |url: &str| r.endpoint(&url.parse().unwrap());
    assert_eq!(endpoint("txt://NODE.example"), Some(s.node));
    assert_eq!(endpoint("txt://conf.example."), Some(s.conf));
    for bad in [
        "txt://node.example.invalid",
        "txt://node.example:90",
        "tcp://node.example:90",
        "srv://conf.example",
    ] {
        assert_eq!(endpoint(bad), None);
    }
    s.issued = now() - MAX_AGE - 5;
    r.latest.send_replace(Some(s));
    assert_eq!(endpoint("txt://node.example"), None);
    s.issued = now() + 120;
    assert!(!s.fresh(now()));
}
#[test]
fn monotonically_persist_and_reject_replay() {
    let c = config();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot");
    let r = Routes {
        node: c.node.clone(),
        conf: c.conf.clone(),
        latest: watch::channel(None).0,
    };
    let first = good(10);
    r.accept(first.as_bytes(), &c, &KEY, &path, "mqtt");
    for old in [
        good(10),
        good(9),
        encode(12, now() - MAX_AGE - 1, [9; 4], [1, 2]),
        encode(12, now() + 90, [9; 4], [1, 2]),
    ] {
        r.accept(old.as_bytes(), &c, &KEY, &path, "bemfa");
    }
    assert_eq!(fs::read_to_string(path).unwrap(), first);
    assert_eq!(r.latest.borrow().unwrap().revision, 10);
}
#[test]
fn alternate_dns_and_limit_wakeups() {
    let mut r = Retry::default();
    let start = Instant::now();
    let s = open(&good(1)).unwrap();
    assert_eq!(r.choose(None), None);
    assert!(r.allow(Some(s.node), start));
    assert!(!r.allow(Some(s.node), start + MIN_EARLY));
    assert_eq!(r.choose(Some(s.node)), Some(s.node));
    assert!(!r.allow(Some(s.conf), start + Duration::from_secs(1)));
    assert_eq!(r.choose(Some(s.node)), None);
    assert_eq!(r.choose(Some(s.node)), Some(s.node));
    assert!(r.allow(Some(s.conf), start + MIN_EARLY));
    assert_eq!(r.choose(Some(s.conf)), Some(s.conf));
    r.stable();
    assert_eq!(r.choose(Some(s.conf)), Some(s.conf));
}
