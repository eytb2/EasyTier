pub mod session;
pub mod storage;

use std::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering},
};

use dashmap::DashMap;
use easytier::{
    proto::{
        api::manage::WebClientService, rpc_types::controller::BaseController, web::HeartbeatRequest,
    },
    rpc_service::remote_client::{self, RemoteClientManager},
    tunnel::TunnelListener,
    web_client::security,
};
use maxminddb::geoip2;
use session::{Location, Session};
use storage::{Storage, StorageToken};

use crate::FeatureFlags;
use crate::webhook::SharedWebhookConfig;
use tokio::task::JoinSet;

use crate::db::{Db, UserIdInDb, entity::user_running_network_configs};

const MAX_PENDING_HANDSHAKES: usize = 64;

#[derive(rust_embed::Embed)]
#[folder = "resources/"]
#[include = "geoip2-cn.mmdb"]
struct GeoipDb;

fn load_geoip_db(geoip_db: Option<String>) -> Option<maxminddb::Reader<Vec<u8>>> {
    if let Some(path) = geoip_db {
        match maxminddb::Reader::open_readfile(&path) {
            Ok(reader) => {
                tracing::info!("Successfully loaded GeoIP2 database from {}", path);
                Some(reader)
            }
            Err(err) => {
                tracing::debug!("Failed to load GeoIP2 database from {}: {}", path, err);
                None
            }
        }
    } else {
        let db = GeoipDb::get("geoip2-cn.mmdb").unwrap();
        let reader = maxminddb::Reader::from_source(db.data.to_vec()).ok()?;
        tracing::info!("Successfully loaded GeoIP2 database from embedded file");
        Some(reader)
    }
}

#[derive(Debug)]
pub struct ClientManager {
    tasks: JoinSet<()>,

    listeners_cnt: Arc<AtomicU32>,
    handshake_slots: Arc<tokio::sync::Semaphore>,
    next_session_epoch: Arc<AtomicU64>,

    client_sessions: Arc<DashMap<url::Url, Arc<Session>>>,
    storage: Storage,

    feature_flags: Arc<FeatureFlags>,
    webhook_config: SharedWebhookConfig,

    geoip_db: Arc<Option<maxminddb::Reader<Vec<u8>>>>,
}

impl ClientManager {
    pub fn new(
        db: Db,
        geoip_db: Option<String>,
        feature_flags: Arc<FeatureFlags>,
        webhook_config: SharedWebhookConfig,
    ) -> Self {
        let client_sessions = Arc::new(DashMap::new());
        let sessions: Arc<DashMap<url::Url, Arc<Session>>> = client_sessions.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                Self::prune_sessions(&sessions).await;
            }
        });
        ClientManager {
            tasks,

            listeners_cnt: Arc::new(AtomicU32::new(0)),
            handshake_slots: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES)),
            next_session_epoch: Arc::new(AtomicU64::new(0)),

            client_sessions,
            storage: Storage::new(db),
            feature_flags,
            webhook_config,

            geoip_db: Arc::new(load_geoip_db(geoip_db)),
        }
    }

    async fn prune_sessions(sessions: &DashMap<url::Url, Arc<Session>>) {
        // Release the map guards before reading session state or stopping RPC tasks.
        let snapshot = sessions
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect::<Vec<_>>();
        for (client_url, session) in snapshot {
            if session.is_running() && !session.is_superseded().await {
                continue;
            }
            // A reconnect may have reused the URL since the snapshot was taken.
            sessions.remove_if(&client_url, |_, current| Arc::ptr_eq(current, &session));
            session.stop().await;
        }
    }

    pub async fn add_listener<L: TunnelListener + 'static>(
        &mut self,
        mut listener: L,
    ) -> Result<url::Url, anyhow::Error> {
        listener.listen().await?;
        let local_url = listener.local_url();
        self.listeners_cnt.fetch_add(1, Ordering::Relaxed);
        let sessions = self.client_sessions.clone();
        let storage = self.storage.weak_ref();
        let next_session_epoch = self.next_session_epoch.clone();
        let slots = self.handshake_slots.clone();
        let geoip_db = self.geoip_db.clone();
        let feature_flags = self.feature_flags.clone();
        let webhook_config = self.webhook_config.clone();
        self.tasks.spawn(async move {
            let mut handshakes = JoinSet::new();
            loop {
                // Some listeners include a WebSocket upgrade in accept(). Keep
                // that future alive while processing completed handshakes.
                // An idle listener must not reserve a slot. At capacity each listener
                // holds at most one accepted tunnel while waiting for the shared budget.
                let accepting = async {
                    let tunnel = easytier::tunnel::accept_with_rebind(&mut listener).await;
                    let permit = slots.clone().acquire_owned().await.expect("manager owns slots");
                    (tunnel, permit)
                };
                tokio::pin!(accepting);
                loop {
                    let result = tokio::select! {
                        (tunnel, permit) = &mut accepting => {
                            // Retain the permit until the result is drained, including
                            // completed handshakes whose sockets are still in JoinSet.
                            handshakes.spawn(async move {
                                (security::accept_bound_server(tunnel).await, permit)
                            });
                            break;
                        }
                        result = handshakes.join_next(), if !handshakes.is_empty() => {
                            result.unwrap()
                        }
                    };
                    let (tunnel, binding) = match result {
                        Ok((Ok(value), _permit)) => value,
                        Ok((Err(error), _permit)) => {
                            tracing::warn!(%error, "failed to accept secure tunnel, dropping connection");
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "secure tunnel handshake task failed");
                            continue;
                        }
                    };
                    let info = tunnel.info().unwrap();
                    let client_url: url::Url = info.remote_addr.unwrap().into();
                    let location = Self::lookup_location(&client_url, geoip_db.clone());
                    tracing::info!(
                        "New session from {:?}, secure: {}, location: {:?}",
                        client_url,
                        binding.is_some(),
                        location
                    );
                    let mut session = Session::new(
                        storage.clone(),
                        client_url.clone(),
                        location,
                        feature_flags.clone(),
                        webhook_config.clone(),
                        next_session_epoch.fetch_add(1, Ordering::Relaxed) + 1,
                    );
                    session.data().write().await.binding = binding;
                    session.serve(tunnel).await;
                    let session = Arc::new(session);
                    sessions.insert(client_url, session.clone());
                    session.mark_route_ready();
                }
            }
        });

        Ok(local_url)
    }

    pub fn is_running(&self) -> bool {
        self.listeners_cnt.load(Ordering::Relaxed) > 0
    }

    pub async fn list_sessions_by_user_id(&self, user_id: UserIdInDb) -> Vec<StorageToken> {
        self.storage.list_user_client_tokens(user_id)
    }

    pub async fn list_sessions(&self) -> Vec<StorageToken> {
        let sessions = self
            .client_sessions
            .iter()
            .map(|item| item.value().clone())
            .collect::<Vec<_>>();

        let mut ret: Vec<StorageToken> = vec![];
        for s in sessions {
            if let Some(t) = s.get_token().await {
                ret.push(t);
            }
        }

        ret
    }

    pub fn get_session_by_machine_id(
        &self,
        user_id: UserIdInDb,
        machine_id: &uuid::Uuid,
    ) -> Option<Arc<Session>> {
        let c_url = self
            .storage
            .get_client_url_by_machine_id(user_id, machine_id)?;
        self.client_sessions
            .get(&c_url)
            .map(|item| item.value().clone())
            .filter(|session| session.is_running())
    }

    pub async fn disconnect_session_by_machine_id(
        &self,
        user_id: UserIdInDb,
        machine_id: &uuid::Uuid,
    ) -> bool {
        let Some(client_url) = self
            .storage
            .get_client_url_by_machine_id(user_id, machine_id)
        else {
            return false;
        };
        let Some((_, session)) = self.client_sessions.remove(&client_url) else {
            return false;
        };
        session.stop().await;
        true
    }

    pub async fn list_machine_by_user_id(&self, user_id: UserIdInDb) -> Vec<url::Url> {
        self.storage.list_user_clients(user_id)
    }

    pub async fn get_heartbeat_requests(&self, client_url: &url::Url) -> Option<HeartbeatRequest> {
        let s = self.client_sessions.get(client_url)?.clone();
        s.data().read().await.req()
    }

    pub async fn get_machine_location(&self, client_url: &url::Url) -> Option<Location> {
        let s = self.client_sessions.get(client_url)?.clone();
        s.data().read().await.location().cloned()
    }

    pub(crate) fn db(&self) -> &Db {
        self.storage.db()
    }

    #[cfg(test)]
    pub(crate) fn storage(&self) -> &Storage {
        &self.storage
    }

    fn lookup_location(
        client_url: &url::Url,
        geoip_db: Arc<Option<maxminddb::Reader<Vec<u8>>>>,
    ) -> Option<Location> {
        let host = client_url.host_str()?;
        let ip: std::net::IpAddr = if let Ok(ip) = host.parse() {
            ip
        } else {
            tracing::debug!("Failed to parse host as IP address: {}", host);
            return None;
        };

        // Skip lookup for private/special IPs
        let is_private = match ip {
            std::net::IpAddr::V4(ipv4) => {
                ipv4.is_private() || ipv4.is_loopback() || ipv4.is_unspecified()
            }
            std::net::IpAddr::V6(ipv6) => ipv6.is_loopback() || ipv6.is_unspecified(),
        };

        if is_private {
            tracing::debug!("Skipping GeoIP lookup for special IP: {}", ip);
            let location = Location {
                country: "本地网络".to_string(),
                city: None,
                region: None,
            };
            return Some(location);
        }

        let location = if let Some(db) = &*geoip_db {
            match db.lookup::<geoip2::City>(ip) {
                Ok(city) => {
                    let country = city
                        .country
                        .and_then(|c| c.names)
                        .and_then(|n| {
                            n.get("zh-CN")
                                .or_else(|| n.get("en"))
                                .map(|s| s.to_string())
                        })
                        .unwrap_or_else(|| "海外".to_string());

                    let city_name = city.city.and_then(|c| c.names).and_then(|n| {
                        n.get("zh-CN")
                            .or_else(|| n.get("en"))
                            .map(|s| s.to_string())
                    });

                    let region = city.subdivisions.map(|r| {
                        r.iter()
                            .filter_map(|x| x.names.as_ref())
                            .filter_map(|x| x.get("zh-CN").or_else(|| x.get("en")))
                            .map(|x| x.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    });

                    Location {
                        country,
                        city: city_name,
                        region,
                    }
                }
                Err(err) => {
                    tracing::debug!("GeoIP lookup failed for {}: {}", ip, err);
                    Location {
                        country: "海外".to_string(),
                        city: None,
                        region: None,
                    }
                }
            }
        } else {
            tracing::debug!(
                "GeoIP database not available, using default location for {}",
                ip
            );
            Location {
                country: "海外".to_string(),
                city: None,
                region: None,
            }
        };

        Some(location)
    }
}

impl
    RemoteClientManager<
        (UserIdInDb, uuid::Uuid),
        user_running_network_configs::Model,
        sea_orm::DbErr,
    > for ClientManager
{
    fn get_rpc_client(
        &self,
        (user_id, machine_id): (UserIdInDb, uuid::Uuid),
    ) -> Option<Box<dyn WebClientService<Controller = BaseController> + Send>> {
        let s = self.get_session_by_machine_id(user_id, &machine_id)?;
        Some(s.scoped_rpc_client())
    }

    fn get_storage(
        &self,
    ) -> &impl remote_client::Storage<
        (UserIdInDb, uuid::Uuid),
        user_running_network_configs::Model,
        sea_orm::DbErr,
    > {
        self.storage.db()
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::{Arc, atomic::Ordering}, time::Duration};
    use super::{Session, StorageToken, security};

    use easytier::{
        instance_manager::NetworkInstanceManager,
        tunnel::{
            common::tests::wait_for_condition,
            udp::{UdpTunnelConnector, UdpTunnelListener},
        },
        web_client::WebClient,
    };
    use sqlx::Executor;

    use crate::{FeatureFlags, client_manager::ClientManager, db::Db};

    #[tokio::test]
    async fn test_client() {
        let listener = UdpTunnelListener::new("udp://0.0.0.0:54333".parse().unwrap());
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        mgr.add_listener(Box::new(listener)).await.unwrap();

        mgr.db()
            .inner()
            .execute("INSERT INTO users (username, password) VALUES ('test', 'test')")
            .await
            .unwrap();

        let connector = UdpTunnelConnector::new("udp://127.0.0.1:54333".parse().unwrap());
        let _c = WebClient::new(
            connector,
            "test",
            uuid::Uuid::new_v4(),
            "test",
            false,
            Arc::new(NetworkInstanceManager::new()),
            None,
        );

        wait_for_condition(
            || async { !mgr.client_sessions.is_empty() },
            Duration::from_secs(12),
        )
        .await;

        let req = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let sessions = mgr
                    .client_sessions
                    .iter()
                    .map(|item| item.value().clone())
                    .collect::<Vec<_>>();
                if sessions.is_empty() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                let mut found_req = None;
                for session in sessions {
                    if let Some(req) = session.data().read().await.req() {
                        found_req = Some(req);
                        break;
                    }
                }
                if let Some(req) = found_req {
                    break req;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        println!("{:?}", req);
        println!("{:?}", mgr);
    }

    #[tokio::test]
    async fn handshake_budget_is_shared_and_released_across_listeners() {
        use easytier::tunnel::{
            TunnelConnector as _,
            tcp::{TcpTunnelConnector, TcpTunnelListener},
        };
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(None, None, None, None, None)),
        );
        let slots = mgr.handshake_slots.clone();
        assert_eq!(slots.available_permits(), 64);
        let _reserved = slots.clone().acquire_many_owned(63).await.unwrap();
        let first = mgr
            .add_listener(TcpTunnelListener::new("tcp://127.0.0.1:0".parse().unwrap()))
            .await.unwrap();
        let second = mgr
            .add_listener(TcpTunnelListener::new("tcp://127.0.0.1:0".parse().unwrap()))
            .await.unwrap();
        let slow = tokio::net::TcpStream::connect(first.socket_addrs(|| None).unwrap()[0])
            .await.unwrap();
        wait_for_condition(|| async { slots.available_permits() == 0 }, Duration::from_secs(1)).await;
        let client = TcpTunnelConnector::new(second).connect().await.unwrap();
        let handshake = security::upgrade_client_tunnel(client);
        tokio::pin!(handshake);
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut handshake).await.is_err());
        drop(slow);
        let _client = tokio::time::timeout(Duration::from_secs(1), handshake)
            .await.expect("second listener never received the released permit").unwrap();
        wait_for_condition(|| async { slots.available_permits() == 1 }, Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn slow_handshakes_do_not_block_other_clients() {
        use easytier::tunnel::{
            TunnelConnector as _,
            tcp::{TcpTunnelConnector, TcpTunnelListener},
        };
        use tokio::{io::AsyncReadExt as _, net::TcpStream};

        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let url = mgr
            .add_listener(TcpTunnelListener::new("tcp://127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let addr = url.socket_addrs(|| None).unwrap()[0];

        let mut idle_clients = Vec::new();
        for _ in 0..4 {
            idle_clients.push(TcpStream::connect(addr).await.unwrap());
        }

        // A client that sends its handshake must not wait for the preceding
        // connections' three-second first-packet timeouts.
        let mut connector = TcpTunnelConnector::new(url);
        let client = connector.connect().await.unwrap();
        let _client = tokio::time::timeout(
            Duration::from_secs(1),
            security::upgrade_client_tunnel(client),
        )
        .await
        .expect("healthy client was blocked by idle connections")
        .unwrap();

        wait_for_condition(
            || async { mgr.client_sessions.len() == 1 },
            Duration::from_secs(1),
        )
        .await;

        // Dropping the manager must also cancel handshakes that are still waiting.
        drop(mgr);
        for mut client in idle_clients {
            let mut byte = [0];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
                    .await
                    .expect("pending handshake survived manager shutdown")
                    .unwrap(),
                0
            );
        }
    }

    #[tokio::test]
    async fn accept_future_is_preserved_across_completed_handshake() {
        use std::sync::atomic::AtomicUsize;
        use easytier::tunnel::{
            Tunnel, TunnelConnector as _, TunnelError, TunnelListener,
            tcp::{TcpTunnelConnector, TcpTunnelListener},
        };
        use tokio::sync::Notify;

        struct TestListener {
            inner: TcpTunnelListener,
            accepted: Arc<AtomicUsize>,
            second_accept: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl TunnelListener for TestListener {
            async fn listen(&mut self) -> Result<(), TunnelError> {
                self.inner.listen().await
            }

            async fn accept(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
                let tunnel = self.inner.accept().await?;
                if self.accepted.fetch_add(1, Ordering::SeqCst) == 1 {
                    self.second_accept.notified().await;
                }
                Ok(tunnel)
            }

            fn local_url(&self) -> url::Url {
                self.inner.local_url()
            }
        }

        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let accepted = Arc::new(AtomicUsize::new(0));
        let second_accept = Arc::new(Notify::new());
        let url = mgr
            .add_listener(TestListener {
                inner: TcpTunnelListener::new("tcp://127.0.0.1:0".parse().unwrap()),
                accepted: accepted.clone(),
                second_accept: second_accept.clone(),
            })
            .await
            .unwrap();

        let first = TcpTunnelConnector::new(url.clone()).connect().await.unwrap();
        let _second_raw = tokio::net::TcpStream::connect(url.socket_addrs(|| None).unwrap()[0])
            .await
            .unwrap();
        wait_for_condition(
            || async { accepted.load(Ordering::SeqCst) == 2 },
            Duration::from_secs(1),
        )
        .await;

        let _first = tokio::time::timeout(
            Duration::from_secs(1),
            security::upgrade_client_tunnel(first),
        )
        .await
        .unwrap()
        .unwrap();
        wait_for_condition(
            || async { mgr.client_sessions.len() == 1 },
            Duration::from_secs(1),
        )
        .await;

        second_accept.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn connected_webhook_observes_a_routable_current_session() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        #[derive(Clone)]
        struct WebhookState {
            connected_count: Arc<AtomicUsize>,
            allow_connected: Arc<AtomicBool>,
        }

        async fn validate_token() -> Json<serde_json::Value> {
            Json(serde_json::json!({
                "valid": true,
                "managed_network_configs": [],
                "config_revision": "",
            }))
        }

        async fn node_connected(State(state): State<WebhookState>) -> Json<serde_json::Value> {
            state.connected_count.fetch_add(1, Ordering::AcqRel);
            while !state.allow_connected.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Json(serde_json::json!({}))
        }

        async fn webhook_ack() -> Json<serde_json::Value> {
            Json(serde_json::json!({}))
        }

        let state = WebhookState {
            connected_count: Arc::new(AtomicUsize::new(0)),
            allow_connected: Arc::new(AtomicBool::new(false)),
        };
        let app = Router::new()
            .route("/validate-token", post(validate_token))
            .route("/webhook/node-connected", post(node_connected))
            .route("/webhook/node-disconnected", post(webhook_ack))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let webhook_server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let webhook_config = Arc::new(crate::webhook::WebhookConfig::new(
            Some(format!("http://{addr}")),
            None,
            None,
            None,
            None,
        ));
        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            Arc::new(FeatureFlags::default()),
            webhook_config,
        );
        let url = mgr
            .add_listener(UdpTunnelListener::new("udp://127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let machine_id = uuid::Uuid::new_v4();
        let _client = WebClient::new(
            UdpTunnelConnector::new(url),
            "test-token",
            machine_id,
            "test-host",
            false,
            Arc::new(NetworkInstanceManager::new()),
            None,
        );

        wait_for_condition(
            || async { state.connected_count.load(Ordering::Acquire) == 1 },
            Duration::from_secs(12),
        )
        .await;
        let user_id = mgr
            .db()
            .get_user_id_by_token("test-token")
            .await
            .unwrap()
            .unwrap();
        let session = mgr
            .get_session_by_machine_id(user_id, &machine_id)
            .expect("connected target must already resolve to a session");
        assert!(session.is_running());

        state.allow_connected.store(true, Ordering::Release);
        webhook_server.abort();
    }

    #[tokio::test]
    async fn non_running_session_is_not_routable_by_machine_id() {
        let db = Db::memory_db().await;
        let mgr = ClientManager::new(
            db.clone(),
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let user_id = db.auto_create_user("token").await.unwrap().id;
        let machine_id = uuid::Uuid::new_v4();
        let client_url = url::Url::parse("udp://127.0.0.1:22020").unwrap();
        mgr.storage.update_client(
            StorageToken {
                token: "token".to_string(),
                client_url: client_url.clone(),
                machine_id,
                user_id,
            },
            1,
        );
        let session = Arc::new(Session::new(
            mgr.storage.weak_ref(),
            client_url.clone(),
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
            1,
        ));
        assert!(!session.is_running());
        mgr.client_sessions.insert(client_url, session);

        assert!(
            mgr.get_session_by_machine_id(user_id, &machine_id)
                .is_none()
        );
    }

    #[tokio::test]
    async fn accept_errors_rebind_listener_with_fixed_delay() {
        use easytier::{
            tunnel::{
                Tunnel, TunnelConnector as _, TunnelError, TunnelListener,
                tcp::{TcpTunnelConnector, TcpTunnelListener},
            },
        };

        struct FailingListener {
            inner: TcpTunnelListener,
            attempts: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
            errors_remaining: usize,
            error_kind: std::io::ErrorKind,
        }

        #[async_trait::async_trait]
        impl TunnelListener for FailingListener {
            async fn listen(&mut self) -> Result<(), TunnelError> {
                self.inner.listen().await
            }

            async fn accept(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
                self.attempts
                    .lock()
                    .unwrap()
                    .push(tokio::time::Instant::now());
                if self.errors_remaining > 0 {
                    self.errors_remaining -= 1;
                    return Err(std::io::Error::from(self.error_kind).into());
                }
                self.inner.accept().await
            }

            fn local_url(&self) -> url::Url {
                self.inner.local_url()
            }
        }

        for error_kind in [std::io::ErrorKind::OutOfMemory, std::io::ErrorKind::Other] {
            let mut mgr = ClientManager::new(
                Db::memory_db().await,
                None,
                Arc::new(FeatureFlags::default()),
                Arc::new(crate::webhook::WebhookConfig::new(
                    None, None, None, None, None,
                )),
            );
            let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
            let url = mgr
                .add_listener(FailingListener {
                    inner: TcpTunnelListener::new("tcp://127.0.0.1:0".parse().unwrap()),
                    attempts: attempts.clone(),
                    errors_remaining: 2,
                    error_kind,
                })
                .await
                .unwrap();
            wait_for_condition(
                || async { attempts.lock().unwrap().len() >= 3 },
                Duration::from_secs(2),
            )
            .await;
            assert!(mgr.is_running());

            let client = TcpTunnelConnector::new(url).connect().await.unwrap();
            let _client = tokio::time::timeout(
                Duration::from_secs(1),
                security::upgrade_client_tunnel(client),
            )
            .await
            .expect("listener did not recover after accept errors")
            .unwrap();
            wait_for_condition(
                || async { mgr.client_sessions.len() == 1 },
                Duration::from_secs(2),
            )
            .await;
            {
                let attempts = attempts.lock().unwrap();
                assert!(attempts.len() >= 3);
                for pair in attempts[..3].windows(2) {
                    assert!(pair[1] - pair[0] >= Duration::from_millis(100));
                }
            }
            assert!(mgr.is_running());
            drop(mgr);
            wait_for_condition(
                || async { Arc::strong_count(&attempts) == 1 },
                Duration::from_secs(2),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn manager_shutdown_cancels_accept_error_retries() {
        use easytier::tunnel::{
            Tunnel, TunnelError, TunnelListener, tcp::TcpTunnelListener,
        };

        struct FailingListener {
            inner: TcpTunnelListener,
            attempts: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
        }

        #[async_trait::async_trait]
        impl TunnelListener for FailingListener {
            async fn listen(&mut self) -> Result<(), TunnelError> {
                self.inner.listen().await
            }

            async fn accept(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
                self.attempts
                    .lock()
                    .unwrap()
                    .push(tokio::time::Instant::now());
                Err(std::io::Error::from(std::io::ErrorKind::Other).into())
            }

            fn local_url(&self) -> url::Url {
                self.inner.local_url()
            }
        }

        let mut mgr = ClientManager::new(
            Db::memory_db().await,
            None,
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        );
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _url = mgr
            .add_listener(FailingListener {
                inner: TcpTunnelListener::new("tcp://127.0.0.1:0".parse().unwrap()),
                attempts: attempts.clone(),
            })
            .await
            .unwrap();
        wait_for_condition(
            || async { !attempts.lock().unwrap().is_empty() },
            Duration::from_secs(2),
        )
        .await;
        drop(mgr);
        wait_for_condition(
            || async { Arc::strong_count(&attempts) == 1 },
            Duration::from_secs(2),
        )
        .await;
    }
}
