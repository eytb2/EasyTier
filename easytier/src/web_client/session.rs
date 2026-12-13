use std::sync::{
    Arc, Weak,
    atomic::{AtomicU32, Ordering},
};

use tokio::{
    sync::{Mutex, broadcast},
    task::JoinSet,
    time::{MissedTickBehavior, interval},
};

use crate::{
    common::constants::EASYTIER_VERSION,
    proto::{
        rpc_impl::bidirect::BidirectRpcManager,
        rpc_types::controller::BaseController,
        web::{
            GetFeatureRequest, GetFeatureResponse, HeartbeatRequest, HeartbeatResponse,
            WebServerServiceClientFactory,
        },
    },
    tunnel::Tunnel,
};

use super::controller::Controller;

#[derive(Debug, Clone)]
struct HeartbeatCtx {
    encrypted: bool,
    binding: Vec<u8>,
    proof_key: String,
    notifier: Arc<broadcast::Sender<HeartbeatResponse>>,
    successful: Arc<AtomicU32>,
}

pub struct Session {
    rpc_mgr: BidirectRpcManager,
    controller: Arc<Controller>,

    heartbeat_ctx: HeartbeatCtx,
    heartbeat_started: std::sync::atomic::AtomicBool,

    tasks: Mutex<JoinSet<()>>,
}

impl Session {
    pub fn new(tunnel: Box<dyn Tunnel>, controller: Arc<Controller>) -> Self {
        let rpc_mgr = BidirectRpcManager::new();
        rpc_mgr.run_with_tunnel(tunnel);

        controller.register_api_rpc_service(rpc_mgr.rpc_server().registry());

        let (tx, _rx1) = broadcast::channel(2);
        let heartbeat_ctx = HeartbeatCtx {
            encrypted: false,
            binding: Vec::new(),
            proof_key: String::new(),
            notifier: Arc::new(tx),
            successful: Arc::new(AtomicU32::new(0)),
        };

        Session {
            rpc_mgr,
            controller,
            heartbeat_ctx,
            heartbeat_started: std::sync::atomic::AtomicBool::new(false),
            tasks: Mutex::new(JoinSet::new()),
        }
    }

    pub(super) fn mark_encrypted(&mut self, binding: Vec<u8>, proof_key: String) {
        self.heartbeat_ctx.binding = binding;
        self.heartbeat_ctx.proof_key = proof_key;
        self.heartbeat_ctx.encrypted = true;
    }

    fn heartbeat_routine(
        rpc_mgr: &BidirectRpcManager,
        controller: Weak<Controller>,
        tasks: &mut JoinSet<()>,
        ctx: HeartbeatCtx,
    ) {
        let controller = controller.upgrade().unwrap();
        let mid = controller.machine_id();
        let inst_id = uuid::Uuid::new_v4();
        let token = controller.token();
        let hostname = controller.hostname();
        let device_os = controller.device_os();
        let controller = Arc::downgrade(&controller);

        let mut tick = interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let client = rpc_mgr
            .rpc_client()
            .scoped_client::<WebServerServiceClientFactory<BaseController>>(1, 1, "".to_string());
        tasks.spawn(async move {
            loop {
                tick.tick().await;

                let Some(controller) = controller.upgrade() else {
                    break;
                };

                let req = HeartbeatRequest {
                    machine_id: Some(mid.into()),
                    inst_id: Some(inst_id.into()),
                    user_token: token.to_string(),

                    easytier_version: EASYTIER_VERSION.to_string(),
                    hostname: hostname.clone(),
                    report_time: chrono::Local::now().to_rfc3339(),
                    device_os: Some(device_os.clone()),
                    support_config_source: true,
                    #[cfg(feature = "mqtt-map")]
                    mqtt: crate::mqtt_map::managed::report(
                        ctx.encrypted,
                        &ctx.binding,
                        &ctx.proof_key,
                        &token,
                        mid,
                    )
                    .await,
                    #[cfg(not(feature = "mqtt-map"))]
                    mqtt: None,

                    running_network_instances: controller
                        .list_network_instance_ids()
                        .into_iter()
                        .map(Into::into)
                        .collect(),
                };

                match client
                    .heartbeat(BaseController::default(), req.clone())
                    .await
                {
                    Err(e) => {
                        tracing::error!("heartbeat failed: {:?}", e);
                        break;
                    }
                    Ok(mut resp) => {
                        tracing::debug!("heartbeat response: ok");
                        #[cfg(feature = "mqtt-map")]
                        if ctx.encrypted
                            && let Some(mut report) = req.mqtt
                        {
                            crate::mqtt_map::managed::bind_challenge(&mut report, &token, mid);
                            crate::mqtt_map::managed::receive(&report, &resp).await;
                        }
                        resp.mqtt_envelope = None;
                        ctx.successful.fetch_add(1, Ordering::Relaxed);
                        let _ = ctx.notifier.send(resp);
                    }
                }
            }
        });
    }

    // The first heartbeat is immediate. Require another one a full interval later
    // so short-lived connections cannot reset the client's retry budget.
    pub(super) fn was_stable(&self) -> bool {
        self.heartbeat_ctx.successful.load(Ordering::Relaxed) >= 2
    }

    pub async fn start_heartbeat(&self) {
        if self
            .heartbeat_started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let mut tasks = self.tasks.lock().await;
        Self::heartbeat_routine(
            &self.rpc_mgr,
            Arc::downgrade(&self.controller),
            &mut tasks,
            self.heartbeat_ctx.clone(),
        );
    }

    async fn wait_routines(&self) {
        self.tasks.lock().await.join_next().await;
        // if any task failed, we should abort all tasks
        self.tasks.lock().await.abort_all();
    }

    pub async fn wait(&mut self) {
        tokio::select! {
            _ = self.rpc_mgr.wait() => {}
            _ = self.wait_routines() => {}
        }
    }

    pub async fn get_feature(
        &self,
    ) -> Result<GetFeatureResponse, crate::proto::rpc_types::error::Error> {
        let client = self
            .rpc_mgr
            .rpc_client()
            .scoped_client::<WebServerServiceClientFactory<BaseController>>(1, 1, "".to_string());
        client
            .get_feature(BaseController::default(), GetFeatureRequest {})
            .await
    }

    pub async fn wait_next_heartbeat(&self) -> Option<HeartbeatResponse> {
        let mut rx = self.heartbeat_ctx.notifier.subscribe();
        rx.recv().await.ok()
    }
}
