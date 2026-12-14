use anyhow::Context;
use cidr::Ipv4Inet;
use core::panic;
use crossbeam::atomic::AtomicCell;
use dashmap::{DashMap, mapref::entry::Entry};
use pnet::packet::MutablePacket;
use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpPacket, ipv4_checksum};
use socket2::{SockRef, TcpKeepalive};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::Instrument;

use crate::common::error::Result;
use crate::common::global_ctx::{ArcGlobalCtx, GlobalCtx};
use crate::common::join_joinset_background;
use crate::common::log;
use crate::common::stats_manager::{LabelSet, LabelType, MetricName};
use crate::peers::peer_manager::PeerManager;
use crate::peers::{NicPacketFilter, PeerPacketFilter};
use crate::proto::api::instance::{
    ListTcpProxyEntryRequest, ListTcpProxyEntryResponse, TcpProxyEntry, TcpProxyEntryState,
    TcpProxyEntryTransportType, TcpProxyRpc,
};
use crate::proto::rpc_types;
use crate::proto::rpc_types::controller::BaseController;
use crate::tunnel::packet_def::{PacketType, PeerManagerHeader, ZCPacket};

use super::CidrSet;

#[cfg(feature = "smoltcp")]
use super::tokio_smoltcp::{self, Net, NetConfig, channel_device};

#[async_trait::async_trait]
pub(crate) trait NatDstConnector: Send + Sync + Clone + 'static {
    type DstStream: AsyncRead + AsyncWrite + Unpin + Send;

    async fn connect(&self, src: SocketAddr, dst: SocketAddr) -> anyhow::Result<Self::DstStream>;
    fn check_packet_from_peer_fast(&self, cidr_set: &CidrSet, global_ctx: &GlobalCtx) -> bool;
    fn check_packet_from_peer(
        &self,
        cidr_set: &CidrSet,
        global_ctx: &GlobalCtx,
        hdr: &PeerManagerHeader,
        ipv4: &Ipv4Addr,
        real_dst_ip: &mut Ipv4Addr,
    ) -> bool;
    fn transport_type(&self) -> TcpProxyEntryTransportType;
    fn smoltcp_listener_port() -> u16 {
        8899
    }
}

#[derive(Debug, Clone)]
pub struct NatDstTcpConnector;

#[async_trait::async_trait]
impl NatDstConnector for NatDstTcpConnector {
    type DstStream = TcpStream;
    async fn connect(
        &self,
        _src: SocketAddr,
        nat_dst: SocketAddr,
    ) -> anyhow::Result<Self::DstStream> {
        let socket = TcpSocket::new_v4()
            .inspect_err(|error| log::error!(?error, "create v4 socket failed"))?;

        let stream = timeout(Duration::from_secs(10), socket.connect(nat_dst))
            .await?
            .with_context(|| format!("connect to nat dst failed: {:?}", nat_dst))?;

        prepare_kernel_tcp_socket(&stream)?;

        Ok(stream)
    }

    fn check_packet_from_peer_fast(&self, cidr_set: &CidrSet, global_ctx: &GlobalCtx) -> bool {
        !cidr_set.is_empty() || global_ctx.enable_exit_node() || global_ctx.no_tun()
    }

    fn check_packet_from_peer(
        &self,
        cidr_set: &CidrSet,
        global_ctx: &GlobalCtx,
        hdr: &PeerManagerHeader,
        ipv4: &Ipv4Addr,
        real_dst_ip: &mut Ipv4Addr,
    ) -> bool {
        let is_exit_node = hdr.is_exit_node();

        if !(cidr_set.contains_v4(*ipv4, real_dst_ip)
            || is_exit_node
            || global_ctx.no_tun()
                && Some(*ipv4) == global_ctx.get_ipv4().as_ref().map(Ipv4Inet::address))
        {
            return false;
        }

        true
    }

    fn transport_type(&self) -> TcpProxyEntryTransportType {
        TcpProxyEntryTransportType::Tcp
    }
}

type NatDstEntryState = TcpProxyEntryState;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TcpNatFlowKey {
    src: SocketAddr,
    mapped_dst: SocketAddr,
}

#[derive(Debug)]
pub struct NatDstEntry {
    id: uuid::Uuid,
    flow: TcpNatFlowKey,
    translated_src: SocketAddr,
    real_dst: SocketAddr,
    start_time: Instant,
    start_time_local: chrono::DateTime<chrono::Local>,
    tasks: Mutex<JoinSet<()>>,
    state: AtomicCell<NatDstEntryState>,
}

impl NatDstEntry {
    fn new(flow: TcpNatFlowKey, translated_src: SocketAddr, real_dst: SocketAddr) -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            flow,
            translated_src,
            real_dst,
            start_time: Instant::now(),
            start_time_local: chrono::Local::now(),
            tasks: Mutex::new(JoinSet::new()),
            state: AtomicCell::new(NatDstEntryState::SynReceived),
        }
    }

    pub fn src(&self) -> SocketAddr {
        self.flow.src
    }

    pub fn mapped_dst(&self) -> SocketAddr {
        self.flow.mapped_dst
    }

    fn parse_as_pb(&self, transport_type: TcpProxyEntryTransportType) -> TcpProxyEntry {
        TcpProxyEntry {
            src: Some(self.src().into()),
            dst: Some(self.real_dst.into()),
            start_time: self.start_time_local.timestamp() as u64,
            state: self.state.load().into(),
            transport_type: transport_type.into(),
        }
    }
}

enum ProxyTcpStream {
    KernelTcpStream(TcpStream),
    #[cfg(feature = "smoltcp")]
    SmolTcpStream(tokio_smoltcp::TcpStream),
}

impl ProxyTcpStream {
    pub fn set_nodelay(&self, nodelay: bool) -> Result<()> {
        match self {
            Self::KernelTcpStream(stream) => stream.set_nodelay(nodelay).map_err(Into::into),
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpStream(_stream) => {
                tracing::warn!("smol tcp stream set_nodelay not implemented");
                Ok(())
            }
        }
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        match self {
            Self::KernelTcpStream(stream) => {
                stream.shutdown().await?;
                Ok(())
            }
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpStream(stream) => {
                stream.shutdown().await?;
                Ok(())
            }
        }
    }

    pub async fn copy_bidirectional<D: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        dst: &mut D,
    ) -> Result<()> {
        match self {
            Self::KernelTcpStream(stream) => {
                copy_bidirectional(stream, dst).await?;
                Ok(())
            }
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpStream(stream) => {
                copy_bidirectional(stream, dst).await?;
                Ok(())
            }
        }
    }
}

#[cfg(feature = "smoltcp")]
type SmolTcpAcceptResult = Result<(tokio_smoltcp::TcpStream, SocketAddr)>;
#[cfg(feature = "smoltcp")]
struct SmolTcpListener {
    stream_tx: mpsc::UnboundedSender<SmolTcpAcceptResult>,
    stream_rx: mpsc::UnboundedReceiver<SmolTcpAcceptResult>,

    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

#[cfg(feature = "smoltcp")]
impl SmolTcpListener {
    pub async fn new() -> Self {
        let tasks = Arc::new(std::sync::Mutex::new(JoinSet::new()));
        join_joinset_background(tasks.clone(), "smoltcp listener".to_owned());

        let (tx, rx) = mpsc::unbounded_channel();

        Self {
            stream_tx: tx,
            stream_rx: rx,
            tasks,
        }
    }

    pub async fn accept(&mut self) -> SmolTcpAcceptResult {
        self.stream_rx.recv().await.unwrap()
    }

    pub fn stream_tx(&self) -> mpsc::UnboundedSender<SmolTcpAcceptResult> {
        self.stream_tx.clone()
    }

    pub async fn add_listener(
        tx: mpsc::UnboundedSender<SmolTcpAcceptResult>,
        net: Arc<Mutex<Option<Net>>>,
        tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
        local_port: u16,
    ) {
        let locked_net = net.lock().await;
        let mut tcp = locked_net
            .as_ref()
            .unwrap()
            .tcp_bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local_port))
            .await
            .unwrap();
        tasks.lock().unwrap().spawn(async move {
            let ret = timeout(Duration::from_secs(10), tcp.accept()).await;
            if let Ok(accept_ret) = ret {
                tx.send(accept_ret.map_err(|e| {
                    anyhow::anyhow!("smol tcp listener accept failed: {:?}", e).into()
                }))
                .unwrap();
            } else {
                tracing::error!("smol tcp listener accept timeout");
            }
        });
    }
}

enum ProxyTcpListener {
    KernelTcpListener(TcpListener),
    #[cfg(feature = "smoltcp")]
    SmolTcpListener(SmolTcpListener),
}

fn prepare_kernel_tcp_socket(stream: &TcpStream) -> Result<()> {
    const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(120);
    const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
    const TCP_KEEPALIVE_RETRIES: u32 = 2;

    let ka = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);

    #[cfg(not(target_os = "windows"))]
    let ka = ka.with_retries(TCP_KEEPALIVE_RETRIES);

    let sf = SockRef::from(&stream);
    sf.set_tcp_keepalive(&ka)?;
    if let Err(e) = sf.set_nodelay(true) {
        tracing::warn!("set_nodelay failed, ignore it: {:?}", e);
    }

    Ok(())
}

impl ProxyTcpListener {
    pub async fn accept(&mut self) -> Result<(ProxyTcpStream, SocketAddr)> {
        match self {
            Self::KernelTcpListener(listener) => {
                let (stream, addr) = listener.accept().await?;
                prepare_kernel_tcp_socket(&stream)?;
                Ok((ProxyTcpStream::KernelTcpStream(stream), addr))
            }
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpListener(listener) => {
                let Ok((stream, src)) = listener.accept().await else {
                    return Err(anyhow::anyhow!("smol tcp listener closed").into());
                };
                tracing::info!(?src, "smol tcp listener accepted");
                Ok((ProxyTcpStream::SmolTcpStream(stream), src))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpProxyPacketAction {
    Handled { new_syn: bool },
    Drop,
    Pass,
}

type ArcNatDstEntry = Arc<NatDstEntry>;

type FlowSockMap = Arc<DashMap<TcpNatFlowKey, ArcNatDstEntry>>;
type ConnSockMap = Arc<DashMap<uuid::Uuid, ArcNatDstEntry>>;
// translated peer src addr -> nat entry, used by accept() and NIC return-path NAT restoration
type TranslatedSrcSockMap = Arc<DashMap<SocketAddr, ArcNatDstEntry>>;

#[derive(Debug)]
pub struct TcpProxy<C: NatDstConnector> {
    global_ctx: Arc<GlobalCtx>,
    peer_manager: Weak<PeerManager>,
    local_port: AtomicU16,
    next_translated_port: AtomicU16,

    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,

    flow_map: FlowSockMap,
    conn_map: ConnSockMap,
    translated_src_map: TranslatedSrcSockMap,

    cidr_set: CidrSet,

    smoltcp_stack_sender: Option<mpsc::Sender<ZCPacket>>,
    smoltcp_stack_receiver: Arc<Mutex<Option<mpsc::Receiver<ZCPacket>>>>,
    #[cfg(feature = "smoltcp")]
    smoltcp_net: Arc<Mutex<Option<Net>>>,
    #[cfg(feature = "smoltcp")]
    smoltcp_listener_tx: std::sync::Mutex<Option<mpsc::UnboundedSender<SmolTcpAcceptResult>>>,
    enable_smoltcp: Arc<AtomicBool>,

    connector: C,
}

#[async_trait::async_trait]
impl<C: NatDstConnector> PeerPacketFilter for TcpProxy<C> {
    async fn try_process_packet_from_peer(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
        match self.try_handle_peer_packet(&mut packet).await {
            TcpProxyPacketAction::Handled { .. } => {
                if self.is_smoltcp_enabled() {
                    let smoltcp_stack_sender = self.smoltcp_stack_sender.as_ref().unwrap();
                    if let Err(e) = smoltcp_stack_sender.try_send(packet) {
                        tracing::error!("send to smoltcp stack failed: {:?}", e);
                    }
                } else if let Some(peer_manager) = self.get_peer_manager()
                    && let Err(e) = peer_manager.get_nic_channel().send(packet).await
                {
                    tracing::error!("send to nic failed: {:?}", e);
                }
                None
            }
            TcpProxyPacketAction::Drop => None,
            TcpProxyPacketAction::Pass => Some(packet),
        }
    }
}

#[async_trait::async_trait]
impl<C: NatDstConnector> NicPacketFilter for TcpProxy<C> {
    async fn try_process_packet_from_nic(&self, zc_packet: &mut ZCPacket) -> bool {
        let Some(my_ipv4_inet) = self.get_local_inet() else {
            return false;
        };
        let my_ipv4 = my_ipv4_inet.address();

        let data = zc_packet.payload();
        let ip_packet = Ipv4Packet::new(data).unwrap();
        if ip_packet.get_version() != 4
            || ip_packet.get_source() != my_ipv4
            || ip_packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
        {
            return false;
        }

        let tcp_packet = TcpPacket::new(ip_packet.payload()).unwrap();
        if tcp_packet.get_source() != self.get_local_port() {
            return false;
        }

        let mut dst_addr = SocketAddr::V4(SocketAddrV4::new(
            ip_packet.get_destination(),
            tcp_packet.get_destination(),
        ));
        let mut need_transform_dst = false;

        // for kcp proxy, the src ip of nat entry will be converted from my ip to fake ip
        // here we need to convert it back
        if !self.is_smoltcp_enabled() && dst_addr.ip() == Self::get_fake_local_ipv4(&my_ipv4_inet) {
            dst_addr.set_ip(IpAddr::V4(my_ipv4));
            need_transform_dst = true;
        }

        tracing::trace!(dst_addr = ?dst_addr, "tcp packet try find entry");
        let Some(entry) = self.translated_src_map.get(&dst_addr) else {
            return false;
        };
        let nat_entry = entry.clone();
        drop(entry);
        assert_eq!(nat_entry.translated_src, dst_addr);

        let IpAddr::V4(ip) = nat_entry.mapped_dst().ip() else {
            panic!("v4 nat entry src ip is not v4");
        };

        zc_packet
            .mut_peer_manager_header()
            .unwrap()
            .set_no_proxy(true);
        if need_transform_dst {
            zc_packet.mut_peer_manager_header().unwrap().to_peer_id = self.get_my_peer_id().into();
        }

        let mut ip_packet = MutableIpv4Packet::new(zc_packet.mut_payload()).unwrap();
        ip_packet.set_source(ip);
        if need_transform_dst {
            ip_packet.set_destination(my_ipv4);
        }
        let dst = ip_packet.get_destination();

        let mut tcp_packet = MutableTcpPacket::new(ip_packet.payload_mut()).unwrap();
        tcp_packet.set_source(nat_entry.real_dst.port());
        tcp_packet.set_destination(nat_entry.src().port());

        Self::update_tcp_packet_checksum(&mut tcp_packet, &ip, &dst);
        drop(tcp_packet);
        Self::update_ip_packet_checksum(&mut ip_packet);

        tracing::trace!(dst_addr = ?dst_addr, nat_entry = ?nat_entry, packet = ?ip_packet, "tcp packet after modified");

        true
    }
}

impl<C: NatDstConnector> TcpProxy<C> {
    pub fn new(peer_manager: Arc<PeerManager>, connector: C) -> Arc<Self> {
        let (smoltcp_stack_sender, smoltcp_stack_receiver) = mpsc::channel::<ZCPacket>(1000);
        let global_ctx = peer_manager.get_global_ctx();

        Arc::new(Self {
            global_ctx: global_ctx.clone(),
            peer_manager: Arc::downgrade(&peer_manager),

            local_port: AtomicU16::new(0),
            next_translated_port: AtomicU16::new(1),
            tasks: Arc::new(std::sync::Mutex::new(JoinSet::new())),

            flow_map: Arc::new(DashMap::new()),
            conn_map: Arc::new(DashMap::new()),
            translated_src_map: Arc::new(DashMap::new()),

            cidr_set: CidrSet::new(global_ctx),

            smoltcp_stack_sender: Some(smoltcp_stack_sender),
            smoltcp_stack_receiver: Arc::new(Mutex::new(Some(smoltcp_stack_receiver))),

            #[cfg(feature = "smoltcp")]
            smoltcp_net: Arc::new(Mutex::new(None)),
            #[cfg(feature = "smoltcp")]
            smoltcp_listener_tx: std::sync::Mutex::new(None),

            enable_smoltcp: Arc::new(AtomicBool::new(false)),

            connector,
        })
    }

    pub fn get_peer_manager(&self) -> Option<Arc<PeerManager>> {
        self.peer_manager.upgrade()
    }

    fn update_tcp_packet_checksum(
        tcp_packet: &mut MutableTcpPacket,
        ipv4_src: &Ipv4Addr,
        ipv4_dst: &Ipv4Addr,
    ) {
        tcp_packet.set_checksum(ipv4_checksum(
            &tcp_packet.to_immutable(),
            ipv4_src,
            ipv4_dst,
        ));
    }

    fn update_ip_packet_checksum(ip_packet: &mut MutableIpv4Packet) {
        ip_packet.set_checksum(pnet::packet::ipv4::checksum(&ip_packet.to_immutable()));
    }

    pub async fn start(self: &Arc<Self>, add_pipeline: bool) -> Result<()> {
        self.run_syn_map_cleaner().await?;
        self.run_listener().await?;
        if add_pipeline {
            let peer_manager = self
                .get_peer_manager()
                .ok_or_else(|| anyhow::anyhow!("peer manager is gone"))?;
            peer_manager
                .add_packet_process_pipeline(Box::new(self.clone()))
                .await;
            peer_manager
                .add_nic_packet_process_pipeline(Box::new(self.clone()))
                .await;
        }
        join_joinset_background(self.tasks.clone(), "TcpProxy".to_owned());

        Ok(())
    }

    fn cleanup_expired_syn_in(
        flow_map: &FlowSockMap,
        translated_src_map: &TranslatedSrcSockMap,
        expiry: Duration,
    ) {
        flow_map.retain(|_, entry| {
            let expired = entry.start_time.elapsed() > expiry
                && entry
                    .state
                    .compare_exchange(NatDstEntryState::SynReceived, NatDstEntryState::Closed)
                    .is_ok();
            if expired {
                tracing::warn!(entry = ?entry, "syn nat entry expired");
                translated_src_map
                    .remove_if(&entry.translated_src, |_, current| current.id == entry.id);
            }
            !expired
        });
        flow_map.shrink_to_fit();
        translated_src_map.shrink_to_fit();
    }

    async fn run_syn_map_cleaner(&self) -> Result<()> {
        let flow_map = self.flow_map.clone();
        let translated_src_map = self.translated_src_map.clone();
        let tasks = self.tasks.clone();
        let syn_map_cleaner_task = async move {
            loop {
                Self::cleanup_expired_syn_in(
                    &flow_map,
                    &translated_src_map,
                    Duration::from_secs(30),
                );
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        };
        tasks.lock().unwrap().spawn(syn_map_cleaner_task);

        Ok(())
    }

    async fn get_proxy_listener(&self) -> Result<ProxyTcpListener> {
        #[cfg(feature = "smoltcp")]
        if self.global_ctx.get_flags().use_smoltcp
            || self.global_ctx.no_tun()
            || cfg!(any(
                target_os = "android",
                any(
                    target_os = "ios",
                    all(target_os = "macos", feature = "macos-ne")
                ),
                target_env = "ohos"
            ))
        {
            // use smoltcp network stack

            use crate::gateway::tokio_smoltcp::BufferSize;
            self.local_port.store(
                C::smoltcp_listener_port(),
                std::sync::atomic::Ordering::Relaxed,
            );

            let mut cap = smoltcp::phy::DeviceCapabilities::default();
            cap.max_transmission_unit = 1280;
            cap.medium = smoltcp::phy::Medium::Ip;
            let (dev, stack_sink, mut stack_stream) = channel_device::ChannelDevice::new(cap);

            let mut smoltcp_stack_receiver =
                self.smoltcp_stack_receiver.lock().await.take().unwrap();
            self.tasks.lock().unwrap().spawn(async move {
                while let Some(packet) = smoltcp_stack_receiver.recv().await {
                    tracing::trace!(?packet, "receive from peer send to smoltcp packet");
                    if let Err(e) = stack_sink.send(Ok(packet.payload().to_vec())).await {
                        tracing::error!("send to smoltcp stack failed: {:?}", e);
                    }
                }
                tracing::error!("smoltcp stack sink exited");
            });

            let peer_mgr = self.peer_manager.clone();
            self.tasks.lock().unwrap().spawn(async move {
                while let Some(data) = stack_stream.recv().await {
                    tracing::trace!(
                        ?data,
                        "receive from smoltcp stack and send to peer mgr packet"
                    );
                    let Some(ipv4) = Ipv4Packet::new(&data) else {
                        tracing::error!(?data, "smoltcp stack stream get non ipv4 packet");
                        continue;
                    };

                    let dst = ipv4.get_destination();
                    let packet = ZCPacket::new_with_payload(&data);
                    let Some(peer_mgr) = peer_mgr.upgrade() else {
                        tracing::warn!("peer manager is gone, smoltcp sender exited");
                        return;
                    };
                    if let Err(e) = peer_mgr
                        .send_msg_by_ip(packet, IpAddr::V4(dst), false)
                        .await
                    {
                        tracing::error!("send to peer failed in smoltcp sender: {:?}", e);
                    }
                }
                tracing::error!("smoltcp stack stream exited");
            });

            let interface_config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
            let net = Net::new(
                dev,
                NetConfig::new(
                    interface_config,
                    format!("{}/24", self.get_local_ip().unwrap())
                        .parse()
                        .unwrap(),
                    vec![format!("{}", self.get_local_ip().unwrap()).parse().unwrap()],
                    Some(BufferSize {
                        tcp_rx_size: 1024 * 16,
                        tcp_tx_size: 1024 * 16,
                        ..Default::default()
                    }),
                ),
            );
            net.set_any_ip(true);
            self.smoltcp_net.lock().await.replace(net);
            let tcp = SmolTcpListener::new().await;
            self.smoltcp_listener_tx
                .lock()
                .unwrap()
                .replace(tcp.stream_tx());

            self.enable_smoltcp
                .store(true, std::sync::atomic::Ordering::Relaxed);

            return Ok(ProxyTcpListener::SmolTcpListener(tcp));
        }

        {
            // use kernel network stack
            let listen_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
            let net_ns = self.global_ctx.net_ns.clone();
            let tcp_listener = net_ns
                .run_async(|| async { TcpListener::bind(&listen_addr).await })
                .await?;
            self.local_port.store(
                tcp_listener.local_addr()?.port(),
                std::sync::atomic::Ordering::Relaxed,
            );

            self.enable_smoltcp
                .store(false, std::sync::atomic::Ordering::Relaxed);

            Ok(ProxyTcpListener::KernelTcpListener(tcp_listener))
        }
    }

    fn accept_connection_in(
        flow_map: &FlowSockMap,
        translated_src_map: &TranslatedSrcSockMap,
        conn_map: &ConnSockMap,
        socket_addr: SocketAddr,
    ) -> Option<ArcNatDstEntry> {
        let entry = translated_src_map.get(&socket_addr)?.clone();
        if entry
            .state
            .compare_exchange(
                NatDstEntryState::SynReceived,
                NatDstEntryState::ConnectingDst,
            )
            .is_err()
        {
            if entry.state.load() == NatDstEntryState::Closed {
                Self::remove_indices(flow_map, translated_src_map, &entry);
            }
            return None;
        }

        let old_nat_val = conn_map.insert(entry.id, entry.clone());
        assert!(old_nat_val.is_none());
        Some(entry)
    }

    async fn run_listener(&self) -> Result<()> {
        // bind on both v4 & v6
        let mut tcp_listener = self.get_proxy_listener().await?;

        let global_ctx = self.global_ctx.clone();
        let tasks = Arc::downgrade(&self.tasks);
        let flow_map = self.flow_map.clone();
        let conn_map = self.conn_map.clone();
        let translated_src_map = self.translated_src_map.clone();
        let connector = self.connector.clone();
        let accept_task = async move {
            let conn_map = conn_map.clone();
            loop {
                let accept_ret = tcp_listener.accept().await;
                let Ok((tcp_stream, mut socket_addr)) = accept_ret else {
                    tracing::error!("nat tcp listener accept failed: {:?}", accept_ret.err());
                    continue;
                };

                let my_ip_inet = global_ctx.get_ipv4();
                let my_ip = my_ip_inet
                    .as_ref()
                    .map(Ipv4Inet::address)
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);

                if my_ip_inet.is_some()
                    && socket_addr.ip() == Self::get_fake_local_ipv4(&my_ip_inet.unwrap())
                {
                    socket_addr.set_ip(IpAddr::V4(my_ip));
                }

                let Some(entry_clone) = Self::accept_connection_in(
                    &flow_map,
                    &translated_src_map,
                    &conn_map,
                    socket_addr,
                ) else {
                    tracing::error!(
                        ?my_ip,
                        ?socket_addr,
                        "tcp connection from unknown or closed source, ignore it"
                    );
                    continue;
                };
                tracing::info!(
                    ?socket_addr,
                    src = ?entry_clone.src(),
                    "tcp connection accepted for proxy, nat dst: {:?}",
                    entry_clone.real_dst
                );

                let Some(tasks) = tasks.upgrade() else {
                    tracing::error!("tcp proxy tasks is dropped, exit accept loop");
                    break;
                };

                tasks.lock().unwrap().spawn(Self::connect_to_nat_dst(
                    connector.clone(),
                    global_ctx.clone(),
                    tcp_stream,
                    flow_map.clone(),
                    conn_map.clone(),
                    translated_src_map.clone(),
                    entry_clone,
                ));
            }
        };
        self.tasks
            .lock()
            .unwrap()
            .spawn(accept_task.instrument(tracing::info_span!("tcp_proxy_listener")));

        Ok(())
    }

    fn remove_indices(
        flow_map: &FlowSockMap,
        translated_src_map: &TranslatedSrcSockMap,
        nat_entry: &NatDstEntry,
    ) {
        flow_map.remove_if(&nat_entry.flow, |_, current| current.id == nat_entry.id);
        translated_src_map.remove_if(&nat_entry.translated_src, |_, current| {
            current.id == nat_entry.id
        });
    }

    fn remove_entry_from_all_conn_map(
        flow_map: FlowSockMap,
        conn_map: ConnSockMap,
        translated_src_map: TranslatedSrcSockMap,
        nat_entry: ArcNatDstEntry,
    ) {
        let Some((_, entry)) = conn_map.remove(&nat_entry.id) else {
            return;
        };
        Self::remove_indices(&flow_map, &translated_src_map, &entry);
        if conn_map.capacity() - conn_map.len() > 16 {
            conn_map.shrink_to_fit();
        }
        if flow_map.capacity() - flow_map.len() > 16 {
            flow_map.shrink_to_fit();
        }
        if translated_src_map.capacity() - translated_src_map.len() > 16 {
            translated_src_map.shrink_to_fit();
        }
    }

    async fn connect_to_nat_dst(
        connector: C,
        global_ctx: ArcGlobalCtx,
        src_tcp_stream: ProxyTcpStream,
        flow_map: FlowSockMap,
        conn_map: ConnSockMap,
        translated_src_map: TranslatedSrcSockMap,
        nat_entry: ArcNatDstEntry,
    ) {
        if let Err(e) = src_tcp_stream.set_nodelay(true) {
            tracing::warn!("set_nodelay failed, ignore it: {:?}", e);
        }

        if global_ctx.should_deny_proxy(&nat_entry.real_dst, false) {
            tracing::error!(
                ?nat_entry,
                "nat dst port {} is in running listeners, ignore it",
                nat_entry.real_dst.port()
            );
            nat_entry.state.store(NatDstEntryState::Closed);
            Self::remove_entry_from_all_conn_map(
                flow_map,
                conn_map,
                translated_src_map,
                nat_entry,
            );
            return;
        }

        let nat_dst = if global_ctx.is_ip_local_virtual_ip(&nat_entry.real_dst.ip()) {
            format!("127.0.0.1:{}", nat_entry.real_dst.port())
                .parse()
                .unwrap()
        } else {
            nat_entry.real_dst
        };

        global_ctx
            .stats_manager()
            .get_counter(
                MetricName::TcpProxyConnect,
                LabelSet::new()
                    .with_label_type(LabelType::Protocol(
                        connector.transport_type().as_str_name().to_string(),
                    ))
                    .with_label_type(LabelType::DstIp(nat_dst.ip().to_string()))
                    .with_label_type(LabelType::MappedDstIp(
                        nat_entry.mapped_dst().ip().to_string(),
                    )),
            )
            .inc();

        let _guard = global_ctx.net_ns.guard();
        let Ok(dst_tcp_stream) = connector.connect(nat_entry.src(), nat_dst).await else {
            tracing::error!("connect to dst failed: {:?}", nat_entry);
            nat_entry.state.store(NatDstEntryState::Closed);
            Self::remove_entry_from_all_conn_map(
                flow_map,
                conn_map,
                translated_src_map,
                nat_entry,
            );
            return;
        };
        drop(_guard);

        tracing::info!(?nat_entry, ?nat_dst, "tcp connection to dst established");

        assert_eq!(nat_entry.state.load(), NatDstEntryState::ConnectingDst);
        nat_entry.state.store(NatDstEntryState::Connected);

        Self::handle_nat_connection(
            src_tcp_stream,
            dst_tcp_stream,
            flow_map,
            conn_map,
            translated_src_map,
            nat_entry,
        )
        .await;
    }

    async fn handle_nat_connection(
        mut src_tcp_stream: ProxyTcpStream,
        mut dst_tcp_stream: C::DstStream,
        flow_map: FlowSockMap,
        conn_map: ConnSockMap,
        translated_src_map: TranslatedSrcSockMap,
        nat_entry: ArcNatDstEntry,
    ) {
        let nat_entry_clone = nat_entry.clone();
        nat_entry.tasks.lock().await.spawn(async move {
            let ret = src_tcp_stream.copy_bidirectional(&mut dst_tcp_stream).await;
            tracing::info!(nat_entry = ?nat_entry_clone, ret = ?ret, "nat tcp connection closed");

            nat_entry_clone.state.store(NatDstEntryState::ClosingSrc);
            let ret = timeout(Duration::from_secs(10), src_tcp_stream.shutdown()).await;
            tracing::info!(nat_entry = ?nat_entry_clone, ret = ?ret, "src tcp stream shutdown");

            nat_entry_clone.state.store(NatDstEntryState::ClosingDst);
            let ret = timeout(Duration::from_secs(10), dst_tcp_stream.shutdown()).await;
            tracing::info!(nat_entry = ?nat_entry_clone, ret = ?ret, "dst tcp stream shutdown");

            drop(src_tcp_stream);
            drop(dst_tcp_stream);

            nat_entry_clone.state.store(NatDstEntryState::Closed);
            // sleep later so the fin packet can be processed
            tokio::time::sleep(Duration::from_secs(10)).await;

            Self::remove_entry_from_all_conn_map(
                flow_map,
                conn_map,
                translated_src_map,
                nat_entry_clone,
            );
        });
    }

    pub fn get_local_port(&self) -> u16 {
        self.local_port.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn get_my_peer_id(&self) -> u32 {
        self.peer_manager
            .upgrade()
            .map(|pm| pm.my_peer_id())
            .unwrap_or_default()
    }

    pub fn get_local_ip(&self) -> Option<Ipv4Addr> {
        self.get_local_inet().map(|inet| inet.address())
    }

    pub fn get_local_inet(&self) -> Option<Ipv4Inet> {
        if self.is_smoltcp_enabled() {
            Some(Ipv4Inet::new(Ipv4Addr::new(192, 88, 99, 254), 24).unwrap())
        } else {
            self.global_ctx.get_ipv4().as_ref().cloned()
        }
    }

    pub fn get_global_ctx(&self) -> &ArcGlobalCtx {
        &self.global_ctx
    }

    pub fn is_smoltcp_enabled(&self) -> bool {
        self.enable_smoltcp
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn get_fake_local_ipv4(local_ip: &Ipv4Inet) -> Ipv4Addr {
        local_ip.first_address()
    }

    fn allocate_entry(
        &self,
        flow: TcpNatFlowKey,
        real_dst: SocketAddr,
    ) -> Option<ArcNatDstEntry> {
        let local_port = self.get_local_port();
        for _ in 0..u16::MAX {
            let translated_port = self
                .next_translated_port
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |port| {
                    Some(if port == u16::MAX { 1 } else { port + 1 })
                })
                .expect("translated port counter update cannot fail");
            if translated_port == local_port {
                continue;
            }
            let translated_src = SocketAddr::new(flow.src.ip(), translated_port);
            let Entry::Vacant(slot) = self.translated_src_map.entry(translated_src) else {
                continue;
            };
            let entry = Arc::new(NatDstEntry::new(flow, translated_src, real_dst));
            slot.insert(entry.clone());
            return Some(entry);
        }
        None
    }

    fn entry_for_syn(
        &self,
        flow: TcpNatFlowKey,
        real_dst: SocketAddr,
    ) -> Option<(ArcNatDstEntry, bool)> {
        match self.flow_map.entry(flow) {
            Entry::Occupied(mut slot) => {
                let entry = slot.get();
                if !matches!(
                    entry.state.load(),
                    NatDstEntryState::ClosingSrc
                        | NatDstEntryState::ClosingDst
                        | NatDstEntryState::Closed
                ) {
                    return Some((entry.clone(), false));
                }
                let entry = self.allocate_entry(flow, real_dst)?;
                slot.insert(entry.clone());
                Some((entry, true))
            }
            Entry::Vacant(slot) => {
                let entry = self.allocate_entry(flow, real_dst)?;
                slot.insert(entry.clone());
                Some((entry, true))
            }
        }
    }

    async fn try_handle_peer_packet(&self, packet: &mut ZCPacket) -> TcpProxyPacketAction {
        if !self
            .connector
            .check_packet_from_peer_fast(&self.cidr_set, &self.global_ctx)
        {
            return TcpProxyPacketAction::Pass;
        }

        let Some(ipv4_inet) = self.get_local_inet() else {
            return TcpProxyPacketAction::Pass;
        };
        let ipv4_addr = ipv4_inet.address();
        {
            let hdr = packet.peer_manager_header().unwrap();
            if (hdr.packet_type != PacketType::Data as u8
                && hdr.packet_type != PacketType::DataWithKcpSrcModified as u8
                && hdr.packet_type != PacketType::DataWithQuicSrcModified as u8)
                || hdr.is_no_proxy()
            {
                return TcpProxyPacketAction::Pass;
            };
        }

        let origin_ip = {
            let payload_bytes = packet.mut_payload();
            let Some(ipv4) = Ipv4Packet::new(payload_bytes) else {
                return TcpProxyPacketAction::Pass;
            };
            if ipv4.get_version() != 4
                || ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
            {
                return TcpProxyPacketAction::Pass;
            }

            ipv4.get_destination()
        };
        let mut real_dst_ip = origin_ip;
        let hdr = packet.mut_peer_manager_header().unwrap();

        if !self.connector.check_packet_from_peer(
            &self.cidr_set,
            &self.global_ctx,
            hdr,
            &origin_ip,
            &mut real_dst_ip,
        ) {
            return TcpProxyPacketAction::Pass;
        }

        // restore to data packet
        hdr.packet_type = PacketType::Data as u8;

        tracing::trace!(ipv4 = ?origin_ip, cidr_set = ?self.cidr_set, "proxy tcp packet received");

        let payload_bytes = packet.mut_payload();
        let ip_packet = Ipv4Packet::new(payload_bytes).unwrap();
        let tcp_packet = TcpPacket::new(ip_packet.payload()).unwrap();

        let source_ip = ip_packet.get_source();
        let source_port = tcp_packet.get_source();
        let dest_ip = ip_packet.get_destination();
        let dest_port = tcp_packet.get_destination();
        let flow = TcpNatFlowKey {
            src: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
            mapped_dst: SocketAddr::V4(SocketAddrV4::new(dest_ip, dest_port)),
        };

        let is_tcp_syn = tcp_packet.get_flags() & pnet::packet::tcp::TcpFlags::SYN != 0;
        let is_tcp_ack = tcp_packet.get_flags() & pnet::packet::tcp::TcpFlags::ACK != 0;
        let (entry, new_syn) = if is_tcp_syn && !is_tcp_ack {
            let real_dst = SocketAddr::V4(SocketAddrV4::new(real_dst_ip, dest_port));
            let Some(entry) = self.entry_for_syn(flow, real_dst) else {
                tracing::error!(?flow, "tcp proxy translated source ports exhausted");
                return TcpProxyPacketAction::Drop;
            };
            entry
        } else {
            let Some(entry) = self.flow_map.get(&flow) else {
                // if not in flow map, may forwarding n2n packet
                return TcpProxyPacketAction::Pass;
            };
            (entry.clone(), false)
        };

        if new_syn {
            tracing::info!(
                src = ?entry.src(),
                translated_src = ?entry.translated_src,
                real_dst = ?entry.real_dst,
                mapped_dst = ?entry.mapped_dst(),
                "tcp syn received"
            );

            // if smoltcp is enabled, add the listener to the net
            #[cfg(feature = "smoltcp")]
            if self.is_smoltcp_enabled() {
                let smoltcp_listener_tx = self.smoltcp_listener_tx.lock().unwrap().clone().unwrap();
                SmolTcpListener::add_listener(
                    smoltcp_listener_tx,
                    self.smoltcp_net.clone(),
                    self.tasks.clone(),
                    self.get_local_port(),
                )
                .await;
                tracing::info!("smol tcp listener added for src: {:?}", entry.src());
            }
        }

        let mut ip_packet = MutableIpv4Packet::new(payload_bytes).unwrap();
        if !self.is_smoltcp_enabled() && source_ip == ipv4_addr {
            // modify the source so the response packet can be handled by tun device
            ip_packet.set_source(Self::get_fake_local_ipv4(&ipv4_inet));
        }
        ip_packet.set_destination(ipv4_addr);
        let source = ip_packet.get_source();

        let mut tcp_packet = MutableTcpPacket::new(ip_packet.payload_mut()).unwrap();
        tcp_packet.set_source(entry.translated_src.port());
        tcp_packet.set_destination(self.get_local_port());

        Self::update_tcp_packet_checksum(&mut tcp_packet, &source, &ipv4_addr);
        drop(tcp_packet);
        Self::update_ip_packet_checksum(&mut ip_packet);

        tracing::trace!(?source, ?ipv4_addr, ?packet, "tcp packet after modified");

        TcpProxyPacketAction::Handled { new_syn }
    }

    pub fn is_tcp_proxy_flow(&self, src: SocketAddr, mapped_dst: SocketAddr) -> bool {
        self.flow_map
            .contains_key(&TcpNatFlowKey { src, mapped_dst })
    }

    pub fn list_proxy_entries(&self) -> Vec<TcpProxyEntry> {
        let mut entries: Vec<TcpProxyEntry> = Vec::new();
        let transport_type = self.connector.transport_type();
        for entry in self.flow_map.iter() {
            if entry.value().state.load() == NatDstEntryState::SynReceived {
                entries.push(entry.value().as_ref().parse_as_pb(transport_type));
            }
        }
        for entry in self.conn_map.iter() {
            entries.push(entry.value().as_ref().parse_as_pb(transport_type));
        }
        entries
    }

    pub fn get_transport_type(&self) -> TcpProxyEntryTransportType {
        self.connector.transport_type()
    }

    #[cfg(test)]
    fn clear(&self) {
        for entry in self.flow_map.iter() {
            entry.state.store(NatDstEntryState::Closed);
        }
        for entry in self.conn_map.iter() {
            entry.state.store(NatDstEntryState::Closed);
        }
        self.flow_map.clear();
        self.translated_src_map.clear();
        self.conn_map.clear();
    }
}

#[derive(Clone)]
pub struct TcpProxyRpcService<C: NatDstConnector> {
    tcp_proxy: Weak<TcpProxy<C>>,
}

#[async_trait::async_trait]
impl<C: NatDstConnector> TcpProxyRpc for TcpProxyRpcService<C> {
    type Controller = BaseController;
    async fn list_tcp_proxy_entry(
        &self,
        _: BaseController,
        _request: ListTcpProxyEntryRequest, // Accept request of type HelloRequest
    ) -> std::result::Result<ListTcpProxyEntryResponse, rpc_types::error::Error> {
        let mut reply = ListTcpProxyEntryResponse::default();
        if let Some(tcp_proxy) = self.tcp_proxy.upgrade() {
            reply.entries = tcp_proxy.list_proxy_entries();
        }
        Ok(reply)
    }
}

impl<C: NatDstConnector> TcpProxyRpcService<C> {
    pub fn new(tcp_proxy: Arc<TcpProxy<C>>) -> Self {
        Self {
            tcp_proxy: Arc::downgrade(&tcp_proxy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::global_ctx::tests::get_mock_global_ctx;
    use crate::peers::peer_manager::{RouteAlgoType, create_packet_recv_chan};
    use pnet::packet::tcp::TcpFlags;
    use tokio::io::AsyncReadExt;

    async fn tcp_proxy() -> Arc<TcpProxy<NatDstTcpConnector>> {
        let global_ctx = get_mock_global_ctx();
        global_ctx.set_ipv4(Some("10.144.144.204/24".parse().unwrap()));
        global_ctx
            .config
            .add_proxy_cidr(
                "127.0.0.0/24".parse().unwrap(),
                Some("10.10.10.0/24".parse().unwrap()),
            )
            .unwrap();
        let (tx, _rx) = create_packet_recv_chan();
        let peer_mgr = Arc::new(PeerManager::new(
            RouteAlgoType::None,
            global_ctx.clone(),
            tx,
        ));
        let proxy = TcpProxy::new(peer_mgr, NatDstTcpConnector);
        proxy.local_port.store(8899, Ordering::Relaxed);
        crate::tunnel::common::tests::wait_for_condition(
            || async { !proxy.cidr_set.is_empty() },
            Duration::from_secs(1),
        )
        .await;
        proxy
    }

    fn build_tcp_packet(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        syn: bool,
        ack: bool,
    ) -> ZCPacket {
        let mut buf = vec![0u8; 40];
        {
            let mut ipv4 = MutableIpv4Packet::new(&mut buf[..]).unwrap();
            ipv4.set_version(4);
            ipv4.set_header_length(5);
            ipv4.set_total_length(40);
            ipv4.set_ttl(64);
            ipv4.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
            ipv4.set_source(*src.ip());
            ipv4.set_destination(*dst.ip());
            {
                let mut tcp = MutableTcpPacket::new(ipv4.payload_mut()).unwrap();
                tcp.set_source(src.port());
                tcp.set_destination(dst.port());
                tcp.set_data_offset(5);
                let mut flags = 0;
                if syn {
                    flags |= TcpFlags::SYN;
                }
                if ack {
                    flags |= TcpFlags::ACK;
                }
                tcp.set_flags(flags);
                tcp.set_window(65535);
                let csum = ipv4_checksum(&tcp.to_immutable(), src.ip(), dst.ip());
                tcp.set_checksum(csum);
            }
            let ip_csum = pnet::packet::ipv4::checksum(&ipv4.to_immutable());
            ipv4.set_checksum(ip_csum);
        }
        let mut zc = ZCPacket::new_with_payload(&buf);
        zc.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        zc
    }

    fn packet_src(packet: &ZCPacket) -> SocketAddrV4 {
        let ipv4 = Ipv4Packet::new(packet.payload()).unwrap();
        let tcp = TcpPacket::new(ipv4.payload()).unwrap();
        SocketAddrV4::new(ipv4.get_source(), tcp.get_source())
    }

    #[tokio::test]
    async fn peer_syn_creates_entry_and_rewrites_to_local_stack() {
        let proxy = tcp_proxy().await;
        let src = "10.144.144.206:50000".parse().unwrap();
        let mapped_dst = "10.10.10.42:80".parse().unwrap();
        let mut request = build_tcp_packet(src, mapped_dst, true, false);

        assert_eq!(
            proxy.try_handle_peer_packet(&mut request).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        let translated_src = packet_src(&request);
        assert_ne!(translated_src.port(), src.port());

        let ipv4 = Ipv4Packet::new(request.payload()).unwrap();
        assert_eq!(
            ipv4.get_destination(),
            "10.144.144.204".parse::<Ipv4Addr>().unwrap()
        );
        let tcp = TcpPacket::new(ipv4.payload()).unwrap();
        assert_eq!(tcp.get_destination(), 8899);

        let entry = TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            SocketAddr::V4(translated_src),
        )
        .unwrap();
        assert_eq!(entry.state.load(), NatDstEntryState::ConnectingDst);

        let local = "10.144.144.204:8899".parse().unwrap();
        let mut response = build_tcp_packet(local, translated_src, false, true);
        assert!(proxy.try_process_packet_from_nic(&mut response).await);

        assert!(response.peer_manager_header().unwrap().is_no_proxy());
        let ipv4 = Ipv4Packet::new(response.payload()).unwrap();
        assert_eq!(ipv4.get_source(), *mapped_dst.ip());
        assert_eq!(ipv4.get_destination(), *src.ip());
        let tcp = TcpPacket::new(ipv4.payload()).unwrap();
        assert_eq!(tcp.get_source(), mapped_dst.port());
        assert_eq!(tcp.get_destination(), src.port());

        TcpProxy::<NatDstTcpConnector>::remove_entry_from_all_conn_map(
            proxy.flow_map.clone(),
            proxy.conn_map.clone(),
            proxy.translated_src_map.clone(),
            entry,
        );
        assert!(!proxy.is_tcp_proxy_flow(SocketAddr::V4(src), SocketAddr::V4(mapped_dst)));
        assert!(
            proxy
                .translated_src_map
                .get(&SocketAddr::V4(translated_src))
                .is_none()
        );
    }

    #[tokio::test]
    async fn same_source_port_to_mapped_and_real_destinations_stay_distinct() {
        let proxy = tcp_proxy().await;
        let mut flags = proxy.global_ctx.get_flags();
        flags.enable_exit_node = true;
        proxy.global_ctx.set_flags(flags);

        let src = "10.144.144.206:50000".parse().unwrap();
        let mapped_dst = "10.10.10.42:80".parse().unwrap();
        let real_dst = "127.0.0.42:80".parse().unwrap();

        let mut mapped_request = build_tcp_packet(src, mapped_dst, true, false);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut mapped_request).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        let mapped_translated_src = packet_src(&mapped_request);
        TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            SocketAddr::V4(mapped_translated_src),
        )
        .unwrap();

        let mut real_request = build_tcp_packet(src, real_dst, true, false);
        real_request
            .mut_peer_manager_header()
            .unwrap()
            .set_exit_node(true);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut real_request).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        let real_translated_src = packet_src(&real_request);
        TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            SocketAddr::V4(real_translated_src),
        )
        .unwrap();

        assert_ne!(mapped_translated_src, real_translated_src);

        let local = "10.144.144.204:8899".parse().unwrap();
        for (translated_src, expected_source) in [
            (mapped_translated_src, mapped_dst),
            (real_translated_src, real_dst),
        ] {
            let mut response = build_tcp_packet(local, translated_src, false, true);
            assert!(proxy.try_process_packet_from_nic(&mut response).await);

            let ipv4 = Ipv4Packet::new(response.payload()).unwrap();
            assert_eq!(ipv4.get_source(), *expected_source.ip());
            assert_eq!(ipv4.get_destination(), *src.ip());
            let tcp = TcpPacket::new(ipv4.payload()).unwrap();
            assert_eq!(tcp.get_source(), expected_source.port());
            assert_eq!(tcp.get_destination(), src.port());
        }
    }

    #[tokio::test]
    async fn clear_discards_accepted_entries_before_restart() {
        let proxy = tcp_proxy().await;
        let src = "10.144.144.206:50000".parse().unwrap();
        let mapped_dst = "10.10.10.42:80".parse().unwrap();
        let mut request = build_tcp_packet(src, mapped_dst, true, false);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut request).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        let old_entry = TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            SocketAddr::V4(packet_src(&request)),
        )
        .unwrap();

        proxy.clear();

        assert_eq!(old_entry.state.load(), NatDstEntryState::Closed);
        assert!(proxy.flow_map.is_empty());
        assert!(proxy.translated_src_map.is_empty());
        assert!(proxy.conn_map.is_empty());

        let mut retry = build_tcp_packet(src, mapped_dst, true, false);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut retry).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        let new_entry = TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            SocketAddr::V4(packet_src(&retry)),
        )
        .unwrap();
        assert_ne!(old_entry.id, new_entry.id);
    }

    #[tokio::test]
    async fn retransmitted_syn_keeps_the_pending_and_accepted_mapping() {
        let proxy = tcp_proxy().await;
        let src = "10.144.144.206:50000".parse().unwrap();
        let dst = "10.10.10.42:80".parse().unwrap();
        let mut first = build_tcp_packet(src, dst, true, false);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut first).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        let translated_src = SocketAddr::V4(packet_src(&first));

        for accepted in [false, true] {
            if accepted {
                TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                    &proxy.flow_map,
                    &proxy.translated_src_map,
                    &proxy.conn_map,
                    translated_src,
                )
                .unwrap();
                TcpProxy::<NatDstTcpConnector>::cleanup_expired_syn_in(
                    &proxy.flow_map,
                    &proxy.translated_src_map,
                    Duration::ZERO,
                );
            }
            let mut retry = build_tcp_packet(src, dst, true, false);
            assert_eq!(
                proxy.try_handle_peer_packet(&mut retry).await,
                TcpProxyPacketAction::Handled { new_syn: false }
            );
            assert_eq!(SocketAddr::V4(packet_src(&retry)), translated_src);
            assert_eq!(proxy.flow_map.len(), 1);
            assert_eq!(proxy.translated_src_map.len(), 1);
            assert_eq!(proxy.list_proxy_entries().len(), 1);
        }
        assert!(
            TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                &proxy.flow_map,
                &proxy.translated_src_map,
                &proxy.conn_map,
                translated_src,
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn removing_closing_connection_preserves_replacement_flow() {
        for state in [
            NatDstEntryState::ClosingSrc,
            NatDstEntryState::ClosingDst,
            NatDstEntryState::Closed,
        ] {
            let proxy = tcp_proxy().await;
            let flow = TcpNatFlowKey {
                src: "10.144.144.206:50000".parse().unwrap(),
                mapped_dst: "10.10.10.42:80".parse().unwrap(),
            };
            let real_dst = "127.0.0.42:80".parse().unwrap();
            let (old, _) = proxy.entry_for_syn(flow, real_dst).unwrap();
            TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                &proxy.flow_map,
                &proxy.translated_src_map,
                &proxy.conn_map,
                old.translated_src,
            )
            .unwrap();
            old.state.store(state);
            let (replacement, new_syn) = proxy.entry_for_syn(flow, real_dst).unwrap();
            assert!(new_syn);
            assert_ne!(old.translated_src, replacement.translated_src);
            assert_eq!(proxy.translated_src_map.len(), 2);

            TcpProxy::<NatDstTcpConnector>::remove_entry_from_all_conn_map(
                proxy.flow_map.clone(),
                proxy.conn_map.clone(),
                proxy.translated_src_map.clone(),
                old.clone(),
            );
            assert!(proxy.is_tcp_proxy_flow(flow.src, flow.mapped_dst));
            assert!(!proxy.translated_src_map.contains_key(&old.translated_src));
            assert_eq!(proxy.flow_map.get(&flow).unwrap().id, replacement.id);
            assert_eq!(
                TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                    &proxy.flow_map,
                    &proxy.translated_src_map,
                    &proxy.conn_map,
                    replacement.translated_src,
                )
                .unwrap()
                .id,
                replacement.id
            );

            let local = "10.144.144.204:8899".parse().unwrap();
            let SocketAddr::V4(translated_src) = replacement.translated_src else {
                unreachable!();
            };
            let mut response = build_tcp_packet(local, translated_src, false, true);
            assert!(proxy.try_process_packet_from_nic(&mut response).await);
            let ip = Ipv4Packet::new(response.payload()).unwrap();
            let tcp = TcpPacket::new(ip.payload()).unwrap();
            assert_eq!(SocketAddr::V4(packet_src(&response)), flow.mapped_dst);
            assert_eq!(tcp.get_destination(), flow.src.port());
            assert_eq!(ip.get_checksum(), pnet::packet::ipv4::checksum(&ip));
            assert_eq!(
                tcp.get_checksum(),
                ipv4_checksum(&tcp, &ip.get_source(), &ip.get_destination())
            );
        }
    }

    #[tokio::test]
    async fn expired_syn_releases_both_indices_without_removing_accepted_flow() {
        let proxy = tcp_proxy().await;
        let pending_flow = TcpNatFlowKey {
            src: "10.144.144.206:50000".parse().unwrap(),
            mapped_dst: "10.10.10.42:80".parse().unwrap(),
        };
        let accepted_flow = TcpNatFlowKey {
            mapped_dst: "10.10.10.43:80".parse().unwrap(),
            ..pending_flow
        };
        let real_dst = "127.0.0.42:80".parse().unwrap();
        let (pending, _) = proxy.entry_for_syn(pending_flow, real_dst).unwrap();
        let (accepted, _) = proxy.entry_for_syn(accepted_flow, real_dst).unwrap();
        TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            accepted.translated_src,
        )
        .unwrap();

        TcpProxy::<NatDstTcpConnector>::cleanup_expired_syn_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            Duration::ZERO,
        );

        assert_eq!(pending.state.load(), NatDstEntryState::Closed);
        assert!(
            TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                &proxy.flow_map,
                &proxy.translated_src_map,
                &proxy.conn_map,
                pending.translated_src,
            )
            .is_none()
        );
        assert!(!proxy.is_tcp_proxy_flow(pending_flow.src, pending_flow.mapped_dst));
        assert!(proxy.is_tcp_proxy_flow(accepted_flow.src, accepted_flow.mapped_dst));
        assert_eq!(proxy.translated_src_map.len(), 1);
        assert_eq!(proxy.conn_map.len(), 1);
        assert_eq!(accepted.state.load(), NatDstEntryState::ConnectingDst);
    }

    #[tokio::test]
    async fn translated_port_wrap_skips_live_ports_and_listener() {
        let proxy = tcp_proxy().await;
        let flow = TcpNatFlowKey {
            src: "10.144.144.206:50000".parse().unwrap(),
            mapped_dst: "10.10.10.42:80".parse().unwrap(),
        };
        let real_dst = "127.0.0.42:80".parse().unwrap();
        proxy
            .next_translated_port
            .store(u16::MAX, Ordering::Relaxed);
        let last = proxy.allocate_entry(flow, real_dst).unwrap();
        let first = proxy.allocate_entry(flow, real_dst).unwrap();
        assert_eq!(last.translated_src.port(), u16::MAX);
        assert_eq!(first.translated_src.port(), 1);

        proxy
            .next_translated_port
            .store(u16::MAX, Ordering::Relaxed);
        let next = proxy.allocate_entry(flow, real_dst).unwrap();
        assert_eq!(next.translated_src.port(), 2);
        assert_eq!(
            proxy
                .translated_src_map
                .get(&last.translated_src)
                .unwrap()
                .id,
            last.id
        );
        assert_eq!(
            proxy
                .translated_src_map
                .get(&first.translated_src)
                .unwrap()
                .id,
            first.id
        );

        proxy.next_translated_port.store(8899, Ordering::Relaxed);
        let after_listener = proxy.allocate_entry(flow, real_dst).unwrap();
        assert_eq!(after_listener.translated_src.port(), 8900);
    }

    #[tokio::test]
    async fn exhausted_translated_ports_are_isolated_and_reusable_after_cleanup() {
        let proxy = tcp_proxy().await;
        let src_ip = "10.144.144.206".parse().unwrap();
        let dst = "10.10.10.42:80".parse().unwrap();
        let real_dst = "127.0.0.42:80".parse().unwrap();
        for port in 1..u16::MAX {
            let flow = TcpNatFlowKey {
                src: SocketAddr::V4(SocketAddrV4::new(src_ip, port)),
                mapped_dst: SocketAddr::V4(dst),
            };
            assert!(proxy.entry_for_syn(flow, real_dst).is_some());
        }
        assert_eq!(proxy.translated_src_map.len(), usize::from(u16::MAX) - 1);
        let src = SocketAddrV4::new(src_ip, u16::MAX);
        let mut exhausted = build_tcp_packet(src, dst, true, false);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut exhausted).await,
            TcpProxyPacketAction::Drop
        );
        assert!(!proxy.is_tcp_proxy_flow(SocketAddr::V4(src), SocketAddr::V4(dst)));

        let other_flow = TcpNatFlowKey {
            src: "10.144.144.207:50000".parse().unwrap(),
            mapped_dst: SocketAddr::V4(dst),
        };
        assert!(proxy.entry_for_syn(other_flow, real_dst).is_some());

        let released_addr = SocketAddr::V4(SocketAddrV4::new(src_ip, 1));
        let released = TcpProxy::<NatDstTcpConnector>::accept_connection_in(
            &proxy.flow_map,
            &proxy.translated_src_map,
            &proxy.conn_map,
            released_addr,
        )
        .unwrap();
        released.state.store(NatDstEntryState::Closed);
        TcpProxy::<NatDstTcpConnector>::remove_entry_from_all_conn_map(
            proxy.flow_map.clone(),
            proxy.conn_map.clone(),
            proxy.translated_src_map.clone(),
            released,
        );
        let mut retry = build_tcp_packet(src, dst, true, false);
        assert_eq!(
            proxy.try_handle_peer_packet(&mut retry).await,
            TcpProxyPacketAction::Handled { new_syn: true }
        );
        assert_eq!(SocketAddr::V4(packet_src(&retry)), released_addr);
        assert!(
            TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                &proxy.flow_map,
                &proxy.translated_src_map,
                &proxy.conn_map,
                released_addr,
            )
            .is_some()
        );

        proxy.clear();
        assert!(proxy.flow_map.is_empty());
        assert!(proxy.translated_src_map.is_empty());
        assert!(proxy.conn_map.is_empty());
        assert!(proxy.entry_for_syn(other_flow, real_dst).is_some());
    }

    #[tokio::test]
    async fn concurrent_syns_share_one_mapping_and_only_one_accept() {
        let proxy = tcp_proxy().await;
        let barrier = std::sync::Barrier::new(8);
        let flow = TcpNatFlowKey {
            src: "10.144.144.206:50000".parse().unwrap(),
            mapped_dst: "10.10.10.42:80".parse().unwrap(),
        };
        let results = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        let (entry, new_syn) = proxy.entry_for_syn(flow, flow.mapped_dst).unwrap();
                        let accepted = TcpProxy::<NatDstTcpConnector>::accept_connection_in(
                            &proxy.flow_map,
                            &proxy.translated_src_map,
                            &proxy.conn_map,
                            entry.translated_src,
                        )
                        .is_some();
                        (entry.id, new_syn, accepted)
                    })
                })
                .collect();
            tasks
                .into_iter()
                .map(|task| task.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(results.iter().all(|result| result.0 == results[0].0));
        assert_eq!(results.iter().filter(|result| result.1).count(), 1);
        assert_eq!(results.iter().filter(|result| result.2).count(), 1);
        assert_eq!(proxy.flow_map.len(), 1);
        assert_eq!(proxy.translated_src_map.len(), 1);
        assert_eq!(proxy.conn_map.len(), 1);
    }

    async fn response_after_half_close(source_closes_first: bool, request_size: usize) {
        let (mut client, mut src) = tokio::io::duplex(64);
        let (mut dst, mut server) = tokio::io::duplex(64);
        let request = vec![0x35; request_size];
        let response = vec![0xa7; 64 * 1024];
        let relay = async {
            if source_closes_first {
                copy_bidirectional(&mut src, &mut dst).await
            } else {
                copy_bidirectional(&mut dst, &mut src).await
            }
            .unwrap();
        };
        let requester = async {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        let responder = async {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            server.write_all(&response).await.unwrap();
            server.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(relay, requester, responder);
        })
        .await
        .expect("half-closed relay did not finish");
    }

    #[tokio::test]
    async fn source_half_close_preserves_response() {
        for request_size in [0, 32 * 1024] {
            response_after_half_close(true, request_size).await;
        }
    }

    #[tokio::test]
    async fn destination_half_close_preserves_response() {
        for request_size in [0, 32 * 1024] {
            response_after_half_close(false, request_size).await;
        }
    }

    #[cfg(all(feature = "kcp", feature = "quic"))]
    #[test]
    fn smoltcp_listener_ports_are_unique_per_proxy_mode() {
        use crate::gateway::{kcp_proxy::NatDstKcpConnector, quic_proxy::NatDstQuicConnector};
        use std::collections::HashSet;

        let ports = HashSet::from([
            NatDstTcpConnector::smoltcp_listener_port(),
            NatDstKcpConnector::smoltcp_listener_port(),
            NatDstQuicConnector::smoltcp_listener_port(),
        ]);
        assert_eq!(ports.len(), 3);
    }
}
