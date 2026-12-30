//! Complete cooperative mesh client, independent of the executor and allocator.
//!
//! The application owns the node, TCP arena, link buffers, credentials, clock,
//! randomness and durable state. [`Network`] is the platform boundary: verified
//! TLS streams and one bound UDP socket. The same control/DERP/WireGuard actor
//! runs on Tokio or Embassy, using the core's transport-independent codecs.

use crate::{
    exec::{Clock, Either, Reactor, select},
    queue::Actions,
    tcp::{Packet, PacketQueue},
    tcp_async::{PacketIo, Tcp},
};
use core::{
    cell::{Cell, RefCell},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4},
};
use embassy_sync::{
    blocking_mutex::raw::NoopRawMutex, channel::Channel, signal::Signal, watch::Watch,
};
use embedded_io_async::{Read, Write};
use heapless::{Deque, Vec};
use tailfeather::control::authority::Authority;
use tailfeather::keys::{Identity, Rng};
use tailfeather::{ControlCommand, ControlEvent, DerpCommand, Node, NodeAction, PersistState};

mod control;
mod derp;
mod read_ahead;

pub type Error = &'static str;

/// Borrow independent directions after the TLS/protocol handshake. Relay reads
/// remain alive while outgoing packets and pongs progress, so adapters need not
/// make record reads cancellation-safe.
pub trait SplitStream: Read + Write {
    type Reader<'a>: Read
    where
        Self: 'a;
    type Writer<'a>: Write
    where
        Self: 'a;
    fn split(&mut self) -> (Self::Reader<'_>, Self::Writer<'_>);
}

#[cfg(feature = "tls")]
impl<S, C> SplitStream for embedded_tls::TlsConnection<'_, S, C>
where
    S: SplitStream,
    C: embedded_tls::TlsCipherSuite + 'static,
{
    type Reader<'a>
        = embedded_tls::TlsReader<'a, S::Reader<'a>, C>
    where
        Self: 'a;
    type Writer<'a>
        = embedded_tls::TlsWriter<'a, S::Writer<'a>, C>
    where
        Self: 'a;
    fn split(&mut self) -> (Self::Reader<'_>, Self::Writer<'_>) {
        self.split_with(|socket| socket.split())
    }
}

/// Local delivery of authenticated inner packets. Implement this for a
/// kernel TUN interface, or use [`Tcp`] for the shared userspace TCP stack.
/// The driver must be cancellation-safe and must not bypass [`PacketIo`]'s
/// authenticated ingress. Address removal also invalidates local connections.
///
/// Devices are IPv4 unless they opt in to IPv6: one that does is told the
/// node's IPv6 address and receives authenticated inner IPv6 packets too.
#[allow(async_fn_in_trait)]
pub trait Device {
    /// Last selected WireGuard data-egress action, before UDP submission or
    /// DERP queueing. This is routing observation, never a delivery receipt.
    /// Discovery, handshake probes and empty keepalives are excluded.
    fn selected_data_egress(&self, _peer: Ipv4Addr, _direct: bool, _now_ms: u64) {}
    /// Invalidate observations on every completed map update, including key
    /// replacement at the same local and peer IPv4 addresses.
    fn clear_data_egress(&self) {}
    fn set_address(&self, address: Option<Ipv4Addr>, now_ms: u64, seed: u64) -> Result<(), Error>;
    /// Whether this device takes IPv6 packets.
    fn accepts_ipv6(&self) -> bool {
        false
    }
    /// The node's IPv6 address changed. Only called when [`Device::accepts_ipv6`],
    /// and only while the node also has an IPv4 address.
    fn set_ipv6_address(&self, _address: Option<Ipv6Addr>) -> Result<(), Error> {
        Ok(())
    }
    fn visit_remote_addresses(&self, _visit: impl FnMut(IpAddr)) {}
    async fn run<C: Clock, I: PacketIo<Error = Error>>(
        &self,
        reactor: &Reactor<C>,
        io: &I,
    ) -> Result<(), Error>;
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> Device for Tcp<'_, N, Q, B> {
    fn selected_data_egress(&self, peer: Ipv4Addr, direct: bool, _now_ms: u64) {
        self.set_peer_relayed(peer, !direct);
    }
    fn clear_data_egress(&self) {
        self.clear_relayed_peers();
    }
    fn set_address(&self, address: Option<Ipv4Addr>, now_ms: u64, seed: u64) -> Result<(), Error> {
        if let Some(address) = address {
            Tcp::set_address(self, address, now_ms, seed);
        } else {
            self.clear_address();
        }
        Ok(())
    }
    #[cfg(feature = "ipv6")]
    fn accepts_ipv6(&self) -> bool {
        true
    }
    #[cfg(feature = "ipv6")]
    fn set_ipv6_address(&self, address: Option<Ipv6Addr>) -> Result<(), Error> {
        Tcp::set_ipv6_address(self, address);
        Ok(())
    }
    fn visit_remote_addresses(&self, visit: impl FnMut(IpAddr)) {
        self.remote_addresses().into_iter().for_each(visit);
    }
    async fn run<C: Clock, I: PacketIo<Error = Error>>(
        &self,
        reactor: &Reactor<C>,
        io: &I,
    ) -> Result<(), Error> {
        match Tcp::run(self, reactor, io).await {
            Ok(never) => match never {},
            Err(error) => Err(error),
        }
    }
}

/// Each returned RNG must draw fresh cryptographically secure randomness.
/// TCP/TLS must authenticate the requested DNS name against `ca` or trusted
/// public roots; an empty private CA must never disable certificate validation.
pub trait Network: Clock {
    type Stream<'a>: SplitStream
    where
        Self: 'a;
    type Rng: Rng
        + tailfeather::tunnel::Rng
        + tailfeather::disco::packet::Rng
        + tailfeather::derp::client::Rng;
    fn rng(&self) -> Self::Rng;
    fn unix_millis(&self) -> Result<u64, Error>;
    fn local_endpoint(&self) -> Result<SocketAddrV4, Error>;
    fn interface_address(&self) -> Option<Ipv4Addr>;
    /// Visit usable local interfaces independently of the route to control.
    /// Adapters should omit down and point-to-point interfaces. Existing
    /// single-interface adapters retain their coordinator-facing fallback.
    fn visit_local_addresses(&self, mut visit: impl FnMut(Ipv4Addr)) {
        if let Some(address) = self.interface_address() {
            visit(address);
        }
    }
    fn validate_ca(&self, ca: &[u8]) -> Result<(), Error>;
    async fn resolve(&self, host: &str) -> Result<Vec<Ipv4Addr, 16>, Error>;
    async fn connect<'a>(
        &'a self,
        host: &str,
        port: u16,
        tls_name: &str,
        ca: &[u8],
        buffers: &'a mut LinkBuffers,
    ) -> Result<Self::Stream<'a>, Error>;
    async fn receive(&self, packet: &mut [u8]) -> Result<(usize, SocketAddrV4), Error>;
    async fn send(&self, packet: &[u8], to: SocketAddrV4) -> Result<(), Error>;
    /// Backend hook for bounded userspace TX bursts, preserving backpressure.
    async fn send_batch<'p>(
        &self,
        packets: impl Iterator<Item = (&'p [u8], SocketAddrV4)>,
    ) -> Result<(), Error> {
        for (packet, to) in packets {
            self.send(packet, to).await?;
        }
        Ok(())
    }
}

/// Implement atomic, durable replacement and exclusive ownership of identity.
/// A successful return must survive reset before network activity proceeds.
pub trait State {
    fn load(&self, output: &mut [u8]) -> Result<Option<usize>, Error>;
    fn save(&self, bytes: &[u8]) -> Result<(), Error>;
    fn load_timestamp(&self, output: &mut [u8; 12]) -> Result<bool, Error>;
    fn save_timestamp(&self, bytes: &[u8; 12]) -> Result<(), Error>;
}

pub struct Config<'a> {
    pub control_url: &'a str,
    pub hostname: &'a str,
    pub auth_key: &'a str,
    pub control_ca_der: &'a [u8],
    pub relay_only: bool,
    pub ephemeral: bool,
    pub os: &'a str,
    /// Advertise a peer API (`peerapi4`) on this tailnet TCP port, for
    /// Taildrop. The runtime only advertises it; the caller listens on the
    /// port through its TCP stack and serves it, for example with
    /// `tailfeather-gateway`'s `taildrop` feature.
    pub peer_api_port: Option<u16>,
    /// Advertise the same port as the IPv6 peer API (`peerapi6`) too. Set it
    /// only when the TCP stack takes IPv6 (the `ipv6` feature, or a
    /// [`Device`] that accepts it), since peers may then dial the node's
    /// IPv6 address.
    pub peer_api_ipv6: bool,
}

/// Full-size TLS records plus the TLS 1.3 record overhead.
const TLS_READ_BUFFER: usize = 16 * 1024 + 512;
/// Writes are fragmented, so control and DERP do not need a second 16 KiB buffer.
const TLS_WRITE_BUFFER: usize = 2 * 1024;
#[cfg(feature = "tls")]
const _: () = {
    assert!(TLS_READ_BUFFER == tailfeather::control::tls::TLS_READ_BUFFER);
    assert!(TLS_WRITE_BUFFER == tailfeather::control::tls::TLS_WRITE_BUFFER);
};

/// Caller-owned transport and TLS buffers for one control or DERP connection.
pub struct LinkBuffers {
    #[cfg(feature = "tls")]
    pub rsa: tailfeather::control::tls::RsaWorkspace,
    pub tcp_rx: [u8; 4096],
    pub tcp_tx: [u8; 4096],
    pub tls_rx: [u8; TLS_READ_BUFFER],
    pub tls_tx: [u8; TLS_WRITE_BUFFER],
}
impl LinkBuffers {
    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "tls")]
            rsa: tailfeather::control::tls::RsaWorkspace::new(),
            tcp_rx: [0; 4096],
            tcp_tx: [0; 4096],
            tls_rx: [0; TLS_READ_BUFFER],
            tls_tx: [0; TLS_WRITE_BUFFER],
        }
    }
}
impl Default for LinkBuffers {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Buffers<const PEERS: usize> {
    pub control: LinkBuffers,
    pub relays: [LinkBuffers; 2],
    pub staging: tailfeather::netmap::Netmap<PEERS>,
    /// Private accumulation for one in-flight map document; kept beside the
    /// staging lease so neither becomes part of the control future.
    pub map_working: tailfeather::netmap::Netmap<PEERS>,
}
impl<const PEERS: usize> Buffers<PEERS> {
    pub fn new() -> Self {
        Self {
            control: LinkBuffers::new(),
            relays: [const { LinkBuffers::new() }; 2],
            staging: tailfeather::netmap::Netmap::new(),
            map_working: tailfeather::netmap::Netmap::new(),
        }
    }
}
impl<const PEERS: usize> Default for Buffers<PEERS> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Status {
    pub address: Option<Ipv4Addr>,
    pub error: Option<Error>,
}

struct Probe {
    transaction: [u8; 12],
    server: SocketAddrV4,
    received: Option<SocketAddrV4>,
}

pub struct Runtime<'a, P: Network, S: State, const PEERS: usize, const A: usize = 8> {
    config: Config<'a>,
    node: RefCell<&'a mut Node<PEERS>>,
    network: &'a P,
    state: &'a S,
    actions: RefCell<Actions<A>>,
    ready: Signal<NoopRawMutex, ()>,
    space: Watch<NoopRawMutex, u64, 4>,
    overflow: Cell<bool>,
    status: Watch<NoopRawMutex, Status, 16>,
    delivered: Channel<NoopRawMutex, Packet, A>,
    slots: [derp::Slot<A>; 2],
    candidates: RefCell<Vec<SocketAddrV4, 8>>,
    candidate_generation: Cell<u64>,
    probe: RefCell<Option<Probe>>,
    probed: Signal<NoopRawMutex, ()>,
    /// A direct peer fell back to DERP, so our public mapping may have
    /// moved: the control session should re-sweep STUN early.
    restun_requested: Cell<bool>,
    restun: Signal<NoopRawMutex, ()>,
    last_timestamp: Cell<[u8; 12]>,
    reserved_timestamp: Cell<[u8; 12]>,
    running: Cell<bool>,
}

/// Restore an authority-bound identity. Corrupt/mismatched state fails closed.
pub fn restore<P: Network, S: State, const PEERS: usize>(
    config: &Config<'_>,
    network: &P,
    state: &S,
) -> Result<Node<PEERS>, Error> {
    let authority = Authority::parse(config.control_url, false).map_err(|_| "HTTPS authority")?;
    let mut saved = zeroize::Zeroizing::new([0; PersistState::BLOB_LEN]);
    let result = match state.load(&mut saved[..])? {
        Some(len) => {
            let saved = saved.get(..len).ok_or("identity state length")?;
            let state = PersistState::from_bytes(saved).map_err(|_| "corrupt identity")?;
            Node::restore_for_authority(&state, authority.digest())
                .map_err(|_| "identity authority mismatch")
        }
        None => Ok(Node::factory_reset_for_authority(
            Identity::generate(&mut network.rng()),
            1,
            authority.digest(),
        )),
    };
    saved.fill(0);
    result
}

impl<'a, P: Network, S: State, const PEERS: usize, const A: usize> Runtime<'a, P, S, PEERS, A> {
    pub fn new(
        config: Config<'a>,
        node: &'a mut Node<PEERS>,
        network: &'a P,
        state: &'a S,
    ) -> Result<Self, Error> {
        if config.hostname.is_empty()
            || config.hostname.len() > 63
            || config.auth_key.len() > 1024
            || config.control_ca_der.len() > 4096
            || A == 0
        {
            return Err("invalid client configuration");
        }
        let authority =
            Authority::parse(config.control_url, false).map_err(|_| "HTTPS authority")?;
        if node.authority_hash() != authority.digest() {
            return Err("identity authority mismatch");
        }
        network.validate_ca(config.control_ca_der)?;
        network.unix_millis()?;
        node.set_control_endpoint(
            tailfeather::Endpoint::new(authority.host(), authority.port())
                .map_err(|_| "control endpoint")?,
        );
        node.set_initiate_on_demand(true);
        node.set_direct_paths(!config.relay_only);
        let mut floor = [0; 12];
        if state.load_timestamp(&mut floor)? {
            let seconds = u64::from_be_bytes(floor[..8].try_into().unwrap());
            let nanos = u32::from_be_bytes(floor[8..].try_into().unwrap());
            if !((1u64 << 62) + 10..=u64::MAX - 60).contains(&seconds) || nanos >= 1_000_000_000 {
                return Err("invalid timestamp state");
            }
        }
        let result = Self {
            config,
            node: RefCell::new(node),
            network,
            state,
            actions: RefCell::new(Actions::default()),
            ready: Signal::new(),
            space: Watch::new(),
            overflow: Cell::new(false),
            status: Watch::new(),
            delivered: Channel::new(),
            slots: [derp::Slot::new(), derp::Slot::new()],
            candidates: RefCell::new(Vec::new()),
            candidate_generation: Cell::new(0),
            probe: RefCell::new(None),
            probed: Signal::new(),
            restun_requested: Cell::new(false),
            restun: Signal::new(),
            last_timestamp: Cell::new(floor),
            reserved_timestamp: Cell::new(floor),
            running: Cell::new(false),
        };
        result.publish_status(Status::default());
        if let Some(address) = result
            .node
            .borrow()
            .netmap()
            .addresses
            .iter()
            .find_map(|cidr| match cidr.address {
                core::net::IpAddr::V4(address) => Some(address),
                _ => None,
            })
        {
            result.publish_status(Status {
                address: Some(address),
                error: None,
            });
        }
        result.space.sender().send(0);
        Ok(result)
    }

    fn publish_status(&self, status: Status) {
        self.status.sender().send(status);
        self.ready.signal(());
    }

    pub fn status(&self) -> Status {
        self.status.anon_receiver().try_get().unwrap_or_default()
    }

    /// Observe completed map updates, including peer changes at the same local
    /// address, and terminal shutdown. Each subscriber holds one bounded slot.
    pub fn subscribe_status(
        &self,
    ) -> Result<embassy_sync::watch::Receiver<'_, NoopRawMutex, Status, 16>, Error> {
        self.status.receiver().ok_or("status waiter capacity")
    }

    /// Read the last completely applied netmap, for decisions such as peer
    /// API authorization. The borrow lasts only for `read`, which must not
    /// re-enter the runtime.
    pub fn with_netmap<R>(&self, read: impl FnOnce(&tailfeather::netmap::Netmap<PEERS>) -> R) -> R {
        read(self.node.borrow().netmap())
    }

    /// Current peer IPv4 addresses from the last completely applied netmap.
    pub fn peer_addresses(&self) -> Vec<Ipv4Addr, PEERS> {
        self.node
            .borrow()
            .netmap()
            .peers
            .iter()
            .filter_map(|peer| peer.tailscale_ipv4())
            .collect()
    }

    /// This node's tailnet IPv6 address, once control has assigned one.
    pub fn ipv6_address(&self) -> Option<Ipv6Addr> {
        self.node
            .borrow()
            .netmap()
            .addresses
            .iter()
            .find_map(|cidr| match cidr.address {
                IpAddr::V6(address) => Some(address),
                IpAddr::V4(_) => None,
            })
    }

    pub async fn ready(&self) -> Result<Ipv4Addr, Error> {
        let mut receiver = self.status.receiver().ok_or("status waiter capacity")?;
        loop {
            let status = receiver.get().await;
            if let Some(error) = status.error {
                return Err(error);
            }
            if let Some(address) = status.address {
                return Ok(address);
            }
            receiver.changed().await;
        }
    }

    pub async fn connect<'r, 's, const N: usize, const Q: usize, B: PacketQueue<Q>>(
        &self,
        tcp: &'r Tcp<'s, N, Q, B>,
        address: impl Into<IpAddr>,
        port: u16,
        local_port: u16,
    ) -> Result<crate::tcp_async::Stream<'r, 's, N, Q, B>, Error> {
        let own = self.ready().await?;
        let mut seed = [0; 8];
        Rng::fill_bytes(&mut self.network.rng(), &mut seed);
        tcp.set_address(own, self.network.now_millis(), u64::from_le_bytes(seed));
        tcp.connect(
            &Reactor::with_clock(self.network),
            address,
            port,
            local_port,
        )
        .await
        .map_err(|_| "tailnet TCP connection failed")
    }

    pub async fn listen<'r, 's, const N: usize, const Q: usize, B: PacketQueue<Q>>(
        &self,
        tcp: &'r Tcp<'s, N, Q, B>,
        port: u16,
    ) -> Result<crate::tcp_async::Listener<'r, 's, N, Q, B>, Error> {
        let own = self.ready().await?;
        let mut seed = [0; 8];
        Rng::fill_bytes(&mut self.network.rng(), &mut seed);
        tcp.set_address(own, self.network.now_millis(), u64::from_le_bytes(seed));
        tcp.listen(port)
            .map_err(|_| "tailnet TCP listener unavailable")
    }

    pub async fn run<const N: usize, const Q: usize, B: PacketQueue<Q>>(
        &self,
        tcp: &Tcp<'_, N, Q, B>,
        buffers: &mut Buffers<PEERS>,
    ) -> Result<(), Error> {
        self.run_device(tcp, buffers).await
    }

    /// Run the same control, relay, discovery and WireGuard actor with a local
    /// packet device. Dropping this future clears its assigned address.
    pub async fn run_device<D: Device>(
        &self,
        device: &D,
        buffers: &mut Buffers<PEERS>,
    ) -> Result<(), Error> {
        if self.status().error.is_some() {
            return Err("client stopped; restore before restarting");
        }
        if self.running.replace(true) {
            return Err("client already running");
        }
        struct Guard<'r, 'a, P: Network, S: State, D: Device, const PEERS: usize, const A: usize>(
            &'r Runtime<'a, P, S, PEERS, A>,
            &'r D,
        );
        impl<P: Network, S: State, D: Device, const PEERS: usize, const A: usize> Drop
            for Guard<'_, '_, P, S, D, PEERS, A>
        {
            fn drop(&mut self) {
                let _ = self.1.set_address(None, self.0.network.now_millis(), 0);
                if self.0.status().error.is_none() {
                    self.0.publish_status(Status {
                        address: None,
                        error: Some("client stopped"),
                    });
                }
                self.0.running.set(false);
            }
        }
        let _guard = Guard(self, device);
        let reactor = Reactor::with_clock(self.network);
        let [first, second] = &mut buffers.relays;
        use embassy_futures::select::{Either5, select5};
        let result = match select5(
            control::run(
                self,
                &reactor,
                &mut buffers.control,
                &mut buffers.staging,
                &mut buffers.map_working,
                &|| device.clear_data_egress(),
            ),
            self.packets(device, &reactor),
            derp::worker(self, &reactor, &self.slots[0], first),
            derp::worker(self, &reactor, &self.slots[1], second),
            device.run(&reactor, self),
        )
        .await
        {
            Either5::First(result)
            | Either5::Second(result)
            | Either5::Third(result)
            | Either5::Fourth(result)
            | Either5::Fifth(result) => result,
        };
        self.publish_status(Status {
            address: None,
            error: Some(result.as_ref().err().copied().unwrap_or("client stopped")),
        });
        self.running.set(false);
        result
    }

    fn enqueue(&self, action: Option<NodeAction>) {
        if let Some(action) = action {
            if self.actions.borrow_mut().push(action).is_err() {
                self.overflow.set(true);
            }
            self.ready.signal(());
        }
    }
    fn pop(&self) -> Option<NodeAction> {
        let result = self
            .actions
            .borrow_mut()
            .pop_packet_if(|action| match action {
                NodeAction::Derp(command) => derp::ready(self, command),
                _ => true,
            });
        self.space.sender().send(self.network.now_millis());
        result
    }
    async fn wait_for_space(&self) {
        let mut space = self
            .space
            .receiver()
            .expect("at most two relay readers wait");
        while self.actions.borrow().len() >= A.div_ceil(2) {
            space.changed().await;
        }
    }
    fn timestamp(&self) -> Result<[u8; 12], Error> {
        let mut last = self.last_timestamp.get();
        Ok(crate::routing::next_tai64n(
            &mut last,
            self.network.unix_millis()?,
        ))
    }
    fn commit_timestamp(&self, next: [u8; 12]) -> Result<(), Error> {
        if next > self.reserved_timestamp.get() {
            let mut reserved = next;
            let seconds = u64::from_be_bytes(next[..8].try_into().unwrap())
                .checked_add(60)
                .ok_or("timestamp exhausted")?;
            reserved[..8].copy_from_slice(&seconds.to_be_bytes());
            self.state.save_timestamp(&reserved)?;
            self.reserved_timestamp.set(reserved);
        }
        self.last_timestamp.set(next);
        Ok(())
    }
    fn candidates(&self, candidates: Vec<SocketAddrV4, 8>) {
        if *self.candidates.borrow() != candidates {
            *self.candidates.borrow_mut() = candidates;
            self.candidate_generation
                .set(self.candidate_generation.get().wrapping_add(1));
        }
    }
    fn observe_egress<D: Device>(
        &self,
        device: &D,
        key: &tailfeather::keys::NodePublic,
        packet: &[u8],
        direct: bool,
    ) {
        if packet.len() <= 32 || packet.get(..4) != Some(&[4, 0, 0, 0]) {
            return;
        }
        if let Some(address) = self
            .node
            .borrow()
            .netmap()
            .peers
            .iter()
            .find(|peer| &peer.node_key == key)
            .and_then(|peer| peer.tailscale_ipv4())
        {
            device.selected_data_egress(address, direct, self.network.now_millis());
        }
    }
    async fn packets<D: Device>(&self, device: &D, reactor: &Reactor<&P>) -> Result<(), Error> {
        let mut datagram = [0; tailfeather::tunnel::MAX_DATAGRAM_LEN];
        let mut transmit: Vec<
            (
                tailfeather::node::SecretBuffer<{ tailfeather::node::MAX_ACTION_PACKET }>,
                SocketAddrV4,
            ),
            A,
        > = Vec::new();
        let mut punches: Vec<(tailfeather::keys::NodePublic, u64, u8), PEERS> = Vec::new();
        let mut discovery_cursor = 0;
        let mut generation = self.candidate_generation.get();
        let mut seed = [0; 8];
        self.network.rng().fill_bytes(&mut seed);
        let mut address = None;
        let mut address6 = None;
        let mut next_maintenance = 0;
        let mut budget = 0;
        loop {
            if self.overflow.get() {
                return Err("node action capacity exceeded");
            }
            let current_address = self.status().address;
            if current_address != address {
                device.set_address(
                    current_address,
                    reactor.clock_millis(),
                    u64::from_le_bytes(seed),
                )?;
                address = current_address;
                address6 = None;
            }
            if device.accepts_ipv6() && address.is_some() {
                let current = self.ipv6_address();
                if current != address6 {
                    device.set_ipv6_address(current)?;
                    address6 = current;
                }
            }
            for _ in 0..A {
                let Some(action) = self.pop() else {
                    break;
                };
                match action {
                    NodeAction::DirectTransmit {
                        endpoint: core::net::SocketAddr::V4(to),
                        packet,
                        peer,
                    } => {
                        self.observe_egress(device, &peer, packet.as_slice(), true);
                        // At most A actions are consumed before flushing this burst.
                        let _ = transmit.push((packet, to));
                    }
                    NodeAction::DeliveredIpv4 { peer, packet } => {
                        let allowed =
                            {
                                let node = self.node.borrow();
                                let bytes = packet.as_slice();
                                (crate::routing::tcp_continuation(bytes)
                                    || node.netmap().packet_filter.allows_ipv4(bytes))
                                    && node.netmap().addresses.iter().any(|cidr| {
                                        match cidr.address {
                                            core::net::IpAddr::V4(own) => {
                                                crate::routing::inbound_allowed(
                                                    bytes,
                                                    &peer,
                                                    node.netmap().peers.iter(),
                                                    own,
                                                )
                                            }
                                            _ => false,
                                        }
                                    })
                            };
                        if allowed && let Ok(packet) = Packet::from_slice(packet.as_slice()) {
                            self.delivered.send(packet).await;
                        }
                    }
                    NodeAction::DeliveredIpv6 { peer, packet } => {
                        let allowed = device.accepts_ipv6() && {
                            let node = self.node.borrow();
                            let bytes = packet.as_slice();
                            (crate::routing::tcp_continuation(bytes)
                                || node.netmap().packet_filter.allows_ipv6(bytes))
                                && address6.is_some_and(|own| {
                                    crate::routing::inbound_allowed_ipv6(
                                        bytes,
                                        &peer,
                                        node.netmap().peers.iter(),
                                        own,
                                    )
                                })
                        };
                        if allowed && let Ok(packet) = Packet::from_slice(packet.as_slice()) {
                            self.delivered.send(packet).await;
                        }
                    }
                    NodeAction::Derp(command) => {
                        if let DerpCommand::Send { peer, packet, .. } = &command {
                            self.observe_egress(device, peer, packet.as_slice(), false);
                        }
                        if let Some(command) = derp::dispatch(self, command) {
                            let _ = self.actions.borrow_mut().push(NodeAction::Derp(command));
                        }
                    }
                    _ => {}
                }
            }
            if !transmit.is_empty() {
                let _ = self
                    .network
                    .send_batch(transmit.iter().map(|(packet, to)| (packet.as_slice(), *to)))
                    .await;
                transmit.clear();
            }
            let now = reactor.clock_millis();
            if now >= next_maintenance {
                next_maintenance = now.saturating_add(100);
                if self.node.borrow_mut().take_direct_path_lost() && !self.config.relay_only {
                    self.restun_requested.set(true);
                    self.restun.signal(());
                }
                if !self.config.relay_only {
                    if generation != self.candidate_generation.get() {
                        punches.clear();
                        generation = self.candidate_generation.get();
                    }
                    let mut active: Vec<tailfeather::keys::NodePublic, PEERS> = Vec::new();
                    device.visit_remote_addresses(|address| {
                        if let Some(peer) = crate::routing::route_ip(
                            self.node.borrow().netmap().peers.iter(),
                            address,
                        ) && !active.contains(&peer)
                        {
                            let _ = active.push(peer);
                        }
                    });
                    punches.retain(|(peer, _, _)| active.contains(peer));
                    for peer in &active {
                        if !punches.iter().any(|(key, _, _)| key == peer) {
                            let _ = punches.push((*peer, 0, 0));
                        }
                    }
                    let candidates: Vec<core::net::SocketAddr, 8> = self
                        .candidates
                        .borrow()
                        .iter()
                        .copied()
                        .map(Into::into)
                        .collect();
                    for (peer, next, attempts) in &mut punches {
                        if *attempts < 3
                            && now >= *next
                            && self.actions.borrow().len() < A.div_ceil(2)
                        {
                            self.enqueue(
                                self.node
                                    .borrow_mut()
                                    .call_me_maybe(peer, &candidates, &mut self.network.rng())
                                    .ok()
                                    .flatten(),
                            );
                            *attempts += 1;
                            *next = now.saturating_add(1000);
                        }
                    }
                    // Probe application peers first. A long control-plane
                    // peer list must not delay a local transfer behind nodes
                    // which are offline or unrelated to this connection.
                    let start = discovery_cursor % active.len().max(1);
                    for offset in 0..active.len() {
                        if self.actions.borrow().len() >= A.div_ceil(2) {
                            break;
                        }
                        let index = (start + offset) % active.len();
                        self.enqueue(
                            self.node
                                .borrow_mut()
                                .poll_disco_for(&active[index], now, &mut self.network.rng())
                                .ok()
                                .flatten(),
                        );
                        discovery_cursor = (index + 1) % active.len();
                    }
                    // A passive peer's authenticated rendezvous can precede
                    // its first TCP SYN. Keep background discovery progressing
                    // after active peers, within the same bounded probe budget.
                    // This also serves devices such as TUN with no inventory.
                    if self.actions.borrow().len() < A.div_ceil(2) {
                        self.enqueue(
                            self.node
                                .borrow_mut()
                                .poll_disco(now, &mut self.network.rng())
                                .ok()
                                .flatten(),
                        );
                    }
                }
                self.enqueue(self.node.borrow_mut().poll_derp().ok().flatten());
                let timestamp = self.timestamp()?;
                let handshake = self
                    .node
                    .borrow_mut()
                    .poll_tunnel(now, &timestamp, &mut self.network.rng())
                    .ok()
                    .flatten();
                if handshake.is_some() {
                    self.commit_timestamp(timestamp)?;
                }
                self.enqueue(handshake);
                self.enqueue(
                    self.node
                        .borrow_mut()
                        .poll_tunnel_timers(now)
                        .ok()
                        .flatten(),
                );
            }
            budget += 1;
            if budget == 8 {
                budget = 0;
                crate::exec::yield_now().await;
            }
            let received = select(
                self.network.receive(&mut datagram),
                select(self.ready.wait(), reactor.sleep_until(next_maintenance)),
            )
            .await;
            if let Either::First(received) = received {
                let (len, from) = received?;
                let packet = datagram.get(..len).ok_or("UDP receive length")?;
                let stun = self.probe.borrow().as_ref().and_then(|probe| {
                    (probe.server == from)
                        .then(|| tailfeather::stun::response(packet, probe.transaction).ok())
                        .flatten()
                });
                if let Some((ip, port)) = stun {
                    if let Some(probe) = self.probe.borrow_mut().as_mut() {
                        probe.received = Some(SocketAddrV4::new(ip.into(), port));
                    }
                    self.probed.signal(());
                } else {
                    self.enqueue(
                        self.node
                            .borrow_mut()
                            .handle_direct_from(
                                packet,
                                from.into(),
                                reactor.clock_millis(),
                                &mut self.network.rng(),
                            )
                            .ok()
                            .flatten(),
                    );
                }
            }
        }
    }
}

impl<P: Network, S: State, const PEERS: usize, const A: usize> PacketIo
    for Runtime<'_, P, S, PEERS, A>
{
    type Error = Error;
    async fn receive(&self, output: &mut [u8]) -> Result<usize, Error> {
        let packet = self.delivered.receive().await;
        let dest = output
            .get_mut(..packet.len())
            .ok_or("inner receive buffer")?;
        dest.copy_from_slice(&packet);
        Ok(packet.len())
    }
    async fn send(&self, packet: &[u8]) -> Result<(), Error> {
        self.wait_for_space().await;
        let destination = crate::routing::ipv4_addresses(packet)
            .map(|(_, destination)| IpAddr::V4(destination))
            .or_else(|| {
                crate::routing::ipv6_addresses(packet).map(|(_, destination)| destination.into())
            });
        let peer = destination.and_then(|destination| {
            crate::routing::route_ip(self.node.borrow().netmap().peers.iter(), destination)
        });
        if let Some(peer) = peer {
            let now = self.network.now_millis();
            let mut node = self.node.borrow_mut();
            let action = if destination.is_some_and(|destination| destination.is_ipv6()) {
                node.encapsulate_ipv6(&peer, packet, now)
            } else {
                node.encapsulate_ipv4(&peer, packet, now)
            };
            drop(node);
            self.enqueue(action.ok().flatten());
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// Pin a large test future on the heap so debug builds do not overflow
    /// smaller default test thread stacks (such as Windows' 1 MiB limit).
    fn heap_pin<F>(future: F) -> core::pin::Pin<std::boxed::Box<F>> {
        std::boxed::Box::pin(future)
    }

    pub(super) struct PendingStream;
    impl embedded_io_async::ErrorType for PendingStream {
        type Error = core::convert::Infallible;
    }
    impl Read for PendingStream {
        async fn read(&mut self, _: &mut [u8]) -> Result<usize, Self::Error> {
            core::future::pending().await
        }
    }
    impl Write for PendingStream {
        async fn write(&mut self, _: &[u8]) -> Result<usize, Self::Error> {
            core::future::pending().await
        }
        async fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }
    impl SplitStream for PendingStream {
        type Reader<'a> = Self;
        type Writer<'a> = Self;
        fn split(&mut self) -> (Self, Self) {
            (Self, Self)
        }
    }
    pub(super) struct Offline(
        pub(super) Cell<u64>,
        pub(super) RefCell<std::vec::Vec<SocketAddrV4>>,
    );
    impl Clock for Offline {
        fn now_millis(&self) -> u64 {
            self.0.get()
        }
        async fn sleep_until(&self, deadline: u64) {
            core::future::poll_fn(|_| {
                if self.0.get() >= deadline {
                    core::task::Poll::Ready(())
                } else {
                    core::task::Poll::Pending
                }
            })
            .await;
        }
    }
    impl Network for Offline {
        type Stream<'a> = PendingStream;
        type Rng = crate::native::OsRng;
        fn rng(&self) -> Self::Rng {
            crate::native::OsRng
        }
        fn unix_millis(&self) -> Result<u64, Error> {
            Ok(1_700_000_000_000 + self.now_millis())
        }
        fn local_endpoint(&self) -> Result<SocketAddrV4, Error> {
            Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51820))
        }
        fn interface_address(&self) -> Option<Ipv4Addr> {
            Some(Ipv4Addr::LOCALHOST)
        }
        fn validate_ca(&self, ca: &[u8]) -> Result<(), Error> {
            if ca.is_empty() {
                Ok(())
            } else {
                Err("invalid control CA")
            }
        }
        async fn resolve(&self, _: &str) -> Result<Vec<Ipv4Addr, 16>, Error> {
            Ok(Vec::new())
        }
        async fn connect<'a>(
            &'a self,
            _: &str,
            _: u16,
            _: &str,
            _: &[u8],
            _: &'a mut LinkBuffers,
        ) -> Result<PendingStream, Error> {
            core::future::pending().await
        }
        async fn receive(&self, _: &mut [u8]) -> Result<(usize, SocketAddrV4), Error> {
            core::future::pending().await
        }
        async fn send(&self, packet: &[u8], endpoint: SocketAddrV4) -> Result<(), Error> {
            if tailfeather::disco::is_disco(packet) {
                self.1.borrow_mut().push(endpoint);
            }
            Ok(())
        }
    }
    #[derive(Default)]
    pub(super) struct MemoryState {
        identities: Cell<usize>,
        timestamps: Cell<usize>,
    }
    impl State for MemoryState {
        fn load(&self, _: &mut [u8]) -> Result<Option<usize>, Error> {
            Ok(None)
        }
        fn save(&self, _: &[u8]) -> Result<(), Error> {
            self.identities.set(self.identities.get() + 1);
            Ok(())
        }
        fn load_timestamp(&self, _: &mut [u8; 12]) -> Result<bool, Error> {
            Ok(false)
        }
        fn save_timestamp(&self, _: &[u8; 12]) -> Result<(), Error> {
            self.timestamps.set(self.timestamps.get() + 1);
            Ok(())
        }
    }
    pub(super) fn config() -> Config<'static> {
        Config {
            control_url: "https://control.invalid",
            hostname: "fixture",
            auth_key: "fixture-only",
            control_ca_der: &[],
            relay_only: true,
            ephemeral: true,
            os: "fixture",
            peer_api_port: None,
            peer_api_ipv6: false,
        }
    }

    struct ActiveDevice(std::vec::Vec<Ipv4Addr>);
    impl Device for ActiveDevice {
        fn set_address(&self, _: Option<Ipv4Addr>, _: u64, _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn visit_remote_addresses(&self, mut visit: impl FnMut(IpAddr)) {
            self.0.iter().copied().map(IpAddr::V4).for_each(&mut visit);
        }
        async fn run<C: Clock, I: PacketIo<Error = Error>>(
            &self,
            _: &Reactor<C>,
            _: &I,
        ) -> Result<(), Error> {
            core::future::pending().await
        }
    }

    #[test]
    fn authenticated_passive_rendezvous_is_probed_while_another_peer_stays_active() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                use core::future::Future;
                use tailfeather::{
                    DerpEvent,
                    disco::{CallMeMaybe, Message},
                    keys::{DiscoPrivate, Identity, NodePrivate},
                    netmap::{Cidr, Cidr4, Netmap, Peer},
                };
                let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
                let state = MemoryState::default();
                let mut config = config();
                config.relay_only = false;
                let authority = Authority::parse(config.control_url, false)
                    .unwrap()
                    .digest();
                let mut node = std::boxed::Box::new(Node::<2>::factory_reset_for_authority(
                    Identity::generate(&mut crate::native::OsRng),
                    1,
                    authority,
                ));
                let generation = match node.poll(0).unwrap().unwrap() {
                    NodeAction::PersistState(state) => state.generation(),
                    _ => unreachable!(),
                };
                node.persistence_result(generation, true).unwrap();
                let passive_key = NodePrivate::from_bytes([1; 32]).public();
                let passive_disco = DiscoPrivate::from_bytes([17; 32]);
                let active_endpoint = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 41641);
                let passive_endpoint = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 50123);
                let mut map = Netmap::<2>::new();
                map.addresses
                    .push(Cidr::parse("100.64.0.1/32").unwrap())
                    .unwrap();
                for index in 1..=2u8 {
                    let mut peer = Peer::new(
                        u64::from(index),
                        NodePrivate::from_bytes([index; 32]).public(),
                    );
                    peer.disco_key = Some(DiscoPrivate::from_bytes([index + 16; 32]).public());
                    let address = Cidr4::from_cidr(
                        Cidr::parse(&std::format!("100.64.0.{}/32", index + 1)).unwrap(),
                    )
                    .unwrap();
                    peer.addresses.push(address).unwrap();
                    peer.allowed_ips.push(address).unwrap();
                    if index == 2 {
                        peer.endpoints.push(active_endpoint).unwrap();
                    }
                    map.peers.upsert(peer).unwrap();
                }
                node.handle_control_event(ControlEvent::MapFinished {
                    lease: &mut map,
                    result: Ok(()),
                })
                .unwrap();
                // The passive peer has no control-plane endpoint. Its only
                // candidate comes from this authenticated, node-bound DERP CMM.
                let mut endpoints = Vec::new();
                endpoints.push(passive_endpoint.into()).unwrap();
                let message = Message::CallMeMaybe(CallMeMaybe { endpoints });
                let mut plaintext = [0; tailfeather::disco::MAX_PACKET];
                let len = message.encode(&mut plaintext).unwrap();
                let mut packet = [0; tailfeather::disco::MAX_PACKET];
                let len = tailfeather::disco::seal(
                    &passive_disco,
                    &passive_disco.public(),
                    &node.identity().disco.public(),
                    &plaintext[..len],
                    &mut network.rng(),
                    &mut packet,
                )
                .unwrap();
                assert!(
                    node.handle_derp_event(
                        DerpEvent::Packet {
                            region: 9,
                            peer: passive_key,
                            payload: &packet[..len],
                        },
                        0,
                        &mut network.rng(),
                    )
                    .unwrap()
                    .is_none()
                );
                let runtime =
                    Runtime::<_, _, 2, 2>::new(config, &mut node, &network, &state).unwrap();
                // The other peer remains in the TCP inventory for every poll;
                // an inbound-only peer cannot appear there before its SYN.
                let device = ActiveDevice(std::vec![Ipv4Addr::new(100, 64, 0, 3)]);
                let reactor = Reactor::with_clock(&network);
                let mut packets = heap_pin(runtime.packets(&device, &reactor));
                let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
                for tick in 0..=2 {
                    network.0.set(tick * 100);
                    for _ in 0..3 {
                        assert!(packets.as_mut().poll(&mut cx).is_pending());
                    }
                }
                assert_eq!(network.1.borrow().first(), Some(&active_endpoint));
                assert!(
                    network.1.borrow().contains(&passive_endpoint),
                    "authenticated passive rendezvous must progress within two maintenance rounds while another TCP peer stays active: {:?}",
                    network.1.borrow()
                );
                for tick in 3..=40 {
                    network.0.set(tick * 100);
                    for _ in 0..3 {
                        assert!(packets.as_mut().poll(&mut cx).is_pending());
                    }
                }
                let sent = network.1.borrow();
                assert_eq!(sent.iter().filter(|to| **to == active_endpoint).count(), 3);
                assert_eq!(sent.iter().filter(|to| **to == passive_endpoint).count(), 3);
                assert!(!runtime.overflow.get(), "discovery must retain bounded queues");
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn active_peers_are_probed_before_unrelated_nodes_with_bounded_queue_fairness() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                use core::future::Future;
                use tailfeather::{
                    control::authority::Authority,
                    keys::{DiscoPrivate, Identity, NodePrivate},
                    netmap::{Cidr, Cidr4, Netmap, Peer},
                };
                let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
                let state = MemoryState::default();
                let mut config = config();
                config.relay_only = false;
                let authority = Authority::parse(config.control_url, false)
                    .unwrap()
                    .digest();
                let mut node = std::boxed::Box::new(Node::<16>::factory_reset_for_authority(
                    Identity::generate(&mut crate::native::OsRng),
                    1,
                    authority,
                ));
                let generation = match node.poll(0).unwrap().unwrap() {
                    NodeAction::PersistState(state) => state.generation(),
                    _ => unreachable!(),
                };
                node.persistence_result(generation, true).unwrap();
                node.set_initiate_on_demand(true);
                let mut map = Netmap::<16>::new();
                map.addresses
                    .push(Cidr::parse("100.64.0.1/32").unwrap())
                    .unwrap();
                for index in 1..=16u8 {
                    let mut peer = Peer::new(
                        u64::from(index),
                        NodePrivate::from_bytes([index; 32]).public(),
                    );
                    peer.disco_key = Some(DiscoPrivate::from_bytes([index + 16; 32]).public());
                    let address = Cidr4::from_cidr(
                        Cidr::parse(&std::format!("100.64.0.{}/32", index + 1)).unwrap(),
                    )
                    .unwrap();
                    peer.addresses.push(address).unwrap();
                    peer.allowed_ips.push(address).unwrap();
                    peer.endpoints
                        .push(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, index), 41641))
                        .unwrap();
                    map.peers.upsert(peer).unwrap();
                }
                node.handle_control_event(ControlEvent::MapFinished {
                    lease: &mut map,
                    result: Ok(()),
                })
                .unwrap();
                let runtime =
                    Runtime::<_, _, 16, 4>::new(config, &mut node, &network, &state).unwrap();
                let device = ActiveDevice((11..=17).map(|n| Ipv4Addr::new(100, 64, 0, n)).collect());
                let reactor = Reactor::with_clock(&network);
                let mut packets = heap_pin(runtime.packets(&device, &reactor));
                let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
                for tick in 0..8 {
                    network.0.set(tick * 100);
                    for _ in 0..3 {
                        assert!(packets.as_mut().poll(&mut cx).is_pending());
                    }
                }
                let sent = network.1.borrow();
                assert!(!sent.is_empty());
                assert!(
                    sent.iter().take(7).all(|to| to.ip().octets()[3] >= 10),
                    "every due active peer must precede background discovery: {sent:?}"
                );
                for index in 10..=16 {
                    assert!(
                        sent.contains(&SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, index), 41641)),
                        "every active peer must progress across bounded maintenance rounds: {sent:?}"
                    );
                }
                drop(sent);
                let count = network.1.borrow().len();
                for _ in 0..3 {
                    assert!(packets.as_mut().poll(&mut cx).is_pending());
                }
                assert_eq!(
                    network.1.borrow().len(),
                    count,
                    "an unchanged clock must not busy-probe peers"
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
    #[test]
    fn idle_nodes_do_not_write_timestamp_reservations_and_cancellation_wakes_ready() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                use core::future::Future;
                let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
                let state = MemoryState::default();
                let config = config();
                let mut node = restore::<_, _, 1>(&config, &network, &state).unwrap();
                let runtime =
                    Runtime::<_, _, 1, 4>::new(config, &mut node, &network, &state).unwrap();
                let mut storage = crate::tcp::Storage::<4, 512>::new();
                let tcp = Tcp::new(crate::tcp::NetStack::<4, 2>::with_storage(1, &mut storage));
                let mut buffers = Buffers::new();
                let mut future = heap_pin(runtime.run(&tcp, &mut buffers));
                struct WakeCount(std::sync::atomic::AtomicUsize);
                impl std::task::Wake for WakeCount {
                    fn wake(self: std::sync::Arc<Self>) {
                        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                let wake = std::sync::Arc::new(WakeCount(std::sync::atomic::AtomicUsize::new(0)));
                let waker = core::task::Waker::from(wake.clone());
                let mut cx = core::task::Context::from_waker(&waker);
                assert!(future.as_mut().poll(&mut cx).is_pending());
                assert!(future.as_mut().poll(&mut cx).is_pending());
                let initial_wakes = wake.0.load(std::sync::atomic::Ordering::Relaxed);
                assert!(future.as_mut().poll(&mut cx).is_pending());
                assert_eq!(
                    wake.0.load(std::sync::atomic::Ordering::Relaxed),
                    initial_wakes,
                    "idle reactor must not busy-wake itself"
                );
                network.0.set(120_000);
                assert!(future.as_mut().poll(&mut cx).is_pending());
                drop(future);
                assert_eq!(state.identities.get(), 1);
                assert_eq!(state.timestamps.get(), 0);
                let ready = runtime.ready();
                let mut ready = core::pin::pin!(ready);
                assert_eq!(
                    ready.as_mut().poll(&mut cx),
                    core::task::Poll::Ready(Err("client stopped"))
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    struct LocalDevice {
        addresses: RefCell<std::vec::Vec<Option<Ipv4Addr>>>,
        failure: Option<Error>,
    }
    impl Device for LocalDevice {
        fn set_address(&self, address: Option<Ipv4Addr>, _: u64, _: u64) -> Result<(), Error> {
            self.addresses.borrow_mut().push(address);
            Ok(())
        }
        async fn run<C: Clock, I: PacketIo<Error = Error>>(
            &self,
            _: &Reactor<C>,
            _: &I,
        ) -> Result<(), Error> {
            if let Some(error) = self.failure {
                Err(error)
            } else {
                core::future::pending().await
            }
        }
    }

    #[test]
    fn packet_device_address_lifecycle_and_failures_follow_runtime() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                use core::future::Future;
                let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
                for failure in [None, Some("TUN interface closed")] {
                    let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
                    let state = MemoryState::default();
                    let config = config();
                    let mut node = restore::<_, _, 1>(&config, &network, &state).unwrap();
                    let runtime =
                        Runtime::<_, _, 1, 4>::new(config, &mut node, &network, &state).unwrap();
                    let mut subscribers = heapless::Vec::<_, 16>::new();
                    for _ in 0..16 {
                        subscribers
                            .push(runtime.subscribe_status().unwrap())
                            .ok()
                            .unwrap();
                    }
                    assert!(runtime.subscribe_status().is_err());
                    let address = Ipv4Addr::new(100, 64, 0, 1);
                    runtime.publish_status(Status {
                        address: Some(address),
                        error: None,
                    });
                    let device = LocalDevice {
                        addresses: RefCell::new(std::vec::Vec::new()),
                        failure,
                    };
                    let mut buffers = Buffers::new();
                    let mut future = heap_pin(runtime.run_device(&device, &mut buffers));
                    let result = future.as_mut().poll(&mut cx);
                    if let Some(error) = failure {
                        assert_eq!(result, core::task::Poll::Ready(Err(error)));
                        assert_eq!(runtime.status().error, Some(error));
                    } else {
                        assert!(result.is_pending());
                        assert_eq!(device.addresses.borrow().as_slice(), &[Some(address)]);
                        runtime.publish_status(Status {
                            address: None,
                            error: None,
                        });
                        assert!(future.as_mut().poll(&mut cx).is_pending());
                        assert_eq!(device.addresses.borrow().last(), Some(&None));
                    }
                    drop(future);
                    assert_eq!(device.addresses.borrow().last(), Some(&None));
                    assert!(runtime.status().address.is_none());
                    assert!(!runtime.running.get());
                    let mut buffers = Buffers::new();
                    let restart = runtime.run_device(&device, &mut buffers);
                    let mut restart = core::pin::pin!(restart);
                    assert_eq!(
                        restart.as_mut().poll(&mut cx),
                        core::task::Poll::Ready(Err("client stopped; restore before restarting"))
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn identity_authority_and_custom_ca_are_checked_before_any_write() {
        let network = Offline(Default::default(), RefCell::new(std::vec::Vec::new()));
        let state = MemoryState::default();
        let mut node = restore::<_, _, 1>(&config(), &network, &state).unwrap();
        let mut other = config();
        other.control_url = "https://another.invalid";
        assert!(matches!(
            Runtime::<_, _, 1, 4>::new(other, &mut node, &network, &state),
            Err("identity authority mismatch")
        ));
        let mut bad_ca = config();
        bad_ca.control_ca_der = &[1, 2, 3];
        assert!(matches!(
            Runtime::<_, _, 1, 4>::new(bad_ca, &mut node, &network, &state),
            Err("invalid control CA")
        ));
        assert_eq!(state.identities.get(), 0);
        assert_eq!(state.timestamps.get(), 0);
    }
    #[test]
    fn blocked_relay_queue_retains_packet_order_after_space_returns() {
        use core::future::Future;
        use tailfeather::{keys::NodePrivate, node::SecretBuffer};
        let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
        let state = MemoryState::default();
        let mut node = restore::<_, _, 1>(&config(), &network, &state).unwrap();
        // This is the application's actual action/relay queue capacity.
        let runtime = Runtime::<_, _, 1, 32>::new(config(), &mut node, &network, &state).unwrap();
        let peer = NodePrivate::from_bytes([7; 32]).public();
        let command = |sequence: u8| DerpCommand::Send {
            region: 999,
            peer,
            packet: SecretBuffer::try_from_slice(&[sequence]).unwrap(),
        };
        assert!(
            derp::dispatch(
                &runtime,
                DerpCommand::Connect {
                    region: 999,
                    endpoint: tailfeather::Endpoint::new("relay.invalid", 443).unwrap(),
                }
            )
            .is_none()
        );
        for _ in 1..32 {
            assert!(derp::dispatch(&runtime, command(255)).is_none());
        }
        for sequence in 0..3 {
            runtime.enqueue(Some(NodeAction::Derp(command(sequence))));
        }
        let device = ActiveDevice(std::vec![]);
        let reactor = Reactor::with_clock(&network);
        let mut packets = heap_pin(runtime.packets(&device, &reactor));
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        // The relay writer now drains its existing burst. No network, TLS,
        // packet loss, wall-clock timeout, or bigger stack is involved.
        for _ in 0..32 {
            assert!(runtime.slots[0].pop_for_test().is_some());
        }
        runtime.ready.signal(());
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        let mut actual = std::vec::Vec::new();
        while let Some(command) = runtime.slots[0].pop_for_test() {
            if let DerpCommand::Send { packet, .. } = command {
                actual.push(packet.as_slice()[0]);
            }
        }
        assert_eq!(
            actual,
            [0, 1, 2],
            "relay backpressure must preserve the original packet order"
        );
    }

    /// Takes IPv6 and records the addresses it is given.
    struct DualStackDevice(RefCell<std::vec::Vec<Option<Ipv6Addr>>>);
    impl Device for DualStackDevice {
        fn set_address(&self, _: Option<Ipv4Addr>, _: u64, _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn accepts_ipv6(&self) -> bool {
            true
        }
        fn set_ipv6_address(&self, address: Option<Ipv6Addr>) -> Result<(), Error> {
            self.0.borrow_mut().push(address);
            Ok(())
        }
        async fn run<C: Clock, I: PacketIo<Error = Error>>(
            &self,
            _: &Reactor<C>,
            _: &I,
        ) -> Result<(), Error> {
            core::future::pending().await
        }
    }

    #[test]
    fn ipv6_delivery_is_authenticated_and_only_for_devices_that_take_it() {
        use core::future::Future;
        use tailfeather::{
            keys::NodePrivate,
            netmap::{Cidr, Cidr4, Netmap, Peer},
            node::SecretBuffer,
        };
        let own: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let theirs: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
        let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
        let state = MemoryState::default();
        let mut node = restore::<_, _, 1>(&config(), &network, &state).unwrap();
        let generation = match node.poll(0).unwrap().unwrap() {
            NodeAction::PersistState(state) => state.generation(),
            _ => unreachable!(),
        };
        node.persistence_result(generation, true).unwrap();
        let peer = NodePrivate::from_bytes([7; 32]).public();
        let mut map = Netmap::<1>::new();
        for address in ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"] {
            map.addresses.push(Cidr::parse(address).unwrap()).unwrap();
        }
        let mut entry = Peer::new(1, peer);
        let peer_address = Cidr4::from_cidr(Cidr::parse("100.64.0.2/32").unwrap()).unwrap();
        entry.addresses.push(peer_address).unwrap();
        entry.allowed_ips.push(peer_address).unwrap();
        entry.ipv6_address = Some(theirs);
        map.peers.upsert(entry).unwrap();
        node.handle_control_event(ControlEvent::MapFinished {
            lease: &mut map,
            result: Ok(()),
        })
        .unwrap();
        let runtime = Runtime::<_, _, 1, 32>::new(config(), &mut node, &network, &state).unwrap();
        assert_eq!(runtime.ipv6_address(), Some(own));

        // A TCP continuation (ACK) of an existing connection; the stack
        // validates its state, as for IPv4.
        let packet = |source: Ipv6Addr, destination: Ipv6Addr| {
            let mut inner = [0u8; 60];
            inner[0] = 0x60;
            inner[4..6].copy_from_slice(&20u16.to_be_bytes());
            inner[6] = 6;
            inner[8..24].copy_from_slice(&source.octets());
            inner[24..40].copy_from_slice(&destination.octets());
            inner[52] = 0x50;
            inner[53] = 0x10;
            inner
        };
        let genuine = packet(theirs, own);
        let deliver = |inner: &[u8]| {
            runtime.enqueue(Some(NodeAction::DeliveredIpv6 {
                peer,
                packet: SecretBuffer::try_from_slice(inner).unwrap(),
            }));
        };
        let reactor = Reactor::with_clock(&network);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());

        // An IPv4-only device never sees IPv6.
        deliver(&genuine);
        let device = ActiveDevice(std::vec![]);
        let mut packets = heap_pin(runtime.packets(&device, &reactor));
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        assert!(runtime.delivered.try_receive().is_err());
        drop(packets);

        // A dual-stack one learns the address and gets only genuine packets:
        // not a spoofed source, nor one meant for another node.
        deliver(&packet("fd7a:115c:a1e0::3".parse().unwrap(), own));
        deliver(&packet(theirs, "fd7a:115c:a1e0::4".parse().unwrap()));
        deliver(&genuine);
        let device = DualStackDevice(RefCell::new(std::vec::Vec::new()));
        let mut packets = heap_pin(runtime.packets(&device, &reactor));
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        assert_eq!(&*device.0.borrow(), &[Some(own)]);
        assert_eq!(
            runtime.delivered.try_receive().unwrap().as_slice(),
            &genuine
        );
        assert!(runtime.delivered.try_receive().is_err());
    }

    #[test]
    fn a_full_relay_does_not_block_other_regions_udp_or_authenticated_delivery() {
        use core::future::Future;
        use tailfeather::{
            keys::NodePrivate,
            netmap::{Cidr, Cidr4, Netmap, Peer},
            node::SecretBuffer,
        };
        let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
        let state = MemoryState::default();
        let mut node = restore::<_, _, 1>(&config(), &network, &state).unwrap();
        let generation = match node.poll(0).unwrap().unwrap() {
            NodeAction::PersistState(state) => state.generation(),
            _ => unreachable!(),
        };
        node.persistence_result(generation, true).unwrap();
        let peer = NodePrivate::from_bytes([7; 32]).public();
        let mut map = Netmap::<1>::new();
        map.addresses
            .push(Cidr::parse("100.64.0.1/32").unwrap())
            .unwrap();
        let mut entry = Peer::new(1, peer);
        let peer_address = Cidr4::from_cidr(Cidr::parse("100.64.0.2/32").unwrap()).unwrap();
        entry.addresses.push(peer_address).unwrap();
        entry.allowed_ips.push(peer_address).unwrap();
        map.peers.upsert(entry).unwrap();
        node.handle_control_event(ControlEvent::MapFinished {
            lease: &mut map,
            result: Ok(()),
        })
        .unwrap();
        let runtime = Runtime::<_, _, 1, 32>::new(config(), &mut node, &network, &state).unwrap();
        let command = |region, sequence: u8| DerpCommand::Send {
            region,
            peer,
            packet: SecretBuffer::try_from_slice(&[sequence]).unwrap(),
        };
        for region in [999, 1000] {
            assert!(
                derp::dispatch(
                    &runtime,
                    DerpCommand::Connect {
                        region,
                        endpoint: tailfeather::Endpoint::new("relay.invalid", 443).unwrap(),
                    }
                )
                .is_none()
            );
        }
        for _ in 1..32 {
            assert!(derp::dispatch(&runtime, command(999, 255)).is_none());
        }
        let udp = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 41641);
        runtime.enqueue(Some(NodeAction::Derp(command(999, 0))));
        runtime.enqueue(Some(NodeAction::Derp(command(1000, 10))));
        runtime.enqueue(Some(NodeAction::Derp(command(999, 1))));
        runtime.enqueue(Some(NodeAction::DirectTransmit {
            peer,
            endpoint: udp.into(),
            packet: SecretBuffer::try_from_slice(&tailfeather::disco::MAGIC).unwrap(),
        }));
        let mut inner = [0u8; 40];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&40u16.to_be_bytes());
        inner[9] = 6;
        inner[12..16].copy_from_slice(&[100, 64, 0, 2]);
        inner[16..20].copy_from_slice(&[100, 64, 0, 1]);
        inner[32] = 0x50;
        inner[33] = 0x10;
        runtime.enqueue(Some(NodeAction::DeliveredIpv4 {
            peer,
            packet: SecretBuffer::try_from_slice(&inner).unwrap(),
        }));
        runtime.enqueue(Some(NodeAction::Derp(command(1000, 11))));
        let device = ActiveDevice(std::vec![]);
        let reactor = Reactor::with_clock(&network);
        let mut packets = heap_pin(runtime.packets(&device, &reactor));
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        assert_eq!(&*network.1.borrow(), &[udp]);
        assert_eq!(runtime.delivered.try_receive().unwrap().as_slice(), &inner);
        let mut other_region = std::vec::Vec::new();
        while let Some(command) = runtime.slots[1].pop_for_test() {
            if let DerpCommand::Send { packet, .. } = command {
                other_region.push(packet.as_slice()[0]);
            }
        }
        assert_eq!(other_region, [10, 11]);
        assert_eq!(runtime.actions.borrow().len(), 2);
        // A second poll with no relay space still returns Pending and retains
        // the blocked actions. A new arrival goes behind those older sends.
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        runtime.enqueue(Some(NodeAction::Derp(command(999, 2))));
        for _ in 0..32 {
            assert!(runtime.slots[0].pop_for_test().is_some());
        }
        runtime.ready.signal(());
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        let mut first_region = std::vec::Vec::new();
        while let Some(command) = runtime.slots[0].pop_for_test() {
            if let DerpCommand::Send { packet, .. } = command {
                first_region.push(packet.as_slice()[0]);
            }
        }
        assert_eq!(first_region, [0, 1, 2]);
        assert!(!runtime.overflow.get());
        // Disconnect remains stateful and immediately selectable even if its
        // relay is full; missing-region sends also retain normal handling.
        for _ in 0..32 {
            assert!(derp::dispatch(&runtime, command(999, 255)).is_none());
        }
        runtime.enqueue(Some(NodeAction::Derp(command(999, 3))));
        runtime.enqueue(Some(NodeAction::Derp(DerpCommand::Disconnect {
            region: 999,
        })));
        assert!(matches!(
            runtime.pop(),
            Some(NodeAction::Derp(DerpCommand::Disconnect { region: 999 }))
        ));
        assert!(derp::ready(&runtime, &command(1234, 0)));
    }
    #[test]
    fn two_blocked_relays_resume_independently_without_reordering_either_region() {
        use core::future::Future;
        use tailfeather::{keys::NodePrivate, node::SecretBuffer};
        let network = Offline(Cell::new(0), RefCell::new(std::vec::Vec::new()));
        let state = MemoryState::default();
        let mut node = restore::<_, _, 1>(&config(), &network, &state).unwrap();
        let runtime = Runtime::<_, _, 1, 32>::new(config(), &mut node, &network, &state).unwrap();
        let peer = NodePrivate::from_bytes([7; 32]).public();
        let command = |region, sequence: u8| DerpCommand::Send {
            region,
            peer,
            packet: SecretBuffer::try_from_slice(&[sequence]).unwrap(),
        };
        for region in [999, 1000] {
            assert!(
                derp::dispatch(
                    &runtime,
                    DerpCommand::Connect {
                        region,
                        endpoint: tailfeather::Endpoint::new("relay.invalid", 443).unwrap(),
                    }
                )
                .is_none()
            );
            for _ in 1..32 {
                assert!(derp::dispatch(&runtime, command(region, 255)).is_none());
            }
        }
        for sequence in 0..3 {
            for region in [999, 1000] {
                runtime.enqueue(Some(NodeAction::Derp(command(region, sequence))));
            }
        }
        let device = ActiveDevice(std::vec![]);
        let reactor = Reactor::with_clock(&network);
        let mut packets = heap_pin(runtime.packets(&device, &reactor));
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        assert!(packets.as_mut().poll(&mut cx).is_pending());
        assert_eq!(runtime.actions.borrow().len(), 6);
        for slot_index in [1, 0] {
            for _ in 0..32 {
                assert!(runtime.slots[slot_index].pop_for_test().is_some());
            }
            runtime.ready.signal(());
            assert!(packets.as_mut().poll(&mut cx).is_pending());
            let mut actual = std::vec::Vec::new();
            while let Some(command) = runtime.slots[slot_index].pop_for_test() {
                if let DerpCommand::Send { packet, .. } = command {
                    actual.push(packet.as_slice()[0]);
                }
            }
            assert_eq!(actual, [0, 1, 2]);
        }
        assert!(runtime.actions.borrow().is_empty());
        assert!(!runtime.overflow.get());
    }

    #[test]
    fn selected_data_egress_observes_only_non_empty_data_packets_on_direct_and_relay() {
        use core::future::Future;
        use tailfeather::{
            keys::NodePrivate,
            netmap::{Cidr, Cidr4, Netmap, Peer},
            node::SecretBuffer,
        };
        struct EgressDevice {
            seen: RefCell<std::vec::Vec<(Ipv4Addr, bool, u64)>>,
        }
        impl Device for EgressDevice {
            fn selected_data_egress(&self, peer: Ipv4Addr, direct: bool, now_ms: u64) {
                self.seen.borrow_mut().push((peer, direct, now_ms));
            }
            fn set_address(&self, _: Option<Ipv4Addr>, _: u64, _: u64) -> Result<(), Error> {
                Ok(())
            }
            async fn run<C: Clock, I: PacketIo<Error = Error>>(
                &self,
                _: &Reactor<C>,
                _: &I,
            ) -> Result<(), Error> {
                core::future::pending().await
            }
        }
        let network = Offline(Cell::new(100), RefCell::new(std::vec::Vec::new()));
        let state = MemoryState::default();
        let mut node = restore::<_, _, 1>(&config(), &network, &state).unwrap();
        let generation = match node.poll(0).unwrap().unwrap() {
            NodeAction::PersistState(state) => state.generation(),
            _ => unreachable!(),
        };
        node.persistence_result(generation, true).unwrap();
        let peer = NodePrivate::from_bytes([7; 32]).public();
        let unknown = NodePrivate::from_bytes([8; 32]).public();
        let mut map = Netmap::<1>::new();
        map.addresses
            .push(Cidr::parse("100.64.0.1/32").unwrap())
            .unwrap();
        let mut entry = Peer::new(1, peer);
        let peer_address = Cidr4::from_cidr(Cidr::parse("100.64.0.2/32").unwrap()).unwrap();
        entry.addresses.push(peer_address).unwrap();
        entry.allowed_ips.push(peer_address).unwrap();
        map.peers.upsert(entry).unwrap();
        node.handle_control_event(ControlEvent::MapFinished {
            lease: &mut map,
            result: Ok(()),
        })
        .unwrap();
        let runtime = Runtime::<_, _, 1, 16>::new(config(), &mut node, &network, &state).unwrap();
        let device = EgressDevice {
            seen: RefCell::new(std::vec::Vec::new()),
        };
        let reactor = Reactor::with_clock(&network);
        let mut packets = heap_pin(runtime.packets(&device, &reactor));
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());

        let mut data = [0u8; 48];
        data[0] = 4;
        let mut keepalive = [0u8; 32];
        keepalive[0] = 4;
        let mut handshake = [0u8; 148];
        handshake[0] = 1;
        let endpoint =
            core::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 51820));

        // Ignored: empty keepalive (32 bytes), handshake (type 1), unknown peer.
        for (target, bytes) in [
            (peer, keepalive.as_slice()),
            (peer, handshake.as_slice()),
            (unknown, data.as_slice()),
        ] {
            runtime.enqueue(Some(NodeAction::DirectTransmit {
                peer: target,
                endpoint,
                packet: SecretBuffer::try_from_slice(bytes).unwrap(),
            }));
        }
        // Observed: direct WireGuard data (> 32 bytes, type 4).
        runtime.enqueue(Some(NodeAction::DirectTransmit {
            peer,
            endpoint,
            packet: SecretBuffer::try_from_slice(&data).unwrap(),
        }));
        assert!(packets.as_mut().poll(&mut cx).is_pending());

        // Advance clock and send both a keepalive and a data packet over DERP.
        network.0.set(250);
        runtime.enqueue(Some(NodeAction::Derp(DerpCommand::Send {
            region: 1,
            peer,
            packet: SecretBuffer::try_from_slice(&keepalive).unwrap(),
        })));
        runtime.enqueue(Some(NodeAction::Derp(DerpCommand::Send {
            region: 1,
            peer,
            packet: SecretBuffer::try_from_slice(&data).unwrap(),
        })));
        assert!(packets.as_mut().poll(&mut cx).is_pending());

        assert_eq!(
            device.seen.borrow().as_slice(),
            &[
                (Ipv4Addr::new(100, 64, 0, 2), true, 100),
                (Ipv4Addr::new(100, 64, 0, 2), false, 250),
            ]
        );
    }

    #[test]
    fn tcp_device_updates_and_clears_relayed_peer_state() {
        let tcp = Tcp::new(crate::tcp::NetStack::<
            4,
            8,
            std::collections::VecDeque<Packet>,
        >::with_buffer_size(1, 64 * 1024));
        let peer = Ipv4Addr::new(100, 64, 0, 2);

        assert!(!tcp.is_peer_relayed(peer));
        Device::selected_data_egress(&tcp, peer, false, 100);
        assert!(tcp.is_peer_relayed(peer));
        Device::selected_data_egress(&tcp, peer, true, 200);
        assert!(!tcp.is_peer_relayed(peer));
        Device::selected_data_egress(&tcp, peer, false, 300);
        assert!(tcp.is_peer_relayed(peer));
        Device::clear_data_egress(&tcp);
        assert!(!tcp.is_peer_relayed(peer));
    }
}
