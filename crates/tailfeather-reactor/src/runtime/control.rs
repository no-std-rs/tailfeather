use super::*;
use core::fmt::Write as _;
use core::{future::Future, pin::Pin, task::Poll};
use heapless::String;
use tailfeather::control::{
    Hostinfo, MapRequest, RegisterRequest, RegisterResponse,
    transport::{self, MapEvent, MapStream},
};

fn map_error<E>(error: transport::Error<E>) -> Error {
    match error {
        transport::Error::Netmap(_)
        | transport::Error::ResponseTooLong
        | transport::Error::FrameTooLarge => "netmap rejected",
        _ => "map transport",
    }
}

fn persist<P: Network, S: State, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
) -> Result<(), Error> {
    for _ in 0..3 {
        let action = runtime
            .node
            .borrow_mut()
            .poll(runtime.network.now_millis())
            .map_err(|_| "node state")?;
        match action {
            Some(NodeAction::Control(ControlCommand::Disconnect)) => {
                let _ = runtime
                    .node
                    .borrow_mut()
                    .handle_control_event(ControlEvent::Disconnected);
            }
            Some(NodeAction::PersistState(state)) => {
                let saved = runtime.state.save(state.as_bytes()).is_ok();
                runtime
                    .node
                    .borrow_mut()
                    .persistence_result(state.generation(), saved)
                    .map_err(|_| "identity persistence")?;
                return if saved {
                    Ok(())
                } else {
                    Err("identity persistence")
                };
            }
            _ => return Err("expected identity persistence"),
        }
    }
    Err("identity persistence sequence")
}

pub(super) async fn run<P: Network, S: State, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
    reactor: &Reactor<&P>,
    buffers: &mut LinkBuffers,
    staging: &mut tailfeather::netmap::Netmap<PEERS>,
    working: &mut tailfeather::netmap::Netmap<PEERS>,
    map_updated: &impl Fn(),
) -> Result<(), Error> {
    let authority =
        Authority::parse(runtime.config.control_url, false).map_err(|_| "HTTPS authority")?;
    loop {
        if runtime.node.borrow().requires_persistence() {
            persist(runtime)?;
        }
        let action = runtime
            .node
            .borrow_mut()
            .poll(reactor.clock_millis())
            .map_err(|_| "node state")?;
        if !matches!(
            action,
            Some(NodeAction::Control(ControlCommand::Connect { .. }))
        ) {
            reactor.sleep(100).await;
            continue;
        }
        match session(
            runtime,
            reactor,
            &authority,
            buffers,
            staging,
            working,
            map_updated,
        )
        .await
        {
            Err(error @ ("registration rejected" | "netmap rejected")) => return Err(error),
            Err(_) => {
                runtime
                    .node
                    .borrow_mut()
                    .control_failed(reactor.clock_millis(), 0);
                reactor.sleep(1000).await;
            }
            Ok(()) => {}
        }
    }
}

fn hostinfo<'a>(config: &Config<'a>, preferred_derp: u16, report_no_derp: bool) -> Hostinfo<'a> {
    Hostinfo {
        hostname: config.hostname,
        os: config.os,
        version: concat!("tailfeather-reactor-", env!("CARGO_PKG_VERSION")),
        preferred_derp,
        report_no_derp,
        peer_api_port: config.peer_api_port,
        peer_api6_port: config.peer_api_port.filter(|_| config.peer_api_ipv6),
        ..Default::default()
    }
}

fn endpoints<P: Network, S: State, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
) -> Vec<String<32>, 8> {
    runtime
        .candidates
        .borrow()
        .iter()
        .map(|endpoint| {
            let mut text = String::new();
            write!(text, "{endpoint}").expect("IPv4 endpoint fits 32 bytes");
            text
        })
        .collect()
}

fn local_candidates<P: Network>(network: &P) -> Vec<SocketAddrV4, 8> {
    let Ok(endpoint) = network.local_endpoint() else {
        return Vec::new();
    };
    candidate_addresses(
        SocketAddrV4::new(
            network.interface_address().unwrap_or(*endpoint.ip()),
            endpoint.port(),
        ),
        |visit| network.visit_local_addresses(visit),
    )
}

fn candidate_addresses(
    fallback: SocketAddrV4,
    addresses: impl FnOnce(&mut dyn FnMut(Ipv4Addr)),
) -> Vec<SocketAddrV4, 8> {
    fn usable(address: Ipv4Addr) -> bool {
        !address.is_unspecified()
            && !address.is_loopback()
            && !address.is_multicast()
            && !address.is_broadcast()
            // Advertising the overlay itself cannot establish a UDP path.
            && (u32::from(address) & 0xffc0_0000) != 0x6440_0000
    }
    let keep_fallback = usable(*fallback.ip());
    // Keep half of the bounded advertisement for STUN-derived endpoints.
    let limit = 4 - usize::from(keep_fallback);
    let mut ips = Vec::<Ipv4Addr, 4>::new();
    addresses(&mut |address| {
        if !usable(address) || address == *fallback.ip() || ips.contains(&address) {
            return;
        }
        if ips.len() < limit {
            let _ = ips.push(address);
        } else if address < ips[limit - 1] {
            ips[limit - 1] = address;
        }
        ips.sort_unstable();
    });
    let mut candidates: Vec<SocketAddrV4, 8> = ips
        .into_iter()
        .map(|address| SocketAddrV4::new(address, fallback.port()))
        .collect();
    if keep_fallback || (candidates.is_empty() && fallback.ip().is_loopback()) {
        let _ = candidates.push(fallback);
    }
    candidates
}

/// Keep the complete HTTP operation alive even when discovery finishes during
/// a partial encrypted write. Only that operation can release its mutable
/// transport/staging borrows; discovery completion is retained for a boundary.
async fn drive_http<F: Future, D: Future>(
    operation: F,
    mut discovery: Pin<&mut D>,
    completed: &mut Option<D::Output>,
    discover: bool,
) -> F::Output {
    let mut operation = core::pin::pin!(operation);
    core::future::poll_fn(|cx| {
        if discover
            && completed.is_none()
            && let Poll::Ready(result) = discovery.as_mut().poll(cx)
        {
            *completed = Some(result);
        }
        operation.as_mut().poll(cx)
    })
    .await
}

fn validated_home<const PEERS: usize>(
    map: &tailfeather::netmap::Netmap<PEERS>,
    preferred: u16,
) -> u16 {
    if preferred != 0
        && map
            .derp
            .region(preferred)
            .is_some_and(|region| region.can_be_home())
    {
        preferred
    } else {
        tailfeather::stun::Selection::new(map).home()
    }
}

struct ClearProbe<'a>(&'a RefCell<Option<Probe>>);

impl Drop for ClearProbe<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().take();
    }
}

fn apply_map<P: Network, S: State, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
    staging: &mut tailfeather::netmap::Netmap<PEERS>,
    event: MapEvent,
) -> Result<(), Error> {
    if matches!(event, MapEvent::Applied) {
        runtime.enqueue(
            runtime
                .node
                .borrow_mut()
                .handle_control_event(ControlEvent::MapFinished {
                    lease: staging,
                    result: Ok(()),
                })
                .map_err(|_| "map state")?,
        );
        let address = runtime
            .node
            .borrow()
            .netmap()
            .addresses
            .iter()
            .find_map(|cidr| match cidr.address {
                core::net::IpAddr::V4(address) => Some(address),
                _ => None,
            })
            .ok_or("assigned IPv4")?;
        runtime.publish_status(Status {
            address: Some(address),
            error: None,
        });
    }
    Ok(())
}

/// Read-ahead for the control connection; bounds one adapter read.
const CONTROL_READ_AHEAD: usize = 512;
/// The long-poll is abandoned after this long without a map event or an
/// acknowledged endpoint update. Server keepalives arrive well within it.
const MAP_LIVENESS_MS: u64 = 90_000;
/// A completed STUN sweep is repeated after a random 20-26 s, map events or
/// not: the official client's periodic re-STUN interval, jittered so a fleet
/// does not sweep in lockstep.
const RESWEEP_MIN_MS: u64 = 20_000;
const RESWEEP_MAX_MS: u64 = 26_000;
/// When a direct peer falls back to DERP our NAT mapping may have changed, so
/// the sweep is repeated this soon after the previous one completed instead.
/// The floor bounds the STUN traffic a flapping peer can cause.
const TRIGGERED_RESWEEP_MS: u64 = 2_000;

async fn session<P: Network, S: State, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
    reactor: &Reactor<&P>,
    authority: &Authority,
    buffers: &mut LinkBuffers,
    staging: &mut tailfeather::netmap::Netmap<PEERS>,
    working: &mut tailfeather::netmap::Netmap<PEERS>,
    map_updated: &impl Fn(),
) -> Result<(), Error> {
    let config = &runtime.config;
    let mut host = String::<160>::new();
    write!(host, "{}:{}", authority.host(), authority.port())
        .map_err(|_| "control authority length")?;
    let key = {
        let mut stream = reactor
            .timeout(
                35_000,
                runtime.network.connect(
                    authority.host(),
                    authority.port(),
                    authority.host(),
                    config.control_ca_der,
                    buffers,
                ),
            )
            .await
            .map_err(|_| "key TLS deadline")??;
        let candidates = if config.relay_only {
            Vec::new()
        } else {
            local_candidates(runtime.network)
        };
        runtime.candidates(candidates);
        reactor
            .timeout(20_000, transport::fetch_server_key(&mut stream, &host))
            .await
            .map_err(|_| "key fetch deadline")?
            .map_err(|_| "key fetch")?
    };
    let mut stream = reactor
        .timeout(
            35_000,
            runtime.network.connect(
                authority.host(),
                authority.port(),
                authority.host(),
                config.control_ca_der,
                buffers,
            ),
        )
        .await
        .map_err(|_| "control TLS deadline")??;
    // The session drops its map read whenever discovery needs the
    // connection. Adapter reads need not be cancellation-safe, so one
    // persistent read feeds every protocol read for the connection's life.
    let (mut reader, writer) = stream.split();
    let ahead = read_ahead::ReadAhead::<CONTROL_READ_AHEAD>::new();
    let pipe = read_ahead::Pipe {
        ahead: &ahead,
        writer,
    };
    match select(
        control(
            runtime,
            reactor,
            &host,
            &key,
            pipe,
            staging,
            working,
            map_updated,
        ),
        ahead.pump(&mut reader),
    )
    .await
    {
        Either::First(result) => result,
        Either::Second(never) => match never {},
    }
}

#[allow(clippy::too_many_arguments)]
async fn control<P: Network, S: State, T: Read + Write, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
    reactor: &Reactor<&P>,
    host: &str,
    key: &tailfeather::keys::MachinePublic,
    stream: T,
    staging: &mut tailfeather::netmap::Netmap<PEERS>,
    working: &mut tailfeather::netmap::Netmap<PEERS>,
    map_updated: &impl Fn(),
) -> Result<(), Error> {
    let config = &runtime.config;
    let identity = runtime.node.borrow().identity().clone();
    let noise = reactor
        .timeout(
            20_000,
            transport::establish(stream, host, &identity, key, &mut runtime.network.rng()),
        )
        .await
        .map_err(|_| "control Noise deadline")?
        .map_err(|_| "control Noise")?;
    let mut http = reactor
        .timeout(20_000, noise.into_https2())
        .await
        .map_err(|_| "HTTP/2 deadline")?
        .map_err(|_| "HTTP/2")?;
    let public = identity.node.public();
    let disco = identity.disco.public();
    let mut body = zeroize::Zeroizing::new([0; 2048]);
    let len = {
        let node = runtime.node.borrow();
        RegisterRequest {
            version: tailfeather::control::CAPABILITY_VERSION,
            node_key: &public,
            old_node_key: node.rotation_old_node_key(),
            auth_key: node.registration_auth_key(config.auth_key),
            hostinfo: hostinfo(config, 0, false),
            ephemeral: config.ephemeral,
        }
        .write(&mut body[..])
        .map_err(|_| "registration size")?
        .len()
    };
    runtime
        .node
        .borrow_mut()
        .set_registration_body(&body[..len])
        .map_err(|_| "registration body")?;
    if !matches!(
        runtime
            .node
            .borrow_mut()
            .handle_control_event(ControlEvent::Connected)
            .map_err(|_| "control state")?,
        Some(NodeAction::Control(ControlCommand::Register { .. }))
    ) {
        return Err("registration transition");
    }
    let mut response = [0; 4096];
    let (status, len) = reactor
        .timeout(
            30_000,
            http.request(
                "POST",
                tailfeather::control::register::PATH,
                host,
                &body[..len],
                &mut response,
            ),
        )
        .await
        .map_err(|_| "registration deadline")?
        .map_err(|_| "registration request")?;
    body.fill(0);
    if matches!(status, 408 | 429) || status >= 500 {
        return Err("registration unavailable");
    }
    let result = RegisterResponse::parse(
        core::str::from_utf8(&response[..len]).map_err(|_| "registration encoding")?,
    );
    if status != 200 || !result.is_success() {
        return Err("registration rejected");
    }
    if result.node_key_expired {
        runtime
            .node
            .borrow_mut()
            .stage_node_key_rotation(&mut runtime.network.rng())
            .map_err(|_| "key rotation")?;
        return Ok(());
    }
    runtime.enqueue(
        runtime
            .node
            .borrow_mut()
            .handle_control_event(ControlEvent::Registered)
            .map_err(|_| "registration state")?,
    );
    if runtime.node.borrow().requires_persistence() {
        return Ok(());
    }
    let texts = endpoints(runtime);
    let refs: Vec<&str, 8> = texts.iter().map(|text| text.as_str()).collect();
    let request = MapRequest {
        version: tailfeather::control::CAPABILITY_VERSION,
        node_key: &public,
        disco_key: &disco,
        hostinfo: hostinfo(config, 0, false),
        stream: true,
        omit_peers: false,
        read_only: false,
        endpoints: &refs,
    };
    let request = request
        .write(&mut body[..])
        .map_err(|_| "map request size")?;
    // Keep the map in the session's persistent storage. Returning the complete
    // bounded map through start's future duplicates it in nested poll frames.
    let mut maps = MapStream::<PEERS>::new();
    reactor
        .timeout(
            30_000,
            MapStream::start_in(&mut maps, &mut http, host, request),
        )
        .await
        .map_err(|_| "map start deadline")?
        .map_err(|_| "map start")?;
    let mut transport = Http2Maps {
        http: &mut http,
        maps: &mut maps,
        staging,
        working,
        host,
    };
    follow(
        runtime,
        reactor,
        &mut transport,
        || discover_home(runtime, reactor),
        &public,
        &disco,
        &mut body[..],
        map_updated,
    )
    .await
}

/// The map and endpoint operations of one established control session.
#[allow(async_fn_in_trait)]
trait MapTransport<const PEERS: usize> {
    /// See [`MapStream::has_pending_update`].
    fn has_pending_update(&self) -> bool;
    fn staging(&mut self) -> &mut tailfeather::netmap::Netmap<PEERS>;
    /// Wait for map input without consuming it or writing. Cancellation-safe.
    async fn wait_input(&mut self) -> Result<(), Error>;
    /// Read the next map event. Not cancellation-safe.
    async fn next(&mut self) -> Result<MapEvent, Error>;
    /// Send one non-streaming endpoint update. Not cancellation-safe.
    async fn update(&mut self, request: &[u8]) -> Result<(), Error>;
}

struct Http2Maps<'a, T, const PEERS: usize> {
    http: &'a mut transport::Http2<T>,
    maps: &'a mut MapStream<PEERS>,
    staging: &'a mut tailfeather::netmap::Netmap<PEERS>,
    working: &'a mut tailfeather::netmap::Netmap<PEERS>,
    host: &'a str,
}

impl<T: Read + Write, const PEERS: usize> MapTransport<PEERS> for Http2Maps<'_, T, PEERS> {
    fn has_pending_update(&self) -> bool {
        self.maps.has_pending_update()
    }
    fn staging(&mut self) -> &mut tailfeather::netmap::Netmap<PEERS> {
        self.staging
    }
    async fn wait_input(&mut self) -> Result<(), Error> {
        self.maps.wait_input(self.http).await.map_err(map_error)
    }
    async fn next(&mut self) -> Result<MapEvent, Error> {
        self.maps
            .next(self.http, self.staging, self.working)
            .await
            .map_err(map_error)
    }
    async fn update(&mut self, request: &[u8]) -> Result<(), Error> {
        transport::send_endpoint_update(
            self.http,
            self.maps,
            self.staging,
            self.working,
            self.host,
            request,
        )
        .await
        .map_err(map_error)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Wake {
    /// Map input is buffered or queued.
    Input,
    /// The sweep completed while the map stream was quiet.
    Discovered,
    /// The re-sweep deadline passed while the map stream was quiet.
    Resweep,
    /// An early re-sweep was requested; the deadline must be recomputed.
    Requested,
}

/// Wait on a quiet map stream until input arrives, the sweep completes, or the
/// re-sweep deadline passes. Only the cancellation-safe input wait is
/// dropped; no map event is consumed and nothing is written here.
async fn wait_map<C: Clock, T: MapTransport<PEERS>, D: Future, const PEERS: usize>(
    reactor: &Reactor<C>,
    maps: &mut T,
    mut discovery: Pin<&mut D>,
    completed: &mut Option<D::Output>,
    resweep_at: Option<u64>,
    dead_at: u64,
    requested: &Signal<NoopRawMutex, ()>,
) -> Result<Wake, Error> {
    let mut input = core::pin::pin!(maps.wait_input());
    let mut request = core::pin::pin!(requested.wait());
    let mut resweep = core::pin::pin!(async {
        match resweep_at {
            Some(at) => reactor.sleep_until(at).await,
            None => core::future::pending().await,
        }
    });
    let mut dead = core::pin::pin!(reactor.sleep_until(dead_at));
    core::future::poll_fn(|cx| {
        let discovered = completed.is_none()
            && match discovery.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    *completed = Some(result);
                    true
                }
                Poll::Pending => false,
            };
        // Queued or buffered map input wins: a newer staged map must be
        // applied before anything is published from the active one.
        if let Poll::Ready(result) = input.as_mut().poll(cx) {
            return Poll::Ready(result.map(|()| Wake::Input));
        }
        if discovered {
            return Poll::Ready(Ok(Wake::Discovered));
        }
        if resweep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(Wake::Resweep));
        }
        if request.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(Wake::Requested));
        }
        if dead.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err("map timeout"));
        }
        Poll::Pending
    })
    .await
}

/// Follow an established map stream: apply map events, run STUN sweeps and
/// publish endpoint/home changes as soon as they are known.
#[allow(clippy::too_many_arguments)]
async fn follow<P, S, T, D, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
    reactor: &Reactor<&P>,
    maps: &mut T,
    mut sweep: impl FnMut() -> D,
    public: &tailfeather::keys::NodePublic,
    disco: &tailfeather::keys::DiscoPublic,
    body: &mut [u8],
    map_updated: &impl Fn(),
) -> Result<(), Error>
where
    P: Network,
    S: State,
    T: MapTransport<PEERS>,
    D: Future<Output = u16>,
{
    let config = &runtime.config;
    let mut home = 0;
    let mut published_home = None;
    let mut published_generation = 0;
    let mut bootstrapped = false;
    // Interrupting a quiet read for discovery does not extend map liveness.
    let mut alive_at = reactor.clock_millis();
    // When the current sweep's successor is due, relative to its completion.
    let resweep_after = || {
        if runtime.restun_requested.get() {
            return TRIGGERED_RESWEEP_MS;
        }
        let mut jitter = [0; 2];
        Rng::fill_bytes(&mut runtime.network.rng(), &mut jitter);
        RESWEEP_MIN_MS
            + u64::from(u16::from_le_bytes(jitter)) % (RESWEEP_MAX_MS - RESWEEP_MIN_MS + 1)
    };
    loop {
        // This sweep observes the network as of now: any earlier request is
        // answered by it.
        runtime.restun_requested.set(false);
        let mut interval = resweep_after();
        // One sweep remains pinned across map reads and endpoint writes. Its
        // body is not polled until the initial map's fallback home/local
        // endpoints have been published successfully.
        let sweep = sweep();
        let mut discovery = core::pin::pin!(async move {
            let measured = sweep.await;
            (measured, reactor.clock_millis())
        });
        let mut completed = None;
        loop {
            let wake = if bootstrapped {
                if runtime.restun_requested.get() {
                    interval = interval.min(TRIGGERED_RESWEEP_MS);
                }
                let resweep_at = completed
                    .as_ref()
                    .map(|(_, at): &(u16, u64)| at.saturating_add(interval));
                wait_map(
                    reactor,
                    maps,
                    discovery.as_mut(),
                    &mut completed,
                    resweep_at,
                    alive_at.saturating_add(MAP_LIVENESS_MS),
                    &runtime.restun,
                )
                .await?
            } else {
                Wake::Input
            };
            match wake {
                Wake::Resweep => break,
                Wake::Requested => continue,
                // Input was neither buffered nor queued, so no newer map is
                // staged: the active map is a coherent snapshot to publish from.
                Wake::Discovered => debug_assert!(!maps.has_pending_update()),
                Wake::Input => {
                    if !maps.has_pending_update() {
                        runtime.node.borrow().seed_staging(maps.staging());
                    }
                    // Input (a partial document, a PING) is not a map event:
                    // the read keeps the session's absolute liveness deadline.
                    let remaining = alive_at
                        .saturating_add(MAP_LIVENESS_MS)
                        .saturating_sub(reactor.clock_millis());
                    let event = drive_http(
                        reactor.timeout(remaining, maps.next()),
                        discovery.as_mut(),
                        &mut completed,
                        bootstrapped,
                    )
                    .await
                    .map_err(|_| "map timeout")??;
                    alive_at = reactor.clock_millis();
                    if matches!(event, MapEvent::Applied) {
                        map_updated();
                    }
                    apply_map(runtime, maps.staging(), event)?;
                    if maps.has_pending_update() {
                        // A queued keepalive can precede an already parsed
                        // Applied event. Consume it before selecting/publishing
                        // from the old active map, preserving the staging lease.
                        crate::exec::yield_now().await;
                        continue;
                    }
                    if !bootstrapped && !matches!(event, MapEvent::Applied) {
                        crate::exec::yield_now().await;
                        continue;
                    }
                }
            }

            loop {
                // A sweep can finish against a map that has since changed. Never
                // select a removed/ineligible home, including a stale fallback.
                let measured = completed.as_ref().map_or(home, |(measured, _)| *measured);
                home = validated_home(runtime.node.borrow().netmap(), measured);
                runtime
                    .node
                    .borrow_mut()
                    .prefer_derp(home)
                    .map_err(|_| "home relay")?;
                let generation = runtime.candidate_generation.get();
                if published_home != Some(home) || published_generation != generation {
                    let texts = endpoints(runtime);
                    let refs: Vec<&str, 8> = texts.iter().map(|text| text.as_str()).collect();
                    let request = MapRequest {
                        version: tailfeather::control::CAPABILITY_VERSION,
                        node_key: public,
                        disco_key: disco,
                        hostinfo: hostinfo(config, home, home == 0),
                        stream: false,
                        omit_peers: true,
                        read_only: false,
                        endpoints: &refs,
                    };
                    let request = request
                        .write(&mut body[..])
                        .map_err(|_| "endpoint request size")?;
                    if !maps.has_pending_update() {
                        runtime.node.borrow().seed_staging(maps.staging());
                    }
                    let was_complete = completed.is_some();
                    drive_http(
                        reactor.timeout(30_000, maps.update(request)),
                        discovery.as_mut(),
                        &mut completed,
                        bootstrapped,
                    )
                    .await
                    .map_err(|_| "endpoint update deadline")??;
                    alive_at = reactor.clock_millis();
                    // Discovery may have changed candidates while the old snapshot
                    // was being sent. Acknowledge only the generation actually sent.
                    published_home = Some(home);
                    published_generation = generation;
                    // The transport is free here. If discovery finished during this
                    // write, publish its now-known snapshot before parking another
                    // map read, unless the update already queued a newer map.
                    // Only one Pending -> Complete transition exists per sweep, so
                    // at most one additional publication is made at this boundary.
                    if !was_complete && completed.is_some() && !maps.has_pending_update() {
                        bootstrapped = true;
                        continue;
                    }
                }
                bootstrapped = true;
                break;
            }
            if completed
                .as_ref()
                .is_some_and(|(_, at)| reactor.clock_millis() >= at.saturating_add(interval))
            {
                break;
            }
            crate::exec::yield_now().await;
        }
    }
}

async fn discover_home<P: Network, S: State, const PEERS: usize, const A: usize>(
    runtime: &Runtime<'_, P, S, PEERS, A>,
    reactor: &Reactor<&P>,
) -> u16 {
    let _clear_probe = ClearProbe(&runtime.probe);
    let mut selection = tailfeather::stun::Selection::new(runtime.node.borrow().netmap());
    if runtime.config.relay_only {
        return selection.home();
    }
    let deadline = reactor.clock_millis().saturating_add(12_000);
    let mut candidates = local_candidates(runtime.network);
    let mut index = 0;
    'regions: loop {
        let region = runtime
            .node
            .borrow()
            .netmap()
            .derp
            .iter()
            .nth(index)
            .cloned();
        let Some(region) = region else {
            break;
        };
        index += 1;
        for relay in region.nodes.iter().filter(|relay| relay.stun_port != 0) {
            let remaining = deadline.saturating_sub(reactor.clock_millis());
            let addresses = match reactor
                .timeout(remaining, runtime.network.resolve(&relay.host_name))
                .await
            {
                Ok(Ok(addresses)) => addresses,
                Ok(Err(_)) => continue,
                Err(_) => break 'regions,
            };
            for address in addresses {
                let now = reactor.clock_millis();
                if now >= deadline {
                    break 'regions;
                }
                let mut transaction = [0; 12];
                Rng::fill_bytes(&mut runtime.network.rng(), &mut transaction);
                let server = SocketAddrV4::new(address, relay.stun_port);
                runtime.probed.reset();
                *runtime.probe.borrow_mut() = Some(Probe {
                    transaction,
                    server,
                    received: None,
                });
                let probe = async {
                    runtime
                        .network
                        .send(&tailfeather::stun::request(transaction), server)
                        .await?;
                    loop {
                        if let Some(received) = runtime
                            .probe
                            .borrow()
                            .as_ref()
                            .and_then(|probe| probe.received)
                        {
                            return Ok::<_, Error>(received);
                        }
                        runtime.probed.wait().await;
                    }
                };
                if let Ok(Ok(mapped)) = reactor.timeout((deadline - now).min(200), probe).await {
                    if !candidates.contains(&mapped) {
                        let _ = candidates.push(mapped);
                    }
                    selection.record(&region, reactor.clock_millis().saturating_sub(now), mapped);
                }
                runtime.probe.borrow_mut().take();
            }
        }
    }
    runtime.candidates(candidates);
    selection.home()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::task::{Context, Waker};
    /// Session scheduling against the std-only runtime fixtures.
    #[cfg(feature = "std")]
    mod session {
        use super::*;
        use std::{boxed::Box, collections::VecDeque, string::String as Text, vec::Vec as List};

        /// A control session after map start: map events and endpoint updates are
        /// scripted, and every operation is logged in order.
        struct ScriptedMaps<'a> {
            staging: Box<tailfeather::netmap::Netmap<2>>,
            events: &'a RefCell<VecDeque<MapEvent>>,
            /// Input that never completes a map event (a PING, a stalled
            /// partial document).
            unfinished: &'a Cell<bool>,
            log: &'a RefCell<List<Text>>,
        }

        impl MapTransport<2> for ScriptedMaps<'_> {
            fn has_pending_update(&self) -> bool {
                false
            }
            fn staging(&mut self) -> &mut tailfeather::netmap::Netmap<2> {
                &mut self.staging
            }
            async fn wait_input(&mut self) -> Result<(), Error> {
                core::future::poll_fn(|_| {
                    if self.events.borrow().is_empty() && !self.unfinished.get() {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(()))
                    }
                })
                .await
            }
            async fn next(&mut self) -> Result<MapEvent, Error> {
                let event = core::future::poll_fn(|_| match self.events.borrow_mut().pop_front() {
                    Some(event) => Poll::Ready(event),
                    None => Poll::Pending,
                })
                .await;
                if event == MapEvent::Applied {
                    self.staging.addresses.clear();
                    self.staging
                        .addresses
                        .push(tailfeather::netmap::Cidr::parse("100.64.0.1/32").unwrap())
                        .unwrap();
                }
                self.log.borrow_mut().push(std::format!("map {event:?}"));
                Ok(event)
            }
            async fn update(&mut self, request: &[u8]) -> Result<(), Error> {
                let request = core::str::from_utf8(request).unwrap();
                let start = request.find("\"Endpoints\":").unwrap();
                let end = start + request[start..].find(']').unwrap() + 1;
                self.log
                    .borrow_mut()
                    .push(std::format!("publish {}", &request[start..end]));
                Ok(())
            }
        }

        struct Fixture {
            clock: Cell<u64>,
            events: RefCell<VecDeque<MapEvent>>,
            log: RefCell<List<Text>>,
            /// Sweep `n` (1-based) starts when first polled and completes once
            /// `finished >= n`, reporting the current NAT `mapping`.
            started: Cell<usize>,
            finished: Cell<usize>,
            mapping: Cell<u16>,
            unfinished: Cell<bool>,
            /// Raise the runtime's early re-sweep request before the next poll.
            restun: Cell<bool>,
            /// Number of times `map_updated` fired on `MapEvent::Applied`.
            map_updates: Cell<usize>,
        }

        impl Fixture {
            fn log(&self) -> List<Text> {
                self.log.borrow().clone()
            }
            fn map_events(&self) -> usize {
                self.log()
                    .iter()
                    .filter(|entry| entry.starts_with("map"))
                    .count()
            }
        }

        /// Run `test` against [`follow`] after the stream's initial map, with no
        /// further map events unless the test queues them.
        fn with_session(
            test: impl FnOnce(&mut dyn FnMut() -> Poll<Result<(), Error>>, &Fixture) + Send + 'static,
        ) {
            std::thread::Builder::new()
                .stack_size(32 * 1024 * 1024)
                .spawn(move || {
                    use crate::runtime::tests::{MemoryState, Offline, config};
                    use tailfeather::keys::Identity;
                    let network = Offline(Cell::new(0), RefCell::new(List::new()));
                    let state = MemoryState::default();
                    let mut config = config();
                    config.relay_only = false;
                    let authority = Authority::parse(config.control_url, false)
                        .unwrap()
                        .digest();
                    let mut node = Box::new(Node::<2>::factory_reset_for_authority(
                        Identity::generate(&mut crate::native::OsRng),
                        1,
                        authority,
                    ));
                    let generation = match node.poll(0).unwrap().unwrap() {
                        NodeAction::PersistState(state) => state.generation(),
                        _ => unreachable!(),
                    };
                    node.persistence_result(generation, true).unwrap();
                    let identity = node.identity().clone();
                    let runtime =
                        Runtime::<_, _, 2, 8>::new(config, &mut node, &network, &state).unwrap();
                    let reactor = Reactor::with_clock(&network);
                    let fixture = Fixture {
                        clock: Cell::new(0),
                        events: RefCell::new(VecDeque::from([MapEvent::Applied])),
                        log: RefCell::new(List::new()),
                        started: Cell::new(0),
                        finished: Cell::new(0),
                        mapping: Cell::new(45_000),
                        unfinished: Cell::new(false),
                        restun: Cell::new(false),
                        map_updates: Cell::new(0),
                    };
                    let mut maps = ScriptedMaps {
                        staging: Box::new(tailfeather::netmap::Netmap::new()),
                        events: &fixture.events,
                        unfinished: &fixture.unfinished,
                        log: &fixture.log,
                    };
                    let (public, disco) = (identity.node.public(), identity.disco.public());
                    let mut body = [0; 2048];
                    let sweep = || {
                        let (runtime, fixture) = (&runtime, &fixture);
                        async move {
                            fixture.started.set(fixture.started.get() + 1);
                            let sweep = fixture.started.get();
                            core::future::poll_fn(|_| {
                                if fixture.finished.get() >= sweep {
                                    Poll::Ready(())
                                } else {
                                    Poll::Pending
                                }
                            })
                            .await;
                            let mut candidates = Vec::new();
                            let mapped = SocketAddrV4::new(
                                Ipv4Addr::new(198, 18, 0, 3),
                                fixture.mapping.get(),
                            );
                            candidates.push(mapped).unwrap();
                            runtime.candidates(candidates);
                            0
                        }
                    };
                    let on_map_updated = || {
                        fixture.map_updates.set(fixture.map_updates.get() + 1);
                    };
                    let mut session = core::pin::pin!(follow(
                        &runtime,
                        &reactor,
                        &mut maps,
                        sweep,
                        &public,
                        &disco,
                        &mut body,
                        &on_map_updated,
                    ));
                    let mut context = Context::from_waker(Waker::noop());
                    // Poll past cooperative yields until the session blocks.
                    let mut poll = || {
                        network.0.set(fixture.clock.get());
                        if fixture.restun.take() {
                            runtime.restun_requested.set(true);
                            runtime.restun.signal(());
                        }
                        for _ in 0..16 {
                            if let Poll::Ready(result) = session.as_mut().poll(&mut context) {
                                return Poll::Ready(result);
                            }
                        }
                        Poll::Pending
                    };
                    test(&mut poll, &fixture);
                })
                .unwrap()
                .join()
                .unwrap();
        }

        #[test]
        fn map_updated_fires_on_applied_maps_and_not_keepalives() {
            with_session(|poll, fixture| {
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.map_updates.get(),
                    1,
                    "initial MapEvent::Applied must invalidate cached egress"
                );
                fixture.events.borrow_mut().push_back(MapEvent::KeepAlive);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.map_updates.get(),
                    1,
                    "keepalives must not trigger map_updated"
                );
                fixture.events.borrow_mut().push_back(MapEvent::Applied);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.map_updates.get(),
                    2,
                    "every subsequent MapEvent::Applied must trigger map_updated"
                );
            });
        }

        #[test]
        fn a_sweep_completing_during_a_quiet_map_read_is_published_without_a_map_event() {
            with_session(|poll, fixture| {
                assert!(poll().is_pending());
                // The initial map's fallback endpoints are published first; only
                // then does the sweep start, beside a quiet pending map read.
                assert_eq!(fixture.log(), ["map Applied", "publish \"Endpoints\":[]"]);
                assert_eq!(fixture.started.get(), 1);
                fixture.finished.set(1);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.log(),
                    [
                        "map Applied",
                        "publish \"Endpoints\":[]",
                        "publish \"Endpoints\":[\"198.18.0.3:45000\"]"
                    ],
                    "the completed sweep must be published while the map stream is quiet"
                );
            });
        }

        #[test]
        fn a_re_sweep_starts_at_its_deadline_without_a_map_event() {
            with_session(|poll, fixture| {
                fixture.finished.set(1);
                assert!(poll().is_pending());
                assert_eq!(fixture.started.get(), 1);
                // The NAT mapping changes after the first sweep.
                fixture.mapping.set(46_000);
                fixture.clock.set(RESWEEP_MIN_MS - 1);
                assert!(poll().is_pending());
                assert_eq!(fixture.started.get(), 1);
                fixture.clock.set(RESWEEP_MAX_MS);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.started.get(),
                    2,
                    "the re-sweep must start at its deadline, not at the next map event"
                );
                fixture.finished.set(2);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.log().last().unwrap(),
                    "publish \"Endpoints\":[\"198.18.0.3:46000\"]"
                );
                assert_eq!(fixture.map_events(), 1);
            });
        }

        #[test]
        fn a_lost_direct_path_re_sweeps_early_and_publishes_the_new_mapping() {
            with_session(|poll, fixture| {
                fixture.finished.set(1);
                assert!(poll().is_pending());
                assert_eq!(fixture.started.get(), 1);
                // The NAT moves us; a direct peer falls back to DERP.
                fixture.mapping.set(46_000);
                fixture.clock.set(1_000);
                fixture.restun.set(true);
                assert!(poll().is_pending());
                // The early sweep still keeps its floor after the last one.
                assert_eq!(fixture.started.get(), 1);
                fixture.clock.set(TRIGGERED_RESWEEP_MS);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.started.get(),
                    2,
                    "a lost direct path must not wait for the periodic re-sweep"
                );
                fixture.finished.set(2);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.log().last().unwrap(),
                    "publish \"Endpoints\":[\"198.18.0.3:46000\"]"
                );
                // The request was answered: the next sweep is periodic again.
                fixture.clock.set(TRIGGERED_RESWEEP_MS * 3);
                assert!(poll().is_pending());
                assert_eq!(fixture.started.get(), 2);
                assert_eq!(fixture.map_events(), 1);
            });
        }

        #[test]
        fn queued_map_input_is_applied_before_a_completed_sweep_is_published() {
            with_session(|poll, fixture| {
                assert!(poll().is_pending());
                fixture.events.borrow_mut().push_back(MapEvent::Applied);
                fixture.finished.set(1);
                assert!(poll().is_pending());
                assert_eq!(
                    fixture.log()[2..],
                    [
                        "map Applied",
                        "publish \"Endpoints\":[\"198.18.0.3:45000\"]"
                    ]
                );
            });
        }

        #[test]
        fn interrupted_quiet_reads_do_not_extend_map_liveness() {
            with_session(|poll, fixture| {
                // Sweeps complete at once with an unchanged mapping, so repeated
                // re-sweeps interrupt the quiet map read without publishing.
                fixture.finished.set(usize::MAX);
                assert!(poll().is_pending());
                let publications = fixture.log().len();
                for now in (RESWEEP_MAX_MS..MAP_LIVENESS_MS).step_by(10_000) {
                    fixture.clock.set(now);
                    assert!(poll().is_pending());
                }
                assert!(fixture.started.get() >= 3);
                fixture.clock.set(MAP_LIVENESS_MS - 1);
                assert!(poll().is_pending());
                fixture.clock.set(MAP_LIVENESS_MS);
                assert_eq!(poll(), Poll::Ready(Err("map timeout")));
                assert_eq!(fixture.log().len(), publications);
                assert_eq!(fixture.map_events(), 1);
            });
        }

        #[test]
        fn input_without_a_map_event_keeps_the_absolute_liveness_deadline() {
            with_session(|poll, fixture| {
                assert!(poll().is_pending());
                fixture.clock.set(MAP_LIVENESS_MS - 10_000);
                fixture.unfinished.set(true);
                assert!(poll().is_pending());
                fixture.clock.set(MAP_LIVENESS_MS - 1);
                assert!(poll().is_pending());
                fixture.clock.set(MAP_LIVENESS_MS);
                assert_eq!(poll(), Poll::Ready(Err("map timeout")));
            });
        }
    }

    #[test]
    fn bootstrap_http_completes_before_discovery_is_polled() {
        let polls = Cell::new(0);
        let mut discovery = core::pin::pin!(core::future::poll_fn(|_| {
            polls.set(polls.get() + 1);
            Poll::Ready(17)
        }));
        let mut completed = None;
        let mut operation = core::pin::pin!(drive_http(
            async { "bootstrap published" },
            discovery.as_mut(),
            &mut completed,
            false,
        ));
        assert_eq!(
            operation
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready("bootstrap published")
        );
        assert_eq!(polls.get(), 0);
    }

    #[test]
    fn a_later_map_completes_while_the_same_discovery_remains_pending() {
        let probes = Cell::new(0);
        let finish = Cell::new(false);
        let mut discovery = core::pin::pin!(core::future::poll_fn(|_| {
            probes.set(probes.get() + 1);
            if finish.get() {
                Poll::Ready(17)
            } else {
                Poll::Pending
            }
        }));
        let mut completed = None;
        let mut context = Context::from_waker(Waker::noop());
        {
            let mut map = core::pin::pin!(drive_http(
                async { MapEvent::Applied },
                discovery.as_mut(),
                &mut completed,
                true,
            ));
            assert_eq!(
                map.as_mut().poll(&mut context),
                Poll::Ready(MapEvent::Applied)
            );
        }
        assert_eq!(probes.get(), 1);
        assert_eq!(completed, None);
        finish.set(true);
        {
            let mut next_map = core::pin::pin!(drive_http(
                async { MapEvent::KeepAlive },
                discovery.as_mut(),
                &mut completed,
                true,
            ));
            assert_eq!(
                next_map.as_mut().poll(&mut context),
                Poll::Ready(MapEvent::KeepAlive)
            );
        }
        assert_eq!(probes.get(), 2);
        assert_eq!(completed, Some(17));
        // Completed futures must never be polled again at later boundaries.
        let mut next_map = core::pin::pin!(drive_http(
            async { MapEvent::Applied },
            discovery.as_mut(),
            &mut completed,
            true,
        ));
        assert_eq!(
            next_map.as_mut().poll(&mut context),
            Poll::Ready(MapEvent::Applied)
        );
        assert_eq!(probes.get(), 2);
    }

    #[test]
    fn discovery_completion_does_not_cancel_a_partial_http_operation() {
        struct PartialWriter<'a> {
            allow_tail: &'a Cell<bool>,
            bytes: std::vec::Vec<u8>,
        }
        impl embedded_io_async::ErrorType for PartialWriter<'_> {
            type Error = core::convert::Infallible;
        }
        impl Write for PartialWriter<'_> {
            async fn write(&mut self, bytes: &[u8]) -> Result<usize, Self::Error> {
                core::future::poll_fn(|_| {
                    if !self.bytes.is_empty() && !self.allow_tail.get() {
                        return Poll::Pending;
                    }
                    let amount = bytes.len().min(2);
                    self.bytes.extend_from_slice(&bytes[..amount]);
                    Poll::Ready(Ok(amount))
                })
                .await
            }
            async fn flush(&mut self) -> Result<(), Self::Error> {
                Ok(())
            }
        }
        struct OperationGuard<'a> {
            finished: &'a Cell<bool>,
            abandoned: &'a Cell<bool>,
        }
        impl Drop for OperationGuard<'_> {
            fn drop(&mut self) {
                if !self.finished.get() {
                    self.abandoned.set(true);
                }
            }
        }
        let allow_tail = Cell::new(false);
        let discovery_ready = Cell::new(false);
        let discovery_polls = Cell::new(0);
        let finished = Cell::new(false);
        let abandoned = Cell::new(false);
        let starts = Cell::new(0);
        let mut writer = PartialWriter {
            allow_tail: &allow_tail,
            bytes: std::vec::Vec::new(),
        };
        let mut discovery = core::pin::pin!(core::future::poll_fn(|_| {
            discovery_polls.set(discovery_polls.get() + 1);
            if discovery_ready.get() {
                Poll::Ready(17)
            } else {
                Poll::Pending
            }
        }));
        let mut completed = None;
        let mut context = Context::from_waker(Waker::noop());
        {
            let operation = async {
                starts.set(starts.get() + 1);
                let _guard = OperationGuard {
                    finished: &finished,
                    abandoned: &abandoned,
                };
                writer.write_all(b"one encrypted record").await.unwrap();
                finished.set(true);
                MapEvent::Applied
            };
            let mut operation = core::pin::pin!(drive_http(
                operation,
                discovery.as_mut(),
                &mut completed,
                true
            ));
            assert_eq!(operation.as_mut().poll(&mut context), Poll::Pending);
            discovery_ready.set(true);
            assert_eq!(operation.as_mut().poll(&mut context), Poll::Pending);
            assert!(!abandoned.get());
            assert!(!finished.get());
            allow_tail.set(true);
            assert_eq!(
                operation.as_mut().poll(&mut context),
                Poll::Ready(MapEvent::Applied)
            );
        }
        assert!(!abandoned.get());
        assert_eq!(starts.get(), 1);
        assert_eq!(discovery_polls.get(), 2);
        assert_eq!(completed, Some(17));
        assert_eq!(writer.bytes, b"one encrypted record");
    }

    #[test]
    fn endpoint_ack_keeps_a_newly_discovered_generation_dirty() {
        let generation = Cell::new(0);
        let discovery_ready = Cell::new(false);
        let update_ready = Cell::new(false);
        let discovery_polls = Cell::new(0);
        let mut discovery = core::pin::pin!(core::future::poll_fn(|_| {
            discovery_polls.set(discovery_polls.get() + 1);
            if discovery_ready.get() {
                generation.set(1);
                Poll::Ready(23)
            } else {
                Poll::Pending
            }
        }));
        let sent_generation = generation.get();
        let mut completed = None;
        let mut context = Context::from_waker(Waker::noop());
        {
            let update = core::future::poll_fn(|_| {
                if update_ready.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            let mut update =
                core::pin::pin!(drive_http(update, discovery.as_mut(), &mut completed, true));
            assert_eq!(update.as_mut().poll(&mut context), Poll::Pending);
            discovery_ready.set(true);
            assert_eq!(update.as_mut().poll(&mut context), Poll::Pending);
            update_ready.set(true);
            assert_eq!(update.as_mut().poll(&mut context), Poll::Ready(()));
        }
        assert_eq!(completed, Some(23));
        let acknowledged_generation = sent_generation;
        assert_ne!(acknowledged_generation, generation.get());
        // With no pending map operation, the retained completion can drive the
        // second endpoint request immediately, without repolling the sweep or
        // waiting for another map notification.
        {
            let mut update = core::pin::pin!(drive_http(
                async { generation.get() },
                discovery.as_mut(),
                &mut completed,
                true,
            ));
            assert_eq!(update.as_mut().poll(&mut context), Poll::Ready(1));
        }
        assert_eq!(discovery_polls.get(), 2);
    }

    #[test]
    fn a_result_from_an_old_map_cannot_restore_a_removed_or_ineligible_home() {
        use tailfeather::netmap::{DerpNode, DerpRegion, Netmap};
        let mut map = Netmap::<1>::new();
        let relay = DerpNode {
            host_name: String::try_from("relay.invalid").unwrap(),
            cert_name: None,
            port: 443,
            stun_port: 3478,
        };
        let mut region = DerpRegion {
            id: 23,
            code: String::new(),
            no_measure_no_home: false,
            nodes: tailfeather::BoundedVec::new(),
        };
        region.nodes.push(relay).unwrap();
        map.derp.insert(region.clone()).unwrap();
        assert_eq!(validated_home(&map, 17), 23);
        assert_eq!(validated_home(&map, 0), 23);
        region.no_measure_no_home = true;
        map.derp.insert(region).unwrap();
        assert_eq!(validated_home(&map, 23), 0);
        map.derp.clear();
        assert_eq!(validated_home(&map, 17), 0);
    }

    #[test]
    fn abandoning_a_session_clears_its_pending_stun_probe() {
        let probe = RefCell::new(Some(Probe {
            transaction: [17; 12],
            server: "192.0.2.1:3478".parse().unwrap(),
            received: None,
        }));
        {
            let mut sweep = core::pin::pin!(async {
                let _clear = ClearProbe(&probe);
                core::future::pending::<()>().await;
            });
            assert_eq!(
                sweep.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            );
            assert!(probe.borrow().is_some());
        }
        assert!(probe.borrow().is_none());
    }

    #[test]
    fn local_interfaces_share_the_data_port_and_leave_room_for_stun() {
        let candidates = candidate_addresses("192.168.6.3:41641".parse().unwrap(), |visit| {
            for text in [
                "127.0.0.1",
                "0.0.0.0",
                "224.0.0.1",
                "255.255.255.255",
                "100.64.1.1",
                "192.168.6.3",
                "10.203.0.1",
                "10.203.0.1",
                "10.203.1.1",
                "10.88.0.1",
                "172.16.0.1",
            ] {
                visit(text.parse().unwrap());
            }
        });
        assert_eq!(
            candidates.as_slice(),
            &[
                "10.88.0.1:41641",
                "10.203.0.1:41641",
                "10.203.1.1:41641",
                "192.168.6.3:41641"
            ]
            .map(|text| text.parse().unwrap())
        );
    }

    #[test]
    fn a_lan_without_the_control_route_is_advertised_and_refreshes() {
        for address in ["10.203.0.2", "192.168.6.3"] {
            let candidates = candidate_addresses("127.0.0.1:1234".parse().unwrap(), |visit| {
                visit(address.parse().unwrap());
            });
            assert_eq!(
                candidates.as_slice(),
                &[SocketAddrV4::new(address.parse().unwrap(), 1234)]
            );
        }
    }

    #[test]
    fn single_interface_fallback_and_loopback_fixtures_remain_supported() {
        for fallback in ["192.168.6.3:41641", "127.0.0.1:41641"] {
            let fallback = fallback.parse().unwrap();
            assert_eq!(
                candidate_addresses(fallback, |_| {}).as_slice(),
                &[fallback]
            );
        }
        assert!(candidate_addresses("100.64.1.1:41641".parse().unwrap(), |_| {}).is_empty());
    }
}
