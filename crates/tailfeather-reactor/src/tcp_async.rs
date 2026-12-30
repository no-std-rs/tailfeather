//! Allocation-free async TCP streams over authenticated inner IPv4 packets.
//!
//! [`Tcp::run`] is one cooperative task. A mesh adapter supplies [`PacketIo`]
//! after applying WireGuard source validation and ingress ACLs. Stream reads,
//! writes and listener changes wake the driver immediately; idle work sleeps
//! until smoltcp's next timer instead of polling at a fixed frequency.

use core::{
    cell::{Cell, RefCell},
    future::poll_fn,
    task::Poll,
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use heapless::Vec;
use smoltcp::socket::tcp::State;

use crate::{
    exec::{Clock, Either, Reactor},
    tcp::{MTU, NetStack, PacketQueue, TcpHandle, TcpListener},
};

/// Cancellation-safe ingress and backpressured egress for complete inner IPv4 packets.
/// Implementations authenticate and authorize ingress before returning it here.
/// Packets the TCP driver moves per wakeup in either direction before
/// yielding: one burst becomes one batched send, so a larger burst means
/// fewer system calls, while the bound keeps other actors responsive.
const BURST: usize = 32;
/// Minimum queued transmit bytes kept available before pacing slows writes.
const MIN_PACED_TX_QUEUE_BYTES: usize = 32 * 1024;
/// Maximum queued transmit bytes for peers currently routed over a DERP relay.
/// Relay servers bound per-client send queues (~32 packets / ~40 KiB), so
/// capping the TCP TX queue avoids silent relay tail-drops and RTO stalls.
const DERP_PACED_TX_QUEUE_BYTES: usize = 32 * 1024;

fn paced_tx_limit(socket: &smoltcp::socket::tcp::Socket<'_>, relayed: bool) -> usize {
    let capacity = socket.send_capacity();
    if relayed {
        return DERP_PACED_TX_QUEUE_BYTES.min(capacity);
    }
    let metrics = socket.transport_metrics();
    let effective_window = metrics.congestion_window.min(metrics.peer_window);
    let headroom = (effective_window / 2).clamp(16 * 1024, 256 * 1024);
    effective_window
        .saturating_add(headroom)
        .max(MIN_PACED_TX_QUEUE_BYTES)
        .min(capacity)
}

pub trait PacketIo {
    type Error;
    async fn receive(&self, packet: &mut [u8]) -> Result<usize, Self::Error>;
    async fn send(&self, packet: &[u8]) -> Result<(), Self::Error>;
    /// Override to submit a bounded burst to a userspace ring or batched socket API.
    async fn send_batch<'p>(
        &self,
        packets: impl Iterator<Item = &'p [u8]>,
    ) -> Result<(), Self::Error> {
        for packet in packets {
            self.send(packet).await?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    Reset,
    TimedOut,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "TCP capacity or endpoint unavailable",
            Self::Reset => "TCP connection reset",
            Self::TimedOut => "TCP deadline expired",
        })
    }
}

impl core::error::Error for Error {}

impl embedded_io_async::Error for Error {
    fn kind(&self) -> embedded_io_async::ErrorKind {
        match self {
            Self::Unavailable => embedded_io_async::ErrorKind::Other,
            Self::Reset => embedded_io_async::ErrorKind::ConnectionReset,
            Self::TimedOut => embedded_io_async::ErrorKind::TimedOut,
        }
    }
}

pub struct Tcp<'a, const N: usize, const Q: usize, B: PacketQueue<Q>> {
    stack: RefCell<NetStack<'a, N, Q, B>>,
    changed: Signal<NoopRawMutex, ()>,
    now: Cell<u64>,
    closing: RefCell<Vec<(TcpHandle, u64), N>>,
    relayed_peers: RefCell<Vec<core::net::Ipv4Addr, N>>,
    running: Cell<bool>,
    stopped: Cell<bool>,
    listeners: Cell<usize>,
    ports: RefCell<Vec<u16, N>>,
    capacity_waiters: RefCell<embassy_sync::waitqueue::MultiWakerRegistration<4>>,
}

impl<'a, const N: usize, const Q: usize, B: PacketQueue<Q>> Tcp<'a, N, Q, B> {
    pub fn new(stack: NetStack<'a, N, Q, B>) -> Self {
        Self {
            stack: RefCell::new(stack),
            changed: Signal::new(),
            now: Cell::new(0),
            closing: RefCell::new(Vec::new()),
            relayed_peers: RefCell::new(Vec::new()),
            running: Cell::new(false),
            stopped: Cell::new(false),
            listeners: Cell::new(0),
            ports: RefCell::new(Vec::new()),
            capacity_waiters: RefCell::new(embassy_sync::waitqueue::MultiWakerRegistration::new()),
        }
    }

    pub fn set_address(&self, address: core::net::Ipv4Addr, now_ms: u64, seed: u64) {
        self.stack.borrow_mut().set_address(address, now_ms, seed);
        self.changed.signal(());
    }

    /// Adopt, change or drop this node's tailnet IPv6 address.
    #[cfg(feature = "ipv6")]
    pub fn set_ipv6_address(&self, address: Option<core::net::Ipv6Addr>) {
        self.stack.borrow_mut().set_ipv6_address(address);
        self.changed.signal(());
    }

    /// Print every connection's state and queues to stderr.
    #[cfg(feature = "std")]
    pub fn trace(&self) {
        self.stack.borrow().trace();
    }

    pub fn remote_addresses(&self) -> heapless::Vec<core::net::IpAddr, N> {
        self.stack.borrow().remote_addresses()
    }

    /// Record whether egress to `peer` is currently relayed through DERP.
    /// Relayed peers keep a tighter TCP TX queue cap to avoid relay queue drops.
    pub fn set_peer_relayed(&self, peer: core::net::Ipv4Addr, relayed: bool) {
        let mut peers = self.relayed_peers.borrow_mut();
        if relayed {
            if !peers.contains(&peer) {
                if peers.is_full() {
                    peers.remove(0);
                }
                let _ = peers.push(peer);
            }
        } else if let Some(index) = peers.iter().position(|candidate| *candidate == peer) {
            peers.remove(index);
        }
    }

    /// Clear all cached per-peer relay routing observations.
    pub fn clear_relayed_peers(&self) {
        self.relayed_peers.borrow_mut().clear();
    }

    pub(crate) fn is_peer_relayed(&self, peer: core::net::Ipv4Addr) -> bool {
        self.relayed_peers.borrow().contains(&peer)
    }

    /// Revoke the local address and reset all sockets and queued packets.
    pub fn clear_address(&self) {
        self.stack.borrow_mut().clear_address();
        self.clear_relayed_peers();
        self.changed.signal(());
        self.capacity_waiters.borrow_mut().wake();
    }

    /// A single live driver is required. Cancellation aborts sockets and wakes
    /// stream waiters; subsequent I/O reports a reset.
    pub async fn run<C: Clock, I: PacketIo>(
        &self,
        reactor: &Reactor<C>,
        io: &I,
    ) -> Result<core::convert::Infallible, I::Error> {
        assert!(!self.running.replace(true), "one driver per TCP stack");
        self.stopped.set(false);
        struct Guard<'r, 'a, const N: usize, const Q: usize, B: PacketQueue<Q>>(
            &'r Tcp<'a, N, Q, B>,
        );
        impl<const N: usize, const Q: usize, B: PacketQueue<Q>> Drop for Guard<'_, '_, N, Q, B> {
            fn drop(&mut self) {
                self.0.stack.borrow_mut().abort_all();
                self.0.closing.borrow_mut().clear();
                self.0.running.set(false);
                self.0.stopped.set(true);
                self.0.capacity_waiters.borrow_mut().wake();
            }
        }
        let _guard = Guard(self);
        let transmit = async {
            let mut burst = heapless::Vec::<crate::tcp::Packet, BURST>::new();
            loop {
                let now = reactor.clock_millis();
                self.now.set(now);
                self.stack.borrow_mut().poll_stack(now);
                for _ in 0..BURST {
                    let Some(packet) = self.stack.borrow_mut().take_transmit() else {
                        break;
                    };
                    let _ = burst.push(packet);
                }
                if !burst.is_empty() {
                    io.send_batch(burst.iter().map(|packet| packet.as_slice()))
                        .await?;
                    burst.clear();
                    self.finish_closing(reactor.clock_millis());
                    crate::exec::yield_now().await;
                    continue;
                }
                self.finish_closing(now);
                let closing = self
                    .closing
                    .borrow()
                    .iter()
                    .map(|(_, deadline)| *deadline)
                    .min();
                let deadline = match (self.stack.borrow_mut().deadline(now), closing) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) | (None, Some(a)) => a,
                    (None, None) => now.saturating_add(60_000),
                };
                crate::exec::select(self.changed.wait(), reactor.sleep_until(deadline)).await;
            }
            #[allow(unreachable_code)]
            Ok::<core::convert::Infallible, I::Error>(unreachable!())
        };
        let receive = async {
            let mut packet = [0; MTU];
            let mut budget = 0;
            loop {
                let len = io.receive(&mut packet).await?;
                if let Some(packet) = packet.get(..len) {
                    let now = reactor.clock_millis();
                    let mut stack = self.stack.borrow_mut();
                    stack.deliver(packet);
                    stack.poll_stack(now);
                    self.changed.signal(());
                }
                budget += 1;
                if budget == BURST {
                    budget = 0;
                    crate::exec::yield_now().await;
                }
            }
            #[allow(unreachable_code)]
            Ok::<core::convert::Infallible, I::Error>(unreachable!())
        };
        match crate::exec::select(transmit, receive).await {
            Either::First(result) | Either::Second(result) => result,
        }
    }

    fn finish_closing(&self, now: u64) {
        let mut freed = false;
        let mut stack = self.stack.borrow_mut();
        self.closing.borrow_mut().retain(|(handle, deadline)| {
            if let Some(success) = stack.close_outcome(*handle) {
                stack.close_failed |= !success;
                stack.remove(*handle);
                freed = true;
                false
            } else if now >= *deadline {
                stack.close_failed = true;
                stack.remove(*handle);
                freed = true;
                false
            } else {
                true
            }
        });
        drop(stack);
        if freed {
            self.capacity_waiters.borrow_mut().wake();
        }
    }

    pub async fn connect<C: Clock>(
        &self,
        reactor: &Reactor<C>,
        address: impl Into<core::net::IpAddr>,
        port: u16,
        local_port: u16,
    ) -> Result<Stream<'_, 'a, N, Q, B>, Error> {
        let handle = self
            .stack
            .borrow_mut()
            .connect(address, port, local_port)
            .map_err(|_| Error::Unavailable)?;
        let stream = Stream { tcp: self, handle };
        self.changed.signal(());
        reactor
            .timeout(
                90_000,
                poll_fn(|cx| {
                    let mut stack = self.stack.borrow_mut();
                    let Some(socket) = stack.tcp(handle) else {
                        return Poll::Ready(Err(Error::Reset));
                    };
                    match socket.state() {
                        State::Established | State::CloseWait => Poll::Ready(Ok(())),
                        State::SynSent => {
                            socket.register_send_waker(cx.waker());
                            Poll::Pending
                        }
                        _ => Poll::Ready(Err(Error::Reset)),
                    }
                }),
            )
            .await
            .map_err(|_| Error::TimedOut)??;
        Ok(stream)
    }

    pub fn listen(&self, port: u16) -> Result<Listener<'_, 'a, N, Q, B>, Error> {
        self.listen_with_backlog(port, 4.min(N))
    }

    /// Keep a product-sized backlog while sharing the caller's bounded arena.
    pub fn listen_with_backlog(
        &self,
        port: u16,
        backlog: usize,
    ) -> Result<Listener<'_, 'a, N, Q, B>, Error> {
        if self.listeners.get() >= 4 || self.ports.borrow().contains(&port) {
            return Err(Error::Unavailable);
        }
        let listener = self
            .stack
            .borrow_mut()
            .listen_with_backlog(port, backlog)
            .map_err(|_| Error::Unavailable)?;
        self.changed.signal(());
        self.listeners.set(self.listeners.get() + 1);
        let _ = self.ports.borrow_mut().push(port);
        Ok(Listener {
            tcp: self,
            listener,
        })
    }

    /// Wait for dropped streams' final data and FIN to be acknowledged.
    /// Drop listeners and stop opening connections before draining.
    pub async fn drain<C: Clock>(&self, reactor: &Reactor<C>) -> Result<(), Error> {
        if self.listeners.get() != 0 {
            return Err(Error::Unavailable);
        }
        reactor
            .timeout(15_000, async {
                loop {
                    if self.stack.borrow().drained() {
                        return if core::mem::take(&mut self.stack.borrow_mut().close_failed) {
                            Err(Error::Reset)
                        } else {
                            Ok(())
                        };
                    }
                    reactor.sleep(10).await;
                }
            })
            .await
            .map_err(|_| Error::TimedOut)?
    }
}

pub struct Listener<'r, 'a, const N: usize, const Q: usize, B: PacketQueue<Q>> {
    tcp: &'r Tcp<'a, N, Q, B>,
    listener: TcpListener<N>,
}

impl<'r, 'a, const N: usize, const Q: usize, B: PacketQueue<Q>> Listener<'r, 'a, N, Q, B> {
    pub async fn accept(&mut self) -> Result<Stream<'r, 'a, N, Q, B>, Error> {
        let handle = poll_fn(|cx| {
            if self.tcp.stopped.get() {
                return Poll::Ready(Err(Error::Reset));
            }
            let mut stack = self.tcp.stack.borrow_mut();
            if let Some(handle) = stack.accept_one(&mut self.listener) {
                return Poll::Ready(Ok(handle));
            }
            stack.register_accept_waker(&self.listener, cx.waker());
            self.tcp.capacity_waiters.borrow_mut().register(cx.waker());
            Poll::Pending
        })
        .await?;
        self.tcp.changed.signal(());
        Ok(Stream {
            tcp: self.tcp,
            handle,
        })
    }
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> Drop for Listener<'_, '_, N, Q, B> {
    fn drop(&mut self) {
        self.tcp
            .stack
            .borrow_mut()
            .remove_listener(&mut self.listener);
        self.tcp.listeners.set(self.tcp.listeners.get() - 1);
        self.tcp
            .ports
            .borrow_mut()
            .retain(|port| *port != self.listener.port);
        self.tcp.capacity_waiters.borrow_mut().wake();
        self.tcp.changed.signal(());
    }
}

pub struct Stream<'r, 'a, const N: usize, const Q: usize, B: PacketQueue<Q>> {
    tcp: &'r Tcp<'a, N, Q, B>,
    handle: TcpHandle,
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> Stream<'_, '_, N, Q, B> {
    /// The peer's inner TCP endpoint. A write-side half-close
    /// retains it; a reset, removed socket or revoked local address returns None.
    pub fn remote_endpoint(&self) -> Option<core::net::SocketAddr> {
        self.tcp.stack.borrow().remote_endpoint(self.handle)
    }

    /// Read-only snapshot of the underlying TCP socket, if its handle is live.
    pub fn transport_metrics(&self) -> Option<smoltcp::socket::tcp::TransportMetrics> {
        self.tcp.stack.borrow().transport_metrics(self.handle)
    }

    /// Close only the write direction, preserving responses from the peer.
    pub fn shutdown(&self) -> Result<(), Error> {
        self.tcp
            .stack
            .borrow_mut()
            .tcp(self.handle)
            .ok_or(Error::Reset)?
            .close();
        self.tcp.changed.signal(());
        Ok(())
    }
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> embedded_io_async::ErrorType
    for &Stream<'_, '_, N, Q, B>
{
    type Error = Error;
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> embedded_io_async::Read
    for &Stream<'_, '_, N, Q, B>
{
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        if output.is_empty() {
            return Ok(0);
        }
        poll_fn(|cx| {
            let mut stack = self.tcp.stack.borrow_mut();
            let Some(socket) = stack.tcp(self.handle) else {
                return Poll::Ready(Err(Error::Reset));
            };
            if socket.can_recv() {
                let result = socket.recv_slice(output).map_err(|_| Error::Reset);
                self.tcp.changed.signal(());
                return Poll::Ready(result);
            }
            if !socket.may_recv() {
                return Poll::Ready(if socket.state() == State::Closed {
                    Err(Error::Reset)
                } else {
                    Ok(0)
                });
            }
            socket.register_recv_waker(cx.waker());
            Poll::Pending
        })
        .await
    }
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> embedded_io_async::Write
    for &Stream<'_, '_, N, Q, B>
{
    async fn write(&mut self, input: &[u8]) -> Result<usize, Error> {
        if input.is_empty() {
            return Ok(0);
        }
        poll_fn(|cx| {
            let mut stack = self.tcp.stack.borrow_mut();
            let Some(socket) = stack.tcp(self.handle) else {
                return Poll::Ready(Err(Error::Reset));
            };
            if !socket.may_send() {
                return Poll::Ready(Err(Error::Reset));
            }
            let relayed = socket
                .remote_endpoint()
                .is_some_and(|endpoint| match endpoint.addr {
                    smoltcp::wire::IpAddress::Ipv4(peer) => self.tcp.is_peer_relayed(peer),
                    #[cfg(feature = "ipv6")]
                    smoltcp::wire::IpAddress::Ipv6(_) => false,
                });
            let limit = paced_tx_limit(socket, relayed);
            let available = limit.saturating_sub(socket.send_queue());
            if available > 0 && socket.can_send() {
                let to_send = input.len().min(available);
                let result = socket
                    .send_slice(&input[..to_send])
                    .map_err(|_| Error::Reset);
                self.tcp.changed.signal(());
                return Poll::Ready(result);
            }
            socket.register_send_waker(cx.waker());
            Poll::Pending
        })
        .await
    }

    async fn flush(&mut self) -> Result<(), Error> {
        poll_fn(|cx| {
            let mut stack = self.tcp.stack.borrow_mut();
            let Some(socket) = stack.tcp(self.handle) else {
                return Poll::Ready(Err(Error::Reset));
            };
            if socket.state() == State::Closed {
                return Poll::Ready(Err(Error::Reset));
            }
            if socket.send_queue() == 0 {
                return Poll::Ready(Ok(()));
            }
            socket.register_send_waker(cx.waker());
            Poll::Pending
        })
        .await
    }
}

// Shared references allow independent read/write futures without an allocator
// or a mutex held across an await. All stack borrows end before yielding.
impl<const N: usize, const Q: usize, B: PacketQueue<Q>> embedded_io_async::ErrorType
    for Stream<'_, '_, N, Q, B>
{
    type Error = Error;
}
impl<const N: usize, const Q: usize, B: PacketQueue<Q>> embedded_io_async::Read
    for Stream<'_, '_, N, Q, B>
{
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        embedded_io_async::Read::read(&mut &*self, output).await
    }
}
impl<const N: usize, const Q: usize, B: PacketQueue<Q>> embedded_io_async::Write
    for Stream<'_, '_, N, Q, B>
{
    async fn write(&mut self, input: &[u8]) -> Result<usize, Error> {
        embedded_io_async::Write::write(&mut &*self, input).await
    }
    async fn flush(&mut self) -> Result<(), Error> {
        embedded_io_async::Write::flush(&mut &*self).await
    }
}

impl<const N: usize, const Q: usize, B: PacketQueue<Q>> Drop for Stream<'_, '_, N, Q, B> {
    fn drop(&mut self) {
        let mut stack = self.tcp.stack.borrow_mut();
        if let Some(socket) = stack.tcp(self.handle) {
            if matches!(socket.state(), State::SynSent | State::Closed) {
                stack.remove(self.handle);
                self.tcp.capacity_waiters.borrow_mut().wake();
            } else {
                socket.close();
                let _ = self
                    .tcp
                    .closing
                    .borrow_mut()
                    .push((self.handle, self.tcp.now.get().saturating_add(5_000)));
            }
        }
        self.tcp.changed.signal(());
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::{
        exec::TokioClock,
        tcp::{Packet, Storage},
    };
    use core::net::Ipv4Addr;
    use embassy_sync::channel::Channel;
    use embedded_io_async::{Read, Write};
    use std::collections::VecDeque;

    #[test]
    fn relayed_peer_tracking_evicts_and_clears() {
        let tcp = Tcp::new(NetStack::<2, 8, VecDeque<Packet>>::with_buffer_size(
            1,
            256 * 1024,
        ));
        let a = Ipv4Addr::new(100, 64, 0, 2);
        let b = Ipv4Addr::new(100, 64, 0, 3);
        let c = Ipv4Addr::new(100, 64, 0, 4);

        tcp.set_address(Ipv4Addr::new(100, 64, 0, 1), 0, 1);
        assert!(!tcp.is_peer_relayed(a));

        tcp.set_peer_relayed(a, true);
        tcp.set_peer_relayed(b, true);
        assert!(tcp.is_peer_relayed(a));
        assert!(tcp.is_peer_relayed(b));

        // Exceeding N evicts the oldest relayed peer instead of dropping the newest.
        tcp.set_peer_relayed(c, true);
        assert!(!tcp.is_peer_relayed(a));
        assert!(tcp.is_peer_relayed(b));
        assert!(tcp.is_peer_relayed(c));

        tcp.set_peer_relayed(b, false);
        assert!(!tcp.is_peer_relayed(b));
        assert!(tcp.is_peer_relayed(c));

        tcp.clear_relayed_peers();
        assert!(!tcp.is_peer_relayed(c));

        tcp.set_peer_relayed(a, true);
        assert!(tcp.is_peer_relayed(a));
        tcp.clear_address();
        assert!(!tcp.is_peer_relayed(a));
    }

    #[test]
    fn paced_tx_limit_caps_relayed_peers_and_scales_for_direct_peers() {
        let local_ip = Ipv4Addr::new(100, 64, 0, 1);
        let remote_ip = Ipv4Addr::new(100, 64, 0, 2);
        let mut local = NetStack::<4, 64, VecDeque<Packet>>::with_buffer_size(1, 512 * 1024);
        let mut remote = NetStack::<4, 64, VecDeque<Packet>>::with_buffer_size(2, 512 * 1024);
        local.set_address(local_ip, 0, 1);
        remote.set_address(remote_ip, 0, 2);

        let mut listener = remote.listen_backlog(2222).unwrap();
        let client = local.connect(remote_ip, 2222, 49152).unwrap();

        let mut now = 0u64;
        let mut accepted = None;
        for _ in 0..8 {
            for packet in local.poll(now) {
                remote.deliver(&packet);
            }
            for packet in remote.poll(now) {
                local.deliver(&packet);
            }
            if accepted.is_none() {
                accepted = remote.accept_one(&mut listener);
            }
            now += 10;
        }
        let server = accepted.expect("handshake should complete");

        // Pump enough acknowledged data in slow start for cwnd to exceed 32 KiB.
        let payload = std::vec![0x5a; 32 * 1024];
        let mut sink = std::vec![0u8; 32 * 1024];
        for _ in 0..8 {
            let _ = local.tcp(client).unwrap().send_slice(&payload);
            for _ in 0..64 {
                for packet in local.poll(now) {
                    remote.deliver(&packet);
                }
                while let Some(sock) = remote.tcp(server) {
                    if !sock.can_recv() {
                        break;
                    }
                    let _ = sock.recv_slice(&mut sink);
                }
                for packet in remote.poll(now) {
                    local.deliver(&packet);
                }
                now += 5;
            }
        }

        let socket = local.tcp(client).unwrap();
        let metrics = socket.transport_metrics();
        assert!(
            metrics.congestion_window > DERP_PACED_TX_QUEUE_BYTES,
            "expected cwnd > 32 KiB, got {}",
            metrics.congestion_window
        );
        assert_eq!(paced_tx_limit(socket, true), DERP_PACED_TX_QUEUE_BYTES);
        let direct_limit = paced_tx_limit(socket, false);
        assert!(
            direct_limit > DERP_PACED_TX_QUEUE_BYTES,
            "direct limit should scale above 32 KiB, got {direct_limit}"
        );
        assert!(direct_limit <= socket.send_capacity());

        // Small embedded buffers clamp cleanly to send_capacity.
        let mut small_storage = Storage::<2, 1024>::new();
        let mut small = NetStack::<2, 8>::with_storage(3, &mut small_storage);
        small.set_address(local_ip, 0, 3);
        let small_handle = small.connect(remote_ip, 2222, 49153).unwrap();
        let small_socket = small.tcp(small_handle).unwrap();
        assert_eq!(paced_tx_limit(small_socket, true), 1024);
        assert_eq!(paced_tx_limit(small_socket, false), 1024);
    }

    #[tokio::test]
    async fn stream_write_caps_relayed_tx_queue_and_scales_direct_tx_queue() {
        struct GateLink<'a> {
            incoming: &'a Channel<NoopRawMutex, Packet, 64>,
            outgoing: &'a Channel<NoopRawMutex, Packet, 64>,
            paused: Option<(&'a Cell<bool>, &'a Signal<NoopRawMutex, ()>)>,
        }
        impl PacketIo for GateLink<'_> {
            type Error = core::convert::Infallible;
            async fn receive(&self, packet: &mut [u8]) -> Result<usize, Self::Error> {
                if let Some((paused, resumed)) = self.paused {
                    while paused.get() {
                        resumed.wait().await;
                    }
                }
                let bytes = self.incoming.receive().await;
                packet[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            async fn send(&self, packet: &[u8]) -> Result<(), Self::Error> {
                self.outgoing
                    .send(Packet::from_slice(packet).unwrap())
                    .await;
                Ok(())
            }
        }

        let clock = Reactor::with_clock(TokioClock::default());
        let local = Tcp::new(NetStack::<4, 64, VecDeque<Packet>>::with_buffer_size(
            1,
            512 * 1024,
        ));
        let remote = Tcp::new(NetStack::<4, 64, VecDeque<Packet>>::with_buffer_size(
            2,
            512 * 1024,
        ));
        let local_ip = Ipv4Addr::new(100, 64, 0, 1);
        let remote_ip = Ipv4Addr::new(100, 64, 0, 2);
        local.set_address(local_ip, clock.clock_millis(), 1);
        remote.set_address(remote_ip, clock.clock_millis(), 2);

        let to_local = Channel::new();
        let to_remote = Channel::new();
        let pause_acks = Cell::new(false);
        let resume_acks = Signal::<NoopRawMutex, ()>::new();
        let local_io = GateLink {
            incoming: &to_local,
            outgoing: &to_remote,
            paused: Some((&pause_acks, &resume_acks)),
        };
        let remote_io = GateLink {
            incoming: &to_remote,
            outgoing: &to_local,
            paused: None,
        };

        let scenario = async {
            let mut listener = remote.listen(2222).unwrap();
            let (client, server) = tokio::join!(
                local.connect(&clock, remote_ip, 2222, 49152),
                listener.accept(),
            );
            let mut client = client.unwrap();
            let mut server = server.unwrap();

            // Warm up congestion window well above 32 KiB on the direct path.
            let warmup = std::vec![0x11; 192 * 1024];
            async fn drain_server(
                expected: usize,
                server: &mut Stream<'_, '_, 4, 64, VecDeque<Packet>>,
            ) {
                let mut buf = std::vec![0u8; 32 * 1024];
                let mut got = 0;
                while got < expected {
                    let n = server.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    got += n;
                }
            }
            tokio::join!(
                async {
                    client.write_all(&warmup).await.unwrap();
                    client.flush().await.unwrap();
                },
                drain_server(warmup.len(), &mut server),
            );
            assert!(
                client.transport_metrics().unwrap().congestion_window > DERP_PACED_TX_QUEUE_BYTES
            );

            // Pause inbound ACKs to local and mark peer relayed: write must cap at 32 KiB.
            pause_acks.set(true);
            local.set_peer_relayed(remote_ip, true);
            let chunk = std::vec![0x22; 128 * 1024];
            let relayed_written = client.write(&chunk).await.unwrap();
            assert_eq!(relayed_written, DERP_PACED_TX_QUEUE_BYTES);
            assert_eq!(
                client.transport_metrics().unwrap().tx_queued,
                DERP_PACED_TX_QUEUE_BYTES
            );
            {
                let mut second_write = core::pin::pin!(client.write(&chunk));
                let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
                assert!(
                    core::future::Future::poll(second_write.as_mut(), &mut cx).is_pending(),
                    "relayed peer must not queue beyond 32 KiB while unacknowledged"
                );
            }

            // Resume ACKs and drain the 32 KiB flight.
            pause_acks.set(false);
            resume_acks.signal(());
            tokio::join!(
                async {
                    client.flush().await.unwrap();
                },
                drain_server(relayed_written, &mut server),
            );

            // Switch back to direct: pausing ACKs now allows scaling well above 32 KiB.
            pause_acks.set(true);
            local.set_peer_relayed(remote_ip, false);
            let direct_written = client.write(&chunk).await.unwrap();
            assert!(
                direct_written > DERP_PACED_TX_QUEUE_BYTES,
                "direct peer should scale above 32 KiB, wrote {direct_written}"
            );

            pause_acks.set(false);
            resume_acks.signal(());
            tokio::join!(
                async {
                    client.flush().await.unwrap();
                    client.shutdown().unwrap();
                },
                drain_server(direct_written, &mut server),
            );
        };

        tokio::select! {
            _ = scenario => {},
            result = local.run(&clock, &local_io) => panic!("local driver stopped: {result:?}"),
            result = remote.run(&clock, &remote_io) => panic!("remote driver stopped: {result:?}"),
            _ = tokio::time::sleep(core::time::Duration::from_secs(3)) => panic!("pacing test stalled"),
        }
    }
}
