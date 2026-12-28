//! The other end of the WireGuard tunnel, for iPhones that can't get LocalDevVPN (Apple removed it in December 2026).
//!
//! iOS doesn't let an app connect to the phone's own services directly; the packets have to come back in through a VPN.
//! LocalDevVPN was a VPN that did only that. A free Apple Account can't sign one of our own (Apple keeps the VPN
//! entitlement for paid accounts), but the WireGuard app may stand in: it sends everything for 10.7.0.1 to its "server",
//! and this is that server. It runs inside Nuvio Z, listens on this phone only, swaps each packet's two addresses and
//! hands it back, so the phone sees a connection from 10.7.0.1. Nothing leaves the phone, and nothing else is routed.
//!
//! It runs only while something here needs the phone's services. The idea is SideStore's em_proxy; this is written for us on
//! Cloudflare's boringtun. Unlike there, every phone makes its own keys, and a tunnel whose server was restarted is
//! picked up at once instead of after WireGuard's own 15 seconds (see `Peer::receive`).
use boringtun::noise::{errors::WireGuardError, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use isideload::util::storage::SideloadingStorage;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::ondevice::LOOPBACK;

/// Not WireGuard's usual 51820: SideStore's own server uses that on the same phone.
pub const PORT: u16 = 51871;
/// The phone's address inside the tunnel.
pub const PHONE: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 10);
/// Both private keys, ours then WireGuard's.
const KEYS: &str = "wireguard_keys";
/// How the file is named in WireGuard, and so in the Shortcuts VPN list.
pub const TUNNEL_NAME: &str = "NuvioZ";

#[derive(Clone)]
pub struct Keys {
    server: [u8; 32],
    client: [u8; 32],
}

impl Keys {
    pub fn new() -> Result<Self, String> {
        let mut both = [0u8; 64];
        getrandom::fill(&mut both).map_err(|e| format!("random: {e}"))?;
        Ok(Self::split(&both))
    }

    fn split(both: &[u8; 64]) -> Self {
        let mut keys = Keys { server: [0; 32], client: [0; 32] };
        keys.server.copy_from_slice(&both[..32]);
        keys.client.copy_from_slice(&both[32..]);
        keys
    }

    pub fn saved(storage: &dyn SideloadingStorage) -> Option<Self> {
        let bytes = storage.retrieve_data(KEYS).ok().flatten()?;
        Some(Self::split(&<[u8; 64]>::try_from(bytes.as_slice()).ok()?))
    }

    /// The saved keys, or new ones: exporting the file twice must not break the tunnel already in WireGuard.
    pub fn saved_or_new(storage: &dyn SideloadingStorage) -> Result<Self, String> {
        if let Some(keys) = Self::saved(storage) {
            return Ok(keys);
        }
        let keys = Self::new()?;
        storage.store_data(KEYS, &[keys.server, keys.client].concat()).map_err(|e| format!("save the WireGuard keys: {e}"))?;
        Ok(keys)
    }

    /// The file the WireGuard app imports, once. It holds a private key, but one that opens nothing except this server.
    pub fn config(&self) -> String {
        let public = PublicKey::from(&StaticSecret::from(self.server));
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = {PHONE}/32\n\n[Peer]\nPublicKey = {}\nAllowedIPs = {LOOPBACK}/32\nEndpoint = 127.0.0.1:{PORT}\n",
            base64(&self.client), base64(public.as_bytes()),
        )
    }
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

struct Peer {
    tunnel: Tunn,
    reopened: Option<Instant>,
}

impl Peer {
    fn new(keys: &Keys) -> Self {
        let client = PublicKey::from(&StaticSecret::from(keys.client));
        Peer { tunnel: Tunn::new(StaticSecret::from(keys.server), client, None, None, 0, None), reopened: None }
    }

    /// Handles one packet from WireGuard and returns what to send back.
    fn receive(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buffer = vec![0u8; 2176];
        let mut input = packet;
        loop {
            match self.tunnel.decapsulate(None, input, &mut buffer) {
                TunnResult::WriteToNetwork(reply) => {
                    out.push(reply.to_vec());
                    // boringtun: ask again with nothing until it is done.
                    input = &[];
                    continue;
                }
                TunnResult::WriteToTunnelV4(inner, _) => {
                    if turn_around(inner) {
                        let inner = inner.to_vec();
                        let mut sealed = vec![0u8; inner.len() + 64];
                        if let TunnResult::WriteToNetwork(reply) = self.tunnel.encapsulate(&inner, &mut sealed) {
                            out.push(reply.to_vec());
                        }
                    }
                }
                // WireGuard still holds the tunnel of a server that has stopped since. Left alone it notices after 15
                // seconds; asking for a new one ourselves takes one round trip.
                TunnResult::Err(WireGuardError::NoCurrentSession | WireGuardError::WrongIndex)
                    if packet.first() == Some(&4) && self.reopened.is_none_or(|at| at.elapsed() > Duration::from_secs(1)) =>
                {
                    self.reopened = Some(Instant::now());
                    if let TunnResult::WriteToNetwork(hello) = self.tunnel.format_handshake_initiation(&mut buffer, true) {
                        out.push(hello.to_vec());
                    }
                }
                _ => {}
            }
            return out;
        }
    }
}

/// Swaps the addresses of an IPv4 packet meant for 10.7.0.1. Its checksums stay right: they add up the same either way.
fn turn_around(packet: &mut [u8]) -> bool {
    let phone = PHONE.octets();
    let us = LOOPBACK.parse::<Ipv4Addr>().expect("an address").octets();
    if packet.len() < 20 || packet[0] >> 4 != 4 || packet[12..16] != phone || packet[16..20] != us {
        return false;
    }
    packet[12..16].copy_from_slice(&us);
    packet[16..20].copy_from_slice(&phone);
    true
}

/// The running server. Dropping the last one stops it.
pub struct Loopback {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub address: SocketAddr,
}

impl Loopback {
    pub fn start(keys: &Keys, port: u16) -> Result<Self, String> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("listen on port {port}: {e}"))?;
        socket.set_read_timeout(Some(Duration::from_millis(100))).map_err(|e| e.to_string())?;
        let address = socket.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (stopping, mut peer) = (stop.clone(), Peer::new(keys));
        let thread = std::thread::spawn(move || {
            let mut packet = vec![0u8; 2048];
            while !stopping.load(Ordering::Relaxed) {
                match socket.recv_from(&mut packet) {
                    Ok((size, from)) => {
                        for reply in peer.receive(&packet[..size]) {
                            let _ = socket.send_to(&reply, from);
                        }
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    // iOS takes sockets from a suspended app; don't spin on a dead one.
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        });
        Ok(Loopback { stop, thread: Some(thread), address })
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The server for as long as the caller holds it, shared by callers at the same time. `None` when this phone never
/// exported a WireGuard file: then it uses LocalDevVPN and nothing here runs.
pub fn running(storage: &dyn SideloadingStorage) -> Option<Arc<Loopback>> {
    static SHARED: Mutex<Weak<Loopback>> = Mutex::new(Weak::new());
    let keys = Keys::saved(storage)?;
    let mut shared = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(server) = shared.upgrade() {
        return Some(server);
    }
    let server = Arc::new(Loopback::start(&keys, PORT).ok()?);
    *shared = Arc::downgrade(&server);
    Some(server)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The WireGuard app's side: the same protocol, with the key from the exported file.
    struct App {
        tunnel: Tunn,
        socket: UdpSocket,
    }

    impl App {
        fn new(keys: &Keys) -> Self {
            let server = PublicKey::from(&StaticSecret::from(keys.server));
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            App { tunnel: Tunn::new(StaticSecret::from(keys.client), server, None, None, 1, None), socket }
        }

        /// Sends a packet and returns the first one that comes back out of the tunnel, answering handshakes on the way.
        fn round_trip(&mut self, server: SocketAddr, inner: &[u8]) -> Option<Vec<u8>> {
            let mut buffer = vec![0u8; 2176];
            if let TunnResult::WriteToNetwork(p) = self.tunnel.encapsulate(inner, &mut buffer) {
                self.socket.send_to(p, server).unwrap();
            }
            let mut packet = [0u8; 2048];
            while let Ok((size, _)) = self.socket.recv_from(&mut packet) {
                let mut input = &packet[..size];
                loop {
                    match self.tunnel.decapsulate(None, input, &mut buffer) {
                        TunnResult::WriteToNetwork(p) => { self.socket.send_to(p, server).unwrap(); input = &[]; }
                        TunnResult::WriteToTunnelV4(p, _) => return Some(p.to_vec()),
                        _ => break,
                    }
                }
            }
            None
        }
    }

    fn packet(from: [u8; 4], to: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, (20 + body.len()) as u8, 0, 0, 0, 0, 64, 6, 0, 0];
        p.extend(from);
        p.extend(to);
        p.extend(body);
        p
    }

    #[test]
    fn hands_packets_back_from_the_other_address() {
        let keys = Keys::new().unwrap();
        let server = Loopback::start(&keys, 0).unwrap();
        let mut app = App::new(&keys);
        let back = app.round_trip(server.address, &packet([10, 7, 0, 10], [10, 7, 0, 1], b"hello")).expect("an answer");
        assert_eq!(back, packet([10, 7, 0, 1], [10, 7, 0, 10], b"hello"));
        // Anything else that ends up in the tunnel stays there.
        assert_eq!(app.round_trip(server.address, &packet([10, 7, 0, 10], [8, 8, 8, 8], b"x")), None);
    }

    #[test]
    fn a_restarted_server_is_picked_up_at_once() {
        let keys = Keys::new().unwrap();
        let first = Loopback::start(&keys, 0).unwrap();
        let address = first.address;
        let mut app = App::new(&keys);
        let ping = packet([10, 7, 0, 10], [10, 7, 0, 1], b"ping");
        assert!(app.round_trip(address, &ping).is_some());
        drop(first);
        let _second = Loopback::start(&keys, address.port()).unwrap();
        let started = Instant::now();
        // The first packet is lost, as TCP allows for; the next one is through, not 15 seconds later.
        let again = (0..5).find_map(|_| app.round_trip(address, &ping));
        assert_eq!(again, Some(packet([10, 7, 0, 1], [10, 7, 0, 10], b"ping")));
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn someone_elses_key_gets_nothing() {
        let server = Loopback::start(&Keys::new().unwrap(), 0).unwrap();
        let mut stranger = App::new(&Keys::new().unwrap());
        assert_eq!(stranger.round_trip(server.address, &packet([10, 7, 0, 10], [10, 7, 0, 1], b"hi")), None);
    }

    #[test]
    fn the_file_routes_only_the_phone_itself() {
        let config = Keys::split(&[7; 64]).config();
        assert!(config.contains("AllowedIPs = 10.7.0.1/32\n") && config.contains("Endpoint = 127.0.0.1:51871\n"));
        assert!(!config.contains("DNS"));
    }
}
