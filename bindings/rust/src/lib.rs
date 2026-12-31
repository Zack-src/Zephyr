//! Rust binding of the Zephyr C API (`include/zephyr/zephyr_c.h`): a thin `ffi` module and a safe `Node`.
//!
//! ```no_run
//! use zephyr::{Node, NodeOptions, Transport, SendFlags, EventKind};
//! let mut node = Node::new(&NodeOptions { bind_address: Some("127.0.0.1".into()), ..Default::default() }).unwrap();
//! node.start().unwrap();
//! let peer = node.connect("example.org:9000", Transport::Udp, None).unwrap();
//! while let Some(event) = node.poll(std::time::Duration::from_millis(100)) {
//!     if event.kind == EventKind::Connected { node.send(event.peer, b"hello", SendFlags::RELIABLE, 1).unwrap(); }
//! }
//! ```

use std::ffi::{c_char, c_int, CStr, CString};
use std::fmt;
use std::time::Duration;

/// The C declarations, as they are in `zephyr_c.h`.
pub mod ffi {
    use super::*;

    #[repr(C)]
    pub struct Node {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Config {
        pub struct_size: u32,
        pub port: u16,
        pub reserved0: u16,
        pub bind_address: *const c_char,
        pub enable_ipv6: i32,
        pub enable_compression: i32,
        pub mtu_discovery: i32,
        pub allow_migration: i32,
        pub enable_lanes: i32,
        pub identity_seed: *const u8,
        pub idle_timeout_ms: u32,
        pub handshake_timeout_ms: u32,
        pub max_pending_events: u32,
        pub max_peers: u32,
        // zephyr_config_default writes the whole C struct: every field must be declared here.
        pub allow_authenticated_only: i32,
        pub allow_unprotected: i32,
        pub pre_shared_key: *const u8,
        pub rekey_interval_ms: u32,
        pub fresh_keys_interval_ms: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Event {
        pub struct_size: u32,
        pub kind: u32,
        pub peer: u64,
        pub status: i32,
        pub channel: u8,
        pub message_flags: u8,
        pub reserved0: u16,
        pub sequence: u64,
        pub data: *const u8,
        pub length: u32,
        pub reserved1: u32,
        pub address: [c_char; 64],
        pub previous_address: [c_char; 64],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct PeerStats {
        pub struct_size: u32,
        pub path_mtu: u32,
        pub rtt_us: i64,
        pub rtt_variation_us: i64,
        pub min_rtt_us: i64,
        pub loss_rate: f64,
        pub congestion_window: u32,
        pub packets_in_flight: u32,
        pub delivery_rate: u64,
        pub congestion_events: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RendezvousResult {
        pub struct_size: u32,
        pub start_in_ms: u32,
        pub symmetric_nat: i32,
        pub reserved0: u32,
        pub peer_key: [u8; 32],
        pub public_address: [c_char; 64],
        pub peer_address: [c_char; 64],
        pub peer_local: [c_char; 64],
        pub peer_local6: [c_char; 64],
    }

    extern "C" {
        pub fn zephyr_c_abi_version() -> u32;
        pub fn zephyr_version() -> *const c_char;
        pub fn zephyr_status_string(status: i32) -> *const c_char;
        pub fn zephyr_config_default(config: *mut Config);
        pub fn zephyr_node_create(config: *const Config) -> *mut Node;
        pub fn zephyr_node_destroy(node: *mut Node);
        pub fn zephyr_node_start(node: *mut Node) -> i32;
        pub fn zephyr_node_stop(node: *mut Node);
        pub fn zephyr_node_port(node: *const Node) -> u16;
        pub fn zephyr_node_public_key(node: *const Node, out: *mut u8);
        pub fn zephyr_node_poll_event(node: *mut Node, event: *mut Event, timeout_ms: u32) -> i32;
        pub fn zephyr_node_connect(node: *mut Node, address: *const c_char, transport: i32, expected_key: *const u8, peer: *mut u64) -> i32;
        pub fn zephyr_node_connect_candidates(node: *mut Node, addresses: *const *const c_char, count: usize, transport: i32, hole_punch: i32, expected_key: *const u8, peer: *mut u64) -> i32;
        pub fn zephyr_node_disconnect(node: *mut Node, peer: u64) -> i32;
        pub fn zephyr_node_send(node: *mut Node, peer: u64, data: *const u8, length: usize, flags: u32, channel: u8) -> i32;
        pub fn zephyr_node_broadcast(node: *mut Node, data: *const u8, length: usize, flags: u32, channel: u8) -> usize;
        pub fn zephyr_node_flush(node: *mut Node);
        pub fn zephyr_node_peers(node: *const Node, out: *mut u64, capacity: usize) -> usize;
        pub fn zephyr_peer_address(node: *const Node, peer: u64, out: *mut c_char, capacity: usize) -> i32;
        pub fn zephyr_peer_key(node: *const Node, peer: u64, out: *mut u8) -> i32;
        pub fn zephyr_peer_stats_get(node: *const Node, peer: u64, stats: *mut PeerStats) -> i32;
        pub fn zephyr_node_probe_path(node: *mut Node, peer: u64, address: *const c_char) -> i32;
        pub fn zephyr_node_rendezvous(node: *mut Node, server: *const c_char, room: *const c_char, timeout_ms: u32, expected_peer: *const u8, invitation: *const u8, invitation_length: usize, result: *mut RendezvousResult) -> i32;
        pub fn zephyr_node_relay_listen(node: *mut Node, relay: *const c_char) -> i32;
        pub fn zephyr_node_connect_via_relay(node: *mut Node, relay: *const c_char, peer_key: *const u8, peer: *mut u64) -> i32;
        pub fn zephyr_invitation_issue(issuer_seed: *const u8, holder: *const u8, audience: *const u8, room: *const c_char, valid_for_seconds: u32, out: *mut u8, capacity: usize, length: *mut usize) -> i32;
        pub fn zephyr_identity_public_key(seed: *const u8, out: *mut u8);
    }
}

pub const C_ABI_VERSION: u32 = 1;

/// A failed call; `status` is the `ZEPHYR_ERR_*` code of the C API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub status: i32,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = unsafe { CStr::from_ptr(ffi::zephyr_status_string(self.status)) };
        write!(f, "{} ({})", text.to_string_lossy(), self.status)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn check(status: i32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error { status })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Tcp = 0,
    Udp = 1,
}

/// Send flags, combined with `|`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SendFlags(pub u32);

impl SendFlags {
    pub const NONE: SendFlags = SendFlags(0);
    pub const COMPRESS: SendFlags = SendFlags(1);
    pub const RELIABLE: SendFlags = SendFlags(2);
    pub const LOW_LATENCY: SendFlags = SendFlags(4);
    pub const SEQUENCED: SendFlags = SendFlags(8);
    pub const UNORDERED: SendFlags = SendFlags(16);
    pub const DEFERRED: SendFlags = SendFlags(32);
    pub const QUEUED: SendFlags = SendFlags(64);
    pub const INLINE: SendFlags = SendFlags(128);
}

impl std::ops::BitOr for SendFlags {
    type Output = SendFlags;
    fn bitor(self, other: SendFlags) -> SendFlags {
        SendFlags(self.0 | other.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EventKind {
    None,
    Connected,
    Disconnected,
    Message,
    Error,
    Migrated,
}

#[derive(Clone, Debug)]
pub struct Event {
    pub kind: EventKind,
    pub peer: u64,
    pub status: i32,
    pub channel: u8,
    pub reliable: bool,
    pub udp: bool,
    pub sequence: u64,
    pub data: Vec<u8>,
    pub address: String,
    pub previous_address: String,
}

#[derive(Clone, Debug, Default)]
pub struct NodeOptions {
    pub port: u16,
    pub bind_address: Option<String>,
    pub enable_ipv6: bool,
    pub identity_seed: Option<[u8; 32]>,
    pub idle_timeout_ms: u32,
    pub handshake_timeout_ms: u32,
}

#[derive(Clone, Debug)]
pub struct RendezvousResult {
    pub start_in_ms: u32,
    pub symmetric_nat: Option<bool>,
    pub peer_key: [u8; 32],
    pub public_address: String,
    pub peer_address: String,
    pub peer_local: String,
    pub peer_local6: String,
}

pub fn abi_version() -> u32 {
    unsafe { ffi::zephyr_c_abi_version() }
}

pub fn version() -> String {
    unsafe { CStr::from_ptr(ffi::zephyr_version()) }.to_string_lossy().into_owned()
}

pub fn identity_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { ffi::zephyr_identity_public_key(seed.as_ptr(), out.as_mut_ptr()) };
    out
}

/// Signs an invitation (roadmap F9) for the node whose public key is `holder`.
pub fn issue_invitation(issuer_seed: &[u8; 32], holder: &[u8; 32], audience: Option<&[u8; 32]>, room: Option<&str>, valid_for_seconds: u32) -> Result<Vec<u8>> {
    let room = room.map(|r| CString::new(r).unwrap());
    let mut out = vec![0u8; 512];
    let mut length = 0usize;
    check(unsafe {
        ffi::zephyr_invitation_issue(
            issuer_seed.as_ptr(),
            holder.as_ptr(),
            audience.map_or(std::ptr::null(), |a| a.as_ptr()),
            room.as_ref().map_or(std::ptr::null(), |r| r.as_ptr()),
            valid_for_seconds,
            out.as_mut_ptr(),
            out.len(),
            &mut length,
        )
    })?;
    out.truncate(length);
    Ok(out)
}

fn text(buffer: &[c_char]) -> String {
    let bytes: Vec<u8> = buffer.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn c_string(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| Error { status: 1 })
}

/// A Zephyr node. Not `Sync`: poll its events from one thread.
pub struct Node {
    handle: *mut ffi::Node,
}

// The library allows every call from any thread but `poll`, which has one consumer: `Node` moves between threads,
// and `poll` takes `&mut self`.
unsafe impl Send for Node {}

impl Node {
    pub fn new(options: &NodeOptions) -> Result<Node> {
        let mut config: ffi::Config = unsafe { std::mem::zeroed() };
        unsafe { ffi::zephyr_config_default(&mut config) };
        config.port = options.port;
        config.enable_ipv6 = options.enable_ipv6 as i32;
        if options.idle_timeout_ms != 0 {
            config.idle_timeout_ms = options.idle_timeout_ms;
        }
        if options.handshake_timeout_ms != 0 {
            config.handshake_timeout_ms = options.handshake_timeout_ms;
        }
        let bind = options.bind_address.as_deref().map(c_string).transpose()?;
        if let Some(bind) = &bind {
            config.bind_address = bind.as_ptr();
        }
        if let Some(seed) = &options.identity_seed {
            config.identity_seed = seed.as_ptr();
        }
        let handle = unsafe { ffi::zephyr_node_create(&config) };
        if handle.is_null() {
            return Err(Error { status: 1 });
        }
        Ok(Node { handle })
    }

    pub fn start(&mut self) -> Result<()> {
        check(unsafe { ffi::zephyr_node_start(self.handle) })
    }

    pub fn stop(&mut self) {
        unsafe { ffi::zephyr_node_stop(self.handle) }
    }

    pub fn port(&self) -> u16 {
        unsafe { ffi::zephyr_node_port(self.handle) }
    }

    pub fn public_key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        unsafe { ffi::zephyr_node_public_key(self.handle, key.as_mut_ptr()) };
        key
    }

    pub fn connect(&mut self, address: &str, transport: Transport, expected_key: Option<&[u8; 32]>) -> Result<u64> {
        let address = c_string(address)?;
        let mut peer = 0u64;
        check(unsafe {
            ffi::zephyr_node_connect(self.handle, address.as_ptr(), transport as i32, expected_key.map_or(std::ptr::null(), |k| k.as_ptr()), &mut peer)
        })?;
        Ok(peer)
    }

    pub fn connect_candidates(&mut self, addresses: &[&str], transport: Transport, hole_punch: bool, expected_key: Option<&[u8; 32]>) -> Result<u64> {
        let owned: Vec<CString> = addresses.iter().map(|a| c_string(a)).collect::<Result<_>>()?;
        let pointers: Vec<*const c_char> = owned.iter().map(|a| a.as_ptr()).collect();
        let mut peer = 0u64;
        check(unsafe {
            ffi::zephyr_node_connect_candidates(self.handle, pointers.as_ptr(), pointers.len(), transport as i32, hole_punch as i32, expected_key.map_or(std::ptr::null(), |k| k.as_ptr()), &mut peer)
        })?;
        Ok(peer)
    }

    pub fn disconnect(&mut self, peer: u64) -> Result<()> {
        check(unsafe { ffi::zephyr_node_disconnect(self.handle, peer) })
    }

    pub fn send(&mut self, peer: u64, data: &[u8], flags: SendFlags, channel: u8) -> Result<()> {
        check(unsafe { ffi::zephyr_node_send(self.handle, peer, data.as_ptr(), data.len(), flags.0, channel) })
    }

    pub fn broadcast(&mut self, data: &[u8], flags: SendFlags, channel: u8) -> usize {
        unsafe { ffi::zephyr_node_broadcast(self.handle, data.as_ptr(), data.len(), flags.0, channel) }
    }

    pub fn flush(&mut self) {
        unsafe { ffi::zephyr_node_flush(self.handle) }
    }

    pub fn peers(&self) -> Vec<u64> {
        let mut out = vec![0u64; 64];
        let count = unsafe { ffi::zephyr_node_peers(self.handle, out.as_mut_ptr(), out.len()) };
        out.truncate(count.min(64));
        out
    }

    pub fn peer_address(&self, peer: u64) -> Result<String> {
        let mut buffer = [0 as c_char; 64];
        check(unsafe { ffi::zephyr_peer_address(self.handle, peer, buffer.as_mut_ptr(), buffer.len()) })?;
        Ok(text(&buffer))
    }

    pub fn peer_key(&self, peer: u64) -> Result<[u8; 32]> {
        let mut key = [0u8; 32];
        check(unsafe { ffi::zephyr_peer_key(self.handle, peer, key.as_mut_ptr()) })?;
        Ok(key)
    }

    pub fn peer_stats(&self, peer: u64) -> Result<ffi::PeerStats> {
        let mut stats = ffi::PeerStats { struct_size: std::mem::size_of::<ffi::PeerStats>() as u32, ..Default::default() };
        check(unsafe { ffi::zephyr_peer_stats_get(self.handle, peer, &mut stats) })?;
        Ok(stats)
    }

    pub fn probe_path(&mut self, peer: u64, address: &str) -> Result<()> {
        let address = c_string(address)?;
        check(unsafe { ffi::zephyr_node_probe_path(self.handle, peer, address.as_ptr()) })
    }

    pub fn rendezvous(&mut self, server: &str, room: &str, timeout: Duration, expected_peer: Option<&[u8; 32]>, invitation: Option<&[u8]>) -> Result<RendezvousResult> {
        let (server, room) = (c_string(server)?, c_string(room)?);
        let mut raw: ffi::RendezvousResult = unsafe { std::mem::zeroed() };
        raw.struct_size = std::mem::size_of::<ffi::RendezvousResult>() as u32;
        check(unsafe {
            ffi::zephyr_node_rendezvous(
                self.handle,
                server.as_ptr(),
                room.as_ptr(),
                timeout.as_millis() as u32,
                expected_peer.map_or(std::ptr::null(), |k| k.as_ptr()),
                invitation.map_or(std::ptr::null(), |i| i.as_ptr()),
                invitation.map_or(0, |i| i.len()),
                &mut raw,
            )
        })?;
        Ok(RendezvousResult {
            start_in_ms: raw.start_in_ms,
            symmetric_nat: match raw.symmetric_nat {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            peer_key: raw.peer_key,
            public_address: text(&raw.public_address),
            peer_address: text(&raw.peer_address),
            peer_local: text(&raw.peer_local),
            peer_local6: text(&raw.peer_local6),
        })
    }

    pub fn relay_listen(&mut self, relay: &str) -> Result<()> {
        let relay = c_string(relay)?;
        check(unsafe { ffi::zephyr_node_relay_listen(self.handle, relay.as_ptr()) })
    }

    pub fn connect_via_relay(&mut self, relay: &str, peer_key: &[u8; 32]) -> Result<u64> {
        let relay = c_string(relay)?;
        let mut peer = 0u64;
        check(unsafe { ffi::zephyr_node_connect_via_relay(self.handle, relay.as_ptr(), peer_key.as_ptr(), &mut peer) })?;
        Ok(peer)
    }

    /// The next event, waiting up to `timeout`; `None` when there is none.
    pub fn poll(&mut self, timeout: Duration) -> Option<Event> {
        let mut raw: ffi::Event = unsafe { std::mem::zeroed() };
        raw.struct_size = std::mem::size_of::<ffi::Event>() as u32;
        if unsafe { ffi::zephyr_node_poll_event(self.handle, &mut raw, timeout.as_millis() as u32) } == 0 {
            return None;
        }
        let data = if raw.data.is_null() || raw.length == 0 { Vec::new() } else { unsafe { std::slice::from_raw_parts(raw.data, raw.length as usize) }.to_vec() };
        Some(Event {
            kind: match raw.kind {
                1 => EventKind::Connected,
                2 => EventKind::Disconnected,
                3 => EventKind::Message,
                4 => EventKind::Error,
                5 => EventKind::Migrated,
                _ => EventKind::None,
            },
            peer: raw.peer,
            status: raw.status,
            channel: raw.channel,
            reliable: raw.message_flags & 1 != 0,
            udp: raw.message_flags & 4 != 0,
            sequence: raw.sequence,
            data,
            address: text(&raw.address),
            previous_address: text(&raw.previous_address),
        })
    }

    /// The next event of a kind (the others are dropped), or `None` after `timeout`.
    pub fn wait_for(&mut self, kind: EventKind, timeout: Duration) -> Option<Event> {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if let Some(event) = self.poll(Duration::from_millis(50)) {
                if event.kind == kind {
                    return Some(event);
                }
            }
        }
        None
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        unsafe { ffi::zephyr_node_destroy(self.handle) }
    }
}

#[allow(dead_code)]
fn _unused(_: c_int) {}
