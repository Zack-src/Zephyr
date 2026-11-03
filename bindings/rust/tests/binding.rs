// Tests of the Rust binding, against the real library on loopback.
//
//   ZEPHYR_LIBRARY=build/cmake/Release cargo test --manifest-path bindings/rust/Cargo.toml
// (on Windows, zephyr_c.dll must also be on PATH, or next to the test program)

use std::time::Duration;
use zephyr::{abi_version, identity_public_key, issue_invitation, version, EventKind, Node, NodeOptions, SendFlags, Transport};

fn seed(from: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = from.wrapping_add(i as u8);
    }
    s
}

fn pair() -> (Node, Node) {
    let options = |from| NodeOptions { bind_address: Some("127.0.0.1".into()), identity_seed: Some(seed(from)), ..Default::default() };
    let mut a = Node::new(&options(1)).unwrap();
    let mut b = Node::new(&options(101)).unwrap();
    a.start().unwrap();
    b.start().unwrap();
    (a, b)
}

const WAIT: Duration = Duration::from_secs(10);

#[test]
fn versions_and_identity() {
    assert_eq!(abi_version(), 1);
    assert!(version().split('.').count() == 3);
    let (a, _b) = pair();
    assert_eq!(a.public_key(), identity_public_key(&seed(1)));
}

#[test]
fn a_udp_session_carries_messages_both_ways_and_finds_the_path_mtu() {
    let (mut a, mut b) = pair();
    let peer = a.connect(&format!("127.0.0.1:{}", b.port()), Transport::Udp, Some(&b.public_key())).unwrap();
    assert_eq!(a.wait_for(EventKind::Connected, WAIT).unwrap().peer, peer);
    let b_peer = b.wait_for(EventKind::Connected, WAIT).unwrap().peer;
    assert_eq!(a.peers(), vec![peer]);
    assert_eq!(a.peer_key(peer).unwrap(), b.public_key());
    assert!(a.peer_address(peer).unwrap().starts_with("127.0.0.1:"));

    a.send(peer, b"hello from rust", SendFlags::RELIABLE, 5).unwrap();
    let message = b.wait_for(EventKind::Message, WAIT).unwrap();
    assert_eq!(message.data, b"hello from rust");
    assert!(message.channel == 5 && message.reliable && message.udp);

    let big: Vec<u8> = (0..51_200u32).map(|i| (i * 7) as u8).collect();
    b.send(b_peer, &big, SendFlags::RELIABLE, 0).unwrap();
    assert_eq!(a.wait_for(EventKind::Message, WAIT).unwrap().data, big);

    let deadline = std::time::Instant::now() + WAIT;
    while a.peer_stats(peer).unwrap().path_mtu < 1472 && std::time::Instant::now() < deadline {
        a.poll(Duration::from_millis(20));
    }
    assert_eq!(a.peer_stats(peer).unwrap().path_mtu, 1472);

    a.disconnect(peer).unwrap();
    assert_eq!(b.wait_for(EventKind::Disconnected, WAIT).unwrap().peer, b_peer);
}

#[test]
fn tcp_and_a_wrong_pinned_key() {
    let (mut a, mut b) = pair();
    let peer = a.connect(&format!("127.0.0.1:{}", b.port()), Transport::Tcp, Some(&b.public_key())).unwrap();
    a.wait_for(EventKind::Connected, WAIT).unwrap();
    a.send(peer, b"over tcp", SendFlags::NONE, 0).unwrap();
    assert_eq!(b.wait_for(EventKind::Message, WAIT).unwrap().data, b"over tcp");
    let wrong = identity_public_key(&seed(7));
    a.connect(&format!("127.0.0.1:{}", b.port()), Transport::Tcp, Some(&wrong)).unwrap();
    assert_ne!(a.wait_for(EventKind::Error, WAIT).unwrap().status, 0);
}

#[test]
fn errors_carry_the_status_of_the_c_api() {
    let (mut a, _b) = pair();
    let error = a.send(123456, b"nobody", SendFlags::RELIABLE, 0).unwrap_err();
    assert_eq!(error.status, 15); // peer not found
    assert!(error.to_string().contains("peer not found"));
    assert!(a.start().is_err()); // already running
}

#[test]
fn invitations_are_issued() {
    let invitation = issue_invitation(&seed(50), &identity_public_key(&seed(1)), None, Some("room"), 60).unwrap();
    assert!(invitation.len() > 64 && invitation.len() <= 253);
}
