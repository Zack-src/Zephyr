"""Tests of the Python binding. Run with the shared library built:

    ZEPHYR_LIBRARY=build/cmake/Release python -m unittest bindings/python/test_zephyr.py
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import zephyr
    zephyr.abi_version()
except ImportError as error:  # no shared library: nothing to test
    zephyr = None
    SKIP = str(error)


@unittest.skipIf(zephyr is None, "shared library not found")
class ZephyrBindingTest(unittest.TestCase):
    def make_pair(self, **kwargs):
        a = zephyr.Node(bind_address="127.0.0.1", identity_seed=bytes(range(1, 33)), **kwargs)
        b = zephyr.Node(bind_address="127.0.0.1", identity_seed=bytes(range(101, 133)), **kwargs)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.start()
        b.start()
        return a, b

    def test_versions_and_identity(self):
        self.assertEqual(zephyr.abi_version(), 1)
        self.assertRegex(zephyr.version(), r"^\d+\.\d+\.\d+$")
        seed = bytes(range(1, 33))
        a, _ = self.make_pair()
        self.assertEqual(a.public_key, zephyr.identity_public_key(seed))

    def test_security_options_and_fresh_keys(self):
        key = bytes(range(32))
        a, b = self.make_pair(allow_authenticated_only=True, pre_shared_key=key)
        peer = a.connect_secure(f"127.0.0.1:{b.port}", zephyr.UDP, zephyr.AUTHENTICATED, per_message_keys=True)
        a.wait_for(zephyr.EVENT_CONNECTED)
        b.wait_for(zephyr.EVENT_CONNECTED)
        a.rekey(peer)
        deadline = time.time() + 10
        while a.peer_stats(peer).key_exchanges == 0 and time.time() < deadline:
            a.poll(0.02)
        stats = a.peer_stats(peer)
        self.assertEqual(stats.key_exchanges, 1)
        self.assertEqual(stats.protection, zephyr.AUTHENTICATED)
        a.send(peer, b"after the exchange")
        self.assertEqual(b.wait_for(zephyr.EVENT_MESSAGE).data, b"after the exchange")
        with self.assertRaises(zephyr.ZephyrError):
            a.connect_secure(f"127.0.0.1:{b.port}", zephyr.UDP, zephyr.UNPROTECTED)  # not allowed on this node

    def test_max_peers_refuses_one_more_node(self):
        full = zephyr.Node(bind_address="127.0.0.1", max_peers=1)
        first, second = zephyr.Node(bind_address="127.0.0.1"), zephyr.Node(bind_address="127.0.0.1")
        for node in (full, first, second):
            self.addCleanup(node.close)
            node.start()
        first.connect(f"127.0.0.1:{full.port}", zephyr.UDP)
        full.wait_for(zephyr.EVENT_CONNECTED)
        second.connect(f"127.0.0.1:{full.port}", zephyr.UDP)
        self.assertEqual(second.wait_for(zephyr.EVENT_ERROR).status, 25)  # ZEPHYR_ERR_TOO_MANY_PEERS

    def test_udp_session_messages_and_stats(self):
        a, b = self.make_pair()
        peer = a.connect(f"127.0.0.1:{b.port}", zephyr.UDP, expected_key=b.public_key)
        self.assertEqual(a.wait_for(zephyr.EVENT_CONNECTED).peer, peer)
        b_peer = b.wait_for(zephyr.EVENT_CONNECTED).peer
        self.assertEqual(a.peers(), [peer])
        self.assertEqual(a.peer_key(peer), b.public_key)
        self.assertTrue(a.peer_address(peer).startswith("127.0.0.1:"))

        a.send(peer, b"hello from python", zephyr.SEND_RELIABLE, channel=5)
        message = b.wait_for(zephyr.EVENT_MESSAGE)
        self.assertEqual(message.data, b"hello from python")
        self.assertEqual(message.channel, 5)
        self.assertTrue(message.reliable)
        self.assertTrue(message.message_flags & zephyr.MESSAGE_UDP)

        big = bytes(range(256)) * 200  # 51,200 bytes: fragmented
        b.send(b_peer, big, zephyr.SEND_RELIABLE)
        self.assertEqual(a.wait_for(zephyr.EVENT_MESSAGE).data, big)

        deadline = time.monotonic() + 10
        while a.peer_stats(peer).path_mtu < 1472 and time.monotonic() < deadline:
            a.poll(0.02)
        self.assertEqual(a.peer_stats(peer).path_mtu, 1472)

        a.disconnect(peer)
        self.assertEqual(b.wait_for(zephyr.EVENT_DISCONNECTED).peer, b_peer)

    def test_tcp_and_a_wrong_pinned_key(self):
        a, b = self.make_pair()
        peer = a.connect(f"127.0.0.1:{b.port}", zephyr.TCP, expected_key=b.public_key)
        a.wait_for(zephyr.EVENT_CONNECTED)
        a.send(peer, b"over tcp", zephyr.SEND_NONE)
        self.assertEqual(b.wait_for(zephyr.EVENT_MESSAGE).data, b"over tcp")

        wrong = zephyr.identity_public_key(bytes(range(7, 39)))
        a.connect(f"127.0.0.1:{b.port}", zephyr.TCP, expected_key=wrong)
        self.assertNotEqual(a.wait_for(zephyr.EVENT_ERROR).status, 0)

    def test_errors_are_exceptions(self):
        a, _ = self.make_pair()
        with self.assertRaises(zephyr.ZephyrError) as caught:
            a.send(123456, b"nobody", zephyr.SEND_RELIABLE)
        self.assertEqual(caught.exception.status, 15)  # peer not found
        with self.assertRaises(ValueError):
            a.connect("127.0.0.1:1", zephyr.UDP, expected_key=b"short")
        a.close()
        with self.assertRaises(zephyr.ZephyrError):
            a.start()

    def test_invitations(self):
        issuer = bytes(range(50, 82))
        holder = zephyr.identity_public_key(bytes(range(1, 33)))
        invitation = zephyr.issue_invitation(issuer, holder, room="room", valid_for_seconds=60)
        self.assertTrue(64 < len(invitation) <= 253)
        self.assertNotEqual(invitation, zephyr.issue_invitation(issuer, holder, room="room", valid_for_seconds=60))


if __name__ == "__main__":
    unittest.main()
