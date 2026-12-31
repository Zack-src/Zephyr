"""Python binding of the Zephyr C API (include/zephyr/zephyr_c.h), with ctypes: no compiler, nothing to install.

    import zephyr

    node = zephyr.Node(bind_address="127.0.0.1")
    node.start()
    peer = node.connect("example.org:9000", zephyr.UDP)
    for event in node.events(timeout=0.1):
        if event.kind == zephyr.EVENT_CONNECTED:
            node.send(event.peer, b"hello", zephyr.SEND_RELIABLE, channel=1)
        elif event.kind == zephyr.EVENT_MESSAGE:
            print(event.peer, event.channel, event.data)

The shared library (zephyr_c.dll, libzephyr_c.so or libzephyr_c.dylib) is searched in the environment variable
ZEPHYR_LIBRARY (a file or a directory), then next to this file, then in the system's library path.
"""

import ctypes
import os
import sys
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence

__all__ = [
    "Node", "Event", "PeerStats", "RendezvousResult", "ZephyrError", "abi_version", "version", "identity_public_key",
    "issue_invitation", "TCP", "UDP", "SEND_NONE", "SEND_COMPRESS", "SEND_RELIABLE", "SEND_LOW_LATENCY",
    "SEND_SEQUENCED", "SEND_UNORDERED", "SEND_DEFERRED", "SEND_QUEUED", "SEND_INLINE", "EVENT_CONNECTED", "ENCRYPTED", "AUTHENTICATED", "UNPROTECTED",
    "EVENT_DISCONNECTED", "EVENT_MESSAGE", "EVENT_ERROR", "EVENT_MIGRATED", "MESSAGE_RELIABLE", "MESSAGE_COMPRESSED",
    "MESSAGE_UDP",
]

C_ABI_VERSION = 1
ENCRYPTED, AUTHENTICATED, UNPROTECTED = 0, 1, 2  # protection levels of a connection

TCP, UDP = 0, 1
SEND_NONE, SEND_COMPRESS, SEND_RELIABLE, SEND_LOW_LATENCY = 0, 1, 2, 4
SEND_SEQUENCED, SEND_UNORDERED, SEND_DEFERRED, SEND_QUEUED, SEND_INLINE = 8, 16, 32, 64, 128
EVENT_CONNECTED, EVENT_DISCONNECTED, EVENT_MESSAGE, EVENT_ERROR, EVENT_MIGRATED = 1, 2, 3, 4, 5
MESSAGE_RELIABLE, MESSAGE_COMPRESSED, MESSAGE_UDP = 1, 2, 4


class ZephyrError(Exception):
    """A Zephyr call failed; `status` is the ZEPHYR_ERR_* code of the C API."""

    def __init__(self, status: int, what: str = ""):
        self.status = status
        text = _lib().zephyr_status_string(status).decode()
        super().__init__(f"{what + ': ' if what else ''}{text} ({status})")


class _Config(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32), ("port", ctypes.c_uint16), ("reserved0", ctypes.c_uint16),
        ("bind_address", ctypes.c_char_p), ("enable_ipv6", ctypes.c_int32), ("enable_compression", ctypes.c_int32),
        ("mtu_discovery", ctypes.c_int32), ("allow_migration", ctypes.c_int32), ("enable_lanes", ctypes.c_int32),
        ("identity_seed", ctypes.POINTER(ctypes.c_uint8)), ("idle_timeout_ms", ctypes.c_uint32),
        ("handshake_timeout_ms", ctypes.c_uint32), ("max_pending_events", ctypes.c_uint32),
        ("max_peers", ctypes.c_uint32), ("allow_authenticated_only", ctypes.c_int32),
        ("allow_unprotected", ctypes.c_int32), ("pre_shared_key", ctypes.POINTER(ctypes.c_uint8)),
        ("rekey_interval_ms", ctypes.c_uint32), ("fresh_keys_interval_ms", ctypes.c_uint32),
    ]


class _ConnectOptions(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32), ("transport", ctypes.c_int32), ("protection", ctypes.c_int32),
        ("hole_punch", ctypes.c_int32), ("expected_key", ctypes.POINTER(ctypes.c_uint8)),
        ("pre_shared_key", ctypes.POINTER(ctypes.c_uint8)), ("per_message_keys", ctypes.c_int32),
        ("reserved0", ctypes.c_uint32), ("rekey_after_packets", ctypes.c_uint64),
        ("rekey_interval_ms", ctypes.c_uint32), ("fresh_keys_interval_ms", ctypes.c_uint32),
    ]


class _Event(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32), ("kind", ctypes.c_uint32), ("peer", ctypes.c_uint64),
        ("status", ctypes.c_int32), ("channel", ctypes.c_uint8), ("message_flags", ctypes.c_uint8),
        ("reserved0", ctypes.c_uint16), ("sequence", ctypes.c_uint64), ("data", ctypes.POINTER(ctypes.c_uint8)),
        ("length", ctypes.c_uint32), ("reserved1", ctypes.c_uint32), ("address", ctypes.c_char * 64),
        ("previous_address", ctypes.c_char * 64),
    ]


class _PeerStats(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32), ("path_mtu", ctypes.c_uint32), ("rtt_us", ctypes.c_int64),
        ("rtt_variation_us", ctypes.c_int64), ("min_rtt_us", ctypes.c_int64), ("loss_rate", ctypes.c_double),
        ("congestion_window", ctypes.c_uint32), ("packets_in_flight", ctypes.c_uint32),
        ("delivery_rate", ctypes.c_uint64), ("congestion_events", ctypes.c_uint64),
        ("protection", ctypes.c_int32), ("reserved0", ctypes.c_uint32), ("key_exchanges", ctypes.c_uint64),
    ]


class _Rendezvous(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32), ("start_in_ms", ctypes.c_uint32), ("symmetric_nat", ctypes.c_int32),
        ("reserved0", ctypes.c_uint32), ("peer_key", ctypes.c_uint8 * 32), ("public_address", ctypes.c_char * 64),
        ("peer_address", ctypes.c_char * 64), ("peer_local", ctypes.c_char * 64), ("peer_local6", ctypes.c_char * 64),
    ]


@dataclass
class Event:
    kind: int
    peer: int
    status: int
    channel: int
    message_flags: int
    sequence: int
    data: bytes
    address: str
    previous_address: str

    @property
    def reliable(self) -> bool:
        return bool(self.message_flags & MESSAGE_RELIABLE)


@dataclass
class PeerStats:
    path_mtu: int
    rtt_us: int
    rtt_variation_us: int
    min_rtt_us: int
    loss_rate: float
    congestion_window: int
    packets_in_flight: int
    delivery_rate: int
    congestion_events: int
    protection: int = 0       # ENCRYPTED, AUTHENTICATED or NONE
    key_exchanges: int = 0    # fresh key exchanges completed on this session


@dataclass
class RendezvousResult:
    start_in_ms: int
    symmetric_nat: Optional[bool]
    peer_key: bytes
    public_address: str
    peer_address: str
    peer_local: str
    peer_local6: str


_library = None


def _candidates() -> List[str]:
    names = {"win32": ["zephyr_c.dll"], "darwin": ["libzephyr_c.dylib"]}.get(sys.platform, ["libzephyr_c.so"])
    found = []
    env = os.environ.get("ZEPHYR_LIBRARY")
    if env:
        if os.path.isdir(env):
            found += [os.path.join(env, n) for n in names]
        else:
            found.append(env)
    here = os.path.dirname(os.path.abspath(__file__))
    found += [os.path.join(here, n) for n in names]
    found += names  # the system's search path
    return found


def _lib():
    global _library
    if _library is not None:
        return _library
    last = None
    for path in _candidates():
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError as error:
            last = error
    else:
        raise ImportError(f"cannot load the Zephyr shared library (set ZEPHYR_LIBRARY): {last}")
    u8p = ctypes.POINTER(ctypes.c_uint8)
    sig = {
        "zephyr_c_abi_version": (ctypes.c_uint32, []),
        "zephyr_version": (ctypes.c_char_p, []),
        "zephyr_status_string": (ctypes.c_char_p, [ctypes.c_int32]),
        "zephyr_config_default": (None, [ctypes.POINTER(_Config)]),
        "zephyr_node_create": (ctypes.c_void_p, [ctypes.POINTER(_Config)]),
        "zephyr_node_destroy": (None, [ctypes.c_void_p]),
        "zephyr_node_start": (ctypes.c_int32, [ctypes.c_void_p]),
        "zephyr_node_stop": (None, [ctypes.c_void_p]),
        "zephyr_node_port": (ctypes.c_uint16, [ctypes.c_void_p]),
        "zephyr_node_public_key": (None, [ctypes.c_void_p, u8p]),
        "zephyr_node_poll_event": (ctypes.c_int32, [ctypes.c_void_p, ctypes.POINTER(_Event), ctypes.c_uint32]),
        "zephyr_node_connect": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int32, u8p,
                                                 ctypes.POINTER(ctypes.c_uint64)]),
        "zephyr_node_connect_candidates": (ctypes.c_int32, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p),
                                                            ctypes.c_size_t, ctypes.c_int32, ctypes.c_int32, u8p,
                                                            ctypes.POINTER(ctypes.c_uint64)]),
        "zephyr_connect_options_default": (None, [ctypes.POINTER(_ConnectOptions)]),
        "zephyr_node_connect_ex": (ctypes.c_int32, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t,
                                                    ctypes.POINTER(_ConnectOptions), ctypes.POINTER(ctypes.c_uint64)]),
        "zephyr_node_rekey": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64]),
        "zephyr_node_disconnect": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64]),
        "zephyr_node_send": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t,
                                              ctypes.c_uint32, ctypes.c_uint8]),
        "zephyr_node_broadcast": (ctypes.c_size_t, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                                    ctypes.c_uint32, ctypes.c_uint8]),
        "zephyr_node_flush": (None, [ctypes.c_void_p]),
        "zephyr_node_peers": (ctypes.c_size_t, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t]),
        "zephyr_peer_address": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]),
        "zephyr_peer_key": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64, u8p]),
        "zephyr_peer_stats_get": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(_PeerStats)]),
        "zephyr_node_probe_path": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_char_p]),
        "zephyr_node_rendezvous": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
                                                    ctypes.c_uint32, u8p, u8p, ctypes.c_size_t,
                                                    ctypes.POINTER(_Rendezvous)]),
        "zephyr_node_relay_listen": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_char_p]),
        "zephyr_node_connect_via_relay": (ctypes.c_int32, [ctypes.c_void_p, ctypes.c_char_p, u8p,
                                                           ctypes.POINTER(ctypes.c_uint64)]),
        "zephyr_invitation_issue": (ctypes.c_int32, [u8p, u8p, u8p, ctypes.c_char_p, ctypes.c_uint32, u8p,
                                                     ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]),
        "zephyr_identity_public_key": (None, [u8p, u8p]),
    }
    for name, (restype, argtypes) in sig.items():
        function = getattr(lib, name)
        function.restype = restype
        function.argtypes = argtypes
    if lib.zephyr_c_abi_version() != C_ABI_VERSION:
        raise ImportError(f"the library speaks C ABI {lib.zephyr_c_abi_version()}, this binding {C_ABI_VERSION}")
    _library = lib
    return lib


def _bytes32(value: bytes, what: str):
    if len(value) != 32:
        raise ValueError(f"{what} must be 32 bytes")
    return (ctypes.c_uint8 * 32).from_buffer_copy(value)


def _check(status: int, what: str = "") -> None:
    if status != 0:
        raise ZephyrError(status, what)


def abi_version() -> int:
    return _lib().zephyr_c_abi_version()


def version() -> str:
    return _lib().zephyr_version().decode()


def identity_public_key(seed: bytes) -> bytes:
    out = (ctypes.c_uint8 * 32)()
    _lib().zephyr_identity_public_key(_bytes32(seed, "seed"), out)
    return bytes(out)


def issue_invitation(issuer_seed: bytes, holder: bytes, audience: Optional[bytes] = None, room: Optional[str] = None,
                     valid_for_seconds: int = 600) -> bytes:
    out = (ctypes.c_uint8 * 512)()
    length = ctypes.c_size_t(0)
    _check(_lib().zephyr_invitation_issue(
        _bytes32(issuer_seed, "issuer_seed"), _bytes32(holder, "holder"),
        _bytes32(audience, "audience") if audience else None, room.encode() if room else None, valid_for_seconds, out,
        512, ctypes.byref(length)), "issuing an invitation")
    return bytes(out[: length.value])


class Node:
    """A Zephyr node. Events come from `events()` or `poll()`; call it from one thread at a time."""

    def __init__(self, port: int = 0, bind_address: Optional[str] = None, enable_ipv6: bool = False,
                 enable_compression: bool = True, mtu_discovery: bool = True, allow_migration: bool = True,
                 enable_lanes: bool = False, identity_seed: Optional[bytes] = None, idle_timeout_ms: int = 0,
                 handshake_timeout_ms: int = 0, max_pending_events: int = 0,
                 allow_authenticated_only: bool = False, allow_unprotected: bool = False,
                 pre_shared_key: Optional[bytes] = None, rekey_interval_ms: int = 0,
                 fresh_keys_interval_ms: int = 0, max_peers: int = 0):
        lib = _lib()
        config = _Config()
        lib.zephyr_config_default(ctypes.byref(config))
        config.port = port
        self._bind = bind_address.encode() if bind_address else None
        config.bind_address = self._bind
        config.enable_ipv6 = int(enable_ipv6)
        config.enable_compression = int(enable_compression)
        config.mtu_discovery = int(mtu_discovery)
        config.allow_migration = int(allow_migration)
        config.enable_lanes = int(enable_lanes)
        self._seed = _bytes32(identity_seed, "identity_seed") if identity_seed else None
        if self._seed is not None:
            config.identity_seed = ctypes.cast(self._seed, ctypes.POINTER(ctypes.c_uint8))
        if idle_timeout_ms:
            config.idle_timeout_ms = idle_timeout_ms
        if handshake_timeout_ms:
            config.handshake_timeout_ms = handshake_timeout_ms
        if max_pending_events:
            config.max_pending_events = max_pending_events
        config.allow_authenticated_only = int(allow_authenticated_only)
        config.allow_unprotected = int(allow_unprotected)
        self._psk = _bytes32(pre_shared_key, "pre_shared_key") if pre_shared_key else None
        if self._psk is not None:
            config.pre_shared_key = ctypes.cast(self._psk, ctypes.POINTER(ctypes.c_uint8))
        config.rekey_interval_ms = rekey_interval_ms
        config.fresh_keys_interval_ms = fresh_keys_interval_ms
        config.max_peers = max_peers
        self._handle = lib.zephyr_node_create(ctypes.byref(config))
        if not self._handle:
            raise ZephyrError(1, "creating a node")

    def __enter__(self) -> "Node":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._handle:
            _lib().zephyr_node_destroy(self._handle)
            self._handle = None

    __del__ = close

    def _h(self):
        if not self._handle:
            raise ZephyrError(2, "the node is closed")
        return self._handle

    def start(self) -> None:
        _check(_lib().zephyr_node_start(self._h()), "starting the node")

    def stop(self) -> None:
        _lib().zephyr_node_stop(self._h())

    @property
    def port(self) -> int:
        return _lib().zephyr_node_port(self._h())

    @property
    def public_key(self) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        _lib().zephyr_node_public_key(self._h(), out)
        return bytes(out)

    def connect(self, address: str, transport: int = UDP, expected_key: Optional[bytes] = None) -> int:
        peer = ctypes.c_uint64(0)
        _check(_lib().zephyr_node_connect(self._h(), address.encode(), transport,
                                          _bytes32(expected_key, "expected_key") if expected_key else None,
                                          ctypes.byref(peer)), f"connecting to {address}")
        return peer.value

    def connect_secure(self, address: str, transport: int = UDP, protection: int = ENCRYPTED,
                       expected_key: Optional[bytes] = None, pre_shared_key: Optional[bytes] = None,
                       per_message_keys: bool = False, rekey_after_packets: int = 0, rekey_interval_ms: int = 0,
                       fresh_keys_interval_ms: int = 0, hole_punch: bool = False) -> int:
        """A connection with its own protection level and key policy (see the security section of the README)."""
        options = _ConnectOptions()
        _lib().zephyr_connect_options_default(ctypes.byref(options))
        options.transport = transport
        options.protection = protection
        options.hole_punch = int(hole_punch)
        keep = [_bytes32(k, n) if k else None for k, n in ((expected_key, "expected_key"), (pre_shared_key, "pre_shared_key"))]
        for field, value in (("expected_key", keep[0]), ("pre_shared_key", keep[1])):
            if value is not None:
                setattr(options, field, ctypes.cast(value, ctypes.POINTER(ctypes.c_uint8)))
        options.per_message_keys = int(per_message_keys)
        options.rekey_after_packets = rekey_after_packets
        options.rekey_interval_ms = rekey_interval_ms
        options.fresh_keys_interval_ms = fresh_keys_interval_ms
        addresses = (ctypes.c_char_p * 1)(address.encode())
        peer = ctypes.c_uint64(0)
        _check(_lib().zephyr_node_connect_ex(self._h(), addresses, 1, ctypes.byref(options), ctypes.byref(peer)),
               f"connecting to {address}")
        return peer.value

    def rekey(self, peer: int) -> None:
        """Starts a fresh key exchange with the peer now (from either end); see PeerStats.key_exchanges."""
        _check(_lib().zephyr_node_rekey(self._h(), peer), "rekeying")

    def connect_candidates(self, addresses: Sequence[str], transport: int = UDP, hole_punch: bool = False,
                           expected_key: Optional[bytes] = None) -> int:
        array = (ctypes.c_char_p * len(addresses))(*[a.encode() for a in addresses])
        peer = ctypes.c_uint64(0)
        _check(_lib().zephyr_node_connect_candidates(
            self._h(), array, len(addresses), transport, int(hole_punch),
            _bytes32(expected_key, "expected_key") if expected_key else None, ctypes.byref(peer)), "connecting")
        return peer.value

    def disconnect(self, peer: int) -> None:
        _check(_lib().zephyr_node_disconnect(self._h(), peer))

    def send(self, peer: int, data: bytes, flags: int = SEND_RELIABLE, channel: int = 0) -> None:
        _check(_lib().zephyr_node_send(self._h(), peer, data, len(data), flags, channel), "sending")

    def broadcast(self, data: bytes, flags: int = SEND_RELIABLE, channel: int = 0) -> int:
        return _lib().zephyr_node_broadcast(self._h(), data, len(data), flags, channel)

    def flush(self) -> None:
        _lib().zephyr_node_flush(self._h())

    def peers(self) -> List[int]:
        capacity = 64
        out = (ctypes.c_uint64 * capacity)()
        count = _lib().zephyr_node_peers(self._h(), out, capacity)
        return list(out[: min(count, capacity)])

    def peer_address(self, peer: int) -> str:
        buffer = ctypes.create_string_buffer(64)
        _check(_lib().zephyr_peer_address(self._h(), peer, buffer, 64))
        return buffer.value.decode()

    def peer_key(self, peer: int) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        _check(_lib().zephyr_peer_key(self._h(), peer, out))
        return bytes(out)

    def peer_stats(self, peer: int) -> PeerStats:
        stats = _PeerStats()
        stats.struct_size = ctypes.sizeof(_PeerStats)
        _check(_lib().zephyr_peer_stats_get(self._h(), peer, ctypes.byref(stats)))
        return PeerStats(stats.path_mtu, stats.rtt_us, stats.rtt_variation_us, stats.min_rtt_us, stats.loss_rate,
                         stats.congestion_window, stats.packets_in_flight, stats.delivery_rate,
                         stats.congestion_events, stats.protection, stats.key_exchanges)

    def probe_path(self, peer: int, address: str) -> None:
        _check(_lib().zephyr_node_probe_path(self._h(), peer, address.encode()))

    def rendezvous(self, server: str, room: str, timeout: float = 120.0, expected_peer: Optional[bytes] = None,
                   invitation: Optional[bytes] = None) -> RendezvousResult:
        result = _Rendezvous()
        result.struct_size = ctypes.sizeof(_Rendezvous)
        invite = (ctypes.c_uint8 * len(invitation)).from_buffer_copy(invitation) if invitation else None
        _check(_lib().zephyr_node_rendezvous(
            self._h(), server.encode(), room.encode(), int(timeout * 1000),
            _bytes32(expected_peer, "expected_peer") if expected_peer else None, invite,
            len(invitation) if invitation else 0, ctypes.byref(result)), "rendezvous")
        nat = {-1: None, 0: False, 1: True}[result.symmetric_nat]
        return RendezvousResult(result.start_in_ms, nat, bytes(result.peer_key), result.public_address.decode(),
                                result.peer_address.decode(), result.peer_local.decode(), result.peer_local6.decode())

    def relay_listen(self, relay: str) -> None:
        _check(_lib().zephyr_node_relay_listen(self._h(), relay.encode()))

    def connect_via_relay(self, relay: str, peer_key: bytes) -> int:
        peer = ctypes.c_uint64(0)
        _check(_lib().zephyr_node_connect_via_relay(self._h(), relay.encode(), _bytes32(peer_key, "peer_key"),
                                                    ctypes.byref(peer)))
        return peer.value

    def poll(self, timeout: float = 0.0) -> Optional[Event]:
        """The next event, waiting up to `timeout` seconds; None when there is none."""
        event = _Event()
        event.struct_size = ctypes.sizeof(_Event)
        if not _lib().zephyr_node_poll_event(self._h(), ctypes.byref(event), int(timeout * 1000)):
            return None
        data = ctypes.string_at(event.data, event.length) if event.data and event.length else b""
        return Event(event.kind, event.peer, event.status, event.channel, event.message_flags, event.sequence, data,
                     event.address.decode(), event.previous_address.decode())

    def events(self, timeout: float = 0.0) -> Iterator[Event]:
        """The events that are there (waiting up to `timeout` seconds for the first one)."""
        event = self.poll(timeout)
        while event is not None:
            yield event
            event = self.poll(0.0)

    def wait_for(self, kind: int, timeout: float = 10.0) -> Event:
        """The next event of `kind` (others are dropped), or TimeoutError."""
        import time

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            event = self.poll(0.05)
            if event is not None and event.kind == kind:
                return event
        raise TimeoutError(f"no event of kind {kind} within {timeout} s")
