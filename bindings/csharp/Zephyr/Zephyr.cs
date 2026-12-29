// C# binding of the Zephyr C API (include/zephyr/zephyr_c.h) with P/Invoke. No dependency; netstandard2.1, so Unity 2021+
// and .NET both load it. The native library (zephyr_c.dll, libzephyr_c.so or libzephyr_c.dylib) must be where the runtime
// looks for it: next to the program, or in Unity's Plugins folder.
//
//   using var node = new Zephyr.Node(new Zephyr.NodeOptions { BindAddress = "127.0.0.1" });
//   node.Start();
//   ulong peer = node.Connect("example.org:9000", Zephyr.Transport.Udp);
//   while (node.Poll(TimeSpan.FromMilliseconds(100)) is { } e) {
//       if (e.Kind == Zephyr.EventKind.Connected) node.Send(e.Peer, data, Zephyr.SendFlags.Reliable, 1);
//   }
//
// In Unity, call Poll from Update (with TimeSpan.Zero): events are queued by the library, so nothing runs a Unity
// call from a network thread.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace Zephyr
{
    public enum Transport { Tcp = 0, Udp = 1 }

    [Flags]
    public enum SendFlags : uint
    {
        None = 0, Compress = 1, Reliable = 2, LowLatency = 4, Sequenced = 8, Unordered = 16, Deferred = 32, Queued = 64,
        Inline = 128,
    }

    public enum EventKind : uint { None = 0, Connected = 1, Disconnected = 2, Message = 3, Error = 4, Migrated = 5 }

    [Flags]
    public enum MessageFlags : byte { None = 0, Reliable = 1, Compressed = 2, Udp = 4 }

    /// <summary>A Zephyr call failed; Status is the ZEPHYR_ERR_* code of the C API.</summary>
    public sealed class ZephyrException : Exception
    {
        public int Status { get; }

        public ZephyrException(int status, string what = "")
            : base((what.Length > 0 ? what + ": " : "") + Native.StatusText(status) + " (" + status + ")")
        {
            Status = status;
        }
    }

    public sealed class NodeOptions
    {
        public ushort Port;
        public string BindAddress;
        public bool EnableIpv6;
        public bool EnableCompression = true;
        public bool MtuDiscovery = true;
        public bool AllowMigration = true;
        public bool EnableLanes;
        /// <summary>32 bytes: a stable identity. Null: a new one each run.</summary>
        public byte[] IdentitySeed;
        public uint IdleTimeoutMs;
        public uint HandshakeTimeoutMs;
        public uint MaxPendingEvents;
    }

    public sealed class Event
    {
        public EventKind Kind;
        public ulong Peer;
        public int Status;
        public byte Channel;
        public MessageFlags MessageFlags;
        public ulong Sequence;
        public byte[] Data = Array.Empty<byte>();
        public string Address = "";
        public string PreviousAddress = "";
        public bool Reliable => (MessageFlags & MessageFlags.Reliable) != 0;
    }

    public struct PeerStats
    {
        public uint PathMtu;
        public long RttMicroseconds, RttVariationMicroseconds, MinRttMicroseconds;
        public double LossRate;
        public uint CongestionWindow, PacketsInFlight;
        public ulong DeliveryRate, CongestionEvents;
    }

    public sealed class RendezvousResult
    {
        public uint StartInMs;
        /// <summary>Null: unknown.</summary>
        public bool? SymmetricNat;
        public byte[] PeerKey;
        public string PublicAddress, PeerAddress, PeerLocal, PeerLocal6;
    }

    internal static class Native
    {
        private const string Lib = "zephyr_c";

        [StructLayout(LayoutKind.Sequential)]
        internal struct Config
        {
            public uint StructSize;
            public ushort Port, Reserved0;
            public IntPtr BindAddress;
            public int EnableIpv6, EnableCompression, MtuDiscovery, AllowMigration, EnableLanes;
            public IntPtr IdentitySeed;
            public uint IdleTimeoutMs, HandshakeTimeoutMs, MaxPendingEvents, Reserved1;
            // zephyr_config_default writes the whole C struct: every field must be declared here.
            public int AllowAuthenticatedOnly, AllowUnprotected;
            public IntPtr PreSharedKey;
            public uint RekeyIntervalMs, FreshKeysIntervalMs;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct RawEvent
        {
            public uint StructSize, Kind;
            public ulong Peer;
            public int Status;
            public byte Channel, MessageFlags;
            public ushort Reserved0;
            public ulong Sequence;
            public IntPtr Data;
            public uint Length, Reserved1;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] Address;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] PreviousAddress;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct RawPeerStats
        {
            public uint StructSize, PathMtu;
            public long RttUs, RttVariationUs, MinRttUs;
            public double LossRate;
            public uint CongestionWindow, PacketsInFlight;
            public ulong DeliveryRate, CongestionEvents;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct RawRendezvous
        {
            public uint StructSize, StartInMs;
            public int SymmetricNat;
            public uint Reserved0;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] PeerKey;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] PublicAddress;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] PeerAddress;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] PeerLocal;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] PeerLocal6;
        }

        [DllImport(Lib)] internal static extern uint zephyr_c_abi_version();
        [DllImport(Lib)] internal static extern IntPtr zephyr_version();
        [DllImport(Lib)] internal static extern IntPtr zephyr_status_string(int status);
        [DllImport(Lib)] internal static extern void zephyr_config_default(ref Config config);
        [DllImport(Lib)] internal static extern IntPtr zephyr_node_create(ref Config config);
        [DllImport(Lib)] internal static extern void zephyr_node_destroy(IntPtr node);
        [DllImport(Lib)] internal static extern int zephyr_node_start(IntPtr node);
        [DllImport(Lib)] internal static extern void zephyr_node_stop(IntPtr node);
        [DllImport(Lib)] internal static extern ushort zephyr_node_port(IntPtr node);
        [DllImport(Lib)] internal static extern void zephyr_node_public_key(IntPtr node, byte[] key);
        [DllImport(Lib)] internal static extern int zephyr_node_poll_event(IntPtr node, ref RawEvent ev, uint timeoutMs);
        [DllImport(Lib)] internal static extern int zephyr_node_connect(IntPtr node, byte[] address, int transport, byte[] expectedKey, out ulong peer);
        [DllImport(Lib)] internal static extern int zephyr_node_connect_candidates(IntPtr node, IntPtr[] addresses, UIntPtr count, int transport, int holePunch, byte[] expectedKey, out ulong peer);
        [DllImport(Lib)] internal static extern int zephyr_node_disconnect(IntPtr node, ulong peer);
        [DllImport(Lib)] internal static extern int zephyr_node_send(IntPtr node, ulong peer, byte[] data, UIntPtr length, uint flags, byte channel);
        [DllImport(Lib)] internal static extern UIntPtr zephyr_node_broadcast(IntPtr node, byte[] data, UIntPtr length, uint flags, byte channel);
        [DllImport(Lib)] internal static extern void zephyr_node_flush(IntPtr node);
        [DllImport(Lib)] internal static extern UIntPtr zephyr_node_peers(IntPtr node, ulong[] peers, UIntPtr capacity);
        [DllImport(Lib)] internal static extern int zephyr_peer_address(IntPtr node, ulong peer, byte[] buffer, UIntPtr capacity);
        [DllImport(Lib)] internal static extern int zephyr_peer_key(IntPtr node, ulong peer, byte[] key);
        [DllImport(Lib)] internal static extern int zephyr_peer_stats_get(IntPtr node, ulong peer, ref RawPeerStats stats);
        [DllImport(Lib)] internal static extern int zephyr_node_probe_path(IntPtr node, ulong peer, byte[] address);
        [DllImport(Lib)] internal static extern int zephyr_node_rendezvous(IntPtr node, byte[] server, byte[] room, uint timeoutMs, byte[] expectedPeer, byte[] invitation, UIntPtr invitationLength, ref RawRendezvous result);
        [DllImport(Lib)] internal static extern int zephyr_node_relay_listen(IntPtr node, byte[] relay);
        [DllImport(Lib)] internal static extern int zephyr_node_connect_via_relay(IntPtr node, byte[] relay, byte[] peerKey, out ulong peer);
        [DllImport(Lib)] internal static extern int zephyr_invitation_issue(byte[] issuerSeed, byte[] holder, byte[] audience, byte[] room, uint validForSeconds, byte[] output, UIntPtr capacity, out UIntPtr length);
        [DllImport(Lib)] internal static extern void zephyr_identity_public_key(byte[] seed, byte[] output);

        internal static byte[] Utf8Z(string text) => text == null ? null : Encoding.UTF8.GetBytes(text + "\0");

        internal static string FromZ(byte[] buffer)
        {
            int end = Array.IndexOf(buffer, (byte)0);
            return Encoding.UTF8.GetString(buffer, 0, end < 0 ? buffer.Length : end);
        }

        internal static string StatusText(int status) => Marshal.PtrToStringAnsi(zephyr_status_string(status)) ?? "";

        internal static void Check(int status, string what = "")
        {
            if (status != 0) throw new ZephyrException(status, what);
        }

        internal static byte[] Key(byte[] value, string name)
        {
            if (value != null && value.Length != 32) throw new ArgumentException(name + " must be 32 bytes");
            return value;
        }
    }

    public static class Library
    {
        public static uint AbiVersion => Native.zephyr_c_abi_version();
        public static string Version => Marshal.PtrToStringAnsi(Native.zephyr_version());

        public static byte[] IdentityPublicKey(byte[] seed)
        {
            var key = new byte[32];
            Native.zephyr_identity_public_key(Native.Key(seed, nameof(seed)) ?? throw new ArgumentNullException(nameof(seed)), key);
            return key;
        }

        /// <summary>Signs an invitation (roadmap F9) for the node whose public key is <paramref name="holder"/>.</summary>
        public static byte[] IssueInvitation(byte[] issuerSeed, byte[] holder, byte[] audience = null, string room = null, uint validForSeconds = 600)
        {
            var buffer = new byte[512];
            Native.Check(Native.zephyr_invitation_issue(Native.Key(issuerSeed, nameof(issuerSeed)), Native.Key(holder, nameof(holder)),
                Native.Key(audience, nameof(audience)), Native.Utf8Z(room), validForSeconds, buffer, (UIntPtr)buffer.Length, out var length), "issuing an invitation");
            var result = new byte[(int)length];
            Array.Copy(buffer, result, result.Length);
            return result;
        }
    }

    public sealed class Node : IDisposable
    {
        private IntPtr handle;

        public Node(NodeOptions options = null)
        {
            options ??= new NodeOptions();
            var config = new Native.Config();
            Native.zephyr_config_default(ref config);
            config.Port = options.Port;
            config.EnableIpv6 = options.EnableIpv6 ? 1 : 0;
            config.EnableCompression = options.EnableCompression ? 1 : 0;
            config.MtuDiscovery = options.MtuDiscovery ? 1 : 0;
            config.AllowMigration = options.AllowMigration ? 1 : 0;
            config.EnableLanes = options.EnableLanes ? 1 : 0;
            if (options.IdleTimeoutMs != 0) config.IdleTimeoutMs = options.IdleTimeoutMs;
            if (options.HandshakeTimeoutMs != 0) config.HandshakeTimeoutMs = options.HandshakeTimeoutMs;
            if (options.MaxPendingEvents != 0) config.MaxPendingEvents = options.MaxPendingEvents;
            IntPtr bind = IntPtr.Zero;
            IntPtr seed = IntPtr.Zero;
            try
            {
                if (options.BindAddress != null)
                {
                    bind = Marshal.StringToHGlobalAnsi(options.BindAddress);
                    config.BindAddress = bind;
                }
                if (options.IdentitySeed != null)
                {
                    Native.Key(options.IdentitySeed, "IdentitySeed");
                    seed = Marshal.AllocHGlobal(32);
                    Marshal.Copy(options.IdentitySeed, 0, seed, 32);
                    config.IdentitySeed = seed;
                }
                handle = Native.zephyr_node_create(ref config); // copies what it needs
            }
            finally
            {
                if (bind != IntPtr.Zero) Marshal.FreeHGlobal(bind);
                if (seed != IntPtr.Zero) Marshal.FreeHGlobal(seed);
            }
            if (handle == IntPtr.Zero) throw new ZephyrException(1, "creating a node");
        }

        ~Node() => Dispose();

        public void Dispose()
        {
            if (handle != IntPtr.Zero)
            {
                Native.zephyr_node_destroy(handle);
                handle = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }

        private IntPtr H => handle != IntPtr.Zero ? handle : throw new ZephyrException(2, "the node is disposed");

        public void Start() => Native.Check(Native.zephyr_node_start(H), "starting the node");
        public void Stop() => Native.zephyr_node_stop(H);
        public ushort Port => Native.zephyr_node_port(H);

        public byte[] PublicKey
        {
            get
            {
                var key = new byte[32];
                Native.zephyr_node_public_key(H, key);
                return key;
            }
        }

        public ulong Connect(string address, Transport transport = Transport.Udp, byte[] expectedKey = null)
        {
            Native.Check(Native.zephyr_node_connect(H, Native.Utf8Z(address), (int)transport, Native.Key(expectedKey, nameof(expectedKey)), out var peer), "connecting to " + address);
            return peer;
        }

        public ulong ConnectCandidates(IReadOnlyList<string> addresses, Transport transport = Transport.Udp, bool holePunch = false, byte[] expectedKey = null)
        {
            var pointers = new IntPtr[addresses.Count];
            try
            {
                for (int i = 0; i < pointers.Length; i++) pointers[i] = Marshal.StringToHGlobalAnsi(addresses[i]);
                Native.Check(Native.zephyr_node_connect_candidates(H, pointers, (UIntPtr)pointers.Length, (int)transport, holePunch ? 1 : 0, Native.Key(expectedKey, nameof(expectedKey)), out var peer), "connecting");
                return peer;
            }
            finally
            {
                foreach (var p in pointers) if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
            }
        }

        public void Disconnect(ulong peer) => Native.Check(Native.zephyr_node_disconnect(H, peer));

        public void Send(ulong peer, byte[] data, SendFlags flags = SendFlags.Reliable, byte channel = 0) =>
            Native.Check(Native.zephyr_node_send(H, peer, data, (UIntPtr)data.Length, (uint)flags, channel), "sending");

        public int Broadcast(byte[] data, SendFlags flags = SendFlags.Reliable, byte channel = 0) =>
            (int)Native.zephyr_node_broadcast(H, data, (UIntPtr)data.Length, (uint)flags, channel);

        public void Flush() => Native.zephyr_node_flush(H);

        public ulong[] Peers()
        {
            var buffer = new ulong[64];
            int count = (int)Native.zephyr_node_peers(H, buffer, (UIntPtr)buffer.Length);
            count = Math.Min(count, buffer.Length);
            var result = new ulong[count];
            Array.Copy(buffer, result, count);
            return result;
        }

        public string PeerAddress(ulong peer)
        {
            var buffer = new byte[64];
            Native.Check(Native.zephyr_peer_address(H, peer, buffer, (UIntPtr)buffer.Length));
            return Native.FromZ(buffer);
        }

        public byte[] PeerKey(ulong peer)
        {
            var key = new byte[32];
            Native.Check(Native.zephyr_peer_key(H, peer, key));
            return key;
        }

        public PeerStats GetPeerStats(ulong peer)
        {
            var raw = new Native.RawPeerStats { StructSize = (uint)Marshal.SizeOf<Native.RawPeerStats>() };
            Native.Check(Native.zephyr_peer_stats_get(H, peer, ref raw));
            return new PeerStats
            {
                PathMtu = raw.PathMtu, RttMicroseconds = raw.RttUs, RttVariationMicroseconds = raw.RttVariationUs,
                MinRttMicroseconds = raw.MinRttUs, LossRate = raw.LossRate, CongestionWindow = raw.CongestionWindow,
                PacketsInFlight = raw.PacketsInFlight, DeliveryRate = raw.DeliveryRate, CongestionEvents = raw.CongestionEvents,
            };
        }

        public void ProbePath(ulong peer, string address) => Native.Check(Native.zephyr_node_probe_path(H, peer, Native.Utf8Z(address)));

        public RendezvousResult Rendezvous(string server, string room, TimeSpan? timeout = null, byte[] expectedPeer = null, byte[] invitation = null)
        {
            var raw = new Native.RawRendezvous { StructSize = (uint)Marshal.SizeOf<Native.RawRendezvous>() };
            uint ms = timeout.HasValue ? (uint)timeout.Value.TotalMilliseconds : 0;
            Native.Check(Native.zephyr_node_rendezvous(H, Native.Utf8Z(server), Native.Utf8Z(room), ms, Native.Key(expectedPeer, nameof(expectedPeer)),
                invitation, (UIntPtr)(invitation?.Length ?? 0), ref raw), "rendezvous");
            return new RendezvousResult
            {
                StartInMs = raw.StartInMs, SymmetricNat = raw.SymmetricNat < 0 ? (bool?)null : raw.SymmetricNat == 1, PeerKey = raw.PeerKey,
                PublicAddress = Native.FromZ(raw.PublicAddress), PeerAddress = Native.FromZ(raw.PeerAddress),
                PeerLocal = Native.FromZ(raw.PeerLocal), PeerLocal6 = Native.FromZ(raw.PeerLocal6),
            };
        }

        public void RelayListen(string relay) => Native.Check(Native.zephyr_node_relay_listen(H, Native.Utf8Z(relay)));

        public ulong ConnectViaRelay(string relay, byte[] peerKey)
        {
            Native.Check(Native.zephyr_node_connect_via_relay(H, Native.Utf8Z(relay), Native.Key(peerKey, nameof(peerKey)), out var peer));
            return peer;
        }

        /// <summary>The next event, waiting up to <paramref name="timeout"/>; null when there is none. One thread at a time.</summary>
        public Event Poll(TimeSpan timeout = default)
        {
            var raw = new Native.RawEvent
            {
                StructSize = (uint)Marshal.SizeOf<Native.RawEvent>(),
                Address = new byte[64],
                PreviousAddress = new byte[64],
            };
            if (Native.zephyr_node_poll_event(H, ref raw, (uint)Math.Max(0, timeout.TotalMilliseconds)) == 0) return null;
            var data = new byte[raw.Length];
            if (raw.Length != 0) Marshal.Copy(raw.Data, data, 0, data.Length);
            return new Event
            {
                Kind = (EventKind)raw.Kind, Peer = raw.Peer, Status = raw.Status, Channel = raw.Channel,
                MessageFlags = (MessageFlags)raw.MessageFlags, Sequence = raw.Sequence, Data = data,
                Address = Native.FromZ(raw.Address), PreviousAddress = Native.FromZ(raw.PreviousAddress),
            };
        }

        /// <summary>The next event of a kind (the others are dropped), or a TimeoutException.</summary>
        public Event WaitFor(EventKind kind, TimeSpan? timeout = null)
        {
            var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(10));
            while (DateTime.UtcNow < deadline)
            {
                var e = Poll(TimeSpan.FromMilliseconds(50));
                if (e != null && e.Kind == kind) return e;
            }
            throw new TimeoutException("no event of kind " + kind);
        }
    }
}
