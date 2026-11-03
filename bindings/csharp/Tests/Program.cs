// Tests of the C# binding (a plain program: no test framework to download). Exit code 0 when every check passes.
//
//   dotnet run --project bindings/csharp/Tests -p:ZEPHYR_LIBRARY=build/cmake/Release

using System;
using System.Linq;
using System.Text;
using Zephyr;

internal static class Program
{
    private static int failures;

    private static void Check(bool condition, string what)
    {
        if (condition) return;
        failures++;
        Console.Error.WriteLine("check failed: " + what);
    }

    private static byte[] Range(int from) => Enumerable.Range(from, 32).Select(i => (byte)i).ToArray();

    private static (Node, Node) Pair()
    {
        var a = new Node(new NodeOptions { BindAddress = "127.0.0.1", IdentitySeed = Range(1) });
        var b = new Node(new NodeOptions { BindAddress = "127.0.0.1", IdentitySeed = Range(101) });
        a.Start();
        b.Start();
        return (a, b);
    }

    private static int Main()
    {
        Check(Library.AbiVersion == 1, "abi version");
        Check(System.Text.RegularExpressions.Regex.IsMatch(Library.Version, @"^\d+\.\d+\.\d+$"), "version text");

        var (a, b) = Pair();
        using (a)
        using (b)
        {
            Check(a.PublicKey.SequenceEqual(Library.IdentityPublicKey(Range(1))), "the seed gives the identity");

            // A UDP session, messages both ways, statistics.
            ulong peer = a.Connect("127.0.0.1:" + b.Port, Transport.Udp, b.PublicKey);
            Check(a.WaitFor(EventKind.Connected).Peer == peer, "connected event");
            ulong bPeer = b.WaitFor(EventKind.Connected).Peer;
            Check(a.Peers().Length == 1 && a.Peers()[0] == peer, "peers");
            Check(a.PeerKey(peer).SequenceEqual(b.PublicKey), "peer key");
            Check(a.PeerAddress(peer).StartsWith("127.0.0.1:"), "peer address");

            a.Send(peer, Encoding.UTF8.GetBytes("hello from C#"), SendFlags.Reliable, 5);
            var message = b.WaitFor(EventKind.Message);
            Check(Encoding.UTF8.GetString(message.Data) == "hello from C#", "message data");
            Check(message.Channel == 5 && message.Reliable && (message.MessageFlags & MessageFlags.Udp) != 0, "message info");

            var big = Enumerable.Range(0, 51_200).Select(i => (byte)(i * 7)).ToArray();
            b.Send(bPeer, big, SendFlags.Reliable);
            Check(a.WaitFor(EventKind.Message).Data.SequenceEqual(big), "a fragmented message");

            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (a.GetPeerStats(peer).PathMtu < 1472 && DateTime.UtcNow < deadline) a.Poll(TimeSpan.FromMilliseconds(20));
            Check(a.GetPeerStats(peer).PathMtu == 1472, "path MTU found");

            a.Disconnect(peer);
            Check(b.WaitFor(EventKind.Disconnected).Peer == bPeer, "disconnected event");

            // TCP, and a wrong pinned key.
            ulong tcp = a.Connect("127.0.0.1:" + b.Port, Transport.Tcp, b.PublicKey);
            a.WaitFor(EventKind.Connected);
            a.Send(tcp, Encoding.UTF8.GetBytes("over tcp"), SendFlags.None);
            Check(Encoding.UTF8.GetString(b.WaitFor(EventKind.Message).Data) == "over tcp", "tcp message");
            a.Connect("127.0.0.1:" + b.Port, Transport.Tcp, Library.IdentityPublicKey(Range(7)));
            Check(a.WaitFor(EventKind.Error).Status != 0, "a wrong key is refused");

            // Errors are exceptions.
            try { a.Send(123456, new byte[] { 1 }, SendFlags.Reliable); Check(false, "sending to nobody"); }
            catch (ZephyrException e) { Check(e.Status == 15, "peer not found is status 15"); }
            try { a.Connect("127.0.0.1:1", Transport.Udp, new byte[5]); Check(false, "short key"); }
            catch (ArgumentException) { }

            // Invitations.
            var invitation = Library.IssueInvitation(Range(50), Library.IdentityPublicKey(Range(1)), null, "room", 60);
            Check(invitation.Length > 64 && invitation.Length <= 253, "invitation size");
        }

        var late = new Node(new NodeOptions { BindAddress = "127.0.0.1" });
        late.Dispose();
        try { late.Start(); Check(false, "start after dispose"); }
        catch (ZephyrException) { }

        Console.WriteLine(failures == 0 ? "C# binding: all checks passed" : failures + " check(s) failed");
        return failures == 0 ? 0 : 1;
    }
}
