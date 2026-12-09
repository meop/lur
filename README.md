# lur

A legacy unicast responder: answers one-shot mDNS queries for a Windows host's `.local` name, so simple resolvers, such
as Android's, can find it.

A one-shot resolver, such as the one in Termius on a phone, sends its question for `glass.local` to the mDNS group from
a port of its own and waits there for a plain DNS reply. RFC 6762 §6.7 says the responder answers it there, by unicast.
Windows' own responder answers it only to the multicast group on port 5353, which that resolver never hears, so the host
can't be found. Avahi, systemd-resolved and Apple's mDNSResponder already answer it.

lur answers just those queries: an `A`, `AAAA` or `ANY` question for this host's name, from any port but 5353, answered
to that port with the addresses of the interface the question came in on. Everything else, including every full mDNS
query, is left to Windows.

## Running

`lur` takes no arguments and prints nothing. It listens on UDP 5353, IPv4 and IPv6, alongside Windows' own responder,
and joins the mDNS group on every interface that is up, again every 30 seconds as interfaces change. The host's name is
its hostname's first label.

Start it at logon or boot, and let it in through the firewall on 5353/udp.

## Releases

Windows x86_64 and arm64, from GitHub Actions. Install with [gitbin](https://github.com/meop/gitbin): `gitbin add lur`.
