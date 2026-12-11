# herald

Stands in for the mDNS a host or a network lacks, so `.local` names are found where they otherwise would not be. Each
job is a subcommand; a host runs the one it needs.

| job       | for                                                                             | runs on      |
| --------- | ------------------------------------------------------------------------------- | ------------ |
| `respond` | one-shot resolvers asking a Windows host for its own `.local` name              | Windows      |
| `reflect` | guests behind a host's NAT, asking for the `.local` names of the LAN            | macOS, Linux |
| `gateway` | clients that ask only plain DNS, such as WireGuard peers, for a network's hosts | any          |

## respond

Answers one-shot mDNS queries for a Windows host's `.local` name, so simple resolvers, such as Android's, can find it.

A one-shot resolver, such as the one in Termius on a phone, sends its question for `glass.local` to the mDNS group from
a port of its own and waits there for a plain DNS reply. RFC 6762 §6.7 says the responder answers it there, by unicast.
Windows' own responder answers it only to the multicast group on port 5353, which that resolver never hears, so the host
can't be found. Avahi, systemd-resolved and Apple's mDNSResponder already answer it.

`herald respond` answers just those queries: an `A`, `AAAA` or `ANY` question for this host's name, from any port but
5353, answered to that port with the addresses of the interface the question came in on. Everything else, including
every full mDNS query, is left to Windows.

It takes no options and prints nothing. It listens on UDP 5353, IPv4 and IPv6, alongside Windows' own responder, and
joins the mDNS group on every interface that is up, again every 30 seconds as interfaces change. The host's name is its
hostname's first label.

Start it at logon or boot, and let it in through the firewall on 5353/udp.

## reflect

```sh
herald reflect en0 bridge100 bridge101
```

Carries questions for `.local` host names from the networks behind this host's NAT, such as a VM host's shared network,
out to the network the host is on, and the answers back in. mDNS is link-local, so a guest's question for a LAN host
never leaves the guest network by itself; the connection the guest then makes to the answer goes through the NAT like
any other.

The first interface is the network this host is on; the rest are the networks behind it. A question is carried only when
every question in it asks for the address (`A`, `AAAA` or `ANY`) of a `<host>.local` name, with its unicast-response bit
cleared so the answer comes back by multicast; service browsing and everything else stays where it is. Questions go out
over IPv4 and, when the first interface has IPv6, over IPv6 as well: some responders (systemd-resolved) answer only with
the addresses of the family they were asked over. A response from outside is carried in over IPv4, to the networks that
asked for a name it gives an address for in the last 3 seconds, with only its `A` and `AAAA` records, less any
link-local IPv6 address. Nothing goes the other way: a guest's address means nothing outside its NAT. IPv4 only, which
carries `AAAA` answers as well as `A`.

It runs alongside the OS responder on 5353 and never takes a datagram meant for it: each network's listener is bound to
the group's address, and its sender is connected to the group. Interfaces are looked for again every 30 seconds, so a VM
network that comes up later is picked up; what it opens and closes is written to stderr.

## gateway

```sh
herald gateway 127.0.0.1:5354 internal eth0
```

Answers plain DNS, on UDP and TCP at the given address, for `<host>.<domain>`, with the address `<host>.local` has on
the interface's network. It asks that network with a one-shot mDNS query (RFC 6762 §6.7) from a port of its own, and
waits a second for a unicast answer, so a host whose responder does not answer one-shot queries is not found.

- `A` for a host: its IPv4 addresses, kept at most 10 seconds; `NXDOMAIN` when nothing answers in time.
- Any other type for a host: an empty answer.
- Any other name: `REFUSED`. More than one question: `FORMERR`.

It sits behind a DNS server that forwards the domain to it, such as CoreDNS's `forward internal 127.0.0.1:5354`.

## Releases

From GitHub Actions, for macOS arm64, Linux arm64 and x86_64, and Windows arm64 and x86_64.

```sh
gitbin add herald
```

herald was called `lur` until 0.2.0, when it took on more than one job.
