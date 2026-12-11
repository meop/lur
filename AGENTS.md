# AGENTS.md

## Files

- `src/main.rs`: picks the job from the first argument.
- `src/respond.rs`: `herald respond`: the sockets (IPv4 and IPv6 on 5353, shared with the os responder), joining the
  group on each interface, and the receive loop.
- `src/dns.rs`: parsing a query and building the legacy unicast reply (RFC 6762 §6.7).
- `src/addr.rs`: this host's interfaces, and which addresses answer a given querier.

## After every code change

Run all five, and do not skip any:

```sh
cargo build --release
cargo test
cargo fmt
dprint fmt
cargo clippy --all-targets -- -D warnings
```

`dprint fmt` formats the markdown, with the settings in `dprint.json`; CI runs `dprint check`.

The code builds and its tests run on Linux too, and CI's Validate job runs them there. Releases are for Windows only:
`respond` is the only job, and every other OS's responder already answers what it does.

## Comments

No comment explains why code does what it does where a unit test can show it: the test is the explanation, and it fails
when the reasoning stops holding. A comment is only for what no test can show.

## Keeping this file current

Update this file whenever a source file is added, removed or renamed, or a convention changes. Update `README.md` when a
job is added, or what a job answers, its ports or how it is run changes.

## Trying it on a host

A test on a real host stops whatever else answers these queries there (Bonjour's `Bonjour Service`), lets `herald.exe`
in on 5353/udp with a temporary firewall rule, and puts both back afterwards. A one-shot query is any plain DNS query
sent to `224.0.0.251:5353` from a port other than 5353. `dig` drops the unicast reply, since it comes from the host's
address rather than the group's, so use a client that takes a reply from any address.

## Publishing

To cut a release: bump `version` in `Cargo.toml`, in the commit with the change it releases, and push to `main`. A
version with a pre-release part (`0.1.0-rc.1`) is published as a GitHub prerelease; one without, as a release.

The CI pipeline (`.github/workflows/pipeline.yaml`) runs: Version check (skips the release steps if `v<version>` already
exists), Validate (`cargo fmt --check`, `dprint check`, clippy and the tests, on Linux), and a Target job on a Windows
x86_64 and a Windows arm64 runner: clippy, test, and, for a release, build and package. Then Publish, which signs
`SHA256SUMS`, creates a GPG-signed tag `v<version>` and publishes the archives to a public GitHub release. Requires the
`GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` repository secrets. Never create the tag by hand.
