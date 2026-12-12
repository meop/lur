# AGENTS.md

## Files

- `src/main.rs`: picks the job from the first argument.
- `src/respond.rs`: `herald respond`: the sockets (IPv4 and IPv6 on 5353, shared with the os responder), joining the
  group on each interface, and the receive loop.
- `src/reflect.rs`: `herald reflect`, unix only: each network's sockets, opened and closed as its interface comes and
  goes, the outside network's IPv6 pair, and the loop carrying questions out and answers in.
- `src/gateway.rs`: `herald gateway`: the UDP and TCP servers, what each query is answered with, and the one-shot mDNS
  lookup behind it.
- `src/dns.rs`: parsing queries and responses; the legacy unicast reply (RFC 6762 §6.7); which queries and responses
  `reflect` carries; the one-shot query and plain reply `gateway` uses.
- `src/addr.rs`: this host's interfaces, by name and index, and which addresses answer a given querier.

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

CI's Validate job runs the tests on Linux. Releases are for every target, macOS arm64, Linux arm64 and x86_64 (musl,
static) and Windows arm64 and x86_64, though each job is for some: `respond` is for Windows, whose responder alone
leaves its queries unanswered, `reflect` is unix only, and `gateway` runs anywhere.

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

CI uses `ubuntu-latest`, `macos-latest` and `windows-latest` for the native x64/Apple Silicon jobs. Linux ARM64 uses
`ubuntu-26.04-arm`, and Windows ARM64 uses `windows-11-arm`, because these architectures have no standard floating
latest label. Linux releases remain statically linked against musl, so the runner does not establish a glibc runtime
requirement.

## Publishing

To cut a release: bump `version` in `Cargo.toml`, in the commit with the change it releases, and push to `main`. A
version with a pre-release part (`0.1.0-rc.1`) is published as a GitHub prerelease; one without, as a release.

The CI pipeline (`.github/workflows/pipeline.yaml`) runs: Version check (skips the release steps if `v<version>` already
exists), Validate (`cargo fmt --check`, `dprint check`, clippy and the tests, on Linux), and a Target job on a runner of
each target: clippy, test, and, for a release, build and package. Then Publish, which signs `SHA256SUMS`, creates a
GPG-signed tag `v<version>` and publishes the archives to a public GitHub release. Requires the `GPG_PRIVATE_KEY` and
`GPG_PASSPHRASE` repository secrets. Never create the tag by hand.
