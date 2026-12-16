# Round 14 — the plan

The owner's message of 2026-10-18 answered Q-145 … Q-177, set a principle
above them — atomos describes **infrastructure state**, nothing that changes
while a machine runs — added rules that do not change, and gave a large work
order: PostgreSQL, an app model with build environments, containers, a user's
own tests and the world disturbed around an image, a CLI that finds its
configuration, warnings with identifiers, and a cleanup. The preflight
questions it raised were answered the same day; every answer is in
[decided](decided.md#round-14--answered-2026-10-18), indexed as Q-145 …
Q-231 in [the questions](../QUESTIONS.md#settled). This page is the order
they are built in.

## How it is ordered

1. **Take away** what the principle and the answers remove, before anything is
   built on it.
2. **Dependencies and linking**: every program linked dynamically against
   Debian, OpenSSL the one cryptography library — early, because every later
   change is written against it.
3. **The foundations** everything after uses: the warnings catalogue, the
   module contract and its test kit, golden files, the test image laid over
   the shipped one, the shadow vault, the environment's simulators.
4. **The system's defaults** that change every image: NTS, DNSSEC, D-Bus,
   zRAM, the bounded writers, the kiosk's devices, the firewall's ceilings and
   fast path, the exposure warnings.
5. **The features**, in the order their dependencies fall: Caddy and the
   internal CA before anything reached through them; the app model before web
   apps, PostgreSQL's connectors and containers; the user's tests and the
   disturbed world on top of the test foundation.

The CLI and the documentation move beside every layer. The cleanup came first
(`target/` was 125 GB; [W0](#w0--cleanup-and-bookkeeping)).

## Work packages

### W0 — Cleanup and bookkeeping

- `target/` and `fuzz/target*` emptied of what no build uses (140 GB); the
  sweep of `ci/run-all.sh` extended to `fuzz/target-afl` and to the scratch of
  measurements, so the directory stays far below the owner's 200 GB.
- The answers in the Settled index and in `decided.md`; the preflight page
  gone, its analyses [below](#the-analyses).
- CONTRIBUTING: the rules of both messages — nothing in the shadow, dynamic
  linking against Debian, Caddy the one ACME client, the warnings catalogue,
  the test strategy, logging, security, exposure, sockets, tailoring,
  performance, the module standard, documentation, cryptography, and the
  standing removal of what is no longer used.
- `ci/host-setup.sh`: what the build machine needs, in one run.

### W1 — Take away

- The keyring becomes `atomos-keyring`: crate, unit, claims, pages (Q-182).
- The socket interface's plan, `atomos-admin` (Q-173, Q-174).
- Person-shaped pieces: `wireguard.peers.user`, the person certificates of
  Q-134, the VPN network's separated peers (Q-199), people's devices in the
  examples and fixtures (Q-183), `kiosk.needs_root` (Q-226).
- `atomos-first-boot.service` and its claim (Q-149); `wtmp`, `btmp`,
  `lastlog` (Q-145).
- Anything atomos makes in the shadow, as the audit finds it (§6a).

### W2 — Dependencies and linking

- Every program — `atomos`, `atomos-init`, `atomos-testd`, `atomos-keyring`,
  `atomos-dyndns` — built for the GNU target and linked dynamically against
  Debian's libraries; no musl, no vendored C. `atomos-init` runs before the
  root is there, so the initramfs carries the image's own `ld.so` and
  `libc.so.6` beside it — Debian's, from the same build.
- OpenSSL for all cryptography and TLS (Q-204): the vault's Argon2id,
  ChaCha20-Poly1305 and HKDF (OpenSSL 3.5 has all three), the CA and its
  certificates, Secure Boot's keys and signature, SSH and WireGuard keys,
  digests, randomness, HTTPS through a TLS step of our own on OpenSSL in
  `ureq`'s connector chain (`ureq`'s native TLS comes only with a bundled root
  list; where the step lives is
  [Q-237](../QUESTIONS.md#settled)). `ring`,
  `rustls`, RustCrypto, `rcgen`, `x25519-dalek`, `ssh-key` go.
- `zbus` replaced by `dbus` (Q-152); `lzma-rust2` by liblzma; libzstd, zlib
  and jemalloc linked from Debian.
- Written here, with tests (Q-205): the changing terminal lines, the
  `--verbose` logger, the tar reader; `clap_complete_nushell` dropped.
- Each a decision record (§4); the counts of crates before and after.

### W3 — Foundations

- **The warnings catalogue** (rule 1.4): one registry — identifier, category,
  text, why, what to do — every warning raised through it, collected after the
  build's summary, each with a page in `docs/warnings/`, acknowledged only with
  a reason in the configuration (Q-225). The contract stage refuses a warning
  without its page.
- **The module contract and its test kit** (Q-230): a fragment planned against
  a recording sandbox, golden files (`ATOMOS_BLESS=1`), the oracle, claims with
  negative counterparts and breakers, fault injections, a VM scenario; every
  module brought up to it.
- **The test image laid over the shipped one** (Q-184), in the cache under the
  real image's digest; `atomos test <configuration>` building it; a line per
  test as it is answered, `--report junit`.
- **The shadow vault** (Q-170); **the keys directory** for tests (Q-198).
- **The environment as code**: QEMU's monitor protocol for links, disks,
  cards, reboots and power; the PPPoE concentrator as a crate of its own
  (Q-157); DHCP, DNS (signed and stripped), NTS, a DynDNS provider and Pebble
  as the world's servers.
- **Acceptance tests in parallel**; every test's time recorded; sections
  runnable alone (Q-188).

### W4 — The system's defaults

- Time (Q-150, Q-190): NTS from PTB and Netnod, the network's DHCP server
  tried first over NTS, the YAML's as fallback; NTS only towards clients.
- Names (Q-151, Q-191): a validating dnsmasq on every machine; the client's
  fallback said in the journal; the router's never; a stripping router tested;
  `captive_portal: true`.
- D-Bus on every image (Q-165); zRAM, measured; `wtmp.db` documented.
- Bounded writers in memory (Q-229): a RAM disk per service, the overlay's
  upper layer bounded, a cgroup per login, `/tmp` per user; claimed and driven
  to their bounds.
- The kiosk (Q-153, Q-154, Q-193, Q-194, Q-231): `PrivateDevices`, the device
  vocabulary shared with apps, allow and deny with wildcards tested against
  Chromium.
- The firewall (Q-155, Q-156, Q-195, Q-196): the connection table sized, the
  ceilings per client, the fast path as the research decides.
- Exposure (Q-183, Q-200, Q-220): what may be reached unwarned, what warns,
  what is refused.

### W5 — Caddy, ACME and the internal CA

- Caddy the one ACME client, also without sites, handing certificates to
  every service and reloading them; Let's Encrypt or the internal CA per
  service; Pebble in the tests, ZeroSSL in reserve, an expiry watch, CAA and
  public DNS checked at build time (Q-202).
- The internal CA's root in the vault, intermediates issued by the keyring at
  every boot (Q-201); P-384; TLS 1.3 only.
- Client certificates per site, an intermediate per issuing app, the verified
  certificate passed on in headers; ACME's challenges proven untouched (Q-180,
  Q-181).
- `testssl.sh` against every TLS endpoint.

### W6 — Keys and SSH

- Secure Boot keys by `atomos keys secure-boot` with OpenSSL (Q-163, Q-164),
  booted under Secure Boot in a test with them enrolled.
- SSH (Q-178): accounts enabled for SSH explicitly, root by key, passwords
  forbidden, `sshd` hardened and held to `ssh-audit`.
- Every key and artifact a build makes, tested (Q-159).

### W7 — WireGuard and DynDNS

- Peer files with the `domain` endpoint, split or full per peer (Q-158,
  Q-197); the prober as a peer, so that `atomos test` asks what only a peer
  of a WireGuard network of the image's own can (it cannot yet, and says so:
  not asked); `clients:` per network (Q-199); the sensor case.
- DynDNS asked by the prober as the provider (Q-169, Q-170).

### W8 — Apps and build environments

- `apps:` replacing `services:` (Q-217); presets for web apps, Rust and the
  general case; listening on a port or a socket (Q-208).
- Sources from git or a local path (Q-209, Q-211); build environments for web
  and Rust (Q-212); runtimes pinned and checked (Q-168, Q-206); caches global
  and per project (Q-213).

### W9 — PostgreSQL

**Superseded 2026-12-16 (owner, voice):** the native PostgreSQL module is
removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap
M5.9).

- Databases, connector roles, the connection strings, remote access with TLS
  and vault credentials, owner roles (Q-214, Q-216); in memory without a pool,
  warned (Q-172); cut to atomos and measured.

### W10 — Containers

- The store written by atomos, Podman as root under a drop-in, pods, declared
  networks, the rules in the one ruleset, PostgreSQL by ident map (Q-175 …
  Q-177, Q-215, Q-218, Q-219).

### W11 — The command line

- The configuration found (Q-222), `atomos init` (Q-223), the vault's commands
  (Q-224), the download line (Q-221), the warnings overview.

### W12 — The user's tests

- `tests:` (Q-186), the disturbed world (Q-187), the long run (Q-188), the
  nightly tier (Q-189), the security scan by default.

### W13 — Cut to atomos, everywhere

- Debian, the kernel and every service re-read against current
  recommendations, measured and checked again; the journal rule audited;
  performance tests for what is built.

### W14 — The documentation

- Every package updates its pages as it lands; a sweep for anything forgotten;
  the status page kept current.

## Effort

Roughly 600–1000 hours of autonomous work; the largest parts the app model
and its build environments, the test foundation with the user's tests, the
move to OpenSSL and dynamic linking, PostgreSQL, containers and Caddy.

## The analyses

The five analyses the message asked for, as the preflight page carried them;
the owner took A1 whole, A2 as Q-192, Q-204 and Q-205 changed it, A4 with
Q-179's and Q-180's corrections, and the answers resolved A5's contradictions. Where an
answer changed a line, the line says so.

### A1 — Testability, from far enough away

#### How the project tests itself today

| Layer | What it is | Size today |
| --- | --- | --- |
| Unit and property tests | Every crate, `cargo test`; `proptest` at the parser boundaries | 2,163 tests |
| Oracles | A generated file asked of the program that reads it — `nft --check`, `systemd --test`, `dnsmasq --test`, `nmcli --offline`, `sshd -t`, `nsupdate`, `sbverify`, OpenSSL, Jinja2 … | 67 ignored tests, run by the `mechanism` stage |
| Contract | Every schema field derived into a claim or argued unassertable; every unit under the baseline; no external command on a build path; no configuration made from code | `contract` stage |
| Coverage | The core at 100 % of lines, the workspace at 80 % | `coverage` stage |
| Fuzzing | `afl.rs` targets at every parser boundary, a committed corpus, a smoke run per merge | 15 targets |
| Acceptance | Images built and booted in QEMU: a gateway, a router and its client, a kiosk, the vault three ways, Secure Boot, a VM's disk, reproducibility, the prober, `atomos test` | 11 + 5 tests, 31 minutes, one after another |

#### How an image is tested today

Every declaration derives claims (levels 1–4) that travel in the image; the
daemon answers what can be asked from inside, the prober what only a network
can answer; `atomos test <image>` boots both and reports. A claim never shown
to fail proves nothing, so the prober's acceptance test hands in four untrue
claims that must fail.

#### What is missing

- **No claim is shown to be able to fail**, apart from those four. A claim that
  holds whatever the machine does is the most expensive kind of test: it
  costs a boot and proves nothing.
- **Generated files are compared ad hoc**: a test asserts the lines it thought
  of. Nothing notices a line nobody asserted that changes.
- **Every module's tests build their own harness**: of the 31 test files of
  `atomos-modules`, 16 define their own stand-in sandbox, and each its own way
  to an oracle and to its claims.
- **The environment is simulated in part**: DHCP, the world's resolvers, a
  PPPoE concentrator on the host. No cable pulled, no disk added or removed, no
  disk full, no clock jumped, no power cut, no reboot under test.
- **The acceptance tests run one after another**, 31 minutes on a 16-core
  machine.
- **Nobody measures what a test costs**, so nobody notices when one doubles.
- **The test image is not the shipped image**: its root file system is packed
  again with the daemon, its unit, the claims, the networks and the world in
  it. What was tested is another squashfs than what ships, even where the files
  are the same.
- **The composition is barely asked**: each module's claims are its own;
  what holds only when modules meet — a proxied site's name resolving on the
  networks named, its backend closed from all of them, its certificate
  chaining to the internal CA — is not derived anywhere.
- **The user's side reports only a summary**, and the security of what is
  reachable is asked by `ssh-audit` alone.

#### Proposals for our side

1. **A module contract** (Q-230): every module ships, beside its code, its
   schema fragment, its golden cases, its oracle, its claims with each one's
   negative counterpart and **breaker** — how to break the property on a
   running machine — its fault injections, its virtual-machine scenario and
   its page. The `contract` stage refuses a module missing one. A module author
   writes the cases, not a harness.
2. **Breakers**: a run per fixture that boots once, asks every claim (all must
   hold), then applies each claim kind's breaker — stop the unit, change the
   file, open the port, take the address — and asks again (each must fail).
   Every claim proven able to fail, on every fixture, every merge.
3. **Golden files** for everything a build writes, per module case, blessed
   with `ATOMOS_BLESS=1`; a changed line is a reviewed diff, a stale golden a
   failure.
4. **A pairwise generator over the schema**: every field's domain from the
   schema itself, pairwise combinations generated, each one validated (refused
   with a message, never a panic), planned, run against the recording sandbox
   and its claims derived; a sample booted per merge, all of them in the long
   tier.
5. **The environment as code** (section 3.2): a machine handle over QEMU's
   monitor protocol — a link down and up, a card or a disk added and taken
   away, a reboot, power cut — and the world's simulators, each our own:
   PPPoE with its ugly cases (Q-157), DHCP and DNS upstream, NTS servers, a
   DynDNS provider, an ACME CA, bit flips on a disk.
6. **Acceptance tests side by side**, as many machines at once as memory and
   processors allow: the 31 minutes to about ten.
7. **Every test's time recorded** per run, with the trend beside it; a test
   that grows past its category's budget fails.
8. **Mutation testing** (`cargo-mutants`) over the core in the long tier: a
   mutant that survives is a missing test, written before the next merge.
9. **Composition claims**: derived from what modules do together — the
   proxied site, the peer and the network it joins, the container and the
   firewall's forwarding, the database and its connector — each with its
   negative counterpart.
10. **A module author's inner loop**: the module's cases in seconds, and its
    scenario booted from the cache — an image with that module and nothing
    else it does not need — in about a minute.

#### Proposals for the user's side

1. **What is tested is what ships** (Q-184): the shipped root file system byte
   for byte, the test's additions laid over it.
2. **A line per claim and per test** as it is answered, and a report for a CI
   to read (`--report junit`).
3. **Negative counterparts derived** with every claim, as on our side.
4. **A security scan by default**: every TCP and UDP port asked from every
   network against what the ruleset says (an unexpected open port fails),
   `ssh-audit`, `testssl.sh` against every TLS endpoint, and the traffic of the
   run captured and looked through for plaintext on anything not exempt by
   protocol (section 3.4).
5. **The user's own tests** (Q-186), each a few lines.
6. **The world disturbed** (Q-187) and the long run (Q-188).
7. **Every key and artifact the build made, tested** with the shadow vault and
   the keys directory (Q-159, Q-170).
8. **What a run saw, kept** when it failed: both machines' serial lines, the
   capture, the timings, under the cache, named in the summary.

### A2 — Dependencies

Today the lock file holds 283 crates from outside the project (tests'
included). The programs on the target are small already —
`atomos-dyndns` 33, the keyring 93 of which `zbus` alone is 65 — and the
command-line tool 136.

| Dependency | Used by | Brings | For | Proposal |
| --- | --- | --- | --- | --- |
| `zbus` | agent | 65 | NetworkManager's secret agent over D-Bus | **Replaced** by `dbus` (libdbus), decided (Q-152) |
| `ureq` + `rustls` + `ring` + `rustls-platform-verifier` | oci, dyndns | 24 | HTTPS to registries, the archive, a DynDNS provider | **OpenSSL on the host** (`ureq`'s `native-tls`, Debian's libssl and trust store, Debian's security updates); **answered: OpenSSL everywhere, `atomos-dyndns` included** (Q-204) |
| `rcgen` + `yasna` + `pem` + `time` | engine | 16 + | The internal CA's certificates; Secure Boot's `SignedData` | **OpenSSL** builds the certificates; the Authenticode structure is DER written here — a writer, not cryptography — and signed by OpenSSL |
| `ssh-key` | engine | 20 | Making Ed25519 keys and writing them in OpenSSH's format | **OpenSSL** makes the key; OpenSSH's format written here |
| `x25519-dalek` | engine | 12 | WireGuard keys | **OpenSSL** (X25519) |
| `argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `base64ct` | vault | 36 | The vault's format, on the host and in the keyring | **Answered: OpenSSL** (Q-204), whose 3.5 has Argon2id, ChaCha20-Poly1305 and HKDF; the format unchanged, held to vaults written before |
| `sha2` elsewhere | config, oci, settings, engine | — | Digests | **OpenSSL** on the host |
| `indicatif` + `console` | output | 6 | Lines that change in place | **Written here**: one way of speaking is ours already; what is left of them is a spinner and a line rewritten |
| `tracing` + `tracing-subscriber` | engine, oci, modules, output | 7 | What `--verbose` prints | **Written here**: a logger of a hundred lines that prints what the steps say |
| `tar` | engine, oci | 8 | Reading layers and Debian's packages | **Written here**: a reader of POSIX, GNU and PAX headers, behind the fuzz target that already reads layers |
| `clap_complete_nushell` | cli | 1 | Completions for Nushell | **Dropped** |
| `lzma-rust2` | engine | 12 | `.xz` in Debian's archive and packages | **liblzma** (xz-utils), linked as libzstd is — the C library every distribution decodes `.xz` with |
| `flate2`, `zstd`, `serde`, `serde_json`, `serde-saphyr`, `clap`, `thiserror`, `anyhow`, `rustix`, `libc`, `secrecy`, `zeroize`, `tikv-jemallocator`, `proptest` | — | — | — | **Kept**: each the standard of its kind, or decided |

Cryptography is never written here (section 3.11); a structure around it,
like Authenticode's DER or OpenSSH's key file, is not cryptography and is
smaller than the crates that do it. If the proposals are taken, the keyring
goes from 93 crates to about 30 (counted: what it uses beyond `zbus`'s tree is
28); the command-line tool loses several dozen, counted exactly once the list is
decided, since much of what each brings is shared.

### A3 — What else is exposed

Every opening an image can have, against section 3.5:

| What | Where | Encrypted | Under 3.5 |
| --- | --- | --- | --- |
| SSH | `ssh.reachable_from` | yes | — |
| WireGuard | the public network | yes | — |
| Caddy, 443 | every network a proxied thing is reached from | yes | — |
| Caddy, 80 | the same | no: a redirect, and ACME's HTTP-01 | **answered: unwarned**, a mere redirect (Q-183) |
| DNS, 53 | the served networks | no | **answered: exempt**, plain DNS with the signatures passed through (Q-190) |
| DHCP, 67 | the served networks | no | exempt by protocol |
| NTP, 123 | the served networks | no | **answered: NTS only** towards clients (Q-190) |
| A service with `proxied: false` | `reachable_from` | its own business | **answered: warns** if HTTP on any network, otherwise only if reachable from the internet (Q-200) |
| Postgres from a network | declared | TLS, required | warns as not proxied (Q-161) |
| A container's published port | as a service's | as a service's | as a service's |
| A web app | always behind Caddy | yes | — |
| The keyring, D-Bus | local sockets | — | — |
| `atomos-dyndns`, chrony's client, NetworkManager's DHCP client | outgoing only | — | — |
| The daemon, the prober | test images only | — | — |

### A4 — What the principle takes away

| What | Today | Proposal |
| --- | --- | --- |
| The socket interface | Planned (Q-143, Q-173, Q-174) | Withdrawn; its plan deleted |
| `users:` | Accounts for people and for services | **Answered: stays**, for every account; a service account is a system account, none made in the background (Q-179) |
| `ssh.users` and `keys: generate` for a person | Who may log in, and a key pair made for them | **Answered:** an account logs in over SSH only where enabled with how it authenticates; root by key (Q-178) |
| `kiosk.user` | The account the session runs as, declared under `users` | **Answered: stays**, an account of `users:` (Q-179) |
| `wireguard.peers.user` | Whose device a peer is | **Gone**; a peer is a device or a site (Q-183) |
| The person certificates of Q-134, `reachable_from[].users` | A client certificate per person, made by the build | **Gone**; certificates are an app's (Q-180, Q-181) |
| The client intermediate in the keys directory | One, signing at build time | One per issuing app, in the vault (Q-181) |
| The group `atomos-admin` | Planned with the socket | Never made |
| Account bookkeeping for declared people | Ids, groups, shells, homes, `base-passwd` interplay for declared accounts | Only package-made and service accounts remain |
| Examples and fixtures with people's devices | `sensor-hall`, `branch-office`, `users: [nick]` | Devices and sites |

What stays, because it is infrastructure: the firewall's groups of clients
(devices by address), the runtime vault (keys a machine makes for itself),
NetworkManager's secrets, DynDNS, the vault itself.

