# Preflight questions — round 14

The owner's message of 2026-10-19 answers Q-145 to Q-177 and gives a large
work order. Before any of it is built, this page asks everything that reading
it and planning it raised: where two decisions meet and do not fit, where
there are several ways and the choice is the owner's, where a better way
seems possible. It also carries the five analyses the message asks for
(section 7). The plan these answers feed is [round 14](planning/round-14.md).

Each question has an identifier `P-nn`, its context, the options with what
each costs, and a recommendation. An answer by identifier and letter is
enough; once answered, each moves into the Settled index of
[QUESTIONS.md](QUESTIONS.md) under the next free `Q-` number.

## The questions at a glance

| | Question | Recommendation |
| --- | --- | --- |
| [P-01](#p-01--who-logs-in-over-ssh) | Who logs in over SSH, now that atomos knows no person | a: root, by key |
| [P-02](#p-02--where-a-services-account-comes-from) | Where a service's account comes from without `users` | a: made from the service's name |
| [P-03](#p-03--how-the-first-device-gets-its-client-certificate) | How the first device gets its client certificate | a: a site names its public paths |
| [P-04](#p-04--one-client-intermediate-per-issuing-app) | One client intermediate per issuing app, or one for all | a: one per app |
| [P-05](#p-05--the-agents-name) | The agent's name | a: keep `atomos-agent` |
| [P-06](#p-06--a-persons-device-as-a-wireguard-peer) | A person's laptop as a WireGuard peer | a: not any more |
| [P-07](#p-07--how-the-test-image-is-derived) | How the test image is derived from the shipped one | a: a section laid over the root |
| [P-08](#p-08--whether-a-test-image-can-be-built-on-its-own) | Whether building a test image is a command of its own | a: no |
| [P-09](#p-09--the-tests-block) | The `tests:` block's kinds and shape | a: the catalogue below |
| [P-10](#p-10--the-disturbed-world) | Which disturbances `atomos test` makes, and when | a: all, with `--variations` |
| [P-11](#p-11--the-long-run) | How the long run simulates weeks | a: the clock stepped, the load replayed |
| [P-12](#p-12--a-long-tier) | A long tier beside `commit` and `merge` | a: yes, nightly |
| [P-13](#p-13--encrypted-time-and-names-for-the-networks-a-machine-serves) | Encrypted time and names for the served networks | a: plain, exempt; chrony offers NTS beside it |
| [P-14](#p-14--dnssec-on-a-machine-that-serves-nobody) | DNSSEC on a machine that serves nobody | a: a local validating resolver everywhere |
| [P-15](#p-15--libdbus-in-the-static-agent) | libdbus in the static agent, and its licence | a: vendored, AFL-2.1 allowed |
| [P-16](#p-16--the-device-names) | The device names, for the kiosk and for services | a: one vocabulary for both |
| [P-17](#p-17--the-kiosks-wildcards) | The kiosk's allow and deny patterns | a: hosts with `*.`, paths by prefix, the most specific wins |
| [P-18](#p-18--where-the-fast-path-is-measured) | Where the fast path is measured | — the owner's hardware |
| [P-19](#p-19--the-connection-table-the-ceilings-are-a-share-of) | The connection table the ceilings are a share of | a: a fixed table, the ceilings fixed with it |
| [P-20](#p-20--full-tunnel-where-the-field-is) | Full tunnel: where the field is | a: per peer |
| [P-21](#p-21--keys-the-tests-are-handed) | Where `atomos test` finds the keys it tests with | a: beside the configuration, as the build does |
| [P-22](#p-22--whether-a-networks-clients-reach-each-other) | Whether a network's clients reach each other: name and default | b: isolated on a VPN network of its own |
| [P-23](#p-23--a-service-that-is-not-http) | A service that is not HTTP: its own TLS, or atomos's | a: `tls: own`, checked |
| [P-24](#p-24--set-it-and-forget-it-and-the-offline-root) | "Set it and forget it" and the offline root | a: renewal stays the operator's, loudly |
| [P-25](#p-25--how-strong-each-key-is) | How strong each key is | a: as the table says |
| [P-26](#p-26--openssl-on-the-build-machine) | OpenSSL on the build machine | a: Debian's, linked |
| [P-27](#p-27--how-far-openssl-reaches) | How far OpenSSL reaches | a: the host's crypto and TLS; the target's programs stay small |
| [P-28](#p-28--small-dependencies-written-here) | Small dependencies written here instead | a: the list in A2 |
| [P-29](#p-29--which-release-of-each-runtime) | Which release of each runtime | a: Node's and Deno's LTS, Bun's newest |
| [P-30](#p-30--deno-signs-nothing) | Deno signs nothing | a: its digest pinned, warned |
| [P-31](#p-31--where-an-app-listens) | Where an app behind the proxy listens | a: a socket where the app says so |
| [P-32](#p-32--how-sources-are-fetched-from-git) | How sources are fetched from git | a: Debian's git, inside the build environment |
| [P-33](#p-33--building-on-the-host) | Building on the host | a: unsandboxed, warned, never cached globally |
| [P-34](#p-34--an-app-in-the-repository-atomos-is-in) | An app in the repository atomos is in | a: its committed state |
| [P-35](#p-35--the-rust-toolchain) | The Rust toolchain of the build environment | a: upstream, pinned, the app's own file honoured |
| [P-36](#p-36--what-is-cached-where-and-how-big) | What is cached where, and how its ceiling is set | a: the table in the question |
| [P-37](#p-37--the-connection-string) | The connection string's names and form | a: `DATABASE_URL` and libpq's own |
| [P-38](#p-38--postgres-and-a-container) | Postgres and a container | a: a fixed id range, `peer` through a map |
| [P-39](#p-39--two-apps-writing-one-database) | Two apps writing one database | a: one owner role, both its members |
| [P-40](#p-40--apps-and-services) | Apps and `services:` | a: one block, `apps:` |
| [P-41](#p-41--podmans-units-under-the-baseline) | Podman's units under the baseline | a: a named exception |
| [P-42](#p-42--a-containers-fixed-address) | A container's fixed address | a: derived, never written |
| [P-43](#p-43--what-is-forbidden-and-what-warns) | What is forbidden and what warns | a: the list in the question |
| [P-44](#p-44--the-bar-that-is-left) | The bar that is left | a: bytes in words |
| [P-45](#p-45--the-configuration-in-the-working-directory) | The configuration found in the working directory | a: the one `*.atomos.yaml` |
| [P-46](#p-46--what-atomos-init-makes) | What `atomos init` makes | a: the list in the question |
| [P-47](#p-47--the-vaults-commands) | The vault's commands, and whether one prints a secret | a: no secret printed |
| [P-48](#p-48--acknowledging-a-warning) | Acknowledging a warning | a: never |
| [P-49](#p-49--the-root-kiosk) | The kiosk that runs as root | a: forbidden |
| [P-50](#p-50--the-older-decisions-the-message-overrides) | The older decisions the message overrides | a: the newer one stands |
| [P-51](#p-51--the-third_party-folder) | The `third_party` folder | — where it is |
| [P-52](#p-52--a-machine-that-runs-for-ever-and-what-can-fill-its-memory) | A machine that runs for ever, and what can fill its memory | a: a ceiling per writer |
| [P-53](#p-53--the-module-contract) | The module contract | a: as A1 proposes |
| [P-54](#p-54--a-device-plugged-in-while-the-kiosk-runs) | A device plugged in while the kiosk runs | a: the kiosk restarts |

---

## A1 — Testability, from far enough away

### How the project tests itself today

| Layer | What it is | Size today |
| --- | --- | --- |
| Unit and property tests | Every crate, `cargo test`; `proptest` at the parser boundaries | 2,163 tests |
| Oracles | A generated file asked of the program that reads it — `nft --check`, `systemd --test`, `dnsmasq --test`, `nmcli --offline`, `sshd -t`, `nsupdate`, `sbverify`, OpenSSL, Jinja2 … | 67 ignored tests, run by the `mechanism` stage |
| Contract | Every schema field derived into a claim or argued unassertable; every unit under the baseline; no external command on a build path; no configuration made from code | `contract` stage |
| Coverage | The core at 100 % of lines, the workspace at 80 % | `coverage` stage |
| Fuzzing | `afl.rs` targets at every parser boundary, a committed corpus, a smoke run per merge | 15 targets |
| Acceptance | Images built and booted in QEMU: a gateway, a router and its client, a kiosk, the vault three ways, Secure Boot, a VM's disk, reproducibility, the prober, `atomos test` | 11 + 5 tests, 31 minutes, one after another |

### How an image is tested today

Every declaration derives claims (levels 1–4) that travel in the image; the
daemon answers what can be asked from inside, the prober what only a network
can answer; `atomos test <image>` boots both and reports. A claim never shown
to fail proves nothing, so the prober's acceptance test hands in four untrue
claims that must fail.

### What is missing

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

### Proposals for our side

1. **A module contract** (P-53): every module ships, beside its code, its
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

### Proposals for the user's side

1. **What is tested is what ships** (P-07): the shipped root file system byte
   for byte, the test's additions laid over it.
2. **A line per claim and per test** as it is answered, and a report for a CI
   to read (`--report junit`).
3. **Negative counterparts derived** with every claim, as on our side.
4. **A security scan by default**: every TCP and UDP port asked from every
   network against what the ruleset says (an unexpected open port fails),
   `ssh-audit`, `testssl.sh` against every TLS endpoint, and the traffic of the
   run captured and looked through for plaintext on anything not exempt by
   protocol (section 3.4).
5. **The user's own tests** (P-09), each a few lines.
6. **The world disturbed** (P-10) and the long run (P-11).
7. **Every key and artifact the build made, tested** with the shadow vault and
   the keys directory (Q-159, Q-170).
8. **What a run saw, kept** when it failed: both machines' serial lines, the
   capture, the timings, under the cache, named in the summary.

## A2 — Dependencies

Today the lock file holds 283 crates from outside the project (tests'
included). The programs on the target are small already —
`atomos-dyndns` 33, the agent 93 of which `zbus` alone is 65 — and the
command-line tool 136.

| Dependency | Used by | Brings | For | Proposal |
| --- | --- | --- | --- | --- |
| `zbus` | agent | 65 | NetworkManager's secret agent over D-Bus | **Replaced** by `dbus` (libdbus), decided (Q-152) |
| `ureq` + `rustls` + `ring` + `rustls-platform-verifier` | oci, dyndns | 24 | HTTPS to registries, the archive, a DynDNS provider | **OpenSSL on the host** (`ureq`'s `native-tls`, Debian's libssl and trust store, Debian's security updates); the static `atomos-dyndns` keeps rustls (P-27) |
| `rcgen` + `yasna` + `pem` + `time` | engine | 16 + | The internal CA's certificates; Secure Boot's `SignedData` | **OpenSSL** builds the certificates; the Authenticode structure is DER written here — a writer, not cryptography — and signed by OpenSSL |
| `ssh-key` | engine | 20 | Making Ed25519 keys and writing them in OpenSSH's format | **OpenSSL** makes the key; OpenSSH's format written here |
| `x25519-dalek` | engine | 12 | WireGuard keys | **OpenSSL** (X25519) |
| `argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `base64ct` | vault | 36 | The vault's format, on the host and in the agent | **Kept** while the agent is static: one implementation of one format for both sides (P-27) |
| `sha2` elsewhere | config, oci, settings, engine | — | Digests | **OpenSSL** on the host |
| `indicatif` + `console` | output | 6 | Lines that change in place | **Written here**: one way of speaking is ours already; what is left of them is a spinner and a line rewritten |
| `tracing` + `tracing-subscriber` | engine, oci, modules, output | 7 | What `--verbose` prints | **Written here**: a logger of a hundred lines that prints what the steps say |
| `tar` | engine, oci | 8 | Reading layers and Debian's packages | **Written here**: a reader of POSIX, GNU and PAX headers, behind the fuzz target that already reads layers |
| `clap_complete_nushell` | cli | 1 | Completions for Nushell | **Dropped** |
| `lzma-rust2` | engine | 12 | `.xz` in Debian's archive and packages | **liblzma** (xz-utils), linked as libzstd is — the C library every distribution decodes `.xz` with |
| `flate2`, `zstd`, `serde`, `serde_json`, `serde-saphyr`, `clap`, `thiserror`, `anyhow`, `rustix`, `libc`, `secrecy`, `zeroize`, `tikv-jemallocator`, `proptest` | — | — | — | **Kept**: each the standard of its kind, or decided |

Cryptography is never written here (section 3.11); a structure around it,
like Authenticode's DER or OpenSSH's key file, is not cryptography and is
smaller than the crates that do it. If the proposals are taken, the agent
goes from 93 crates to about 30 (counted: what it uses beyond `zbus`'s tree is
28); the command-line tool loses several dozen, counted exactly once the list is
decided, since much of what each brings is shared.

## A3 — What else is exposed

Every opening an image can have, against section 3.5:

| What | Where | Encrypted | Under 3.5 |
| --- | --- | --- | --- |
| SSH | `ssh.reachable_from` | yes | — |
| WireGuard | the public network | yes | — |
| Caddy, 443 | every network a proxied thing is reached from | yes | — |
| Caddy, 80 | the same | no: a redirect, and ACME's HTTP-01 | exempt as a redirect? (P-23) |
| DNS, 53 | the served networks | no | exempt by protocol; DNSSEC validated upstream; DoT to clients? (P-13) |
| DHCP, 67 | the served networks | no | exempt by protocol |
| NTP, 123 | the served networks | no | exempt by protocol; NTS to clients? (P-13) |
| A service with `proxied: false` | `reachable_from` | its own business | warns unless it says it does TLS (P-23) |
| Postgres from a network | declared | TLS, required | warns as not proxied (Q-161) |
| A container's published port | as a service's | as a service's | as a service's |
| A web app | always behind Caddy | yes | — |
| The agent, D-Bus | local sockets | — | — |
| `atomos-dyndns`, chrony's client, NetworkManager's DHCP client | outgoing only | — | — |
| The daemon, the prober | test images only | — | — |

## A4 — What the principle takes away

| What | Today | Proposal |
| --- | --- | --- |
| The socket interface | Planned (Q-143, Q-173, Q-174) | Withdrawn; its plan deleted |
| `users:` | Accounts for people and for services | **Gone** (P-01, P-02) |
| `ssh.users` and `keys: generate` for a person | Who may log in, and a key pair made for them | Root's keys (P-01) |
| `kiosk.user` | The account the session runs as, declared under `users` | An account made for the kiosk (P-02) |
| `wireguard.peers.user` | Whose device a peer is | **Gone**; a peer is a device (P-06) |
| The person certificates of Q-134, `reachable_from[].users` | A client certificate per person, made by the build | **Gone**; certificates are an app's (section 1.1, P-03, P-04) |
| The client intermediate in the keys directory | One, signing at build time | One per issuing app, in the vault (P-04) |
| The group `atomos-admin` | Planned with the socket | Never made |
| Account bookkeeping for declared people | Ids, groups, shells, homes, `base-passwd` interplay for declared accounts | Only package-made and service accounts remain |
| Examples and fixtures with people's devices | `nick-phone`, `nick-laptop`, `users: [nick]` | Devices and sites |

What stays, because it is infrastructure: the firewall's groups of clients
(devices by address), the runtime vault (keys a machine makes for itself),
NetworkManager's secrets, DynDNS, the vault itself.

## A5 — Contradictions found

| Between | And | Asked in |
| --- | --- | --- |
| The master prompt's SSH rule, "no root" | atomos knows root and service accounts only | P-01 |
| The cache's ceiling "a number, not a field" (§13, `atomos-cache`) | 50 GB by default, configurable | P-36 |
| Q-166, a socket "not mapped in a complex way" | Section 3.6, a socket whenever possible | P-31 |
| Section 3.4, the insecure forbidden | Sections 3.5 and Q-161, plaintext and unproxied warned | P-43 |
| Q-154, "matching the services' existing `devices:` field" | `services` has no such field; devices are the unit module's internal grant | P-16 |
| Q-155, the fast path only where no limit applies | Q-156, limits on every route | P-19 (they meet only at byte and packet rates) |
| Q-160, a network's property | Q-160's built answer b: peers of a VPN network kept apart | P-22 |
| Q-162, intermediates renewed by the operator | "Set it and forget it" | P-24 |
| Section 3.11, as strong as possible | UEFI requires firmware to take RSA-2048, and no more | P-25 |
| Q-152, libdbus in the static agent | §11's licence list, copyleft out, and AFL-2.1 not on it | P-15 |
| Q-146, the test image never in the output | `build --test` writes it there today, and the acceptance tests use it | P-07 |
| Section 4.4, only build environments cached globally | Base images, Debian's packages and every step's result are global today | P-36 |
| Q-168, a signing fingerprint for each runtime | Deno's releases carry checksums, no signature | P-30 |
| Q-166, "the newest LTS" of each runtime | Bun has no LTS | P-29 |
| Section 5.1, remove the bar | The bar over the route went in round 13; what is left is a download's | P-44 |
| Section 6.2, delete `third_party/` | There is none | P-51 |
| Q-140 (Bun, the build offline), Q-133/134 (person certificates), Q-143 (the socket), Q-172's plan (refused without a pool) | This message | P-50 |

---

## The principle — static infrastructure, no people

## P-01 — Who logs in over SSH

atomos now knows root and the service accounts it makes, and no person
(section 1). SSH today is the opposite: the master prompt (§20) says "keys
only, no root", the build writes `PermitRootLogin no`, and only accounts
declared under `users` and named in `ssh.users` may log in — people's accounts,
each with its keys, or a pair made for it (`keys: generate`). Without people,
nobody could log in.

a. **Root, by key.** `ssh.keys` lists the public keys allowed to log in as
   root — each a device's, its comment saying which — or `generate` for a pair
   the build makes once into the keys directory (decision 0013); `PermitRootLogin
   prohibit-password`. No account for a person anywhere; the master prompt's
   "no root" read as "no password, no root by default".
b. **One fixed administrative account**, `atomos`, made by the build — not a
   person, the same name on every machine — with the keys, and root through it
   (`sudo` or `run0`). Root's own login stays closed.
c. **No SSH at all**: an immutable machine is changed by a new image, and a
   look inside is the console's or the rescue shell's.

Consequences: a keeps one account and no privilege step, and every key names
its device; b keeps root closed at the price of an account and a privilege
tool on every machine that has SSH; c removes a whole service and its attack
surface, and the remote look with it.

**Recommendation: a.** It is what "root and service accounts only" means, it
needs no tool between the key and the machine, and the keys are the access
list. Root by key and never by password is OpenSSH's own default
(`PermitRootLogin prohibit-password`, sshd_config(5)); hardening guides that
say `no` assume people's accounts to log in through, which atomos no longer
has.

## P-02 — Where a service's account comes from

`users` also carries the accounts services run as (`service: true`): a
`services` entry names one in `user`, a copied file names one as its `owner`,
the kiosk names one for its session. Without `users`:

a. **Made from the service's name**: a service that needs an account of its own
   between boots says so (`account: own`, or simply `state`/`subvolume`), and
   gets one named after it with the six consequences of §12b; a file's `owner`
   names a service, and the account is the service's; the kiosk's account is
   `atomos-kiosk`, made for it.
b. **A `service_accounts:` list** in place of `users`, names only.

**Recommendation: a.** An account exists because a service needs it; naming it
twice is a chance to name it differently.

## P-03 — How the first device gets its client certificate

A site Caddy publishes demands a client certificate unless the configuration
says it is public (section 1.1); an app issues them, with the key of the client
intermediate the site accepts. The first device has none — and the app's own
page, where it would get one, is behind the same demand.

a. **A site names its public paths**: `public: [/enroll]` — the app's
   enrollment, where it signs a person in its own way (a password, a link by
   mail, an administrator's approval) and issues the certificate. Every other
   path demands one. The build warns about each public path (`W2xx`), naming
   it.
b. **The issuing app's site is public as a whole**, warned about; the app's own
   sign-in is all that stands in front of it.
c. **atomos issues a first certificate** from the keys directory, by a command
   (`atomos vault ca --client <name>`), at the operator's machine — which is
   the person certificate section 1 takes away.

**Recommendation: a.** The demand stays on everything but the one door the app
needs, and the door is in the configuration, named and warned about.

## P-04 — One client intermediate per issuing app

Q-134 made one client intermediate. Section 1.1 has a site name the
intermediate it accepts, and an app hold the key of the one it issues for.

a. **One per issuing app**, each named in the vault by the app, each restricted
   to client authentication. A site accepts the intermediates of the apps that
   may issue for it; a key taken from one app issues certificates only for the
   sites that trust that app.
b. **One for all**: every issuing app can issue certificates every site
   accepts.

**Recommendation: a.** What one app's compromise is worth stays that app's.

## P-05 — The agent's name

The agent keeps two jobs: opening the vault and giving credentials (with the
runtime vault for keys a machine makes, and NetworkManager's secrets, which are
credentials by another route). Section 1 allows a new name if "agent" no longer
fits.

a. **`atomos-agent` stays**: it is an agent in both senses the system around it
   uses — systemd's password agents and NetworkManager's secret agents — and
   the name is in every unit, claim and page.
b. **`atomos-vaultd`**: what it is, a daemon holding the vault.
c. **`atomos-keyring`**.

**Recommendation: a.** The name still says what it is to the programs it
speaks to, and a rename is churn with nothing gained.

## P-06 — A person's device as a WireGuard peer

WireGuard stays for infrastructure: fixed peers, installed hardware, devices,
sites (section 1); people reach applications through Caddy and nothing else.
Today's examples and fixtures are people's devices (`nick-phone`,
`nick-laptop`), and an administrator reaching SSH from outside has done it
through a WireGuard peer.

a. **Not any more**: a peer is a device or a site; the examples become a
   sensor, a branch office, a camera; an administrator reaches SSH from the
   networks `ssh.reachable_from` names, the public one included where that is
   written (keys only, rate limited).
b. **An administrator's laptop is infrastructure** and may be a peer, the only
   person-shaped exception, named as such.

**Recommendation: a**, with the consequence written into the SSH and
WireGuard pages: reaching SSH from outside is then an exposure of SSH, which
section 3.5 allows (it is encrypted) and the firewall limits.

## The test foundations

## P-07 — How the test image is derived

Q-146: the test image is never a user's artifact, never in the output or the
project directory, and is derived from the shipped one with as little work as
possible. Today `build --test` packs the root file system again with the daemon
in it, writes it beside the shipped image, and the acceptance tests boot that.

a. **A section of the UKI laid over the root file system**: the shipped image's
   squashfs, untouched, and beside it in the test copy one section more — the
   daemon, the claims, the test CA in the trust store (Q-169), the shadow vault
   (Q-170), the console on the serial line — which `atomos-init` lays over the
   root before it switches to it. Deriving the test image is then writing a UKI
   with one more section: a second, not a re-pack. **What is tested is the
   shipped root file system byte for byte.** It lives in the cache, keyed by
   the shipped image's digest.
b. **Packed again** as today, but into the cache rather than the output.

**Recommendation: a.** It is the strongest form of "what is tested is what
ships", and the cheapest.

## P-08 — Whether a test image can be built on its own

Section 5.3 asks whether building a test image needs to be a command of its
own once `atomos test <config>` builds one itself.

a. **No**: `atomos test <config>` builds (or takes from the cache) the shipped
   image, derives the test image and runs it; `atomos build --test` builds and
   then does the same; `atomos test <image>` asks an image built elsewhere what
   it can from outside. The acceptance tests derive their test images through
   the library, not a command.
b. **A hidden flag** for whoever wants the file.

**Recommendation: a.** A file nobody should ship is a file nobody should be
handed.

## P-09 — The `tests:` block

Q-147 c, and the instruction to give the user everything. A proposed shape:
each entry a name, where it is asked from (`from:` a network — the prober — or
absent, the machine itself), one kind, and what is expected; every kind with
its negation (`not:`), a `timeout`, and `retries` never (a flaky check is a
bug). The catalogue proposed:

| Area | Kinds |
| --- | --- |
| Network | `port` (open/closed, TCP/UDP), `route` (reaches/does not), `ping`, `resolves` (name → address, with `dnssec: true`), `http` (status, header, body contains/matches, certificate chain, client certificate demanded), `tls` (version, certificate subject, expiry beyond n days), `ntp` (answers, stratum), `dhcp` (offers an address in a range), `mtu`, `latency` (below n ms), `throughput` (above n Mbit/s) |
| Services | `unit` (active, enabled, restarts below n, confined under n), `process` (runs as, its capabilities, what it can open), `socket` (listens on, only on), `journal` (a line appears/never appears since boot, at a priority) |
| Files | `file` (exists, mode, owner, contains, matches, size bounds, digest), `directory` (contains, writable by), `mount` (type, options, on which pool) |
| System | `sysctl`, `kernel` (module loaded/not loadable, command line), `user` (exists, cannot log in), `time` (synchronised, offset below n), `memory` (free above n at rest), `disk` (pool health, free above n %), `hardware` (a device is present: card, disk, GPU, TPM, by kind) |
| Security | `exposed` (nothing answers but the listed ports, per network), `encrypted` (no plaintext seen on the wire in the run but the exempt protocols), `audit` (ssh-audit, testssl.sh clean) |
| Data | `postgres` (a database exists, a role can or cannot connect, a query answers), `container` (runs, from the baked image, at its address) |
| Escape | `command` — a program and its words, run on the machine without a shell: exit status, output contains/matches |

Every kind documented with an example, each its own claim `test:<name>` at its
line.

a. **This catalogue and shape**, grown as kinds prove useful.
b. **A smaller first set** (the network, services and files rows), the rest
   later.

**Recommendation: a.** The owner asked for everything; each kind is a small
answer in the daemon or the prober once the foundations stand.

## P-10 — The disturbed world

Q-148 c: the image booted again and again while the world around it is
disturbed — DHCP gone, DNS gone, a cable pulled and put back, PPPoE dropped and
redialled with a new address, a reboot, a disk full, a power cut, a clock
jumped, an upstream slow — and each time, whether the claims hold again after
it.

a. **All of them, with `atomos test --variations`**, each a boot of its own,
   several at once; `atomos test` alone runs the undisturbed world. What cannot
   recover is reported with why, never as passed.
b. **A chosen subset by default**, the rest named.

**Recommendation: a.** The variations cost boots, not builds, and run side by
side; who wants them asks once.

## P-11 — The long run

Q-149: a virtual machine that simulates weeks, to show that nothing fills up.
A guest cannot be made to live weeks faster; what can be done is to make weeks
happen to it.

a. **The clock stepped and the load replayed**: the run steps the guest's
   clock forward in days — every timer, rotation and retention fires as it
   would — while a load of its own drives what grows (the journal at a high
   rate, DHCP leases churned, connections opened and closed, the services
   restarted), and after each step checks every bound: the journal's size,
   the overlay's use, memory, open files, the connection table. A simulated
   ninety days in about half an hour.
b. **Real time, long**: a machine left running for days.

**Recommendation: a**, in the long tier (P-12), with b on real hardware before
a release.

## P-12 — A long tier

`commit` and `merge` are the tiers today. The long run, the variations of every
fixture, AFL campaigns that run hours, mutation testing and the measurements on
real hardware do not fit a merge.

a. **A `long` tier, nightly**: its failures are bugs like any other, fixed
   before the next merge.
b. **Into `merge`**, which then takes hours.

**Recommendation: a.**

## Security defaults

## P-13 — Encrypted time and names for the networks a machine serves

Section 3.5 exempts DHCP, DNS (secured by DNSSEC) and NTP (secured by NTS)
from the plaintext warning. NTS and DNSSEC secure what the machine fetches
from upstream; what it hands its own clients on a served network is still
plain DNS and plain NTP, which is what every client asks for unless it is
configured otherwise.

a. **Plain to the clients, exempt; NTS offered beside it.** DNS and NTP to the
   served networks as every client expects them, the answers DNSSEC-validated
   and the time NTS-fetched; chrony also serves NTS (its key exchange on 4460,
   a certificate from the internal CA's server intermediate) for the clients
   that can use it. No DNS over TLS: dnsmasq does not serve it, and a second
   resolver for it is more surface than it secures on a wire the machine runs.
b. **Plain only**, exempt.
c. **Encrypted for clients too**: NTS from chrony, and DNS over TLS from a
   second resolver (`unbound`) in front of dnsmasq.

**Recommendation: a.**

## P-14 — DNSSEC on a machine that serves nobody

Q-151 has dnsmasq validate on a machine that serves a network. A machine that
only joins networks runs no resolver today: it asks whatever its network's DHCP
names, and nothing validates the answers. Section 3.4 makes DNSSEC the default
everywhere.

a. **A local validating resolver on every machine**: dnsmasq on the loopback,
   validating, forwarding to what the networks hand out; `/etc/resolv.conf`
   names the loopback. The same daemon and the same cut as on a serving
   machine, answering nobody but the machine itself.
b. **systemd-resolved** with `DNSSEC=yes` on machines that serve nobody: a
   second resolver to cut and to keep in step.
c. **Only serving machines validate**, as Q-151 says literally.

**Recommendation: a.**

## P-15 — libdbus in the static agent

Q-152 moves the agent from `zbus` to the `dbus` crate, which links libdbus.
The agent is a static program against musl (§5) and Debian ships no musl
libdbus. And libdbus is under "AFL-2.1 or GPL-2.0-or-later": §11's list allows
neither name today (AFL-2.1 is a permissive licence, just not one the list
names; the GPL is out).

a. **Vendored**: `libdbus-sys`'s `vendored` feature compiles libdbus's sources
   into the static agent, with clang for musl as `ring`'s C is (decision 0038);
   atomos takes libdbus under AFL-2.1, which §11 then lists with the reason.
b. **The agent dynamic** against Debian's `libdbus-1-3`, which every image
   carries now (Q-165): no vendoring, but the agent stops being static and is
   tied to the image's Debian release by its C library.
c. **Our own D-Bus client** (Q-152's c, not chosen).

**Recommendation: a**, and §15.8's exception rewritten to what remains: none,
since nothing is `async`.

## P-16 — The device names

Q-154 has the kiosk name the devices it is given — `devices: [audio,
microphone, camera]` — "matching the services' existing `devices:` field".
`services` has no such field: devices are a grant inside the unit module
(`Tunnel`, `Virtualisation`, `Tpm`, `GraphicsCompute`), which no configuration
names.

a. **One vocabulary, for the kiosk and for `services`**: `gpu` (`/dev/dri`),
   `audio` (sound's control, timer and playback nodes), `microphone` (sound's
   capture nodes alone), `camera` (`/dev/video*`, `/dev/media*`), `serial`
   (`/dev/ttyUSB*`, `/dev/ttyACM*`), `tpm`, `kvm`, `tun`; the kiosk always has
   its console and input. Each name documented with the nodes it opens; the
   claim asks the running machine what each process can open.
b. **For the kiosk only**; services keep no devices.

**Recommendation: a.** A service that drives a USB serial device or a GPU
exists, and the grant is already there inside; the YAML names it.

## P-17 — The kiosk's wildcards

Q-153's addition: allowing and forbidding with wildcards, because pages
redirect. Chromium's own filter format (Chrome Enterprise, "URL blocklist
filter format"): `example.com` is the host and every subdomain, `.example.com`
the host alone, `*` every host, a path matched by prefix, no `*` inside a host
or at a path's end; the most specific filter wins, and between equally specific
ones the allow.

a. **atomos's own patterns, translated**: `allow:` and `deny:`, each entry
   `[scheme://]host[/path]`, the host exact or `*.example.com` for every
   subdomain without the domain itself, a path by prefix; the page's own origin
   always allowed; the most specific entry wins, and between equally specific
   ones **the deny** — the opposite of Chromium's tie, which the translation
   then writes out. Held to Chromium itself: pages and redirects loaded under
   the rules in a test.
b. **Chromium's format passed through** as written.

**Recommendation: a.** A pattern that reads as it looks (`*.example.com`), and
a tie that fails closed.

## P-18 — Where the fast path is measured

Q-155: the flowtable fast path is built, proven no weaker by tests, and
measured "on real, realistic hardware". The measurement 0043 ran in QEMU, where
the wire was the bottleneck.

An observation for the design: the per-client ceilings of Q-156 count
connections and new connections, which every connection passes before it can
reach the fast path, so they keep counting; the limits that a fast path would
bypass are the byte and packet rates of a route, a group or a client, and a
route with one stays out of it.

Which hardware is there to measure on? What is needed: a small x86 router with
two physical ports (1 or 2.5 GbE, the kind an office gateway is), and two
machines on either side to send and receive (`iperf3`, small packets as well as
large). **Recommendation:** the owner's, if there is such a box; otherwise one
bought for the purpose (a small box of the kind sold as a router, with two or
four 2.5 GbE ports) — the number decides whether the second table is worth
keeping.

## P-19 — The connection table the ceilings are a share of

Q-156: a ceiling per client of about a sixteenth of the connection-tracking
table, and a rate of new connections, both on by default, measured. The
kernel sizes the table from memory at boot (65,536 entries on a 2 GiB machine),
and the ruleset is written at build time, when the memory is not known.

a. **A fixed table**: the image sets `nf_conntrack_max` itself, to a size
   measured as enough for an office and affordable on a small router, and the
   ceilings are fixed shares of it in the ruleset — static, and asked by a
   claim.
b. **Computed at boot** from the table the kernel sized: a unit writes the
   ceilings into a set after the ruleset is loaded — a value made at runtime.
c. **By memory tiers** the build chooses from the machine's settings.

**Recommendation: a.** It is the static answer, and a router whose table
depends on how much memory it happens to have is one whose limits nobody can
state.

## P-20 — Full tunnel: where the field is

Q-158: split tunnel by default, a full tunnel by a field.

a. **Per peer**: `tunnel: full` on the peer that wants every packet through
   the machine; refused on an access whose network has no route to the public
   one, since there would be nowhere for the packets to go.
b. **Per access**, for every peer of it.

**Recommendation: a.** Devices on one access differ: a sensor sends to the
office, a branch's router sends everything.

## P-21 — Keys the tests are handed

Q-159's rule: every key and artifact a build makes is tested, the real ones
first. They are in the keys directory beside the configuration.

a. **`atomos test <config>` reads the keys directory the build wrote**, as the
   build does; `atomos test <image>` is told where with `--keys`, and without
   it reports what it could not test, by name.
b. **Always `--keys`.**

**Recommendation: a.**

## P-22 — Whether a network's clients reach each other

Q-160: a property of the network. It is enforced on what passes through the
machine — peers of a WireGuard access, a network whose clients are routed —
and on a wire it is the switch's (documented).

a. **`clients: together | isolated`, `together` by default everywhere**,
   a VPN network of its own included — which changes what is built today
   (Q-160 b, peers kept apart).
b. **The same field, `isolated` by default on a VPN network of its own and
   `together` elsewhere**: what is built today stays the default where it
   applies, and a wire's default is what a wire does anyway.

**Recommendation: b.** A network of devices joined over the internet — sensors,
branch routers — is safest where the devices do not see each other unless the
configuration says they should.

## P-23 — A service that is not HTTP

Q-161: `proxied: false` for what is not HTTP — MQTT, a game server — warned
about at every build. Section 3.5: what is exposed is encrypted, plaintext
warns. A service that does its own TLS (MQTT on 8883) is encrypted, and atomos
cannot tell from the outside of the configuration.

a. **`tls: own`** says the service speaks TLS itself; no plaintext warning,
   only the "not proxied" one, and the prober holds it to the claim
   (`testssl.sh` against the port). Port 80 is exempt as Caddy's redirect and
   ACME's challenge, and a claim asks that it does nothing else.
b. **atomos terminates TLS for any TCP service**, with a second proxy
   (Debian's HAProxy) in front of it.
c. **Every `proxied: false` warns as plaintext**, whatever it speaks.

**Recommendation: a.** It is true where it is said, and checked.

## P-24 — "Set it and forget it" and the offline root

Q-162 b: the intermediates live a year and are renewed with `atomos vault ca
--renew` from the root's key, which stays offline in the keys directory; the
claim fails sixty days before. And the principle: everything that can keep
itself alive does, tested. What lives on the machine renews itself already —
Caddy's, Postgres's and chrony's leaf certificates within the intermediate's
life. The intermediate itself cannot, without the root's key on the machine.

a. **The intermediates stay the operator's yearly chore**, made loud: every
   build warns from ninety days before (`W1xx`), the claim fails from sixty,
   and `--renew` is one command and a new image.
b. **The intermediates live as long as the root** (ten years): nothing to
   renew, and a key taken from a machine good for ten years.
c. **The root's key on the machine**, to renew by itself: the one key whose
   loss loses everything, where an attacker can reach it.

**Recommendation: a.** The one thing that cannot renew itself without giving
up the offline root is said early and often.

## P-25 — How strong each key is

Section 3.11: everything as strong as possible. Today and proposed:

| Key | Today | Proposed | Why |
| --- | --- | --- | --- |
| Secure Boot PK, KEK, db | RSA-2048 (Q-163) | **RSA-2048** | The UEFI specification requires firmware to take RSA-2048 and no larger key; a machine whose firmware refuses 4096 does not boot |
| The internal CA | ECDSA P-256 | **ECDSA P-384** | Every browser and TLS library takes it; the curve the CNSA 1.0 suite requires |
| TLS (Caddy, Postgres) | Caddy's default, TLS 1.2 and 1.3 | **TLS 1.3 only** | Every current browser and TLS library speaks it; an old device that does not is the one to warn about, not to serve |
| SSH | Ed25519, post-quantum key exchange first | unchanged | The strongest OpenSSH offers |
| WireGuard | X25519 | unchanged | The protocol's |
| TSIG | HMAC-SHA256 | unchanged | What RFC 8945 requires every server to take |
| The vault | Argon2id, ChaCha20-Poly1305 | unchanged | |

a. **As proposed.**
b. **RSA-4096 for Secure Boot as well**, with the risk that some machine's
   firmware refuses it, said in the docs.

**Recommendation: a.**

## Cryptography and dependencies

## P-26 — OpenSSL on the build machine

Q-163 makes the Secure Boot keys with OpenSSL. The `openssl` crate links the
build machine's libssl and libcrypto.

a. **Debian's, linked dynamically** into the `atomos` binary: `libssl-dev` to
   compile it, `libssl3` to run it (on every Debian and Ubuntu machine); a
   decision record under §4; Debian's security updates reach atomos's
   cryptography without a release of atomos.
b. **OpenSSL built from source and linked statically** (`openssl-src`, which
   needs perl and make to build): the binary carries its own OpenSSL, updated
   only with atomos.

**Recommendation: a.**

## P-27 — How far OpenSSL reaches

Section 7.2 asks where OpenSSL is the better choice. Analysis A2 above.

a. **The host's cryptography and TLS move to OpenSSL**: HTTPS to registries and
   the archive (`ureq` with native TLS), the internal CA's certificates, the
   Secure Boot signature, every key a build makes (RSA, Ed25519, X25519),
   digests. The vault's format keeps one implementation for both of its sides
   — the host and the static agent — as it has (RustCrypto); the static
   programs on the target (`atomos-agent`, `atomos-dyndns`) keep their small
   pure-Rust stacks.
b. **Everywhere**: OpenSSL built for musl and linked into the static programs
   too, the vault's format implemented with it on both sides — one
   cryptographic library in all of atomos, at the cost of building OpenSSL from
   source for the target's programs.
c. **Only what Q-163 needs.**

**Recommendation: a.** The host is where most of the cryptography is and where
Debian's OpenSSL is at hand; the target's programs are small, static, and do
one thing each.

## P-28 — Small dependencies written here

Section 7.2: small dependencies written here instead, never cryptography. The
candidates of A2: the terminal's lines (`indicatif`, `console`), the log
(`tracing`, `tracing-subscriber`), reading tar (`tar`), writing DER and PEM
(`yasna`, `pem`), base64 (`base64ct`), and `clap_complete_nushell` dropped.

a. **All of them**, each behind tests — the tar reader behind the fuzz target
   that reads layers already.
b. **The terminal and the log only.**
c. **None.**

**Recommendation: a.**

## Apps and runtimes

## P-29 — Which release of each runtime

Q-166: "the newest LTS of Node, Bun or Deno". Bun has no LTS release (no
support policy published); Deno keeps one LTS line at a time (2.9 until
2027-01-31) and has gone without one between lines; Node keeps an Active LTS
line.

a. **Node's Active LTS, Deno's LTS line while there is one and its newest
   stable otherwise, Bun's newest stable**; an app may name a version itself;
   either way the release is pinned in the lock file (Q-168).
b. **The newest stable of each.**

**Recommendation: a.**

## P-30 — Deno signs nothing

Q-168: each runtime's signing fingerprint carried in atomos, a key change
stopping builds, each release pinned. Node signs its checksums (its release
team's keys, `nodejs/release-keys`) and Bun signs its checksums
(`SHASUMS256.txt.asc`). Deno publishes SHA-256 checksums beside its binaries
and no signature; GitHub's artifact attestations are the nearest thing, and
checking them means verifying Sigstore's chain — a library of its own.

a. **Deno's release pinned by its digest when it is first taken**, from GitHub
   over HTTPS and against its published checksum, with a warning at every
   build that nothing signed vouches for it (`W5xx`).
b. **GitHub's attestations verified**, with a Sigstore library.
c. **No Deno** until it signs its releases.

**Recommendation: a**, with c's door left open: the warning names what would
lift it.

## P-31 — Where an app listens

Section 3.6: a service that is reached only from the same machine is reached
over a Unix socket wherever that is possible, 127.0.0.1 only in need, and no
TCP listener that is not needed. Q-166: socket operation "not mapped in a
complex way". Caddy reaches every app.

a. **A socket where the app says it can**: atomos hands every app a port on the
   loopback (`PORT`, `HOST=127.0.0.1`) unless the configuration says it listens
   on a socket — `listen: socket` and the variable the app reads its path from
   (SvelteKit's `SOCKET_PATH`, Nuxt's `NITRO_UNIX_SOCKET`, an app of one's own)
   — in which case it gets a path under its runtime directory and no port.
   Caddy proxies to whichever it is.
b. **Always the loopback**, as Q-166 reads.
c. **Always a socket**, an app that cannot refused.

**Recommendation: a.** The rule where the app can follow it, one field to say
so.

## P-32 — How sources are fetched from git

Section 4.2: a git module — a repository by URL, a branch or a tag, an SSH key
or a token from the vault — for GitHub, GitLab and self-hosted servers.

a. **Debian's git, inside the build environment**: the clone runs in the
   sandbox the build runs in, the key or token handed in for the clone alone,
   the repository's commit recorded in the lock file and in the build's record.
   Nothing on the host, no new crate.
b. **libgit2** (`git2`): GPL-2.0 with a linking exception, outside §11's list.
c. **gitoxide** (`gix`), pure Rust, a hundred crates and more.
d. **The host's `git`**: an external command on a build path (§3).

**Recommendation: a.**

## P-33 — Building on the host

Section 4.3: the clean build environment is the supported way; building on the
host, and running commands on the host during a build, stay possible.

a. **The app's commands run on the host in a temporary directory, unsandboxed**;
   what they make is cached for the project alone; every build says, as a
   warning (`W5xx`), that its result depends on what the host had.
b. **Sandboxed on the host** as the build environment is, but on the host's own
   tools.

**Recommendation: a.** It is the escape it is meant to be, and says so.

## P-34 — An app in the repository atomos is in

`atomos init` in an existing codebase (section 4.2): the app is the repository
the configuration sits in. Fresh clones are recommended so that nothing of the
host comes along by chance.

a. **Built from the committed state**: the local repository cloned at its
   current commit; what is not committed does not reach the image, and the
   build says which files that was.
b. **The working tree as it is.**
c. **The committed state by default, the working tree by a field**
   (`source: working-tree`), warned about.

**Recommendation: a**, or c where the owner wants the edit-build loop without a
commit.

## P-35 — The Rust toolchain

Section 4.3: a build environment for Rust.

a. **Upstream's**, from `static.rust-lang.org`, the release pinned in the lock
   file and checked against the Rust project's signing key, whose fingerprint
   atomos carries (as Q-168 has for the runtimes); an app's
   `rust-toolchain.toml` honoured.
b. **Debian's** `rustc` and `cargo`, from the archive like any package — 1.85
   in Debian 13, older than many crates ask for.

**Recommendation: a.**

## P-36 — What is cached where, and how big

Section 4.4: a ceiling of 50 GB by default, configurable, what goes unused
longest deleted; globally only build environments and their like; app builds
per project. Today one cache under `~/.cache/atomos` holds everything — the base
image's blobs, Debian's packages, every step's result — under a ceiling of
8 GiB that is deliberately a number in the code and not a setting
(`atomos-cache`: "a cache with a setting is a cache somebody sets too high once
and never looks at again").

| What | Proposed place |
| --- | --- |
| Downloads checked by digest: base images, Debian's packages, runtimes, toolchains | Global |
| Build environments | Global |
| Every step's result of an image's build | Global: its key already says everything it depends on, and two projects with the same packages share it |
| App builds | The project's, `.atomos/` beside the configuration |

a. **The table**, the global ceiling 50 GB by default, set by
   `ATOMOS_CACHE_SIZE` or `--cache-size`; the project's bounded at 20 GB; the
   cache's page says why the number may now be set.
b. **The table**, the ceiling still a number in the code, 50 GB.
c. **Image steps per project too.**

**Recommendation: a.**

## Postgres

## P-37 — The connection string

Section 4.1: atomos makes the connection string and hands it to the app in its
environment.

a. **`DATABASE_URL`**, a libpq URI over the socket
   (`postgresql://<role>@/<database>?host=/run/postgresql`), and libpq's own
   `PGHOST`, `PGUSER`, `PGDATABASE` beside it, which libpq and most drivers read
   without a URI (Npgsql, which Entity Framework uses, takes its own form,
   documented); for an app with several databases, `DATABASE_URL_<NAME>` for
   each and no `DATABASE_URL`; for a remote connection the same with
   `sslmode=verify-full` and the internal CA's certificate. Each form held to
   `psql` and to the drivers named, in tests.
b. **`DATABASE_URL` only.**

**Recommendation: a.**

## P-38 — Postgres and a container

`peer` authentication believes the user id of the process on the other end of
the socket. A container under `UserNS=auto` (Q-175) has an id range Podman
picks when it starts, so the id is not known when the build writes who may
connect.

a. **A fixed id range for a container that connects**: the build gives it its
   range (`UserNS=auto` with a fixed mapping), and Postgres's ident map names
   the host-side id as the app's role — `peer`, no password, static.
b. **A generated password**, in the vault, handed to the container as a
   credential, `scram-sha-256` over the socket: an exception to "local, no
   password".
c. **No Postgres for containers.**

**Recommendation: a.**

## P-39 — Two apps writing one database

Read-write is everything an ORM's migrations need (section 4.1). An object
belongs to the role that made it, so what one app's migration creates, a second
read-write app on the same database could not change.

a. **One owner role per database**, which logs nobody in; every read-write app's
   role is its member and works as it (`ALTER ROLE <app> IN DATABASE <db> SET
   role = <db>_owner`), so whatever any of them creates belongs to the
   database; a reading app gets every table and, by default privileges, every
   future one.
b. **One read-write app per database.**

**Recommendation: a.**

## P-40 — Apps and `services:`

Q-166/Q-167 bring apps: where the artifact comes from, how it is built and
tested, where it goes, how it runs, whether behind the proxy — and a general
preset "for an application of one's own with its own service". `services:`
already runs a program as a service, with its port, `reachable_from`, its
state and runtime.

a. **One block, `apps:`**: an app whose program is already in the image (from a
   package) is what a service is today; `services:` folds into it.
b. **Two blocks**: `services:` for programs already in the image, `apps:` for
   what atomos builds or brings.

**Recommendation: a.** One way to run something, one page to read.

## Containers

## P-41 — Podman's units under the baseline

Q-175: root's Podman, `UserNS=auto` per container, and Podman and its runtime
confined by systemd as far as possible. The master prompt (§16) has Quadlet
write the units. Making namespaces, mounting the container's root and setting
up its network need rights the baseline takes away (`RestrictNamespaces`,
capabilities, `ProtectKernelTunables` among them).

a. **Quadlet's units with a drop-in of ours**, as every daemon of Debian's has
   (Q-091): the baseline laid over them, and only what Podman demonstrably
   needs lifted, each lifted directive named with why in the drop-in and
   measured by removing it; the container itself confined by Podman's own
   options — a read-only root where the image allows it, no new privileges,
   capabilities dropped, the seccomp profile, `UserNS=auto`.
b. **Quadlet's units as they come.**

**Recommendation: a.**

## P-42 — A container's fixed address

Q-176: atomos writes the containers' forwarding, masquerade and port rules
into its one ruleset at build time, so each container has a fixed address.

a. **Derived, never written**: each pod or single container a network of its
   own out of a range atomos reserves for containers, chosen from the name so
   that the same configuration gives the same addresses, refused where it would
   meet a declared network; the container's address the first in it.
b. **Written in the YAML** for each container.

**Recommendation: a.**

## Rules

## P-43 — What is forbidden and what warns

Section 3.4: what is insecure is forbidden outright. Sections 3.5, 1.1 and
several answers: some insecure-looking states are warned about at every build
instead. Where the line runs:

| Refused | Warned about at every build |
| --- | --- |
| A password for SSH, a login over plaintext (telnet, FTP and their like as services atomos writes) | NTS or DNSSEC turned off by their opt-out field (3.4) |
| Plain NTP or unvalidated DNS without the opt-out field | A service reachable in plaintext (3.5), one not behind the proxy (Q-161) |
| TLS below 1.3 where atomos writes the TLS (P-25) | A public site or a public path (1.1, P-03) |
| A kiosk that runs as root (P-49) | No Secure Boot keys (Q-164), an intermediate near its end (P-24) |
| A service that runs as root (as now) | Postgres or other persistent data without a pool (Q-172) |
| An unsigned package, a runtime whose signature or digest does not match | Node without pnpm, Deno's unsigned releases (P-30), a build on the host (P-33) |

The line: **refused** is what atomos can always avoid by itself and that is
never right; **warned** is what an operator may choose knowingly and atomos
cannot know is wrong.

a. **This line and this list**, every entry with its identifier and page.
b. **Every warning a refusal** unless the configuration acknowledges it.

**Recommendation: a.**

## The command line

## P-44 — The bar that is left

Section 5.1: the bar at the bottom removed. The bar over the whole route went
in round 13 (`fda5c3a`). What is left of a bar is a download's, in its own
step's line (24 green characters beside "12.3 MiB of 40.1 MiB").

a. **That one goes too**: the line says the bytes in words, with the spinner.
b. **It stays.**

**Recommendation: a.** If the bottom bar is still seen, the binary in use is
older than round 13.

## P-45 — The configuration in the working directory

Section 5.6: commands find the configuration in the working directory. A
configuration is named `<name>.atomos.yaml`, its vault `<name>.atomos.vault`
and its keys `<name>.atomos.keys` beside it.

a. **Exactly one `*.atomos.yaml` in the working directory** is taken; none or
   several, and the command says which it found and asks for one by name;
   `atomos test` without an argument tests that configuration; `atomos init`
   names the file after the directory.
b. **A fixed name**, `atomos.yaml`, its vault and keys named alike.

**Recommendation: a.** Nothing written so far changes, and a directory with two
machines' files still works.

## P-46 — What `atomos init` makes

Section 5.4: atomos made ready inside an existing project.

a. **The configuration**, `<directory>.atomos.yaml`, with an app already
   described where the project says what it is (a `package.json` the web
   preset, a `Cargo.toml` the Rust one), every other block commented; **the
   vault**, asking its passphrase; **the keys directory**; **`.gitignore`
   lines** for the keys directory and the project's cache; nothing else. The
   vault file is ignored by default too: a team that shares it, sealed, removes
   the line knowingly.
b. **The same, the vault committed by default**: it is sealed, and the team
   that builds needs it.

**Recommendation: a.** A vault is sealed by a passphrase, and a passphrase is
only as strong as the person who chose it; publishing it is a choice to make
on purpose.

## P-47 — The vault's commands

Section 5.5: a complete command line for the vault. Today: `init`, `set`,
`remove`, `list`, `ca`, `wireguard`; and by design nothing prints a secret back
("what needs one is the machine").

a. **Completed, still printing nothing**: `init`, `set` (from a prompt, standard
   input or a file), `generate` (a random secret of a given length), `remove`,
   `rename`, `list`, `passphrase` (changing it, everything sealed again),
   `check` (opens and verifies every entry), `ca` with `--renew`, `wireguard`
   with peers' keys; Secure Boot under `atomos keys`.
b. **The same and `show --reveal`**, printing one entry to a terminal.

**Recommendation: a.** Tests reach the secrets through the shadow vault
(Q-170); a person who needs one has typed it.

## P-48 — Acknowledging a warning

Section 5.7: every warning collected at the end of every build, with an
identifier.

a. **Never silenced**: a warning that applies is shown at every build.
b. **`acknowledge: [W2xx]`** in the configuration moves it to one quiet line.

**Recommendation: a**, as the owner wrote it: at every build.

## P-49 — The root kiosk

`kiosk.needs_root: true` runs the session as root today, with a warning. Under
section 3.4 and with devices granted by name (P-16), what a root kiosk was for
— hardware an unprivileged account could not reach — has another way.

a. **Forbidden**: a kiosk runs as its own account, its devices granted by name.
b. **Allowed with a warning**, as now.

**Recommendation: a.**

## Older decisions

## P-50 — The older decisions the message overrides

| Older | Newer |
| --- | --- |
| Q-140: Bun, the framework's build without a network | Q-166 a choice of runtimes; Q-167 a build that may fetch |
| Q-133/Q-134: client certificates per person, `reachable_from[].users` | Section 1.1: certificates are an app's |
| Q-143: the socket interface | Section 1: withdrawn |
| The PostgreSQL plan: refused without a pool | Q-172: in memory, warned |
| Q-160 as built: a VPN network's peers kept apart | Q-160: a property of the network (P-22) |
| The master prompt, §20: no root login | Section 1 (P-01) |

a. **The newer stands in each**, the older's entry in `decided.md` amended to
   say what replaced it and when.

**Recommendation: a.**

## P-51 — The `third_party` folder

Section 6.2: delete `third_party/`, left over from MiniJinja. There is no
`third_party` in this working tree (`/home/nick/tcc/atomos`), none in its
history, and none under `/home/nick/tcc`; MiniJinja became `atomos-jinja` in
the tree itself (decision 0030), and decision 0014 is the one mention left.

a. **It is gone already**: nothing to delete.
b. **It is elsewhere**: the path, please.

## Long life

## P-52 — A machine that runs for ever, and what can fill its memory

Section 3.8: nothing may fill up. The journal has its ceilings. But the root
file system is memory: whatever a service writes outside a pool lands in the
overlay's upper layer (up to 80 % of memory by default), and one service that
writes without end takes the memory of every other.

a. **A ceiling per writer**: on a machine without a pool, each service's
   writable directories (state, cache, logs, temporary) a memory file system
   of their own with a size; the overlay's upper layer bounded below what the
   machine needs to run; each bound a claim; the long run (P-11) drives every
   writer to its bound and proves the machine keeps running.
b. **The overlay's ceiling alone.**

**Recommendation: a.**

## P-53 — The module contract

Section 3.9: central interfaces every module uses — its YAML, its
documentation, its tests, how it works with others. Proposal (A1): every
module ships its schema fragment, its golden cases, its oracle, its claims with
each one's negative counterpart and breaker, its fault injections, its
virtual-machine scenario and its page; the `contract` stage refuses a module
missing one; the module test kit makes each a few lines.

a. **This contract**, every existing module brought to it.
b. **The contract without breakers and scenarios** for now.

**Recommendation: a.**

## P-54 — A device plugged in while the kiosk runs

Q-154: the kiosk under `PrivateDevices`, its devices bound in. A namespace's
devices are those there when it starts: a camera plugged in afterwards is not in
it.

a. **The kiosk starts again** when a device of a kind it is granted appears or
   goes (a udev rule of the module's), so that it has exactly what is there.
b. **What is there at boot**, documented.

**Recommendation: a.**
