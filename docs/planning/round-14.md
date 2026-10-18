# Round 14 — the plan

The owner's message of 2026-10-19 answers Q-145 to Q-177, sets a principle
above them (atomos describes **infrastructure state** and nothing that changes
while a machine runs), adds twelve rules that do not change, and gives a large
work order: Postgres, an app model with build environments, containers, a
user's own tests and the world disturbed around an image, a CLI that finds its
configuration, warnings with identifiers, and a cleanup. This page is the
plan for all of it: what is done in which order, what depends on what, and what
each part touches. The questions it raises are in
[the preflight questions](../PREFLIGHT-QUESTIONS.md); nothing here is built
before they are answered.

## How it is ordered

Four layers, each standing on the one before:

1. **Take away** what the principle removes, before anything is built on it:
   less code to carry through every later change.
2. **The foundations** everything after uses: the warnings with identifiers,
   the test image derived from the shipped one, the shadow vault, the module
   test kit, golden files, the environment's simulators.
3. **The security defaults** that change every image: NTS, DNSSEC, D-Bus, the
   kiosk's devices, the firewall's connection limits and fast path.
4. **The features**, in the order their dependencies fall: the reverse proxy
   before anything that is reached through it; the app model before web apps,
   Postgres's connectors and containers; the tests block and the disturbed
   world on top of the test foundations.

The CLI's changes and the documentation run beside every layer rather than
after them, and the cleanup comes first because the disk is.

## Work packages

### W0 — Cleanup and bookkeeping (first)

- `target/` is 129 GB today (`debug/deps` 82 GB, `debug/incremental` 21 GB,
  `manual` 16 GB of old measurement runs, `llvm-cov-target` 8 GB), and
  `fuzz/target*` 17 GB. Take out what no build uses; then keep it bounded: a
  ceiling the `ci/run-all.sh` sweep holds (oldest first), no incremental
  compilation for the test profile, one feature set per crate where the stages
  build with differing ones, measurement runs outside `target/`.
- `third_party/` — not in this working tree nor in its history
  ([P-51](../PREFLIGHT-QUESTIONS.md#p-51--the-third_party-folder)).
- Q-145 … Q-177 into the Settled index; their bodies out of QUESTIONS.md;
  `decided.md` updated, Q-173/Q-174 recorded as withdrawn by the principle.

### W1 — Take away (principle, section 1)

- The socket interface: [its plan](the-socket.md), Q-143's decision, Q-173 and
  Q-174 — withdrawn, the plan deleted, `decided.md` saying why.
- Human accounts: the `users` block, `ssh.users`, `kiosk.user`,
  `wireguard.peers.user`, the person certificates of Q-134 and the
  `reachable_from[].users` shape — as P-01 … P-06 answer. Service accounts
  become what the service declares, made automatically.
- The client intermediate of Q-134 moves from the keys directory to one per
  issuing app, in the vault (section 1.1, P-04).
- A sweep of the tree for anything else runtime-shaped (the list in
  [the analysis](../PREFLIGHT-QUESTIONS.md#a4--what-the-principle-takes-away)).

### W2 — Foundations

- **Warnings with identifiers** (section 5.7): one registry in
  `atomos-config` — identifier, text, why, what to do — every warning a build
  emits raised through it, collected and shown after the summary, each
  documented on a page of its own in `docs/warnings/`. The scheme: `W` and a
  three-digit number grouped by area (`W1xx` boot and Secure Boot, `W2xx`
  network and exposure, `W3xx` time and DNS, `W4xx` storage and persistence,
  `W5xx` apps and runtimes, `W6xx` services). The contract stage refuses a
  warning without its page.
- **The test image derived from the shipped one** (Q-146, P-07): what the
  test needs beside the image — the daemon, the claims, the test CA (Q-169),
  the shadow vault (Q-170) — in a section of the UKI of its own, laid over the
  root file system by `atomos-init`; the shipped squashfs byte for byte the
  same. Lives in the cache, never in the output directory.
- **The shadow test vault** (Q-170): the user's vault opened once, its entries
  re-sealed into a vault of the test's own with everything the other side
  needs (the provider's secret for the prober, peer keys, the test CA), under
  a passphrase of the run's own; never written beside the configuration.
- **The module test kit** (section 3.9): one harness every module's tests use
  — a YAML fragment planned and run against a recording sandbox, the files it
  wrote held to golden files, each file held to the program that reads it
  (the oracle), its claims derived and each claim's negative counterpart
  checked to fail on the mutated configuration.
- **Golden files** for everything generated (section 3.1): under
  `tests/golden/`, blessed with `ATOMOS_BLESS=1`, a stale or orphaned one a
  failure.
- **The environment's simulators** (section 3.2), host side in
  `atomos-testkit`: the PPPoE concentrator as a crate of its own with the ugly
  cases (Q-157), a machine handle over QEMU's monitor protocol (link down and
  up, a disk or a card added and taken away, a reboot, a cut of power), the
  world's servers the prober stands for, extended with the DynDNS provider
  and an ACME CA as the features arrive.
- **CLI output of tests** (section 5.2): a line per claim and per test as it is
  answered, the summary kept.

### W3 — Security and system defaults

- Q-150 NTS from PTB and Netnod (four sources), `time:` for others, plain NTP
  only by an explicit opt-out that warns (`W3xx`); `nocerttimecheck` so a
  machine whose clock starts wrong can make its first NTS handshake.
- Q-151 DNSSEC in dnsmasq, `dnssec-check-unsigned` off, the time check after
  chrony has set the clock; measured per query; an opt-out that warns; and on
  machines without a local resolver as P-14 answers.
- Q-165 Debian's `dbus` on every image; logind answers the power button; the
  acceptance tests power off instead of dropping the machine.
- Q-145 `wtmp`, `btmp`, `lastlog` out of the image; `wtmp.db` a documented
  exception to the journal rule.
- Q-149 `atomos-first-boot.service` and its claim gone; the machine ID claimed
  equal to the ESP's and the same across two boots.
- Q-154 the kiosk under `PrivateDevices=yes` with the console, `/dev/dri` and
  `/dev/input` bound in, `devices:` for the rest (P-16); a claim that asks
  what the kiosk's processes can open on the running machine.
- Q-153 the kiosk's allow and deny lists with wildcards (P-17); its Google
  connections documented and measured with each Chromium.
- Q-156 a ceiling on the connections a client holds and on how fast it opens
  them, per route, measured first (P-19).
- Q-155 the flowtable fast path, a table of its own loaded after the networks,
  only where no byte or packet rate applies, proven by tests not to weaken the
  firewall and measured on real hardware (P-18).
- Exposure (section 3.5): every opening the ruleset writes classified as
  encrypted, exempt by protocol (DHCP, DNS, NTP, the redirect on 80) or
  plaintext; plaintext warns (`W2xx`); a service not behind the proxy warns
  (Q-161).

### W4 — The agent

- Q-152 `zbus` out, the `dbus` crate in (libdbus, vendored into the static
  program, P-15); §15.8's exception rewritten; no `async` anywhere.
- Its two jobs only: open the vault, give credentials (with the runtime vault
  and NetworkManager's secrets as they are); the name as P-05 answers.
- Its priorities already given (round 13); its unit re-measured.

### W5 — The reverse proxy (Q-133, Q-161, section 1.1)

- Debian's Caddy, `<name>.<domain>` on 443, 80 redirecting; the services'
  own ports closed; `proxied: false` for what is not HTTP, warned about.
- Server certificates from the internal CA's server intermediate, ACME for
  what the exposure block names.
- Client certificates: a site names the client intermediate it accepts; an
  app may issue for it, given that intermediate's key as a credential; Caddy
  passes the verified certificate on as headers — RFC 9440's `Client-Cert`
  and `Client-Cert-Chain`, and for convenience its subject, issuer, serial and
  SHA-256 fingerprint — removing any of them a client sent itself. A public
  site only by saying so, warned about. The first certificate as P-03
  answers.
- Q-162 the intermediates a year, `atomos vault ca --renew`, the claim failing
  sixty days before; as P-24 answers about the root.
- `testssl.sh` from the prober against every TLS endpoint.

### W6 — Keys

- Q-163 Secure Boot keys made with OpenSSL (`openssl` crate, Debian's libssl)
  by `atomos keys secure-boot`; signing stays `ring`'s; strength as P-25
  answers.
- Q-164 an unsigned build warns (`W1xx`).
- Q-159's rule: every key and artifact a build makes is asked by a test —
  the generated peer files, the CA's certificates, the SSH keys as P-01
  answers.

### W7 — WireGuard (Q-158, Q-159, Q-160)

- A peer's file: the endpoint the instance's `domain`, else the public
  network's static address, else refused; split tunnel by default, full by a
  field (P-20).
- The prober as a peer with the generated file, `--peer` for written keys, a
  key of the test's own otherwise.
- Whether a network's clients reach each other: a property of the network
  (P-22); what a wire cannot enforce documented.
- The sensor-device case — a remote device reachable and pingable from the
  office as if it were on its network — tested and documented.

### W8 — DynDNS step 4 (Q-169, Q-170)

- The prober as the provider: an RFC 2136 server verifying TSIG with the
  shadow vault's key, a dyndns2 server over HTTPS with a certificate from the
  test CA in the test image's trust store; the claim that the record is kept.

### W9 — Postgres (section 4.1, Q-171, Q-172)

- Debian's PostgreSQL, the cluster made on the pool at the first boot (in
  memory without a pool, warned about), a major mismatch refused; the socket
  only; root the administrator by `peer`.
- Databases in the YAML; an app connector per app with read or read-write on
  whole databases, as the standard grants and default privileges give them;
  its connection string in the app's environment (P-37); remote access only
  when declared, then over TLS with a certificate from the internal CA and
  generated credentials in the vault.
- Cut to atomos and measured with `pgbench`.

### W10 — The app model (Q-166, Q-167, Q-168, sections 4.2–4.4)

- An app: where its source comes from (a git repository by URL and ref,
  secrets from the vault, or a local path), how it is built and tested, which
  artifact goes where in the image, how it runs (a service, behind the proxy
  or not). Built only when its source changed; cached per project.
- Build environments: images of their own the build makes, in which the build
  and the tests run sandboxed with the network: web (Node, Bun, Deno) and
  Rust. Runtimes pinned in the lock file, checked against fingerprints atomos
  carries (P-29, P-30).
- Presets: web apps (always behind the proxy), Rust APIs and system services,
  and a general one.
- Caches: the global one bounded at 50 GB by default, the per-project one
  beside the configuration (P-36).

### W11 — Containers (Q-175, Q-176, Q-177)

- The store writer: an image's layers folded into one, written as Podman's
  store; held to the image's own Podman reading and running it.
- Root's Podman, `UserNS=auto` per container, every unit as confined as it can
  be (P-41); `firewall_driver = "none"` and the container rules in atomos's
  ruleset, each container at a fixed address (P-42); tests across start,
  restart and a Podman update.

### W12 — The CLI (section 5)

- The configuration found in the working directory (P-45); `atomos init`
  (P-46); the vault's commands completed (P-47); `atomos test <config>`
  building its test image itself; the warnings summary; the download bar as
  P-44 answers.

### W13 — Tests for the user (Q-147, Q-148, Q-149)

- The `tests:` block with typed kinds and `command` (P-09).
- The world disturbed around an image (P-10), the configuration's pairwise
  variants in our own suite, the long run that simulates weeks (P-11).
- Security scans: every port from every network, `ssh-audit`, `testssl.sh`,
  the traffic of a test run looked through for plaintext.

### W14 — Cut to atomos, everywhere (sections 3.3, 3.7, 3.8)

- Debian itself, the kernel and every service re-read against current
  recommendations, measured, and re-checked on a schedule; the journal rule
  audited again; performance tests for what is built; nothing that fills up
  in a machine that runs for ever
  ([P-52](../PREFLIGHT-QUESTIONS.md#p-52--a-machine-that-runs-for-ever-and-what-can-fill-its-memory)).

### W15 — The documentation (section 3.10)

- Every package above updates its pages as it lands; a sweep for anything
  forgotten in the past; the status page after every commit.

## Effort

Roughly 600–1000 hours of autonomous work, the larger parts the app model and
build environments (120–200 h), the test foundations and the user's tests
(150–250 h), Postgres (40–70 h), containers (60–100 h), the reverse proxy with
client certificates (50–80 h) and the security defaults (60–100 h).
