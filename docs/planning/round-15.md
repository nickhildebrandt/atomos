# Round 15 — the plan

The owner's message of 2026-10-25 answered every open question (Q-232 …
Q-269), made every atomos undertaking a **project**, asked for one rulebook
for the whole configuration language before anything more is built on it,
set new rules, and added seven areas: health and long operation, backup,
updating the running system, a desktop, printing, Chromium, and a build
service with PXE — with WireGuard between sites, and data that outlives
versions, beside them. Every answer and rule is in
[decided](decided.md#round-15--answered-2026-10-25), indexed in
[the questions](../QUESTIONS.md#settled). This page is the order they are
built in.

## How it is ordered

1. **The rulebook and the project** ([V1](#v1--the-configurations-rulebook),
   [V2](#v2--the-project)), first and together: the half-finished blocks of
   round 14 and every new module are then written to it once, not twice.
2. **What round 14 left** ([V3](#v3--what-round-14-left)), now that every
   question it waited on is answered.
3. **The installer** ([V4](#v4--the-installer)): 37 lines today, and what
   installed pools, the TPM vault, updates, the build service and PXE stand
   on.
4. **The new areas** ([V5](#v5--health-and-long-operation) …
   [V12](#v12--wireguard-between-sites-and-data-that-outlives-versions)), in the order their
   dependencies fall.

The desktop depends on none of it and may run beside the rest — beginning
with a measurement, not code ([V8](#v8--the-desktop)). The command line,
the tests and the documentation move with every package.

## Work packages

### V0 — Bookkeeping

- The answers in [decided](decided.md#round-15--answered-2026-10-25) and the
  settled index; this plan; the status page.
- CONTRIBUTING: the owner's new rules — acknowledging with a reason as a hard
  error (3.1), expensive interventions put to the owner first (3.4), one
  Debian version per atomos version (3.5), the ninth §15 exception (Q-252),
  `atomos-https` as a crate (Q-237), `tracing` kept (Q-238), the project
  principle and its guard rail — each as it is built.

### V1 — The configuration's rulebook

- One page, `docs/schema/rules.md`: sizes, times, rates and counts; a
  reference to another thing; yes/no against an enumeration; names of blocks
  and fields (singular and plural, the words); optionality; where
  reachability is written; secrets; acknowledging a deviation; a single
  machine against a class.
- Every block held to it, round 14's new ones first (`apps`, `postgres`,
  `containers`, `tests`), the old core after. No second spelling, no
  migration.
- A test that holds the schema to the rulebook wherever a rule can be
  checked mechanically (units, names, the shape of references).
- A complete reference configuration, passing the check, and a project
  example with several machines.

### V2 — The project

- The project file and the machine files; networks, sites, the domain, the
  vault and the internal CA on the project; `one` or `many` on every machine
  entry, without a default.
- Derivation: exactly one provider used by all, several a build error naming
  the candidates; each relationship declared once; every derivation printed
  in the build's summary. References resolved before anything is built,
  errors with file, line and column.
- The five rules of single machines and classes, the class's secrets made at
  install time and refused at build time.
- The project vault on the build machine, and a vault per machine, sealed
  anew, with only what its configuration gives a reason for; claimed, and
  the counter-check in the breaking run.
- `atomos build` and `atomos test` over a project: several machines in one
  test world, a class booted as a sample of two, project-wide `tests:`.
- `atomos init` making a project.

### V3 — What round 14 left

- **W2**: `atomos-https` on OpenSSL (Q-237); the vault on AES-256-GCM-SIV with
  `atomos vault check` converting (Q-236; the conversion removed
  2026-12-20 by decision 0082); Argon2's default 128 MiB or the
  floor (Q-245); journal priorities through `tracing` (Q-238); every
  download listed for the owner.
- **W4**: `libnss-systemd` (Q-232); echo on served networks and through
  routes (Q-255); the flowtable's leftovers removed (Q-233); `ia32_emulation=0`
  (Q-267); the network's time server from DHCP or the configuration, NTS
  first and plain NTP beside it for devices without NTS, the image date
  from NTS at build time (Q-243, Q-244, Q-263); unreachable resolvers
  refused and a machine without a way out answering its own names (Q-268).
- **W5**: `acme: { email }` and ZeroSSL (Q-247); `testssl.sh` replaced by a
  TLS checker of our own over OpenSSL for every encrypted connection
  (Q-249); step 5 (certificates for services that are not sites), step 6.
- **W6**: root's own public key beside `keys: generate` (Q-250).
- **W8**: apps flat (Q-253), built in the sandbox through a shell (Q-252),
  sources, build environments, runtimes, caches.
- **W9**: remote clients by certificate only (Q-264); the exposed parameters
  and the JIT off (Q-258); the major upgrade (Q-257, with V12).
- **W10**: read-only roots by default, `writable: true` acknowledged (Q-261).
- **W12**: the breaking run by default (Q-239); a test kind `http` and many
  more kinds (Q-254); measured kinds (Q-256); a full disk everywhere it can
  be (Q-265); the long run on `icount` with short periods (Q-266); the
  offline variant (Q-268); run times as statistics, outliers failing
  (Q-269); one test one step with a live counter (3.2); parallelism sized
  from memory and cores (3.3); the long tier started by the agent (Q-235).
- **W13**: Debian pinned to trixie, the codename a hard error, a warning
  before security support ends (3.5); `openpgp/mod.rs`'s head comment and
  the like.

### V4 — The installer

- Install, update and reconfigure, interactively and without questions
  ([the plan](the-installer.md)); installed pools, the TPM vault, Secure
  Boot enrolment; the class's unique secrets and host name made here.
- Update and reconfigure on the running system against itself; disks and
  pools stopped with a clear message to boot the live medium.

### V5 — Health and long operation

- btrfs scrub monthly with the device error counters watched; `smartd` on
  real disks; rasdaemon; the hardware watchdog; temperatures and fans; a
  light balance now and then. No defragmentation, no fstrim timer — a test
  that trim is active. What else long unattended operation lacks, proposed.

### V6 — Backup

- restic from a read-only snapshot, nothing stopped; PostgreSQL's data in
  one subvolume, checked at build time, a `CHECKPOINT` before; SFTP and an
  atomos machine's append-only REST server behind Caddy; certificates only;
  pruning apart, with its own credentials; size and count logged, a shrink
  alarmed; the pool layout rebuilt declaratively on restore; a full backup
  and restore in `atomos test`.

### V7 — Update and reconfiguration of the running system

- With V4: the running system updating and reconfiguring itself.
- **Since 2026-12-13** (Q-403, [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)):
  an update is a new system image written into the empty A/B slot by
  systemd-sysupdate, held by dm-verity, the new UKI boot-counted -- roadmap
  M9.1. **Built 2026-12-13** (decision 0061, part 3): the transfers, the
  versioned slots, systemd-boot's counting with `systemd-bless-boot` and the
  fall back to the version before, from an interim local source
  ([updates](../modules/updates.md)); where an update comes from for good,
  and who checks its signature, is [Q-406](../QUESTIONS.md), open.

### V8 — The desktop

- **First a measurement**: the hand-picked GNOME 48 list's closure, installed
  and squashfs size, the UKI against 4 GiB, memory idle and under load, and
  whether anything pulls `xwayland`. **Measured**
  ([0081](../measurements/0081-a-minimal-gnome.md)): 1,320 MiB installed,
  449 MiB packed, a UKI of 491 MiB; 1.2 GiB at the login screen, 1.7 GiB
  with applications open. Xwayland is held in by `gnome-session`, GDM and
  the login screen's shell ([Q-301](../QUESTIONS.md#settled)),
  and each login's own `/tmp` needs the X11 and ICE socket directories
  before GDM runs at all.
- Then the module: Wayland only, GDM with autologin as an option, the
  read-only root's traps solved at build time, Mesa cut to the hardware, the
  home on a pool or acknowledged; printing kept. `gnome-kiosk` looked at for
  the kiosk.

### V9 — Printing

- The client: CUPS's library and a server line, derived where the project has
  one print server. The server: behind Caddy, IPPS only, no web interface,
  client certificates, network printers with IPP Everywhere, printers,
  defaults, classes, access, quotas, error behaviour, history, the default.

### V10 — Chromium

- The module: a few fields or the operator's own policy file; the kiosk's
  allow/deny format translated; the fixed security policies; the four traps
  (setuid sandbox, `--password-store=basic`, the cache capped, the default
  browser at build time); `/dev/shm`, Safe Browsing's key, Wayland hard;
  every policy "OK" in `chrome://policy`. The JIT measured and put to the
  owner before it is decided.

### V11 — The build service, updates and PXE

- One machine builds, tests and publishes a project, chosen machines or all,
  its own included where asked, at a set time; clients download over HTTPS
  with a checksum; "breaking" judged against the machine's bindings and
  carried in the update artifact; PXE by dnsmasq and UEFI HTTP boot through
  Caddy. *(PXE and UEFI HTTP boot dropped 2026-12-13: no network boot at
  all, Q-404, [decision 0063](../decisions/0063-one-machine-type.md).)*

### V12 — WireGuard between sites, and data that outlives versions

- A site link declared once in the project, both halves derived, tested
  project-wide.
- Every format of the user's data on pools — PostgreSQL's cluster, Caddy's
  store, Podman's store, the vault, the journal — carried across atomos and
  Debian versions by one pattern: a snapshot, the conversion, a rollback on
  failure, and a test of each.

## Research to check

The owner's research on GNOME, the backup and Chromium is checked with real
commands on Debian 13 — `apt-cache policy`, `apt-get install -s
--no-install-recommends`, a real restic run, `chrome://policy` — and where
it was wrong is said ([decided](decided.md#research-to-check)).
