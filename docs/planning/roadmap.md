# Roadmap to 1.0

Every planned item, from round 15 ([V0 ... V12](round-15.md)), round 14's
leftovers, the old status page, and [round 16](round-16.md), in one place.
1.0 ships when every row is done (round 16): nothing is cut to meet a date.

- **Days** are the builder's estimate of autonomous work; **done** is the
  share finished, committed and merge-green on `main`.
- An item that is dropped or changed keeps its row with the reason, so
  nothing planned disappears.
- The status page is generated from this file: the total is the
  days-weighted share done, a milestone's bar likewise, and the end date is
  the days left divided by the measured pace.

Order (round 16, the builder's call): the foundation first, because every
later block runs through its gates; then the language and releases every
module is written against; then the cluster core and what stands on it;
the installer and the build service; the rest as dependencies fall.
Blocked items are interleaved while a block waits.

## M0 -- Foundation: gates, tests, process

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M0.1 | `develop` branch, feature branches, worktrees, CONTRIBUTING synced (§9: main, develop and `feat/<block>`, rebased, never merged) | 0.5 | 100 | round 16 |
| M0.2 | Rule registry: every checkable rule a gate, unmapped rules fail | 3 | 0 | round 16 principle 7 |
| M0.3 | The sandbox's NoNewPrivs blocker resolved (tests need newuidmap) | 0.5 | 100 | 2026-12-05 finding |
| M0.4 | Per-checkout acceptance workspaces and a memory reserve. Done: each test's directory named for its checkout too (`atomos-qemu-<6 hex>-<test>`); `ATOMOS_ACCEPTANCE_RESERVE` for the megabytes a gate keeps; the effect stage says when machines another run started were booted beside it, looked for every half minute. The merge tier still boots alone: separate directories end the collisions, not the contention | 1 | 100 | round 16 |
| M0.5 | Gate runner: merge tier in the background on develop, main fast-forwarded on green | 1 | 0 | round 16 |
| M0.6 | Split the slowest acceptance tests, run in parallel, faster without dropping checks. Done: the three slowest read for where their time goes (2026-12-07: the breaking boot, the disturbances' full rounds, a second build); the containers test's second build gone; the gateway's tampered image asked only what it tampers with; the vaulted machine built once; the router and its client built at once; each network's ports asked beside the others'; a claim a test says fails where it runs not waited for; a broken page or handshake refused with a reset rather than dropped; coverage built once. The merge tier 3574 s -> 3198 s (effect 2446 s, peak memory 35.8 -> 30.7 GiB; the router 844 -> 525 s, the vaulted machine 1271 -> 1041 s). Read again (2026-12-07): the gateway's test is its breaking round, 84 claims of the prober's in 422 s one after another -- six scans of every port 27.5 s each; the containers test is its six full rounds after the disturbances, about 480 s, each scanning every port again (Q-187). Left: breaking the claims of different networks beside each other (a line that carries several asks, a table per claim, the breakers that swap the whole ruleset alone; about a day, 10 to 15 % of the test-seconds); the WLAN test (822 s) read | 3 | 60 | round 16 |
| M0.7 | Coverage measured once per run; one rule, 100 %, exceptions documented. Done: every line of a crate's own source, by fixed tests, in one run (the workspace's second run gone, 96 s); `ci/coverage-exceptions.tsv` (atomos-init's main, sys and machine_id, each with what, why and how instead) and `ci/coverage-gaps.tsv` (each file short when the rule came in, only ever lowered) | 1 | 100 | round 16 |
| M0.8 | Coverage gap closed to 100 %. Measured 2026-12-07: 12,933 lines in 199 files (engine, testd and cli the most); 10,458 on 2026-12-08, each line closed by a test that claims it; the list of gaps empty when done, lines a test reaches only by its timing (watchdog, log) made certain | 6 | 20 | round 16 |
| M0.9 | Mutation testing over the whole workspace, 7 nightly shards | 1 | 0 | round 16 |
| M0.10 | Every surviving mutant closed | 6 | 0 | round 16 |
| M0.11 | The release tier's runner on the dedicated test laptop (Q-326; formerly the nightly run, Q-313): `--tier release` started there, at night where it suits, its results analysed, failures turned into tasks; long fuzzing and the mutants of all the code moved to the router's VM (M0.28) | 2 | 0 | round 16, Q-313, Q-326 |
| M0.12 | Build caching regression found and fixed; cache-hit gate with a time bound. Done: the gate (the flagship built again where it was built: every step from the cache, within a minute, the same bytes); on develop the regression is not reproduced (2026-12-07: `ci` 16 of 16 steps from the cache in 4.3 s, the office gateway 28 of 28 in 1.4 s); settled by the owner (Q-312) | 2 | 100 | round 16 (owner's finding) |
| M0.13 | Booted-cluster snapshots for tests, readiness gates, one cold boot kept | 4 | 0 | analysis point 3 |
| M0.14 | Fresh-agent review per block | 0.5 | 0 | round 16 |
| M0.15 | Status page (German, Gantt, realistic date) and its phone artifact | 1 | 50 | round 16 |
| M0.16 | Each test shown as it passes, never in waves; test runs parallelized further | 1 | 50 | 2026-12-06 |
| M0.17 | Every test kind on both sides (atomos, and the images it builds) inventoried; hard gates that every component has its required kinds and each passes. Done: the inventory; the core list fails on a path that is not there; the image reader fuzzed (a bug found and fixed); property tests for pppoe, keyring, https; the installer stub tested; unbroken claims only of a fixed list of kinds; each module names its claims, and every claim is a module's, read from the derivation as Rust and from every configuration's derived claims (two claims found nobody's); each crate's test kinds a table held to the tree. Readers of foreign input made core: the PPPoE frames, the DNS messages, the disk images, the ESP and modules.dep, the package indexes, the registry conversation (against a registry the tests stand up); the HTTP head, the vault file, the systemd name and the control group read to the line, beside glue that is not. Mutants: frame.rs 114, none surviving. The core held to fixed tests, measured without the property tests. The distro release stage, its first run passing (M15.8). Left: mutants for the other readers | 4 | 92 | owner's rule 2026-12-06 |
| M0.18 | The codebase kept tidy: dead and outdated code removed whenever a decision changes | 1 | 0 | owner's rule 2026-12-06 |
| M0.19 | The build report names, for each step not taken from the cache, why: atomos changed, the archive moved, `--fresh` -- and the step changed, a step before it changed, its result let go, no build before | 0.5 | 100 | Q-312 |
| M0.20 | Exactly three CI stages (Q-326, replacing Q-313's nightly): CONTRIBUTING §10 and the CI docs rewritten; stage 1 the fast stages and the tests of the changed crates and their dependents, in 1-3 min; stage 2 per finished feature with fuzz runs of two minutes a target; stage 3 per release on the laptop, ageing and the mutants of what changed since the last release in it; `outstanding` down to three gaps (Q-322); every check placed, none dropped; each stage's time measured and an overrun reported | 3 | 70 | Q-313, Q-326 |
| M0.21 | The test laptop's image, built with atomos: booted from a USB disk, SSH by key alone, firewall, the toolchains and QEMU/KVM, Linux 6.6 or newer, lid closed without sleep, no secrets; a short guide. Done (2026-12-08, outside the repository, ~/tcc/nightly-laptop): the image built with atomos and the guide; `atomos test` holds all 225 of its claims since stand-in disks (M3.24, 2026-12-09), disturbed and broken alike. Left: the owner writes it onto the SSD (D2), then the toolchains on its work disk | 1.5 | 80 | Q-313 |
| M0.22 | The QEMU acceptance runs instrumented, their coverage merged with stage 1's (Q-316); `qemu.rs` and the host parts of the CLI off the list of gaps; a measurement of the code in the guest (testd) | 2 | 0 | Q-316 |
| M0.23 | Fault injection for every error branch (Q-315): data and security first (vault, keys, image writing, permissions), seams in test builds only, exceptions single and justified per line | 8 | 0 | Q-315 |
| M0.24 | The test kinds placed in the stages, with each one's duration, and the coverage matrix of kind against crate and module, as a page for the owner's acceptance | 0.5 | 80 | owner, 2026-12-08 |
| M0.25 | Ageing tests in the release tier (Q-326; the long run of the virtual clock first): hundreds of reboots and resets, clock jumps across expiries, the new year and a leap day, disks and logs filled and emptied many times, growing data, btrfs over time, updates and rollbacks once V7 exists; every claim still holds and growth stays bounded | 3 | 0 | owner, 2026-12-08 |
| M0.26 | 100 % coverage and mutation testing for all code, the 80 % bound an intermediate state; the test-kind gates (M0.17) raised to it; modules without fault injection or with the boot test alone closed (Q-318) | 4 | 0 | Q-318 |
| M0.27 | The commit tier's three minutes for a change outside crates/: ci/affected.py reads the paths each crate's sources name outside it, resolved as the compiler and the tests resolve them, and gives a change to the documentation or an example only the crates that read it -- a test's read its crate's alone, a library's or a build script's its dependents' too; a crate that names the repository's root is refused (measured 2026-12-08: 538 s where a change reaches every crate). Done: the reads, the refusal, the four root reads named; a module's page now tests atomos-config alone, and another crate's fixtures test the crates that read them, which no change to them did before. Left: CONTRIBUTING's sentence (F18) | 1.5 | 90 | F11 measurement |
| M0.28 | The router's VM for long fuzzing and the mutants of all the code, a development aid and no stage (Q-327): QEMU/KVM on the router, a Debian 13 VM on a fixed 50G zvol, its own network 192.168.3.0/24 (out to the internet, in from the LAN by SSH alone), core 0 left to the router, starting and stopping with it (2026-12-09); the runners in it and the daily collection, the QA agent's | 1.5 | 50 | Q-327 |
| M0.29 | The overview of every test: each with its duration and the stages it runs in, each stage's total and what it holds, and the router's VM -- an HTML page for the owner, its durations measured on this machine | 0.5 | 60 | owner, 2026-12-08/09 |
| M0.30 | Coverage for every kind of test, of atomos and of the images (Q-333): for an image, the share of the configuration's statements and of what the build puts into it that a claim asks, and the share of claims a breaker shows can fail, each a number with a gate at 100 % and named exceptions; the programs in the image measured during the acceptance tests (F14); one report beside the code's coverage | 4 | 0 | Q-333 |
| M0.31 | Power-loss tests: a machine cut off hard in an update, a backup, a vault write, a filesystem write, and coming up whole with every claim holding (Q-335) | 3 | 0 | Q-335 |
| M0.32 | State-model tests for every critical aspect -- update, fallback, installer, vault, backup: random sequences of power loss, restart, abort, full disk, full memory and an overloaded processor held to a model (Q-335) | 4 | 0 | Q-335 |
| M0.33 | Upgrade paths across several versions with data in them, in the release tier (Q-335; M9, V12) | 2 | 0 | Q-335 |
| M0.34 | The vulnerability scan after every build, its findings in the build's summary, and every build ending with the hint to test its image with `atomos test` (Q-335; M4.3) | 1 | 0 | Q-335 |

## M1 -- Bookkeeping and the brain

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M1.1 | Round 16 recorded: decisions 0045-0049, questions settled, this roadmap | 1 | 100 | round 16 |
| M1.2 | decided.md's stale "Left:" entries, rows marked not built that are built, projects.md. Done: three stale entries (WireGuard's peers and prober, the image's half of the CA with client certificates, PPPoE and `build --test`); projects.md says atomos reads a project file, its example declares both gateways | 1 | 100 | V0 |
| M1.3 | CONTRIBUTING: round 15's rules (3.1, 3.4, 3.5, the ninth exception) and round 16's | 1 | 0 | V0, round 16 |
| M1.4 | Superseded docs and modules marked (Podman, Caddy, dnsmasq, apps, SPDX). Done: the containers, caddy, dnsmasq and apps pages and the containers, reverse-proxy and apps plans each say what replaces them; the last SPDX mentions say CycloneDX | 1 | 100 | round 16 |
| M1.5 | Architecture review of the crate structure, refactored where sensible | 4 | 0 | round 16 |
| M1.6 | The apps module, Podman and Caddy removed with their tests, now and without rewriting (Q-314). Done (F12, develop ba7d66ec): the apps, caddy and containers modules with Quadlet, the container realm, the just-in-time exception and the runtimes; ACME, `exposure`, `served`, `public` and nine warnings; a database test in place of the containers'; a class refused a database of the internal CA, as it was a site; the probe's verdict on a port by the handshake OpenSSL established, a closed or reset hello no evidence | 1.5 | 100 | 2026-12-06, Q-314 |
| M1.7 | F12's follow-ups: a claim that the internal CA's root lasts, held by what holds the root now that no site serves it; a QEMU target for the `http` test kind; `audit:` beyond 443 for targets without SSH; testd's settling time measured again without Caddy. Done: `trust:root_lasts` on every machine that trusts the root, sixty days held equal to the keyring's watch; `audit: <name>:<port>`, met as a page on 443, as PostgreSQL on 5432 and bare elsewhere, the vaulted machine's clock audited on 4460; the settling time measured (0084), sixty seconds for the daemon and the prober; `http` asked from a machine served by the world in a test, the behind desk asking a page through its router (6c3ef6c5) | 1.5 | 100 | F12 |

## M2 -- Releases

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M2.1 | Host CLI static for musl, libraries vendored | 2 | 0 | 0045 |
| M2.2 | Clean trixie chroot builder in a user namespace for the image programs | 3 | 0 | 0045 |
| M2.3 | xtask crate: build everything, `dist` | 2 | 0 | 0045 |
| M2.4 | Archive and one-command installer, README, JSON Schema in the release | 2 | 0 | 0045 |
| M2.5 | Nightly releases to ~/atomos-releases, SemVer nightly tags | 1 | 0 | round 16 |
| M2.6 | CycloneDX writer replaces SPDX (image, atomos, containers) | 2 | 50 | 0046 |
| M2.7 | A build from a record (Q-328): `atomos build` given an earlier build's record takes exactly its inputs -- the base image by digest, every package by version and SHA-256, the archive's state -- from the cache or from snapshot.debian.org at the archive's moment, never the archive as it is now, and refuses where an input cannot be had as recorded. Done: `atomos build --from-record <record>`; the record is the lock list, carrying each release file with its date and every index by hash and size, the state their digest; the atomos's version, the configuration's name, every variable and every step's key held to the record before anything is fetched; the base image by digest; each release file from the first import of snapshot.debian.org after it was signed (`/mr/timestamp`), verified as of that import and held to the recorded state line by line; indexes and packages from the cache, else from those imports, a package only where the record names it; the finished image's packages and rescue shell held to the record; every refusal named and tested without the network, and checked once by hand against the live archive and snapshot.debian.org. Left: the toolchain and the source state in the record (Q-328 names both; how the source state is named is open); a variable from a command is refused when it answers otherwise rather than taken from the record; a base image the registry no longer serves is refused in the registry's words; a build from a record in an acceptance run | 3 | 70 | Q-328 |
| M2.8 | Reproducibility in full (Q-328), the release tier's check: the second build in a fresh sandbox with no cache, its path, user, time, time zone, locale and number of cores changed on purpose; the images and the atomos programs compared byte for byte; a difference named by file and cause (diffoscope) | 3 | 10 | Q-328 |

## M3 -- The language and the command line

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M3.1 | Jinja out of the YAML, `${name}` substitution, Jinja in templates only; `atomos-template`'s `yaml.rs` and the YAML half of the fuzz target `render_operator_template` go with it | 2 | 0 | Q-270 |
| M3.2 | JSON Schema of the configuration, published | 2 | 0 | Q-270 |
| M3.3 | `atomos init` interactive, domain asked, project layout, git | 2 | 0 | Q-271, Q-278 |
| M3.4 | Commands: render gone, settings check into validate, scan/failover names, vault verbs | 1.5 | 0 | round 16 |
| M3.5 | Keys derived by the build (CA, WireGuard), rotation verb. Done: the build makes what the machine needs and the project's vault lacks -- the internal CA's root, each access's server key, both ends' keys of a link -- once, a step of the route and a row each under "Made by this build"; `atomos test` builds the same way; `vault ca` and `vault wireguard` gone, `atomos vault rotate <entry>` makes a derived entry anew, names the machines to build again and refuses an entry a person put in. Left: `vault postgres`, which the decision also takes away, stays until the owner says how a client outside the project gets its certificate | 1.5 | 90 | round 16 |
| M3.6 | Three finding tiers; the 37 warnings audited, merged, one tier each. Done: acknowledged findings said grey with their reason; the three tiers written in the warnings overview; the catalogue, 29 entries now, audited (2026-12-11) -- overlaps removed with the services and apps and by M3.28, the look-alikes answering exclusive situations | 3 | 100 | round 16 |
| M3.7 | Rulebook: services never programs, uniform structure rules, checked | 2 | 0 | round 16 |
| M3.8 | Reference configuration with every field; multi-machine example | 2 | 0 | V1 |
| M3.9 | Class rule 4 (nothing unique in a class image); rule 5. Done: a class's vault reached only through a wireless network's passphrase and the backup's two keys, each a reference that cannot name an entry atomos keeps for one machine (the backup's held to it now too); no tunnel, link, CA key or fixed address for a class; its host name filled at boot, and a `hostname` in its settings refused at its line, the rest of them its device's wiring and disks; machine ID and host keys made at boot, refused in any image by its audit; each refusal a test of its own; rule 5: each device backs up to a repository of its own, under the name it made at boot. Left, with the installer: the runtime vault's key, which a class's devices derive from the one vault their image carries | 2 | 85 | V2 |
| M3.10 | Display names per device | 1 | 0 | Q-273 |
| M3.11 | Domain required wherever networks are served | 0.5 | 100 | Q-278 |
| M3.12 | `SOURCE_DATE_EPOCH` image date: from the release's own suite (trixie's `InRelease`), in the archive's state and the record; every account a package makes is dated so, held at L3 (2026-12-09) | 1 | 100 | Q-277 |
| M3.13 | Base image upgraded from verified indexes, cached per archive state. Built: the apt module's upgrade step, first of every package step, kept under the archive's state; the record's `upgraded` and the summary's count | 1 | 100 | Q-284 |
| M3.14 | Minimum requirements (boot and run) in every build's summary. Built: the build summary's Memory row, the amount every acceptance test boots in; a run need per module waits for the modules that need more (k3s, Ceph, monitoring), and the installer's refusal for the installer | 1.5 | 50 | Q-289 |
| M3.15 | Bounded service areas | 2 | 0 | Q-229 |
| M3.16 | Test kinds: trunks, scanner, own assertions, permutations | 4 | 60 | W12, old page |
| M3.17 | Device certificates from the vault, a certificate per service | 2 | 30 | V3, old page |
| M3.18 | Module scope widened: a far more complete OS-level surface | 8 | 0 | round 16 |
| M3.19 | `--json` on every command: a versioned schema, documented exit codes | 3 | 0 | 2026-12-06 |
| M3.20 | Everything interactive in the TUI, easy to navigate; every action also a command | 4 | 0 | 2026-12-06 |
| M3.21 | `atomos doctor`: every requirement and its state; checked by capability before every build and command that needs it, the version in the message; one place in the code, the docs generated from it (Q-318) | 2 | 0 | Q-318 |
| M3.22 | Native services (Q-314): software brought in with a checksum or signature, its own systemd units under safe defaults, device access without root, data by subvolume name, logs into the pipeline, updates the atomos way, dependencies between services; a guide with a web service, a kiosk with a desktop application and an IoT device on GPIO. Done (2026-12-09, first slice): the `services` block -- `name`, `package`, `command`, `ports`, `reachable_from`, `reads` -- and the module that writes each unit under the baseline (a user systemd makes up for it, a `/dev` of its own, the one capability that binds a port below 1024), takes back the units its package enables, and opens its ports through the one list of openings; the refusals in the schema and the coherence check (an exposed network, a port another service or atomos's own answers on, the package said twice, a name an account has); claims at L2-L4 with breakers, the oracles `systemd-analyze verify` and `security` under 2.0; [the module page](../modules/services.md) with the release page of Q-332. Left: an acceptance test that boots a service, its faults; software with a checksum or signature; device access; data by subvolume name; dependencies; updates; the guide | 5 | 30 | Q-314, Q-332 |
| M3.23 | `atomos doc` with the target hardware and its changes over time; the actual state from fleet management (scoped in a question of its own) | 3 | 0 | owner, 2026-12-08 |
| M3.24 | `atomos test` stands in a blank disk for every mount by label or UUID, of the file system it names, so a test answers the mount claims too (the laptop image's three unanswered ones, 2026-12-08). Done (2026-12-08): a `mount` line in the world, a sparse disk per file system holding the empty Btrfs atomos writes for a pool (no host program, §3), with its label or UUID and every subvolume its mounts name, handed to the image after its cards; `a_build_with_test_places_what_ships_and_then_tests_it` holds two subvolumes of one label and a mount by UUID. A FAT serial and a nested subvolume are not stood in and their claims said not asked (M3.25) | 1 | 100 | 2026-12-08 finding |
| M3.25 | `atomos test` stands in what M3.24 leaves unasked: a FAT volume for a mount by a FAT serial (the FAT writer given a volume serial), and a subvolume below another (atomos_image::btrfs writing the directories between, checked against `mkfs.btrfs --rootdir` as the rest is) | 1 | 0 | 2026-12-08 QA review of M3.24 |
| M3.26 | What the internet is to a network, in named values (Q-330): `internet: none | outbound | exposed` on the project's and the machine's networks, `public` read as the old spelling; an outbound network gives the default route and takes inward services from its own subnet alone (IPv4 range, IPv6 link-local), its subnet from `range` -- now writable on a network somebody else runs -- or a fixed address; `validate` refuses an inward service on an outbound network whose subnet nothing says; a desk's derived way out is outbound | 3 | 100 | Q-330 |
| M3.27 | The configuration's principles written down (Q-331) -- semantic names and values, defaults, one spelling for one thing, translation of old spellings, guards checked across the project -- and every module held to them, the deviations found and mended; written in the rulebook (2026-12-09), each translation said as the warning `former-spelling`; the audit of every block done (22 findings, 2026-12-09), a route from an exposed network refused; the network guards checked across the project -- each fixed address one host's and outside the run handed out, ranges and subdomains one network's, a VLAN id one network's per site; a fixed address told its resolvers; four spellings aligned (2026-12-09) -- a subvolume's `mount` now `path`, as a mount's; `backup.every` a duration in whole days, 1d to 30d, as `dyndns.every` is; the references named for what they refer to, an SSH grant's `user`, a client's `database`, a machine's `network` in its file; a project test's asking machine `machine`, `from` a network alone -- each former spelling translated by one reader, and a machine and a network of one name refused; a single machine's address on a network the project provides derived from its name (2026-12-09), outside the run handed out and past every host held, the names in their order, said among the decisions and answered by the provider's resolver; a tunnel no machine ends refused; two more spellings aligned (2026-12-10) -- PostgreSQL's connections said as a firewall group's, `concurrent`, and a test's `dhcp` a run of addresses or `any`, a network's range read as its run -- PostgreSQL's `timeout` found a duration already; backup.to a project target only; no machine without a project, said anywhere; the other findings left | 4 | 70 | Q-331 |
| M3.28 | A service the internet reaches (Q-336): `reachable_from` names the internet like any network, no acknowledgement; warned, with the reason, only for services that have no business there (DHCP, DNS, NTP, databases, administration); a limit per sender by default where it fits; services, never ports, throughout; the build report and `atomos doc` list every public service of the project. Built: the refusals gone, `reached-from-the-internet`, a per-sender limit on every opening (IPv6 by the /64 from the internet), the `exposure` decision service by service, and `atomos validate`'s list across the project; `atomos doc` lists it once M3.23 builds the command | 3 | 100 | Q-336 |
| M3.29 | Six former spellings aligned, each translated (Q-337): `mirrored`, `mode` as quoted octal and `owner` as a name, `wlan`, `holds`, `dyndns2`/`rfc2136`, pools encrypted by default once the vault opens by itself ; five done (2026-12-11): `holds` (758aaec2), `wifi` and its claims (68eb035d, 6676ee4d), `dyndns2:`/`rfc2136:` (6bd1d44a), `mirrored` (d85863bb), quoted octal modes and named owners (7a26cc4c), each former spelling read and said. The sixth, pools encrypted by default, waits for M8.4: no pool is encrypted yet (Q-131 is decided, not built), so a default of `encrypted` would promise what no build keeps; it moves there | 2 | 100 | Q-337 |
| M3.30 | Warnings and acknowledgements weighed by the risk analysis (Q-338): every deviation's severity from the machine's role, services, reachability and data, each warning saying why here; built on M5.16's per-machine analysis. Built: each weakening warning weighed by the factors on its own path (`risk::Weighed`), required from two, said with its factors; an acknowledgement no longer needed said so | 3 | 100 | Q-338 |
| M3.31 | The codebase held to one written structure (Q-339): an audit of the workspace, crates, modules, files, names and ways of writing and testing against established enterprise Rust practice; the rules written into CONTRIBUTING where none rules, each deviation mended; a guard in CI wherever a rule can be checked; audited (2026-12-10, 33 findings, [code-structure.md](code-structure.md)), the rules written as CONTRIBUTING §5d, 23 slices to mend; slice 1 done (2026-12-10): the lints that were free at `deny`, every suppression an `expect` with its reason, the `test_` names, the public structs of mixed fields, `foo/mod.rs` throughout; slice 2 done (2026-12-10): every dependency versioned once in `[workspace.dependencies]`, one manifest shape, each description its sentence in §5, the duplicate testkit edge and the musl target gone, held by the `deps` stage; slice 3 done (2026-12-10): QMP and the paths of QEMU and OVMF in the product, a crate of their own (`atomos-qemu`) that `atomos test` and the harness both use, the testkit a development dependency only and starting QEMU by its absolute path, held by the `contract` stage's direction table; slice 4 done (2026-12-10): every error says its cause once, a daemon's journal line with each cause under it, a module's main error `Error`, the errors derived with `thiserror` but the template engine's, which waits for the owner, held by the `contract` stage; slice 5 done (2026-12-10): the libraries' string errors listed in `ci/string-errors.tsv`, which only shrinks, and the engine's typed, one enum a module, with the error of its fetch callbacks, held by the `contract` stage; slices 6 and 7 done (2026-12-10): every other library's string errors typed -- atomos-image's, its `squashfs::Compressor` trait's with them, and the smaller crates' -- and the list empty; slice 8 done (2026-12-10): every test's directory a `tempfile::TempDir`, under `CARGO_TARGET_TMPDIR` in an integration test, no drop guard written by hand, `tempfile` a development dependency with its decision record (0052), held by `disallowed-methods` in `clippy.toml`; slice 9 done (2026-12-10): a helper two test files of a crate need in its `tests/common/`, two meanings under one name named apart, held by the `contract` stage; slice 10 done (2026-12-10): one `#[cfg(test)] mod tests` a file, last, imported by name; the name `tests` the test module's alone; every test named as a sentence; one ignore reason for an oracle, oracle tests with their topic, a feature gate once per file or target; a case count a test sets itself in one spelling and with its reason, held by the `contract` stage; slice 11 done (2026-12-10): names -- a variant's word `word()`, a value's text its `Display` and its sentence `said()`; an error bound as `error`, never `e` or `err`; identifiers in British English, no abbreviation the glossary does not list; a configuration block's module named for its key under `coherence/` as under `schema/`, and no two sibling modules apart only by inflection -- held by the `contract` stage; slice 12 done (2026-12-10): parsers -- every parser `read`, pure, returning a typed `Result`, its input `&str` for a format that is text by its own definition and `&[u8]` for the rest (§7 amended); a conversion that fails only by not being one of its kind `FromStr`; the fuzz target `parse_config` renamed `read_config`, held by the `contract` stage; slice 13 done (2026-12-10): format scripts -- every derive in one order, std's traits as std documents them, serde's, any other crate's by name, the error derive last; a scope's imports one run of std, external and workspace crates, the crate's own, and re-exports, a blank line between groups -- mended once by `ci/source-order.py --fix` and held by the `format` stage; slice 14 done (2026-12-10): every file of a crate's `src/` with its `//!`, every item visible beyond its module with its `///`, atomos-jinja's 23 files and 66 items among them, held by the `contract` stage; slice 15 done (2026-12-10): atomos-jinja's names -- its abbreviations and American spellings gone but the filters a template writes, its compiler's parser `read`, its `utils` four modules named for what they hold, its re-exports written as every crate's -- held by the `contract` stage; slice 16 done (2026-12-10): no `#[non_exhaustive]` and no `#[macro_use]` in the workspace, every `unreachable!` saying why, held by the `contract` stage; slices 17-19 done (2026-12-10): no file over 3,000 lines -- config's four test files a module a block, testd's prober a file a kind of check, the sandbox's owners a file a family of system calls, the cli's testing and acceptance helpers apart from the tests -- held by the `contract` stage's `ci/long-files.tsv`, which only shrinks; slices 20-23 done (2026-12-11): one public path an item and no crate's items re-exported by another; data in `data/`, fixtures by topic, no crate reading another's tests; hex through the `hex` crate (0053), the mount table, the build scripts' epoch code and the journal's lines each in a crate of their own (`atomos-mounts`, `atomos-epoch`, `atomos-journal`); a test's timeout one of the testkit's four categories -- each held by the `contract` stage. What the slices left: abbreviations the word guard does not yet list (`args`, `ctx`, `expr` and the like), the fields rule 13 does not count, atomos-jinja's hand-written error (the owner's), and the daemons' main paths (M3.32) | 23 | 100 | Q-339 |
| M3.32 | A daemon's `main` a function of its journal and its environment, so that unit tests reach the paths only the effect stage reaches today (QA, 2026-12-11: the say! lines of dyndns and the keyring, eight-odd uncovered lines a daemon). Done (2026-12-11): dyndns's loop body takes the clock, its keeper and a journal (00583a9e, 170 to 118 uncovered lines); the keyring's hand-over, the runtime vault's place and its tables take their socket, pool test and directory (8bcee79d, 192 to 147). What is left uncovered is the wiring to systemd, the vault's opening and the threads, which the effect stage drives | 1 | 100 | QA finding, 2026-12-11 |

## M4 -- Security

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M4.1 | Supply-chain policy: pins, signatures, trust roots in code, abort on failure | 3 | 30 | round 16 |
| M4.2 | Quarantine for upstream versions, fast lane for security fixes | 1.5 | 0 | round 16 |
| M4.3 | `atomos scan`: Debian CVEs from the tracker, OSV, NVD, KEV, EPSS | 4 | 0 | round 16 |
| M4.4 | Scan: container images, RustSec, firmware | 3 | 0 | round 16 |
| M4.5 | Scan: configuration findings and best practice, acknowledged grey | 2 | 0 | round 16 |
| M4.6 | Risk in context, table, JSON, CycloneDX, VEX, exit codes | 3 | 0 | round 16 |
| M4.7 | Pen test in the scan: attacker prober (ports, TLS, SSH, credentials) | 4 | 20 | round 16 |
| M4.8 | ISO 27001 / IEC 62443 mapping, EU CRA, threat model, reporting process | 3 | 0 | round 16 |
| M4.9 | AppArmor enforcing on every image: Debian's profiles extended, profiles generated from the YAML, graded by role | 5 | 0 | 2026-12-06 |
| M4.10 | Signed provenance per image (SLSA, in-toto) | 2 | 0 | 2026-12-06 |

## M5 -- Cluster core

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M5.1 | k3s module, upstream binary verified, only where containers run | 4 | 0 | 0047 |
| M5.2 | Podman module retired, its tests moved to k3s | 2 | 0 | 0047 |
| M5.3 | Traefik ingress and cert-manager (ACME and the project CA); Caddy retired | 4 | 0 | 0047 |
| M5.3a | Client certificates per site through Traefik, with tests (Q-314) | 1 | 0 | Q-314 |
| M5.4 | Kea DHCP and Unbound DNS; dnsmasq retired | 4 | 0 | 0047 |
| M5.5 | keepalived VIPs: routers and the cluster entry | 2 | 0 | 0047 |
| M5.6 | Bonding; multi-WAN with priorities, failover and failback. Built: bonding (Q-116); `priority` on each of several ways out, ordered and refused at its lines, a default route each at the metric its place derives, a way out whose link is down left aside, routes and openings by every way out, the claims, and `atomos test`'s `uplink` disturbance -- the first's cable pulled, traffic over the next within 30 s and back within a minute (`a_router_goes_out_by_its_next_way_when_the_first_fails_and_by_the_first_again`). Open: a provider whose line stays up and carries nothing (owner), the domain following the way out | 3 | 75 | Q-272 |
| M5.7 | chrony with several sources; PTP-KVM in VMs, where the hypervisor is KVM | 1 | 100 | round 16 |
| M5.8 | Site links following the VIP and the uplinks. Built: the dialling end's link follows it to its next way out and back by WireGuard's roaming, nothing dialled again (`a_link_follows_the_dialling_end_to_its_next_way_out_and_back`). Open: the VIP (M5.5), a dialled end with several ways out (the domain following the way out) | 1.5 | 80 | Q-274 |
| M5.9 | CloudNativePG; the native postgres module reworked | 5 | 0 | 0047 |
| M5.10 | Rook/Ceph, three machines or more | 5 | 0 | 0047 |
| M5.11 | Automatic tiers by machine count, growth migrates data | 4 | 0 | analysis point 2 |
| M5.12 | Replication settings, spread, disruption budgets | 3 | 0 | round 16 |
| M5.13 | NetworkPolicies from the firewall; Multus into atomos networks | 3 | 0 | round 16 |
| M5.14 | Quorum and the witness image | 3 | 0 | round 16 |
| M5.15 | UPS: every NUT model, wiring in the YAML, shutdown order, simulated | 4 | 0 | round 16 |
| M5.16 | Risk score per machine, recommendations. Built: `atomos_config::risk`, a level from reach, traffic and data with each reason, backup and redundancy recommended, shown by `atomos validate`; `atomos failover` and the build report follow with their items | 2 | 100 | round 16 |
| M5.17 | `atomos failover`: single points of failure, real failover tests, JSON; failure of several machines simulated whole -- a cluster, clusters at several sites of one project (Q-335) | 4 | 0 | round 16 |
| M5.18 | Tuning to our environment, measured (pgbench, fio) | 3 | 0 | round 16 |
| M5.19 | Upgrade paths: k3s, Ceph, PostgreSQL majors, Kanidm; tested | 5 | 0 | analysis point 4, V12 |
| M5.20 | Data across versions: vault, journal, pools | 2 | 45 | V12 |
| M5.21 | Network roles (management, cluster, storage, replication, migration, public) over NICs, bonds and VLANs | 3 | 0 | 2026-12-06 |
| M5.22 | Pod network against host network measured (throughput, p99 small writes, migration); the result decides | 1 | 0 | 2026-12-06 |
| M5.23 | Redundancy across sites from recovery objectives: a project declares a recovery time and a recovery point objective (RTO, RPO) where it is meant -- for a service or a class, to be settled -- and atomos derives and recommends from them: replicas spread over sites, backup frequency held to the RPO, failover held to the RTO; `validate` says where a declaration cannot be met by what the project has, and `atomos failover` proves it in VMs | 4 | 0 | owner, voice 2026-12-09 |
| M5.24 | Risk analysis per site, beside M5.16's per machine: a site's single points of failure (its uplinks, power, the machines only it has), what losing the site costs against the declared objectives, recommendations | 2 | 0 | owner, voice 2026-12-09 |
| M5.25 | One time across sites: sites in different time zones build machines each in its own (`sites[].timezone`, built), while everything across sites -- backup schedules, maintenance windows, update waves, log timestamps -- runs on UTC inside and shows local time for display alone; a project of two sites in two zones held to it by test | 1 | 30 | owner, voice 2026-12-09 |
| M5.26 | Performance and power tuned per image (Q-340): what each role runs configured for throughput, latency and power -- the kernel's command line and sysctls, the queueing discipline, the services' own settings and how they work together -- each choice measured and said among the decisions, none weakening security | 3 | 0 | Q-340 |
| M5.27 | Tuned to the hardware at boot (Q-340): the machine's processor and network cards found and set -- power governor and energy preference, idle states, PCIe power management, interrupt coalescing, receive queues and their interrupts spread over the cores, GRO forwarding -- by atomos's own code before services start, each setting read back and claimed; measured on router hardware (the owner's EPYC 3151 with Intel I350 and 82571 ports) for latency, throughput and watts | 4 | 0 | Q-340 |
| M5.28 | Low latency on a router (Q-340): the internet uplink shaped against bufferbloat (CAKE, or fq_codel under a rate) from the speed the network declares, measured under load; an XDP program that drops what the firewall would drop anyway before the stack sees it, where the card supports it -- only ever stricter than the ruleset, never a bypass of it | 3 | 0 | Q-340 |

## M6 -- Identity

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M6.1 | Kanidm built from source in the chroot, pinned | 2 | 0 | 0048 |
| M6.2 | Kanidm servers, two for HA | 2 | 0 | 0048 |
| M6.3 | Clients: unixd, PAM/NSS, offline cache bounded | 2 | 0 | 0048 |
| M6.4 | OIDC for every application; Grafana roles from groups | 2 | 0 | 0048 |

## M7 -- Observability and long operation

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M7.1 | OpenTelemetry Collector on every host, buffering | 2 | 0 | 0047 |
| M7.2 | atomos's own metrics from its programs | 2 | 0 | round 16 |
| M7.3 | Hardware health: SMART/NVMe, EDAC and machine checks, IPMI sensors | 2 | 50 | V5, Q-294 |
| M7.4 | Services failed, crashed, restarted; coredumps | 1 | 0 | round 16 |
| M7.5 | Logs: journal and pod logs, mTLS, clients filtered, retention in YAML | 3 | 0 | round 16 |
| M7.6 | VictoriaMetrics, VictoriaLogs, Grafana with dashboards | 4 | 0 | round 16 |
| M7.7 | Alerts with thresholds derived from the configuration | 2 | 0 | round 16 |
| M7.8 | External targets; none for a kiosk | 1 | 0 | round 16 |
| M7.9 | `atomos logs` | 1 | 0 | round 16 |
| M7.10 | Kanidm security events as metrics | 1 | 0 | round 16 |
| M7.11 | The journal outliving a full pool | 1.5 | 0 | Q-287 |
| M7.12 | Timers' records across boots; pool room, kernel panic | 1 | 70 | V5, Q-293, Q-296 |
| M7.13 | The owner's baseline in every dashboard where the machine has the area, nothing shown twice ([monitoring-baseline.md](monitoring-baseline.md)): BERT reports, power-on policy, BMC log, PPPoE reconnections, DNS cache and DHCP pool use, NTP clients, failed SSH logins, timers' next run, UPS battery age, end of security support, devices behind a port | 2 | 0 | owner, 2026-12-07 |

## M8 -- The installer

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M8.1 | btrfs writer of several disks: raid1 at install | 3 | 0 | Q-290 |
| M8.2 | The binding on the ESP | 1.5 | 0 | Q-291 |
| M8.3 | The live installer, the project's: every installable image of the project in its newest build, and their large artifacts, on a partition beside the live system's ESP; made at any time | 3 | 0 | Q-292, Q-324 |
| M8.4 | TPM vault at install; encryption of pools, and a pool encrypted by default once the vault opens by itself at boot, `encrypted: false` warned as the risk analysis says (Q-337 (f), from M3.29) | 3 | 0 | V4, Q-131 |
| M8.5 | Secure Boot keys (`atomos keys secure-boot`), systemd-boot, enrolment of the operator's own keys; no shim and no MOK (Q-323) | 3.5 | 20 | V4, Q-163, Q-323 |
| M8.6 | The interactive installer (screens), its steps 6 and 7 | 5 | 30 | V4 |
| M8.7 | Pools for large artifacts (VM and container images) | 1.5 | 0 | round 16 |
| M8.8 | Installer refuses below the boot memory | 0.5 | 0 | Q-289 |
| M8.9 | The installer's tests, its check of the image's hardware requirements before it installs included (Q-318) | 1.5 | 0 | Q-318 |
| M8.10 | Every medium carries the db certificate on its ESP beside the UKI -- `.cer`, `.crt` and how to enrol it in the firmware, BitLocker's recovery key named -- boot disks, live and installer sticks, installed machines | 0.5 | 0 | Q-323 |
| M8.11 | One command writes a target of the project onto a medium: partitions, the ESP with the UKI and the certificate, the file systems the configuration mounts; a TUI choosing machine and device where none is given, `--yes` and every argument for no interaction; in Rust with no host tool; `write-image` and `atomos install` become this one way; it writes a target's boot disk, a live image or the live installer, and builds first what is not built or has changed since | 3 | 0 | Q-323, Q-324 |

## M9 -- The management service: building, publishing, updates (Q-319)

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M9.1 | Slots, several versions on disk, automatic rollback (systemd-boot's boot counting), the version command; a version is its build's moment, UTC to the minute, never a number and never in the image's bytes (Q-325) | 4 | 0 | V7, master prompt 19 |
| M9.2 | The management service's role (it replaces the build service, Q-319), set up at install (project, TPM vault and key); updates work without it, straight from the signed images | 3 | 0 | V11, round 16 |
| M9.3 | `atomos publish`: Kanidm login, plan, confirm | 3 | 0 | round 16 |
| M9.4 | The chain: trigger, build, test, scan, sign, publish; daily rescans | 3 | 0 | round 16 |
| M9.5 | Machines pull and verify; waves, canary, maintenance windows, health gates | 5 | 0 | round 16 |
| M9.6 | Transparency log; key revocation and rollover | 2 | 0 | analysis point 5 |
| M9.7 | Local registry for container images | 2 | 0 | analysis point 6 |
| M9.8 | Remote attestation | 3 | 0 | analysis point 7 |
| M9.9 | Firmware updates via fwupd, a canary per model | 2 | 0 | analysis point 9 |
| M9.10 | Restore drills | 2 | 0 | analysis point 8 |
| M9.11 | Automatic rotation of certificates, keys, passwords | 3 | 30 | analysis point 12 |
| M9.12 | PXE: Kea and UEFI HTTP boot | 3 | 0 | V11 |
| M9.13 | Distributed building with a shared cache | 4 | 0 | round 16 |
| M9.14 | The atomos CLI on a machine as a YAML switch | 0.5 | 0 | round 16 |
| M9.15 | CVE watch: the SBOMs checked daily, rebuilt, tested and rolled out by the project's policy | 2 | 0 | 2026-12-06 |

## M10 -- Backup

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M10.1 | Backup host pools, snapshot, PostgreSQL checkpoint | 3 | 100 | V6 steps 1-3 |
| M10.2 | Syntax to the uniform rules: "backup on" and a target | 1 | 0 | Q-297 |
| M10.3 | The atomos target; its confinement; target-side snapshots | 2 | 30 | V6 step 4, Q-298 |
| M10.4 | Pruning by the backing-up machine, shrink alarm | 1.5 | 0 | Q-299 |
| M10.5 | CloudNativePG's continuous backup carried out by restic | 2 | 0 | round 16 |
| M10.6 | Volumes in k3s backed up | 2 | 0 | round 16 |
| M10.7 | `atomos restore`, from the admin or the build service | 1.5 | 50 | Q-300 |

## M11 -- Virtual machines

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M11.1 | KubeVirt in k3s, verified images | 3 | 0 | round 16 |
| M11.2 | atomos guests as machines of the project; user images | 3 | 0 | round 16 |
| M11.3 | VM target optimized to the bone | 2 | 0 | round 16 |
| M11.4 | Live migration in waves; restart elsewhere on failure | 2 | 0 | round 16 |
| M11.5 | atomos guests from the UKI as a containerDisk, data by virtiofs: prototype and measurements | 3 | 0 | 2026-12-06 |

## M12 -- Desktop, printing, Chromium

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M12.1 | Desktop: minimal GNOME, Wayland only, no Xorg; kiosk autologin | 4 | 10 | V8, Q-301 |
| M12.2 | Printing: client and server, IPPS only | 3 | 0 | V9 (behind Traefik instead of Caddy) |
| M12.3 | Chromium module, its JIT measured first | 4 | 0 | V10 |

## M13 -- Modules as WebAssembly components

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M13.1 | WIT interface v1 on atomos-modulekit | 3 | 0 | 0049 |
| M13.2 | wasmtime host, sandboxed, hash-pinned modules from `modules/` | 3 | 0 | 0049 |
| M13.3 | atomos-module-sdk: template, harness, schema and doc generation | 4 | 0 | 0049 |
| M13.4 | Built-in modules on the SDK | 5 | 0 | 0049 |

## M14 -- Documentation

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M14.1 | `atomos docs`: the project's state as JSON; its documentation generated (cover, contents, steps, checklists, records), Typst PDF, the ISO/IEC mapping | 5 | 0 | analysis point 11, 2026-12-06 |
| M14.2 | The brain complete: every module, the SDK, the API, interlinked | 3 | 40 | round 16 |

## M15 -- The build sandbox: emulation, integrity, speed

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M15.1 | Owners kept as data; a build needs no newuidmap (decision 0050) | 6 | 100 | Q-302 |
| M15.2 | The emulation completed: SO_PEERCRED, CLONE_PARENT, O_TMPFILE in a set-group-ID directory, securebits, buffers the program cannot write or read (reads through `process_vm_readv`, Q-304). Each answer is a claim of the networked package test, which the mechanism stage runs | 2 | 100 | 2026-12-06 |
| M15.3 | No ACL in an image (Q-305): answered `EOPNOTSUPP`, each refused attempt logged with package and path, the journal's ACL tested after boot. Left: the boot claim seen to hold in the merge tier | 1 | 90 | Q-305 |
| M15.4 | Provenance check: a build that meets a known residual is invalid, by name | 1 | 100 | 2026-12-06 |
| M15.5 | Security analysis of the sandbox, every residual assessed | 2 | 100 | 2026-12-06 |
| M15.6 | Integrity after every sandbox run: the packages' tar headers, statoverride, ids, no record attribute, the lower layer, two builds one result. Done: every owner defined and no record attribute (the finished image's audit); the layer below fingerprinted before and after each run, its root too; the .deb reader (xz, gz, none; fuzzed); each path a package installed held to its .deb's header, statoverride and diversions, the .deb to its verified SHA-256, measured on 46 of Debian's packages, none unlike; two builds one result, the standing effect test of the office gateway built twice. Left: the sandbox recording what each program asked for (chmod answered, as chown is), a file held to its header or to that, and the check run after every step; taken out of the steps on 2026-12-07, since openssh-client's postinst sets ssh-agent's group and mode itself (owner's question F9, answered: Q-311) | 3 | 80 | 2026-12-06 |
| M15.7 | Build time won back: the answers cost at most 1 % (about 9 % measured) | 3 | 0 | 2026-12-06 |
| M15.8 | Ubuntu, Fedora, Arch and openSUSE Leap tested once in VMs; a release QA stage for them. Done: the release stage `distros` (`ci/distros.sh`), which no tier runs; its first full run 2026-12-07, Ubuntu 24.04 and Fedora 43 passing the sandbox's and the package tests. Left: Arch and openSUSE, their images approved (Q-309) | 2 | 85 | 2026-12-06 |
| M15.9 | A timeout for every step of a build, modules and plugins included: declared by the step, none missing, the abort naming step, module, package and last script. Left: the plugin manifest field, when plugins are built | 3 | 90 | Q-303 |
| M15.10 | The emulation efficient under a flood of calls and links, measured; the mechanism adapted if need be. Done: measurement 0083, an answer from 14.7 to 8.4 microseconds. Left: answering on several threads, once a build that asks from many processes is there to measure it on (0083) | 2 | 80 | Q-303 |
| M15.11 | Every build's upper layer a tmpfs bounded by the kernel, with a bound per step worked out as the timeouts are, a step without one an error (Q-308); Linux 6.6 for a build machine; the RAM and swap the bounds need documented and checked | 2 | 0 | Q-303, Q-308 |
| M15.12 | EROFS against squashfs, measured on real images (size, speed, memory, build time, verity, a writer in Rust): a recommendation (F3) | 3 | 0 | owner 2026-12-06 |
| M15.13 | Every download from one content-addressed cache, verified on every read, `--fresh` included (Q-307); Debian's packages in it under its bound; the uncached path tested on its own; every future source through it; `atomos cache clean` | 1.5 | 0 | owner, 2026-12-07; Q-307 |
| M15.14 | Who a process was at `connect`, `listen` and `socketpair`, answered for `SO_PEERCRED`, `SO_PEERGROUPS` and `SCM_CREDENTIALS` (Q-306); cost at connection setup only, measured; a switch of ids after connecting tested | 2 | 0 | Q-306 |
| M15.15 | The package audit from the verified .debs of the step's plan, dependencies included (Q-310): file lists cached per version, dpkg's database held to the plan, every dpkg special case handled and tested, breakers both ways over every package of the example images, the report listing every deviation, statoverride and diversion | 3 | 0 | Q-310, Q-311 |
| M15.16 | Integrity checks while building, each with a breaker and a measured cost: package files' contents against their .debs, a step changing only what it declared, setuid only from packages or the configuration, links that resolve, ELF dependencies found, each service's account, caches in step with the contents, no build leftovers, every file a package's or a step's | 4 | 0 | Q-317 |
| M15.17 | Dearer integrity checks measured first: the programs' own checks of their configurations at build time, `systemd-analyze verify` over the enabled units | 1.5 | 0 | Q-317 |
| M15.18 | The build engine as good as it can be (Q-317): order, parallelism and caching optimal; cold and warm build time, cache hit rate and utilisation measured, reported and held by CI | 6 | 0 | Q-317 |

## M17 -- Fleet (Q-319)

Mostly feedback and control: what runs where, at which state, healthy or
deviating. Everything an established fleet tool does as standard, atomos does
too; its own strengths -- the immutable image, reproducibility, the planned
state held to the actual one, documentation -- shown plainly.

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M17.1 | The market compared (Mender, balena, Fleet/osquery, Foreman, Landscape, Intune, Jamf, Rancher Fleet): every standard feature listed, each planned here | 1 | 0 | Q-319 |
| M17.2 | `atomos-node` on every device: outbound only, no open port, enrolment with the device's certificate, long-poll with jitter | 3 | 0 | Q-319 |
| M17.3 | Inventory from the kernel (DMI/SMBIOS, PCI, USB, disks, batteries, network, TPM, firmware through fwupd); changes alone reported; the hardware history | 3 | 0 | Q-319 |
| M17.4 | The management service's fleet core: devices, groups and targets from the project and by filter, versions, PostgreSQL, roles, an append-only audit | 4 | 0 | Q-319 |
| M17.5 | Runtime state: the writable layer, data made while running -- what is worth managing settled, and managed | 2 | 0 | Q-319 |
| M17.6 | Deviation from the planned state: the version, the writable layer, the claims run on the device in operation | 2 | 0 | Q-319 |
| M17.7 | Remote actions: restart, rollback, logs, claims, retire with the certificate revoked and the disks crypto-erased | 2 | 0 | Q-319 |
| M17.8 | Lifecycle from enrolment to retirement; servers' cluster management: k3s nodes drained and cordoned, etcd quorum kept, KubeVirt machines moved | 3 | 0 | Q-319 |
| M17.9 | Grafana: dashboards from PostgreSQL and VictoriaMetrics beside the cluster's data; panel actions reaching the service as the real person (Kanidm/OIDC) | 3 | 0 | Q-319 |
| M17.10 | Reports from the devices' reports: audit, CRA, vulnerabilities per device; regular, and at every change and migration | 2 | 0 | Q-319 |
| M17.11 | `atomos doc`'s actual state from the service, the planned state from the project, hand-kept facts in a versioned file per device | 2 | 0 | Q-319 |
| M17.12 | Scale and tenancy: tens of thousands of devices, several projects; the docs say from which size the service is recommended | 2 | 0 | Q-319 |
| M17.13 | Hardware going faulty over time recognised across the fleet, servers and staff laptops alike: SMART/NVMe wear and errors, corrected memory errors, machine checks, batteries -- the trend per device from M7.3's readings, a device flagged before it fails; tested by simulated degradation (Q-335) | 2 | 0 | Q-335 |

## M16 -- Migration, status, a project that runs itself

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M16.1 | Migration rules: small, conditional, ordered and checked for conflicts; one framework for modules, atomos and plugins | 5 | 0 | 2026-12-06 |
| M16.2 | A project's migration composed from the rules; a ledger per machine; every step since 1.0 chained | 4 | 0 | 2026-12-06 |
| M16.3 | Every update rehearsed in the simulated project first, failures injected | 4 | 0 | 2026-12-06 |
| M16.4 | Release QA: generated configurations in covering arrays, each upgraded from the last release | 4 | 0 | 2026-12-06 |
| M16.5 | Hardware changes: the deploy held, the change reported, the assignment made remotely in the TUI | 3 | 0 | 2026-12-06 |
| M16.6 | A project's status through the build service: publish, version per machine, what is held and why | 2 | 0 | 2026-12-06 |

## Dropped or changed

| Was | Now | Why |
| --- | --- | --- |
| M15.3 ACLs kept as data and written into the image | No ACL in an image, answered `EOPNOTSUPP` (Q-305) | Squashfs, the image's filesystem, has no place for an ACL |
| W8 apps: network, pnpm, sockets; Go and C toolchains (R14) | dropped | Apps are dropped; workloads are images in k3s (round 16) |
| Q-276 `atomos-journal` for Caddy | dropped | Caddy is removed (0047) |
| Podman, dnsmasq, Caddy modules | replaced (M5) | One tool per job in a cluster (0047) |
| SPDX SBOM | replaced (M2.6) | CycloneDX only (0046) |
| Debian's shim with a MOK where the firmware takes no key (Q-137) | dropped | The operator's own keys alone; the certificate on every medium for the firmware to enrol (Q-323) |
| Container images baked into the image | changed (M8.7) | Large data lives on a pool, never in the UKI |
| Wake-on-LAN | not taken | Unreliable (analysis point 10) |
| Remote multi-project building | not taken | The owner's call (2026-12-05) |
| M15.19 the step cache bounded as the downloads are (QA, 2026-12-10) | already true; `atomos cache clean` stays M15.13's | Every build opens its cache with `Cache::within`: the steps, the blobs and Debian's packages share one ceiling, least recently used going first, fifty gibibytes or `--cache-size` / `ATOMOS_CACHE_SIZE` (Q-213, fb5fad6c, 2026-10-30). The prober's 15 GB in a day were under that ceiling, not past a missing one |
| `atomos render` | dropped | Nothing to render without Jinja |
