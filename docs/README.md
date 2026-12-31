# atomos documentation

This is the entry point. The documentation is meant to be walked, not searched:
every page links onward, and anything reachable from here is part of the
product (CONTRIBUTING.md §8).

## Start here

- [What atomos is](planning/master-prompt.md) — the master prompt: the seven
  principles, the target system, and the decision register.
- [CONTRIBUTING.md](../CONTRIBUTING.md) — the binding contract, and the check
  behind each paragraph.
- [The development machine](development-machine.md) — a contributor's first
  day on one computer: what it needs, the setup, a change's
  workflow from an edit to stage 2, and how long each step takes, as
  measured.
- [Open questions](QUESTIONS.md) — what is unresolved right now, each with the
  context needed to pick it up, and a note on why it was left rather than
  guessed at.

## Sections

| Section | What lives there |
| --- | --- |
| [requirements.md](requirements.md) | What a machine needs to run atomos: the one machine type -- an x86-64 PC with UEFI, Secure Boot under the project's keys, TPM 2.0 and every boot disk at least 20 GB. |
| [cli/](cli/standard.md) | [The command-line standard](cli/standard.md) (Q-422, Q-501, decision 0409): every rule every atomos program's command line follows -- Part A for every program, Part B for its family (command suites, utilities on files, status tools, compatible programs), Part C for `atomos`: grammar, verbs, operands, common options, output, exit statuses, signals, confirmation, help -- each with its identifier, its scope and its check; [`atomos`'s whole surface](cli/surface.txt), written from the grammar; and [the parity table](cli/parity.md), every app function's command or why none. What each command does is its help, from which [the manual's command reference](../manual/src/reference/commands.md) is made. |
| [releases.md](releases.md) | What a release of atomos holds, the hybrid release key and its fingerprints, how to check a release before using it, and what is checked before one is published. |
| [upkeep/](upkeep/README.md) | The maintainers' part ([decision 0412](decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)): everything atomos keeps up as a part of seven kinds, and one runbook per kind with the same eleven sections -- [sources](upkeep/sources.md) with the Rust toolchain's procedure and the security path, [interfaces](upkeep/interfaces.md), [credentials](upkeep/credentials.md) with the release key's loss and theft, [departures](upkeep/departures.md), [releases](upkeep/releases.md), [platforms](upkeep/platforms.md) and [services](upkeep/services.md): what is done, when, and what to mind. |
| [building.md](building.md) | Building atomos from source on Debian 13: the toolchain `rust-toolchain.toml` pins, the host's setup, the programs, the checks, and the Debian package made and checked as a release's is. |
| [downloads.md](downloads.md) | Everything atomos fetches over the network: what, from where, how it is checked and where it is kept. |
| [dependencies.md](dependencies.md) | The dependency tables (roadmap M3.101): every crate atomos depends on directly, in two tables -- linked by a member, and for development alone -- each with its version, its licence, its users and what it brings into the lock's graph, counted from the locks and Cargo's metadata, beside its judgement: what it does, why this one, the alternative, the cost to drop it, its health, its pain and what to do. Generated from `ci/dependencies.tsv` (§4). |
| [settings.md](settings.md) | The settings file: which machine an image is running on — the name, the wiring, the disks — written when it is installed and kept across every update. |
| [test-kinds.md](test-kinds.md) | Which kinds of test each crate has -- unit, integration, property, fuzz -- and why none of a kind where it has none; the lint stage holds it to the tree. |
| [specification/](specification/README.md) | The specification of requirements, a page per area (decision 0259): each requirement once, with its stable `REQ-` identifier, its source, its level and the techniques that verify it; the index's table of areas links every page, the [inventory of sources](specification/sources.md) maps each decision, question and rule to the requirements it yields, and the table of levels gives every crate and module its level by path. |
| [escapes.md](escapes.md) | The escape ledger: every defect found at a later place than the kind of test that should have found it, its root cause, its level, where it was seen and what mended it, why no gate caught it, the gate added and its regression's red; the test environments' known differences; escapes by month and class ([CONTRIBUTING §7a](../CONTRIBUTING.md#7a-the-test-strategy)). |
| [threat-model.md](threat-model.md) | The threat model: atomos's security context -- what it is, its assets, what it assumes of its place -- and every trust boundary of the product, each threat with the decision, requirement, claim, rule or test that answers it or the row that carries it, the external parts it rests on, and the index of the records' own threat models ([CONTRIBUTING §7a](../CONTRIBUTING.md#7a-the-test-strategy), rule 13). |
| [schema/](schema/README.md) | The configuration schema: the blocks, the rules behind them, and the shape it is growing towards. |
| [api/](api/standard.md) | The atomos API Standard (Q-355): every rule an API of atomos follows -- resources, names, values, errors, concurrency, idempotency, paging, operations, events, load, compatibility, security -- each with its source and its check, and the conflicts between Microsoft's, Google's and Zalando's guidelines resolved. |
| [database/](database/design.md) | The atomos database standards (Q-581) for every PostgreSQL schema a service of atomos keeps: the [Design Standard](database/design.md) -- model, keys, types, constraints, indexes, retention and partitions, vacuum, history, personal and secret data, changes without downtime, with Identity's tables worked through -- the [Access Standard](database/access.md) -- roles, the node's pooler, certificates, outside systems and people, timeouts, serializable transactions and retries, statements, errors, migrations, failover, tests, observability -- the per-service [design review](database/review.md), and [atomos-db](database/atomos-db.md), what every service shares of its database: its migrations' phases around a roll, a database's preparation and every SQLSTATE's answer; every rule with its source and check. |
| [decisions/](decisions/) | One document per decision: what was chosen, why, and what the alternative was. Every direct dependency needs one (§4); so does every decision taken where the master prompt was silent. |
| [measurements/](measurements/) | Numbers that were measured rather than assumed, reproducible by a third party (§13). The decisions built on them live next door. |
| [modules/](modules/) | One page per module: fields, prerequisites, declared ports, tests, pitfalls, a complete example. A module without a page breaks the build (§8). |
| [rights/](rights/README.md) | What every program may do, generated from its manifest as its unit is (decision 0411): each grant with its reason and what its walls keep it from -- the listing the build lays beside each unit, at `/usr/share/doc/atomos/rights/<program>.md`; each module page links its own. Never written by hand. |
| [build/](build/plan.md) | How a build is worked out before it is run: [the plan and its cache keys](build/plan.md), [what a module is](build/modules.md), [how the state a module keeps moves between generations](build/migrations.md) and [how a rollout is simulated against every fault](build/migration-simulation.md), [where the root comes from](build/packages.md#5-the-root-and-the-order-dpkg-installs-in), [images from a registry](build/registry.md), [what is kept between builds](build/cache.md), [how the base line's recipes build their projects' own releases](build/recipes.md), [the guest in which the SELinux project's own compiler answers for atomos's](build/selinux-oracle.md), [the base every image's SELinux policy begins with](build/selinux-base.md), [the toolchain they are built with](build/toolchain.md), [how Debian's packages are checked, chosen, fetched and kept](build/packages.md), [where somebody else's program may run](build/sandbox.md) and [what that protects](build/sandbox-security.md), [the caches an image carries, made last](build/image-caches.md), [where atomos's own image programs are built](build/programs.md), [the sysroot they link against](build/sysroot.md), [the record a build leaves](build/manifest.md), [what a change of the project changes in each image before anything is built](build/diff.md), [what the bill of materials is scanned against](build/scan.md), [how an upstream release becomes a signed patch version](build/upstream-sources.md), [the accounts Debian makes](build/accounts.md), which the check step knows without the build machine, [what the programs atomos's images install take when they run](build/program-behaviour.md), measured for the conflict detection, and [what every image has without a line saying so](build/what-every-image-has.md) (§6a). |
| [boot/](boot/atomos-init.md) | What happens between the firmware and the first service: PID 1, the overlay, and what it does when it cannot continue; and [what atomos keeps in the TPM](boot/tpm.md), under which policy, and the one service that uses it. |
| [output/](output/uki.md) | The encoders that turn a finished root filesystem into something a machine boots: [the squashfs image](output/squashfs.md), [the initramfs](output/initramfs.md), [the UKI](output/uki.md), [the FAT filesystem firmware reads](output/fat.md), [the partition table a disk begins and ends with](output/gpt.md), [the qcow2 disk a test starts a machine from](output/qcow2.md), and [every disk the installer lays out, a virtual machine's as the one raw image every hypervisor takes](output/disks.md). |
| [planning/](planning/master-prompt.md) | The [master prompt](planning/master-prompt.md), the specification atomos was begun from -- binding where nothing later decided otherwise: where a [decision](decisions/), a settled question in [QUESTIONS](QUESTIONS.md) or the roadmap's table of what was dropped or changed says otherwise, that holds, and supersedes it in part -- with its [follow-up on the network, the firewall, the vault and testability](planning/follow-up-network-security.md), the [roadmap to 1.0](planning/roadmap.md) with [round 16](planning/round-16.md)'s decisions, and the designs, each written before what it describes was built: of what is not built yet, [the installer](planning/the-installer.md), [the long run](planning/the-long-run.md), [backup](planning/backup.md) and [the release document](planning/the-release-document.md), with [every roadmap row's place in it](planning/the-release-document-placement.md); of what is, [health and long operation](planning/health.md), [the network phase](planning/the-network-phase.md), [the VM target](planning/the-vm-target.md), [the first boot](planning/the-first-boot.md), [the vault at boot](planning/the-vault-at-boot.md), [the prober](planning/the-prober.md) and [`atomos test`](planning/atomos-test.md); as history, [the live image](planning/the-live-image.md), which no image is any longer ([decision 0063](decisions/0063-one-machine-type.md)); the [performance log](planning/performance.md) the standing job keeps; and the [audit of 2026-10-04](planning/audit-2026-10-04.md), kept until each of its items is done. |

## The shape of the system

atomos turns a short YAML file into a signed Unified Kernel Image (`.efi`) --
the kernel, a small initramfs, the command line and the OS metadata -- and the
system it starts: the root filesystem, a zstd-compressed squashfs, with its
dm-verity hash tree and parity. The installer, atomos Setup, which every image
carries, lays them onto the machine's boot disks: the UKI on the ESP, which
systemd-boot starts, and the system into one of two slots, read through
dm-verity against the root hash on the UKI's signed command line, so that
Secure Boot covers every block of it
([decision 0061](decisions/0061-the-system-on-partitions-of-its-own.md)). There
is no GRUB and no package management on the running system; an update writes
the next version into the other slot.

The running system is that read-only image with a writable layer in memory
over it, so it is stateless and the image is replaceable. Persistent data
lives on ZFS pools described in the YAML, which atomos Setup creates on the
machine's disks ([decision 0054](decisions/0054-zfs-the-one-filesystem.md)).

Everything above is elaborated in [decision
0061](decisions/0061-the-system-on-partitions-of-its-own.md) and the decisions
that amend the master prompt, which describes the system atomos was begun as;
this page exists so that nobody has to start there to find out where to
look.
