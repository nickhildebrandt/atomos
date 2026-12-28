# The manifest

A build writes a record of itself beside the files it wrote, named like them:
`gw.manifest.json` beside `gw.efi` and `gw.img` — and, made from that record,
its **bill of materials**, `gw.cdx.json`. Two builds named differently in one
directory are two of each.

§13 is why it exists. The same configuration a week later is a different image —
packages come from Debian's archive, on Debian's schedule, and an update of
Debian is a new input. An image has to be **explainable**, and this is what
explains it.

It is the lock list of the one build as well (Q-328) -- the project's
[lock list](packages.md#the-projects-lock-list), `atomos.project.lock`, is
every machine's, and what a build takes by default: every input the build took --
the atomos by its commit and the compiler it was built with, the
variables as they were filled, every step by its key, the
archive's state with each release file and index it is
made of, every package by version and SHA-256. `atomos build --from-record`
reads it back and builds from exactly those inputs, the archive's state as a
lock list's is taken -- from the build machine's mirrors where it is still in
it, else from snapshot.debian.org as it was -- and refuses where one cannot be
had as recorded ([built from a record](../../manual/src/concepts/building-from-a-record.md)). Reproducibility is that
the same inputs give the same result: never today's build against tomorrow's.

## What it says

No version is among it: a record is read by whatever reads it as it is, and
from 1.0 on atomos keeps every field it once wrote meaning what it meant
([§13a](../../CONTRIBUTING.md#13a-our-files-carry-no-version)).

| Field | |
| --- | --- |
| `atomos` | The version that built it |
| `commit` | The commit that atomos was built from, as `atomos --version` says it -- `-dirty` after it where its tree could not be shown to be that commit -- or `null` where it did not know it ([decision 0068](../decisions/0068-every-program-names-its-commit.md)). The bill of materials names it as the property `atomos:commit` of the `atomos` tool, and `--from-record` refuses a record of another commit, and one whose `commit` is `null` or absent, as it does a build by an atomos that does not know its own: a commit that is not known cannot be had again. One with `-dirty` after it is taken where the building atomos says the same, with the warning [`record-of-a-dirty-build`](../warnings/record-of-a-dirty-build.md). The commit is the source state the record names: the project's own source is held by every step's key |
| `toolchain` | The compiler that atomos was built with, its `release` and the compiler's own `commit`, as `rustc -vV` says them and the release's build states them (`ATOMOS_TOOLCHAIN`, `ci/release-flags.sh`); `null` where none was stated, which holds the atomos to its commit, whose `rust-toolchain.toml` names the release. `--from-record` refuses a record whose compiler is not the building atomos's, naming both (Q-328) |
| `configuration` | The configuration's `name` |
| `built` | When the build finished, RFC 3339 in UTC |
| `version` | The image's version: the moment of its locked inputs -- the newest date among the release files of the archive's state its lock holds -- UTC to the minute, `20261209t0130z`, in digits and small letters alone (REQ-BOOT-207; [Q-325](../QUESTIONS.md), amended 2026-12-23), so the same for every build of the same lock; the one a test asks for (`ATOMOS_BUILD_VERSION`) where it asks one, and a build whose inputs have no moment and that asks none is refused. The build writes it into the image's `/usr/lib/os-release` as `IMAGE_VERSION`, and so into the UKI's signed `.osrel`, where a machine reads the version it runs ([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)); its UKI on the ESP and an update carry it as their name ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)). This record is signed by nobody, and proves nothing. Two builds of the same inputs say the same version and differ in `built`, `durations` and each step's `cost` alone -- and, where the one found in its cache or in the record before it what the other did not, in how each step came about: `from_cache`, `ran_because` and how each recipe was `made` ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)) |
| `declaration` | What the image declares of whom its machine trusts and how it brakes -- a line `administrator <name> <made> <expires> <key>` for each administrator in order, `recovery <key>` where the project has a recovery key, and `brake <class> ...` for every class of the velocity brake -- whose SHA-256 the build wrote into the image's `os-release` as `ATOMOS_DECLARATION_SHA256`, so into the UKI's signed `.osrel`; empty for a machine that takes no updates. `atomos publish` declares each version by its own record's lines, held to that digest, whatever the project declares by then, so that a key renewed since never strands a machine behind a barrier ([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md), amended 2026-12-24) |
| `image` | The UKI's size and SHA-256: the file a machine starts -- the system it starts is in a slot beside it, not in the UKI; and `root_hash`, the root hash of the system image's hash tree its command line carries, which a slot's image is held to ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)) |
| `outputs` | Every file the build wrote, each by its `format`: the UKI, `uki`; the system for a slot, `root` and `root-verity` -- the files `<name>.root.raw` and `<name>.root-verity.raw`, which the summary calls `system` and `verity` ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)); the boot loader that starts it, `loader`, the file `<name>.loader.efi` -- each with its size and the SHA-256 `sha256sum` gives it, never empty. What says that this record is about those files. A disk is no file of a build's: the installer lays it out from them, and its hash is in no record ([the disks](../output/disks.md)) |
| `containers` | Only where the build packed container images of atomos's own services (roadmap M15.27): the release's `base` layer they are packed on, by its digest, and each image in the layout's order -- its `name`, its `manifest`'s digest, which names the image, its `configuration`'s and its `layers`' digests, the base's first, the `program` it was packed from, as `laid` names a program, and its `bill`, the SHA-256 of its own bill of materials. The layout itself is the file `<name>.containers.tar` the `outputs` name `containers`. A build from this record refuses an image whose digest is not the one named here, and one it does not name |
| `release` | The Debian release the image says it is, `trixie`: no image starts from a base image (Q-375), so there is no digest of one |
| `archive` | What the archive packages came from was asked, whether this build got an answer, the state it was in, and — when the answer was an earlier one — when that was ([Q-079](../QUESTIONS.md)); and `epoch`, the moment the build stamped for now, in seconds since the epoch: the date of the signed release file of the release's own suite -- trixie's own `InRelease`, the one Debian release atomos builds on, which Debian signs again only when what it names changes, where the security and updates suites are signed again to stay valid whether anything changed or not -- which the state holds and every program a step runs is given as `SOURCE_DATE_EPOCH`, so that what a package's scripts date -- the day `/etc/shadow` says an account was made, say -- is the same on any day the same state is built ([Q-277](../QUESTIONS.md)). `releases`: each release file the state is made of, as the build verified it -- or, where it installs the state its lock list or record names, as that names it, so that a suite Debian signed again between two builds of one state, naming every index as before, makes no second record -- its `path` below the root of Debian's archives, the same whichever mirror served it, its own `date` in seconds since the epoch, and each index the build reads of it by its `path`, with the `sha256` and `size` the file names, both `null` where it names none; and, for a build from a record or of a lock list whose state the archive has moved on from, `snapshot`: the import of snapshot.debian.org it was taken from. The state is the SHA-256 of what they say, so a record whose release files do not make its state is one somebody changed. `null` for a build that installs nothing |
| `variables` | Every variable the build filled to read the machine and what it is told of the others, of every file of the project -- its own, the machine's, the other machines' -- each with every key always there, `null` where it names nothing: the `file` that declares it, as the project names it, from the project's directory (`atomos.project.yaml`, `gw.atomos.yaml`); its `name`; where its value came from, `from` -- a literal, the file and its path, or the command with its arguments; for a literal and a command, the `value`, exactly, in JSON's kind of it: a string, a number (a whole one where the value is whole, a decimal where it is one), `true` or `false`, an array or an object; and for a file, `sha256`, the SHA-256 of the file read, its `value` `null`. An input like a package version, and the one way to tell later what a command answered on the day ([§15.7](../../CONTRIBUTING.md)): `--from-record` takes a command's value from here, running no command, and reads a file again, held to its SHA-256 (Q-328). A file is the project's source -- a key, as like as not -- and the record is handed over with the image, copied into every version published and signed by nobody, so what a file holds is never in it; a literal's and a command's value is, whole, and one with a private key's form -- PEM's or OpenSSH's `-----BEGIN ... PRIVATE KEY-----`, or OpenPGP's `-----BEGIN PGP PRIVATE KEY BLOCK-----` -- is refused by every build, naming the vault: a secret belongs there, referred to by `vault:`. No line a build logs or says holds a variable's value (REQ-BUILD-717) |
| `steps` | Every step of the plan in order: the module, what it did, its whole key, whether its result came from the cache, `from_cache`, and, where it ran, `ran_because`, the reason the build said it ran as it ended ([Why steps ran](../../manual/src/concepts/how-a-configuration-is-checked.md#why-steps-ran), Q-312; REQ-ENGINE-12): its kind -- `unasked` (`--fresh`), `after_packages`, `archive_unknown`, `absent` (the cache held no result, and no record of the build before said more), `first_build`, `archive_moved`, `step_changed`, `let_go` -- or, where the kind names more, an object of it, `{"atomos_changed": {"was": "<version>"}}`, `{"built_on_changed": {"step": "<the first step that changed>"}}`; a step from the cache has none, and a record with a step whose `from_cache` disagrees with its `ran_because` or its `recipes` is no build's and is not read. Where it ran and asked the build facility for recipes, `recipes`: each recipe, and each environment a recipe builds in (`the Debian environment (required, <n> packages)`, kept in the store as a recipe's result is), in the order it asked: `what` it makes, its `key` and how it was `made` -- `"served"` from the store, or `{"built": "<why>"}`, the store holding nothing under its key (`absent`), what it held there not reading (`unreadable`), the store not asked (`unasked`, `--fresh`) or no store to keep it in (`unkept`) (REQ-ENGINE-13); left out where it asked for none. So what a change built again, and why, is read from the records of the builds kept, a count beside the times in `durations`. And, where it ran, its `cost` (roadmap M15.107): `processor_microseconds`, what its programs spent of the processor, in user mode and in the kernel, as the kernel hands it to the sandbox when it reaps each run's first process (`wait4(2)`: that process's and every descendant's it waited for), wherever the build runs; and `memory_peak_bytes`, the most memory charged at once to a control group of the step's own that the sandbox moves each of its programs into before it starts, the page cache they read and wrote through included -- an upper bound of what they needed. A step from the cache has no `cost`: it runs no program. Either figure is left out where the build could not measure it -- the memory it makes groups only in a group of its own that the service manager delegated to it (`systemd-run --user --scope -p Delegate=yes`), never beneath one it did not, and the summary says why not where it does not ([how a build measures its steps](../../crates/atomos-engine/src/accounting.rs)). What a step does in the build's own process -- a module's code, a layer kept or restored -- is on the clock alone. A step's time is not here but in `durations`, under its key. How a step ran says nothing of what went into it: with `built`, the cost is what two records of the same inputs may say differently |
| `tree_bytes` | What the image's tree held in its files' contents once every step had run and the tree was ready to be packed, in bytes: what a run that builds the project's machines at once counts the machine's tree as holding in memory, from its first action to the end of its packing, the next time it is built ([how the machines of a project are built at once](plan.md#the-machines-of-a-project-at-once), roadmap M15.79). Left out of a record written before it was kept, whose next build counts the rooms its steps declare instead |
| `epochs` | The cache epochs its steps were kept under ([the cache](cache.md); [decision 0159](../decisions/0159-the-dependency-model-s-engine.md), amended 2026-12-30): first `STEPS`, the epoch of the code that runs a step, which the place of every step's result in the cache holds, then the epoch of each module a step of the plan is of, in the plan's order -- each by `of`, its `epoch`, a SHA-256, and its `parts`, each a `part` by its name -- `version`, `code`, `crate <package>`, `manifest`, `toolchain`, `lock`, `features` -- with its `digest`, of which the epoch is made. What a later build tells a step that ran because an epoch moved by: its summary names the epoch and the first of its parts that moved (REQ-ENGINE-11). A record without it is one of an earlier atomos, which a build reads as no record before (decision 0082) |
| `durations` | How long each step of the build took, in its route's order: every line its route said before the record's own -- reading the configuration, the fetches, each step of the plan, the packing, the boot image -- each by its `step`, its name as it was given (a terminal is shown it escaped) -- the command's own steps name the place on the build machine they act on, the cache, the key material, the lock list, as their lines do: the record is the operator's, kept beside the image and in the machine's keys directory, and no machine is sent it; for a step of the plan, its `key`, the whole key its row in `steps` carries, which joins the two -- never their names -- ([REQ-BUILD-17](../specification/build.md)); its `phase` and, for a step of the plan, its `module`, as [its timeline](../../manual/src/concepts/how-atomos-speaks.md#the-timeline) names them; its `outcome`, `ran` or `cached`; and `microseconds`, the time its line said, measured once: from its beginning to its end, for a step of the plan to its result kept where it ran and to its result restored where it came from the cache -- what it costs to compute and what it costs to restore, by the key; and for each of the engine's stages, what it `spent` besides, as its watchdog read it from the kernel as the stage began and ended ([decision 0051](../decisions/0051-every-step-has-a-time-limit.md), amended 2026-12-27): `user_microseconds` and `system_microseconds`, the processor time of the build's process, `programs_microseconds`, that of the programs it ran meanwhile -- a sandbox's, a step's maintainer scripts -- reaped or still running, `queued_microseconds`, its threads' waits for a processor added over them, for a stage held to the processor time of the thread that runs it `thread_microseconds` and `thread_queued_microseconds`, that thread's time on a processor and its wait for one, and `stalled_on_processors_microseconds`, `stalled_on_disks_microseconds` and `stalled_on_memory_microseconds`, how long at least one task of the build's control group waited for each (the kernel's pressure stall information) -- a figure the kernel did not say is left out. **The one time on the clock the record keeps**: one clock, one measurement, which the steps' bound in the build's summary is summed from (REQ-BUILD-19); no other field carries a time. So that a step grown slower is seen by name in any two records, without a timeline asked for, and a stage stretched by a full host is told from one that computed more. How the build ran, never what went into it: with `built`, what two builds of the same inputs say differently ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)) |
| `packages` | Every package whose files `dpkg`'s status says are on the disk -- in any state but `not-installed` and `config-files`, which leave at most a package's configuration behind; a package unpacked, half-configured or waiting for its triggers is in the image as much as one installed -- by name, with its version and architecture, the SHA-256 of its `.deb` and its `path` below the root of Debian's archives — as the archive's signed index names them, with no host: the mirror it was fetched from is the build machine's ([decision 0357](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)) ([decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)). A package atomos built itself, which no archive has -- `atomos-openzfs` -- is named by the SHA-256 of the `.deb` dpkg installed, `path` `null`, and `built_from`: the address of the source it was built from, which its module pins by its digest (Q-084); `built_from` is left out of every other package. A package neither names has no checksum and no address, and the build says which. `source`, the source package it was built from, by its `name` and `version`, as dpkg's status names it in its `Source` field (Debian Policy 5.6.1) -- the package itself where it names none -- `built_using`, each source whose code it carries built in, as its `Built-Using` names them (the signed kernel carries `linux`), and `static_built_using`, each it linked statically, as its `Static-Built-Using` names them (a Go program carries Go's standard library): what [the scan](scan.md) matches. Absent in a record written before them ([decision 0075](../decisions/0075-the-vulnerability-scan.md)) |
| `systemd_and_udev` | Every file and link a package laid in systemd's and udev's directories -- `/etc/systemd`, `/etc/udev`, `/usr/lib/systemd` (its programs, units and generators among it) and `/usr/lib/udev` -- as the packages were installed, as `path` and `package`: each path the package's list of its files names (`/var/lib/dpkg/info/<package>.list`) in the root's one spelling (`/lib/systemd/x` is `/usr/lib/systemd/x`, through the [root's links](toolchain.md#the-roots-links)), where the image holds a file or a link, not what dpkg's filters left out of the package; in the order of paths, then packages. What the package tooling laid there is among it, as `packages` names every package installed and `tooling` says what the finished image does without. What of systemd and udev an image is built with, so that a change of them is seen before a release carries it ([D-20261228-0305-2](../planning/decided.md)): the example machines' are held, built by the oracles' lock list, to a golden each (`crates/atomos-modules/tests/example_units.rs`, `tests/golden/systemd-and-udev/`). Empty for an image with no dpkg database |
| `tooling` | The package tooling the finished image does without ([the package tooling taken out](packages.md#6-the-package-tooling-taken-out), [decision 0064](../decisions/0064-the-package-free-image.md)): `removed`, the packages taken out by name -- `packages` still names each, as what dpkg installed and the lock list a build from the record lays -- and `kept`, each package of the tooling that stayed, as its `package` and `because`, what kept it: a package's hard dependency on it (`git depends on perl`), or a step that asked for it by name. What a package of the image needs is a part of the image, and the build says nothing of it; this is where it is traced. Both lists empty where the image had no tooling |
| `laid` | What atomos laid into the image itself, beside every package (roadmap M4.102): each with its `name`, its `kind` -- `program`, a program of the workspace's, named as its crate and its file are; `object`, a program a step compiled from atomos's own source, the XDP ingress program's, named as the kernel names it (`atomos_ingress`); `tree`, every file of `atomos-manual` or of `atomos-desktop`, the Desktop's entries, icons, catalogues and settings schemas -- its `part`, `initramfs` for `atomos-init` and `null` for the system, and its `files`, each by its `path` and the `sha256` of the bytes the finished tree holds there, read once every step has run (`atomos-init`'s, the program the initramfs is made with) -- and a program's `crates`, each by its `name`, `version`, `sha256` and `scope`, as the list handed beside it names them, absent where none was. In name order. What a module writes -- units, configuration -- is not here: it is the module's, in the step's result |
| `taken` | What the image took of the base line above its base (roadmap M24.21; [What an image takes of the line](recipes.md#what-an-image-takes-of-the-line)): each recipe whose runtime part met a step's need the base did not, by its `recipe` name and `version`, with its `files`, each by its `path`, the `sha256` of the bytes the finished tree holds there and the `output` of the recipe that declared it -- itself, or the directory installed whole it is below -- and its `links`, each by its `path`, its `target` and its `output`, left out where it has none. In the order of the recipes' names. Absent where the image took nothing, as every image laid from Debian's packages whose steps need only what those packages meet |
| `fonts` | The project's own fonts the image carries (the owner, 2026-12-27, D-20261227-1526-29; the field `fonts` of a [desktop](../modules/desktop.md) or a [kiosk](../modules/kiosk.md)), in the order the configuration names them: each its `path` in the image, its `file` as the configuration names it, the `sha256` of the bytes the finished tree holds there, the `licence` the project names, an SPDX licence expression, its `embedding` right as the project names it and every face states it, and its `faces`, each by its `family` and `style` and whether a document may embed it only whole (`whole_only`) or only its bitmaps (`bitmaps_only`), as the one reader of fonts reads them again from the finished tree. A font the tree does not hold, or holds as another font than its entry names, fails the build. Empty where the image carries none |
| `accounts` | The names of every account and group the image defines: `passwd`, each account its `/etc/passwd` defines, and `group`, each group its `/etc/group` defines, in the order of their lines, read once every step has run by the one reader of the databases ([decision 0290](../decisions/0290-one-reader-of-the-account-databases.md)) -- a line that is no entry names none, as it names none to the C library; and `dynamic`, in name order, each user of the moment a service unit runs as (`DynamicUser=yes`, its drop-ins read as systemd reads them), by its `User=` or else the unit's name without instance and type (`runner` for `runner@.service`, as systemd names the user), which no database lists -- none where the image defines an account of that name, which systemd takes as it is (systemd.exec(5)). What atomos Identity holds its persons' and groups' names to: none takes a name an image of the project uses, in any case of its letters ([decision 0388](../decisions/0388-atomos-identity-s-directory-model.md), REQ-BUILD-716) |
| `warnings` | What the build had to tell a person about the image — the same warnings it said about what is not built yet, the archive's answer and what was not checked (§6a): each its `id` in [the catalogue](../warnings/README.md), its `text`, its `subject` where the entry raises one for each pool, network, account or the like, and `acknowledged`, the configuration's reason, where it acknowledged it ([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)); `digest`, where the finding is raised for facts -- a held finding of the configuration's or the tree's -- the digest of those facts, which its acknowledgement is bound to (CD-F4 (a)); `said_alone`, written `true` alone, where a finding of an entry that holds a build was said without holding it -- [`unbuilt-tpm-staging`](../warnings/unbuilt-tpm-staging.md) where a passphrase or the hypervisor opens the vault (the coordinator's ruling of 2026-12-28). Not that the cache could not keep a step's result: that is about the machine the build ran on, and the image is the same either way; nor what a program left running ([command-left-a-process](../warnings/command-left-a-process.md)), which is about one run, and which the build says and logs |
| `hardware_warnings` | What the configuration acknowledges of the hardware it is installed on: `reasons`, each `below-recommended-*` and each finding of the hardware's rules it acknowledges, with its reason -- by its identifier (`processor-vulnerable`), and a finding of a device by its identifier and the device's slot (`device-without-driver of 0000:03:00.0`) -- what `atomos doctor`, which reads this record and no configuration, holds a machine to as the installer does ([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)) |
| `services` | What the image answers on, one port of a service on one network at a time: every opening of the configuration's one list (`atomos_config::openings`, what the firewall opens and the claims hold the machine to), in its order -- each with the service's `name` (`ssh`, `resolver`, `dhcp`, `clock`, `receiver`, `reflector`, `backup`, `dhcp-failover`, `cluster`, `wireguard-<network>`, `link-<name>`, or an operator's service by its entry's name), `runs_from_atomos` -- whether atomos runs it rather than a program an entry of `services` names --, the `network`, `protocol` and `port`, the machine's `address` on the network where the configuration writes it (`null` where DHCP or a dialled session hands it out), `authenticated` -- whether whoever uses it proves who it is first, by a key or a certificate of the project's (not a cluster's ports, whose API port answers some paths to anyone); `null` for an operator's service, whose protocol atomos does not speak --, `trust_boundary` -- whether using it crosses the machine's boundary of trust, as every use does but that of the one other machine of the project it is opened for -- and `peer`, that machine, by its `address`, with the `flow` (`outbound`, `bi-directional`) and the `data` (`backups`, `address-leases`, `control-plane`, `pod-network`); what the bill of materials describes as the image's services (roadmap M4.113) |
| `hardware_configuration` | What the configuration says that the hardware's rules apply by: `microcode`, whether the image takes the processors' microcode (every real machine's, never a virtual machine's); `desktop`, whether it carries a session on the machine's own screen (`desktop:`, or a kiosk on a graphical display; roadmap M4.202); `uses`, the functions of a machine's devices it uses beyond its disks and sockets -- `wireless` (its category, which a wireless network joined needs), `display` (a person's session, a kiosk, a graphics category), `sound` (a person's session, the audio category), `camera` (a person's session), `bluetooth` (its category), each derived from what the configuration contains (Q-466, M8.46); and `sockets`, the sockets the configuration binds its wired networks to as it names them, a bond's each, which `atomos doctor --image` holds to the image's drivers (M8.46) -- what `atomos doctor` judges a machine by as the installer does ([decision 0099](../decisions/0099-hardware-requirements-per-image.md) as amended 2026-12-24) |
| `vault_entries` | The generations of each entry of the project's vault the workloads of the machine's cluster are given, as the image was built with them, in the entries' order: each by its `entry`, the `active` generation its workloads present and every generation the vault `kept` beside it -- what a counterpart accepts. What a rotation of a workload's generated entry waits to find in the record of the version every member was published last before its next phase, never a clock ([decision 0060](../decisions/0060-the-administrators-keys.md) as amended 2026-12-30); empty for a machine of no cluster |
| `conflicts` | What the configuration and atomos claim beside each other, and every conflict between the person's additions and what atomos holds that the build said ([decision 0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md), Consequences; roadmap M3.169): `claims`, each with its `holder` -- with the field and line that make it --, its `party` (`person` or `atomos`), its `object` in decision 0275's spelling, whether it is `exclusive`, and its `liveness`; `conflicts`, each with its `outcome`, the `finding` it is said as and its `subject` -- by which its acknowledgement is the one of its finding in `warnings` --, the side it befalls (`held`) and the `other`, every pair of `objects` and the `resolutions` offered. A build that refuses a conflict writes no record, so what a record keeps are the files a copy took over from atomos (`replaces_atomos`), each acknowledged. For `atomos doctor`, the publication's plan and the fleet, none of which reads it yet |

The packages are read from the image, not from the configuration: what was
asked for is a list of names, and what is installed is those and everything they
depend on, at the versions the archive had that day.

dpkg's status is read as Debian Policy writes it, by atomos's one reader of
Debian's formats ([decision 0273](../decisions/0273-debian-s-formats-read-once.md)):
a paragraph that is not one dpkg writes, a `Source` that names no source
package, a `Built-Using`, `Static-Built-Using`, `Depends`, `Pre-Depends` or
`Provides` that is no list of relationships stops the build, naming the
package and the field -- a record that left out what it could not read would
name less than the image holds, and the scan would match less. The reader is
stricter than dpkg in two places, by Policy: a package's name of upper-case
letters or `_`, and a version of characters outside Policy's set, both of
which dpkg reads with a warning or none.

A package's checksum is the SHA-256 of its `.deb` as Debian's signed `Packages`
index names it — the one anybody outside can check, against the archive or
`snapshot.debian.org`. The build fetches each index by the hash the verified
`InRelease` gives it, holds it to that hash compressed and unpacked, and keeps
what it read of it, so that the index is fetched once per change of the
archive.

Since every package, the root's among them, is installed from the indexes
the build verified, every package whose version the archive still has is
one its index names. A package atomos built is installed by the step that
built it, which notes its name, version and architecture as its control
file gives them, the SHA-256 of the very file dpkg installs and the source
it was built from. The note is held beside the image's tree, never in it,
and kept with the step's result in the cache: nothing a step runs, and no
file a configuration places, can add to it or change it.

That SHA-256 is of a file no archive keeps and the image does not carry:
the `.deb` is laid for dpkg and taken away again. It is checked by building
again. The package is the same bytes from the same source, the same
kernel's headers and the same db key, and a second build gives the same
SHA-256 (held by the OpenZFS build test, which builds twice). A build from
the record (`atomos build --from-record`) is refused where the SHA-256
differs. Another db key signs other modules, and so makes another package
with another SHA-256.

What is left without a checksum is a
package the archive no longer has at all -- taken out of the release, or
renamed -- and the build says which
([`packages-without-checksum`](../warnings/packages-without-checksum.md)).

## The bill of materials

CycloneDX 1.7, as JSON (§12, ECMA-424, [decision
0046](../decisions/0046-cyclonedx-only.md)), of the **finished image**, as
the one advisory step reads it ([decision
0162](../decisions/0162-one-software-advisory-step.md), roadmap M4.102):

- **The image** as the document's subject, an operating system by its
  SHA-256; every other file the build wrote -- the system for a slot, its
  verity partition, the boot loader -- as a file by its own, which depends
  on the image.
- **Every package the image holds** -- each of the record's `packages` but
  the tooling taken out; the initramfs carries no package, its programs
  `atomos-init` and the loader and libraries it names (D-20261224-1352) --
  with its version, a package URL
  (`pkg:deb/debian/<name>@<version>?arch=amd64&distro=<release>`), the
  SHA-256 of its `.deb` and where that is, supplied by Debian -- and, as its
  `pedigree.ancestors`, its source and the sources it was built using, each
  a package URL of `arch=source` with the property `atomos:relation`,
  `source`, `built-using` or `static-built-using`: what [the scan](scan.md)
  matches ([decision 0075](../decisions/0075-the-vulnerability-scan.md)). A
  package atomos built is supplied by no archive: its package URL is under
  atomos's own namespace (`pkg:deb/atomos/...`), with the SHA-256 of its
  `.deb` and the source it was built from as its `source-distribution`, and
  no Debian ancestors, which the scan reports as assessed by no feed; its
  pedigree and formulation are still to come (roadmap M15.25).
- **What atomos laid itself** (the record's `laid`), supplied by `atomos`
  at the version of the atomos that built the image and its commit
  (property `atomos:commit`, [decision
  0068](../decisions/0068-every-program-names-its-commit.md)), with no
  package URL -- atomos publishes them in no ecosystem a feed knows: each
  program and the XDP object as an `application` of its file's SHA-256 and
  place (`atomos:path`, and `atomos:part` for the initramfs's), each tree as
  `data` with every file within it, by its path and SHA-256.
- **The crates each program is built from**, within it: every crate of
  crates.io the program's build links, as `pkg:cargo/<name>@<version>`
  with the SHA-256 of its archive the lock pins, its scope `required` -- or
  `excluded`, CycloneDX's word for no part of what runs, where only a
  procedural macro brings it in. Which crates is cargo's answer, `cargo
  tree` over the release's own packages, for its platform and along normal
  dependencies -- the method of cargo-auditable -- which the release step
  writes beside the programs it built (`ci/release-flags.sh`'s
  `release_crates`), one list a program in `crates/`, and the Debian
  package installs at `/usr/lib/atomos/crates`. `atomos build` reads the
  list beside each program it is handed -- beside itself, or beside the
  program an option names -- so the bill names what was built with the
  very bytes it hashes: neither the lock, which pins twice the crates the
  Text Editor links, nor the manifests know which features a build turns
  on. A program handed with no list beside it -- one a working copy's
  `cargo build` made -- names no crate and carries the property
  `atomos:crates` `unknown`, which a scan reports as not assessed. The
  workspace's own crates are atomos, named by the program.
- **The project's own fonts** (the record's `fonts`): each a `file` of
  its SHA-256 and place (`atomos:path`), supplied by nobody named -- the
  project brings it -- under the licence the project names, as CycloneDX's
  `licenses` expression; its embedding right (`atomos:embedding`), each
  face it holds (`atomos:face`, its family and style), and each face a
  document may embed only whole (`atomos:embedding-whole-only`) or only
  the bitmaps of (`atomos:embedding-bitmaps-only`). So whoever receives
  the image knows under what terms it carries them, and what a document
  made on it may embed.
- **What the image answers on** (the record's `services`, roadmap M4.113,
  [decision 0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md)
  Q10): each service on each network as one CycloneDX service -- its name,
  its `provider` `atomos` where atomos runs it; the network as its
  `trustZone`; `x-trust-boundary` unless every port of it is opened for
  other machines of the project alone; `authenticated` as the weakest of
  its ports says it, and left out where atomos does not know; each port as
  an endpoint `<transport>://<address>:<port>` where the machine's address
  there is written, and as the property `atomos:port`, `<transport>/<port>`,
  always; and, for each other machine of the project it is opened for,
  what flows between the two as its `data`, that machine by its address.
  An image that answers on nothing has `services` empty. So whoever
  receives the image knows what of it is reachable, from where and by
  whom, without taking it apart.
- **The package tooling taken out** ([decision
  0064](../decisions/0064-the-package-free-image.md)) is no component of
  the image: it is what formed it, the document's `formulation`, one
  formula of `bom-ref` `package-tooling` with the property `atomos:formula`
  `package-tooling` and each package taken out as a component, as the
  record keeps it for `--from-record`.

Licences are asserted only of the project's own fonts, which the project
names: atomos reads no package's. Made from the
record, so the two cannot say different things, and held to CycloneDX's
own JSON schema, vendored with its checksums, by a unit test -- which also
refuses a broken one -- and, for every image the acceptance tests build, to
the schema again and to the image itself, read out of its system with
squashfs-tools: its own list of its packages, the tooling's programs
absent where it was taken out, every file atomos laid by its SHA-256, and
no program in `/usr/lib/atomos` the record does not name. The serial number is a UUID made from the image's
hash, so the same image gives the same document but for when it was made.

Each container image a build packs has a bill of its own beside it,
`<name>.container-<image>.cdx.json`: the image as a container by its
manifest's digest, made of its program -- by its SHA-256, with the crates
it is built from as the image's bill names a program's -- and the release's
base layer, by its digest, each a dependency of the image.

Not yet in it: package-to-package dependencies, which components run each
service, a bill per artefact and CycloneDX's `compositions` -- what the
dependency model's research proposes as roadmap M15.69, which this writer
is to grow into -- and what a test
image carries beside the shipped one, `atomos-testd`, which is laid after
the build.

## Related

- [The cache](cache.md) — the keys the steps are recorded with
- [The scan](scan.md) — what the bill of materials is held to
- [The packages](packages.md) — the root's packages, each by its SHA-256
