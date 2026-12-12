# apt

## Summary

The one place a Debian package is installed, and the only module that runs
somebody else's program. [§3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy)
bans invoking a command on a build path; installing packages means running
`apt`, `dpkg` and the maintainer scripts the packages carry, and there is no
version of that which does not. [§15](../../CONTRIBUTING.md#15-exceptions) grants
it, as exception 5, under four conditions, and this module is where all four are
kept:

| Condition | How |
| --- | --- |
| **Where** | In the [build sandbox](../build/sandbox.md), never in the builder's own process |
| **Which binary** | `/usr/bin/apt-get` from the image being built, by absolute path |
| **Network** | One mirror, written by this module into the sources file |
| **Environment** | Fixed here: non-interactive, no recommends, no prompts, one locale |

It is a base module, and every module that needs software in the image calls
it. It contributes **one build step of its own, in every image: the base
image's packages upgraded** to the versions the archive's verified indexes name,
before anything else is installed ([Q-284](../QUESTIONS.md)) -- `Upgrade the
base image's packages`, the first step of every plan that installs. A base
image is rebuilt on Docker's schedule and the archive on Debian's; a security
update published between the two would otherwise reach every package but the
ones the image started with, and those the record would list without a
checksum ([`packages-without-checksum`](../warnings/packages-without-checksum.md)).

The upgrade is an install in every respect but the verb: the same sources, the
same configuration, the same sandbox and no network, each file it downloads
fetched by the build and held to the index's hash, the same tidying and the
same check that no package took a module's file. `apt-get upgrade
--with-new-pkgs`: a fix that needs a library the image does not have yet brings
it, where plain `upgrade` would hold the fix back without a word, and nothing is
removed, which `full-upgrade` may do -- a package of the base image's taken
away is a decision nobody wrote down. It runs before every step of every module
that installs because each of them names this one in its `after`; and since
this module installs, its result is kept under the state of the archive like
theirs ([the cache](../build/cache.md#what-it-is-stored-under)): a build at the
same state takes it from the cache, and a new state -- a security update --
runs it again, and every package step after it. What it upgraded, the record
names: each package with the version the base image brought and the one the
image holds ([the manifest](../build/manifest.md)), and the build's summary
counts them, beside what the base image brought.

What one install does, in order:

1. Sorts the names and drops repeats. An empty request does nothing at all —
   no sources file, no sandbox.
2. Reads which Debian release the image is from `VERSION_CODENAME` in
   `/usr/lib/os-release`, and refuses an image that does not say.
3. Writes `/etc/apt/sources.list.d/debian.sources`: `deb.debian.org/debian` for
   `<codename>` and `<codename>-updates`, `deb.debian.org/debian-security` for
   `<codename>-security`, all four components, signed by the Debian archive
   keyring.
4. Removes the six files the base image ships that decide how `apt` and `dpkg`
   behave, and writes this project's own two in their place
   ([Q-055](../QUESTIONS.md)).
5. Notes what the image holds at every path a module wrote.
6. Asks apt, in the sandbox, which files the install would download
   (`apt-get install --print-uris`, with the install's own arguments; for the
   upgrade, `apt-get upgrade --with-new-pkgs --print-uris`), has the
   build fetch them — each held to the hash the indexes the build verified
   name, several at once, from the pool every build shares — and then runs
   `apt-get install`, from the indexes and the packages the build put where
   apt reads them, with no network at all
   ([the sandbox](../build/sandbox.md#debians-packages-are-kept-between-builds)).
   Nothing refreshes the indexes: they are the build's.
7. Takes the tree as the sandbox handed it back, takes out what a maintainer
   script made for one machine ([below](#what-a-package-makes-for-one-machine))
   and puts in its place what the machine needs, and removes what does not
   ship.
8. Disables the periodic jobs Debian's packages enable.
9. Refuses the result if a package replaced a file a module wrote.

**Which versions it installs is the project's lock list's**
(`atomos.project.lock`, [the
packages](../build/packages.md#the-projects-lock-list)): the build takes the
archive at the state the lock list names -- from snapshot.debian.org where
the archive has moved on -- so apt, asked in step 6, answers from the
indexes of that state, and every file it names is held to the lock list's
hash besides the index's. A build without `--locked` adds to the lock list
what an install asks for beyond it; one with `--locked` refuses such a file
in step 6, before it is fetched, `not as locked: …`. Nothing in the module
changes for it: the sources file, the configuration and the sandbox are as
above, and apt and dpkg still install ([stage 3](../build/packages.md)
takes apt out of the image).

## Parameters

None directly. Nothing in the configuration says "run apt"
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)); what
leads here:

| What | Module | Packages |
| --- | --- | --- |
| `packages` | [packages](packages.md) | The list, in one install |
| `drivers` | [drivers](drivers.md) | What the named categories need, in one install |
| every image | [kernel](kernel.md) | `linux-image-amd64`, `systemd-boot-efi`, both microcode packages, and on real hardware the general firmware |
| every image | [firewall](firewall.md) | `nftables` |
| every image | [manuals](manuals.md), [time](time.md), [keyboard](keyboard.md) | `man-db`, `chrony` and `ca-certificates`, `console-setup` |
| `networks` | [networkmanager](networkmanager.md), [dnsmasq](dnsmasq.md) | `network-manager`; `dnsmasq` and `bind9-dnsutils` on a machine that runs a network |
| `ssh` | [ssh](ssh.md) | `openssh-server` |
| a site of the internal CA in the project | [trust](trust.md) | `ca-certificates` |
| `system.locale` | [locale](locale.md) | `locales`, when the locale is anything but `C.UTF-8` |

### The interface other modules call

`install(build, &Request) -> Result<(), Error>`. `Request` has one field today,
`packages`, a list of names; it is the place where holding a version back or
taking something out would be added, and nothing in it can ask for the
standards below to be dropped.

`installing(step, packages) -> Step` is the step's side of the same call: what a
package step reads and writes as the plan sees it, and **which packages it
installs**. The build looks every one of those names up in the archive's
signed indexes before any step runs and refuses the ones it has not got, all
at once (Q-090). A name installed without being declared would skip that, so a
contract test builds every example, and every branch they do not reach,
against a sandbox that writes down each install: what each step declared is
what it asked apt for.

## Prerequisites

None declared; every module that calls it declares that it runs after `apt`.
What it needs:

- **A sandbox.** A build with none stops with an error naming the packages,
  rather than installing nothing.
- **An image that says which release it is.** Every base image is
  `debian:trixie-slim`, which does; the refusal is for a tree that does not.
- **The mirror, reachable from the build machine.** The build fetches from it;
  apt never does. A file it cannot fetch, or that is not the file the verified
  index names, stops the step, naming the file — before apt is started.

## Declared ports

None. It opens nothing on the machine it builds, and during the build apt
reaches nothing at all: the sandbox's network is its own and empty, and the
build fetches from the one mirror for it
([decision 0034](../decisions/0034-apt-reaches-no-network.md)).

## Hardening

What every install carries, and no caller can leave out
([§5a](../../CONTRIBUTING.md#the-standards-live-inside-the-shared-module)):

| Decision | How |
| --- | --- |
| No recommends, no suggests | `--no-install-recommends --no-install-suggests` on every install. Every package is attack surface, and under the RAM overlay model memory spent immediately |
| Nothing interactive | `--assume-yes`, `DEBIAN_FRONTEND=noninteractive`, `DEBCONF_NONINTERACTIVE_SEEN=true`, `APT_LISTCHANGES_FRONTEND=none` |
| Our configuration wins over a package's default | `Dpkg::Options::=--force-confold`: a configuration file written before the package arrived stays |
| One locale | `LC_ALL` and `LANG` are `C.UTF-8`, so a script's output does not depend on the build machine |
| No distribution initramfs | `INITRD=No`, which the kernel's hook reads and stops on |
| Signed sources | `Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp` on both archives — the keyring the base image ships, by its own name rather than the `.gpg` link to it, and the one the build checks the archive's release files against |
| The base image's decisions are not ours | Its six `docker*` files go; `/etc/dpkg/dpkg.cfg.d/99-atomos` and `/etc/apt/apt.conf.d/99-atomos.conf` say, with the reasons in them, how this project installs: no `fsync`, no translations, compressed indexes, no archive cache |
| No service a module does not run | What a package's maintainer script enabled -- a service, a socket, a timer, a path unit -- is taken back after every install, whoever asked for the package, but systemd's own ([below](#a-plain-package-brings-programs)) |
| Nothing periodic | `apt-daily.timer`, `apt-daily-upgrade.timer` and `dpkg-db-backup.timer`, which the base image brings enabled, are disabled after every install. An image updates by being replaced |
| Neutralised, not deleted | The cron scripts `apt` and `dpkg` ship stay ([§12a](../../CONTRIBUTING.md#neutralise-never-delete)); every `APT::Periodic` key is `0`, which is what both read as "never" |
| No log file of their own | Everything logs to the journal ([`journal`](journal.md)). apt's three logs are off — `Dir::Log::Terminal`, `History` and `Planner` empty, which is apt's word for none; `/dev/null` is not, as the planner's log would replace it with a file. dpkg reports each package's state to the journal through its status logger, under the name `dpkg` — in the sandbox, where there is no journal, to nowhere. Its own log file is named by Debian's `dpkg.cfg`, which dpkg reads after every file of ours, `update-alternatives` takes its from the command line maintainer scripts write, and fontconfig's script redirects what `fc-cache` prints: so `/var/log/dpkg.log`, `/var/log/alternatives.log` and `/var/log/fontconfig.log` are links to `/dev/null`, made before the first install and again after every one |
| Nothing made for one machine | What a maintainer script makes for the machine it believes it is on -- a key, a certificate, an identity -- is taken out after every install, whoever asked for the package, by [the catalogue below](#what-a-package-makes-for-one-machine): `/etc/machine-id` is emptied, so the machine has its own at boot, and D-Bus's copy becomes a link to it; the SSH host keys and ssl-cert's snakeoil pair go, and the machine makes its own |
| A package may not take our files | The anti-clobber check below |

What is taken back out after every install, because a system with no package
manager never reads it. The directories among it are the packages' own, so they
stay and are emptied: every file and link goes, and every directory — the ones
a package ships beneath them too, such as `partial/` — stays
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)). The index
and the downloads never reach the image in the first place: apt writes them into
the shared package cache, or into a directory of the build's own when it has
none, bound over their places while it runs, so what the image has there is
what the base image had — the same whether a cache was used or not (Q-103):

| Path | Why it does not ship |
| --- | --- |
| `/var/lib/apt/lists`, `/var/cache/apt/archives` | The index and the downloaded packages — tens of megabytes read by nothing |
| `/var/log/apt` | A record of the build, not of the machine — and with apt's logs off, there is nothing in it |
| `/var/cache/ldconfig` | Records inode numbers and times from a sandbox that will not exist again, which made two identical builds differ ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)) |
| `/var/cache/man`, `/var/cache/debconf` | Indexes and answers nothing on the machine reads |
| `/etc/passwd-`, `/etc/group-`, `/etc/shadow-`, `/etc/gshadow-` | What `useradd` left when a maintainer script made a service account |
| Every file under `/var/log` that no package ships, but `wtmp.db` | What maintainer scripts make there at install: the login records `base-files`' script makes, `wtmp`, `btmp` and `lastlog`, which what would write them writes only into a file that is there (Q-145); nginx-common's empty `access.log` and `error.log`, for a daemon that logs to the journal here. Everything logs to the journal; a file a package ships stays (§12a), and `wtmp.db` is the named exception (CONTRIBUTING §12d) |
| `/var/log/journal` | A package's `tmpfiles.d` rule puts an ACL on it, and squashfs cannot store one ([Q-023](../QUESTIONS.md)). On the target it is the journal's subvolume on the first pool, or not there at all, and the journal in memory ([`journal`](journal.md)) |

What it **deliberately keeps**, against the base image's own answer: the manual
pages and the documentation. An atomos machine is one where `man nft` works for
somebody at the console with no network.

### What a package makes for one machine

Some packages make, as they are installed, material that belongs to one
machine: a key, a certificate, the machine's identity. In the build that is
the sandbox, which is not a machine, and every image built from the
configuration would carry the same secret to every machine started from it.
**None of it belongs in an image.** One catalogue,
[`atomos_modules::machine_unique`](../../crates/atomos-modules/src/machine_unique.rs),
lists what Debian trixie's scripts make of the kind, with the package that
makes it, and this module applies it after every install -- whichever module,
or plain [`packages`](packages.md) list, asked for the package. No module
takes such material out on its own.

### A plain package brings programs

**A service runs only through a module** (Q-398). Debian's maintainer
scripts enable the units their packages ship as the packages are installed
-- `deb-systemd-helper enable`, or `systemctl enable` -- which is a link under
`/etc/systemd/system`: in a target's or a unit's `.wants`, `.requires` or
`.upholds` directory, or an alias beside the units. On an image built from a
configuration that is a daemon nobody declared: `postgresql-17` as a plain
package would start `pg_ctlcluster`, unconfined, with a log file of its own
under `/var/log/postgresql`, on every machine the image boots.

So this module takes back every such link an install made, after every
install, whichever module or plain `packages` list asked for the package
([`atomos_modules::package_units`](../../crates/atomos-modules/src/package_units.rs)).
A socket, a timer and a path unit count as a service does. What stays:

- what was there before the install -- the base image's links, and every
  link a module made, which the build records as that module's;
- the links of systemd's own units that systemd's script enables, which no
  module installs and every image has: `getty@tty1.service`,
  `remote-fs.target` and `systemd-pstore.service`
  ([`systemd-unit`](systemd-unit.md));
- a link to `/dev/null`, which masks a unit and starts nothing;
- the user units a package enables under `/etc/systemd/user` (`pipewire`'s),
  which start only in a session somebody logs into.

A module that runs a unit a package ships enables it itself, after its
install, and says which units it decides (`Module::package_units`):
`keyboard` the two of `console-setup`, `networks` NetworkManager's three --
the dispatcher by its bus name -- and dnsmasq's, `drivers` the Wi-Fi
supplicant, `time`, `firewall`, `health` and `ssh` their daemons'; `postgres`
and `manuals` decide that Debian's `postgresql.service` and `man-db.timer` do
not run. The units themselves stay as they were shipped (§12a), and so does
deb-systemd-helper's record under
`/var/lib/systemd/deb-systemd-helper-enabled`: it is how the helper
remembers a unit disabled, so an upgrade does not enable it again, and what
the build reads at its end to say, once per unit of a plain package's, that
it left it disabled -- a [notice](../warnings/package-unit-disabled.md),
naming the module that runs the unit, or that none does yet. A unit a module
of the configuration decides is not said, nor one of a package a module's
step installs by name as well -- a `services` entry's.

| Package | What | Where | What the image has instead |
| --- | --- | --- | --- |
| `ssl-cert` | The snakeoil key | `/etc/ssl/private/ssl-cert-snakeoil.key` | Nothing; `atomos-snakeoil.service` makes the machine's own pair at its start (below) |
| `ssl-cert` | The snakeoil certificate | `/etc/ssl/certs/ssl-cert-snakeoil.pem` | The same unit's |
| `ssl-cert` | The link that names the certificate by its hash | `/etc/ssl/certs/<hash>.<n>`, every link there to `ssl-cert-snakeoil.pem` | The same unit's |
| `openssh-server` | The SSH host keys | `/etc/ssh/ssh_host_*` | Nothing; the [ssh](ssh.md) module's `sshd-keygen.service` makes the machine's own at every start that finds none -- once, where the vault keeps it |
| `systemd` | The machine id | `/etc/machine-id` | Empty, so that atomos-init and systemd put the machine's own there at boot ([identity](identity.md)) |
| `dbus-daemon` | D-Bus's machine id | `/var/lib/dbus/machine-id` | A link to `/etc/machine-id` |
| `systemd` | The random seed | `/var/lib/systemd/random-seed` | Nothing; `systemd-random-seed.service` makes the machine's own at its start |
| `systemd` | The key credentials are encrypted with | `/var/lib/systemd/credential.secret` | Nothing; systemd makes the machine's own the first time a credential is encrypted |

The list was found by reading every maintainer script of the 3,204 packages a
build machine had installed (2026-12-12) for what makes a key, a certificate
or an identity: ssl-cert's, openssh-server's, systemd's and dbus-daemon's do.
systemd's own two secrets are made by no script today; they are listed
because the build's audit reads for a private key's text and would see
neither.

**Where a package's programs expect the material**, the image makes the
machine's own at its start. ssl-cert's users -- PostgreSQL's, Dovecot's and
Postfix's Debian configurations among them -- name the snakeoil pair, so where
a step's install made it, this module writes `atomos-snakeoil.service`: a unit
of atomos's own ([systemd-unit](systemd-unit.md)), under the baseline,
`ConditionPathExists=!/etc/ssl/private/ssl-cert-snakeoil.key`, ordered before
`network-pre.target` -- before the network is set up, and so before every
daemon that waits for it -- which runs ssl-cert's own `make-ssl-cert
generate-default-snakeoil`. It runs as a user systemd makes up for it, never
as root ([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user)),
with the two powers making root's files takes -- `CAP_DAC_OVERRIDE` to write
in `/etc/ssl/private`, `CAP_CHOWN` to give what it made to root -- and
`/etc/ssl` alone to write in; the certificate and its link are given to root
after the program. The program asks debconf, which keeps its answers in
`/var/cache/debconf`, emptied in every image and read-only to the unit, so it
is pointed at `/etc/atomos/debconf-in-memory.conf`, which keeps them in
memory: in this mode it asks nothing.

The root file system an atomos machine runs on is the image under a writable
layer in memory ([atomos-init](../boot/atomos-init.md)): `/etc` is writable at
the start and forgets at the stop, so the pair is made at every start, as the
SSH host key of a machine without a pool is. On the running machine,
[`hardening:snakeoil_owned`](hardening.md) asks that the key is
`root:ssl-cert 0640`, the certificate and its hash links root's, and that
nothing under `/etc/ssl` belongs to an id the image gives nobody.

**Material the catalogue does not know** is what the build's audit finds at
its end, when it is a private key: it refuses the image, naming the file
([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).
There is no configuration to take a package's file out, and none is needed:
a package found making a key for one machine is a package to add to the
catalogue, so report it.

### The anti-clobber check

Before the sandbox runs, the module notes what the image holds at every path an
earlier step wrote, and at every path this step wrote so far. Afterwards, a
package that replaced one of them — different contents, or a link where a file
was — **stops the build**, naming the path, the module that wrote it and the
packages being installed
([§12](../../CONTRIBUTING.md#the-build-notices-when-foreign-software-takes-one-of-our-files)).
A module that genuinely expects to lose a path says so in its `replaceable`;
today [account](account.md) does, for the four account files, and
[locale](locale.md) for `/etc/locale.gen`, which the `locales` package rewrites
in its own layout.

## Tests

Without a network, `crates/atomos-modules/tests/packages.rs` hands the module a
sandbox that writes down what it was asked and leaves a few files a package would. Level one,
and what it checks is what the module decides:

| Test | What it proves |
| --- | --- |
| `the_packages_are_installed_and_nothing_refreshes_the_index` | The upgrade first, then `/usr/bin/apt-get install`, each the work alone — a command, not a shell line, with no `autoclean` after it: apt's archives are the build's own ([the packages](../build/packages.md)) — and never `update` (§15.5) |
| `apt_says_what_it_would_fetch_and_the_build_fetches_it_before_the_install` | apt is asked with the install's own arguments and `--print-uris`; each file it names — its address, file and size — is handed to the sandbox to fetch, before the install |
| `what_apt_says_it_would_fetch_and_is_not_a_file_is_refused` | A line without its quoted address, its size or a `.deb` file, or with a path in the file's name, stops the step, and nothing is fetched |
| `what_no_caller_can_ask_for_is_on_every_command_line` | No recommends, no suggests, `--assume-yes` |
| `nothing_may_ask_a_question` | The fixed environment |
| `the_image_says_where_its_packages_came_from`, `the_sources_name_the_release_the_image_actually_is` | One mirror and its security archive, the codename read from the image, all four components, `Signed-By` |
| `how_a_package_is_installed_is_this_projects_decision` | The base image's files are gone; ours are there; the manual pages are not excluded |
| `what_a_system_with_no_package_manager_will_never_read_does_not_ship` | The index, the archives and the logs are gone; the directories apt ships stay |
| `asking_for_nothing_installs_nothing_and_writes_nothing`, `an_image_that_does_not_say_what_it_is_gets_no_packages`, `a_build_with_no_sandbox_says_so_rather_than_installing_nothing` | The edges, each refused or skipped by name |
| `the_base_module_refuses_a_step_that_is_not_its_upgrade` | A step other than its own that reached it is refused, naming `apt::install` |

`tests/clobbering.rs` covers the anti-clobber check: a replaced file and a file
turned into a link stop the build with the path, the module and `replaceable`
in the message; a path declared replaceable, a file nobody wrote, and a file the
same step wrote are each handled as they should be.

`tests/installs.rs` is the contract between a step and what it installs: every
example, a virtual machine, a desk with every driver category and a joined
network, each built against a sandbox that writes down every
`apt-get install` — and what each step declared is, step by step, what it asked
for; and every example's plan upgrades the base image once, before any step
that installs.

`tests/upgrade.rs` upgrades against a test archive: an index in the archive's
own form naming a newer `zlib1g` than the stand-in base image holds, and in the
sandbox a stand-in for apt that reads it. The package older than the index's is
upgraded, fetched by the build and held to the index's hash, by the first step
that installs, and the record's `upgraded` names it with both versions; a
second build at the same state takes the upgrade from the cache without asking
apt, and the archive after a security update runs it again, to the newer
version; a file apt wants that the verified index does not name is refused
before it is fetched, and the upgrade with it. With a network, `tests/names.rs` builds against the real archive with two
names it has not got among one it has, and the build refuses both before a
single step runs, each with the package that was meant among its nearest.

With a network (the `network` feature), `tests/apt.rs` installs `tcpdump` into
the real base image, in the real sandbox, from the real mirror — level two:
Debian's own tools accept the tree they are handed. It checks that the package
and the dependency nobody named arrived, that the binary belongs to root, that
the setuid bits the base image had survived the sandbox, that the host's `/proc`
and `/sys` are not in the image, that the resolver the build used is not the
image's, that nothing listed above ships, that no periodic job is enabled and
the cron scripts are neutralised, that installing `dbus` leaves no machine
identity, that `pipewire`'s maintainer script keeps the user unit it enables,
that the shared package cache works, and that the same request twice gives the
same tree. `tests/machine_unique.rs` builds a whole configuration with
`postgresql-17` as a plain package, whose dependency ssl-cert makes the
snakeoil pair as it is installed: the build succeeds, the audit finds
nothing, neither the key nor the certificate nor a link to it is in the
image, and `atomos-snakeoil.service` is, enabled. Without a network, the
catalogue's own tests take out what each entry names and nothing beside it,
write the unit only where something it makes again was found, and refuse a
path they cannot reach, naming what and whose.

`tests/package_units.rs` (the `network` feature) builds the same plain
`postgresql-17` whole: the server's programs are under
`/usr/lib/postgresql/17/bin`, no unit of `postgresql-17` or
`postgresql-common` is enabled, deb-systemd-helper's record of
`postgresql.service` stays, no file is under `/var/log` but `wtmp.db`, and
the build says one notice, naming the `postgres` module. Without a network,
`package_units`' own tests find every link that starts a unit and nothing
else, take back what an install made and keep what was there and systemd's
own -- a property test over every mix of both -- and refuse a link they
cannot reach, naming the unit; `tests/postgres.rs` builds with a sandbox that
does what Debian's script does, and the module's own server is enabled,
Debian's unit is not, and the notice is said only for the plain package.

On the booted machine, the claims are made by what installs: `packages:*` and
`drivers:*/installed` ask `dpkg-query` (L2), and
`hardening:not_periodic/<timer>` asks `systemctl is-enabled` whether each timer
is disabled (L3).

## Pitfalls

- **A package that takes one of our files stops the build.** That is the point,
  and the message names the file and who wrote it. Either write what the package
  expects to find there, or — if losing the file is genuinely expected — declare
  it in that module's `replaceable`, where the next reader will ask why.
- **A key a package's script makes is taken out, and made on the machine.**
  The image never carries ssl-cert's snakeoil pair or the SSH host keys; the
  machine has its own after its start. A key the build's audit finds is one
  the catalogue does not know yet: report the package.
- **Recommends are never installed.** A package that does nothing useful
  without one of its recommends needs that one named as well; the
  [drivers](drivers.md) categories do exactly this for ALSA's routing
  configuration and for `wpasupplicant`.
- **Program messages are in English.** `/usr/share/locale/*` is excluded from
  every package, whatever `system.locale` says.
- **Every image's packages are the archive's.** The base image's are upgraded
  before anything is installed, so a package's version in the image is the
  archive's, whatever the base image was made with; a package the archive no
  longer has at all stays as it came, recorded without a checksum and said.
- **A cached package step is served only while the archive is as it was.** The
  module says which signed release files to ask and the keyring to check them
  against; when they name other package indexes than when the step was kept, it
  runs again ([the cache](../build/cache.md#what-it-is-stored-under)).
- **There is no release to choose.** Every image is Debian stable, and the
  sources name the codename the image turned out to be.

## Example

The module takes no parameters, so the examples show what leads to it.

### Minimal

A configuration that asks for no software still installs some — a kernel, the
firewall, the clock, the manual pages — and each of those goes through this
module:

```yaml
# appliance.atomos.yaml
```

### Realistic

Packages the operator named and the packages a hardware category needs, each in
one install, each under the same standards:

```yaml
# workstation.atomos.yaml
system:
  locale: de_DE.UTF-8

packages:
  - vim
  - tcpdump
  - git

drivers: [intel_graphics, audio]
```

### Refused

Which Debian is not a field — a configuration that still says `release:` is
refused rather than read and ignored:

```yaml refused syntax
# appliance.atomos.yaml
release: bookworm
```

## See also

- [packages](packages.md) — the small face on this module
- [drivers](drivers.md) — the other block that becomes an install
- [kernel](kernel.md) — the install every image makes
- [The build sandbox](../build/sandbox.md) — where the programs run, and the
  package cache shared between builds
- [What a module is](../build/modules.md#how-a-package-is-installed-is-this-projects-decision)
  — the base image's decisions, and why they were replaced
