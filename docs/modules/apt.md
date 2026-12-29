# apt

## Summary

The one place a Debian package is installed, and the only module that runs
somebody else's program. [§3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy)
bans invoking a command on a build path; installing packages means running
`dpkg` and the maintainer scripts the packages carry, and there is no version
of that which does not. [§15](../../CONTRIBUTING.md#15-exceptions) grants it,
as exception 5, under four conditions, and this module is where all four are
kept:

| Condition | How |
| --- | --- |
| **Where** | In the [build sandbox](../build/sandbox.md), never in the builder's own process |
| **Which binary** | `/usr/bin/dpkg` from the image being built, by absolute path |
| **Network** | None: every package is fetched by the build, held to the verified index's hash, and handed over |
| **Environment** | Fixed here: non-interactive, no prompts, one locale, no service started |

The module keeps its name, `apt`, for the plans and records that say it;
**apt itself runs on no path** ([decision
0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md), Q-375).
The engine's extractor works out which packages, from the indexes the build
verified at the lock list's state, fetches them, holds each to its SHA-256,
keeps them in the content-addressed pool and puts them in the order dpkg
needs ([the packages](../build/packages.md)); dpkg installs every one.

It is a base module, and every module that needs software in the image calls
it. It contributes **one build step of its own, in every image: the root**,
`Lay the root filesystem: Debian's essential and required packages`, the
first step of every plan -- every package the indexes name `Essential: yes`
or `Priority: required`, and what they need, the set debootstrap's `minbase`
installs. No image starts from a base image (Q-375, Q-400). The extractor
lays the essential packages' files into the empty tree, less what dpkg's
filters leave out, so that dpkg, a shell and the C library are there; one
`dpkg --install --force-depends` installs those packages over them, and one
`dpkg --install` per batch the rest
([measurement 0091](../measurements/0091-a-root-from-debians-packages.md)).
Every module that installs names this one in its `after`; and its result is
kept under the state of the archive like theirs ([the
cache](../build/cache.md#what-it-is-stored-under)): a build at the same
state takes the root from the cache, and a new state lays it again, and
every package step after it.

What one install does, in order:

1. Sorts the names and drops repeats. An empty request does nothing at all.
2. Writes this project's own dpkg configuration, before the first install
   ([Q-055](../QUESTIONS.md)), and dpkg's empty database where there is none.
3. Notes what the image holds at every path a module wrote.
4. Asks the extractor which packages the install takes, given what dpkg's
   database in the tree holds; has the build fetch them -- each held to the
   hash the indexes the build verified name, several at once, from the pool
   every build shares -- and hands each over as a copy of the build's own at
   `/var/cache/atomos/packages`
   ([the sandbox](../build/sandbox.md#debians-packages-are-kept-between-builds)).
5. Writes atomos's `/usr/sbin/policy-rc.d`, `exit 101`, so that no
   maintainer script starts, stops or restarts a service (M15.30), and runs
   `dpkg --install --force-confold`, a batch a call, with no network but its
   own loopback, confined as every program action is (roadmap M15.93).
   Where every package asked for is installed already, dpkg is asked
   `--audit` instead: that none is half-installed, which is what the step
   stands on.
6. Takes the tree as the sandbox handed it back, applies the image's preset
   to the units the run's packages ship
   ([below](#a-plain-package-brings-programs)), takes out what a maintainer
   script made for one machine
   ([below](#what-a-package-makes-for-one-machine)) and puts in its place
   what the machine needs, and removes what does not ship -- the policy
   among it.
7. Refuses the result if a package replaced a file a module wrote.

**Which versions it installs is the project's lock list's**
(`atomos.project.lock`, [the
packages](../build/packages.md#the-projects-lock-list)): the build takes the
archive at the state the lock list names -- from snapshot.debian.org where
the archive has moved on -- so the extractor resolves from the indexes of
that state, and every file is held to the lock list's hash besides the
index's. A build without `--locked` adds to the lock list what an install
asks for beyond it; one with `--locked` refuses such a file before it is
fetched, `not as locked: …`.

## Parameters

None directly. Nothing in the configuration says "run apt"
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)); what
leads here:

| What | Module | Packages |
| --- | --- | --- |
| `packages` | [packages](packages.md) | The list, in one install |
| `hardware` | [drivers](drivers.md) | What the named categories need, in one install |
| every image | [kernel](kernel.md) | `linux-image-amd64`, `systemd-boot-efi`; the firmware and the microcode come from their projects' releases, not from apt (roadmap M24.15) |
| every image | [firewall](firewall.md) | `nftables` |
| every image | [time](time.md), [keyboard](keyboard.md) | `ca-certificates` and `publicsuffix`, `console-setup` |
| `networks` | [networkmanager](networkmanager.md), [unbound](unbound.md), [kea](kea.md) | `network-manager`; `unbound`, `dns-root-data` and `bind9-dnsutils` on a machine that runs a network, `kea-dhcp4-server` where one has a pool |
| `ssh` | [ssh](ssh.md) | `openssh-server` |
| a site of the internal CA in the project | [trust](trust.md) | `ca-certificates` |
| `locale` | [locale](locale.md) | `locales`, when the locale is anything but `C.UTF-8` |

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
what it asked the extractor for.

## Prerequisites

None declared; every module that calls it declares that it runs after `apt`.
What it needs:

- **A sandbox.** A build with none stops with an error naming the packages,
  rather than installing nothing.
- **Indexes of the archive the build verified.** A build with none -- one
  whose package steps were never asked of the archive -- stops, saying so,
  and so does one whose indexes name no essential package to lay a root of.
- **The mirror, reachable from the build machine.** The build fetches from it;
  dpkg never does. A file it cannot fetch, or that is not the file the
  verified index names, stops the step, naming the file — before dpkg is
  started.

## Declared ports

None. It opens nothing on the machine it builds, and during the build dpkg
reaches nothing at all: the sandbox's network is its own and empty, and the
build fetches from the one mirror for it
([decision 0034](../decisions/0034-apt-reaches-no-network.md)).

## Hardening

What every install carries, and no caller can leave out
([§5a](../../CONTRIBUTING.md#the-standards-live-inside-the-shared-module)):

| Decision | How |
| --- | --- |
| No recommends, no suggests | The extractor follows `Depends` and `Pre-Depends` alone. Every package is attack surface, and room in the system's slot, which is fixed ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)) |
| Nothing interactive | `DEBIAN_FRONTEND=noninteractive`, `DEBCONF_NONINTERACTIVE_SEEN=true` |
| No service starts in the sandbox | atomos's `/usr/sbin/policy-rc.d`, `exit 101`, which `invoke-rc.d` and `deb-systemd-invoke` ask first, for every run of dpkg, and taken away after it: no step's result, and so no image, holds it (M15.30). The expectation `system:services/no_start_policy` asks every image that none is there |
| Our configuration wins over a package's default | `Dpkg::Options::=--force-confold`: a configuration file written before the package arrived stays |
| One locale | `LC_ALL` and `LANG` are `C.UTF-8`, so a script's output does not depend on the build machine |
| No distribution initramfs | `INITRD=No`, which the kernel's hook reads and stops on |
| Signed archive | The release files are checked against Debian's archive keyring, `debian-archive-keyring.pgp` as the release's package ships it, which this module carries: the root is not there yet to take it from |
| Our decisions, said | `/etc/dpkg/dpkg.cfg.d/99-atomos` and `/etc/apt/apt.conf.d/99-atomos.conf` say, with the reasons in them, how this project installs: no `fsync`, no lintian overrides, no blocked kernel module, translations kept, no manual page, info manual or documentation but each package's copyright file ([below](#what-dpkg-leaves-out)) |
| No service a module does not run | The image's preset enables what a module runs and disables every other unit; after every install it is applied to what the packages ship, whoever asked for them ([below](#a-plain-package-brings-programs)) |
| Nothing periodic | `apt-daily.timer`, `apt-daily-upgrade.timer` and `dpkg-db-backup.timer`, which the root's packages enable, are disabled by the preset. An image updates by being replaced |
| Neutralised, not deleted | The cron scripts `apt` and `dpkg` ship stay ([§12a](../../CONTRIBUTING.md#neutralise-never-delete)); every `APT::Periodic` key is `0`, which is what both read as "never" |
| No log file of their own | Everything logs to the journal ([`journal`](journal.md)). dpkg reports each package's state to the journal through its status logger, under the name `dpkg` — in the sandbox, where there is no journal, to nowhere. Its own log file is named by Debian's `dpkg.cfg`, which dpkg reads after every file of ours, `update-alternatives` takes its from the command line maintainer scripts write, and fontconfig's script redirects what `fc-cache` prints: so `/var/log/dpkg.log`, `/var/log/alternatives.log` and `/var/log/fontconfig.log` are links to `/dev/null`, made before the first install and again after every one |
| Nothing made for one machine | What a maintainer script makes for the machine it believes it is on -- a key, a certificate, an identity -- is taken out after every install, whoever asked for the package, by [the catalogue below](#what-a-package-makes-for-one-machine): `/etc/machine-id` is emptied, so the machine has its own at boot, and D-Bus's copy becomes a link to it; the SSH host keys and ssl-cert's snakeoil pair go, and the machine makes its own |
| A package may not take our files | The anti-clobber check below |

What is taken back out after every install, because a system with no package
manager never reads it. The directories among it are the packages' own, so they
stay and are emptied: every file and link goes, and every directory — the ones
a package ships beneath them too, such as `partial/` — stays
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)). The
packages handed over never reach the image in the first place: they are in a
directory of the build's own, bound over their place while dpkg runs, so the
image is the same whether a cache was used or not (Q-103):

| Path | Why it does not ship |
| --- | --- |
| `/var/cache/atomos` | The packages handed over, and the one a package atomos built was laid in |
| `/usr/sbin/policy-rc.d` | atomos's own, for while dpkg runs; on the machine nothing forbids a service to start |
| `/var/cache/ldconfig` | Records inode numbers and times from a sandbox that will not exist again, which made two identical builds differ ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)) |
| `/var/cache/debconf` | Answers nothing on the machine reads |
| `/etc/passwd-`, `/etc/group-`, `/etc/shadow-`, `/etc/gshadow-` | What `useradd` left when a maintainer script made a service account |
| Every file under `/var/log` that no package ships, but `wtmp.db` | What maintainer scripts make there at install: the login records `base-files`' script makes, `wtmp`, `btmp` and `lastlog`, which what would write them writes only into a file that is there (Q-145); nginx-common's empty `access.log` and `error.log`, for a daemon that logs to the journal here. Everything logs to the journal; a file a package ships stays (§12a), and `wtmp.db` is the named exception (CONTRIBUTING §12d) |
| `/var/log/journal` | A package's `tmpfiles.d` rule puts an ACL on it, and squashfs cannot store one ([Q-023](../QUESTIONS.md)). On the target it is the journal's dataset on the first pool, or not there at all, and the journal in memory ([`journal`](journal.md)) |

### What dpkg leaves out

dpkg's `path-exclude` lines in `/etc/dpkg/dpkg.cfg.d/99-atomos` decide what
of a package is never unpacked -- nothing is deleted from what a package laid
([§12a](../../CONTRIBUTING.md#neutralise-never-delete)), the files never
arrive. The same lines hold for what the extractor lays for the root before
dpkg runs, and for a package atomos built itself (`atomos-openzfs`).

| Left out | Why |
| --- | --- |
| `/usr/share/lintian/overrides/*`, `/usr/share/linda/*` | Packaging metadata, meaningless on a machine that never builds a package |
| `/usr/share/man/*`, `/usr/share/info` and `/usr/share/info/*`, `/usr/share/doc/*` but `/usr/share/doc/*/copyright` (`path-include`), `/usr/share/doc-base/*` | No manual on any image: no manual page in any language, no info manual, none of the packages' documentation -- its example scripts with it, which no atomos machine runs (no shell program ships, the owner, D-20261223-0745) -- nor the registrations of that documentation. The help of every program in the terminal, atomos's and every other, is its `--help`, in English, and the documentation is English and on the web (the owner, D-20261227-2253-5 and D-20261227-1912-7). Each package's licence stays with its programs (Debian Policy 12.5): its copyright file, which the `path-include` after the exclusion keeps, as the last filter that matches decides. With it dpkg keeps every directory and symbolic link whose path begins with `/usr/share/doc` -- what the inclusion's pattern says before its first wildcard, the `/` it ends in trimmed, so `/usr/share/doc-base`'s too -- as its way in, an empty directory of examples and a link to a file left out among them (`dpkg(1)`, `--path-include`; dpkg's `filter_should_skip`; measured with dpkg 1.22 by `tests/apt.rs` on a package of known entries); the build's own taking away keeps them as dpkg does (`reincluded`). The info manuals' directory goes itself, not only what is in it: `base-files`' script writes the index of the info manuals, `/usr/share/info/dir`, into it wherever it is (measured on the flagship gateway, whose first boot named that file). `man-db`, and with it `groff-base`, is in no image; the claims `help:no_manual`, `help:answered/*` and `help:licence_kept/nftables` ask the running machine (REQ-IMAGE-365, REQ-IMAGE-366) |
| `/usr/share/gnome/help/*/*`, `/usr/share/omf/*/*-*.emf` | The help of desktops no image runs; GNOME's own help is in `/usr/share/help`, which stays |
| `/usr/lib/modules/*/<module>.ko*`, for every module of the blocklist | The kernel modules no atomos machine loads are not shipped either (the owner, 2026-12-20; [kernel](kernel.md#no-module-that-is-blocked-and-none-that-needs-one)) |
| `/usr/share/dbus-1/system.d/wpa_supplicant.conf` | `wpasupplicant`'s bus policy, which lets the group `netdev` call the supplicant: the bus merges every policy file into one set of rules and applies a group's after the default context's, so its grant would override the denial of the policy atomos writes whole for the name, which lets what drives the radio alone call it ([drivers](drivers.md#hardening), decision 0243, point 9) |
| `/etc/ssl/openssl.cnf`, `/usr/lib/ssl/openssl.cnf` | OpenSSL's configuration and Debian's link to it, the `openssl` package's: atomos writes both, from the cryptography standard ([openssl](openssl.md)); unpacked, Debian's copy would lie beside atomos's as `openssl.cnf.dpkg-dist` (dpkg keeps the file it finds, `--force-confold`) or, installed first, be the conffile dpkg believes the machine has -- the image's file list then saying another file than the one that is there |
| `/etc/pam.d/other` | PAM's fallback service, libpam-runtime's, which includes Debian's common stacks and so took the account's password by `pam_unix` for every service without a stack of its own: atomos writes its own, which refuses and says so ([memory](memory.md), roadmap M4.353); unpacked, a package's step after the memory module's would lay Debian's beside it or in its place |
| `/usr/lib/systemd/system/unbound.service`, `/usr/lib/systemd/system/unbound-resolvconf.service`, `/usr/libexec/unbound-helper`, `/etc/init.d/unbound`, `/etc/insserv.conf.d/unbound` | A package's units, its System V script with the ordering it gives `insserv`, and the helper only they run, where atomos runs the service under a unit of its own: one description per program, and one unit of it in an image (the owner, 2026-12-23 07:20; [unbound](unbound.md#hardening)) |
| `/etc/init.d/*`, `/usr/lib/init/init-d-script` | The packages' SysV init scripts and sysvinit-utils' interpreter of them: an atomos machine runs none. A service runs only through a module, by a unit ([Q-398](../QUESTIONS.md#settled)), and systemd 263 reads no init script at all; on systemd 257 a unit of the script's name hides it, and a package whose service only a script starts would start by its `rc?.d` links past Q-398. debhelper's maintainer scripts call `update-rc.d` and `invoke-rc.d` only where the script is there (`[ -x "/etc/init.d/<name>" ]`), so no `rc?.d` link is made either. No shell program ships (the owner, D-20261223-0745) |
| `/etc/update-motd.d`, `/etc/update-motd.d/*` | base-files' scripts of the message of the day, and their directory: Debian's `pam_motd` runs `run-parts /etc/update-motd.d` through `system()`, a shell, as root, at every SSH login wherever the directory is (pam 1.7.0-5, `debian/patches/update-motd`). The one script printed the kernel's release, which the image fixes. The static `/etc/motd` is still shown (`pam_motd.so noupdate`): the greeting the [identity](identity.md) module writes |
| `/etc/issue`, `/etc/issue.net` | base-files' banners above a login: `agetty` shows `/etc/issue` above a console's login, and no image has one (D-20261226-1715); `/etc/issue.net` is shown only where `sshd` is given it as its `Banner`, and no image is (roadmap M4.235) |
| `/etc/X11/Xsession`, `/etc/X11/Xsession.d/*`, `/etc/X11/Xsession.options`, `/etc/X11/Xreset`, `/etc/X11/Xreset.d/*`, `/etc/X11/xinit/*` | The scripts of an X session, x11-common's, xinit's and the input methods': only an X display manager or `xinit` runs them, and no atomos machine has an X server; a desktop's session is atomos's own compositor, which the greeter starts. x11-common's data stays: `rgb.txt`, `app-defaults`, `Xresources` |
| `/usr/lib/systemd/system/zfs-scrub@.service`, `zfs-trim@.service`, `zfs-{scrub,trim}-{weekly,monthly}@.timer` | Units no module runs, of work atomos does another way, of `atomos-openzfs`, which only an image with pools installs: a pool is scrubbed and trimmed by atomos's own `atomos-scrub-<pool>` and `atomos-trim-<pool>` timers ([storage](storage.md); the coordinator, 2026-12-23) |
| `/usr/libexec/nm-dispatcher`, `/usr/lib/systemd/system/NetworkManager-dispatcher.service`, `/usr/share/dbus-1/system-services/org.freedesktop.nm_dispatcher.service`, `/usr/share/dbus-1/system.d/nm-dispatcher.conf` | NetworkManager's script runner, its unit, the system bus's file that starts it by its name and its bus policy: it runs, as root, the scripts packages put in NetworkManager's `dispatcher.d`, and no package the modules install puts one there -- the last were chrony's, and atomos keeps the time itself. NetworkManager asks for it over the bus at every change of a network all the same; with no file for the name, the bus answers at once that nothing provides it and asks systemd nothing, and with no unit, NetworkManager's `Also=` enables nothing and no alias is made. The directories scripts are put in stay. What atomos does itself may leave the image (the owner, 2026-12-26 17:07; [networkmanager](networkmanager.md#prerequisites), REQ-BUILD-718) |
| `/etc/ppp/ip-*`, `/etc/ppp/ipv6-*` | pppd's scripts `ip-pre-up`, `ip-up`, `ip-down`, `ipv6-up` and `ipv6-down` and the directories Debian's run behind them, with every package's hook in them (ppp's `0000usepeerdns`, chrony's): pppd runs a script only where it exists, and it is no error where it does not (pppd(8), SCRIPTS). NetworkManager's plugin in pppd takes the session's addresses, routes and name servers itself (the owner, D-20261226-1707) |
| `/etc/network/if-*.d`, `/etc/ifplugd`, `/usr/lib/pm-utils`, each with what is in it; `/etc/wpa_supplicant/ifupdown.sh`, `action_wpa.sh`, `functions.sh`, `/usr/sbin/wpa_action` | The hooks of ifupdown, ifplugd and pm-utils, which no image carries -- NetworkManager brings every link up, the service manager suspends -- with every package's hook in them (wpasupplicant's, chrony's), and wpasupplicant's roaming of ifupdown behind its hooks: the scripts they run, the library those read and the program only they call. The supplicant, `wpa_cli` and the supplicant's units stay |
| `/usr/lib/x86_64-linux-gnu/NetworkManager/*/libnm-device-plugin-bluetooth.so` | network-manager's Bluetooth device plugin, which NetworkManager loads only where its file is: atomos 1.0 has no Bluetooth ([decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)). BlueZ's library, libbluetooth3's, stays whole: another package may link it (brltty, for one), and it reaches nothing without the kernel's family |
| `/usr/lib/firmware/intel/ibt-*`, `rtl_bt` and what is in it, `mediatek/*BT_RAM_CODE_*`, `mediatek/mt7622pr2h.bin`, `mediatek/mt7668pr2h.bin`, `qca` and `ar3k` with what is in them, `ath3k-1.fw`, `ti-connectivity/TIInit_*`, `brcm/*.hcd`, `nxp/uart*`, `nxp/helper_uart_*` | The Bluetooth controllers' firmware, which no driver of an image loads ([decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)), shipped beside the Wi-Fi cards' -- Intel's in firmware-iwlwifi, Realtek's in firmware-realtek, MediaTek's in firmware-mediatek, Qualcomm's and Atheros' in firmware-atheros, TI's in firmware-ti-connectivity -- and Broadcom's and NXP's in firmware-misc-nonfree. A file a Wi-Fi driver names as well stays: MediaTek's MT7663 patch and Marvell's combined firmware under `mrvl/` ([drivers](drivers.md#no-bluetooth)) |
| `/usr/bin/wg-quick`, `wg-quick@.service`, `wg-quick.target` and its completion | wireguard-tools' `wg-quick`, a bash script: a tunnel is NetworkManager's connection. No product image installs wireguard-tools ([wireguard](wireguard.md)); the prober's image does, the test world's device, which runs only `wg`, so the filters stay for it |
| `/usr/lib/systemd/systemd-network*`, `/usr/lib/systemd/system/systemd-network*`, `/usr/lib/systemd/network/*.network` and `*.network.example`, `/usr/bin/networkctl`, `/etc/systemd/networkd.conf`, networkd's bus policy, bus service and polkit files and completions | systemd-networkd, its generator and its wait, which no image starts: NetworkManager configures every link (decisions [0032](../decisions/0032-networkmanager-asks-the-keyring.md), [0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md)). With the units, the credentials they would import, `network.*` ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md), note of 2026-12-26). The links udev reads beside them (`*.link`) stay, and so do networkd's account and its runtime directories, which systemd's own script makes at the install |
| `/usr/lib/systemd/system-generators/systemd-sysv-generator`, `/usr/lib/systemd/systemd-sysv-install` | systemd's System V compatibility: the generator that makes a unit of an init script and the helper `systemctl enable` hands one to. No image has an init script (above), and the recipe's build of 263 (`compat-sysv-interfaces: false`) lays neither |
| `/usr/lib/systemd/system/debug-shell.service` | systemd's debug shell, a root shell on `tty9` without a password, which no atomos machine starts. The unit's file goes, and the hardening's mask of it and `hardening:unit_masked/debug-shell.service` stay as a second wall ([hardening](hardening.md#systemds-advisories-until-systemd-261); decision [0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)); a mask holds without the file |
| `/usr/lib/openssh/ssh-session-cleanup`; `/usr/lib/ssl/misc` with what is in it; `/usr/share/libgcrypt20` with what is in it | Helpers no program of an image calls: OpenSSH's session clean-up, which only its example unit ran; OpenSSL's Perl scripts of a certificate authority and a timestamp client; libgcrypt's clean-up of stale libraries, which its package runs at an upgrade alone, where an image is installed whole (Q-319) |
| `/etc/security/namespace.init`, `/usr/sbin/pam_namespace_helper`, `pam_namespace.service` | pam_namespace's script and its helper with the helper's unit: the module runs the script only for a directory its settings do not mark `noinit`, and every line atomos writes does ([memory](memory.md)); the unit has no `[Install]`, and only the package's script starts it where systemd runs, which it does not in the build. The module stays |
| `/usr/share/bug`, with what is in it | The packages' hooks of reportbug, which no image carries (`libvdpau1`'s, `network-manager`'s and `udev`'s among them) |
| Of `AppArmor`'s package, which the hardening module installs only where a unit's profile is enforced ([hardening](hardening.md#enforced-profiles)): every file under `/etc/apparmor.d` but the ABI `abi/4.0` -- Debian's profiles, the other ABIs, the tunables, the abstractions --, and by its name each of its unit `apparmor.service` and the script that runs it, which load every file of the directory, its tools (`aa-status`, `aa-enabled`, `aa-exec`, `aa-features-abi`, `aa-load`, `aa-remove-unknown`, `aa-teardown`, `apparmor_status`), the parser's settings (`/etc/apparmor/parser.conf`), the features it would compile for without a kernel, its cache's directory and its crash reporter's hook | A profile's loader runs the parser with every option on its command line, on the one profile it loads, compiled for the running kernel without a cache. Kept: the parser, the ABI, and `rc.apparmor.functions`, which the package's maintainer script reads under `set -e`; a test of real dpkg holds the files kept to exactly these (`APPARMOR_KEPT`), documentation, manual pages and translations aside |
| `/usr/lib/systemd/system/getty@.service`, `autovt@.service`, `serial-getty@.service`, `console-getty.service`, `container-getty@.service`, `getty-static.service` and its link in `getty.target.wants`; `getty.target`, `getty-pre.target`, `getty.target.wants` and the link `multi-user.target.wants/getty.target` | systemd's text logins on a console: no atomos machine has one on any console, the serial line among them, and is administered by SSH (the owner, D-20261226-1715). The generator that would start them is masked and logind starts none ([hardening](hardening.md#no-login-at-a-console)). The target they are ordered before, "Login Prompts", and its forerunner go with them (roadmap M4.235): in systemd 257's units only the logins name them, and a boot would otherwise announce the target reached with no login there; `hardening:consoles/login-prompts` holds that systemd knows no such target |
| `su`, `passwd`, `chfn`, `chsh`, `gpasswd`, `chage`, `expiry`, `newgrp` and `sg`, `ssh-keysign`, `dbus-daemon-launch-helper`, `gst-ptp-helper`, each with its shell completion and PAM service | The programs Debian ships set-user-ID, set-group-ID or with file capabilities that nothing on an atomos machine calls ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)): root's claims open a login through `runuser`, no account has a password or an expiry, no group a password, host-based SSH authentication is off, every service of the system bus is started by systemd, and nothing asks for GStreamer's PTP clock. Every other file is laid without the bits, by the build |
| `/usr/lib/udev/rules.d/90-alsa-restore.rules`, `/usr/lib/systemd/system/alsa-restore.service`, `alsa-state.service`, and their links in `sound.target.wants` | alsa-utils' udev rule, which wrote a note through a shell (`/bin/sh -c 'echo ... >> /run/udev/alsa-hda-analog-card'`) as an HD-audio card appeared and then ran `alsactl restore` for the card, and the package's two units of a card's stored state, which restore it at boot and store it at shutdown (`alsa-state.service` only where `/etc/alsa/state-daemon.conf` is). An atomos machine keeps no mixer state across a boot -- its writable layer is memory -- so the restore always found none and initialised the card after an error; the [drivers](drivers.md#sound-cards-set-to-their-initial-state-as-they-appear) module's own rule initialises each card as it appears, by `alsactl init` as a program, and the person's levels are WirePlumber's ([media](media.md); M4.165, [measurement 0405](../measurements/0405-a-sound-card-s-first-sight.md)). No shell program ships (the owner, D-20261223-0745) |

A unit left out this way is not shipped and disabled: there is nothing for
the [image's preset](#a-plain-package-brings-programs) to decide, and nothing
for somebody reading the machine's units to read past.

**Every package's translations are kept**, on every image (the owner,
2026-12-20, amending [Q-055](../QUESTIONS.md#settled)): a machine speaks the
language of its locale, and the atomos Desktop is always fully translated,
its own catalogues and GNOME's ([decision
0105](../decisions/0105-the-message-catalogues-are-ours.md)). Measured on
the examples, the cost in the compressed root is [measurement
0109](../measurements/0109-what-images-leave-out.md)'s.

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
under `/var/log/postgresql`, on every machine the image boots. Nor may a
[service](services.md) start it: a command that runs a PostgreSQL server is
refused, as PostgreSQL runs only through CloudNativePG in k3s (Q-362).

So what may start is declared where systemd itself reads it, in the image's
preset, `/usr/lib/systemd/system-preset/00-atomos.preset`
([systemd.preset(5)](https://www.freedesktop.org/software/systemd/man/257/systemd.preset.html),
[`atomos_modules::systemd::presets`](../../crates/atomos-modules/src/systemd/presets.rs)):
an `enable` line for each unit a module runs, under the module's name --
the machine's own units as the unit builder links them, a package's as the
module that runs it decides it -- and `disable *` last. The first line of all the presets that names a unit
decides it, and the file is named to sort before every other one, so its
last line decides every unit no line above it names -- the presets a
package ships, OpenZFS's `50-zfs.preset` and systemd's own
`90-systemd.preset` among them, are never reached. The links that start a
unit are the preset evaluated, as `systemctl preset` evaluates it, by
atomos's own reader ([`atomos_modulekit::preset`](../../crates/atomos-modulekit/src/preset.rs)):
a unit it disables loses every link under `/etc/systemd/system` that starts
it, in a target's `.wants`, `.requires` or `.upholds` directory or as an
alias; one it enables gets the links its own `[Install]` section asks for,
and the units it names in `Also=` with it. `systemctl preset-all` on a
finished image changes nothing a package ships.

The root's step writes the root's own lines before its packages are
installed: systemd's, which no module installs and every image has --
`remote-fs.target` and `systemd-pstore.service`
([`systemd-unit`](systemd-unit.md)) -- and
`fstrim.timer`, as Debian enables it. After every run of dpkg, this module
applies the preset to the units that run's packages ship, as Fedora's
packages ask `systemctl preset` at their install, whichever module or plain
`packages` list asked for them: what a maintainer script enabled and no
line enables loses its links. A socket, a timer and a path unit count as a
service does. So the root keeps no more than its lines: `apt-daily.timer`,
`apt-daily-upgrade.timer` and `dpkg-db-backup.timer` -- an image updates by
being replaced, and those leave it with the package tooling (Q-402) -- and
e2fsprogs' `e2scrub_all.timer` and `e2scrub_reap.service`, which scrub LVM
snapshots no atomos machine has, are disabled. Not the preset's to decide:
a link to `/dev/null`, which masks a unit; and the links a package ships
under `/usr/lib/systemd/system`, which make a unit part of another
(`dbus.socket`'s).

The links a package's script makes for every person's service manager,
under `/etc/systemd/user` (`pipewire`'s, OpenSSH's `ssh-agent.socket`),
where the image has no preset, are taken back after the same run: a unit
starts in a session only because a module enables it, beside the unit
under `/usr/lib/systemd/user` ([`media`](media.md#what-starts-them)
PipeWire's five).

A module that runs a unit a package ships decides it after its install,
and the unit is enabled in the same call, as its own `[Install]` section
says (`atomos_modules::systemd::presets::enable`); the module also says which units
it decides (`Module::package_units`): `keyboard` the two of
`console-setup`, `networks` NetworkManager's two and Kea's, `drivers` the
Wi-Fi supplicant, `storage` zed and `zfs.target`, which starts it, `time`,
`firewall`, `health` and `ssh` their daemons'. A unit is decided by one module: a
second module's line for it is refused, naming both. And the preset is the
first one systemd reads: a preset another file names to sort before it, in
any of systemd's four directories, or one of its own name in `/etc` or
`/run`, or a mask of it, would decide in its place, and the build refuses
it, naming the file. The units themselves
stay as they were shipped (§12a). At its end the build reads the preset
against the units the packages ship to be enabled, to say once per unit of
a plain package's that it left it disabled -- a
[note](../warnings/package-unit-disabled.md), information, naming the
module that runs the unit, or that none does yet. A unit a module of the
configuration decides is not said, nor one of a package a module's step
installs by name as well -- a `services` entry's. A unit that is not
unpacked at all (above) is enabled by no script and decided by no module,
so nothing is said of it: a plain `unbound` package brings Unbound's
programs and no unit, and the build is silent -- the resolver runs only
through the [unbound](unbound.md) module, which runs it under a unit of its
own.

| Package | What | Where | What the image has instead |
| --- | --- | --- | --- |
| `ssl-cert` | The snakeoil key | `/etc/ssl/private/ssl-cert-snakeoil.key` | Nothing, and nothing made on the machine either (below) |
| `ssl-cert` | The snakeoil certificate | `/etc/ssl/certs/ssl-cert-snakeoil.pem` | Nothing, likewise |
| `ssl-cert` | The link that names the certificate by its hash | `/etc/ssl/certs/<hash>.<n>`, every link there to `ssl-cert-snakeoil.pem` | Nothing, likewise |
| `openssh-server` | The SSH host keys | `/etc/ssh/ssh_host_*` | Nothing; the [ssh](ssh.md) module's `sshd-keygen.service` makes the machine's own under `/run` at every start that finds none -- once, where the vault keeps it |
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

**ssl-cert's snakeoil pair is not made at all** (the cryptography standard of
2026-12-13). What `make-ssl-cert generate-default-snakeoil` makes is a
self-signed RSA-2048 certificate, below the standard's floor and refused by
atomos's own TLS audit, and nothing atomos configures reads it: every
server atomos configures serves the internal CA's certificate.
PostgreSQL's, Dovecot's and Postfix's Debian configurations name the pair; a
program an operator adds that reads it finds none and says so, rather than
serving a certificate nobody can verify. Until 2026-12-13 a unit of atomos's
own made the pair at every start; it went with this rule. On the running
machine, [`hardening:no_snakeoil`](hardening.md) asks that neither the key, the
certificate nor a link to it by its hash is there.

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
| `the_packages_are_installed_by_dpkg_from_what_the_build_handed_it` | `/usr/bin/dpkg --install --force-confold`, from `/var/cache/atomos/packages`, each the work alone — a command, not a shell line |
| `the_extractor_chooses_the_build_fetches_and_dpkg_installs_in_that_order` | For the root: fetched, the essential packages laid, then dpkg; for an install: resolved, fetched, then dpkg (§15.5) |
| `what_dpkg_leaves_out_of_a_package_the_root_does_not_hold_either` | What the extractor lays is held to dpkg's filters: lintian's overrides, old desktop help, manual pages, info manuals and documentation left out, the copyright file and translations kept, a directory or link below the documentation kept as dpkg keeps it for the inclusion |
| `how_a_package_is_installed_is_this_projects_decision` | The filters name no translation, every blocked kernel module by a `path-exclude` of its own, and `wpasupplicant`'s bus policy, `/usr/share/dbus-1/system.d/wpa_supplicant.conf` (decision 0243, point 9), and the manuals by their directories with the copyright file included after the documentation's exclusion (REQ-IMAGE-365); the whole file is held to its golden copy, `tests/golden/apt/dpkg-settings.txt` |
| `apt::tests::the_scripts_no_machine_runs_are_left_out_and_their_neighbours_kept` (unit), `apt::tests::any_name_inside_a_left_out_directory_is_left_out_and_beside_it_kept` (property) | Each filter of the scripts no machine runs leaves out the paths inside it, keeps those beside and above it, and keeps the directory but the message of the day's |
| `apt::tests::the_files_no_machine_runs_are_left_out_and_their_neighbours_kept` (unit) | Each filter of the files no machine runs, or whose work atomos does itself (the owner, D-20261226-1707), leaves out the paths trixie's packages ship inside it and keeps what lies beside it in the same package or directory and the directory above: `pppd`, `wg`, `wpa_cli`, networkd's `*.link` files, `pam_namespace.so` among them (REQ-IMAGE-346) |
| `apt::tests::no_manual_is_unpacked_and_each_package_s_licence_is_kept` (unit), `apt::tests::any_name_under_the_manuals_is_left_out_and_every_copyright_kept` (property) | Every manual page in any language or section, every info manual, every file of a package's documentation, its examples and its registration are left out, and each package's copyright file kept, at any depth; the directories themselves, and what only begins like them, are kept (REQ-IMAGE-365) |
| `apt::tests::dpkg_keeps_every_directory_and_link_below_the_documentation_for_the_licences` (unit) | A directory or a link the filters exclude is kept where its path begins with the inclusion's `/usr/share/doc`, its `/` trimmed as dpkg trims it -- `/usr/share/doc` itself and `/usr/share/doc-base`'s among them -- at any depth, and nowhere else: not a byte short or a byte other, not the manual pages' or the translations' (REQ-IMAGE-365) |
| `a_login_is_greeted_by_the_message_of_the_day_the_image_holds_and_by_nothing_before_it` (QEMU, `crates/atomos-cli/tests/qemu.rs`) | An SSH login on a terminal, a person's and root's, begins with the identity module's greeting as the build wrote it from the machine's `os-release` and `machine-info`; neither `/etc/update-motd.d` nor what pam_motd's shell writes, `/run/motd.dynamic` and `/run/motd.dynamic.new`, is there after the logins |
| `apt::tests::network_manager_s_script_runner_is_left_out_and_its_neighbours_kept` (unit) | NetworkManager's script runner, its unit and its bus files are left out; NetworkManager itself, its privileged helper with its bus policy, the scripts' directory and another service's bus file are kept (REQ-BUILD-718) |
| `a_set_id_program_without_a_caller_is_left_out_and_one_with_a_caller_is_kept` (unit) | Of every file the images' packages ship set-user-ID, set-group-ID or with capabilities, the ones no caller has are left out with their completions and PAM services; `unix_chkpwd`, `mount`, `umount`, `ssh-agent` and `pppd`, which have one, are kept; a file that only shares a name is kept |
| `no_service_starts_while_dpkg_runs_and_no_image_forbids_one_to` | The policy is there, `exit 101`, during every run of dpkg, and gone after it |
| `what_no_caller_can_ask_for_is_on_every_command_line`, `nothing_may_ask_a_question` | The fixed arguments and environment |
| `what_a_system_with_no_package_manager_will_never_read_does_not_ship` | What is listed above is gone; the directories the packages ship stay |
| `asking_for_nothing_installs_nothing_and_writes_nothing`, `a_build_with_nothing_to_choose_packages_from_says_so_rather_than_installing_nothing`, `a_root_of_no_essential_package_is_no_debian_and_is_refused` | The edges, each refused or skipped by name |
| `the_base_module_refuses_a_step_that_is_not_its_root` | A step other than its own that reached it is refused, naming `apt::install` |

`tests/policy.rs` is the same for real, with no network: a root and a
package made in the test by the package writer atomos builds its own
packages with, chosen by the extractor from an index of them, laid and
installed by dpkg in the build sandbox. The root is this machine's static
busybox -- its `dpkg` stands in for Debian's and its shell runs the scripts
-- beside an `invoke-rc.d` that asks the policy as Debian's does. The
package's `postinst` runs `invoke-rc.d daemon start`: dpkg installs it and
its script runs, the service does not start, no `policy-rc.d` is left, and
the same `invoke-rc.d`, run afterwards where nothing forbids it, starts the
service.

`tests/clobbering.rs` covers the anti-clobber check: a replaced file and a file
turned into a link stop the build with the path, the module and `replaceable`
in the message; a path declared replaceable, a file nobody wrote, and a file the
same step wrote are each handled as they should be.

`tests/installs.rs` is the contract between a step and what it installs: every
example, a virtual machine, a desk with every driver category and a joined
network, each built against a sandbox that writes down every
install — and what each step declared is, step by step, what it asked for;
and every example's plan lays its root once, before anything is installed.

The engine's offline tests (`crates/atomos-engine/tests/offline.rs`) build
whole against a signed test archive of their own, served on the loopback:
its root (busybox, `base-files`, `init-system-helpers` and a boot package,
busybox standing in for Debian's dpkg and shell) laid, a package installed,
and the same root laid the slow way -- one dpkg call a package, in the same
order -- and held to the fast one path for path. With a network, `tests/names.rs` builds against the real archive with two
names it has not got among one it has, and the build refuses both before a
single step runs, each with the package that was meant among its nearest.

With a network (the `network` feature), `tests/apt.rs` lays the root from
Debian's packages and installs `tcpdump` into it, in the real sandbox, from
the real mirror — level two: Debian's own tools accept the tree they are
handed. It checks that the package and the dependency nobody named arrived,
that the binary belongs to root, that the setuid bits Debian's packages ship
survived the sandbox, that no `policy-rc.d` is left, that the host's `/proc`
and `/sys` are not in the image, that the resolver the build used is not the
image's, that nothing listed above ships, that no periodic job is enabled and
the cron scripts are neutralised, that installing `dbus` leaves no machine
identity, that `pipewire`'s maintainer script keeps the user unit it enables,
that the shared package pool works, that real dpkg keeps every package's
translations -- coreutils' in the root, a catalogue in a package atomos
built -- and unpacks no blocked kernel module of such a package while the
module beside it arrives, that the wifi image's whole package set (every
package a step of the laptop example's plan installs) with its drivers'
step leaves atomos's the one bus policy that names `fi.w1.wpa_supplicant1`
([drivers](drivers.md#hardening)), that each package named below, each
shipping a file dpkg's filters leave out, is finished by real dpkg with the
file named by the filters and its files in the image exactly its list less
the filters (`what_dpkg_leaves_out_of_packages_that_stay`, REQ-IMAGE-342,
REQ-IMAGE-346, REQ-IMAGE-365, REQ-BUILD-718), and that the same request twice gives the
same tree. The packages named are those of the reference images that ship
a script no atomos machine runs (base-files' message of the day, the SysV
init scripts of chrony, console-setup-linux, dbus, kea-dhcp4-server,
openssh-server, procps, smartmontools, unbound and x11-common, and
x11-common's scripts of an X session); network-manager, with each file of
its script runner; alsa-utils, with its udev rule and its two units of a
sound card's stored state and their links; and, for each pattern of the
files no machine runs or whose work atomos does itself, one package of the
images that ships a file it takes, or more where they differ in kind, not
every such package: chrony, libgcrypt20, libpam-modules,
libpam-modules-bin, libvdpau1, network-manager, openssh-server, openssl,
ppp, systemd, udev, wireguard-tools and wpasupplicant (reportbug's hooks by
libvdpau1's, network-manager's and udev's); and, for the manuals, nftables'
page, an example and the changelog of its documentation, and sed's info
manual, which the root holds (D-20261227-2253-5). `what_dpkg_unpacks`
holds a package atomos built to the same filters: its pages in two
languages and its info manual are not unpacked, of its documentation its
copyright file alone is, and coreutils' copyright is in the root and ls(1)
is not, nor `/usr/share/info` and the index base-files' script would write
there. The same package holds, each of a kind known as it is made, an
empty directory of its documentation, links into it -- one to a file left
out -- a registration's directory and entry, and a link and an empty
directory of the manual pages: dpkg keeps of them exactly what `left_out`
and `reincluded` say. Of Debian's packages above, a directory or link
counts as kept for the inclusion by `reincluded`, its kind known from what
dpkg laid or from the package's list. `tests/machine_unique.rs` builds a whole configuration with
`postgresql-17` as a plain package, whose dependency ssl-cert makes the
snakeoil pair as it is installed: the build succeeds, the audit finds
nothing, and neither the key, the certificate, a link to it nor a unit that
would make it is in the image. Without a network, the catalogue's own tests
take out what each entry names and nothing beside it, write no unit for the
pair, and refuse a path they cannot reach, naming what and whose.

`tests/package_units.rs` (the `network` feature) builds the same plain
`postgresql-17` whole: the server's programs are under
`/usr/lib/postgresql/17/bin`, no unit of `postgresql-17` or
`postgresql-common` is enabled, the image's preset disables
`postgresql.service`, no file is under `/var/log` but `wtmp.db`, and the
build says one note, saying no module runs the unit. Without a network, the
preset reader's own tests read a preset as systemd does and refuse what it
would read otherwise, decide each unit by the first line that names it --
a property test over every order of enable, disable, ignore and globs
against systemd.preset(5)'s rule, its globs matched by `atomos-fnmatch`
with `FNM_NOESCAPE`, held to the C library's fnmatch(3) by that crate's
oracle test -- and make and take the links `systemctl preset` makes and
takes, templates, aliases and `Also=` among them; and
`tests/systemd_presets.rs` asks `systemctl --root` itself the same of trees
made for it, and of the images of the example machines the module tests
build -- the office's two, the CI runner and the lobby's kiosk -- which
`systemctl preset-all --dry-run` leaves as they are (oracles, in the
mechanism stage). The unit builder's own
tests write each module's lines under its name whatever the order, refuse a
unit two modules decide, and take a script's link of a unit no line
enables.

On the booted machine, the claims are made by what installs: `packages:*` and
`hardware:*/installed` ask the image's list of its packages,
`/usr/lib/atomos/packages` (L2) -- the finished image carries no dpkg to ask
([the package tooling](../build/packages.md#6-the-package-tooling-taken-out))
-- and `hardening:not_periodic/<timer>` asks systemd whether each timer is
disabled, or gone with the tooling that shipped it (L3).

## Pitfalls

- **A package that takes one of our files stops the build.** That is the point,
  and the message names the file and who wrote it. Either write what the package
  expects to find there, or — if losing the file is genuinely expected — declare
  it in that module's `replaceable`, where the next reader will ask why.
- **A key a package's script makes is taken out, and made on the machine
  where atomos needs it.** The image never carries the SSH host keys, and the
  machine has its own after its start; ssl-cert's snakeoil pair is made
  nowhere. A key the build's audit finds is one
  the catalogue does not know yet: report the package.
- **Recommends are never installed.** A package that does nothing useful
  without one of its recommends needs that one named as well; the
  [drivers](drivers.md) categories do exactly this for ALSA's routing
  configuration and for `wpasupplicant`.
- **Program messages follow the session's language.** Every package's
  translations are in the image. A service speaks the machine's language
  (`locale`): a machine whose locale is `C.UTF-8` English, one set to
  `de_DE.UTF-8` German, wherever a package has the words. A command-line
  session -- an SSH login, `run0`'s, the Console's shell -- speaks English
  whatever the machine's language, its messages and its formats
  (`LANG=C.UTF-8`, no `LC_*`, no `LANGUAGE`; [decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md) point 6, the
  [locale](locale.md) module); once its block is built (04-personlanguage),
  a person's desktop session speaks the person's language.
- **Every image's packages are the archive's.** The root is laid from the
  same verified indexes as every other package, so a package's version in
  the image is the one the lock list's state names.
- **A cached package step is served only while the archive is as it was.** The
  module says which signed release files to ask and the keyring to check them
  against; when they name other package indexes than when the step was kept, it
  runs again ([the cache](../build/cache.md#what-it-is-stored-under)).
- **There is no release to choose.** Every image is trixie, the one Debian
  this atomos builds on, and an image whose `os-release` says another is
  refused.

## Example

The module takes no parameters, so the examples show what leads to it.

### Minimal

A configuration that asks for no software still installs some — a kernel, the
firewall, the clock, the keyboard's settings — and each of those goes through
this module:

```yaml
# appliance.atomos.yaml
```

### Realistic

Packages the operator named and the packages a hardware category needs, each in
one install, each under the same standards:

```yaml
# workstation.atomos.yaml
locale: de_DE.UTF-8

packages:
  - vim
  - tcpdump
  - git

hardware: [intel_graphics, audio]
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
  — dpkg's configuration, and why it is ours
