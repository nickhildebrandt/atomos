# What every image has without a line saying so

atomos makes nothing in the shadow (CONTRIBUTING §6a, the owner's rule of
2026-10-18): everything that comes into being is declared in the
configuration, or written down and argued. This page is the second half for
everything a build makes that no line of the configuration names — what
every image carries, what a block brings beyond its own fields, and what a
build leaves on the build machine — each with where it is argued. A thing
made that is neither declared nor on this page is a defect.

What follows from a configuration without being written in it is also said
on the command line at every build, as a decision with what it was decided
from ([how a configuration is checked](../../manual/src/concepts/how-a-configuration-is-checked.md)).

## On every image

### Packages

| Package | Why | Argued in |
| --- | --- | --- |
| Every package `Essential: yes` or `Priority: required`, and what it needs | The root, laid first from Debian's own packages, as debootstrap's `minbase` lays one; no image starts from a base image (Q-375) | [`apt`](../modules/apt.md) |
| `linux-image-amd64`, `systemd-boot-efi` | The kernel, and the stub the UKI is assembled on | [`kernel`](../modules/kernel.md) |
| No package: Intel's microcode release and linux-firmware's `amd-ucode/` | The processor's own fixes, loaded before the kernel starts; on every real machine, never on a virtual machine's image ([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md) as amended; roadmap M24.15) | [`kernel`](../modules/kernel.md) |
| No package: linux-firmware's release, and SOF's with a sound card | The firmware the drivers of the machine's network, storage and hardware categories ask for, on every real machine; none on a virtual machine's image, whatever category it names (Q-466; roadmap M24.15), recorded in `/usr/lib/atomos/firmware` | [`kernel`](../modules/kernel.md) |
| `ca-certificates`, `publicsuffix` | The authorities a time server's certificate is checked against, for NTS, and the list an operator is told by, for the time service that keeps the clock TLS, DNSSEC and the journal's times stand on; on an image whose base is laid from the recipes the list is libpsl's recipe output at the same path, from its signed release ([the recipes](recipes.md#a-file-of-the-release-an-install-does-not-lay)) | [`time`](../modules/time.md) |
| `apparmor` | Its parser, the ABI every profile is written against and the functions its maintainer script reads, nothing more: the one loader of the enforced profiles runs the parser at every start, and every machine runs the waiter of the clock synchronised under its own profile, enforced (D-20261230-0038-3, 2026-12-31) | [`hardening`](../modules/hardening.md#enforced-profiles) |
| `nftables` | The firewall, which is always on (§12) | [`firewall`](../modules/firewall.md) |
| `man-db` | The manual, which an administrator on the console reads | [`manuals`](../modules/manuals.md) |
| `smartmontools` | `smartd`, which watches every disk that answers SMART, on real hardware | [`health`](../modules/health.md) |
| `libssl3t64`, `libzstd1`, `liblzma5`, `zlib1g` | What `atomos-node`, every machine's agent, is linked against | [`telemetry`](../modules/telemetry.md) |
| `apparmor` (its parser, the ABI and the functions its script reads, alone) | The parser the one loader of the enforced profiles runs at every start, `atomos-apparmor-profiles.service`: the status agent every machine runs is enforced (decision 0302) | [`hardening`](../modules/hardening.md) |
| `console-setup` | The console's keymap; Debian leaves it to this package | [`keyboard`](../modules/keyboard.md) |
| `dbus` | The system bus every service talks over (Q-165) | [`bus`](../modules/bus.md) |
| `libnss-systemd` | An account systemd makes up for a service, `DynamicUser=`, found by name while it runs; its script writes `systemd` into `/etc/nsswitch.conf` (Q-232) | [`nss`](../modules/nss.md) |
| `systemd-userdbd` | systemd's user database's multiplexer, `/run/systemd/userdb/io.systemd.Multiplexer`, its socket enabled: every account's record -- `/etc/passwd`'s and the ones systemd makes up alike -- in JSON, which every atomos program that names an account asks rather than reading the files ([decision 0317](../decisions/0317-programs-ask-systemd-s-user-database.md)) | [`nss`](../modules/nss.md) |
| `systemd-zram-generator` | Half the memory as compressed swap, made at every boot | [`memory`](../modules/memory.md) |
| `libpam-systemd` | Each login a session logind knows, in a cgroup of its own under `user.slice`; its script puts atomos's profile into every login's session | [`memory`](../modules/memory.md) |

### Accounts

The root's — `root` and those `base-passwd` fixes — and the ones a
package's script makes for itself, by name: `messagebus` (D-Bus) on every
image, and with the block that installs
their package `sshd`,
`unbound`, `_kea`, the groups `netdev` and `pipewire`. atomos writes
their ids from Debian's own lists, never from the build machine
([the accounts Debian makes](accounts.md), [decision
0026](../decisions/0026-the-accounts-debian-makes.md)). atomos itself makes
those `users:` declares and, with the block that needs one, a service
account of its own for a program of atomos's that must own what outlives a
run, each a system account with no password and a group of its own name,
made through the one account module and named in the build's decisions
(CONTRIBUTING §6a, §12b):

| Account | Made by | Where |
| --- | --- | --- |
| `atomos-backup`, `atomos-snapshot`, `atomos-thin`, `atomos-restore`, and a hub's `atomos-receive-<n>` | [`backup`](../modules/backup.md) | a machine whose pools are backed up, or a hub |
| `atomos-receive` | [`updates`](../modules/updates.md) | a machine that takes pushed versions |
| `atomos-quorum` | [`updates`](../modules/updates.md) | a server of a site's cluster that takes pushed versions: its restarts' admission, the renewal of the cluster's turn it restarted on, and its rejoin, which ask the cluster's etcd and keep how each stands past their run |
| `atomos-restart` | [`updates`](../modules/updates.md) | a machine an administrator signs versions for: the restart's wait, which reads logind's sessions and block inhibitors on the system bus until the moment the machine starts again into a version written (M9.63), never root's |
| `atomos-networks` | [`updates`](../modules/updates.md) | a machine that takes pushed versions over a network it binds to a card: the check at every start that the version's own administration and update networks come up, which asks NetworkManager over the system bus -- Debian's bus refuses a user of the moment |
| `atomos-kiosk-screen` | [`kiosk`](../modules/kiosk.md) | a graphical kiosk, its compositor |
| `atomos-feeds`, `atomos-feeds-sets` | [`threats`](../modules/threats.md) | a machine that fetches feeds: the fetcher, and the loader of the firewall's sets |
| `atomos-ingress` | [`ingress`](../modules/ingress.md) | a machine with an interface to attach the XDP program to, for its pins |
| `atomos-node` | [`telemetry`](../modules/telemetry.md) | a machine that ships its journal, for its cursor |
| `atomos-time`, `atomos-time-steer`, `atomos-time-serve` | [`time`](../modules/time.md) | every machine, the time service's synchronising process and its steerer -- the steerer's numbered by its name, which no other account is given, as the journal's retention takes its records by it (decision 0295); a machine that serves time, its server |
| `atomos-authority` | [`authority`](../modules/authority.md) | every machine, atomos's own polkit (decision 0297 point 4) |
| `atomos-resolver-tls` | [`unbound`](../modules/unbound.md) | a machine that serves DNS over TLS: its front, the one account the firewall lets reach Unbound's port of it, which takes the client's address from what connects |
| `atomos-wpa-supplicant` | [`drivers`](../modules/drivers.md) | a machine with a wireless card, for `wpa_supplicant` |
| `atomos-realtime` | [`desktop`](../modules/desktop.md) | a machine with the desktop, for the grant of realtime scheduling (decision 0253) |
| `atomos-drawing`, `atomos-scand` | [`desktop`](../modules/desktop.md) | a machine with the desktop: the unit that finds what it draws with, in the render group, and the scan service, for the keys of the scanners a person confirmed (decision 0224) |

The build holds every image's accounts and groups to exactly these: Debian's
by its tables and the packages installed, the declared ones -- `users`', and
each of the project's own services' with the groups atomos gives their
devices, `atomos-gpio` and `atomos-microphone` ([`services`](../modules/services.md)) --
and atomos's own where their module ran, and refuses an image that holds
another or lacks one ([the accounts Debian makes](accounts.md#what-the-build-holds-the-image-to)).
A service that names none runs with systemd's `DynamicUser=`, an account
that exists only while it runs and is found by name meanwhile (Q-232).

### Files atomos writes

| File | What it says | Argued in |
| --- | --- | --- |
| `/etc/sysctl.d/90-atomos.conf` | The kernel's hardening: about thirty settings, IPv6 off and the kernel's reverse-path filter too, which the firewall does once instead; each one claimed on the running machine | [`hardening`](../modules/hardening.md) |
| `/etc/udev/rules.d/72-atomos-graphics-device.rules` | No person is granted a graphics card's primary node: Debian's `uaccess` tag taken off every `/dev/dri/card*`, so that a card is opened by logind for a session's compositor alone; render nodes keep theirs | [`hardening`](../modules/hardening.md#no-person-holds-a-graphics-card), [decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md) |
| `/usr/lib/systemd/system-preset/00-atomos.preset` | The units the image starts, each under the module that runs it, and `disable *` last: what may start, said where systemd reads it (Q-398) | [`systemd-unit`](../modules/systemd-unit.md), [`apt`](../modules/apt.md#a-plain-package-brings-programs) |
| `/etc/systemd/system-generators/systemd-debug-generator` and `systemd-fstab-generator`, links to `/dev/null` | systemd's generators that write the units, drop-ins and mounts the `systemd.extra-unit.*`, `systemd.unit-dropin.*` and `fstab.extra` credentials carry, which the firmware's SMBIOS table or a hypervisor hands the machine, masked | [`hardening`](../modules/hardening.md#what-the-machine-takes-from-outside-its-image) |
| `/etc/systemd/system-generators/systemd-getty-generator`, a link to `/dev/null`, and `/etc/systemd/logind.conf.d/atomos-consoles.conf` (`NAutoVTs=0`, `ReserveVT=0`) | No text login on any console, the serial line among them (D-20261226-1715): the generator that would start one on the serial console, a hypervisor's or a credential's line masked, and logind starting none on a virtual terminal; what holds a terminal is the declared set `CONSOLES` alone | [`hardening`](../modules/hardening.md#no-login-at-a-console) |
| `/etc/systemd/system/<unit>.d/15-atomos-credentials.conf`, for each of systemd's units that imports credentials | `ImportCredential=` reset: tmpfiles, sysusers, sysctl, udev's loader and journald import none of the credentials the machine was handed | [`hardening`](../modules/hardening.md#what-the-machine-takes-from-outside-its-image) |
| `/etc/systemd/system/debug-shell.service`, a link to `/dev/null` | systemd's root shell on `tty9`, masked | [`hardening`](../modules/hardening.md#systemds-advisories-until-systemd-261) |
| `/etc/systemd/system/systemd-creds.socket.d/15-atomos-varlink.conf`, `systemd-hostnamed.socket.d/` | Two Varlink sockets root's alone until systemd 261 | [`hardening`](../modules/hardening.md#systemds-advisories-until-systemd-261) |
| `/etc/ssl/openssl.cnf`, and `/usr/lib/ssl/openssl.cnf` a link to it | The machine's TLS for every program that speaks it through OpenSSL and says nothing of its own: TLS 1.3 at the least, its two suites of 256 bits and the groups, the hybrid first; no provider, no include; neither path unpacked by dpkg; what a program that says nothing offers asked on the running machine (`system:openssl-policy`) | [`openssl`](../modules/openssl.md) |
| `/etc/systemd/system/systemd-bootctl.socket.d/15-atomos-stopped.conf`, `systemd-sysext.socket.d/` | Two of systemd's sockets that start early, without systemd's default dependencies, stopped by the machine's stop (`Conflicts=` and `Before=shutdown.target`): a start of either still queued as the stop begins is cancelled, not made with the machine half stopped | [`hardening`](../modules/hardening.md#stopped-with-the-machine) |
| `/etc/nftables.conf` | The ruleset: closed, and opened in single named points | [`firewall`](../modules/firewall.md) |
| `/etc/sysctl.d/80-atomos-connections.conf`, `/etc/modules-load.d/atomos-conntrack.conf`, and on a machine that carries others' connections `/etc/atomos/connection-share` | The connection tracker's table: 131072 entries, or 6 % of the memory, which `atomos-connection-table` works out at every start into `/run/sysctl.d/81-atomos-connection-table.conf`, after the least the image's file holds; where the machine carries others' connections, an idle one remembered two hours and four minutes; where a port is proxied, no connection taken up in its middle, which the SYN proxy needs, and the receive buffers its window scale is derived from; where the machine dials a PPPoE session, each connection's packets, bytes and start counted for the session's renewal; its module loaded at boot so that they are applied | [`firewall`](../modules/firewall.md) |
| `/etc/atomos/time.yaml`; `atomos-time.socket`, `atomos-time.service`, `atomos-time-steer.socket`, `atomos-time-steer.service`, `atomos-time-wait.service`, `atomos-time-synchronised.service` and `atomos-time-synchronised.target`; `/etc/apparmor.d/atomos-time-synchronised`, loaded by `atomos-apparmor-profiles.service` | On every machine: where the clock comes from — the routers of its networks first, then PTB's, Netnod's, BEV's, TimeNL's and Cloudflare's servers over NTS, or `time.servers` —, the image's date as the earliest the clock is set to, and the hypervisor's clock on a virtual machine; the synchronising process with no capability, the steerer with `CAP_SYS_TIME` alone, the time service's interface `de.ts13.atomos.Time` on a socket systemd listens on from the start of the boot and everyone may ask, `time-sync.target` reached once the time service says the clock is set, and `atomos-time-synchronised.target` once it says the clock synchronised, however late (amended 2026-12-30, D-20261224-1329-4: the kernel's word, a status file and marker files before), its waiter under its own `AppArmor` profile, enforced, which its loader loads before it (D-20261230-0038-3, 2026-12-31) | [`time`](../modules/time.md) |
| `/usr/lib/clock-epoch`, empty, dated the image's date; `/var/lib/systemd/timesync/`, the time service's | On every machine: the least time PID 1 starts the clock at (Q-244), and where the time service keeps the last time its clock was known synchronised, which it raises the clock to as it starts -- on the pool where there is one, never waited for | [`time`](../modules/time.md#the-clock-at-start) |
| `atomos-time-serve.socket`, `atomos-time-serve.service`; `/etc/atomos/credentials.d/atomos-time-serve` | On a machine that serves time to a network: the server, `atomos-time serve`, on sockets systemd binds at each served address -- NTP on 123, and NTS's key exchange on 4460 where the instance has a domain and the vault opens at boot -- open to the served networks alone, under an account of its own with no capability; and the keyring's table that issues it its certificate | [`time`](../modules/time.md#the-server) |
| `/usr/lib/atomos-authority/table.json`; `/usr/share/dbus-1/system.d/atomos-authority.conf`, `/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service`; `atomos-authority.service` | On every machine: the image's polkit actions compiled into the authority's table at build, the system bus's policy that lets the authority's account alone own polkit's name, and the file that has the bus start it, through systemd, for the name's first call | [`authority`](../modules/authority.md) |
| `/etc/udev/rules.d/70-atomos-ptp-kvm.rules` | On a virtual machine's image: the hypervisor's clock readable by the time service's group, which Debian leaves root's alone | [`time`](../modules/time.md) |
| `/etc/systemd/system.conf.d/90-atomos-watchdog.conf` | systemd keeps the hardware watchdog, a minute, where the machine has one | [`health`](../modules/health.md) |
| `/etc/smartd.conf`, `/etc/default/smartmontools` | What `smartd` watches -- every disk, read alone, none changed -- and that it keeps waiting where there is no disk | [`health`](../modules/health.md) |
| `/etc/systemd/zram-generator.conf` | Half the memory as compressed swap, zstd | [`memory`](../modules/memory.md) |
| `/etc/udev/rules.d/59-atomos-zram.rules` | udev neither watches nor probes the compressed swap's device, so that its stop can reset it | [`memory`](../modules/memory.md) |
| `/etc/systemd/system/user.slice.d/20-atomos-logins.conf`, `/etc/systemd/system/session-.scope.d/20-atomos-login.conf`, `/etc/systemd/system/user-.slice.d/20-atomos-account.conf` | Every login together holds a quarter of the memory, each a fifth and each account a quarter, none of it in swap (Q-229); with a desktop session, every login together three fifths and three twentieths more in swap, protected from the machine's background work (measurement 0193) | [`memory`](../modules/memory.md) |
| With a seat session: `/etc/systemd/system/system.slice.d/20-atomos-services.conf`, `/etc/systemd/system/user-<id>.slice.d/30-atomos-seat-account.conf` for each account it runs its programs as -- a desktop session's people, a kiosk's `user` --, `user-<id>-session.slice.d/30-atomos-seat-account.conf` for each of a desktop session's people, and `20-atomos-survives.conf` over `systemd-logind.service`, `systemd-journald.service`, `NetworkManager.service`, `atomos-time.service` and `atomos-time-steer.service` | The services guaranteed 8 % of the memory, and each that must survive its measured working set; the seat session's account holding what every login together may (measurement 0193) | [`memory`](../modules/memory.md), [`desktop`](../modules/desktop.md), [`kiosk`](../modules/kiosk.md) |
| `/etc/systemd/system/base.slice`, `/etc/systemd/system/workload.slice`, `/etc/systemd/system/init.scope.d/50-atomos-cpu.conf` | The base's slice, under which every base layer's slice is, and the workload's, bounded in its processes, and each's share of a busy processor, and the service manager's share, the base's; `atomos-init` lays the base's floor of memory and the workload's bounds of memory and swap over them at every start, under `/run` | [`layers`](../modules/layers.md) |
| `/usr/share/pam-configs/atomos-logins`, `/etc/security/namespace.conf` | `pam_namespace` in every login's session, and a `/tmp`, `/var/tmp` and `/dev/shm` of each login's own, a tenth of the memory each | [`memory`](../modules/memory.md) |
| `/usr/share/pam-configs/atomos-persons-mask` | `pam_umask umask=0077 nousergroups` after Debian's own in every login's session of an id in the persons' range: what a person's programs make is theirs alone (REQ-PERM-295); laid by the memory module's step, before its package's script puts the profiles into Debian's sessions | [`users`](../modules/users.md) |
| `/etc/pam.d/runuser-l`, `/etc/pam.d/other` | Root's login into an account is every login's; PAM's fallback refuses every service without a stack of its own at each facility and says so to the journal (`pam_warn`, `pam_deny`), libpam-runtime's never unpacked, and the build refuses an image that carries Linux-PAM without it, and one with a session's service that has no stack (REQ-LOGIN-192) | [`memory`](../modules/memory.md) |
| `/etc/systemd/journald.conf.d/` `syslog.conf`, `atomos.conf` | Everything in the journal, kept where and as long as decided | [`journal`](../modules/journal.md) |
| `/etc/default/keyboard`, `/etc/vconsole.conf` | The keymap — `us` unless `keyboard` says | [`keyboard`](../modules/keyboard.md) |
| `/etc/systemd/system/keyboard-setup.service.d/15-atomos-stopped.conf`, `console-setup.service.d/` | The console's two units, which Debian lays without systemd's default dependencies, stopped by the machine's stop (`Conflicts=` and `Before=shutdown.target`): a start still queued as the stop begins is cancelled | [`keyboard`](../modules/keyboard.md) |
| `/etc/locale.conf`, `/etc/default/locale` | The locale — `C.UTF-8` unless `locale` says | [`locale`](../modules/locale.md) |
| `/etc/localtime` | The zone — UTC unless `timezone` says | [`timezone`](../modules/timezone.md) |
| `/etc/hostname`, `/etc/hosts` | The name — the configuration's `name` unless `hostname` says | [`hostname`](../modules/hostname.md) |
| `/usr/lib/os-release`, `/etc/atomos/target` | What the image is and what it was built for; `/etc/machine-id` emptied, the D-Bus one a link to it | [`identity`](../modules/identity.md) |
| `/etc/dpkg/dpkg.cfg.d/99-atomos`, `/etc/apt/apt.conf.d/99-atomos.conf`, `/var/log/{dpkg,alternatives,fontconfig}.log` as links to `/dev/null` | How packages were installed, and logs of nothing | [`apt`](../modules/apt.md) |
| `/etc/ld.so.cache`, fontconfig's, the icon themes', GSettings', GIO's, the MIME types' and gdk-pixbuf's caches, `/var/lib/systemd/catalog/database`, `/etc/.updated`, `/var/.updated` | The caches the image's own seven builders make, and the journal's catalogue atomos makes, over the finished tree once the package tooling is out; and the stamps that keep systemd from making the linker's cache and the catalogue again at every start | [the image's caches](image-caches.md) |

A directory a file is written into and that is not there is made too, root's
and `0755`, as `install -D` makes it: `/etc/atomos/` and the drop-in
directories of units, among others ([the tree](../../crates/atomos-modulekit/src/rootfs.rs)).

### Units

| Unit | State | Argued in |
| --- | --- | --- |
| `nftables.service` | enabled, for `sysinit.target` as its unit says | [`firewall`](../modules/firewall.md) |
| `atomos-time.socket`, `atomos-time.service`, `atomos-time-steer.socket`, `atomos-time-wait.service`, `atomos-time-synchronised.service` | enabled, on every machine: the time service's interface, its socket systemd's, the synchronising process as the account `atomos-time`, handed that socket, the steerer started by its socket, the wait that reaches `time-sync.target` where anything can set the clock (a server it reaches, or the hypervisor's), and the waiter with no bound whose success reaches `atomos-time-synchronised.target` | [`time`](../modules/time.md) |
| `atomos-time-serve.socket`, `atomos-time-serve.service` | enabled, on a machine that serves time: the server as the account `atomos-time-serve`, handed its sockets by the socket unit | [`time`](../modules/time.md#the-server) |
| `dbus.service` | as Debian ships and enables it, on every image now | [`bus`](../modules/bus.md) |
| `atomos-authority.service` | started by the system bus for polkit's name's first call, on every machine: atomos's own polkit as the account `atomos-authority` | [`authority`](../modules/authority.md) |
| `smartmontools.service` | enabled, under a hardening drop-in; skipped by its own condition on a virtual machine | [`health`](../modules/health.md) |
| `atomos-node-health.service` | enabled: the temperatures, the fans and the memory controllers' error counters watched, each change said once, by `atomos-node-health`, a user of the moment granted nothing | [`health`](../modules/health.md) |
| `atomos-node-status.service`, `atomos-node-status.socket` | enabled, on every machine: the machine judged by the runtime catalogue's checks once a minute and as soon as the time service says how the clock stands over its interface, and its status answered as `de.ts13.atomos.Status` on systemd's socket, every user's, each caller told its tier | [`telemetry`](../modules/telemetry.md#the-machines-status) |
| `atomos-power.socket`, `atomos-power.service` | enabled, on every machine whatever its image: the power service, `/usr/lib/atomos/atomos-power`, at boot and on its socket -- the power profiles, the low battery's hold of power-saver and the empty battery's power-off, each where the hardware has it; elsewhere it writes nothing and says `defaults` (Q-631) | [`sleep`](../modules/sleep.md) |
| `systemd-zram-setup@zram0.service`, `dev-zram0.swap` | made at boot by the generator from its file | [`memory`](../modules/memory.md) |
| `fstrim.timer` | enabled, as Debian enables it: the root's own line in the preset | [`apt`](../modules/apt.md) |
| `apt-daily.timer`, `apt-daily-upgrade.timer`, `dpkg-db-backup.timer` | disabled by the preset: an image updates by being replaced | [`apt`](../modules/apt.md) |
| `man-db.timer`, `man-db.service` | not in the image: dpkg leaves them out of `man-db`, as the index is made with the image and nothing changes the pages after | [`manuals`](../modules/manuals.md) |
| `e2scrub_all.timer`, `e2scrub_reap.service` | disabled by the preset: they scrub and reap LVM snapshots, which no atomos machine has | [`apt`](../modules/apt.md) |
| `keyboard-setup.service`, `console-setup.service` | enabled, for `sysinit.target` and `multi-user.target`: the console's keymap, font and layout | [`keyboard`](../modules/keyboard.md) |
| `getty@.service`, `autovt@.service`, `serial-getty@.service`, `console-getty.service`, `container-getty@.service`, `getty-static.service` | not in the image: dpkg leaves systemd's text logins out, as no console has one (D-20261226-1715) | [`apt`](../modules/apt.md), [`hardening`](../modules/hardening.md#no-login-at-a-console) |
| `remote-fs.target`, `systemd-pstore.service` | enabled, as systemd's script enables them: systemd's own lines in the preset; `systemd-pstore` told to write a panic's record into the journal and take it out of the firmware's store | [`systemd-unit`](../modules/systemd-unit.md), [`health`](../modules/health.md) |
| every other unit a package ships to be enabled | disabled by the preset's last line, `disable *`: a service runs only through a module (Q-398) | [`apt`](../modules/apt.md#a-plain-package-brings-programs) |
| every unit a package's script enabled for every person's service manager (`/etc/systemd/user`: `ssh-agent.socket`, PipeWire's filter chain) | disabled, its link taken back: a unit runs in a session only through a module (Q-398) | [`apt`](../modules/apt.md#a-plain-package-brings-programs) |
| `pipewire.socket`, `pipewire-pulse.socket`, `pipewire.service`, `pipewire-pulse.service`, `wireplumber.service` | enabled for every person, by the unit builder, under `/usr/lib/systemd/user`, wherever there is sound: Debian's own links taken back as every package's are | [`media`](../modules/media.md) |
| every unit `invoke-rc.d` and `deb-systemd-invoke` start | not forbidden: no `/usr/sbin/policy-rc.d` is in the image, which `system:services/no_start_policy` asks; atomos's own forbids them only while dpkg runs in the sandbox (M15.30) | [`apt`](../modules/apt.md) |

### The boot

- **The kernel's command line**: `atomos.upper_size=50%`; only signed modules
  (`lockdown=integrity module.sig_enforce=1`), and of those none of the 68
  nothing atomos builds needs, refused by the kernel by name
  (`module_blacklist=`, [the blocklist](../modules/hardening.md#the-blocklist))
  -- and not shipped either: the image's kernel carries none of their files
  ([`kernel`](../modules/kernel.md#no-module-that-is-blocked-and-none-that-needs-one));
  memory wiped as it is handed
  out and given back, caches unmerged, free pages shuffled, no forced writes
  through `/proc/<pid>/mem`, KFENCE sampling, devices through a strict IOMMU
  ([every word](../modules/hardening.md#the-kernels-command-line)); the
  firmware's variable store as where a kernel that panics writes its record,
  `pstore.backend=efi_pstore` ([`health`](../modules/health.md)); the most
  process IDs, `sysctl.kernel.pid_max=4194304`, set before the first
  program ([`layers`](../modules/layers.md)); and the
  serial console for a virtual machine or a test ([the UKI](../output/uki.md)).
- **The initramfs**: `atomos-init`, the three modules it loads, early
  microcode for both vendors where the machine takes it, and no shell and no
  program but `atomos-init` and the loader and libraries it names
  (D-20261224-1352, [the initramfs](../output/initramfs.md)).
- **The machine ID** on the ESP the machine booted from, `EFI/ATOMOS/MACHINE.ID`,
  made at the first boot and kept ([`atomos-init`](../boot/atomos-init.md#the-machines-id));
  on a machine with a pool, the **host ID**, `/etc/hostid`, is made of it at
  every boot ([its host ID](../boot/atomos-pools.md#the-machines-host-id)).
- **`atomos-time`**, as `/usr/lib/atomos/atomos-time`, on every machine:
  the time service, whose units keep the clock on every machine and serve
  it where the machine runs a network, and whose `wait` is how a unit that judges by the clock waits
  for it to be set, asking the time service's interface
  ([decision 0207](../decisions/0207-the-time-service.md)).
- **`atomos-node`**, as `/usr/lib/atomos/atomos-node`, on every machine:
  the agent, which judges the machine and answers its status
  ([decision 0302](../decisions/0302-what-a-machine-says-of-itself.md)),
  and ships its journal where the project names a receiver.
- **`atomos-setup`**, as `/usr/lib/atomos/atomos-setup`, in every image:
  atomos Setup's install program, which installs the image the machine
  started from onto the disks its settings name, run by
  `atomos-setup.service` once `atomos-setup.target` is reached
  ([setup](../modules/setup.md), roadmap M8.29).
- **`atomos-power`**, as `/usr/lib/atomos/atomos-power`, on every machine:
  the power service, which keeps the power profiles and powers the machine
  off on an empty battery, whatever the image ([sleep](../modules/sleep.md),
  [decision 0202](../decisions/0202-atomos-s-own-power-service.md)).
- **`atomos-authority`**, as `/usr/lib/atomos/atomos-authority`, on every
  machine: atomos's own polkit, which logind, systemd and every mechanism
  ask on the system bus
  ([decision 0297](../decisions/0297-one-protected-dialog-for-every-secret-and-approval.md)
  point 4).
- **`atomos-pools`**, as `/usr/lib/atomos/atomos-pools`, where the machine
  has a pool: the check of its members that the unit creating the pool at
  the first start asks ([atomos-pools](../boot/atomos-pools.md)).
- **`atomos-feeds`**, as `/usr/lib/atomos/atomos-feeds`, where the
  machine fetches feeds: the fetcher, loader and settler of the DNS threat
  feeds the resolver refuses names by (decision 0089), and of the lists the
  firewall drops and narrows by, which a machine that forwards fetches
  whatever its resolver's protection (decision 0092).
- **`atomos-ingress`**, as `/usr/lib/atomos/atomos-ingress`, where the
  machine has an interface to attach the XDP program to: run by the units
  that load the program the `ingress` module compiled, attach it in front
  of the network stack, tell it the clients that hold a lease, and judge
  at every boot whether each network is protected and served (decision 0086).
- **`atomos-lease-names`**, as `/usr/lib/atomos/atomos-lease-names`, where
  the machine hands addresses out: the service that reads Kea's leases,
  holds each to what a lease on its network may be named, and tells the
  resolver the names over its control socket (decision 0076).
- **`atomos-unbound-reload`**, as `/usr/lib/atomos/atomos-unbound-reload`,
  where the machine runs its own resolver: Unbound's reload, which its unit
  runs -- the resolver told to read its configuration again over its
  control socket, and the reload done once it answers again with it
  (decision 0313). No image carries Debian's `unbound-control`.

## What a block brings beyond its fields

| Block | Also brings | Argued in |
| --- | --- | --- |
| `networks` | `network-manager` and `iproute2` (and `ppp` for PPPoE), `NetworkManager.service` and `NetworkManager-wait-online.service` enabled — the latter so that a unit asking for `network-online.target` waits for the networks; not its script runner, which dpkg leaves out of the package with its unit and the bus's files for it, as no package the modules install gives it a script to run; its drop-ins, `/etc/resolv.conf` pointed at the resolver the role decides; interface names nobody wrote: `<network>_port`, `<network>_vlan` for PPPoE, `<network>-wg` beside a wire | [`networkmanager`](../modules/networkmanager.md), [`networks`](../modules/networks.md) |
| a `provider` network | Unbound answering DNS on it, and over TLS on TCP 853 through `atomos-resolver-tls.service` once the keyring has issued it its certificate (Q-634), and Kea DHCP where a range is written, `atomos-time serve` serving it the time — the openings for UDP and TCP 53, TCP 853, UDP 123, TCP 4460 where NTS is served, UDP 67 with a range, and an echo answered there, each with a rate per client; the `clients` forwarding (Q-199) | [`unbound`](../modules/unbound.md), [`kea`](../modules/kea.md), [`firewall`](../modules/firewall.md) |
| `ssh` | `openssh-server`, its units and drop-ins, TCP 22 opened where `reachable_from` says; the host key made at the first boot and kept in the device vault where there is a pool | [`ssh`](../modules/ssh.md) |
| `wireguard` | UDP 51820 unless written on the public network, the firewall's loose reverse-path filtering on the tunnel and proxy ARP on the wire beside it | [`wireguard`](../modules/wireguard.md), [`firewall`](../modules/firewall.md) |
| an end of a project's link between sites | `iputils-ping`; the link's tunnel and its port on the public network, as an access's; what its networks and the other site's send each other let through, and the other end's echo to this one | [`wireguard`](../modules/wireguard.md), [`firewall`](../modules/firewall.md) |
| `vault` opening at boot | `atomos-keyring` and its unit, `libssl3t64` and the TPM Software Stack (`libtss2-*`) it is linked against, the vault file, the device vault's dataset and mount on the first pool, and the vault's gate, `atomos-vault-opened.service`; with `unlock: passphrase`, `atomos-ask-password-serial.service` asking on the serial line, started by its path unit while a question is there; with `unlock: tpm`, the keyring's units started before `sysinit.target` with the TPM's device and decision 0065's barrier on `systemd-pcrphase-sysinit.service` | [`keyring`](../modules/keyring.md), [`atomos-keyring`](../boot/atomos-keyring.md), [decision 0031](../decisions/0031-the-vault-opened-at-boot.md) |
| `storage` | OpenZFS, built and signed for the kernel (`atomos-openzfs`), loaded at boot with its ARC's share; each pool's import unit, its key's where it is encrypted, `zed` confined, a scrub, a trim, a health check and a room check per pool, each as root; `/dev/zfs` root's alone by `/etc/udev/rules.d/91-atomos-zfs.rules`, but where the backup acts on the pools (`zfs-device-open`); the datasets `atomos-keyring` and `atomos-journal` on the first pool, with their mounts | [`storage`](../modules/storage.md), [`zfs`](../modules/zfs.md), [`journal`](../modules/journal.md) |
| `kiosk` | on a graphical display the atomos Desktop's compositor alone, `/usr/lib/atomos/atomos-compositor`, and what it runs on (`libinput10`, GBM, EGL, GLES, Mesa's drivers, `xkb-data`) -- no shell and no app of the desktop's; on the console nothing; `chromium` for a page, `libpam-systemd`, its PAM file, Chromium's managed policy, `/var/lib/atomos-kiosk` and `/run/atomos-kiosk` | [`kiosk`](../modules/kiosk.md) |
| a clock served over NTS from the internal CA on any machine of the project | on every machine of the project, `ca-certificates`, the instance's root in `/usr/local/share/ca-certificates/` and in the bundle every client reads | [`trust`](../modules/trust.md) |
| `dyndns` | `atomos-dyndns` and its unit, `libssl3t64` it is linked against, `ca-certificates` for HTTPS | [`dyndns`](../modules/dyndns.md) |
| a machine that takes updates (`updates`, an administrator of the project) | `atomos-receive`, the receiver's account; `systemd-boot`'s boot counting, `libssl3t64` and `tpm2-tools`; the receiver's socket units and TCP 7443 opened where `updates.reachable_from` says, for the versions an administrator pushes over mutual TLS | [`updates`](../modules/updates.md) |
| `hardware: wifi` | the wireless country: the site's `country`, else the time zone where it is one country's alone | [`drivers`](../modules/drivers.md) |

## On the build machine

| What | Where | Argued in |
| --- | --- | --- |
| The images, their manifest and their CycloneDX bill of materials | the working directory, each written whole beside its name and synced before it takes it (CONTRIBUTING §5d rule 52) | [the command line](../../manual/src/reference/commands.md), [the record](manifest.md) |
| The cache: steps, blobs, packages, sandboxes and their locks | `${XDG_CACHE_HOME:-~/.cache}/atomos/` | [the cache](cache.md), [the sandbox](sandbox.md) |
| The prober's image and a test's run directory | under the cache, `prober/` and `test/<pid>/`; the run directory removed when the test passes, and kept with what both machines said when it fails | [`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md) |
| The keys directory | `<configuration>.keys/`, made when a build first generates a key — `0700` | [decision 0013](../decisions/0013-generated-key-material.md) |
| A probe that the keys directory can be written | `<configuration>.keys/.atomos-probe-<pid>`, made and removed at once | the same |
| A file atomos changes -- a vault, the project's file, an administrator's key -- being written | `.atomos-edit.<id>.staged.<name>` beside it, renamed over it when it is whole; where several are written together, `.atomos-edit.<id>.joined.<name>` and the journal `.atomos-edit.<id>.journal` beside the first, which the next command finishes after a crash | [decision 0101](../decisions/0101-the-configuration-editor.md) |
| The key what atomos writes beside a file is sealed under, so that nothing a repository brings under those names is taken for its own | `${XDG_STATE_HOME:-~/.local/state}/atomos/journal.key`, `0600` in a directory at `0700` | [decision 0101](../decisions/0101-the-configuration-editor.md), [`write-foreign`](../warnings/write-foreign.md) |
