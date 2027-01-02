# Modules

A module is a prefabricated building block. Someone describing a system picks
modules; they do not program (principle 2).

Every module has a page here. The page is not generated from the code — it is
written for a human who wants to use the module and needs to know what it will
do to their system. CI fails when a module has no page, and when a schema field
appears in the code but nowhere in [the schema's pages](../schema/README.md)
(CONTRIBUTING.md §8).

The files the pages' examples copy -- a `from:` names a file that exists --
are [`fixtures/`](fixtures/README.md).

## What a page contains

| Section | Content |
| --- | --- |
| Summary | What the module does, in two or three sentences |
| Parameters | Every field: type, default, whether required, what it means |
| Prerequisites | Which other modules must run first, and why |
| Declared ports | What it registers with the firewall, and from which network it can be opened |
| Hardening | Which directives it applies and which it deliberately does not |
| Cut to atomos | For a module that runs a daemon, Debian's own settings and the journal: what was read, what was decided for security, stability and speed, the measurement, and when it was last checked ([§12e](../../CONTRIBUTING.md#12e-every-service-is-cut-to-atomos)) |
| Tests | Every assertion it brings, with its level and what that level proves |
| Pitfalls | The things that cost someone an afternoon |
| Example | Minimal, then realistic |
| See also | The neighbouring modules |

## Index

The catalogue modules — the prefabricated blocks somebody picks from — arrive in
phase 7, and the list they start from is in the
[master prompt](../planning/master-prompt.md), section 14. What exists now is
the layer underneath them: the **base modules** shared logic lives in
([§5a](../../CONTRIBUTING.md)), and the small user-facing modules that call
them.

| Module | What it is | Asked for by |
| --- | --- | --- |
| [`system-file`](system-file.md) | The one place a system configuration file is written: where it goes, who owns it, which mode | Every module that writes into `/etc` |
| [`systemd-unit`](systemd-unit.md) | The one place a unit is written, with the §12 hardening baseline built in | Every module that runs something |
| [`account`](account.md) | The one place a user or a group comes into existence: no password, a group of its own, a home nobody else can read | `users`, and every module that needs an owner |
| [`signer`](signer.md) | The device signer, the one program that uses a key in the TPM: its admissions, its account, its early socket and its unit, given the TPM through its role; none where no unit asks it (roadmap M4.69) | A module whose unit asks the signer -- none yet; the journal's sealer first |
| [`hostname`](hostname.md) | What the machine calls itself, and what it answers to: `/etc/hostname` and `/etc/hosts` | `hostname`, `domain` |
| [`identity`](identity.md) | What the image says it is, to somebody who has only the image | `name`, `description` |
| [`timezone`](timezone.md) | One link, to the zone the C library reads | `timezone` |
| [`keyboard`](keyboard.md) | One layout, written for the console and for everything else | `keyboard` |
| [`sleep`](sleep.md) | How a machine's power is managed: the power service, `atomos-power`, on every machine whatever its image -- the power profiles, the low battery's hold of power-saver and the empty battery's power-off, each where the hardware has it, on a socket systemd holds for it (decision 0202, Q-631) -- and whether the machine may sleep: lid, keys and idling ignored, every kind of sleep refused | `sleep` |
| [`locale`](locale.md) | One file under two names, because systemd and PAM look in different places | `locale` |
| [`updates`](updates.md) | A new version written into the other slot, its boots counted, the one before started again where it never completes a boot | Nothing — every machine on a disk |
| [`users`](users.md) | An account from a name, its groups and its keys | `users` |
| [`files`](files.md) | What the operator shipped beside the configuration, copied byte for byte | `files` |
| [`apt`](apt.md) | The one place a Debian package is installed, and the only module that runs somebody else's program | Every module that needs software in the image |
| [`packages`](packages.md) | What a system needs, written down as a list of names | `packages` |
| [`drivers`](drivers.md) | The hardware a machine has, in six coarse categories: the packages a category needs, for graphics the video path without a display server, for a radio the country it may transmit in and its supplicant confined, and for Bluetooth BlueZ confined under a pairing policy | `drivers` |
| [`unbound`](unbound.md) | The one place a network this machine runs is answered names, validated, and where the machine asks about everything else, over TLS where it says | `networks`, and whatever serves a network later |
| [`kea`](kea.md) | The addresses a network this machine runs hands out, with its router, resolver and clock, and the names of the leases told to Unbound; on a router pair, the leases shared with the partner through Kea's own failover, in hot standby over mutual TLS (decision 0128; a pair refused until roadmap M21.11) | `networks`, and whatever serves a network later |
| [`backup`](backup.md) | A site's machines backed up by ZFS raw sends, pulled by the site's hub, which holds no key: snapshots at one moment, bookmarks, sends raw alone, receives without rollback, every part an account of its own with ZFS's delegated powers (Q-454) | a pool's `holds`, and the project's `backup` |
| [`health`](health.md) | The machine watches its own hardware: `smartd` over every disk that answers SMART, on real hardware, confined to reading the disks (V5) | Nothing — a machine that does not say its disk is failing is not one this project builds |
| [`manuals`](manuals.md) | The documentation in the image is documentation somebody can read: the reader, and no nightly rebuild of an index nothing changes | Nothing — a machine where `man nft` does not work is not one this project builds |
| [`bus`](bus.md) | The system bus every service talks over, Debian's `dbus`, on every image (Q-165) | Nothing — a machine without its bus is not one this project builds |
| [`aosh`](aosh.md) | The atomos Shell, `aosh`, on every image: the program at `/usr/bin/aosh`, the language's data at `/usr/share/aosh` and the system's configuration at `/etc/aosh`, laid by the build where the table of programs places them; who logs in with it is the account module's (D-20261223-0301) | Nothing — every image carries the Shell |
| [`setup`](setup.md) | atomos Setup's boot: the target the UKI's second profile starts into, `sysinit.target` alone and isolated to, as `rescue.target` is | Nothing — every image carries atomos Setup |
| [`nss`](nss.md) | The accounts systemd makes up, found by name: Debian's `libnss-systemd`, on every image (Q-232) | Nothing — an account nothing can name is one nothing can say who it is |
| [`openssl`](openssl.md) | The machine's one OpenSSL configuration, rendered from the cryptography standard: TLS 1.3 as the floor, its suites and groups, for every program that says nothing of its own (roadmap M4.25) | Nothing — a machine whose TLS is OpenSSL's defaults is not one this project builds |
| [`memory`](memory.md) | Half the memory as compressed swap, zRAM with zstd, made at every boot by systemd's generator; every login a session holding a fifth of the memory, each account a quarter, in `user.slice`, which holds a quarter -- with a seat session, a desktop session or a kiosk, all but the services' floor, three fifths and three twentieths in swap, the services guaranteed their share -- and a `/tmp`, `/var/tmp` and `/dev/shm` of each login's own, a tenth each | Nothing — a machine whose memory fills with what it wrote and stops is not one this project builds, nor one a login can take down |
| [`layers`](layers.md) | The base -- storage, network, keys, the agent -- in `base.slice` under a floor of memory, and everything above it in `workload.slice`, bounded, throttled and its swap bounded below what the machine has, the base ahead on a busy processor; every unit placed by the layer it is written with (decision 0152) | Nothing -- a machine whose network starves for what runs above it is not one this project builds |
| [`networkmanager`](networkmanager.md) | The one place the network backend is installed and settled: the keyfile plugin, and never a connection nobody declared | `networks`, and whatever brings up a network later |
| [`networks`](networks.md) | What this machine is on each network, and — where its wiring is known — the profiles that bind each to its socket | `networks`, `dns` |
| [`firewall`](firewall.md) | Closed on every machine, and the package that enforces it | Nothing — the firewall is not optional |
| [`kernel`](kernel.md) | What the machine boots, the stub that starts it, and on a real machine the firmware its drivers ask for and both vendors' microcode, laid from their projects' releases into the image the UKI is made from | Nothing — a machine that cannot start is not one this project builds |
| [`ssh`](ssh.md) | Remote access: keys only, nothing forwarded, and no host key that was made at build time | `ssh` |
| [`time`](time.md) | The clock on every machine, and a time server on the networks it runs | Nothing — time is not a field |
| [`hardening`](hardening.md) | The kernel settings every image gets — its command line and its sysctls — the one the role decides, and the modules no machine may load | Nothing — §12 is not a block |
| [`storage`](storage.md) | The image's half of the pools: the tools, and a mount unit per dataset that fails within seconds when the pool is not there | `pools` |
| [`kiosk`](kiosk.md) | One page or one program on the screen, as one account: the atomos Desktop's compositor alone, with Chromium or the program in it, on Wayland, in a session on the first console, confined as far as a browser goes | `kiosk` |
| [`desktop`](desktop.md) | What a desktop session needs of the image: Chromium, the default for web pages in the freedesktop `mimeapps.list`, and the atomos Manual's HTML at `/usr/share/doc/atomos/html`, which every app's Help opens, offline | `desktop` |
| [`media`](media.md) | The one sound stack, PipeWire with WirePlumber, its PulseAudio and ALSA faces, each sound service confined, wherever a person's programs make sound; GStreamer with a desktop session, its codecs under patent pools among it | `desktop`, `hardware` |
| [`journal`](journal.md) | Where everything a machine runs is logged: on the first pool in a dataset of its own, or in memory at most 64 MiB; for the project's security-evidence period; no syslog daemon and no `logrotate`, and nothing beside the journal | Nothing — every machine logs, and the project's `retention` says how long |
| [`wireguard`](wireguard.md) | What a WireGuard access needs of the machine itself: `wg`, and proxy ARP on each wire a tunnel is beside; the profile is the networks', the port and each tunnel's loose reverse-path filtering the firewall's | `wireguard` |
| [`keyring`](keyring.md) | What `atomos-keyring`, the open vault on a running machine, needs of the image: the libraries it is linked against, from Debian | `vault` |
| [`dyndns`](dyndns.md) | The instance's domain kept pointing at the machine's public address by `atomos-dyndns`: its settings, its unit given the secret by the keyring, and Debian's certificates where it speaks HTTPS | `dyndns` |
| [`telemetry`](telemetry.md) | The machine's journal shipped to the project's receiver by `atomos-node ship-journal`: its settings, its unit given the machine's certificate by the keyring, its cursor beside the journal, and Debian's libraries | `telemetry` |
| [`k3s`](k3s.md) | A server of the site's Kubernetes cluster: k3s's upstream binary held to its pinned hash, etcd on the member's pool, the site's five authorities from the vault laid down by a unit of their own, the member joining whichever answers, the container host's one exception to the baseline (decision 0148); and the seat of the sites' agreement group, etcd v3.7.4 of its own, never part of a k3s, its state anchored to a TPM counter at every start (decision 0081 as amended 2026-12-31), laid once the members' certificates are issued | a site's `cluster`; a seat, in a project with a management plane |
| [`trust`](trust.md) | The instance's own root among every client's authorities, on every machine of a project one of whose machines serves its clock over NTS from the internal CA | Nothing — derived from the project |
| [`services`](services.md) | A program run as a native service of the operator's own: its package installed and the package's own units kept from starting, its unit under the baseline -- a user systemd makes up for it, a `/dev` of its own, the one capability that binds a port below 1024 where it needs it -- and its ports opened on the networks it names alone | `services` |
| [`zfs`](zfs.md) | OpenZFS for the pools: its module built in the build sandbox for the image's kernel, signed with the db key, and installed with the programs of the same build as a package atomos wrote | `pools` |
| [`ingress`](ingress.md) | The XDP program in front of the network stack (decision 0086): compiled by the compiler of `atomos-ingress`'s one record in the build facility, loaded and attached by oneshot units of `atomos-ingress` that alone hold `CAP_BPF`, and told the clients with a lease by a unit with no capability; what the ruleset drops anyway dropped as the frame arrives, DHCP held to budgets per client, per port and in total -- newcomers apart, so that a starvation flood spends only theirs -- and broadcast and multicast to budgets | Nothing -- every machine on a network, its protections derived from each network's role |
| [`reflect`](reflect.md) | Multicast DNS and SSDP reflected one way between the networks a router provides, along the firewall's routes and the openings of the project's machines on a network whose clients are kept apart: the table the build derives, and `atomos-reflect@mdns` and `atomos-reflect@ssdp`, users of the moment with no capability | Nothing -- derived from `firewall.routes` and `networks.isolation` |
| [`threats`](threats.md) | What the DNS threat feeds list, refused by the resolver: `atomos-feeds` fetching the security lists the project's `threats` names and keeping the last good version, the names the machine needs never refused, and the names the project's `allowances` lets through, for whom and why (decision 0089) | Nothing -- every machine whose resolver asks upstream; the project's `threats` and `allowances`, and the machine's `dns` |

A base module has two faces and they are deliberately different sizes
([§5b](../../CONTRIBUTING.md)): what the configuration can say is small and what
the module can do is not. The small face is documented in
[the schema](../schema/README.md); the large one is the crate documentation,
which is where a module author reads it — `cargo doc -p atomos-modules`.
