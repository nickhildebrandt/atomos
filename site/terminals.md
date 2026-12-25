# The start page's terminals

The transcripts the website's start page plays, each named by a terminal of
[`site.yaml`](site.yaml) by its first line, and cut there to what the page
shows. The command reference is generated from the grammar, and the manual
shows the transcripts its own tests run; these are the site's own.

The transcripts of `atomos validate` here are run by atomos-cli's
`tests/documented.rs`, as every such transcript of `docs/` is, and held to
what the program says. The others -- a project made, a machine built,
tested and published -- are held by no test yet: their commands make keys,
build, boot or reach a machine, which only stage 3 does, and stage 3 keeps
no transcript of its own to cut them from. That the start page shows them
as written here departs from CONTRIBUTING §8b ("none is typed by hand")
until stage 3's runs give them.

## A project made

```
$ mkdir office && cd office && atomos init --administrator ada --mail ada@example.org --proprietary true --people 12
a passphrase for your new administrator key:
the same passphrase again:
┌─ Administrator ──────────────────────────────────────────────────────────────────────────────────┐
│ Name         ada                                                                                 │
│ Mail         ada@example.org                                                                     │
│ Rights       full: the project's owner                                                           │
│ Key          /home/ada/.ssh/id_atomos, made now                                                  │
│ Public key   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGYjmK9wPvfr8PY2yvbuC9zknKIo4t9Hz1GCG4HsHDjv    │
│ Fingerprint  SHA256:CZeI4hikx7PaSAMSJxJfic/N/6VsJ9Ga70HhgNZQWZE                                  │
│ Good         from 2026-12-12 to the day before 2027-12-12                                        │
│ Vault        ./atomos.project.vault, encrypted to your key                                       │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Recovery key made ──────────────────────────────────────────────────────────────────────────────┐
│ Key          ATOMOS-RECOVERY1                                                                    │
│              ZTKE WEPA WMZ8 040T E4RA                                                            │
│              GH04 0HP5 682F 6QFD M3CR                                                            │
│              A2MN L9YT UQXS 64J0 EG                                                              │
│ Fingerprint  SHA256:8fUErcFjgg34zqaBzqyynj2YFviHWuPMd/MkoJiahzQ                                  │
│ Made by      ada                                                                                 │
│ Vault        ./atomos.project.vault, encrypted to it as well                                     │
├─ Keep it ────────────────────────────────────────────────────────────────────────────────────────┤
│ Print it  and keep the paper where a safe keeps things: it is shown once, and atomos keeps it    │
│           nowhere -- not in the vault, not in the project                                        │
│ Use it    `atomos admin add --recovery <name>` admits an administrator with it when none is      │
│           left; every use is recorded and said                                                   │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Project made ───────────────────────────────────────────────────────────────────────────────────┐
│ Project      ./atomos.project.yaml                                                               │
│ Machine      ./office.atomos.yaml                                                                │
│ Vault        ./atomos.project.vault                                                              │
│ Keys         ./atomos.project.keys                                                               │
│ Secure Boot  db key and certificate made in ./atomos.project.keys/office                         │
│ PCR policy   pcr-policy.key made in ./atomos.project.keys/office                                 │
│ .gitignore   /atomos.project.keys/                                                               │
│ AGENTS.md    written: the loop and the limits for agents                                         │
├─ Next ───────────────────────────────────────────────────────────────────────────────────────────┤
│ atomos validate           what it describes                                                      │
│ atomos vault set <entry>  a secret a block names as vault:<entry>                                │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## A machine's configuration checked

```
$ atomos validate examples/office/gw01.atomos.yaml
Validate examples/office/gw01.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
┌─ Configuration valid ────────────────────────────────────────────────────────────────────────────┐
│ File          examples/office/gw01.atomos.yaml                                                   │
│ Name          gw01                                                                               │
│ Description   Gateway for the Berlin office                                                      │
│ Packages      2                                                                                  │
│ Users         1                                                                                  │
│ Expectations  418                                                                                │
│ Build steps   38                                                                                 │
│ Secrets       2 named; no vault at examples/office/atomos.project.vault                          │
│ Vault         opened by the TPM, sealed to this machine's boot measurements -- by atomos Setup   │
│               at installation, and by the machine itself again at its first start                │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ host name     gw01                            because its name in the project, line 47           │
│ timezone      Europe/Berlin                   because its site's `timezone`, line 14 of the      │
│                                               project file                                       │
│ plane         the project's Management Plane  because the project's `plane`, the one place a     │
│               runs on files                   managed project writes (Q-511, Q-621)              │
│ resolver      this machine, on the loopback   because it serves private, admin                   │
│ forwarding    on                              because it serves private, admin                   │
│ dnssec        every answer checked against    because it serves private, admin, and its clients  │
│               the root's keys                 ask it                                             │
│ upstream      asked over TLS on port 853, as  because every resolver `dns.upstream` names, from  │
│               dns.quad9.net                   line 62, is one atomos knows, and all prove that   │
│                                               name                                               │
│ threats       refused as the feeds list       because this machine resolves upstream, and the    │
│               them: abuse.ch Feodo Tracker    project takes them (`threats`, line 55 of its      │
│               (CC0 1.0, for any use)          file)                                              │
│ exempt                                                                                           │
│ api.met.no, deb.debian.org, digicert.com, dns.quad9.net, epss.empiricalsecurity.com,             │
│ feodotracker.abuse.ch, github.com, globalsign.com, lencr.org, letsencrypt.org, ntppool3.time.nl, │
│ ntppool4.time.nl, nvd.nist.gov, objects.githubusercontent.com, office.example.com,               │
│ osv-vulnerabilities.storage.googleapis.com, pki.goog, ptbtime1.ptb.de, ptbtime4.ptb.de,          │
│ release-assets.githubusercontent.com, sectigo.com, security-tracker.debian.org,                  │
│ snapshot.debian.org, static.crates.io, static.rust-lang.org, sth1.nts.netnod.se,                 │
│ sth2.nts.netnod.se, usertrust.com, www.cisa.gov, www.spamhaus.org                                │
│                                               because what the machine and atomos need           │
│                                               themselves -- its domain, the names it serves and  │
│                                               reaches, where it takes its updates and its feeds  │
│                                               from, the hosts atomos's own tools reach --        │
│                                               whatever a feed lists                              │
│ blocked       dropped and logged as the       because this machine forwards for others           │
│               feeds list them, to and from    (firewall.routes): a client calling a botnet's     │
│               every network it forwards for:  controller or a hijacked netblock at a literal     │
│               abuse.ch Feodo Tracker (CC0     address, which no resolver sees, is stopped here   │
│               1.0, for any use), Spamhaus                                                        │
│               DROP (Spamhaus's DROP Fair Use                                                     │
│               Policy, free of charge and                                                         │
│               revocable, credit to The                                                           │
│               Spamhaus Project)                                                                  │
│ persistence   on the pool system              because `target: installation` has a pool, so what │
│                                               it keeps there -- its journal, its runtime vault,  │
│                                               the datasets it mounts -- outlives a boot          │
│ state         kept on the pool system: Kea's  because the machine has a pool, so each place its  │
│               leases, the threat feeds'       services keep state in is a dataset of its own on  │
│               zones and lists and what the    it, which outlives a boot: system/atomos-kea at    │
│               fetcher knows of each, the      /var/lib/kea, system/atomos-feeds at               │
│               last time the clock was known   /var/lib/atomos-feeds, system/atomos-timesync at   │
│               synchronised, the timers'       /var/lib/systemd/timesync, system/atomos-timers at │
│               records                         /var/lib/systemd/timers                            │
│ filesystem    ZFS, OpenZFS built for this     because a pool is ZFS (decision 0054): the build   │
│               image's kernel                  compiles the OpenZFS release this atomos pins,     │
│                                               once per kernel, and signs its module with the     │
│                                               machine's Secure Boot db key                       │
│ journal       kept on the pool system, a      because it is the pool that holds the machine's    │
│               tenth of it at most, 90 days    state, and the journal has a dataset of its own    │
│                                               there, which atomos's standard bounds; the journal │
│                                               is security evidence, and the project's            │
│                                               `retention.security_evidence` says 90 days, line   │
│                                               41 of its file                                     │
│ proprietary   both vendors' processor         because the project's `proprietary: true`, line 39 │
│               microcode, loaded early; the    of its file                                        │
│               general firmware                                                                   │
│ address       192.168.10.1/24 on private      because this machine provides private: its range's │
│                                               first host                                         │
│ address       192.168.11.1/28 on admin        because this machine provides admin: its range's   │
│                                               first host                                         │
│ address       the PPPoE session's on          because its `pppoe` block dials the session, which │
│               external                        is given the address                               │
│ names         on private: files as            because this machine runs private, and the         │
│               192.168.10.5                    project's other machines on it are asked for       │
│                                               there, by their names                              │
│ trust         nothing of the instance's yet:  because the clock of gw01 is served with a         │
│               its root is not made            certificate of the internal CA, and every machine  │
│                                               of the project may ask it                          │
│ exposure      nothing                         because the internet reaches into external, and    │
│                                               reaches what is named for it there                 │
│ idle timeout  7440 s for a connection out of  because a translator forgets an idle connection    │
│               external, the kernel's 432000   after two hours and four minutes at the least (RFC │
│               s for every other               5382), longer than TCP's keepalive; one routed or  │
│                                               to this machine is not taken up again where the    │
│                                               SYN proxy answers, and is kept                     │
│ bogons        refused on external             because no sender on the internet has an address   │
│                                               of the special-purpose blocks (RFC 6890) -- where  │
│                                               this machine's own address there is one the        │
│                                               internet routes to                                 │
│ fragments     to this machine, dropped on     because nothing this machine runs or translates    │
│               private and admin               there takes one: no service over UDP of the        │
│                                               operator's, no WireGuard, no link, no TCP port the │
│                                               internet reaches, nothing translated out of it     │
│ connections   6 % of the memory, 131072       because this machine carries other machines'       │
│               entries at least                connections: it serves a network, or the internet  │
│                                               reaches something of its (measurement 0097)        │
│ ingress       XDP on private (early, dhcp,    because what the ruleset drops anyway is dropped   │
│               storm), admin (early, storm)    before the stack, DHCP is limited per client where │
│                                               Kea's packet socket sees a frame before the        │
│                                               ruleset, and broadcast and multicast where this    │
│                                               machine provides the network (decision 0086)       │
│ built         uki                             because `target: installation`, line 98: an        │
│                                               installation boots its UKI, which the installer    │
│                                               lays onto the machine's disks                      │
├─ Risk ───────────────────────────────────────────────────────────────────────────────────────────┤
│ level    medium                                                                                  │
│ reach    the internet reaches nothing                                                            │
│ traffic  it serves private, admin, 1 route through it                                            │
│ data     it keeps the pool system                                                                │
├─ Pulled in ──────────────────────────────────────────────────────────────────────────────────────┤
│ networkmanager  networks needs networkmanager on its machine                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; examples/office/atomos.project.yaml lists no administrator yet: `atomos admin init examples/office/atomos.project.yaml <your name> --mail <address>` admits you as its first and makes the vault
warning[clients-isolated-on-a-wire]: the clients of "private", "admin" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once the wiring is detected (M5.74)
warning[data-without-backup] acknowledged: the office example has no hub; the studio's shows a site whose hub pulls its machines
warning[instance-root-not-made]: every machine of the project is to trust the internal CA's root, as the clock of gw01 is served with a certificate of the internal CA, and every machine of the project may ask it -- and the root is not made: this image trusts it not, until a build of a machine of the project makes it in the project's vault and the image is built again
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', written by the installer, which is not built -- `--settings` builds the image for one machine whose wiring is known
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
```

## A misspelled key refused

```
$ atomos validate docs/listings/refused/misspelled/gw.atomos.yaml
? failed
Validate docs/listings/refused/misspelled/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[schema-mismatch]: docs/listings/refused/misspelled/gw.atomos.yaml:3:1: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, ssh, dyndns, services, vault, pools, mounts, file_cache, target, updates, acknowledge
```

## A machine built

```
$ atomos build examples/office/gw01.atomos.yaml --output gw.efi
the passphrase of your administrator key:
Build examples/office/gw01.atomos.yaml · 54 steps
 ✓ [ 1/54] Read configuration and resolve variables                                            0.0 s
 ✓ [ 2/54] Check schema and coherence                                                          0.0 s
 ✓ [ 3/54] Check build inputs on this machine                                                  0.0 s
 ✓ [ 4/54] Check secret references against the vault                                           0.0 s
 ✓ [ 5/54] Bind networks to their sockets                                                      0.0 s
 ✓ [ 6/54] Check output paths and boot programs                                                0.0 s
 ✓ [ 7/54] Open build cache in [..]/.cache/atomos                                              0.0 s
 ✓ [ 8/54] Derive build plan                                                                   0.0 s
 ✓ [ 9/54] Check build sandbox                                                                 0.0 s
 ✓ [10/54] Verify signed Debian archive release                                                1.5 s
 ✓ [11/54] Read package indexes                                                                0.7 s
 ✓ [12/54] Fetch rescue shell (busybox-static)                                                 0.0 s
 ✓ [13/54] Lay the root filesystem: Debian's essential and required packages                  cached
 ✓ [14/54] Install the system bus (dbus)                                                      cached
 ✓ [15/54] Configure firewall (nftables): deny by default, 5 openings, 1 forwarding route     cached
 ✓ [16/54] Watch the hardware's health (smartmontools)                                        cached
 ✓ [17/54] Install Linux kernel, microcode and firmware                                       cached
 ✓ [18/54] Install manual page viewer (man-db)                                                cached
 ✓ [19/54] Swap to compressed memory (zRAM, zstd), and bound every login                      cached
 ✓ [20/54] Find the accounts systemd makes up by name (libnss-systemd)                        cached
 ✓ [21/54] Configure time synchronisation over NTS (atomos-time), serving 192.168.10.0/24     cached
 ✓ [22/54] Update into the other slot, and count a new version's boots                        cached
 ✓ [23/54] Build OpenZFS 2.4.5 for the kernel, sign and install it                            cached
 ✓ [24/54] Set keyboard layout: de                                                            cached
 ✓ [25/54] Install the libraries atomos-keyring links                                         cached
 ✓ [26/54] Set system locale: de_DE.UTF-8                                                     cached
 ✓ [27/54] Install NetworkManager to manage the interfaces, and pppd to dial                  cached
 ✓ [28/54] Configure DNS forwarding (Unbound): 9.9.9.9, 149.112.112.112                       cached
 ✓ [29/54] Configure DHCP (Kea) on: private                                                   cached
 ✓ [30/54] Install packages: tcpdump, vim                                                     cached
 ✓ [31/54] Install OpenSSH server                                                             cached
 ✓ [32/54] Harden kernel settings, and enable IP forwarding                                   cached
 ✓ [33/54] Set hostname: gw01                                                                 cached
 ✓ [34/54] Configure the journal: on the pool system, 90 days                                 cached
 ✓ [35/54] Write OS identification: gw01                                                      cached
 ✓ [36/54] Configure DHCP and DNS for network private                                         cached
 ✓ [37/54] Allow SSH login: nick                                                              cached
 ✓ [38/54] Create and import the pools system and mount /srv, /var/log/journal                cached
 ✓ [39/54] Set timezone: Europe/Berlin                                                        cached
 ✓ [40/54] Create user account: nick                                                          cached
 ✓ [41/54] Copy file: ./motd to /etc/motd                                                     cached
 ✓ [42/54] Authorize SSH keys for nick: 2 keys                                                cached
 ✓ [43/54] Never sleep: lid, keys and idling ignored                                          cached
 ✓ [44/54] Extract kernel for boot image                                                       0.0 s
 ✓ [45/54] Build the image's caches                                                            1.0 s
 ✓ [46/54] Audit root filesystem for shipping                                                  0.1 s
 ✓ [47/54] Record installed packages                                                           0.2 s
 ✓ [48/54] Remove package tooling                                                              2.0 s
 ✓ [49/54] Compress root filesystem (squashfs, zstd)                                           5.7 s
 ✓ [50/54] Assemble initramfs and unified kernel image                                         1.2 s
 ✓ [51/54] Write unified kernel image                                                          0.0 s
 ✓ [52/54] Update lock list examples/office/atomos.project.lock                                0.0 s
 ✓ [53/54] Write build record and SBOM                                                         0.2 s
 ✓ [54/54] Move outputs into place                                                             0.4 s
┌─ Build complete ─────────────────────────────────────────────────────────────────────────────────┐
│ Configuration    examples/office/gw01.atomos.yaml                                             │
│ Debian           trixie, the one this atomos builds on                                           │
│ Archive          Debian's archive: trixie, trixie-updates and trixie-security, for amd64, asked  │
│                  now                                                                             │
│ Steps            0 run, 31 from the cache                                                        │
│ Bound            at least [..]: the steps one after another took [..], every one from the cache  │
```

## A machine tested

```
$ atomos test gw.efi
Build [..]/.cache/atomos/prober/prober.atomos.yaml · 40 steps
 ✓ [ 1/40] Read configuration and resolve variables                                            0.0 s
 ...
 ✓ [38/40] Update lock list [..]/.cache/atomos/prober/prober.atomos.lock                       0.0 s
 ...
 ✓ [40/40] Move outputs into place                                                             0.2 s
Test gw.efi · 4 steps
note: [..] claims, each said as it is answered
 ✓ [1/4] Start the prober on 3 wires                                                           6.0 s
 ✓ [2/4] Start gw.efi                                                                          0.0 s
     ✓ system:hostname/live [hostname:4] 1 of 136
     ✓ hardening:ptrace [hardening:-] 2 of 136
     ...
 ✓ [3/4] Wait for its answers to what is asked from inside                                    16.8 s
     ✓ ssh:reachable/private [ssh.reachable_from:20] 97 of 136
     ...
 ✓ [4/4] Wait for the prober's answers from every network                                     36.6 s
┌─ Test passed ────────────────────────────────────────────────────────────────────────────────────┐
│ Image      gw.efi                                                                                │
│ Asked      from inside, by its daemon, and from its 3 networks                                   │
│ Claims     136                                                                                   │
│ Held       136                                                                                   │
│ Failed     0                                                                                     │
│ Not asked  0                                                                                     │
│ Not built  0                                                                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## A version published

```
$ atomos publish office/gw.atomos.yaml --image build/gw.efi --at gw.office.example.com
Verify the build at build/gw.efi · 2 steps
 ✓ [1/2] Hold it to build/gw.manifest.json                                                     0.0 s
 ✓ [2/2] Hold its UKI to office/atomos.project.keys/gw/secure-boot-db.crt                      0.0 s
note: gw counts 1 publications by ada (20261216T0900Z): the actor's 1 in the last hour of a limit of 5 and 1 in the last day of 20, the project's 1 of 10 and 1 of 40
note: Push 20261216T0900Z to gw
note: Waiting for 20261216T0900Z: it was not reached: [..]
note: Waiting for 20261216T0900Z: it runs 20261216T0900Z, proven and on trial
note: gw runs 20261216T0900Z, proven and marked good
```

## A whole project checked

```
$ atomos validate examples/studio
Validate examples/studio/router.atomos.yaml · 6 steps
...
│ names         on servers: files as            because this machine runs servers, and the         │
│               192.168.20.14; intranet as      project's other machines on it are asked for       │
│               192.168.20.150                  there, by their names                              │
...
Validate examples/studio/files.atomos.yaml · 6 steps
...
│ address      192.168.20.14 on servers, from  because files writes no address on servers, which   │
│              its name                        router provides: one is derived from its name,      │
│                                              among the range's hosts outside the run handed out, │
│                                              and its provider's resolver answers the name with   │
│                                              it                                                  │
...
Validate examples/studio/desk.atomos.yaml · 6 steps
...
┌─ What the internet reaches, across the project ──────────────────────────────────────────────────┐
│ router  WireGuard into remote on udp/51820, and nothing else                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Workloads and the entries that keep their data ─────────────────────────────────────────────────┐
│ workload wiki             runs                   2 copies (line 148)                             │
│ workload wiki             placement              spread by the scheduler                         │
│ workload wiki             identity               spiffe://studio.example.com/workload/wiki (line │
│                                                  146)                                            │
...
│ database cluster wiki-db  placement              on files, intranet (line 134)                   │
...
│ bucket wiki-attachments   placement              across the object storage's servers             │
...
│ the scheduler             memory                 1GiB spread over the machines that may run it:  │
│                                                  wiki                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now and run once the cluster is built (M5.87)
```
