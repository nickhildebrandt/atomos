# The start page's terminals

The transcripts the website's start page plays, each named by a terminal of
[`site.yaml`](site.yaml) by its first line, and cut there to what the page
shows. The command reference is generated from the grammar, and the manual
shows the transcripts its own tests run; these are the site's own.

The transcripts of `atomos validate` here are run by atomos-cli's
`tests/documented.rs`, as every such transcript of `docs/` is, and held to
what the program says. The transcript of `atomos build` is written by the
build that printed it, atomos-cli's QEMU test
`warmed::the_start_page_s_build_is_what_the_office_gateway_s_build_printed`
under `ATOMOS_BLESS=1`, and held to what it prints by every other run of
it, in the effect stage. The others -- a project made, a machine tested
and a version published -- are held by no test yet: their commands make
keys, boot or reach a machine, which only stage 3 does, and stage 3 keeps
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
│ Key          /home/ada/.ssh/id_atomos, made now                                   │
│ Public key   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB/WJ00RGnaQENzJXD1/hsgCuWuR0xj7xke2qiXPG+q6    │
│ Fingerprint  SHA256:J+xkceQZq4UaBUtC7xwNtLbmIUc6tOHW+HhmNpW8cIg                                  │
│ Good         from 2026-12-24 to the day before 2027-12-24                                        │
│ Vault        ./atomos.project.vault, encrypted to your key                                       │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Recovery key to write down ─────────────────────────────────────────────────────────────────────┐
│ Key  PROJECT RECOVERY KEY: opens office's machines and backups                                   │
│      Words: English (Englisch)                                                                   │
├─ The 27 words ───────────────────────────────────────────────────────────────────────────────────┤
│ 1   balance  2   child    3   anger                                                              │
│ 4   govern   5   ability  6   planet                                                             │
│ 7   online   8   hub      9   nose                                                               │
│ 10  wrong    11  mind     12  toward                                                             │
│ 13  clarify  14  remain   15  potato                                                             │
│ 16  pipe     17  check    18  swap                                                               │
│ 19  mirror   20  equal    21  replace                                                            │
│ 22  polar    23  gold     24  orphan                                                             │
│ 25  guard    26  forum    27  blanket                                                            │
├─ Notice ─────────────────────────────────────────────────────────────────────────────────────────┤
│ Nobody and no window will ask you for these words; to recover, an administrator types them into  │
│ `atomos admin add --recovery` on their own computer.                                             │
├─ Keep it ────────────────────────────────────────────────────────────────────────────────────────┤
│ Write it    by hand, word by word as numbered, on paper, and keep the paper where a safe keeps   │
│             things: it is shown once, and atomos keeps it nowhere, not in the vault, not in the  │
│             project                                                                              │
│ On a sheet  `--blank-sheet-output <file>`, given to the command that shows the words, writes     │
│             their blank sheet before them -- the title and 27 numbered boxes, no word -- for any │
│             printer; the words go in by hand, never through a printer, as its spool keeps what   │
│             it prints                                                                            │
│ Then        type the 27 words back below, from the paper: nothing is made until they match       │
│ Use it      `atomos admin add --recovery <name>` admits an administrator with it when none is    │
│             left; every use is recorded and said                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
the recovery key's 27 words, typed back from your paper:
┌─ Recovery key made ──────────────────────────────────────────────────────────────────────────────┐
│ Fingerprint  SHA256:hmkAbP2roVdDQodIUuqcRlfy5AS/Ybnr+KBdaU8Me10                                  │
│ Scope        office                                                                              │
│ Made by      ada                                                                                 │
│ Vault        ./atomos.project.vault, encrypted to it as well                                     │
│ Recorded     made                                                                                │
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
│ organisation, title       whose the project is, and what: write them in the project's file       │
│ atomos validate           what it describes                                                      │
│ atomos vault set <entry>  a secret a block names as vault:<entry>                                │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## A machine's configuration checked

```
$ atomos validate examples/office/gw01.atomos.yaml
Validate examples/office/gw01.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..]
 ✓ [2/6] Check schema and coherence                                                           [..]
 ✓ [3/6] Check build inputs on this machine                                                   [..]
 ✓ [4/6] Check secret references against the vault                                            [..]
 ✓ [5/6] Gather the files and values the build reads                                          [..]
 ✓ [6/6] Derive build plan                                                                    [..]
┌─ Configuration valid ────────────────────────────────────────────────────────────────────────────┐
│ File          examples/office/gw01.atomos.yaml                                                   │
│ Name          gw01                                                                               │
│ Description   Gateway for the Berlin office                                                      │
│ Packages      0                                                                                  │
│ Users         1                                                                                  │
│ Expectations  461                                                                                │
│ Build steps   39                                                                                 │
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
│               dns.quad9.net                   line 58, is one atomos knows, and all prove that   │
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
│ sth2.nts.netnod.se, usertrust.com, www.cisa.gov, www.ecb.europa.eu, www.spamhaus.org             │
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
│                                               it keeps there -- its journal, its device vault,   │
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
│ built         uki                             because `target: installation`, line 94: an        │
│                                               installation boots its UKI, which the installer    │
│                                               lays onto the machine's disks                      │
├─ Protection ─────────────────────────────────────────────────────────────────────────────────────┤
│ Admission            22 not built (M5.72)                                                        │
│ Isolation            6 at run time (M5.74), 2 not built (M5.71)                                  │
│ Firewall             21 held, 4 not built (M5.71)                                                │
│ Threat lists         6 held, 6 by design or another machine's                                    │
│ Ingress program      20 held, 2 not built (M5.71), 1 by design or another machine's              │
│ Intrusion detection  18 not built (M5.58), 2 by design or another machine's                      │
│ Decoys               5 not built (M5.128)                                                        │
│ Rate limits          21 held, 2 not built (M5.71), 2 by design or another machine's              │
│ Destination host     14 by design or another machine's                                           │
│ Each cell            atomos protection show                                                      │
├─ Risk ───────────────────────────────────────────────────────────────────────────────────────────┤
│ level    medium                                                                                  │
│ reach    the internet reaches nothing                                                            │
│ traffic  it serves private, admin, 1 route through it                                            │
│ data     it keeps the pool system                                                                │
├─ Pulled in ──────────────────────────────────────────────────────────────────────────────────────┤
│ networkmanager  networks needs networkmanager on its machine                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; examples/office/atomos.project.yaml lists no administrator yet: `atomos admin init examples/office/atomos.project.yaml <your name> --mail <address>` admits you as its first and makes the vault
warning[clients-isolated-on-a-wire]: the clients of "private", "admin" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once an administrator states, signed, that the switch keeps its ports apart, a statement a leak found at run time revokes (M5.74)
warning[data-without-backup] acknowledged: the office has no machine that holds backups yet; /srv is mirrored on two disks
warning[instance-root-not-made]: every machine of the project is to trust the internal CA's root, as the clock of gw01 is served with a certificate of the internal CA, and every machine of the project may ask it -- and the root is not made: this image trusts it not, until a build of a machine of the project makes it in the project's vault and the image is built again
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', which a build given them binds -- `--settings`, as `atomos install --settings` builds -- while the settings a medium carries for atomos Setup are not read for it until roadmap M8.2
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built; until then the image is built and tested
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
```

## A misspelled key refused

```
$ atomos validate docs/listings/refused/misspelled/gw.atomos.yaml
? failed
Validate docs/listings/refused/misspelled/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..]
   [2/6] Check schema and coherence                                               failed after [..]
error[schema-mismatch]: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, ssh, dyndns, services, vault, pools, mounts, file_cache, target, updates, acknowledge
 --> docs/listings/refused/misspelled/gw.atomos.yaml:3:1
  |
3 | keybord: ********
  | ^^^^^^^
  = help: did you mean `keyboard`?
error: refused: 1 refusal above
```

## A machine built

The office's gateway, built in a checkout of the example, in
`examples/office`, once the steps its README takes before the build are
taken: the project's first administrator admitted, the choices and the
line's password written, and each machine's keys made. The build asks the
passphrase of the administrator's key, which opens the project's vault:
it was given on standard input, so the prompt that asks for it on a
terminal is not shown. It writes the gateway's files beside the project,
named `gw`. It ran on an atomos installed as a release installs it, on a
computer that keeps UTC, with a cache of its own, so that no step came
from the cache of steps; the downloads and what the build recipes made,
OpenZFS's modules among them, were those the tests share, so that OpenZFS
came built. Where the build's cache is, the SSH host authority's
fingerprint and how long each step took are left open, and the summary
after its count of the steps is left out: it says how long the build took
and how large what it made is.

```
$ atomos build gw01.atomos.yaml --output gw.efi
note: the machine's vault, ./atomos.project.keys/gw01/vault, and its passphrase in ./atomos.project.vault were made by this build: every later build of the machine, on this computer or another, needs this vault -- keep its keys directory, ./atomos.project.keys/gw01
Build ./gw01.atomos.yaml · 67 steps
 ✓ [ 1/67] Read configuration and resolve variables [..]
 ✓ [ 2/67] Check schema and coherence [..]
 ✓ [ 3/67] Check build inputs on this machine [..]
 ✓ [ 4/67] Check secret references against the vault [..]
 ✓ [ 5/67] Make ca_root, ssh_host_authority, receiver_gw01 in ./atomos.project.vault [..]
 ✓ [ 6/67] Bring the machine's vault in ./atomos.project.keys/gw01 up to date [..]
 ✓ [ 7/67] Check output paths and boot programs [..]
 ✓ [ 8/67] Open build cache in [..] [..]
 ✓ [ 9/67] Derive build plan [..]
 ✓ [10/67] Verify signed Debian archive release [..]
 ✓ [11/67] Read package indexes [..]
 ✓ [12/67] Check build sandbox [..]
 ✓ [13/67] Lay the root filesystem: Debian's essential and required packages [..]
 ✓ [14/67] Install the system bus (dbus) [..]
 ✓ [15/67] Configure firewall (nftables): deny by default, 11 openings, 1 forwarding route [..]
 ✓ [16/67] Harden kernel settings, and enable IP forwarding [..]
 ✓ [17/67] Watch the hardware's health (smartmontools) [..]
 ✓ [18/67] Install Linux kernel, microcode and firmware [..]
 ✓ [19/67] Install manual page viewer (man-db) [..]
 ✓ [20/67] Swap to compressed memory (zRAM, zstd), and bound every login [..]
 ✓ [21/67] Find the accounts systemd makes up by name (libnss-systemd) [..]
 ✓ [22/67] Install the libraries atomos Setup's install program links [..]
 ✓ [23/67] Configure time synchronisation over NTS (atomos-time), serving 192.168.10.0/24, 192.168.11.0/28 [..]
 ✓ [24/67] Trust the instance's root [..]
 ✓ [25/67] Build OpenZFS 2.4.5 for the kernel, sign and install it [..]
 ✓ [26/67] Set keyboard layout: de [..]
 ✓ [27/67] Install the libraries atomos-keyring links [..]
 ✓ [28/67] Keep the vault's passphrase sealed to the TPM [..]
 ✓ [29/67] Set system locale: de_DE.UTF-8 [..]
 ✓ [30/67] Install NetworkManager to manage the interfaces, and pppd to dial [..]
 ✓ [31/67] Configure DNS forwarding (Unbound) over TLS: 9.9.9.9, 149.112.112.112 [..]
 ✓ [32/67] Configure DHCP (Kea) on: private [..]
 ✓ [33/67] Install OpenSSH server [..]
 ✓ [34/67] Threat feeds: refuse what feodo list; drop what feodo, drop list [..]
 ✓ [35/67] Take a version an administrator pushes into the free slot, and count a new version's boots [..]
 ✓ [36/67] Set hostname: gw01 [..]
 ✓ [37/67] Compile the XDP ingress program and attach it: 1:private/10=early,dhcp,storm@192.168.10.0 2:admin/11=early,storm [..]
 ✓ [38/67] Configure the journal: on the pool system, 90 days [..]
 ✓ [39/67] Write atomos Setup's target, its install program's service and what the image declares its installation lays out [..]
 ✓ [40/67] Write OS identification: gw01 [..]
 ✓ [41/67] Configure DHCP and DNS for network private [..]
 ✓ [42/67] Configure DNS for network admin [..]
 ✓ [43/67] Allow SSH login: nick [..]
 ✓ [44/67] Trust the SSH host authority [..] [..]
 ✓ [45/67] Create and import the pools system and mount /srv, /var/log/journal, /var/lib/kea, /var/lib/atomos-feeds, /var/lib/systemd/timesync, /var/lib/systemd/timers [..]
 ✓ [46/67] Set timezone: Europe/Berlin [..]
 ✓ [47/67] Create user account: nick [..]
 ✓ [48/67] Copy file: ./motd to /etc/motd [..]
 ✓ [49/67] Authorize SSH keys for nick: 2 keys [..]
 ✓ [50/67] Place the base and the workload in slices, PID 1 beside the base [..]
 ✓ [51/67] Install the power service: the power profiles and the empty battery's power-off [..]
 ✓ [52/67] Never sleep: lid, keys and idling ignored [..]
 ✓ [53/67] Write the units that run atomos-keyring [..]
 ✓ [54/67] Write the units that run atomos-update [..]
 ✓ [55/67] Extract kernel for boot image [..]
 ✓ [56/67] Install atomos's programs: atomos-connection-table, atomos-node-health, atomos-ingress, atomos-keyring, atomos-setup, atomos-power, atomos-time, atomos-update, atomos-trial-generator, atomos-pools, atomos-feeds [..]
 ✓ [57/67] Install the vault [..]
 ✓ [58/67] Audit root filesystem for shipping [..]
 ✓ [59/67] Record installed packages [..]
 ✓ [60/67] Remove package tooling [..]
 ✓ [61/67] Build the image's caches [..]
 ✓ [62/67] Compress root filesystem (squashfs, zstd) [..]
 ✓ [63/67] Assemble initramfs and unified kernel image [..]
 ✓ [64/67] Write unified kernel image [..]
 ✓ [65/67] Update lock list ./atomos.project.lock [..]
 ✓ [66/67] Write build record and SBOM [..]
 ✓ [67/67] Move outputs into place [..]
┌─ Build complete ─────────────────────────────────────────────────────────────────────────────────┐
│ Configuration    ./gw01.atomos.yaml                                                              │
│ Debian           trixie, the one this atomos builds on                                           │
│ Archive          Debian's archive: trixie, trixie-updates and trixie-security, for amd64, asked  │
│                  now                                                                             │
│ Mirror           http://deb.debian.org/debian                                                    │
│ Steps            42 run, 0 from the cache                                                        │
...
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
note: Waiting for 20261216T0900Z: it runs 20261216T0900Z, on trial
note: gw runs 20261216T0900Z, marked good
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
│ workload wiki             runs                   2 to 6 copies, as their processor and memory    │
│                                                  use ask, never more than the machines carry     │
│                                                  beside what each keeps for itself (decision     │
│                                                  0431) (line 149)                                │
│ workload wiki             cluster                none: no site writes one (sites.cluster), and   │
│                                                  nothing runs it (line 146)                      │
│ workload wiki             objects                Namespace workload-wiki, Deployment             │
│                                                  workload-wiki/wiki, HorizontalPodAutoscaler     │
│                                                  workload-wiki/wiki; its image by its digest,    │
│                                                  never pulled; its memory its request and its    │
│                                                  limit (line 146)                                │
│ workload wiki             placement              spread by the scheduler                         │
│ workload wiki             identity               spiffe://studio.example.com/workload/wiki (line │
│                                                  146)                                            │
...
│ database cluster wiki-db  placement              on files, intranet (line 134)                   │
...
│ bucket wiki-attachments   placement              across the object storage's servers             │
...
│ the scheduler             memory                 3GiB at the most copies, spread over the        │
│                                                  machines that may run it: wiki                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Observation of the workloads ───────────────────────────────────────────────────────────────────┐
...
│ wiki      service row  verdict, open findings' count, link /d/d-b2ab21bb383e0be04efbd423070cbe94 │
│                        (examples/studio/atomos.project.yaml, line 146)                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now, and run once atomos runs its images and providers
```
