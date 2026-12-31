# The start page's terminals

The transcripts the website's start page plays, each named by a terminal of
[`site.yaml`](site.yaml) by its first line, and cut there to what the page
shows. The command reference is generated from the grammar, and the manual
shows the transcripts its own tests run; these are the site's own.

The transcripts of `atomos validate` here are run by atomos-cli's
`tests/documented.rs`, as every such transcript of `docs/` is, and held to
what the program says. The others -- a project made, a machine tested
and a version published -- are held by no test yet: their commands make
keys, boot or reach a machine, which only stage 3 does, and stage 3 keeps
no transcript of its own to cut them from. That the start page shows them
as written here departs from CONTRIBUTING §8b ("none is typed by hand")
until stage 3's runs give them.

## A project made

```
$ mkdir office && cd office && atomos init --administrator ada --mail ada@example.org --people 12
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
│      Words: English                                                                              │
├─ The 27 words ───────────────────────────────────────────────────────────────────────────────────┤
│ Place  Word     Place  Word     Place  Word                                                      │
│ 1      balance  2      child    3      anger                                                     │
│ 4      govern   5      ability  6      planet                                                    │
│ 7      online   8      hub      9      nose                                                      │
│ 10     wrong    11     mind     12     toward                                                    │
│ 13     clarify  14     remain   15     potato                                                    │
│ 16     pipe     17     check    18     swap                                                      │
│ 19     mirror   20     equal    21     replace                                                   │
│ 22     polar    23     gold     24     orphan                                                    │
│ 25     guard    26     forum    27     blanket                                                   │
├─ Notice ─────────────────────────────────────────────────────────────────────────────────────────┤
│ Nobody and no window will ask you for these words; to recover, an administrator types them into  │
│ `atomos admin add --recovery` on their own computer.                                             │
├─ Keep it ────────────────────────────────────────────────────────────────────────────────────────┤
│ Write it    by hand, word by word as numbered, on paper, and keep the paper where a safe keeps   │
│             things: it is shown once, and atomos keeps it nowhere, not in the vault, not in the  │
│             project                                                                              │
│ Where       Keep the paper in the business, apart from every administrator's computer -- a bag   │
│             that carries the computer and the paper together gives a thief as much of the        │
│             project as its administrator has -- and apart from any access to the project's       │
│             copies outside its sites; keep the paper and that access where a fire at the site    │
│             reaches neither. Whoever holds the paper holds the project.                          │
│ On a sheet  `--blank-sheet-output <file>`, given to the command that shows the words, writes     │
│             their emergency sheet before them, as PDF for any printer -- the project, the key's  │
│             27 numbered boxes, empty, and where the paper is kept -- and the cold-start card     │
│             after it; the words go in by hand, never through a printer, as its spool keeps what  │
│             it prints                                                                            │
│ Then        type the 27 words back below, from the paper: nothing is made until they match       │
│ Use it      `atomos admin add --recovery <name>` admits an administrator with it when none is    │
│             left, and that is recorded and said; but its words open the project's vault, and     │
│             with a device's disk that device's vault and pools, offline and seen by nobody:      │
│             never photograph or scan the paper, and keep it in a sealed envelope whose seal you  │
│             check                                                                                │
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
│ Secure Boot  db key and certificate made in ./atomos.project.keys                                │
│ PCR policy   pcr-policy.key and pcr-policy-ready.key made in ./atomos.project.keys/office        │
│ .gitignore   /atomos.project.keys/                                                               │
│ AGENTS.md    written: the loop and the limits for agents                                         │
├─ Next ───────────────────────────────────────────────────────────────────────────────────────────┤
│ organisation, title  whose the project is, and what: write them in the project's file            │
│ Check what the project describes:                                                                │
│   atomos validate                                                                                │
│ Keep a secret a block names as vault:<entry>:                                                    │
│   atomos vault set <entry>                                                                       │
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
│ Packages      0                                                                                  │
│ Users         1                                                                                  │
│ Expectations  599                                                                                │
│ Build steps   44                                                                                 │
│ Secrets       2 named; no vault at examples/office/atomos.project.vault                          │
│ Vault         opened by the TPM, sealed to this machine's boot measurements once, by atomos      │
│               Setup at installation                                                              │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ Decision      Decided                          Why                                               │
│ host name     gw01                             its name in the project, line 46                  │
│ timezone      Europe/Berlin                    its site's `timezone`, line 14 of the project     │
│                                                file                                              │
│ plane         the project's Management Plane   the project's `plane`, the one place a managed    │
│               runs on files                    project writes (Q-511, Q-621)                     │
│ resolver      this machine, on the loopback    it serves private, admin                          │
│ forwarding    on                               it serves private, admin                          │
│ dnssec        every answer checked against     it serves private, admin, and its clients ask it  │
│               the root's keys                                                                    │
│ upstream      asked over TLS on port 853, as   every resolver `dns.upstream` names, from line    │
│               dns.quad9.net                    63, is one atomos knows, and all prove that name  │
│ threats       refused as the feeds list them:  this machine resolves upstream, and the project   │
│               abuse.ch Feodo Tracker (CC0      takes them (`threats`, line 54 of its file)       │
│               1.0, for any use)                                                                  │
│ exempt                                                                                           │
│ api.met.no, bevtime1.metrologie.at, bevtime2.metrologie.at, chromiumdash.appspot.com,            │
│ deb.debian.org, digicert.com, dns.quad9.net, epss.empiricalsecurity.com, feodotracker.abuse.ch,  │
│ gbg1.nts.netnod.se, github.com, globalsign.com, lencr.org, letsencrypt.org, ntppool3.time.nl,    │
│ ntppool4.time.nl, nvd.nist.gov, objects.githubusercontent.com, office.example.com,               │
│ osv-vulnerabilities.storage.googleapis.com, pki.goog, ptbtime1.ptb.de, ptbtime4.ptb.de,          │
│ release-assets.githubusercontent.com, sectigo.com, security-tracker.debian.org,                  │
│ snapshot.debian.org, static.crates.io, sth1.nts.netnod.se, time.cloudflare.com, usertrust.com,   │
│ www.cisa.gov, www.ecb.europa.eu, www.spamhaus.org                                                │
│                                                what the machine and atomos need themselves --    │
│                                                its domain, the names it serves and reaches,      │
│                                                where it takes its updates and its feeds from,    │
│                                                the hosts atomos's own tools reach -- whatever a  │
│                                                feed lists                                        │
│ blocked       dropped and logged as the feeds  this machine forwards for others                  │
│               list them, to and from every     (firewall.routes): a client calling a botnet's    │
│               network it forwards for:         controller or a hijacked netblock at a literal    │
│               abuse.ch Feodo Tracker (CC0      address, which no resolver sees, is stopped here  │
│               1.0, for any use), Spamhaus                                                        │
│               DROP (Spamhaus's DROP Fair Use                                                     │
│               Policy, free of charge and                                                         │
│               revocable, credit to The                                                           │
│               Spamhaus Project)                                                                  │
│ persistence   on the pool system               `target: installation` has a pool, so what it     │
│                                                keeps there -- its journal, its device vault, the │
│                                                datasets it mounts -- outlives a boot             │
│ state         kept on the pool system: Kea's   the machine has a pool, so each place its         │
│               leases, the threat feeds' zones  services keep state in is a dataset of its own on │
│               and lists and what the fetcher   it, which outlives a boot: system/atomos-kea at   │
│               knows of each, the last time     /var/lib/kea, system/atomos-feeds at              │
│               the clock was known              /var/lib/atomos-feeds, system/atomos-timesync at  │
│               synchronised, the timers'        /var/lib/systemd/timesync, system/atomos-timers   │
│               records                          at /var/lib/systemd/timers                        │
│ filesystem    ZFS, OpenZFS built for this      a pool is ZFS (decision 0054): the build compiles │
│               image's kernel                   the OpenZFS release this atomos pins, once per    │
│                                                kernel, and signs its module with the project's   │
│                                                Secure Boot db key                                │
│ boot set      2 disks, mirrored boot: the      it is atomos's standard where `boot.disks` is not │
│               machine starts with 1 of them    written (Q-508, decision 0100)                    │
│               lost                                                                               │
│ redundancy    the pool system survives 1 of    `survives` is atomos's standard where it is not   │
│               its 2 disk(s): a 2-way mirror    written (Q-509, decision 0100): the table says 1  │
│                                                (a mirror)                                        │
│ journal       kept on the pool system, a       it is the pool that holds the machine's state,    │
│               tenth of it at most, 90 days     and the journal has a dataset of its own there,   │
│                                                which atomos's standard bounds; the journal is    │
│                                                security evidence, and the project's              │
│                                                `retention.security_evidence` says 90 days, line  │
│                                                40 of its file                                    │
│ detail        normal: every program says what  nothing debugs by default, the standard           │
│               somebody needs the morning       (CONTRIBUTING §12d): debug detail is personal     │
│               after, and none debugs           detail, written for a search in the image file's  │
│                                                `diagnostics`                                     │
│ proprietary   both vendors' processor          every image carries the proprietary parts its     │
│               microcode, loaded early; the     hardware needs, and building it agrees to their   │
│               general firmware                 terms (manual/src/concepts/what-is-not-free.md)   │
│ address       192.168.10.1/24 on private       this machine provides private: its range's first  │
│                                                host                                              │
│ address       192.168.11.1/28 on admin         this machine provides admin: its range's first    │
│                                                host                                              │
│ address       the PPPoE session's on external  its `pppoe` block dials the session, which is     │
│                                                given the address                                 │
│ names         on private: files as             this machine runs private, and the project's      │
│               192.168.10.5                     other machines on it are asked for there, by      │
│                                                their names                                       │
│ trust         nothing of the instance's yet:   the clock and the resolver of gw01 are served     │
│               its root is not made             with a certificate of the internal CA, and every  │
│                                                machine of the project may ask them               │
│ exposure      nothing                          the internet reaches into external, and reaches   │
│                                                what is named for it there                        │
│ idle timeout  7440 s for a connection out of   a translator forgets an idle connection after two │
│               external, the kernel's 432000 s  hours and four minutes at the least (RFC 5382),   │
│               for every other                  longer than TCP's keepalive; one routed or to     │
│                                                this machine is not taken up again where the SYN  │
│                                                proxy answers, and is kept                        │
│ bogons        refused on external              no sender on the internet has an address of the   │
│                                                special-purpose blocks (RFC 6890) -- where this   │
│                                                machine's own address there is one the internet   │
│                                                routes to                                         │
│ fragments     to this machine, dropped on      nothing this machine runs or translates there     │
│               private and admin                takes one: no service over UDP of the operator's, │
│                                                no WireGuard, no link, no TCP port the internet   │
│                                                reaches, nothing translated out of it             │
│ connections   6 % of the memory, 131072        this machine carries other machines' connections: │
│               entries at least                 it serves a network, or the internet reaches      │
│                                                something of its (measurement 0097)               │
│ ingress       XDP on private (early, dhcp,     the program runs only where it guards what the    │
│               storm), admin (early, storm)     ruleset cannot, since attaching it takes a        │
│                                                virtual card's receive offloads: on a network     │
│                                                this machine provides, DHCP limited per client    │
│                                                before Kea's packet socket sees a frame, and      │
│                                                broadcast and multicast; on one its DHCP client   │
│                                                listens on untagged, a DHCP message tagged for a  │
│                                                VLAN the machine does not carry dropped before    │
│                                                the client's packet socket reads it; and on a     │
│                                                VLAN of a port it runs on. Where it runs, what    │
│                                                the ruleset drops anyway is dropped before the    │
│                                                stack (decision 0086)                             │
│ built         uki                              `target: installation`, line 99: an installation  │
│                                                boots its UKI, which the installer lays onto the  │
│                                                machine's disks                                   │
│ replaced      /etc/motd by ./motd              `replaces_atomos` says so at line 28, and atomos  │
│                                                would write it otherwise                          │
├─ Protection ─────────────────────────────────────────────────────────────────────────────────────┤
│ Admission            22 not built (M5.72), 2 gaps (control-plane-at-the-switch)                  │
│ Isolation            6 at run time (M5.74), 2 not built (M5.71)                                  │
│ Firewall             23 held, 2 not built (M5.71), 2 gaps (control-plane-at-the-switch)          │
│ Threat lists         8 held, 6 by design or another machine's                                    │
│ Ingress program      22 held, 2 not built (M5.71), 1 by design or another machine's              │
│ Intrusion detection  22 not built (M5.285, M5.58), 2 by design or another machine's              │
│ Decoys               5 not built (M5.128)                                                        │
│ Rate limits          23 held, 2 not built (M5.71), 2 by design or another machine's              │
│ Destination host     16 by design or another machine's                                           │
│ Each cell            atomos protection show                                                      │
├─ Risk ───────────────────────────────────────────────────────────────────────────────────────────┤
│ level    medium                                                                                  │
│ reach    the internet reaches nothing                                                            │
│ traffic  it serves private, admin, 1 route through it                                            │
│ data     it keeps the pool system                                                                │
├─ Pulled in ──────────────────────────────────────────────────────────────────────────────────────┤
│ networkmanager  networks needs networkmanager on its machine                                     │
├─ A build on this computer lacks ─────────────────────────────────────────────────────────────────┤
│ Secure Boot db key  no Secure Boot db key in examples/office/atomos.project.keys, the project's  │
│                     keys: every machine starts under Secure Boot, and nothing is built unsigned  │
│                     (Q-405, decision 0063), so `secure-boot-db.key` and `secure-boot-db.crt`     │
│                     belong there. A project has one db key, for all its machines, which `atomos  │
│                     init` makes, and this one has none: `atomos key create secure-boot-db -p     │
│                     examples/office` makes it, as `atomos init` does                             │
│ PCR policy keys     `pcr-policy.key` and `pcr-policy-ready.key` are not in                       │
│                     examples/office/atomos.project.keys/gw01: every image of the machine signs   │
│                     its PCR policy with them, and an installed machine opens what it sealed only │
│                     under the key it sealed it to (decision 0065). For a machine never           │
│                     installed, `atomos key create pcr-policy --machine gw01 -p examples/office`  │
│                     makes them; an installed machine's are put back from where they are kept     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; examples/office/atomos.project.yaml lists no administrator yet: `atomos admin init examples/office/atomos.project.yaml <your name> --mail <address>` admits you as its first and makes the vault
warning[clients-isolated-on-a-wire]: the clients of "private", "admin" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once an administrator states, signed, that the switch keeps its ports apart, a statement a leak found at run time revokes (M5.74)
warning[control-plane-at-the-switch]: "private", "admin" are served through one socket each, and the switch or access point beyond each holds the link's control plane: enable DHCP snooping with dynamic ARP inspection, RA guard (RFC 6105) and DHCPv6-Shield (RFC 7610) on its ports, this machine's port the one trusted. atomos serves IPv4 alone, so the IPv6 router and the DHCPv6 server of each are vacant, and a device that advertises itself as either becomes the router and resolver of every client keeping IPv6 on -- which DHCP snooping alone does not stop. Once its intrusion detection runs (M5.269), this machine says a rogue router advertisement or DHCPv4 server its port hears; a unicast advertisement and a DHCPv6 answer never reach it, and an advertisement whose every lifetime is nought it does not say, though a host still takes its hop limit, link MTU and the flags that send it to a DHCPv6 server; it opens the protection matrix's cells C11 admin / ADM, C11 admin / NFT, C11 private / ADM, C11 private / NFT (`atomos protection show`)
warning[data-without-backup] acknowledged: the office has no machine that holds backups yet; /srv is mirrored on two disks
warning[unlock-key-without-escrow] acknowledged: take the whole `acknowledge` block out once `atomos key create recovery` has made the project's recovery key
warning[instance-root-not-made]: every machine of the project is to trust the project's CA root, as the clock and the resolver of gw01 are served with a certificate of the internal CA, and every machine of the project may ask them -- and the root is not made: this image trusts it not, until a build of a machine of the project makes it in the project's vault and the image is built again
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', which a build given them binds -- `--settings`, as `atomos install --settings` builds -- while the settings a medium carries for atomos Setup are not read for it until roadmap M8.2
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built; until then the image is built and tested
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
```

## A misspelled key refused

```
$ atomos validate docs/listings/refused/misspelled/gw.atomos.yaml
? failed
Validate docs/listings/refused/misspelled/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[schema-mismatch]: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, ssh, diagnostics, dyndns, services, vault, boot, pools, file_cache, target, updates, acknowledge
 --> docs/listings/refused/misspelled/gw.atomos.yaml:3:1
  |
3 | keybord: ********
  | ^^^^^^^
  = help: did you mean `keyboard`?
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/schema-mismatch.html
```

## A machine tested

```
$ atomos test gw.efi
Build [..]/.cache/atomos/prober/prober-[..].atomos.yaml · 40 steps
 ✓ [ 1/40] Read configuration and resolve variables                                            0.0 s
 ...
 ✓ [38/40] Update lock list [..]/.cache/atomos/prober/prober.atomos.lock                       0.0 s
 ...
 ✓ [40/40] Move outputs into place                                                             0.2 s
Test gw.efi · 5 steps
note: [..] claims, each said as it is answered
 ✓ [1/5] Start the prober on 3 wires                                                           6.0 s
 ✓ [2/5] Start gw.efi                                                                          0.0 s
     ✓ system:hostname/live [hostname:4] 1 of 136
     ✓ hardening:ptrace [hardening:-] 2 of 136
     ...
 ✓ [3/5] Wait for its answers to what is asked from inside                                    16.8 s
     ✓ ssh:reachable/private [ssh.reachable_from:20] 97 of 136
     ...
 ✓ [4/5] Wait for the prober's answers from every network                                     36.6 s
 ✓ [5/5] Ask each lease's name again once it reloaded its resolver                            [..] s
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
 ✓ [2/2] Hold its UKI to office/atomos.project.keys/secure-boot-db.crt                         0.0 s
note: gw counts 1 publication by ada (20261216T0900Z): the actor's 1 in the last hour of a limit of 5 and 1 in the last day of 20, the project's 1 of 10 and 1 of 40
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
│ names         on servers: files as             this machine runs servers, and the project's      │
│               192.168.20.14; intranet as       other machines on it are asked for there, by      │
│               192.168.20.150                   their names                                       │
...
Validate examples/studio/files.atomos.yaml · 6 steps
...
│ address        192.168.20.14 on servers, from   files writes no address on servers, which router │
│                its name                         provides: one is derived from its name, among    │
│                                                 the range's hosts outside the run handed out,    │
│                                                 and its provider's resolver answers the name     │
│                                                 with it                                          │
...
Validate examples/studio/desk.atomos.yaml · 6 steps
...
┌─ What the internet reaches, across the project ──────────────────────────────────────────────────┐
│ router  WireGuard into remote on udp/51820, and nothing else                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Workloads and the entries that keep their data ─────────────────────────────────────────────────┐
│ Subject                   Aspect                 What follows                                    │
│ workload wiki             runs                   2 to 6 copies, as their processor and memory    │
│                                                  use ask, never more than the machines carry     │
│                                                  beside what each keeps for itself (decision     │
│                                                  0431) (line 151)                                │
│ workload wiki             cluster                none: no site writes one (sites.cluster), and   │
│                                                  nothing runs it (line 148)                      │
│ workload wiki             objects                Namespace workload-wiki, Deployment             │
│                                                  workload-wiki/wiki, HorizontalPodAutoscaler     │
│                                                  workload-wiki/wiki, PodDisruptionBudget         │
│                                                  workload-wiki/wiki; its image by its digest,    │
│                                                  never pulled; its memory its request and its    │
│                                                  limit (line 148)                                │
│ workload wiki             placement              spread by the scheduler                         │
│ workload wiki             set                    interchangeable containers, a Deployment: any   │
│                                                  copy stands in for another (line 150)           │
│ workload wiki             spread                 one copy a machine as far as the machines       │
│                                                  allow, and never left unscheduled for want of   │
│                                                  one (topologySpreadConstraints over             │
│                                                  kubernetes.io/hostname, maxSkew 1,              │
│                                                  ScheduleAnyway) (line 150)                      │
│ workload wiki             disruption budget      one copy away at a time in a drain, the next    │
│                                                  once its replacement is ready                   │
│                                                  (PodDisruptionBudget maxUnavailable 1) (line    │
│                                                  150)                                            │
│ workload wiki             machine lost           its copies there are started elsewhere 30 s     │
│                                                  after the machine is found lost, about 85 s     │
│                                                  after the loss (not-ready and unreachable       │
│                                                  tolerated 30 s) (line 150)                      │
│ workload wiki             identity               spiffe://studio.example.com/workload/wiki (line │
│                                                  148)                                            │
...
│ database cluster wiki-db  placement              on files, intranet (line 136)                   │
...
│ bucket wiki-attachments   placement              across the object storage's servers             │
...
│ the scheduler             memory                 3GiB at the most copies, spread over the        │
│                                                  machines that may run it: wiki                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Observation of the workloads ───────────────────────────────────────────────────────────────────┐
...
│ wiki      service row  verdict, open findings' count, link /d/d-b2ab21bb383e0be04efbd423070cbe94 │
│                        (examples/studio/atomos.project.yaml, line 148)                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now, and run once atomos runs its images and providers
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, unlock-key-without-escrow, instance-root-not-made, zfs-device-open, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing, backups-held-once, unbuilt-workloads
```
