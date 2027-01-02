# The threat model

**Reviewed:** 2026-12-31 · **Next review:** 2027-12-31

atomos's security context and threat model, once, for the whole product
([CONTRIBUTING §7a](../CONTRIBUTING.md#7a-the-test-strategy), rule 13;
roadmap M4.8). Decision 0088 makes atomos follow IEC 62443-4-1, whose SR-1
asks a supplier to state the context a product is meant to be used in, and
whose SR-2 asks a threat model of the product -- its flows and trust
boundaries, the threats at each, how each is mitigated, the external parts
it rests on -- kept current and reviewed at least once a year; NIST SP
800-218, among the standards read against atomos clause by clause
(D-20261229-1511), asks the same of a design (PW.1.1). Secure design, its
review, threat-based testing and the operator's guidance build on this
page.

A feature that crosses a trust boundary writes its own threat model in its
decision record (§7a rule 13); this page indexes those models
([The records' threat models](#the-records-threat-models)) and never copies
them. It states what they share -- what atomos is, what it guards, what it
assumes of its place -- and every boundary of the product, each threat at
it with what answers it: a decision, a requirement, a claim a running
machine proves, a conformance rule or a test; or `open` and the roadmap row
that carries it. Rule C-THREATS-1 holds the index to the records, every
threat to that form, and the next review to a year after the last.

How to read a table of threats: **ID** is the threat's id, `B<n>.<m>` of
the boundary it stands under, kept when rows are added; **STRIDE** names
its kinds -- Spoofing, Tampering, Repudiation, Information disclosure,
Denial of service, Elevation of privilege; **Asset** names what it
endangers from [the table of the assets](#the-assets), whose level ranks
it; **Answered by** names what answers it. An answer that holds in part
names the rest and the row that carries it. A residual a record accepts
says so and names the record; only "accepted by the owner" is the owner's
own acceptance, and every other acceptance waits for his confirmation.
Identifiers are the project's: `REQ-` the specification's requirements
(`docs/specification/`), `C-` CONTRIBUTING's rules and `STD-` its
standards, `R` the desktop rulebook's rules, a name in `area:name` form a
claim (`crates/atomos-config/src/expectations/`), `M<n>.<k>` a row of [the
roadmap](planning/roadmap.md), `D-<date>-<time>` a decision of the
register, the owner's or the coordinator's as
[decided](planning/decided.md) records it, and `Q-<n>` a settled question
([questions](QUESTIONS.md)). A record's own threat ids are named with it
-- "0291's threat B10" is decision 0291's, not this page's B10 -- and
decision 0309's properties of the ruleset, V1 to V6, are its own.

## The security context

### What atomos is

atomos is one machine type whose configuration decides what a machine
does: serve a project's networks and services, forward between networks,
hold a person's session, run a kiosk's one app, join a cluster -- or
several of these at once. It is never a kind of machine: whether a
machine is a server or a desktop, and whether it stands in a rack, on a
desk, in a bag or on a wall, cannot be known, nothing is built on it, and
no risk here is argued from an assumed place (the owner, D-20261223-0828;
CONTRIBUTING, "One machine type, and no kind of machine"). What atomos
knows of a machine, and what every boundary below follows, is what its
configuration says: the components it holds, its open listeners and from
where each is reached, who may sign in, and the hardware really present.

Around the machines stand the project's administration -- its
administrators, their keys and rights, the project's vault, the register
of signed acts and, where a project has one, the management plane of its
sites -- and atomos's own making: the source, the build, the release key
and the releases. Each is a boundary of this page.

**Updates without a management plane** come, in the owner's words, "from
an online store the project sets up, fetched at once, installed in the
background and applied with the next restart, migrations included, so that
an atomos desktop can be published for everyone without infrastructure of
their own; or from the live Setup, which must carry the newer version; or
by a command on the machine from a file; or from the administrator's
project by the command line over the network, for IoT devices above all.
Never a downgrade, by any way. It is an administrator's tool, nothing in
the Settings app" (D-20261229-2358-4). The coordinator amended it on
2026-12-31 (decisions-r26 N3 (d)): without a plane nothing composes a
security version by itself; an administrator builds and publishes it, and
machines on a store then fetch and apply it.

**Administrators:** "an administrator gets full rights on a machine from
afar through Identity, and through the vault where Identity is not
reachable; there is no list of administrators on the machines, since it
goes stale; if the vault is gone, the vault is repaired first. Where there
is no vault, the project has one administrator anyway, as was decided, so
the administrator cannot really change; when the circumstances change,
this has to be considered, and it has to work well" (D-20261229-2358-5).

**Vulnerabilities:** reports of a vulnerability in atomos come to the owner
by mail, and he looks at them (D-20261229-2358-11; [SECURITY.md](../SECURITY.md));
a mend for a vulnerability not yet public stays off the public mirror until
its release (D-20261229-2358-12, the coordinator's reading of the owner's
words); whoever sells a product with atomos
reports exploited vulnerabilities to the authority, and the atomos project
does not (D-20261229-2358-10).

### What atomos is not

- No product with a warranty: atomos is offered as is, and whoever deploys
  it commercially carries a manufacturer's duties (decision 0088 as
  amended; REQ-DOCS-257).
- Not a defence against a person against themselves: a development
  environment is no boundary against the person who runs it (decision
  0298), and a person's own unconfined processes share that person's
  rights until the confinement of apps lands (decision 0274).
- Not a defence against hardware that lies: firmware that measures falsely,
  an interposer on the TPM's bus, faults injected into a TPM are beyond any
  software design (decision 0291's threat model).
- Not the operator's own risk analysis, policy or training (the release
  document, decision 0314).

### The assets

| Asset | Where it lives | Level | What its loss costs |
| --- | --- | --- | --- |
| the system image | the signed unified kernel image and the verity-protected root in a machine's two slots | critical | every other asset: a changed system runs as atomos |
| the vault | a machine's secrets, sealed to its TPM on the ESP and open in its memory while it runs | critical | the machine's keys, its pools' keys and its services' credentials |
| the device identity | the TPM's keys -- endorsement, storage root, attestation, usage -- and the act that admitted the machine, on every ESP | critical | the project takes another machine, or a copy, for this one |
| people's data | persons' homes on encrypted pools and each person's store of secrets | critical | what the persons of the machine keep |
| workloads' data | the databases, key-value stores, buckets and volumes of a project's workloads | critical | what the project's workloads hold |
| the session | a person's live screen, input, clipboard and devices | critical | what a person sees and types, and acts in their name |
| the configuration | the project's files and the signed plans built from them | critical | what every machine of the project does |
| the register | the admission register, the project ledger and the brake's ledger, each of signed acts | critical | who is an administrator, which machine is the project's, what was done |
| the project's vault | a file in the project's repository, its key wrapped to each administrator | critical | every machine's secrets as the project keeps them |
| administrators' keys | each administrator's computer (`~/.ssh/id_atomos`, encrypted) and enrolment token | critical | the rights of that administrator |
| backups | ZFS raw streams on the backup hubs and at other sites, ciphertext only | critical | the copies data is restored from |
| served networks | the traffic of the networks a machine serves and forwards between | critical | the clients' traffic and the clients themselves |
| the services | what a configuration offers: names, addresses, time, routes, a session, a kiosk | major | the service, visibly and recoverably |
| the journal | a machine's journal and the receiver's copy | major | the evidence of what happened |
| the source | the repository, its history and the public mirror | critical | every image built from it |
| the build | the build machines, the toolchains, the crate store, the recipes' inputs and the secrets the build environment holds | critical | every image built on it |
| the release key | a file the owner keeps and signs with (D-20261223-0652-2) | critical | every machine takes what it signs |
| an unpublished vulnerability | a report and its mend until the release that carries the mend | critical | an attack on every machine before its mend |

The levels are §7a rule 10's: critical where a loss can breach the
confidentiality, integrity or authenticity of a machine or its secrets,
lose or silently corrupt data, or accept an artefact other than the one
signed; major where a function fails visibly and recoverably.

### What atomos assumes of its place

Each assumption is said once here, with what states it and what follows
where it does not hold.

| Assumption | Stated by | What follows |
| --- | --- | --- |
| Nothing of a machine's place: anyone may hold any machine, at any time; no place, room or kind of machine is assumed | D-20261223-0828; physical access is no setting (D-20261230-0026) | the boundaries B1 to B3 hold whoever holds the machine |
| "Servers and routers unlock themselves, always, and start everything, since unattended restarts for updates demand it; what cannot start does not hold up the rest; there is no tier that opens the network alone" -- and since atomos knows no kind of machine, no machine has a start PIN | D-20261229-2358-6; D-20261230-0009 | whoever holds a running or a started machine holds what its running services hold; a person's data stays closed without that person's sign-in (decision 0291) |
| Whoever can boot Setup can erase the device; atomos cannot prevent it, and recommends a firmware password, in Setup and in the manual | D-20261229-2358-8 | the device's data is lost to whoever boots Setup; backups (B12) restore it |
| The firmware measures honestly into the TPM, and the TPM is honest | decision 0291's threat model; decision 0065 | the seal (B2) and the device's proofs (B11) are worth what the firmware and the TPM are; a TPM of a broken class is refused as data (decision 0291) |
| The networks a project declares are what it declares: `internet: none`, `outbound` or `exposed`; on every other network a client may still be hostile | the configuration's networks; decision 0309 | every opening has a limit per client (STD-SEC-53), wherever it is reached from |
| An administrator is trusted within the rights the catalogue gives, and one alone is braked | decisions 0096 and 0097 | a `full` administrator acting alone is alarmed, not stopped (B10.2, B10.8) |
| The project's sites agree by a majority | decision 0379 | a project of one site has no majority to stop a captured plane (B11.15) |
| The release key is a file the owner looks after; he signs each version himself, with a backup key at most | D-20261223-0652-2; D-20261229-1147-8 | B19.11 |
| The organisation that deploys atomos keeps what is its own: its policies, its risk analysis and the risks it accepts, its processes, contact persons and training; whoever deploys atomos commercially carries a manufacturer's duties | decision 0088, amended 2026-12-20 by the owner's answer; decision 0314 point 1 | the release document supplies the inputs and names what stays the organisation's; no threat on this page is answered by an organisation's measure |
| An administrator's own computer, which holds that administrator's key and enrolment token, is kept by that administrator | no decision states it: open, M4.337 | whoever takes an administrator's computer and its key's passphrase holds that administrator's rights until the key is suspended (B10.3) |

### Who attacks

The boundaries below are drawn against these adversaries, each with what
they can do at the start: a stranger on the internet, who reaches what a
machine's exposed network opens; a client of a served network, who reaches
what that network's openings offer and forwards through the machine; a
person at the machine, with its ports, its boot menu and Setup, alone with
it for as long as they like; a person signed in, and the programs that
person runs, with that person's rights; another person of the same
machine; an app that turned hostile; a captured machine of the project,
with root; a captured site, or its plane; an administrator acting alone,
or one whose key was stolen; an upstream project or a registry that
publishes a tampered release; a contributor or an agent whose change lands;
and whoever learns of a vulnerability before its mend is published.

## The model

Each boundary below is opened by a fact of the configuration, or, for
B17 to B20, by atomos's own making. Its flows are what crosses it, and a
reader checks it against the code named under it. The openings of every
machine come from one function, `atomos_config::openings::openings`
(`crates/atomos-config/src/openings.rs`), which the firewall's ruleset, its
claims and the manual's [protection
matrix](../manual/src/reference/protection-matrix.md) are written from; the
walls of every unit atomos writes are the baseline of
[the unit module](modules/systemd-unit.md), held by C-HARDENING-1 to
C-HARDENING-4.

### B1 -- The boot chain: firmware to the running system

**Opened by:** every machine. **Flows:** the firmware's Secure Boot (its
db, dbx, KEK and PK) starts the systemd stub of a unified kernel image on
the ESP; the stub measures into PCR 11 and 12 and starts the kernel and its
initrd; the root is mounted under dm-verity from the hash the signed image
names. **Check it against:** `docs/boot/`, the REQ-BOOT rows of
`docs/specification/boot.md`, decision 0065's signed PCR policy.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B1.1 | T | A foreign boot loader or medium starts in atomos's place | the system image; the vault | Secure Boot with the project's own keys, no shim and no MOK (Q-323); REQ-BOOT-2; REQ-INSTALL-52 to REQ-INSTALL-55; the seal opens nothing for it (PCR 7, decision 0065); the key sets: M8.5 |
| B1.2 | TE | Secure Boot switched off, or the firmware left in setup mode | the system image; the vault | warned at every start (REQ-BOOT-137), `atomos doctor` (REQ-CLI-192); the seal does not open (decision 0065); stopping the start: open, M4.139 (REQ-BOOT-179) |
| B1.3 | TE | A kernel command line laid by a boot entry or typed at the menu | the system image | the stub takes the image's own `.cmdline` under Secure Boot (decision 0260); REQ-BOOT-31; REQ-BOOT-178 (M4.139) |
| B1.4 | TE | A signed add-on, credential or system extension laid on the ESP | the system image; the vault | PCR 12 bound at noughts (decision 0065); REQ-BOOT-120 |
| B1.5 | E | A boot loader registers an initrd that a stub of systemd 261 or later loads | the system image | REQ-BOOT-256: the build refuses such a stub until one refuses a registered initrd (D-20261231-1241-3); QEMU test `planted_initrd::a_boot_entry_s_initrd_lays_no_test_s_parts_on_a_signed_image` |
| B1.6 | T | The root file system changed on the disk | the system image | dm-verity under the signed root hash: REQ-BOOT-46, REQ-BOOT-49, REQ-BOOT-50, REQ-BOOT-54; claim `target:root/verified` (REQ-BOOT-56) |
| B1.7 | T | Files planted on the ESP, which no signature covers, or left stale there | the system image | open: M7.33 -- REQ-BOOT-142, claims `boot:set_complete`, `boot:every_copy_current`, `boot:no_secret_on_esp` |
| B1.8 | TE | An older signed image, still on the ESP or booted from the menu, opens the vault | the vault; the system image | open: M9.19 -- the seal holds no minimum version (decisions 0065 and 0078 name it); a start below the floor is said at the critical priority (REQ-UPDATE-67, claim `updates:floor`) |
| B1.9 | D | The rollback counter pushed ahead by root or a member of `tss` | the services | accepted as a residual by decision 0078, to be confirmed by the owner; the counter: REQ-UPDATE-68 |
| B1.10 | T | A change of firmware or option ROMs moves PCR 7 | the vault; the services | decision 0065: the machine opens once by its recovery path; predicting PCR 7 across changes of db and dbx: open, M8.20 (REQ-VAULT-124) |
| B1.11 | ST | Firmware that lies in its measurements, or an interposer on the TPM's bus | the vault; the device identity | accepted as beyond any software design by decision 0291's threat model, to be confirmed by the owner; salted sessions (REQ-TPM-6) |
| B1.12 | T | A power cut leaves Setup the default entry, which then erases unasked | people's data | `loader.conf`'s default entry (decision 0260), QEMU test `setup_entry`; on an ESP shared with another system: open, M8.42 |

### B2 -- The disk at rest and the vault sealed to the TPM

**Opened by:** every machine. **Flows:** Setup seals the vault once to the
TPM, bound to the signed PCR 11, to PCR 7 and to PCR 12 at noughts, and
lays the seal on the ESP; each start unseals it before the barrier phase
and derives the pools' keys from it. **Check it against:**
`docs/specification/vault.md`, `docs/specification/tpm.md`, claims
`vault:sealed/tpm` and `vault:sealed_moment_closed`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B2.1 | I | A disk read in another computer | the vault; people's data | one TPM seal (decision 0258): REQ-TPM-17, REQ-VAULT-115; claims `vault:sealed/tpm`, `vault:sealed_moment_closed` (REQ-VAULT-315, REQ-VAULT-316); pools encrypted under keys from the vault (REQ-STORAGE-10, REQ-STORAGE-84) |
| B2.2 | I | The seal opened again from the running system | the vault | the barrier phase halts on failure (decision 0065); REQ-BOOT-121, REQ-BOOT-122; claim `ssh:sealed_moment_closed` |
| B2.3 | ST | A seal, or another secret's file, planted on the ESP | the vault | the seal's kind, attributes and policy checked before it is unsealed (REQ-TPM-18); the other files' headers: open, M8.30 (REQ-VAULT-118) |
| B2.4 | T | The recovery escrow's fingerprint line planted on the ESP | the vault | open: M8.24 -- decision 0258 names it |
| B2.5 | I | A pool or a home left unencrypted | people's data | REQ-STORAGE-106; REQ-CONFIG-726; encryption by default everywhere: open, M19.34 (REQ-STORAGE-107) |
| B2.6 | T | A start with a changed PCR 7 mounts datasets planted unencrypted | the system image; people's data | open: M4.337 |
| B2.7 | E | A delegation planted on the disk opens every dataset to every account | people's data | M19.76; the backup's path: open, M4.337 |
| B2.8 | I | The key the PCR policy is signed with is stolen | the vault | each machine's own, never the db's (decision 0065); accepted as a residual by decision 0291's threat model, to be confirmed by the owner |
| B2.9 | D | The vault does not open | the services | the machine runs without its secrets and says `vault-not-opened` (decision 0258, REQ-VAULT-83); everything else starts (D-20261229-2358-6) |
| B2.10 | TD | The TPM cleared from the firmware's menu, or its owner and lockout authorization left empty | the vault; the device identity | open: M4.64 (REQ-VAULT-127) -- Setup takes a storage key it finds and asks the firmware's clear through the Physical Presence Interface (D-20261231-0326-2) |
| B2.11 | I | Memory read after a cold boot | the vault; people's data | open: M4.202 |
| B2.12 | T | The vault's or a person's records on the disk rolled back | the vault; people's data | open: M4.337 |

### B3 -- A person at the machine: the console, Setup and the ports

**Opened by:** every machine and every port it has; a session's lock for
B3.6 and B3.7.
**Flows:** the boot menu and Setup; the keyboard, the screen and the lock;
every port a device is plugged into -- USB, Thunderbolt, PCIe -- and the
media read from them. **Check it against:** `docs/specification/installer.md`,
`docs/specification/peripherals.md`, decision 0310's admission of devices.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B3.1 | TD | Whoever boots Setup erases the device | people's data | accepted by the owner: D-20261229-2358-8 -- a firmware password recommended in Setup and the manual (REQ-INSTALL-126, M8.5); the wipe confirmed by the machine's name (REQ-INSTALL-145, M8.25) |
| B3.2 | S | A false Setup collects an administrator's signature | administrators' keys; the register | Setup takes only keys with `enrol` (0291's threats B10 and B14); REQ-INSTALL-174; M8.14 |
| B3.3 | I | A machine taken whole and started | people's data; the vault | accepted by the owner: D-20261230-0009 -- no start PIN; a person's data opens only with that person's sign-in (decision 0291); a revocation acts as a lock (decision 0379) |
| B3.4 | E | A shell at the console through rescue or emergency mode | the system image; the vault | no login and no shell (REQ-BOOT-229; D-20261224-1352); Setup's rescue: M8.42 |
| B3.5 | E | Emergency access where Identity and the vault are out of reach | the vault | open: M18.21 (REQ-LOGIN-122, REQ-LOGIN-123) |
| B3.6 | TE | A device at a locked machine reaches a vendor driver or types | the session | decision 0310's threat model; D-20261230-1709-2 (a keyboard at the lock by the generic driver alone); REQ-PERIPHERAL-1 to REQ-PERIPHERAL-5; on in shipped images: M4.98 |
| B3.7 | S | A process of the person clears the lock's latch (`SetLockedHint`) | the session | open: M22.163 -- decision 0310 |
| B3.8 | TI | Direct memory access through Thunderbolt, USB4 or PCIe | the vault; the session | open: M4.99 (REQ-PERIPHERAL-101), M8.40 |
| B3.9 | E | A stick's file system, label or partition GUID taken by the mounter or at power-on | the system image; the session | open: M22.164 (REQ-PERIPHERAL-115, REQ-PERIPHERAL-118); the ESP's GUID and mounts by label: M4.337 |
| B3.10 | E | A device's usbfs node reached before it is admitted | the session | open: M4.98 (REQ-PERIPHERAL-96) |
| B3.11 | I | A hibernation image holds the vault's keys | the vault | hibernation refused (REQ-POWER-4) |
| B3.12 | SE | The TPM's count of wrong passwords reset from another system, or its lockout reached by a person at the seat | the vault | open: M4.64 (REQ-VAULT-127) |

### B4 -- The internet to a machine's exposed network

**Opened by:** a network whose `internet` is `exposed`, and whatever is
reached from it: `ssh.reachable_from`, a service's `reachable_from`,
`wireguard`. **Flows:** packets from anywhere, through the ruleset's early,
prerouting and input chains, to the openings declared. **Check it
against:** `openings()`, [the firewall's page](modules/firewall.md), claims
`firewall:answers/<network>`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B4.1 | S | Forged inside, bogon or martian source addresses | served networks | strict reverse-path check before the tracker (REQ-FIREWALL-91); claims `firewall:unspoofed/<network>`, `firewall:bogons/<network>` |
| B4.2 | D | A flood of SYN segments | the services | a SYN proxy above a threshold (REQ-FIREWALL-87, REQ-FIREWALL-88), claim `firewall:handshake_thresholds`; XDP cookies on measured saturation: M5.50 |
| B4.3 | D | Forged senders fill an opening's set or the connection table | the services | counting stops and the service stays up (REQ-FIREWALL-30); ceilings per client (REQ-FIREWALL-26 to REQ-FIREWALL-29), claim `firewall:connection_table` |
| B4.4 | D | A flood of fragments | the services | dropped before reassembly where nothing needs them (REQ-FIREWALL-95) |
| B4.5 | D | A flood larger than the line | the services | open: M4.337 -- no machine drops what its line never carries ([the firewall's page](modules/firewall.md)) |
| B4.6 | IE | A port answers that the configuration does not declare | served networks; the services | one list of openings (`openings()`), claim `firewall:answers/<network>`, scanned from outside (STD-SEC-52) |
| B4.7 | E | SSH reached from the internet | the vault; the configuration | decision 0309 (V2): warned as `reached-from-the-internet`; keys only (REQ-SEC-15); `MaxStartups` and `PerSourcePenalties` |
| B4.8 | T | The threat feeds or the countries' database tampered with | the services | each version checked whole, the last good kept (decisions 0089 and 0092); REQ-FIREWALL-108, REQ-FIREWALL-115, REQ-FIREWALL-116, REQ-FIREWALL-119 |
| B4.9 | TE | A service forwarded inward by translating destinations | served networks | the proof refuses a translation of destinations (decision 0309); no route from the internet (V4): open, M21.43 |
| B4.10 | E | IPv6 reaches the exposed network | served networks | never on there (decision 0309, V6); open: M5.131 (REQ-FIREWALL-159) |
| B4.11 | D | A flood of WireGuard handshakes | the services | its port untracked, a ceiling per address and the kernel's own limiter ([WireGuard](modules/wireguard.md)) |
| B4.12 | ST | A forged source spends a real sender's ceiling; a request smuggled past the edge's judgement | the services | open: M5.3, M4.337 |

### B5 -- A served network to the machine's own services

**Opened by:** a network whose `role` is `provider` (names, addresses,
time, NTS-KE where the vault opens at boot), `ssh.reachable_from`,
`updates.reachable_from`, `services`, `backup` and `pools.holds`, a pair of
`machines.instances`, a pair the reflector joins, an 802.1X port.
**Flows:** a client's request to the machine's own listener. **Check it
against:** `openings()` (every opening with its limit, `Limit::of`), the
units' walls (claims `hardening:confined/<unit>`, `services:confined/<name>`).

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B5.1 | S | A client speaks from another network's address | served networks | strict reverse-path check (REQ-FIREWALL-91); claim `services:resolver_closed/<network>/from/<other>` |
| B5.2 | D | One client starves the others | the services | a limit per client on every opening (STD-SEC-53); REQ-FIREWALL-26 to REQ-FIREWALL-28; the flood oracle `atomos-modules --test limits` |
| B5.3 | D | DHCP starved below the ruleset, where Kea's packet socket reads | the services | the XDP program's budgets (decision 0086; REQ-FIREWALL-126, REQ-FIREWALL-127); no service without it (REQ-FIREWALL-143, REQ-FIREWALL-145); atomos's own server: M21.41 |
| B5.4 | S | A forged release moves a lease's name | served networks | decision 0292; M21.41 |
| B5.5 | E | A client that takes the DHCP server reaches the resolver | the services | Kea holds no socket or group of the resolver's ([Kea](modules/kea.md)); lease names by atomos's own client (decision 0313's threat model); `unbound-control` out of every image (M4.200, decision 0313 as amended; claim `hardening:not_shipped/unbound_control`) |
| B5.6 | T | A name rebound to an inside address | served networks | private addresses stripped from answers ([Unbound](modules/unbound.md)) |
| B5.7 | I | Names leak in the clear, by the resolver or by clients' queries | served networks | the resolver's second wall (REQ-FIREWALL-217, claim `firewall:resolver_walled`); clients' queries encrypted: open, M5.132 |
| B5.8 | I | The resolver answers another served network's names | served networks | open: M4.337 |
| B5.9 | S | A rogue time source, or NTP's modes 6 and 7 | the services | NTS-KE's bounds, modes 6 and 7 dropped, `IPAddressAllow=` ([time](modules/time.md)) |
| B5.10 | ST | A version pushed to the receiver by someone else | the system image | mutual TLS 1.3 before a byte is read (decision 0098); the receiver's key out of the parser's memory: open, M18.32 |
| B5.11 | S | A backup hub or a machine impersonated at the backup endpoint | backups | each machine's address alone, keys alone ([backup](modules/backup.md)); the hub's host key (REQ-BACKUP-80, M4.24) |
| B5.12 | S | A failover partner impersonated | the services | the partner's address and the pair's own authority (decision 0128); the pair: open, M21.11 |
| B5.13 | D | A chatty mDNS or SSDP device through the reflector | the services | the reflector's budget below the kernel's ([the firewall's page](modules/firewall.md)); REQ-FIREWALL-75; M5.68 |
| B5.14 | S | A second mDNS sender takes a printer's name through the reflector | served networks | open: M4.337 |
| B5.15 | SID | A station rides on a port 802.1X opened, forges a logoff, forges Starts from a station's lifetime's end, or floods the RADIUS server | served networks | decision 0433's threat model: riding on a port accepted for 1.0 by decision 0433, to be confirmed by the owner, MACsec Q-560; forged Starts from a lifetime's end keep a station on a shared segment without MACsec out while repeated (REQ-NET-885): open, to be confirmed by the owner, lessened by MACsec (REQ-NET-507) or one station a port; REQ-NET-824 and REQ-NET-825: open, M5.72 |
| B5.16 | E | A declared service leaves its unit | the vault; the configuration | its own account and an empty set of capabilities, claims `services:confined/<name>` ([services](modules/services.md)); C-HARDENING-1 to C-HARDENING-4; mandatory access control: M4.9 |
| B5.17 | E | OpenSSH's daemon, run as shipped, taken over | the vault | REQ-SEC-34; pre-authentication parsing in `sshd-auth`; the host key held by an agent (D-20261231-0325-2); its confinement: open, M4.9 |
| B5.18 | I | An operator's own service speaks in the clear | served networks | the operator declares it, and the claim `traffic:encrypted` passes no other flow in the clear (REQ-CRYPTO-10) |

### B6 -- Forwarding between networks

**Opened by:** two networks and a route between them (`firewall.routes`),
or a network the machine routes to the internet. **Flows:** a client's
packets through the forward chain to another network or the way out.
**Check it against:** the ruleset's forward chain, decision 0309's proof,
claims `firewall:closed/<from>-><to>` and `firewall:routes/<route>`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B6.1 | TE | Traffic crosses where no route permits it | served networks | the ruleset proved from its text (decision 0309, V1; REQ-FIREWALL-3); forward dropped by default (REQ-FIREWALL-8); claims `firewall:closed/<from>-><to>`; V3 and V5: open, M21.42, M21.44 |
| B6.2 | SE | A client moves to another client of its network | served networks | clients kept apart (REQ-FIREWALL-68, M5.67); `isolation: none` warned (REQ-FIREWALL-70); on a wire it rests on the switch: M5.74, M5.71 |
| B6.3 | I | A tunnel's traffic leaks by another way out (CVE-2024-3661) | served networks | decision 0137 §6; REQ-NET-845 to REQ-NET-849; M21.10 |
| B6.4 | D | One client fills the connection table | the services | ceilings per client (REQ-FIREWALL-26), claims `firewall:ceiling/<network>`; a network's own share: M5.64 |
| B6.5 | T | A fast path passes the chains | served networks | no flowtable (REQ-FIREWALL-24) |
| B6.6 | I | Clients reach the destinations of a threat feed | served networks | dropped and logged (REQ-FIREWALL-99, REQ-FIREWALL-100); a feed left out held as the weakening `threat-feed-left-out` until acknowledged (REQ-FIREWALL-101) |
| B6.7 | I | Translation shows inside addresses | served networks | masquerade only towards the internet (REQ-FIREWALL-56, REQ-FIREWALL-57) |
| B6.8 | E | IPv6 on a served or routed link | served networks | dropped at prerouting (decision 0309, V6); open: M5.131 (REQ-FIREWALL-159), M21.29 |
| B6.9 | SI | The uplink's PPPoE authentication downgraded or read | served networks | decision 0145 (CHAP-MD5; PAP only when asked twice; MS-CHAPv1 and EAP never); REQ-PPPOE-1 |
| B6.10 | TI | A lease on the way out, or the provider's segment on an untagged way out, takes the served networks' traffic | served networks | open: M4.337 |
| B6.11 | SI | The provider's router advertisements taken on the uplink; a VPN of IPv4 alone leaks IPv6 | served networks | open: M5.131 (REQ-NET-515) |
| B6.12 | D | A device on a served network fills the forwarding machine's table of neighbours | the services | open: M4.337 |

### B7 -- The cluster

**Opened by:** `sites.cluster`: k3s on the members. **Flows:** the members'
API server, etcd, kubelet and flannel between each other's addresses; the
pods' traffic on the members' bridges. **Check it against:** [k3s](modules/k3s.md),
the members' openings in `openings()`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B7.1 | S | A pod speaks from another pod's address | served networks | a pod's source held to its member's range (claim `k3s:sealed`); each pod's own address: open, M5.157 |
| B7.2 | E | Pods reach each other beyond the plan | the services | open: M5.13 |
| B7.3 | E | A member's ports reached from beyond the cluster | the configuration | each other member's address alone, TLS 1.3, the restricted Pod Security Standard ([k3s](modules/k3s.md)) |
| B7.4 | I | Secrets in etcd read at rest | the vault | k3s's `secretbox` on an encrypted pool; the KMS plugin withdrawn (decision 0384 as amended 2026-12-30) |
| B7.5 | E | A captured member stays the cluster's administrator | the configuration | open: M4.48 -- decision 0148 states the gap |
| B7.6 | SI | A node takes another's name, its pods and their secrets, or its token reaches past it | the configuration | open: M4.337 |
| B7.7 | E | No wall between workloads; a pod's own SELinux level admitted | the services | open: M4.9 (decision 0451) |
| B7.8 | RD | A pod exhausts its member by its output, or blinds the audit log | the journal; the services | open: M4.337 |
| B7.9 | T | k3s, an unsigned finished binary, and its sandbox image pulled by tag | the system image | open: M24.74 |

### B8 -- The machine's own fetches from the internet

**Opened by:** a network to the internet and the parts that fetch: the
threat feeds and the countries' database (decisions 0089, 0092), the
exchange rates (0369), a program's data (0428), ACME (0385), dynamic DNS,
the telemetry shipper (0122). **Flows:** a request out, an answer in, read
by a parser. **Check it against:** each fetcher's unit (the network alone,
its writer apart).

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B8.1 | T | A feed or a database tampered with at its source or in transit | the services | HTTPS, each version checked whole and the last good kept (decision 0089); REQ-FIREWALL-108, REQ-FIREWALL-119 |
| B8.2 | E | A fetcher taken over by what it reads | the vault | each fetcher a process with the network alone, its writer apart (decision 0089); every parser fuzzed (CONTRIBUTING §7) |
| B8.3 | STI | The exchange rates forged on their way, their cache changed, or a person's use of them seen outside the machine | the session | decision 0369's threat model; REQ-RATES-11, REQ-RATES-12, REQ-RATES-14; the read-only cache proven: M22.53 |
| B8.4 | ST | A program's data forged on its way from its publisher, through the machine that fetches it for the project, to a machine | the system image | decision 0428's threat model; REQ-PROGDATA-6; the project's own authenticated connection: open, M4.337 -- until it exists, the machine checks that host's certificate like any host's, and a publisher's host that serves a hostile list within its bounds is not detected (decision 0428) |
| B8.5 | ST | An ACME account or order taken over, or its nonce replayed | the configuration | decision 0385's threat model; M18.5 |
| B8.6 | S | The telemetry receiver impersonated by a certificate of a public authority | the journal | only the project's root trusted (decision 0122) |
| B8.7 | SE | Whoever answers the way out's DHCP or PPPoE steers the domain and with it a certificate | the configuration | open: M4.337 |
| B8.8 | D | Dynamic DNS publishes an address that cannot be reached | the services | open: M4.337 |

### B9 -- A version reaching the machine

**Opened by:** every machine: the ways of D-20261229-2358-4 -- the
project's store, the live Setup, a file on the machine, the administrator's
command line -- and the plane's push to the receiver
(`updates.reachable_from`). **Flows:** a signed version, its chunks and its
manifest, to the writer of the other slot. **Check it against:**
`docs/specification/updates.md`, `docs/cli/standard.md` (its update command).

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B9.1 | ST | A foreign or unsigned image offered | the system image | the image admitted by a key the running image's root names (REQ-UPDATE-250, REQ-RELEASE-122); REQ-SIGN-164; REQ-SIGN-232 |
| B9.2 | T | An older version offered | the system image | never a downgrade, by any way (D-20261229-2358-4); REQ-UPDATE-20, REQ-UPDATE-22, REQ-UPDATE-53; the TPM's counter (REQ-UPDATE-68, REQ-UPDATE-69) |
| B9.3 | T | A version's chunks changed in transit | the system image | each chunk held to its SHA-256 and the verity tree computed again (REQ-UPDATE-156) |
| B9.4 | E | The fetcher taken over by what it fetches | the system image | a sandboxed fetcher (REQ-UPDATE-4, REQ-UPDATE-6); the writer has no fetcher (REQ-UPDATE-207) |
| B9.5 | D | Updates withheld | the system image | the relay's alarm (REQ-UPDATE-164) |
| B9.6 | ST | A version from a file, the live Setup or a store, beside the plane's way | the system image | open: M4.337 -- the same chain as a fetched version (the update command's release option, docs/cli/standard.md); the specification still names two ways (REQ-UPDATE-115) |
| B9.7 | T | A stolen key moves a reader of a signed index past every real version | the system image | C-KEPT-1; REQ-SIGN-232; M2.41; the release index's reader: M2.25 |
| B9.8 | E | A revocation does not reach older images | the device identity | open: M9.69 |

### B10 -- The administrators and the project

**Opened by:** every project: its administrators, their keys and rights,
the project's vault and the register of signed acts. **Flows:** an
administrator's signature on an act, a plan or a version; the project
ledger's entries. **Check it against:** `atomos_vault::administrator::rights`,
decisions 0096, 0097 and 0379.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B10.1 | S | An act of admission or of rights forged or altered | the register | each act signed in its namespace and held to the signer's right and scope (0291's threats B2 and B3; decision 0379) |
| B10.2 | E | One administrator acts alone | the register; the configuration | a fixed catalogue of rights (decision 0096); the velocity brake (decision 0097), judged by the register over its own log (D-20261231-0325); four eyes (decision 0418); `full` is alarmed, not braked (decision 0379) |
| B10.3 | S | An administrator's key stolen | administrators' keys; the register | expiry, renewal and suspension by any `full` (decision 0379); M18.29; two keys on record at least: open, M18.49 |
| B10.4 | I | A removed administrator keeps a copy of the project's vault | the project's vault | the authority rotated at once (decision 0268's threat model); the rotation set: M18.23; a vault per administrator (REQ-VAULT-168, M18.25) |
| B10.5 | T | The project ledger rolled back or forked | the register | each entry names the size and root before it, held to the vault's checkpoint (decision 0349); on devices: open, M9.45 (REQ-SIGN-150) |
| B10.6 | T | Two administrators without a plane write the register at once | the register | a fork refused, never merged (decision 0379); one store: open, M9.38 |
| B10.7 | R | An administrator denies an act they signed | the register | every act signed and logged (decision 0379); REQ-SIGN-173, REQ-SIGN-174; the composite signature on acts: M4.20, M4.41 |
| B10.8 | T | A `full` administrator publishes a changed image | the system image | open: M4.337 -- the brake does not hold it on the machine (decision 0097); the independent build was struck (decision 0115) |
| B10.9 | E | Full rights from afar through Identity, or through the vault where Identity is out of reach | the vault; the configuration | open: M18.21 -- granted by D-20261229-2358-5; its way has no threat model yet |
| B10.10 | E | One stolen `full` key takes the voters, or opens the persons' credential root | the register | open: M4.337 -- members certified by the TPM's attestation key (D-20261231-1605-2) |
| B10.11 | E | The register ignores a key's expiry, or admits one TPM twice | the register | open: M4.337 |

### B11 -- The plane and a machine

**Opened by:** a project with sites and their plane; without one, an
administrator's contact over SSH. **Flows:** a machine's proof of its
identity at every contact, certificates and revocations, plans, reports
and telemetry. **Check it against:** decision 0291's threat model and its
proofs (`atomos-attestation`), decision 0379's register.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B11.1 | S | A TPM impersonated, or its proof relayed | the device identity | activation against the admitted endorsement key at every contact, the quote bound to the channel (0291's threats B1 and B1b) |
| B11.2 | S | A verifier no one authenticated makes the TPM work | the device identity | the verifier authenticated first (decision 0291) |
| B11.3 | T | A stale or replayed quote | the device identity | a fresh nonce (0291's threat B4) |
| B11.4 | S | A revoked device keeps working | the device identity | a revocation acts as a lock wherever it arrives, a validity of 30 days the backstop (decision 0379); pushed revocations: M18.38, M18.15 |
| B11.5 | E | A node mints identities for guests | the device identity | a node's authority certifies only the guests the signed configuration places (decision 0291); M11.11 |
| B11.6 | S | A machine's SSH host impersonated to an administrator | administrators' keys | host certificates from the vault's authority (decision 0268); hosts known from the register (decision 0379); M18.44 |
| B11.7 | E | The identity or the boot approval key stolen | the device identity | accepted as the chain's root by decision 0291 (its threats B18b and B18c), to be confirmed by the owner; re-keyed by an act |
| B11.8 | D | A stranger floods the plane's port | the services | silent without the contact key, a stateless retry, token buckets (decision 0291); M4.189, M4.210 |
| B11.9 | S | A copied WireGuard key | the device identity | the preshared key renewed every two minutes (decision 0291; D-20261224-0107) |
| B11.10 | I | Traffic recorded for a later quantum computer | the configuration | TLS 1.3 with SecP384r1MLKEM1024 and ML-DSA-87 beside each signature (decision 0291); M4.16, M4.20 |
| B11.11 | T | Root rewrites the journal | the journal | open: M4.123 -- the receiver's copy is the evidence (decision 0122) |
| B11.12 | SI | A workload's labels forged, another's data read, dashboards taken | the journal | decision 0278's threat model; REQ-APPOBS-3, REQ-APPOBS-6, REQ-APPOBS-9; M5.97, M5.100 |
| B11.13 | T | Root rewrites the brake's ledger, the TPM's counter or its clock | the register | an epoch detected (decision 0097); the content bound: open, M4.78 |
| B11.14 | ST | The register's writer logs a forged act, or withholds one | the register | logged only after a majority of sites accepts (decision 0379); M5.30, M9.33 |
| B11.15 | T | The captured plane of a project of one site withholds what it will | the register | open: M4.337 -- decision 0379 states it |
| B11.16 | S | A machine speaks as another to telemetry | the journal | open: M4.337 |

### B12 -- Backups

**Opened by:** `backup` and `pools.holds`: a machine's backups to its hub,
and the hubs' copies to other sites. **Flows:** ZFS raw streams over SSH to
the endpoint's forced command; restores through the next image. **Check it
against:** [backup](modules/backup.md), `docs/specification/backup.md`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B12.1 | I | A hub taken over | backups | ciphertext only, no key on the hub (REQ-BACKUP-54; decision 0058) |
| B12.2 | T | A machine rewrites its history on the hub | backups | received without rollback and held (REQ-BACKUP-56); no validator of the stream (REQ-BACKUP-57) |
| B12.3 | T | Restored data swapped | backups; people's data | REQ-BACKUP-125; restored only through the next image (REQ-BACKUP-51) |
| B12.4 | E | The endpoint's login abused | backups | an account per machine (REQ-BACKUP-122), never from the internet (REQ-BACKUP-25), a forced command (REQ-BACKUP-106); in Rust: M10.44 |
| B12.5 | TD | A clock ahead, or a hub that withholds, corrupts which backup is newest | backups | REQ-BACKUP-198, REQ-BACKUP-201; M10.58 |
| B12.6 | D | Mass deletion | backups | thinning braked (REQ-BACKUP-17); a site's restore key held in parts across sites (decision 0081): M5.30 |
| B12.7 | RD | A captured machine ends its hub's backups or its thinning while the claim stays green | backups | open: M4.337 |
| B12.8 | I | A person who left reads later backups | backups; people's data | open: M4.337 |
| B12.9 | E | A received volume read by the kernel and udev first | backups | open: M4.337 |

### B13 -- A person's session: sign-in, lock and prompts

**Opened by:** a desktop session and persons' accounts. **Flows:** a
password to the login daemon; the lock and its unlock; a prompt of polkit's
and the protected dialog. **Check it against:**
`docs/specification/login.md`, [the desktop rulebook](desktop/rules.md) R18
and R22.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B13.1 | S | A password guessed online | the session | the throttle (REQ-LOGIN-12); the login daemon the only judge (REQ-LOGIN-30, REQ-LOGIN-31) |
| B13.2 | S | The lock authenticates another account | the session | REQ-LOGIN-38, REQ-LOGIN-43 |
| B13.3 | E | The session unlocked by logind's `Unlock` or another client | the session | REQ-LOGIN-73, REQ-LOGIN-74; R22.36 |
| B13.4 | E | The lock switched off | the session | R22.61, held by its conformance rule |
| B13.5 | I | The session seen before the lock's frame or after resume; notifications, captures or the clipboard while locked | the session | R22.36, R22.48; REQ-COMPOSITOR-6, REQ-COMPOSITOR-7; decision 0303; M22.11 |
| B13.6 | E | The compositor killed or restarted to pass the lock | the session | the lock's state held by systemd, the compositor undumpable (decision 0365, claim `desktop:compositor/undumpable`); `TakeControl` at a restart: open, M22.109 |
| B13.7 | S | A false authentication dialog | the session | the protected dialog (decision 0297; R18.6); open: M22.174 |
| B13.8 | T | Synthetic input, or an Allow clicked by deceit | the session | input counted only after 400 ms, no default button (REQ-LOGIN-147); no protocol of virtual input (decision 0274) |
| B13.9 | E | The agent tells polkit the person is authenticated | the session | polkit's own helper decides (REQ-LOGIN-75, REQ-LOGIN-77); atomos's own authority: M4.125 |
| B13.10 | I | A password in a log | the session | REQ-LOGIN-51, REQ-LOGIN-58; C-SECRET-1 |
| B13.11 | S | A look-alike of the protected dialog | the session | accepted by Q-616 (its DQ-15: no secure attention key), to be confirmed by the owner; the anti-spoofing of trusted prompts stays with Q-616's SE-32 |
| B13.12 | S | Another person's program imitates the login screen | the session | open: M4.337 |

### B14 -- Apps in a session

**Opened by:** a desktop session's apps, and the development environments
a project gives persons. **Flows:** an app's Wayland connection, its calls
over the session's bus and the portals, its files, its devices. **Check it
against:** `docs/specification/permissions.md`, decisions 0274 and 0329,
[the desktop rulebook](desktop/rules.md) R18, R21 and R22.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B14.1 | E | An app binds a privileged Wayland global | the session | R22.34; REQ-PERM-98, REQ-PERM-99; the environments' socket: M22.245 |
| B14.2 | SI | An app takes the keyboard's focus or the selections | the session | R22.88 (decision 0361); M22.7 |
| B14.3 | I | A password field read by a program between the keyboard and the field | the session | no input method in any image (decision 0222 as amended 2026-12-28; M22.714); text-input-v3 kept only to tell a field's sensitivity (R22.37) |
| B14.4 | T | A program between the keyboard and the focused client types where the person did not | the session | no input method in any image: fcitx5, input-method-v2 and virtual-keyboard-v1 gone (decision 0222 as amended 2026-12-28; M22.714) |
| B14.5 | I | The screen captured without the person knowing | the session | R21.5, R22.37; REQ-COMPOSITOR-5; pictures handed as sealed memory (decision 0219); ScreenCast: M22.81 |
| B14.6 | S | An app claims to be another to a portal | the session | an app known by its unit read from a pidfd (REQ-PERM-85, REQ-PERM-88; R22.35) |
| B14.7 | S | A process of the person joins an app's unit and uses its grants | the session | open: M22.238 (REQ-PERM-261; decision 0274) |
| B14.8 | S | A well-known name on the bus squatted | the session | open: M22.37 (REQ-PERM-275) |
| B14.9 | I | The session's bus monitored | the session | open: M22.39 (REQ-PERM-112) |
| B14.10 | E | A sensitive resource granted without consent | the session | open: M22.175 (REQ-PERM-260) |
| B14.11 | E | An app leaves its sandbox, reads every file or reaches the network | people's data | open: M22.3 (R18.5, REQ-PERM-92), M22.157 (R18.8) |
| B14.12 | E | No mandatory access control over the session | people's data | open: M4.9 (decision 0451; REQ-SEC-262) |
| B14.13 | STE | An app's action on files misused | people's data | decision 0329's threat model; R18.9; M22.312 |
| B14.14 | I | Any process of the person reads every secret of the Secret Service | people's data | open: M22.174 (REQ-SECRETS-10), M22.233 (REQ-SECRETS-32) |
| B14.15 | I | An administrator reads a person's secrets | people's data | the store's key never escrowed (decision 0316); REQ-SECRETS-16 |
| B14.16 | I | An app opens the camera or a microphone directly | the session | open: M22.778 (REQ-PERM-96), M22.147 (R18.7) |
| B14.17 | SE | Bluetooth paired without the person or while locked | the session | decision 0226; REQ-PERIPHERAL-109; BlueZ's callers: M22.105 |
| B14.18 | E | A development environment as a way out | people's data | decision 0298's threat model: no boundary against the person; M3.201, M3.202 |
| B14.19 | I | The clipboard's history keeps a password, or is read while locked | the session | decision 0303; M22.161 |
| B14.20 | E | A file parsed in the app's own process -- audio, a picture, a PDF, an archive -- takes the app over | people's data | open: M4.337 |
| B14.21 | D | A client floods the compositor | the session | every queue bounded (`atomos-wayland-server`) |

### B15 -- One person and another on one machine

**Opened by:** a desktop session with more than one person's account.
**Flows:** a switch of person at the greeter; the seat's devices; the
machine's files and buses. **Check it against:** `docs/specification/login.md`,
`docs/specification/permissions.md`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B15.1 | I | A home read by another person | people's data | REQ-PERM-8 |
| B15.2 | I | A session survives a switch of person | the session | decision 0269, REQ-LOGIN-143; a session in the background that keeps recording or holds the seat's devices: open, M4.337 |
| B15.3 | S | A prompt or a device crosses to another person | the session | REQ-LOGIN-82; REQ-PERIPHERAL-16 |
| B15.4 | E | A second person on a desktop session before a greeter exists | the session | refused (REQ-LOGIN-175); the login daemon: M22.16 |
| B15.5 | I | A removed person's id given to the next account | people's data | open: M4.337 |

### B16 -- The kiosk

**Opened by:** `kiosk`: one app on a session no person signs in to.
**Flows:** the app's page and its input; the devices it is granted.
**Check it against:** [the kiosk](modules/kiosk.md), claims `kiosk:devices`,
`kiosk:apart`, `kiosk:hardened`, `kiosk:watched`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B16.1 | E | The kiosk's app runs as root, or reaches devices it was not given | the system image | REQ-LOGIN-133, REQ-PERM-19, REQ-PERIPHERAL-67; claims `kiosk:devices`, `kiosk:apart`, `kiosk:hardened` |
| B16.2 | E | Browsing out of the page | the session | REQ-MODULE-77 |
| B16.3 | D | The compositor hangs | the services | claim `kiosk:watched` |
| B16.4 | E | The administrator's way out of the kiosk | the configuration | open: M22.623, M4.125 |

### B17 -- Contributions to the source

**Opened by:** atomos's own making: the repository, the blocks that land
on it, the public mirror. **Flows:** a change from a lane through review
and the stages to `develop`; `develop` to the mirror. **Check it against:**
CONTRIBUTING §9 and §10, [the CI](ci.md).

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B17.1 | T | A malicious or careless change lands | the source | one landing queue on the exact tree (decision 0424); the stages and their rules (CONTRIBUTING §10); review |
| B17.2 | S | A commit under a false identity | the source | open: M4.337 |
| B17.3 | I | A secret committed | the source | the `secrets` stage ([the CI](ci.md)); M0.604 |
| B17.4 | I | A mend for a vulnerability not yet public shows on the public mirror before its release | an unpublished vulnerability | open: M4.337 -- D-20261229-2358-12 asks it; the mirror's rule is the queued block 04-mirrorchanged's |
| B17.5 | E | A dependency's build script runs as the owner, beside his keys | the release key; the build | open: M4.337 -- builds run on the build machines alone, and nothing in the repository holds it |
| B17.6 | T | A tree that undoes a security mend passes the gates | the source | open: M4.337 |
| B17.7 | TR | A red gate turned into a pass, or a verdict's record written by the lane it judges | the source | open: M4.337 |

### B18 -- Upstream sources into the build

**Opened by:** atomos's own making: the crates of both locks, adopted code,
the base line's recipes and their releases, the toolchains. **Flows:** a
source from its registry or project to the build machines. **Check it
against:** `deny.toml`, `ci/dependencies.tsv`, `crates/atomos-base-line/data/recipes/`,
[the recipes' sources](build/recipes.md).

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B18.1 | T | A crate from another registry or from Git | the build | crates.io alone (`deny.toml`); C-DEPS-2 |
| B18.2 | T | A crate swapped or yanked | the build | the locks' checksums and `--locked` everywhere (decision 0200); the crate store held to the locks: M0.675 |
| B18.3 | TE | A crate with a known vulnerability | the build | `cargo audit` and `cargo deny` over a snapshot of the advisories no older than a day ([the CI](ci.md)), none ignored |
| B18.4 | T | A new dependency taken in unreviewed | the build | C-DEPS-1, C-DEPS-4; a review of its content: open, M4.337 |
| B18.5 | T | Adopted code drifts from its upstream | the source | C-ORIGIN-1 |
| B18.6 | T | An upstream release tampered with | the build | its pinned hash and size, then its project's key, then a signature or a signed tag (`atomos_engine::release::verify`); M24.86 |
| B18.7 | T | A source no project signs, pinned by atomos's own hash alone | the build | open: M4.337 -- the owner took such a pin for one font (D-20261230-2239), none for the rest |
| B18.8 | T | A toolchain -- Rust, LLVM -- tampered with | the build | Rust's manifest taken only with its signature (Q-283); LLVM: open, M4.337 |
| B18.9 | T | Debian's archive keyring not pinned | the build | open: M24.29, M4.337 |
| B18.10 | T | An upstream mend not taken | the system image | one watch and one intake (decision 0300 point 9); M24.9, M24.10, M24.12 |

### B19 -- The build and the release key

**Opened by:** atomos's own making: the build machines, the release build,
the signer and the web space. **Flows:** a tested commit to its release
build, the package to the signer, the signed release to the web space.
**Check it against:** [the releases page](releases.md),
`docs/specification/releases.md`, `crates/atomos-ci/src/release/`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B19.1 | T | One gate's slot taints another's build | the build | a Unix user per slot (CONTRIBUTING §2); the machine's administrator writes the crate store: open, M4.337 |
| B19.2 | T | The caller's environment changes the release build | the system image | REQ-RELEASE-106 |
| B19.3 | T | A build of a changed or another commit shipped | the system image | REQ-RELEASE-7, REQ-RELEASE-74, REQ-RELEASE-75; M2.11 |
| B19.4 | I | A secret of the build environment published in an artefact | the build | REQ-RELEASE-45 |
| B19.5 | T | A compromised build machine goes unseen | the system image | accepted by the owner: a release is built once, in one build environment the owner keeps clean (D-20261224-0010); a build repeated on the same machine and compared (D-20261225-0413-5; decision 0300 point 7) |
| B19.6 | T | The signer signs what it is told | the release key; the system image | one program with no network and no repository (REQ-RELEASE-101 to REQ-RELEASE-105); the owner signs each version himself (D-20261229-1147-8) |
| B19.7 | S | A signature by another key | the system image | checked against the public halves in the repository (REQ-RELEASE-103) |
| B19.8 | S | A public key substituted | the system image | the fingerprints in the repository ([the releases page](releases.md)); a command that verifies a release: M2.12 |
| B19.9 | S | One algorithm of the signature broken | the system image | Ed25519 and ML-DSA-87, both checked ([the releases page](releases.md)); a composite under an offline root: M2.12 |
| B19.10 | R | A signature leaves no public record | the system image | open: M24.11 (REQ-RELEASE-30, REQ-RELEASE-32) |
| B19.11 | SD | The release key compromised, lost or to be revoked | the release key | open: M4.337 -- a file the owner keeps (D-20261223-0652-2); its successor and its revocation (the upkeep's gaps, [upkeep](upkeep/README.md)) |
| B19.12 | E | A key that signs the kernel's modules outlives its release | the system image | open: M24.14 |
| B19.13 | T | Artefacts swapped on the web space | the system image | `SHA256SUMS` and `CHECKS.txt` signed ([the releases page](releases.md)); provenance named in them (REQ-RELEASE-79) |
| B19.14 | T | The release document altered | the configuration | its manifest signed (decision 0314; REQ-RELEASE-34) |
| B19.15 | D | The build machines come to their end | the build | open: M4.337 |

### B20 -- Vulnerability reports

**Opened by:** atomos's own making: a report from outside, its mend, its
release. **Flows:** a report by mail to the owner; the mend on `develop`;
the release; the advisory. **Check it against:** [SECURITY.md](../SECURITY.md),
[the release runbook](upkeep/releases.md) (the security path).

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B20.1 | I | A report made public before its mend | an unpublished vulnerability | reports by mail to the owner, never in public issues (D-20261229-2358-11; [SECURITY.md](../SECURITY.md)) |
| B20.2 | D | A report answered by no mend | an unpublished vulnerability | acknowledged within seven days, mended in the next version, said in an advisory ([SECURITY.md](../SECURITY.md)); the advisory step: M4.82 |

### B21 -- Guests and workloads against their host

**Opened by:** a project's `workloads`
(`crates/atomos-config/src/schema/workloads.rs`) and a machine whose
`target` is `vm` (`crates/atomos-config/src/schema/delivery.rs`); KubeVirt's
guests, no key of the schema yet (M11.2). **Flows:** a guest's or a pod's
processes run on the node under QEMU, virt-launcher or the container
runtime; a guest asks its host for its identity over vsock, through the
instance channel. **Check it against:**
`docs/specification/virtual-machines.md`, `docs/specification/cluster.md`,
`crates/atomos-instance-channel/`, decisions 0374 and 0451.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B21.1 | E | A guest escapes QEMU or virt-launcher into the node | the services; workloads' data | each pod, KubeVirt's machines among them, in an SELinux type and pair of categories of its own (decision 0451 point 8; REQ-SEC-270): M4.9; QEMU built from its recipe: M24.20 |
| B21.2 | S | A guest claims another guest's identity over vsock | the device identity; workloads' data | the host kernel's context ID taken at accept, the reserved IDs closed unread, checked against a guest of the same node (decision 0374 point 2, proposed); whoever has root on a node owns its guests (decision 0291's threat model); REQ-VM-46, REQ-VM-47: M11.18 |
| B21.3 | DE | A hostile guest's bytes reach the instance channel's listener | the services | the listener unprivileged, without devices, `AF_UNIX` alone, in a network of its own, two requests a connection, 16 a node, 30 seconds (decision 0374 point 3, proposed); fuzz targets `read_instance_frames` and `receive_instance_stream` |
| B21.4 | I | The host reads a guest's memory or its vTPM | workloads' data | accepted by the owner's answer Q-433: no confidential guest, so a guest is never protected against its host; the manual says so (REQ-VM-7) |
| B21.5 | E | A pod escapes its container | the services; workloads' data | the restricted Pod Security Standard outside KubeVirt's and CDI's namespaces (REQ-CLUSTER-88): M5.1; no service-account token and a read-only root (REQ-SEC-161): M5.88; walls between pods: M5.13 |
| B21.6 | E | `/dev/kvm` handed to a pod outside KubeVirt | the services | a device plugin of atomos's own (decision 0386, proposed; REQ-CLUSTER-270): M9.54 |
| B21.7 | T | A guest writes its root, or runs an image nobody verified | the services; workloads' data | a guest's root read-only at run time (REQ-VM-33): M5.117; guests from verified images alone (REQ-VM-35): M11.1 |

### B22 -- The data services workloads reach

**Opened by:** a project's `database_clusters`, `key_value_stores` and
`buckets` (`crates/atomos-config/src/schema/`), which a workload names.
**Flows:** a pod's connections to PostgreSQL through the pooler, to Valkey,
and to the S3 gateway; their backups to the hub. **Check it against:**
`docs/specification/database.md`, `docs/specification/cluster.md`,
`docs/specification/cryptography.md`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B22.1 | S | A pod reaches another workload's database | workloads' data | the pooler takes a pod's connections on a socket passed into the pod alone (REQ-DATABASE-148) and reaches PostgreSQL with a certificate per role (REQ-CRYPTO-195): M5.140; PostgreSQL admits the poolers alone (REQ-CLUSTER-204): M5.149; no cluster holds databases across a trust boundary (REQ-CLUSTER-92): M5.9 |
| B22.2 | I | One session's state on a pooled connection reaches the next | workloads' data | decision 0158: REQ-DATABASE-4, REQ-DATABASE-9, REQ-DATABASE-13 |
| B22.3 | SI | A foreign client, or an eavesdropper, reaches a key-value store | workloads' data | TLS with client certificates and the `default` user off (REQ-CRYPTO-186), `NOAUTH` to a foreign identity and `CONFIG` and `FLUSHALL` refused (REQ-CLUSTER-169): M5.101; from another machine only encrypted and the client by its certificate (REQ-CRYPTO-121) |
| B22.4 | ST | A stranger's request reaches a workload's bucket, or a request is smuggled through the S3 parser | workloads' data | the gateway a sidecar on the loopback holding the pod's identity (REQ-CLUSTER-261): M23.7; the identity checked in the handshake, limits per peer and a negative test per class of advisory: M23.3; the s3s fork with its mends: M23.1 |
| B22.5 | D | One client exhausts the connections or the memory | the services | limits per identity on the pooler's public listener (REQ-DATABASE-151): M5.143; connections counted against the hardware (REQ-DATABASE-73): M5.91; limits per pod inside the cluster: open, M4.337 |
| B22.6 | E | An extension of PostgreSQL runs hostile code | workloads' data | the reviewed list of extensions (REQ-CLUSTER-149): M5.85 |
| B22.7 | I | A workload's backup read at the hub | backups; workloads' data | encrypted before the hub (REQ-BACKUP-58): M10.5; each blob under AES-256-GCM: M23.8; ciphertext alone to a hub without the key: M23.15 |

### B23 -- A network somebody else runs

**Opened by:** a network a machine joins, `role: consumer`, the default
(`crates/atomos-config/src/schema/networks.rs`), and its `wifi`; every
Wi-Fi Personal network, and any cable the plan does not place the machine
on, is foreign (decision 0137 point 2, proposed). **Flows:** association
and its handshake, DHCP, router advertisements, DNS and a captive portal
from the network; the machine's own traffic over it. **Check it against:**
`docs/specification/networking.md`, `docs/specification/wifi.md`,
`docs/modules/networks.md`, claim `firewall:answers/<network>`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B23.1 | S | An evil twin offers a pre-shared key alone, to harvest the handshake | the vault; the services | SAE alone wherever an access point of the network offers it, the plan declares the network, or it was joined by SAE before (decision 0243 point 4; REQ-NET-196); a twin of a network of WPA2 alone: SAE-PK, M4.194; protected frames: M4.28; 802.1X with a checked server certificate: M21.13 |
| B23.2 | ST | A rogue DHCP server pushes routes (TunnelVision) or search domains | the services | each link's routes in a table of its own (decision 0137 point 6; REQ-NET-679); a malformed option 121 dropped whole (REQ-NET-358); a public suffix refused as a domain (REQ-NET-370); the suffix list in the image (REQ-NET-372): M21.8; a newly attached adapter (REQ-NET-719): M21.40 |
| B23.3 | S | A rogue router advertisement | the services | IPv6 only on foreign networks, its advertisements read by one fuzzed reader (REQ-NET-706, REQ-NET-707): M21.28; the firewall covers IPv6 as IPv4: M21.29 |
| B23.4 | SI | The network answers the machine's questions of names | the services | with a `dns` block, the resolver asks the named resolvers over TLS and validates (REQ-NET-14); without one, the network's resolvers unchecked (Q-242): open, M4.337 |
| B23.5 | S | A captive portal poses as the network's way out | the session | the portal's API taken only as an HTTPS URI (REQ-NET-365); detection (REQ-NET-689): M21.14 |
| B23.6 | I | The machine followed from network to network | people's data | a card address per network, derived by HKDF (decision 0243 point 7); random addresses while scanning and unjoined (REQ-NET-191, REQ-NET-221); RFC 7844's anonymity profile, no host name sent (decision 0137 point 2, proposed); the wired card (REQ-NET-334): M21.8 |
| B23.7 | E | A neighbour on the network reaches the machine's listeners | the services | only what `openings()` lists answers: claim `firewall:answers/<network>` |
| B23.8 | SE | A local process poses as the Wi-Fi supplicant, or drives it | the services | the supplicant its own user (decision 0243 point 9); claim `hardware:wifi/supplicant_callers`; REQ-WIFI-1 to REQ-WIFI-3: M21.48 |

### B24 -- A local process against root's daemons

**Opened by:** every image; `desktop` adds persons' sessions. **Flows:** a
person's process, an app or a service asks root's daemons over the system
bus, polkit and Unix sockets, and the kernel's interfaces from an
unprivileged process. **Check it against:** `docs/specification/bus.md`,
`docs/specification/security.md`, decision 0325,
`crates/atomos-config/src/expectations/kernel_settings.rs`.

| ID | STRIDE | Threat | Asset | Answered by |
| --- | --- | --- | --- | --- |
| B24.1 | E | A set-user-ID program raises a process to root | the vault; people's data | none is unpacked: no set-user-ID or set-group-ID bit and no file capability (decision 0325; REQ-PERM-35); the last of them, `unix_chkpwd` among them (REQ-PERM-243): M3.36 |
| B24.2 | E | polkit grants an action wrongly, or `pkexec` runs | the vault; people's data | no image ships `pkexec` (decision 0325); polkit with its socket-activated helper (decision 0244); actions that grant root from the signed list of administrators alone (decision 0297 point 4, proposed): `atomos-authority`, M4.125; `run0` for administrators: M3.36 |
| B24.3 | SE | A process owns a service's bus name, or calls a method it may not | the services; the session | Debian's `dbus-daemon` with its packaged policy (REQ-BUS-93) until atomos's broker: names owned by listed users alone (decision 0240; REQ-BUS-110, REQ-BUS-144); its policy of sending and receiving (REQ-BUS-111): M22.37; the broker in the images (REQ-BUS-152): M22.39 |
| B24.4 | D | A client floods the bus | the services | a budget per connection in atomos's broker (decision 0240; REQ-BUS-63), in the images: M22.39; quotas per principal: M22.38 |
| B24.5 | E | One process traces another | the session; the vault | `ptrace` scope 1 with a desktop and 2 elsewhere (REQ-SEC-131, REQ-SEC-132; claim `hardening:ptrace`); every service that holds a secret undumpable (REQ-SEC-141) |
| B24.6 | E | An unprivileged process reaches the kernel's surface | the system image; the vault | claims `hardening:bpf/unprivileged`, `hardening:userfaultfd`, `hardening:tiocsti`, `hardening:modules/lockdown`, `hardening:modules/signed_only` and the others of `kernel_settings.rs` and `hardening/`; CIS's settings as atomos's own (REQ-SEC-143): M4.76 |
| B24.7 | E | An unprivileged process creates a user namespace | the system image; the vault | granted to named domains alone, Chromium's among them (REQ-SEC-271): M4.9 |
| B24.8 | SE | A service reached over its Unix socket by a process it does not expect | the services; the vault | claim `sockets:attributed`; the units' baseline (C-HARDENING-1 to C-HARDENING-4; claim `hardening:exposure/every_unit_held`); a bus peer known by `SO_PEERCRED` (REQ-BUS-141); every process in its SELinux domain (REQ-SEC-262): M4.9; every restriction proven against real workflows (REQ-SEC-147): M4.79 |

## External parts

What atomos rests on and does not build itself, what it assumes of each,
and what it does when one fails or has a known weakness.

| Part | What atomos assumes of it | When it fails | Answered by |
| --- | --- | --- | --- |
| Firmware and microcode | that it measures honestly into PCR 7 and enforces Secure Boot | a vulnerable firmware is updated by hand at the machine; nothing updates firmware before 1.0 (D-20261228-0320-2) | open: M4.32, M8.20 |
| The TPM | that it is honest and its class not broken | a broken class refused as data (decision 0291); a TPM that fails writes nothing and is named (REQ-UPDATE-23) | REQ-TPM-1, REQ-TPM-6; the refusal of broken classes: M8.14 |
| The Linux kernel | the newest longterm series OpenZFS builds for, built by atomos with lockdown | a severe advisory taken at once (decision 0300 point 9) | decision 0300; M24.13 |
| OpenSSL | one boundary, `atomos-openssl`, reached by `atomos-cryptography` alone | it refuses to run below the version of its last known mend (decision 0261) | C-CRYPTO-1, C-CRYPTO-2 |
| systemd | its releases, unpatched; its units untouched, changed by drop-ins alone | the stub kept below 261 (D-20261231-1241-3) | decision 0300; REQ-BOOT-256 |
| Debian's packages, until decision 0300's exit | a pinned list of packages, each by its SHA-256, the archive's signature checked by atomos's own OpenPGP against Debian's keyring, which is not pinned yet (B18.9) | a build from a stale list says so | decision 0300; M24.29 |
| OpenZFS | one pinned version per release | a kernel it does not build for left out (REQ-RELEASE-55) | REQ-RELEASE-59; its advisories read with the base line's: M24.10 |
| k3s | its release, until atomos builds it from its recipe | an advisory of k3s reaches no bill of materials, so no watch reads it (B7.9) | open: M24.74 |
| OpenSSH | Debian's 10.0, Ed25519 keys alone (REQ-SEC-15), host certificates (decision 0268), `ssh-keysign` not unpacked (decision 0325) | its mends come only in releases: a severe one taken at once, the others after about seven days (decision 0300 point 9) | the watch: M24.9; the advisories: M24.10; its minimal build: M24.19 |
| Unbound | 1.26.3, pinned; its control spoken by atomos's own client (decision 0313) | as OpenSSH's (decision 0300 point 9) | M24.9, M24.10; its recipe: M24.19 |
| Kea | 2.6.3, with no hook that limits a client's rate, so XDP limits each client (decision 0086) | as OpenSSH's (decision 0300 point 9) | atomos's own DHCPv4 server in its place (decision 0292, proposed): M21.41; its recipe until then: M24.20 |
| BlueZ | Debian's, confined by a drop-in, its policy written whole, pairing only at the person's word (decision 0226) | as OpenSSH's (decision 0300 point 9) | M22.20; its recipe: M24.25 |
| polkit | 128, built from Debian's source for a mend trixie's 126 lacks (decision 0244) | as OpenSSH's (decision 0300 point 9) | `atomos-authority` in its place: M4.125; its recipe until then: M24.20 |
| Chromium | Google's Stable release, unpatched, its own BoringSSL the named exception, NTLM off by policy (decision 0300) | how far it lags its maker's newest security release is reported: M4.257 | M24.24; its user namespaces: M4.9 (REQ-SEC-271) |

## The records' threat models

Each record below models a feature's boundaries itself (§7a rule 13), and
the boundaries it bears on are this page's. A record that loses its force
leaves the index, and its successor's model takes its row.

| Record | What it models | Boundaries |
| --- | --- | --- |
| [0222](decisions/0222-input-methods.md) | the input method, withdrawn 2026-12-28: text-input-v3 kept to tell a field's sensitivity, its table the record of why | B14 |
| [0268](decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | the SSH host authority in the project's vault | B10, B11 |
| [0274](decisions/0274-one-permission-model-one-store-two-ways-to-grant.md) | one permission model: the person's own processes as the adversary | B13, B14 |
| [0278](decisions/0278-every-workload-observed-by-declaration.md) | the observability of workloads | B11 |
| [0291](decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md) | a device's identity, admitted once and proven at every contact | B1, B2, B3, B10, B11 |
| [0298](decisions/0298-development-environments.md) | a person's development environment | B14 |
| [0310](decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md) | new hardware at a locked machine | B3 |
| [0313](decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md) | the resolver's control spoken by atomos's own client | B5 |
| [0329](decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md) | actions apps offer on files | B14 |
| [0368](decisions/0368-one-cms-atomos-cryptography-cms.md) | the CMS reader, facing input from outside | B1 |
| [0369](decisions/0369-the-exchange-rates-fetched-by-one-service-and-answered-without-network.md) | the exchange rates, fetched once and answered without network | B8 |
| [0384](decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md) | the KMS plugin of k3s, withdrawn 2026-12-30: its table stays as the record of why | B7 |
| [0385](decisions/0385-atomos-acme-the-acme-protocol-for-both-ends.md) | ACME, both ends | B8 |
| [0428](decisions/0428-a-program-s-data-fetched-by-the-router-and-compiled-on-the-machine.md) | a program's data, fetched for the project and compiled on the machine | B8 |
| [0433](decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md) | the wired 802.1X authenticator | B5 |

## For the first review

This first edition (2026-12-31) leaves to its first review:

- **A rank of each threat beyond its asset's level.** IEC 62443-4-1 SR-2
  asks scored threats; this edition ranks each by the level of what it
  endangers alone.
- **One record per interface** (SR-1's and SD-1's who reaches it, what it
  holds, the rights it needs) beyond the openings `openings()` lists and
  the boundaries here.
- **The threats of row M4.337**, each to be carried by a row of its own or
  accepted by the owner with a reason and an end.
- **The requirements each threat no decision accepts becomes** (§7a rule
  13's security row), named here by their ids where they exist; a threat
  answered by a decision alone gets its requirement where it is built.
