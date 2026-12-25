# 0098 -- Versions pushed without a Management Server: `atomos publish`, hop by hop

**Date:** 2026-12-16 · **Status:** superseded in part; the push to a
machine of a project with a management plane, and its receiver there, by
decision 0449 (2026-12-30); amended; accepted (the owner's decision
by voice, 2026-12-16; the transport mutual TLS, the owner's decision the
same day, which withdrew the SSH client's exception -- Q-462; pushable by
default, the coordinator's answer the same day, Q-463); amended the same day
by the coordinator's answers to the block's independent review -- the
networks the receiver answers on, the class, the receiver's confinement and
its key's interim standing · built (M9.5) · amended 2026-12-17 by
[0100](0100-no-implicit-choices.md): `updates.reachable_from` is a choice,
written where it applies, and the derivation below its recommendation ·
amended 2026-12-23 (roadmap M4.145, below) · amended 2026-12-26 (the
coordinator's ruling on the review of block pushpeak: one publication at a
time, below) · amended 2026-12-28 (roadmap M0.516: a verdict's words one
quoted value, §6b, below) ·
**Paragraphs:** §3, §12b, §12f · **Supersedes in part:**
[0067](0067-atomos-writes-its-own-updates.md) (`update.from` and `atomos
release`) · **Amended by:** [0100](0100-no-implicit-choices.md);
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
(2026-12-25: a VM set's instance is replaced, never pushed to);
[0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md) (2026-12-24, recorded 2026-12-30: the receiver's
vault key and its pin go, the machine judged by its device proof) ·
**Superseded in part by:**
[0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
(2026-12-30: with a plane nothing is pushed and no receiver listens; a
version reaches a machine by its assignment, fetched, or by the stick)

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155 and M5.156), in what it says of chrony:** chrony is in no image. `atomos-update-clock.service` asks the kernel whether the clock is set (`atomos-time wait`), which the time service's steerer marks only from sources that met the quorum, in place of asking chrony; the rule -- no judgement without a clock set by a source that proved who it is -- stands as written.

> **Amended 2026-12-23** (roadmap M4.145, brief trialconfined, as
> [0067](0067-atomos-writes-its-own-updates.md) was amended the same day):
> **the fetcher no longer stays in `atomos-update`.** Its modes `free`,
> `newer`, `write` and `fetch`, the `Fetcher`, the type of what it fetched
> and the settings' update address are removed -- no unit started them
> since this decision. Below, "the fetcher decision 0067 built, which stays
> in `atomos-update` (`atomos-update write`, `Fetched`), its units written
> once a machine is given an address" and "the fetcher's units are written
> in their place" describe what this replaced: the Management Server's
> machines (M9.2, M9.22) take versions by a fetcher built anew with it,
> the writer the same for both ways. A push's restart is no longer a
> template told how the writer ended: the writer leaves a reason where it
> wrote, and `atomos-update-reboot.service` starts the machine again on it
> alone (0067's amendment).

> **Amended 2026-12-25** by [decision
> 0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
> (roadmap M5.121; the owner's F8, voice, 2026-12-20 about 02:50: instances
> "are replaced, not updated in place"; research `stateless-ha.md` §4.5):
> **nothing is pushed to an instance of a VM set in atomos's own
> cluster.** Its image is the set's, generalized per workload and pinned
> by its digest; a new version is a new digest, and the set's instances
> are replaced under its disruption budget (roadmap M11.4), so an instance
> runs no receiver and no writer. The push stays the way of every machine
> -- a virtual machine on a foreign hypervisor among them (F9) -- as
> written below.

> **Amended 2026-12-25** (D-20261224-0545-5; block `updatewire`, as
> [0067](0067-atomos-writes-its-own-updates.md) was amended the same day):
> **the writer asks a part from a byte.** A part's request is its file's
> name, and where the writer holds the beginning of the system a push cut
> short left, a space and the byte it asks from, in decimal (`<version>.root.raw
> 314572800`) -- one spelling for each request, no 0, no sign and no
> leading zero, and a byte after the manifest's or an approval's name
> refused. The administrator's command hands the file from that byte to its
> end and says so (`gw holds the first ... bytes of ...: the ... left alone
> are handed over`), and refuses a byte past the file's end; the receiver
> carries the line as it carries any. Below, under "Cut off and run
> again", "one written in part the writer cleared when its connection
> ended, and it is pushed whole" describes what this replaced: the writer
> keeps the system written in part, and the run again hands it over from
> where the machine holds it.

> **Amended 2026-12-25** (roadmap M9.61, brief leanconsumers; project-core
> §4.6.1, Q-511): **the receiver listens on the named networks' interfaces
> alone.** In place of `atomos-update-receive.socket` on TCP port 7443 of
> every interface, one socket on each interface of the networks
> `updates.reachable_from` names -- `atomos-update-receive@<interface>.socket`,
> bound to it (`BindToDevice=`), upheld by the interface's device, each
> starting an instance of the one template `atomos-update-receive@.service`
> -- 16 connections at once on each, 4 from one address, so that a flood
> on one network takes none of another's; and all the instances together,
> whichever socket accepted them, held in the slice they share to what 16
> hold, 1 GiB (`MemoryMax=1024M`) and 64 tasks (`TasksMax=64`): **the
> total of this decision is unchanged**, whatever the number of networks
> named, and the owner's bound is not raised. A network a
> person joins on another interface is never listened on, whatever the
> firewall says; the firewall still opens the port on those networks
> alone. Claimed by `image:receiver_only_on_named_networks`.
> **Amended 2026-12-26** (the coordinator's ruling on the review of block
> pushpeak, measurement 0240 amended the same day): **a machine takes one
> publication at a time.** The receiver's socket admits 16 connections, 4
> from one address, and stays so for what comes before a handshake: a
> bound on connections would let one stranger's open connection keep an
> administrator out. The bound is on what costs instead. A connection the
> receiver admitted -- a push, or a report asked -- is carried only under
> the machine's one lock of a publication, `publication` in the receiver's
> runtime directory, `/run/atomos-update-receiving`, which every instance
> shares and none removes; it is taken at once or not at all, and the
> holder writes in it the name of the administrator who began the
> publication. A second administrator, admitted while one is under way, is
> refused at once with the one line a refusal is said in -- `refused "a
> publication <name> began is under way on <machine>, which takes one at a
> time: ask again once it has ended"`, its words one quoted value (§6b,
> roadmap M0.516) -- and `atomos publish` says it as it
> is, for a report as for a push. The brake's lock on the ESP
> (`Esp::locked`) is no such bound: the writer takes it for a pass's
> judgement alone and waits for it, and no report reaches it. A push's
> share of the memory counts one publication and fifteen connections that
> never authenticate (measurement 0240, amended 2026-12-26). An
> administrator's own publication takes the lock for each of its
> connections in turn -- its report, its push, each report it asks while
> it waits -- so another's may come between them, and the one refused asks
> again.

> **Superseded in part 2026-12-30** by [decision
> 0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
> (D-20261229-2152-3, D-20261229-2152-4, D-20261229-2358-4,
> D-20261229-2350-5 item 3 as the coordinator amended it on 2026-12-30
> 09:25, D-20261230-0028, D-20261230-0623-5): **on a machine of a project
> with a management plane the push and its receiver end.** Such a machine
> fetches: a version reaches it by its assignment, which arrives on the
> register's stream, or by the stick. At the offer the machine fetches the
> version from its site's relay, or from the plane where there is none,
> and writes it into the free slot then, in the background, as every
> machine does, with a plane or without; at activation the version is
> judged once more (the owner's withdrawal, the manifest's expiry, the TPM
> floor) before its boot entry is placed, and the next restart switches
> to it. No machine with a plane listens for updates (D-20261230-0028),
> and the receiver, `updates.reachable_from` and `atomos publish`'s push
> sender go there with the commit that brings the fetching
> (04-updatefetch). The manual path
> (REQ-UPDATE-168: an outage of the plane never blocks a security update)
> is an assignment an administrator signs with their own key and places
> where the machine already fetches (its relay) or on the stick, never
> handed in through a listener (D-20261229-2152-3 as amended at 23:58;
> D-20261230-0028). A machine without a plane takes a version by the four
> ways of D-20261229-2358-4: from the store its project sets up, from the
> live Setup, by an administrator's command on the machine from a file,
> or handed from the administrator's project by the command line over the
> network. The fourth goes over atomos's own mutual TLS to the machine's
> receiver, where the project switches it on, never over SSH
> (D-20261230-1813-11); the receiver below stands on such a machine only
> where its project switches it on. `risk_quorum` stays,
> valid in an administrator-signed assignment only (decision 0449 item 2).
> Below, "exactly two ways" is read so: with a plane, the assignment
> fetched or the stick; without one, the four ways above, the push this
> record describes standing only where the project switches the receiver
> on.

## Context

[Decision 0067](0067-atomos-writes-its-own-updates.md) gave a machine a
writer for its free slot and a fetcher that asked an HTTPS address for
each new version, `update.from` in the project's file, filled by `atomos
release`. Nobody was to run that address: a project with a Management
Server has one (M9.2), and a project without one has none. And an address
a machine polls says nothing back -- whether the version started, whether
the machine was the one meant, whether it can take the version at all.

The owner decided on 2026-12-16 that a version reaches a machine in
exactly two ways, an installer stick working in both:

1. **With a Management Server**, `atomos publish` sends the project's
   version, signed by an administrator, to the Management Server, which
   builds and rolls out; the machines fetch.
2. **Without one**, `atomos publish` builds here and pushes each image to
   its machine, hop by hop along the update chain, each hop waited for
   until the machine shows it marked good, and the right
   machine checked twice.

Administrators never use Git themselves; `atomos publish` carries it. The
Management Server is not built; this decision builds the second way, and
names what the first hands over.

The first build of the second way carried the push over SSH, with Debian's
OpenSSH client by an exception to §15 and an account whose shell relayed
the session. The owner withdrew the exception the same day: a push travels
over atomos's own TLS, the protocol and the authentication the Management
Server's path uses, with no program of anyone else's on either end.

## Decision

**A machine is pushed its version over mutual TLS, by a certificate an
administrator's key issues for the one connection, to a receiver of its own
that hands the connection to the machine's one writer.**

The manual draws it: [Updates and boot
assessment](../../manual/src/concepts/updates-and-boot-assessment.md#pushed-hop-by-hop).

- **The transport is atomos's own TLS** (`atomos_cryptography::tls`): TLS
  1.3 alone, the key agreed in the hybrid ML-KEM groups of the policy's
  server profile (`SecP384r1MLKEM1024`, then `X25519MLKEM768`), the suites
  of that profile, and no session resumption -- no session cache, no
  ticket -- so that every connection is judged whole. Mutual TLS is
  completed before the receiver reads one byte of what the connection
  carries. **Amended 2026-12-28** (block highestexchange,
  [decision 0066's amendment of 2026-12-28](0066-post-quantum-key-exchange.md#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere)): the receiver and the
  administrator's client agree `SecP384r1MLKEM1024` alone, the policy's
  `TLS_OWN` profile, between atomos's machines.
- **The administrator's certificate is made for one connection.** `atomos
  publish` makes a P-384 key in memory and has the administrator's Ed25519
  key issue an X.509 certificate over it in the binary
  (`atomos_vault::administrator::admission`): the administrator's name as
  its issuer, no subject, the one principal it is for as a critical URI
  subject alternative name -- `update:<machine>` to push a version,
  `report:<machine>` to read the report -- `CA:FALSE`, digital signature
  alone, client authentication alone, a random serial, valid from five
  minutes before now to ten after. The principal is a URI and not a
  common name: a common name holds 64 characters, and a machine's name
  can hold 63 before `update:` is added. The administrator's key never
  leaves the process.
- **The receiver judges the certificate in the handshake**
  (`tls::admission::judged`): one certificate and no chain; signed by the
  key of an administrator the image lists, whose key has not expired;
  within its validity on the machine's clock; valid for an hour at most,
  whatever it says; and for a principal of this machine's. Anything else
  ends the handshake with an alert, and the connection with it. The bound
  on the machine's clock: up to five minutes behind the administrator's,
  or up to ten ahead -- a machine just started whose chrony has not set
  its clock yet, an administrator's computer that keeps no time of its
  own; more is refused, and said.
- **The receiver is a service of its own.** `atomos-update receive`, the
  updater's program, not the node's daemon: `atomos-update-receive.socket`
  listens on TCP port 7443 and starts an instance of
  `atomos-update-receive@.service` for each connection (`Accept=yes`), 16
  at once and 4 from one address at most. The instance runs as the account
  `atomos-receive`, with no capability and none to gain, in a network
  namespace of its own (`PrivateNetwork=yes`, `IPAddressDeny=any`) and with
  Unix sockets alone to open (`RestrictAddressFamilies=AF_UNIX`): the
  connection systemd handed it and the two sockets it hands that on to are
  all it reaches -- an empty `/run` of its own with their directory bound
  in read-only, nothing else of it. Each instance is alone in a PID
  namespace of its own (`PrivatePIDs=yes`), so that one taken over cannot
  signal another administrator's push away, and is held to 64 MiB and 4
  tasks. The handshake has 5 seconds from the moment the instance starts --
  TLS 1.3's one round trip takes milliseconds on a network of the project's
  own -- and nothing is made for a connection before its client says its
  first byte: no settings read, no administrators, no receiver, so that a
  connection held silent costs a process waiting. After the handshake,
  every read and write waits its own bound. A connection refused, cut, or
  ended by a refusal of the
  writer's ends the instance in success: none of these is the machine's
  fault, and a failed unit is one the boot's assessment counts. Only a
  fault of the machine's -- its settings, its administrators or its key
  unread, its writer unreached -- fails it.
- **The receiver relays, the writer judges.** Admitted for `update:`, the
  receiver connects to the free slot's push socket
  (`atomos-update-push-<slot>.socket`, `Accept=yes`, one connection at a
  time, `atomos-receive`'s alone), whose service is the writer of decision
  0067 -- the same judgement, the same order of writing, the same
  confinement -- asking the connection for each file as it asked the
  fetcher. The receiver carries each line the writer asks on to the
  administrator and each file handed back on to the writer, piece by
  piece, each read bounded (`push::relayed`); it waits seven minutes for
  the writer, which may wait five for the clock. Admitted for `report:`,
  it reads what `atomos-update-report.socket` says, at most a report's
  size, and carries it back whole. The receiver reaches no device, no
  slot and no key but its own; what it can do is ask.
- **The report.** `atomos-report` (no number of a form since 2026-12-23,
  [Q-535](../QUESTIONS.md)), then the project, the machine, the
  version that runs, whether a manifest proves it (decision 0078), the
  root hash `atomos-init` gave dm-verity, whether it is on trial or marked
  good, and the TPM's minimum where it was read. Read first, and after
  every hop.
- **The right machine, twice.** The report must name the project and the
  machine published, or nothing is pushed; and the manifest is signed for
  the machine's name, which its writer holds to its own settings, so a
  version for another machine is refused there even where the address was
  another's. A certificate for another machine's principals is refused in
  the handshake; and the receiver of another machine is refused by the
  client, by its key, before it is shown anything ([the machine's
  identity](#the-machines-identity)). The client says no name in the clear
  either: it sends no server name indication, which the receiver, taken by
  its key, has no use for.
- **The signature first.** The receiver judges a client's certificate by
  the administrators' keys before it reads anything the certificate says:
  a certificate no admitted key signed is refused as that alone, and its
  principal and its times -- a stranger's to write -- are never said in the
  machine's journal as though an administrator had mistaken the machine.
- **Hop by hop.** A version's generation is its Debian release, as its
  build's record names it; the first version published of each release is
  that generation's **barrier**, and every version of the next generation
  **requires** it: its manifest says `requires <barrier>`, and a writer
  that runs anything older refuses it (`Refusal::Requires`) --
  research/update-compatibility.md section 5's rule that a component steps
  one generation at a time. `atomos publish` keeps every version it
  publishes beside the machine's keys (`<keys>/published/<version>/`,
  whole, staged and renamed into place) and pushes the chain: the barrier
  the target requires, after the barrier that one requires, back to what
  the machine runs. A machine installed from a build older than every
  version published is pushed its own generation's barrier first. Kept are
  each generation's barrier and the newest; the rest goes, once the last
  hop settled, each version taken away whole -- renamed out of its name
  first (CONTRIBUTING.md §5d rule 41). What cannot be taken away is the
  warning [`not-pruned`](../warnings/not-pruned.md), tried again by every
  later publication, and never fails one whose push succeeded. One command
  uses the store at a time: a publication holds its lock,
  `<keys>/published/lock` (`flock(2)`), from keeping its version to the
  prune, and another waits two minutes for it, then is refused naming it
  (2026-12-20, M0.62). A version kept under its name whose record's
  generation does not read is passed over by the chain and the prune and
  said, the warning
  [`version-passed-over`](../warnings/version-passed-over.md), naming its
  directory and why (amended 2026-12-27, REQ-UPDATE-240).
- **Each hop waited for.** After `written`, the machine starts again into
  the version, on trial. `atomos publish` asks for its report every
  quarter of a minute, for an hour at most -- a start, a trial window of a
  quarter of an hour, and a start again where it falls back -- and pushes
  the next hop only once the report shows that version, marked
  good. A machine that was away, or seen on trial with the version, and
  then runs another version, marked good, fell back: said, and
  nothing after it pushed. **Amended 2026-12-26** (block publishquorum,
  roadmap M5.244): on a server of a site's cluster the writer, once it
  wrote, asks the administrator's word on the cluster's quorum -- the
  protocol's `quorum` file, `kept` or `risked`, the latter given by
  `atomos publish --risk-quorum` -- and the machine restarts only
  once its own admission found the other voters keeping the quorum
  without it, the cluster's turn held ([decision
  0148](0148-k3s-the-cluster-of-a-site.md), amended 2026-12-26). The
  report says how the admission and the look after the start stand
  (`admission` and `rejoin`, `none` on any other machine): a restart held
  is the publication's failure, with the counts the machine said and what
  to do; and the next hop, or the end that lets the next server be
  published to, waits until the machine says it is back with the quorum
  whole -- a quarter of an hour at most, then said with how it stood
  last. A run again first waits for that too.
- **Cut off and run again.** A run ended at any point is run again and
  goes on where the machine is: a hop the machine settled on is not pushed
  again, one on trial is waited for, one written in part the writer
  cleared when its connection ended, and it is pushed whole. Where the
  machine already runs the version asked for, nothing is pushed.
- **No judgement without a clock chrony set.** The writer judges a
  manifest's thirty days (decision 0078) and the administrator's key's
  days by the clock. Each slot's writer wants and starts after
  `atomos-update-clock.service`, which asks chrony again for every push --
  five minutes at most, outside the writer's sandbox, whose empty `/run`
  holds no socket of chrony's -- whether it set the clock from a source
  that proved who it is (`authselectmode require`), and leaves the answer
  where the writer reads it, read-only. Where chrony did not, the push is
  refused before anything of it is asked: "the clock is not set by a
  source that proved who it is". Nothing else of the push is judged by
  the clock but the certificate, which the receiver holds to the window
  above. `time-sync.target` is not pulled in: it would hold back every
  unit ordered after it while no source is reached. **Amended
  2026-12-18** ([decision 0078](0078-the-tpm-anchored-minimum-version.md)'s
  amendment of that day): where nothing the machine reaches can set its
  clock, the clock's unit asks chrony once, so a push is refused at once;
  `updates:writer_clock` claims there that the writer sees no clock set.
  **Amended 2026-12-23** (block `clockwait`; the finding of that day,
  `ingress:privilege_unheld`: the clock's unit and the minimum's waits
  ran outside their sandboxes, `+`, holding every capability --
  `CAP_BPF` and `CAP_SYS_ADMIN` among them -- for up to five minutes at
  each boot and push): `atomos-update-clock.service`, its mark and the
  writer's bind of it are gone. The writer asks the kernel itself, inside
  its sandbox, as the push arrives -- the time service's own rule
  (decision 0207: `STA_UNSYNC` clear, a second of error at most), which
  chrony and the time service's steerer each mark only from a source that
  proved who it is -- and so judges a push hours after the boot by
  today's word. Its unit is granted the reading of the clock's discipline
  and nothing to change it (`ClockAccess::Read`: no `ProtectClock=`,
  `@clock` allowed, no `CAP_SYS_TIME`). A push in a boot's first minutes
  waits with the writer's start for the minimum's units, which wait for
  the clock in their own sandboxes (decision 0078's amendment of the same
  day). Refused as before where the clock is not set; `updates:writer_clock`
  asks the kernel in the writer's sandbox, and
  `updates:clock_wait_unprivileged` holds every process of the updater's
  units to no capability while the minimum's check waits (where its
  verdict needs the clock, decision 0078 as amended 2026-12-26). **Amended
  2026-12-25** (block `clockjudge`; the owner's D-20261224-1329-4 and
  D-20261225-0926-5, the update service may always ask the time service of
  its machine): the writer asks the time service's interface by its one
  client as the push arrives -- its first answer, no wait -- in place of the
  kernel, and a clock counts as set where the service says `synchronised`
  ([decision 0078](0078-the-tpm-anchored-minimum-version.md)'s
  amendment of the same day) -- and, amended 2026-12-31 (the
  coordinator's ruling on clockjudge), where the kernel's flag agrees
  (`adjtimex(2)`, read only, `atomos_time_interface::client::for_what_cannot_be_undone`):
  a push may write a version older than one taken, so a service that says
  `synchronised` over a clock the kernel marks unsynchronised is not
  believed, and the push is refused, both answers said at an alert's
  priority. Where the service would not say at all --
  out of the sandbox's reach, or taking the question and never answering
  -- the writer fails, said at an alert's priority, rather than refuse as
  for a clock not set, which its unit counts a success: every push refused
  for a service out of reach, and nobody told, would be no update. Its
  unit opens local sockets alone
  (`RestrictAddressFamilies=AF_UNIX`, in its own network namespace) and sees
  of `/run` the interface's socket beside what the minimum's, the
  hardware's and the brake's units left there, no socket of systemd's or
  D-Bus's, and every tree beyond `/run` where another daemon may listen
  -- `/var/lib`, `/srv`, `/workload` and the like, a cluster's kubelet
  among them -- hidden (§12b); it reads the clock's discipline for the
  kernel's flag and may change nothing of it (`@clock`, no
  `ProtectClock=`). `updates:writer_clock` asks the service in the
  writer's sandbox, broken by taking its local sockets away
  (`RestrictAddressFamilies=none`); `updates:writer_unreached` finds the
  time service's socket in all its file system and no other.
- **Units.** The receiver's socket and template; per slot a push socket
  and its writer template, `OnSuccess=` a reboot unit that restarts the
  machine only where the writer wrote; the report socket
  and its service; the floor, raise and fallback units of decision 0078 as
  they were. The fetcher's units, the timer and the starter leave the
  image: nothing asks an address.
- **The firewall** opens port 7443 on the networks the receiver answers on
  ([`updates.reachable_from`](#how-versions-reach-a-machine-updates)),
  with the reason "the versions an administrator pushes, over mutual TLS",
  and limits the new connections of one sender as it limits SSH's -- an
  IPv6 sender counted by its /64 on every network, not by its address: one
  host may take any number of addresses of its /64, and each would be
  another sender's share of the receiver's connections. On a network the
  internet is behind, the opening is narrowed to the network's own subnet,
  as every inward service's is (Q-330).

### The machine's identity

**The receiver answers with a key its project makes, carried in the
machine's vault, and `atomos publish` accepts the machine by its public
half and by no other key. That is interim.** The project's key model, the
owner's of 2026-12-16 and later than this decision's first build, makes
every machine and service identity a key the machine's TPM makes, with a
certificate from the project's one CA. Under it the vault-held key falls
short three ways: every recipient of the project's vault can read it, and
so answer as the machine to another administrator; the receiver -- the one
process of the machine's that parses a stranger's bytes before anything is
authenticated -- holds it in memory, where the key model's own research
(`daemon-responsibilities` F4) has no network-parsing process hold a key;
and a machine whose vault does not open has none. **The target** is the
device key: born in the machine's TPM, used through `atomos-device-signer`
-- the receiver asks it for the handshake's `CertificateVerify` and holds
no key -- and certified by the project CA for the machine's exact name,
which `atomos publish` checks with the CA in place of a pin (M18.32, with
the key-model block). Until then: Trust on first use fails a push twice: the
first meeting has nothing to check, and a machine that keeps nothing
between starts makes a key at each, so that every hop is a first meeting
again -- whoever answered after a reboot could lie about what runs, and
hold up or hurry the next hop. That is not acceptable for the one channel
versions travel by.

- **Made by the project, once.** The build makes a P-384 key in the
  project's vault, `receiver_<machine>`, where versions are pushed to the
  machine and it has a vault -- as it makes a tunnel's keys (Q-132) and a
  backup endpoint's host key (Q-454) -- and writes its public half beside
  the project's keys, `receiver-<machine>.pem`. `atomos vault rotate
  receiver_<machine>` makes it anew.
- **Given by the machine's vault.** The machine's own vault, which its
  image carries encrypted and which holds the entries its configuration
  refers to alone, carries it; the keyring gives it to the receiver's
  template (`LoadCredential=receiver.key` from the keyring), and so to each
  connection's instance. The receiver makes a certificate over it as it
  starts, which says nothing a client reads: the key is what is judged.
- **Pinned by the client.** `atomos publish` holds the receiver to the
  public half -- its SubjectPublicKeyInfo, as a DANE record of usage 3,
  selector 1 judges a server (RFC 7671) -- and to no name and no
  authority. A receiver with another key -- an impostor at the machine's
  address, another machine of the project -- is refused in the handshake,
  the two keys' SHA-256 fingerprints said, before it is shown a
  certificate's use or a byte of the version. A reboot changes nothing,
  with a pool or without.
- **Not a class.** A class runs one image under one machine name
  (`instances: many`), so its devices would answer with one key between
  them: a pin taken from one would stand for every device of it, and one
  device stolen would let the thief answer as every other. A class runs no
  receiver until each device has a key of its own; the build says so
  (`unbuilt-receiver`), naming the stick, or a Management Server once there
  is one, as its devices' way, and `updates.reachable_from` on a class is
  refused.
- **Where no vault opens at boot, nothing is pushed.** A vault the TPM
  opens does not until the installer seals it (M8.4), and a machine with
  no vault has nothing to give: such a machine runs no receiver, the build
  says so -- `unbuilt-receiver` where it has no vault, `unbuilt-vault-at-boot`
  where a TPM's would open it -- and `atomos publish` refuses it, naming
  M8.4 and the stick. A virtual machine's vault opens by its hypervisor's
  credential today; an installation's by a passphrase typed at every boot,
  or once M8.4 is built. The same holds for a machine whose vault fails to
  open, which keeps running without its secrets (the owner's resilience
  answer of 2026-12-16): it is reached by its stick alone, exactly when it
  may need a fix most -- which the device key, needing no vault, ends.
- **Rotation.** A key rotated is the old one no longer trusted: a machine
  still answering with it cannot be told from whoever stole it, and is
  refused until it runs an image with the new key -- by its stick, or by a
  push made before the old key was given up. A rotation for a key not
  stolen is planned with that in mind.

*Alternatives.* **Trust on first use, with the key kept on the pool**:
every first meeting and every machine without a pool open, the residual
risk above. **A key derived from the TPM** -- a primary object of the
owner's hierarchy under a PCR 7 policy, the same at every start with no
storage at all: still met first once, as nothing off the machine knows its
public half, and any system the firmware starts with the owner's empty
authorization derives the same key. **A certificate from the internal
CA's root in the keyring**: the root sits on every machine that issues
from it, and could vouch for any machine's name -- what the key model's
offline project root and its issuing CAs with TPM-born keys end, and the
target above takes up. **The key in the image in the clear**: whoever
reads a disk or a published image would answer as the machine.

### How versions reach a machine: `updates`

**Amended 2026-12-17 by [decision 0100](0100-no-implicit-choices.md)**
(the owner's rule that absence means nothing, never something):
`updates.reachable_from` is a choice, required on every machine below
that takes pushed versions and refused elsewhere; the list "derived" below
is what atomos recommends and writes with `init`, never what it fills in.
The warning for a network the internet reaches into, and for `[]`, stand.

Every single machine of a project that admits an administrator takes
pushed versions, on the networks its receiver answers on:
`updates.reachable_from`, the networks named as SSH's are (Q-336: a
service, never a port). Left out, the list is derived -- the one opening
atomos derives, as rung 3 of the rules' ladder (D2) has it, because its safe
answer depends on what atomos knows: **each network the project runs that
the machine is on** -- one it provides, or one another machine of the
project provides -- **but one the internet reaches into (`exposed`), and
one whose clients its provider keeps apart (`isolation: clients`), a
network for guests.** Never, so, a network somebody else runs -- a
provider's uplink, a cafe's or a home's Wi-Fi -- whatever the internet is
to it: the internet is behind each of those, and so is anybody else on
them. Of the project's own networks, the one a machine goes out by counts
as having the internet behind it (Q-330), and is taken all the same: the
router in between is the project's own. No concept of a "management
network" is needed beyond this: the networks the project runs and lets its
own clients reach each other on are where its administrators sit, and a
machine administered from elsewhere names the network under
`updates.reachable_from` -- a network the internet reaches into among them
makes the receiver public and is warned of (`reached-from-the-internet`).

Written empty, `updates.reachable_from: []`, no network reaches the
receiver: no receiver, no push socket, no writer started for one, no clock
unit, no report, no account, no opening -- the TPM's minimum, the boot's
assessment and the fallback stay -- and a version reaches the machine only
by an installer stick. That weakens the machine, every fix waiting for
somebody at it, and is the warning `updates-by-stick-alone`, never weighed
away and a build error until the configuration acknowledges it with why.
The same warning is raised where nothing is written and nothing is
derived: a machine on networks of somebody else's alone, which names none.
`updates:by_stick_alone` claims that nothing listens for a push wherever
no receiver runs. `updates` on a machine of a project with no
administrator says nothing, and is refused.

### What a Management Server is handed

The first way, defined and not built (M9.2): `atomos publish` hands the
Management Server the project's version -- its Git commit, signed by the
administrator, the history it extends -- over the same mutual TLS, an
admission certificate for the principal `publish:<project>`. The server
builds each machine's image, signs each manifest for its machine and
generation as `atomos publish` does here, and serves `<machine>/<file>` at
the address its machines are given. The machines fetch with the fetcher
decision 0067 built, which stays in `atomos-update` (`atomos-update write`,
`Fetched`), its units written once a machine is given an address; the
writer is the same for both ways, and so is everything it refuses.

**With a Management Server, a machine runs no receiver at all**: nothing
listens for a push, no account, no opening, and the fetcher's units are
written in their place -- the owner's "with an MS, a device listens on
nothing" (2026-12-16). The switch is the Management Server's own
configuration, which M9.2 adds to the schema; until it exists every machine
of a project with an administrator takes the push, and M9.2 removes the
listener where a Management Server is configured, claimed by
`updates:by_stick_alone`'s "nothing listens" (M9.22).

### Removed

`update.from` and the update address, the HTTPS fetch at a timer, `atomos
release` and its directory of releases, and the acceptance tests that
served one: no compatibility (Q-452). The stage-3 tests of the slots push
instead.

## Alternatives

- **Keep `update.from`, and push only as a convenience.** Two ways for a
  project without a server, one of them an address nobody runs: rejected
  by the owner's "exactly two ways".
- **SSH, with Debian's OpenSSH client** (this decision's first build, by
  exception 15): no Rust SSH client the dependency policy admits speaks
  the post-quantum key exchange the machine's server is held to, so the
  administrator's computer ran a program of somebody else's -- its version
  and its build deciding the transport -- and the machine's sshd ran an
  account whose shell relayed the session. Withdrawn by the owner: TLS is
  atomos's own already, for the Management Server's path and every
  service, and one protocol is one to audit.
- **The receiver inside `atomos-node`.** One daemon fewer, and a network
  listener beside the rights the node holds: §12b's separation forbids it.
  The receiver is a unit of the updater's own program, with no right but
  its key.
- **The administrator's own key as the client's.** A key that is admitted
  for every principal, for as long as it is admitted; a certificate names
  one machine and one use and lives fifteen minutes.
- **A TPM quote in the report now.** The report is authenticated by the
  key the connection pinned. A quote needs the machine's attestation key
  enrolled, which is M18.9's; the report names its fields so that the
  quote is added there.

## Residual risks

- **A machine whose vault does not open at boot is pushed nothing** until
  M8.4: every installation without a passphrase typed at boot, today, is
  updated by its stick. A virtual machine is pushed to now.
- **The receiver's key is the vault's, interim** ([the machine's
  identity](#the-machines-identity)): readable by every recipient of the
  project's vault, and in the memory of the process that parses a
  stranger's handshake. A memory flaw in OpenSSL's handshake or X.509 code
  that leaks it would let its finder answer as the machine to `atomos
  publish` -- read what is pushed, and fake the reports that drive the
  chain -- until the key is rotated and the machine reached by its stick.
  Ended by the device key behind `atomos-device-signer` (M18.32).
- **The receiver's instances share one account.** Each is alone in its
  PID namespace, but an instance taken over before its handshake could
  connect to the free slot's push socket or the report's itself, as every
  instance may, skipping the admission: it could hold the writer's one
  connection or read the report. The writer still judges everything it is
  handed by the manifest and its signature, so the harm is a push delayed
  and the report read. A front of its own per connection that holds no key
  and hands an admitted connection on by descriptor ends it, with the
  device signer.
- **The administrator's command holds the administrator's key while it
  parses what the machine says.** `atomos publish` signs each hop's
  manifest and issues each connection's certificate with the
  administrator's Ed25519 key, in the process that reads the machine's
  report and the writer's lines. Those readers are small, bounded and
  fuzzed; a machine under an attacker's control is still the peer they are
  there for. Ended by signing every hop's manifest and issuing every
  certificate before the first connection, or by the key behind an agent
  (Q-349).
- **The certificate's window is the machine's clock's.** The receiver
  judges it before anything of the writer's runs: a machine whose clock is
  set back into the window of a certificate issued later is shown nothing
  more than that certificate's one use, and the writer refuses to judge
  before chrony set the clock.
- **A refusal is read after the handshake.** In TLS 1.3 the client's side
  of the handshake ends before the receiver has judged its certificate;
  the refusal is the alert the client's first read meets. Nothing of the
  connection is read by the receiver either way; `atomos publish` says a
  refusal as what it most likely is, and the machine's journal says which.
- **The refusal of a stranger is no claim on the machine.** It is held by
  the unit tests of the admission and of the receiver, and by stage 3's
  `a_client_without_an_administrator_s_certificate_is_refused_before_any_byte_is_read`,
  which connects from the host; the machine's own claims hold the
  receiver's confinement -- measured in its sandbox: no capability in
  effect, its loopback alone, no socket but a Unix one, of `/run` the
  sockets it hands on to alone -- and that those sockets are its account's
  alone.
- **The generation is the record's release.** Two releases a project
  never publishes in between are two generations a machine crosses in two
  hops; a release published only to some machines leaves the others to
  cross it from the barrier kept, which is kept for as long as it is the
  first of its release.
- **"Fell back" is inferred** from a report after an absence; a machine
  that falls back and is pushed the version again by another administrator
  in between would be read as settled on it. The writer refuses a version
  whose tries ran out, so it is not written twice.

## Consequences

- `atomos publish` exists (M9.3), for one machine a run; its login, plan
  and confirmation for teams wait for M9.16, and Git inside it with them.
- A project whose administrators push lists an administrator; its machines
  with a vault carry `atomos-update`, the receiver and the account
  `atomos-receive`. No SSH server is started for it, and no account logs
  in.
- The claims `updates:receiver` -- the receiver's account, no capability,
  its network namespace, Unix sockets alone, as its unit says them --
  `updates:receiver_powerless`, `updates:receiver_unnetworked`,
  `updates:receiver_unix_alone` and `updates:receiver_sees_its_sockets` --
  the same, and `/run`, measured by a shell in an instance's own sandbox --
  `updates:receive_reached` -- the push and report sockets are
  `atomos-receive`'s alone, mode 0600 -- `updates:writer_clock` -- the
  writer hears, in its sandbox, that the time service says the clock is set
  (amended 2026-12-25) --
  and
  `updates:by_stick_alone`, each with its breaker.
- Stage 3 holds the identity: every hop of the chain is a reboot the
  client meets with the same pinned key, and a publication of another
  machine of the project sent to this one's address is refused by the
  client, on the receiver's key, before anything is asked.
- Stage 3 pushes: a version that starts and is marked good, one that never
  starts and falls back, a machine a generation behind pushed its barrier
  first, a run cut off and run again, a publication for another machine
  refused on the receiver's key and, the client's pin taken away, by the
  machine's own receiver, and clients without an administrator's
  certificate -- one that speaks no TLS, one whose certificate a key the
  machine does not admit issued -- refused at the handshake; each ending on
  an image that breaks its claims.
- Fuzz targets of the report's reader, the receiver's relay and the
  admission certificate's judgement.
