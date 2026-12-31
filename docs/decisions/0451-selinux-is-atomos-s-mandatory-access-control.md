# 0451 -- SELinux is atomos's mandatory access control: enforcing on every image, its policy compiled from each program's one description

**Date:** 2026-12-30 · **Status:** accepted 2026-12-30: the owner's (chat,
2026-12-29 22:47, D-20261229-2247: SELinux, "so sicher wie es nur geht im
Fort-Knox-Style"; it replaces his AppArmor of 2026-12-06 once SELinux
enforces on the image); the form the coordinator's reading of it (22:56:
the study's recommendation, enforcing on every image, at every choice the
stricter side as long as isolation does not obstruct work); the design the
studies lsmchoice (2026-12-29, its section 13 the draft of this record) and
selinuxhardening (2026-12-30, its sections 1 to 7 and 9), recorded by the
block selinuxrecord. Three parts are open and marked where they stand: the
rule on labels against rollback (open point (a)) for the coordinator's
word, the administrator's session (item 9, adm-2) and the narrowings of
the person's domain (item 3, sel-1) for the owner's · **Paragraphs:** §12 ("One
description, three moments, every grant proven"), §12b · **Evidence:** the
studies lsmchoice and selinuxhardening, kept outside the repository ·
roadmap M4.9, M4.97, M4.151 · **Amends:**
[0300](0300-the-exit-from-debian.md) (point 7: SELinux, not AppArmor, is in
the kernel once it enforces),
[0323](0323-one-description-per-program-on-systemd.md) (items 3 and 4:
the compiler's output and a foreign program's file wall its SELinux
domain),
[0411](0411-rights-and-separation-of-every-program-as-one.md) (its refusal
of SELinux taken back; a foreign program's M2 and the manager's M1 a
domain; Rule 10 read as the person's own domain), Q-576 (the layer that
confines classes S and T, and class A's backstop), Q-579 (who creates user
namespaces) · **Builds on:** [0005](0005-own-squashfs-writer.md),
[0082](0082-no-compatibility-before-1-0.md),
[0102](0102-the-image-s-own-command-line.md),
[0139](0139-the-desktop-s-helpers-confine-themselves.md), Q-403, Q-575

## Context

The owner asked on 2026-12-29 (20:49, D-20261229-2052-3) whether atomos,
now its own system, keeps the AppArmor Debian gave it, takes SELinux, or
takes neither. The study lsmchoice measured a full takeover of Unbound,
Kea, PostgreSQL and sshd in guests, 56 actions each. atomos's unit walls
alone refused every write outside a service's places, the kernel and other
users' processes, but left every world-readable file, shells and tools,
programs a service dropped itself, any connection and any listening port.
Landlock cannot close that for a foreign program: systemd has no directive
for it, and 0323 refuses a launcher. For services AppArmor and SELinux
refused the same kinds of action where one service, Unbound, was measured
like for like under both, and SELinux alone refused ports by type; the
strongest walls systemd offers (`NoExecPaths=`, a minimal view) were not
measured. For containers and virtual machines they differ: upstream k3s and KubeVirt give
every pod one shared AppArmor profile and every KubeVirt machine uid 107,
and a profile per pod, which the study also tried, kept a pod from another
pod's processes but let it read the other's volume once that was in its
view by path, which categories (MCS) refused. On Linux 7.3 the two cannot
be stacked. The owner answered at 22:47 with option (a) of his question
lsm-1, SELinux, "so sicher wie es nur geht im Fort-Knox-Style"; the
register records it (D-20261229-2247) with the option's form: atomos's own
compiler, no reference policy, the AppArmor protection in force until
SELinux enforces. The coordinator read it at 22:56: enforcing on every
image, and at every choice the stricter side as long as isolation does not
obstruct work. The study selinuxhardening then read what lies beyond a
plain policy and what atomos takes.

## Decision

1. **The security module.** atomos's kernel builds SELinux, and every
   image enforces it as its one major security module, in AppArmor's place
   in the order `landlock,lockdown,yama,selinux,bpf` (with `ipe` where
   03-ipeverified adds it), from PID 1's one load of the policy, before any
   unit (item 4). AppArmor leaves the kernel and the
   images in the release in which SELinux enforces: 09-selinuxenforce makes
   it enforce, and 10-apparmorout, right after it in the same release,
   takes AppArmor out. Until that day the AppArmor protection in force stays
   (apparmorenforced, vaultkept's profiles, the C-APPARMOR rules), so no
   protection in force lapses between the two. No image is ever enforced by
   both, and once SELinux enforces no image chooses its
   security module. Until then the line kernel may build both, AppArmor
   first, and a test image may boot SELinux first by its own signed line,
   for the blocks' tests. `SECURITY_SELINUX_DEVELOP` and
   `SECURITY_SELINUX_BOOTPARAM` are off: no enforcing flag exists to be
   written, and the kernel reads no `selinux=` or `enforcing=` (libselinux
   still reads `enforcing=`, which item 4's line check holds).
2. **The policy is atomos's own, held as atomos's typed policy model.**
   Its text form is CIL, printed from the model -- for people, for the
   goldens and for the comparison with `secilc` -- and no foreign policy is
   read (this restates lsmchoice §11.3 and §13 point 2, which say "from
   CIL": the model is 03-cilparse's leaf crate atomos-selinux-policy, its
   canonical print and the reader of that print alone, the coordinator's
   cut of 2026-12-30). A hand-written base after Bottlerocket's model --
   the kernel's classes and initial security
   identifiers, the file systems, the domains of systemd, udevd, journald,
   logind, atomos's bus broker and the login stack -- and one domain per
   program, compiled from its `ProgramManifest` by the manifest compiler
   (0323 item 3): a type per place it names and its `file_contexts` line,
   its entry with `nnp_transition` (atomos's units set
   `NoNewPrivileges=yes`, under which a domain without the permission
   silently stays the caller's), its capabilities, devices, peers, and its
   ports to bind and to connect. A service's domain is named after its unit
   and entered by it (`SELinuxContext=`), its entry point its program's
   file type -- never by the program's file alone, as 0323's amendment of
   2026-12-29 rules for AppArmor's profile and for the same reason: one
   program runs under several units with different manifests (`atomos-time`
   under five, `/bin/sh` under many), and a person who runs it by hand stays
   in their own domain. No reference policy, no distribution's
   policy, no patch. A workload's domain comes from its pod description and an app's
   from the app profile (0411 item 1): nothing is described twice.
3. **No unconfined domain.** Every domain is compiled from a description
   or is one of a closed list of base domains -- `kernel_t`, `init_t`,
   journald's, udevd's, logind's, systemd-tmpfiles', modprobe's, the
   coredump handler's, the bus broker's, the login stack's, the person's
   and the person's container runtime, the administrator's (item 9), the
   container types, and testd's -- and the build refuses any other.
   testd's domain ships in every image's policy dormant: it is entered only
   from `testd_exec_t`, a type `file_contexts` gives only to the test
   layer's path, which no release root carries; a build invariant states
   that no file of a release root carries it, nothing may `relabelto` it
   (08-selinuxinvariants' N4), and it is a trusted subject of the
   categories (`mlstrustedsubject`) on test images alone. Each
   domain's reserved permissions -- the `security` class, `mac_admin`,
   relabelling, transitions into `kernel_t` or `init_t`, module and
   firmware loading, `bpf`, `user_namespace`, `execmem`, `perf_event`
   beyond itself, raw disks, ptrace of others, `unlabeled_t` -- equal the
   table its description or the base declares, so that "unconfined" is no
   word but a table. An image's policy holds no permissive type, boolean,
   tunable, `typeneveraudit`, `dontaudit` or `deny`: the typed model has no
   value for any of them, so they are unrepresentable rather than refused.
   The compiler's image path takes an `ImagePolicy`; a `TestPolicy` (an
   `ImagePolicy` and a permissive set) is built by atomos-testkit alone
   (05-cilbinary) and reaches a machine only through a test image's layer,
   whose UKI the run's own key signs. The policy states `handleunknown
   reject`. **The person (class U) runs in the person's own declared
   domain, `person_t`.** It holds every right of the person's uid and
   Q-575's list (ptrace of the person's own processes, user namespaces for
   rootless Podman, `execmem` for node, the JVM and QEMU's TCG, exec of
   what the person built in their home, `/dev/kvm`), but for what sel-1
   (a) and (b) below withhold while they stand open: another person's
   files that the permission bits leave open, and `execstack` and
   `execheap`. It holds no policy or kernel power. No unconfined domain exists in atomos's policy. 0411 Rule
   10's "protected around, never confined" stays true in that sense: the
   person's tools may do all the person may, and nothing beyond it.
   **Open until the owner answers sel-1** (the study's question 1, Q-575
   grants "everything the person may"), built as recommended meanwhile:
   - (a) persons on one machine separated by categories, so that one
     person's processes cannot open another's files even where the
     permission bits allow, sharing going through a declared shared place;
     under "no", the permission bits decide between persons, as on any
     Linux, and the type wall still keeps every service from every home;
   - (b) no `execstack` or `execheap` for the person's own programs; under
     "no", `person_t` alone holds both, and every other domain still holds
     neither.
4. **The policy seals itself.** No type, `kernel_t` included, holds
   `security { load_policy setenforce setbool setsecparam setcheckreqprot
   read_policy }`, none holds `mac_override`, and only `init_t` holds
   `mac_admin`. The kernel checks nothing before the first load, so PID 1
   loads the policy once, before any unit, and no load follows: a new
   policy comes only with a new image and a reboot (Q-403), and a
   soft-reboot keeps the booted one. A missing or unloadable policy stops
   PID 1 before any unit. `/etc/selinux/config` is stated whole by the
   image check (`SELINUX=enforcing`; libselinux reading `disabled` would
   load nothing and leave SELinux on but uninitialised, which allows
   everything), and atomos-init's comparison of the command line with the
   image's own (0102) stops a boot whose line names another `lsm=`,
   `security=`, `selinux=` or `enforcing=`.
5. **Compiled at build by atomos's own compiler.** atomos's own compiler
   compiles the typed policy model into the binary policy, which the image
   carries in its verity root; no compiler is on any machine, and the root
   hash measured at boot attests the policy that runs. The compiler is
   atomos's own, in Rust (0005's pattern), with `secilc` as an oracle in a
   test guest alone, compiling the model's printed CIL, never run by the
   build. The policy's invariants -- neverallow rules over the
   reserved permissions of item 3 -- are checked at build on the expanded
   policy, each with a fixture the build must refuse.
6. **Labels.** atomos's squashfs writer writes each file's label into the
   system image; every pool dataset keeps labels with `xattr=sa`. A label
   the running policy does not know, or one that differs from its place's,
   is said, naming the file and both labels -- never relabelled behind a
   person's back ("detect and warn, never self-repair"). ZFS's snapshots
   come up `unlabeled_t` (OpenZFS issue 14784): only the backup and restore
   domains read them, by a rule, and the issue is followed upstream, never
   patched.
7. **The kernel's surface by typed cases alone.** `user_namespace create`
   (and the capabilities inside one), `bpf`, `module_load` and `execmem`
   are granted only from a typed case the description already has, or
   held by a base domain the list below names, never for a free-text
   reason; the unit's departure and the domain's grant are one fact of
   that case. Who creates user namespaces: Chromium's nested
   namespaces in its own domain; `Exception::ContainerHost`; `person_t` and
   the person's container runtime; `init_t` for `PrivateUsers=`; and the
   app sandbox's starter only if its trace shows it -- beside those,
   nobody. `bpf`: `init_t` (systemd's walls), `Exception::PacketFilter`,
   the one BPF loader and the container runtimes (runc's device program);
   its maps also `Exception::PacketFilterTable`. `module_load`: `kernel_t`,
   udevd's, `init_t` and modprobe's domain alone; no field of a
   description can grant it. `execmem`: `Exception::Browser`, `person_t`,
   an app whose profile names a JIT, and the container and KubeVirt types
   (the makers' images run JITs). Nobody holds `execmod` or BPF tokens, and
   nobody `execstack` or `execheap`, the person's domain included unless
   the owner answers sel-1 (b) "no" (item 3). The
   kernel has no io_uring (D-20261227-1555-9), so no rule is written for
   it. `module_load`, `bpf` program loading and `user_namespace create`
   outside `init_t` and `person_t` are audited even when allowed, so that
   each use is a record the denial reader shows.
8. **Containers and virtual machines.** k3s runs with `--selinux` and
   containerd with `enable_selinux`. Every pod, and so every KubeVirt
   machine, runs in a container type of atomos's own with a pair of
   categories of its own; containerd draws pairs below c256, and a
   workload with lasting data gets a stable pair from atomos, so that its
   volume is mounted with `context=` and never relabelled file by file.
   Persons and apps hold categories above c1023, out of reach of Podman's
   draws; that the compiler and the line kernel take 2048 categories is
   06-cilmls' to prove first. A person's Podman draws pairs anywhere in
   c0-c1023 and may meet a system pod's pair: those two are kept apart by
   type and by the permission bits alone, not by category, which is the
   residual. Should 2048 not hold, the fallback (selinuxhardening §5
   rule 1) puts persons at c768-c895 and apps at c896-c1023, inside 1024:
   the person's container runtime then becomes trusted without bound, and
   Podman's draws can carry another person's category, so that types and
   the permission bits alone hold that line, which is weaker.
9. **The administrator's root session** (run0, D-20261227-1526-31; SSH
   with an administrator's certificate) runs in a base domain of its own,
   which 05-selinuxbase2 writes. The owner's answer to adm-2 (the
   question the brief of this record named adm-1, renamed by the
   coordinator on 2026-12-30) decides its open part.
   - **It holds:** root's reach over the machine -- its services, units,
     configuration and journal; debugging services; `/dev/tpmrm0`, because
     no extra barrier in the kernel keeps an administrator with full rights
     from the TPM (D-20261230-0055-6).
   - **Never, whatever the owner answers:** a policy load or `mac_admin`.
   - **As recommended in adm-2, open until the owner answers:**
     - (question 1 (a)) no reach into a person's home, and no ptrace or
       memory of the secret holders (the keyring, the vault), which makes
       D-20261225-0846, "Nobody but the person opens a person's data,
       files as well as passwords", hold on a running machine; under (b)
       the domain gains the persons' homes and the secret holders' memory;
     - (question 2 (a)) modules only through modprobe's domain, disks only
       through the domains of atomos's storage commands; under (b) the
       domain gains `module_load` and the raw disks' writes.
   - The administrators' own log records the session, and the person is
     not told (D-20261229-2152-10).
10. **What stays beside it.** atomos's own programs keep laying Landlock
    and seccomp on themselves (0139; 0411's M2). Apps keep atomos's
    sandbox (class A), with one SELinux domain for apps as its backstop at
    exec, and its one twin that adds `execmem` alone for an app whose
    profile names a JIT (item 7), so that no other app holds it. The broker, the portal and PipeWire's agent keep
    judging their peers by identity: the broker makes no SELinux decision
    of its own and hands each caller's label to its callee. Labelled
    networking is not taken; ports are typed, and the firewall works per
    control group.
11. **Claims on every image, each with its breaker:** every process in its
    program's domain, and only the kernel's threads in `kernel_t`, so that
    no process runs in `init_t` but systemd's own; no denial that no
    description or breaker declares, with no `dontaudit`
    to hide one and a lost audit record failing the claim; the policy
    loaded before any unit; every pod and machine with its own categories.
12. **No hypervisor guard of the kernel.** A guard of the kernel from
    below, as Samsung's Knox has, exists in no upstream Linux for a PC's
    own kernel (KSPP issue 75), and is refused under D-20261223-0206 (no
    patches); atomos takes it the day it lands upstream.

## The open points of the review decisions-r13-7

**(a) Labels against A/B rollback (Q-403).** Release N+1 can label a
file on a pool with a type release N does not know; if its trial fails and
the machine boots N, N's service meets the label as `unlabeled_t` and is
refused. Paths carry no state, so AppArmor had no such case. What already
holds by item 6: the older release says so, naming the file and the label,
and never relabels. *Proposed for the coordinator's word, and not in force
until he rules:* **a type once shipped keeps its name, and no release
removes one until a rule says so, from the first release in which SELinux
enforces, before 1.0 as after it.** Types are generated from the places'
names (the build's test T1: every type a pool can carry is in
`pool_type`), so keeping a name costs nothing but not renaming a place.
Weighed against 0082: a rollback on one machine is the update's own
fallback (Q-403), not compatibility with an older image's state, so the
rule asks nothing 0082 forbids; under "no", a release before 1.0 may
rename a type, and the machine that falls back meets item 6's warning
instead of a working service.

**(b) The makers' finished images (D-20261227-1526-39) under atomos's own
container types.** KubeVirt's and PostgreSQL's images run in atomos's
container types, and a maker's new release may need a permission they do
not grant. It is found by the trace: the release's block boots a test
image whose test layer lays a `TestPolicy` with the workload's domain
alone permissive, runs the workload's claims, and reads its AVC records
with `permissive=1` through the one denial reader; each need found goes
into the workload's description -- the pod description, or a typed case
for a JIT or a device -- never into the policy alone, and is reviewed
there. An enforcing run of the same claims then proves it. A need the
trace finds fails the upgrade's gate in QEMU before any machine receives
the release. Fedora's container-selinux is read as documentation, never
taken.

**(c) The person's rootless Podman (Q-575, class U).** The person's
containers enter a container domain. Podman and crun run in
`person_container_runtime_t`, entered from `person_t` with
`nnp_transition` (crun sets no_new_privs). It is trusted within the
person's range only. Its storage lies at `s0`, and its containers sit at
Podman's pairs in c0-c1023, which the person's range dominates and which
carry no person's or app's category while 2048 categories hold (under the
fallback of item 8 they can, and the residual of item 8 applies to every
draw). A home bound into a container
needs `:z` or `:Z`, the person's own act. 09-selinuxpods proves that the
container starts, that a bound home works, and that another person's
container is refused it.

**(d) A unit added before SELinux enforces** takes its SELinux domain
from its description, as every unit does, so nothing is described twice.
It gets no new AppArmor profile; without one it enters `UNPROFILED` by
one settled question citing D-20261231-1857-3, carried by
07-selinuxmanifest1 and 09-selinuxenforce, with the list's day. The
profiles enforced or built before 2027-01-01 stay until 10-apparmorout
removes them. (Rewritten 2027-01-01 by the coordinator's ruling
D-20270101-0213, which ends D-20261230-0038-3; held by the lists' rule
C-LISTS-2 over `ci/hardening-unprofiled.tsv`, which refuses a unit the
list gains without a settled question.)

## Alternatives

- **AppArmor kept, with a profile per pod and per machine generated by
  atomos** (about 8 to 12 lane-days, an estimate): it separates pods'
  processes, but not a foreign file once in a pod's view by path, which is
  what the known container escapes hand over; KubeVirt's machines, all uid
  107, would have it as their only wall; AppArmor on 7.3 knows no ports.
- **Landlock and the units alone:** for Kea, Unbound, sshd, PostgreSQL,
  NetworkManager, containerd and QEMU that means the units alone (0323 item
  4).
- **Both, stacked or chosen per image:** 7.3 marks both exclusive, and a
  choice per image would be two policies, two generators and two claim
  sets for one thing.
- **`secilc` run by the build:** a foreign program in the build; it stays
  the oracle in a test guest.
- **The reference policy or a distribution's:** a second description of
  every program beside its manifest, written in another language.
- **refpolicy's `secure_mode_policyload`:** a boolean set after boot; the
  sealed policy needs neither booleans nor the step.

## Consequences

- **Restated in this block**, each with its dated amendment: 0300 point 7,
  0323 items 3 and 4, 0411 (its refusal, M1, M2, Rule 10), Q-576 and Q-579
  (Q-579's "no other program of an image creates them" conflicted on its
  face with Q-575, systemd's `PrivateUsers=` and `ContainerHost`; item 7's
  list replaces it), the desktop rulebook's R18.5, CONTRIBUTING §12's three
  moments, the kernel's entry in `docs/planning/decided.md`, roadmap M4.9
  (rescoped to SELinux, the blocks below its parts), M4.97, M4.151, M5.88,
  M22.3 and M24.13, and the comment on `linux.yaml`'s LSM line. 0300
  point 4 builds util-linux without its SELinux support (D-20261223-0556-4);
  whether a program of the image needs it once SELinux enforces is
  02-selinuxrecipes' to read and, where it does, to put to the owner.
- **Requirements:** REQ-SEC-261 to REQ-SEC-280 state this record.
  AppArmor's REQ-SEC-128, REQ-SEC-129, REQ-SEC-150 and REQ-SEC-221 to
  REQ-SEC-223, which AppArmor's lanes meet until the hand-over, stay in
  force until M4.9 is built and are superseded then: REQ-SEC-221's
  restatement is REQ-SEC-261, REQ-SEC-222's REQ-SEC-262, REQ-SEC-223's
  REQ-SEC-263. REQ-SEC-127, REQ-SEC-130, REQ-SEC-134 and REQ-SEC-175 are
  superseded now: the AppArmor carriers of the trusted session services
  (REQ-SEC-127's class T half, REQ-SEC-130), class A's backstop and
  Chromium's namespaces (47-apparmor and 47-apparmor2) were withdrawn on
  2026-12-29, so no AppArmor form of them will be built whole. The invariants of the study selinuxhardening (its N1 to
  N16 and T1 to T5) are written as requirements by 08-selinuxinvariants,
  the category split of item 8 by 06-cilmls and 08-selinuxcontainers, the
  broker's hand-over of labels (item 10) by 05-selinuxbase2, and the line
  check's new cases (item 4) by 09-selinuxenforce in 0102's test, each
  citing this record.
- **The blocks that build it** (the cut of 2026-12-29, with the study's
  addenda): 02-selinuxkernel and 02-selinuxrecipes, the compiler's
  03-cilparse, 04-cilresolve, 05-cilbinary and 06-cilmls, the base's
  04-selinuxbase1 to 06-selinuxbase3, 06-selinuxlabels, 07-selinuxzfs,
  07-selinuxmanifest1 and 08-selinuxmanifest2, 08-selinuxinvariants,
  08-selinuxcontainers, 09-selinuxpods, 09-selinuxkubevirt,
  10-selinuxdesktop, 10-selinuxdenials, 10-selinuxsshd, then
  09-selinuxenforce and 10-apparmorout. What becomes needless with AppArmor
  -- apparmor1's profile writer and its quoting, testd's `load-profiles`,
  apparmorenforced's loader, the AppArmor oracle's pin, the C-APPARMOR
  rules and the `hardening:apparmor/*` claims -- goes with 10-apparmorout,
  never beside a second path. The AppArmor profile atomos's build sandbox
  needs on foreign Ubuntu build hosts stays: those hosts run AppArmor
  whatever atomos's images do.
- **The price:** about 57 lane-days in M4.9's parts, beside the rows of
  the kernel's switches, the userspace recipes and the policy model; the
  hand-over day is not before about mid-February 2027, by 09-selinuxenforce's
  count of 2026-12-30 (08-selinuxcontainers waits for k3s's parts to be
  laid in the image).
- **A denial is harder to read** than AppArmor's: the one denial reader
  translates a type back to the place of the description that named it,
  which works because every type is generated from a named place.
- **A GPU's direct memory access passes every in-kernel wall**, SELinux's
  included: on the laptop the claims are called whole only with
  02-dmaprotection's claim green.
- **To reverse it** costs nothing before 1.0 (0082) but the work; after
  1.0 every pool's labels are state.
