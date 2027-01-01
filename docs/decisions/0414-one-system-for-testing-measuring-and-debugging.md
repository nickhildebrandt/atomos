# 0414 -- One system for testing, measuring and debugging: one claim form, one device agent, the session road, the lab, and the network debugger

**Date:** 2026-12-28 · **Status:** amended 2026-12-31 by 0457 (point 12:
the local adapter for AI clients is atomos-mcp, the one MCP server, its
changing tools apart by their effect; point 4: a person's session's tree
leaves an app over a handed socket alone, and the observation is one
interface with the AI window list); accepted. The mandate is the owner's
(dictated in the chat, 2026-12-27 15:26, D-20261227-1526-4), and so is
that real hardware is the one test laptop (2026-12-28 03:20,
D-20261228-0320-5). The debugger's bounds are the coordinator's, by the
owner's earlier words (2026-12-27 16:27, D-20261227-1627-3; 21:20,
D-20261227-2120). The design is the study testbench's (its report of
2026-12-27), taken in by the coordinator's brief testbenchrecord, the
owner having given the test system whole to the coordinator
(D-20261227-1953-6) · **Paragraphs:** §5d rule 44, §5d rule 45, §7, §7a,
§15 · **Roadmap:** M0.545 ·
**Amends:** [0263](0263-the-hardware-test-harness.md) (the program copied
onto a machine of atomos's and its SSH controller, which go with the
block labagent; the claims, verdicts, captures and statistics kept, in
atomos-testd), [0277](0277-the-project-s-own-tests-and-one-result-record.md)
(§5, §6 and §10: one runner and one record for every target, `--on`, the
outcomes a machine adds, the machine-readable output),
[0059](0059-the-test-strategy.md) (stage 3's lab job) · **Amended by:**
[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(2026-12-31, the coordinator's rulings Q3 and Q4 and Q1 on 0393: point
12's adapter is atomos-mcp; point 4's tree and observation)

## Context

The owner, asked whether the program that measures the test laptop might
start itself as the signed-in person (har-1: since apps start only on
demand, a measurement must open an app as a person does), answered with
the whole (2026-12-27 15:26, translated from the German): "We must always
think big, think across the project: proper tooling." "Of course we always
prefer to test everything virtualised, because we can automate that
completely. But the test on real hardware is unavoidable, isn't it? Above
all for us in the CI, but also for the end user, since they may change
parts of the system too." "Perhaps there is then also a debugger that can
somehow read it out directly over the network. Look at how large operating
systems do it." "And then also, in collaboration and symbiosis with AI,
being able to act there very, very fast, in the CI as well as in the
delivered atomos image." "Not just this island solution, only because I
raise one point here, ... it has to be complete." Of `atomos test`, which
people run on their own images: "Whole infrastructures rely on it." The
register reads it as "no single measuring program for the test laptop:
testing, measuring and debugging are designed as one professional, highly
automated system for virtual machines and real hardware, for our CI and
for a user's atomos test, with a debugger that can read a device over the
network" (D-20261227-1526-4).

Five ways stood side by side, and none reached the others:

- atomos-testd, answering claims in QEMU test images over a serial line;
- the hardware harness, copied over SSH into the test laptop's `/run`,
  with claims, verdicts, records and a trend of its own (decision 0263),
  started as root and polled every two seconds;
- measuring bundles run on the laptop by shell or as the person;
- SSH and QMP keys in the acceptance tests, and screens polled;
- a remote read that takes the update receiver's one publication lock,
  so that a reader blocks a push.

Six verdict vocabularies, five record formats, three input injectors and
three ways to start an app came with them. The way har-1 asked for -- a
harness that becomes the person -- is refused by §3 and §15 as much as by
the owner's answer; the study testbench (report of 2026-12-27, with four
strands and an independent review) designed the whole instead, from the
practice of ChromeOS's Tast, Fuchsia, Android, Windows, macOS, openQA,
LAVA, KernelCI, labgrid and systemd's own tests.

## Decision

1. **One test description.** Every test run on a machine is a claim with
   a **need set** -- the facts of a target it needs: a display, a render
   node, a battery, a lid, a touchpad, a panel, uinput, a TPM, a radio,
   a wake by the clock, a sleep state, a power meter, a network segment,
   a second machine -- derived from its kind by an exhaustive `match`.
   A **target** -- a QEMU machine, a lab device, a delivered machine,
   which is only read -- declares what it **has**: a QEMU machine from
   atomos-qemu's one description of it, a lab device from atomos-hardware's
   reading at each lease, a delivered machine from the claims its boot
   answers. A claim whose needs the target lacks is answered `unmet`,
   naming each need, never as a pass, and a stage that requires the claim
   fails on it. Nothing probes its target to decide whether to run, and
   "is a virtual machine" is no need. A figure bound to hardware names its
   hardware class and is judged on it alone; in QEMU the same claim holds
   order and liveness (§5d rule 45). The same runner, claims and record
   serve atomos's CI and a person's `atomos test`.
2. **One device agent.** atomos-testd answers every claim on every target
   that may be driven. It is laid by the test fitting alone: in QEMU test
   images, and on a lab device by the lab fitting set -- the daemon, the
   session road's observation, the agent's admission. A lab image is made
   as every test image is, by `atomos test` from the UKI a build wrote
   (Q-184, Q-185), its root the shipped one byte for byte, signed by the
   lab project's key and installed by the product's update path as a
   version beside. No program is put onto a running machine of atomos's
   for a test (D-20261224-1421: the state of a running machine is never
   changed by hand). The one copy for one run is onto a foreign reference
   system that cannot carry a fitting: GNOME on the test laptop, against
   which the desktop is measured (D-20261224-0540). There `atomos test`'s
   runner copies atomos-testd for one run and compares the two systems;
   the copy is built before 0263's harness and its SSH reach are deleted.
3. **Doors.** The agent speaks Varlink ([decision
   0136](0136-varlink-synchronous-for-the-network-manager-s-model.md)):
   over the existing virtio-serial port in a VM, and on a lab device
   through a door of its own that only a lab-fitted machine has, admitting
   the lab project's principal `agent:<machine>`. The serial console stays
   evidence, never the channel of a result. Remote reads go through one
   **read door**, a service of its own (Q-497: one responsibility per
   service), which admits `report:<machine>` and relays the read services
   without the publication lock; the update receiver keeps pushes alone.
   Every door admits through atomos's one admission library; no other
   remote channel, no SSH, and no new kind of credential is added, and a
   device's revocation holds for them as for everything (D-20261224-0115).
4. **The session road.** A session is driven as a person drives it. Input
   goes through the kernel, by one uinput injector in one driver library
   that atomos-testd links, so that libinput, the compositor and the shell
   see what a keyboard or a pointer gives them. An app is opened by typing
   its name into the overview's search, only after the compositor's
   read-only **observation** says the session is unlocked and the search
   focused; the test then waits on the observation's events -- the window
   mapped, its first frame presented -- never on a pause. The observation
   is admitted to the agent's system unit alone, by a judgment of its own
   with its breaker, and declared by the fitting. Pictures come from the
   compositor's existing capture ([decision
   0219](0219-the-compositor-s-privileged-interfaces.md)), never shown
   silently; an app's elements are found through the UI library's inspector
   in QEMU test sessions alone, and a person's session keeps its tree in
   its process ([decision
   0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
   §2). On the machine under test nothing takes on a person's identity,
   nothing starts a program in a person's session, and nothing asks the
   service manager for a transient unit to open an app. A test whose
   purpose is load in a person's session asks for a unit of the image's
   test variant, declared by a fitting, which the person's own service
   manager starts.
5. **The lab.** Real hardware is the one test laptop; no pool of devices is
   planned (D-20261228-0320-5, which takes the quality concept of that
   night: what QEMU can prove runs in QEMU on every change, and the laptop
   keeps the physical rest). The form is general all the same: a lab
   device is a machine its project declares the lab's, and `atomos test
   --on <machine>` drives a person's own lab device with the same runner,
   claims and record, for a person may change parts of the system too.
   The agent holds the lease, its holder and its deadline, and ends it
   itself; health claims run after each lease, and a device that fails
   them falls back to its last good version by its own boot counting; the
   hardware watchdog ends a hang, and the firmware's store keeps its
   panic. Input at the seat during a measurement, from any device but the
   agent's own, makes that measurement `invalid`, and it is made again. A
   lab target refuses what reaches a person's networks, disks or clock
   unless the device is declared the lab's alone, and never reaches the
   vault, the Secret Service or the release key; the lab's key signs lab
   images and lab certificates alone, never a release. The test laptop
   stays QA's (D-20261209-0136).
6. **Measurement.** One statistic ([decision
   0343](0343-the-statistics-of-every-measurement.md)), one record, one
   trend store. Every measured record carries its **environment** -- the
   image's root hash, the firmware, the kernel, the renderer, the power
   source and charge, the thermal state at start and end, the frequency
   policy, the background load, the seat's input counters, the boot id and
   the agent's version -- each figure of the machine read from the one
   collector of its metrics (D-20261227-1912-2), never a second reader;
   a run outside its claim's declared conditions is `invalid`. Start-up
   figures alternate the order of what they compare, each sample a fresh
   start of the program.
7. **The debugger** reads and never changes a delivered machine; stopping
   and stepping a program happen on a lab device or a VM with the same
   image (D-20261227-1627-3, following from D-20261224-1421). That bound
   holds for atomos's own debugger and the image's own services: on a
   person's own computer the terminal stays fully usable, ptrace and gdb
   on the person's own programs included (D-20261227-2120, Q-575). Through
   the read door it follows the journal and the debug record live and
   lays them, the collector's figures and the crashes on one timeline; on
   a debug image (D-20261224-1439, D-20261225-0413) it adds a bounded
   kernel trace and call-chain samples by the kernel's perf events, on the
   processor and where a thread went to sleep, taken by a confined unit
   with `CAP_PERFMON`: they stop no thread, copy no registers or stack,
   and leave the vault, the Secret Service and the keyring out by
   construction. Whether atomos's programs give whole call chains by their
   frame pointers is measured first. On a lab device or a VM, a debugger's
   server is started by systemd from a declared socket, reached through
   the agent's door; no program of atomos's starts it.
8. **Evidence and time.** A test's evidence is the diagnostics bundle's
   format. Every stamp carries its boot and monotonic time; the host
   converts all of them to one clock, writes the Trace Event Format that
   Perfetto reads, and keeps the clock pairs it converted by in the
   evidence.
9. **Crashes and symbols.** An unexpected crash fails a machine test. atomos's
   own panics carry build ids; a foreign program's crash is the service
   manager's and the kernel's lines, and there are no core dumps anywhere
   -- systemd is built without systemd-coredump (its recipe's `coredump:
   false`, D-20261223-0713; which parts of systemd are left out is the
   coordinator's, D-20261228-0305-2), and one build ships everywhere
   (D-20261223-0852-2). Symbols are published by build id in debuginfod's
   layout, as static files beside each release on the release web space
   (D-20261227-1526-9), once their size is measured.
10. **Upgrades.** Every version is updated from the newest published one
    before it is published, in QEMU and on the lab device, with the
    fallback forced and proven reached. This is the check that stage 3's
    `outstanding` stage names as not built yet ("the update from the last
    release, with its fallback", `ci/skips-allowed.tsv`); it leaves that
    list when it is built. Before 1.0 a removed spelling of atomos's own configuration is
    expected to be refused, naming its decision ([decision
    0082](0082-no-compatibility-before-1-0.md)); the data of adopted
    components is migrated and tested now (Q-506; roadmap M16.13). From
    1.0, every version against the one before is mandatory (Q-583).
11. **Red to cause.** The driver's classification of a red (§7a rule 15)
    is the one repetition; nothing is retried into green, and a red by
    function blocks (D-20261226-1633). Added: the old tests on the new
    image and the new tests on the old image, and the bisection of a
    figure's change by decision 0343's comparison. A red carries its
    claim, requirement, evidence, timeline, crash records and the exact
    command that repeats it; no command of its own explains it
    (D-20261227-2120-2).
12. **Machines and people read the same.** Every test and debug command
    writes JSON with a published schema, checked in CI, its message ids
    from the catalogue, its evidence untrusted data; a local adapter over
    standard input and output serves AI assistants, its reading tools on
    and its changing ones apart. The coordinator reads the owner's words
    of 2026-12-27 ("in collaboration and symbiosis with AI ... in the CI
    as well as in the delivered atomos image") as overtaking "an interface
    for AI assistants after 1.0" (D-20261224-1434-6) for tests and
    diagnosis; the register's line is the coordinator's to write.
13. **Signed records.** A lab device signs its test record, bound to its
    TPM-attested image identity: this image, on this device, held these
    claims.

## Alternatives

- **The harness becomes the person** (har-1 (A)), or a wider process
  spawner, a second caller of transient units, or a switched user id
  around a connection to the person's bus: refused by D-20261227-1526-4
  and by §3 and §15.
- **A compositor input protocol, or the RemoteDesktop portal:** a second
  injector that skips libinput; the portal is refused (Q-592).
- **The update receiver as a general gateway:** it relays pushes under one
  lock, and Q-497 gives each responsibility its own service.
- **SSH:** a typed read interface per service is narrower than a shell;
  SSH is off unless configured (D-20261225-0413-2).
- **Core dumps in test images:** systemd-coredump is not built, and one
  build ships everywhere.
- **A stack snapshot by ptrace on a delivered machine:** it stops threads
  and reads memory (D-20261224-1421).
- **Matching screens or reading them by OCR:** the documented main cost
  of GUI testing (openQA's needles).
- **Perfetto's protobuf and a trace daemon on devices:** a second writer
  beside atomos-output's Trace Event Format.
- **A bought lab, or a pool of devices:** not planned (the roadmap's dropped
  table; D-20261228-0320-5).
- **A command that explains a red** (the study's draft): no command
  explains (D-20261227-2120-2).

## Consequences

The study's blocks build it, each claiming its own roadmap row and citing
this record: 00-sessionroad first (the observation, the driver library,
the app opened as a person does, which apps started on demand need), then
01-testdvarlink, 01-readdoor, 01-agentadmission, 02-labagent,
02-benchtargets, 03-atomosdebug, 03-testcrashes, 03-qemudrive (the QEMU
desktop tests onto the road, their QMP keys and polled screens gone),
04-debugtrace, 04-symbolsserved, 04-measureenv, 05-lastrelease,
05-redcause, 06-signedrecords, 06-agentadapter and 07-interactivedebug.
Until 02-labagent lands (roadmap M3.330), the test laptop is reached as
decision 0263 reaches it: the one existing form, a stopgap
(D-20261227-1526-3) whose rows on `ci/temporary-code.tsv`, until
2027-03-22 with the row M3.330, the block 02-stopgapwords2 lays with the
other standing stopgaps under the owner's grant for that list. The
tests already in the tree that break points 2 and 4 are debts with their
carriers and the same last day, named in CONTRIBUTING §7: the desktop
tests' QMP keys, polled screens, programs started in a person's session
and apps opened over the person's bus go with 03-qemudrive; the fixtures
written onto a booted machine over SSH (scripts and drop-ins in `/run`, a
stand-in laid over a unit) become declared fittings with
04-fixtureunits. The laptop is atomos's for certain until 2027-01-04
(D-20261224-1452-3); the lab job has a device after that only where one
is given. **Amended 2027-01-01** (the owner's answer D-20261229-0241,
2026-12-29): the test laptop is atomos's until 2027-01-02, not
2027-01-04; after that the lab job has a device only where one is given.
The sentence above stays as the record of what was said. CONTRIBUTING §7
("One system for tests on machines") and §7a rule 20 hold the rules
every test keeps from now on; no exception of §15 is added. What it
costs to reverse: a second agent and its records again, which is what
this record ends.

## Amended 2026-12-31: the adapter is atomos-mcp, and the session's tree

[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(the owner's D-20261231-1818: one optional AI interface, a central server
for the Model Context Protocol, nothing built twice; the coordinator's
ruling Q3 of 2026-12-31 19:5x on the study 00-aiinterface) amends point
12's "a local adapter over standard input and output serves AI assistants,
its reading tools on and its changing ones apart": that adapter is
atomos-mcp, atomos's one MCP server, serving the workspace's test and debug
commands as it serves every command -- each a tool by its model, its
changing ones apart from its reading ones by their declared effect
(`reads` against `changes` and above, 0457 point 3), never in a second
program. 06-agentadapter is withdrawn into it (00-mcpcommands, roadmap
M3.413). The coordinator's reading of D-20261224-1434-6 for tests and
diagnosis is overtaken: D-20261231-1818 replaces it whole.

Point 4's last clause, "a person's session keeps its tree in its process
(0393 §2)", follows 0393 point 2 as 0457 amends it (Q1): in a person's
session an app's tree leaves the app only over a View socket the
compositor hands in, to atomos-mcp under a lease while the AI interface is
on, never from a protected view; the session road still finds an app's
elements through the inspector in QEMU test sessions alone. The
compositor's read-only observation and the AI interface's window list are
one interface when either is built (Q4, the coordinator, 2026-12-31 19:5x;
00-compositorchannel).
