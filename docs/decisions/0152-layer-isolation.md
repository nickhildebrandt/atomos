# 0152 -- Every machine's services stand in layers, and the base never starves for what runs above it

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20: the layer isolation as
researched -- the base's floor of memory and the workload's throttle, derived
per machine, the same rule on every machine, and the kill test on every image
-- with the most protection on every other resource that a measurement shows
helps, by the owner's voice (~23:24); no rule for a router or any other role
(~24:12); exhaustion attacks a part of the risk analysis and the penetration
tests, for all of atomos (~23:30). The slices' names, the floor's and the
room's shares, the placement by name, the claims' budgets and the catalogue's
first rows the builder's, within it ·
**Amends:** [0031](0031-the-vault-opened-at-boot.md)'s halt (the part of
roadmap M7.34 and Q-499 that replaced it: on every machine, not only one that
serves networks), [0067](0067-atomos-writes-its-own-updates.md)'s trial for
the keyring (its failure starts the fallback rather than stopping the
machine) · **Paragraphs:** §7, §12 · roadmap M4.85, M4.86, M4.87, M4.88,
M4.89, M7.34, M5.120 · [layers](../modules/layers.md),
[the catalogue](../boot/exhaustion-attacks.md),
[measurement 0140](../measurements/0140-what-protects-the-base.md)

## Context

A machine provides things at different heights: its clock and its storage,
its network -- routing, the firewall, DHCP, DNS, the clock it serves -- its
keys, the agent that looks after it, and above all of them its workload:
the operator's services, a kiosk, and k3s, databases and the Management
Plane as they come. The owner's principle of 2026-12-20 (F11 generalised,
R-101): what a machine provides at a lower layer never depends on what runs
above it, on every machine alike -- a router may host the plane, and its
routing never notices the plane fail.

The research of the dependency model (§4) found that nothing on `develop`
kept to it:

- no unit had a slice of its own or any protection: the operator's services
  and a kiosk ran in `system.slice` beside Kea and Unbound, without a
  ceiling;
- **the network waited for the vault**: `atomos-keyring.service` was ordered
  `Before=NetworkManager.service network-pre.target`, with
  `TimeoutStartSec=infinity` for a person at the console and
  `FailureAction=halt` -- a machine whose vault did not open stopped routing,
  and one whose passphrase nobody typed had no network;
- no test killed the upper layer to see the lower one serve.

Measured on a build VM (the research's `cgroup-isolation.md`): a workload
pushing a machine past its memory made a DNS server in the base lose 5--13
thousand queries a minute; a floor of memory for the base and a throttle for
the workload made the same attack invisible. CPU weights, `Nice=` and a
real-time policy changed nothing for it -- a DNS server that waits on
memory, not on a processor; a base service busy on the processors kept a
third of its pace beside a busy workload at equal shares and all of it at
1000 to 100 (measurement 0140).

## Decision

1. **Six layers, each a slice.** Clock (`base.slice`), storage
   (`base-storage.slice`), network (`base-network.slice`), trust
   (`base-trust.slice`), agent (`base-agent.slice`) and workload
   (`workload.slice`). A dash in a slice's name is a step down systemd's tree,
   so every base layer's slice is a child of `base.slice`, and what protects
   the base is said once, on it. The layers are the research's, folded to the
   slices that differ in what they are given: its sub-layers (boot trust
   below storage, keyed datasets above the vault) are an order of starting,
   which the units say, not a difference of protection.
2. **A unit is placed by its name, once** (`atomos_config::layers`): every
   unit the unit module writes, every package daemon it confines and every
   unit the build writes says `Slice=` its layer's as it is written. **A unit
   nobody declared is in the workload**: protection is a privilege, and a
   privilege is declared -- an operator's service is above the base by
   default, and a unit of atomos's that is not declared fails the golden
   cases' test.
3. **The base keeps a floor of memory** (`MemoryMin=`): an eighth of the
   memory, at least 128 MiB, at most 1 GiB, never more than a quarter. Not
   `MemoryLow=`, which held only while the swap had room, and the workload
   filled it wherever its swap was not bounded. A floor the base does not
   use is not taken from anybody: the kernel protects only what the base
   holds, up to it. And it is ahead of the workload on a busy processor,
   `CPUWeight=` 1000 to 100.
4. **The workload is bounded, throttled, its swap bounded and its tasks
   counted**: `MemoryMax=` the memory less the floor and the room kept (a
   twentieth, at least a gibibyte or a quarter of the memory, whichever is
   less, and the workload's swap whole -- a workload choosing what does not
   compress makes the compressed swap hold all of it in the memory, so the
   room counts it at its size, not at the third the measurement's data
   compressed to); `MemoryHigh=` a twentieth of the memory below it, the
   protection that decided every measured cell; `MemorySwapMax=` an eighth of
   the memory, a quarter of the compressed swap an image keeps in half of it
   -- the kernel charges no slice for what that holds, and unbounded the
   workload filled it every time; `TasksMax=80%` of the lesser of
   `kernel.pid_max` and `kernel.threads-max`. The bound half the room above
   the throttle, as first set, let a workload holding the kernel's memory in
   sockets run the whole machine out of memory in two runs of three.
5. **Derived per machine, at every start, with no field.** How much memory a
   machine has only the machine knows: `atomos-init` works the floor, the
   bound, the throttle and the swap out of `MemTotal`, as it does the ARC's share
   (decision 0054) and the connection table's (measurement 0097), and lays
   them over the two slices for that boot under `/run/systemd/system`. The
   claims work the same numbers out on the machine, and a test runs their
   arithmetic beside `atomos-init`'s for machines of every size, to the byte.
6. **What a measurement did not show to help is not taken**
   ([measurement 0140](../measurements/0140-what-protects-the-base.md)): no
   control of a group's IO -- ZFS writes from its own threads, so none acts
   on the pool every machine keeps its state on, and atomos keeps it on no
   other block file system, where BFQ or io.cost would; no limit of
   journald's as a protection -- it stayed at a whole processor under every
   limit, and the base's lines reached it all the same; not `PrivateTmp=`,
   on the same file system it protects nothing. ZFS's room for the base's
   datasets is decision 0094's reservations, already on every pool, which
   kept the base writing with the pool filled; the workload gets no quota of
   its own, since a reservation is what keeps the base's room whatever fills
   the rest.
7. **The keyring is above the network, and nothing below it waits for it.**
   Its unit is ordered before nothing the network is up by; NetworkManager
   asks it as its secret agent, and a connection that needs a secret comes
   up once the agent is there. Where it asks a person, the console is its
   while it asks: the login prompts on the console wait for it
   (`getty-pre.target`, systemd's place for what uses the console before
   them), and so does the agent that forwards questions to every login,
   which stops the console's agent as it starts -- with the network no
   longer waiting, logins were allowed before anyone typed, and the first
   QEMU run of this decision lost the question so. A vault that does not open fails the unit -- what needs a secret
   does not start, the rest runs on, the reason on the console -- and starts
   `atomos-update-fallback.service`, which starts a version on trial again
   (decision 0067) and does nothing on a version marked good. A person at
   the console may still take any time: only what needs a secret waits.
   The early key's halt stays (below).
8. **Claims on every image**: `layers:floor` and `layers:workload_bounded`
   (L2), and `layers:lower_layers_serve` (L3) -- the workload frozen, killed
   and stopped, with a stand-in of the claim's own so that an empty workload
   is asked too, and the base serving throughout: the same runs of its
   services, a process started in it each time, its stall for memory and the
   pages it read back within budgets, the ruleset, rules, routes and links the
   same after.
9. **Exhaustion attacks are a kind of test of their own**
   ([the catalogue](../boot/exhaustion-attacks.md)): a fork bomb, threads
   held up to the workload's bound of tasks, a memory bomb of what does not
   compress, files opened without end, the journal flooded, `/tmp` and
   `/dev/shm` filled, and the pool filled, each run from the workload against
   every image, each claiming the base kept serving and the attacker met its
   bound; each broken by its bound taken away. That the base can still write
   to `/tmp` and `/dev/shm`, which it shares with the workload, is noted and
   not held until each layer has its own (M4.89). The journal's flood has no
   bound that spares the base -- journald's limits for a unit spared it no
   processor (measurement 0140) -- so it claims what does: the base's lines
   arrive, on time, and is broken by the base's own lines lost.

## Consequences

- **A question for the owner:** the base's writes share the pool's throttle
  of dirty data with the workload's -- a workload writing hard held the
  base's synchronous writes to two or three a second under every setting
  (measurement 0140) -- so the base's state wants a pool or a device of its
  own, or the throttle lowered for all (to about 21 a second at 128 MiB).
- **What the decision leaves open, each a row:** the floor is a share of
  the memory, not the base's own measure -- each image's stage 3 holds its
  base to it under every attack, by the pages read back, and a per-image
  floor from the base's measured working set needs the project model of the
  dependency research (DM-d); the units' graph checked for upward edges at
  build time (DM-e, a claim `layers:no_upward_edge` with it); the network's
  floods and the parser bombs (M4.89).
- **Upward edges still on `develop`, named:** a router pair member's Kea is
  ordered `After=atomos-keyring.service` (decision 0128): its DHCP waits for
  the keyring's start, and so for a passphrase nobody typed -- the keyring
  should start it again once it can give it its certificate, rather than be
  waited for (M7.34). chrony's NTS `Requires=atomos-keyring.service`, which
  the time lane replaces with its own daemon (R-110).
- **The early key still halts.** A key that does not open leaves the
  encrypted journal's dataset unmounted, and journald would write beneath
  it; halting there is storage's own failure, not an upper layer's (M7.34
  decides its degraded start).
- **systemd's own services stay in `system.slice`**, beside the base and
  below no floor: journald, udevd, logind and the bus hold little, and the
  workload's throttle keeps the machine from the pressure that would reach
  them.
- **The temporary file systems are shared**: a stateless machine's writable
  layer, `/tmp` and `/dev/shm` are each a tmpfs of half the memory that the
  base and the workload share, which the workload fills before its bound on
  a machine of more than about 2.7 GiB, and the base is refused there
  (measurement 0140). `TemporaryFileSystem=/tmp` for the base's units was
  the measured remedy for `/tmp`; with a layer's own tmpfs for the rest, it
  is the catalogue's next row inside the machine (M4.89).
- **k3s** runs its pods under `workload.slice` once it is built, as the
  research's `kubepods` beneath the workload, with its kernel-wide settings
  owned by the base (the research's §4.2).

## Alternatives not taken

- **A layer derived from the graph's depth:** every edge would then point
  down by construction, and the rule would say nothing (Parnas).
- **A rule per role** -- a router's isolation, a server's: the owner ruled it
  out (~24:12); roles permute into combinations nobody tests.
- **Protection by default, limits declared:** a unit nobody placed would be
  protected, and the base's floor shared by whatever an operator declares.
- **`MemoryLow=` for the base:** measured to protect nothing where the only
  memory left to reclaim is the workload's, and with swap only while the
  swap had room.
- **The workload kept out of swap** (`MemorySwapMax=0`, as first written):
  it bounds as well, and leaves the compressed swap the base's alone -- a
  quarter of it lets the workload's cold pages go there, as the measurement
  recommended, and the room keeps all of it, compressible or not.
- **The floor as a constant per image:** a machine of 1 GiB and one of
  256 GiB are the same image.
