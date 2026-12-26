# layers

## Summary

Every machine's services stand in layers, and a lower layer never depends on,
and never starves for, what runs above it
([decision 0152](../decisions/0152-layer-isolation.md)). The rule is the same
on every machine: a router, a server, a desktop and a kiosk differ in what
their layers hold, never in the rule. A machine with nothing above its base
has an empty workload slice, and the claims ask its base all the same.

| Layer | What stands in it | Its slice |
| --- | --- | --- |
| Clock | the clock the machine keeps before any network: the hypervisor's, read where the machine is a guest | `base.slice` |
| Storage | the pools, their import, their keys -- the early key's among them -- what looks after them, a restore before the datasets mount | `base-storage.slice` |
| Network | the firewall and its sets, NetworkManager, the supplicant, the XDP ingress program, Kea, Unbound and the names of the leases, the reflector of multicast DNS and SSDP between a router's networks, chrony | `base-network.slice` |
| Trust | the keyring, the serial line's password agent, the SSH host key's agent, the signer that uses the TPM's keys | `base-trust.slice` |
| Agent | sshd, the journal's sealing and shipping, the metrics' shipping and the providers it asks for readings, the machine's health -- the grant of realtime scheduling among it, whose canary guards the processors against realtime threads --, its updates, its backups, its domain, the threat feeds' fetcher | `base-agent.slice` |
| Workload | everything else: the operator's services, a kiosk, and k3s, databases and the plane as they come | `workload.slice` |

systemd reads a dash in a slice's name as a step down its tree, so every base
layer's slice is a child of `base.slice`, and what protects the base is said
once, on it.

**A unit is placed where it is written, by a typed layer**
(`atomos_config::layers::Layer`): the [unit module](systemd-unit.md)'s
`Service` carries its `layer` (`Service::in_layer`) and says `Slice=` its
layer's slice; a package's daemon it confines names its layer in its
`Daemon`; and a package's service run as shipped -- sshd, nftables,
NetworkManager's wait and dispatcher -- is placed by a drop-in that says
nothing else, `40-atomos-layer.conf` (`systemd::place`, a `Changed` of
`slice` alone, written by `systemd::change`). There is no other way to name a slice. A unit nobody
declared -- an operator's service -- is in the workload: protection is a
privilege, and a privilege is declared, as a capability is.

**One rule sizes every slice's memory** (decision 0152 §5, with Q-229): a
share of the memory the machine has, worked out on it at each start -- a
fixed share by systemd from the percentage the [memory](memory.md) module
says for `user.slice`, the logins and, with a desktop session,
`system.slice`; a share with a least and a most by `atomos-init`, for the
base's floor and the workload's bounds below. A session's processes -- a
kiosk's, a desktop session's -- run in their session's scope under
`user.slice`, held by the memory module's shares, whatever slice the unit
that started them stands in.

**What serves a person's session from the system is placed by what it does,
not by whom it serves.** The grant of realtime scheduling stands in the
agent's layer: its canary guards the machine's processors against realtime
threads, and in the workload a fork bomb there kept it unheard past its
750 ms in 10 of 20 storms, demoting the person's sound with no
realtime thread at fault
([measurement 0424](../measurements/0424-the-realtime-grant-s-canary-beside-a-fork-bomb.md)).
The session's own unit, the unit that finds what it draws with, the person's
search feed, the broker that wakes the machine for a person's alarm and the
unit that puts the consoles back on the screen stand in the workload, as
every unit nobody placed does: the session's units are started from the
workload and run its person's processes, the consoles' unit runs only where
the boot failed, and the wake broker is proposed for the agent's layer
(roadmap M22.461). The scan service stands in the workload too: it serves
the desktop's apps a person scans with, started by its socket for them and
ended a minute after their last call (no image carries it yet). The
metrics' shipper and the providers it asks stand in the agent's layer
beside the journal's shipper: the machine's readings are to go out while
the workload is flooded.

**What protects the base**, measured
([measurement 0140](../measurements/0140-what-protects-the-base.md)):

| Where | What | Why |
| --- | --- | --- |
| `base.slice` | `MemoryMin=` its floor: an eighth of the memory, at least 128 MiB, at most 1 GiB, never more than a quarter | The kernel never reclaims the base below it. Without it, a workload filling the memory made a DNS server read its own pages back over a thousand times a minute and lose answers; `MemoryLow=` held only while the swap had room |
| `base.slice` | `CPUWeight=1000`, against the workload's 100 | A base service busy on the processors kept a third of its pace beside a busy workload at equal shares, and all of it at 1000 to 100 |
| `workload.slice` | `MemoryMax=` the memory less the floor and the room kept (a twentieth, at least a gibibyte or a quarter, whichever is less, and the workload's swap at its size, as an attacker's may not compress) | Where the kernel kills, it kills inside the workload. Half the room higher, a workload holding the kernel's memory in sockets ran the machine out of it in two runs of three |
| `workload.slice` | `MemoryHigh=` a twentieth of the memory below `MemoryMax=` | The decisive one: the workload is reclaimed and slowed before anything is killed -- in every measured cell with it, the base lost nothing, and the machine killed nothing outside the workload |
| `workload.slice` | `MemorySwapMax=` an eighth of the memory, a quarter of the compressed swap | The kernel charges no slice for what the compressed swap holds; unbounded, the workload filled it every time, and its files in memory were bounded by nothing |
| `workload.slice` | `TasksMax=80%` of the lesser of `kernel.pid_max` and `kernel.threads-max` | Without it, a thread bomb of ten units took every thread, and systemd failed 73 of 74 starts of a base unit; with it, none |

The memory is the machine's: `atomos-init` works the four numbers out of
`MemTotal` at every start and lays them over the two slices for that boot,
`/run/systemd/system/base.slice.d/50-atomos-memory.conf` and
`workload.slice.d/50-atomos-memory.conf`
([atomos-init](../boot/atomos-init.md)).

What was measured and **not** kept: no control of a group's IO, as none
acts on ZFS, which writes from its own threads, and atomos keeps its state on
no other block file system; journald's rate limits, which spared journald no
processor and which the base's lines did not need; `PrivateTmp=`, on the same
file system as what it would protect; and `MemoryLow=`.
[Measurement 0140](../measurements/0140-what-protects-the-base.md) says why
each, and what is left open: the base's writes held by the pool's throttle
behind a workload writing hard, and the temporary file systems the layers
share (roadmap M4.89).

## Parameters

None. The rule is the same on every machine (§11b), and nothing about it is
a field.

## Prerequisites

None: the module writes two slices and needs nothing in the image.

## Declared ports

None.

## Hardening

Not a daemon: the slices are what the rest is bounded by.

## Tests

| Claim | Level | What is asked | Breaker |
| --- | --- | --- | --- |
| `layers:floor` | L2 | `base.slice`'s `memory.min` is the floor worked out of `MemTotal`, to the page, and its `cpu.weight` 1000 | A runtime drop-in read after `atomos-init`'s, `MemoryMin=0` |
| `layers:workload_bounded` | L2 | `workload.slice`'s `memory.high`, `memory.max` and `memory.swap.max` are the ones worked out, `pids.max` is below the machine's, and its `cpu.weight` 100 -- with a stand-in running there, as systemd makes a slice's group only while something does | A runtime drop-in read after `atomos-init`'s, `MemoryHigh=infinity` |
| `layers:lower_layers_serve` | L3 | The workload frozen, killed with `SIGKILL` and stopped, a stand-in started there so that an empty workload is asked too: each time a process started in the base within twenty seconds; every service running in the base before is the same run after, ended well; the base stalled for memory under its budget and read back under 256 pages; what the base set of the network, named by the base itself, the same before and after: its table of the ruleset (`nft -s -t list table inet atomos`, the one table the firewall's file declares), the policy rules its NetworkManager profiles declare and the kernel's own, and of each link a profile names (`interface-name=`, or `parent=` for what a VLAN or a PPPoE session rides on) its state, addresses and routes of every table, of both families, a lifetime the kernel counts down left out -- never what is foreign: the workload's own tables, links and routes, such as those k3s's network policy controller and flannel take away and make again at each start, are the workload's; and the workload's services started again | The base's sentinel made `PartOf=workload.slice`, which stops it with the workload |

and the [catalogue of exhaustion attacks](../boot/exhaustion-attacks.md),
a kind of test of its own, `exhaustion:*`, made about every image.

`systemd_reads_the_layers_slices_and_the_bounds_atomos_init_lays_over_them`
is the oracle: systemd, in test mode, reads the two slices the module writes
with the bounds `atomos-init` lays over them for machines of 1, 4 and 64 GiB,
and a service placed in `base-network.slice`.
`every_service_says_the_slice_of_the_layer_decision_0152_assigns_it` holds
every service of every golden case -- a unit atomos writes, a package's
daemon it confines, and a package's unit only placed, sshd and nftables in a
`40-atomos-layer.conf` of their own -- to the one `Slice=` of the layer the
decision assigns it, by an oracle written from the decision, and every
layer to a service some case places in it; the keyring's and the updater's
own tests hold theirs; and
`the_claims_work_out_on_any_machine_what_atomos_init_lays_over_the_slices`
runs the claims' arithmetic beside `atomos-init`'s, to the byte.

## Pitfalls

- **A unit atomos writes in the base declares its layer** where it is
  written; left undeclared, it is in the workload, and the golden cases'
  test fails for it, naming the unit and the layer the decision gives it --
  where the test's oracle, the decision's table, has its row: a new base
  unit is a new row there too.
- **Only what is in a slice is protected.** systemd's own services --
  journald, udevd, logind, the bus -- stay in `system.slice`, beside the base
  and unprotected by its floor; what they hold is small, and the workload's
  throttle keeps the machine from the pressure that would reach them.
- **The floor is a share of the memory, not the base's own measure.** Each
  image's stage 3 holds the base to it under every attack of the catalogue --
  the pages it read back are counted -- so a base that outgrew its floor
  fails a claim rather than refaulting unseen.

**There is no block to turn it off or size it**, and writing one is an
unknown field:

```yaml refused syntax
# gw01.atomos.yaml
layers:
  floor: 2G
```

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [decision 0152](../decisions/0152-layer-isolation.md) -- the rule, its
  layers, and what it replaced
- [measurement 0140](../measurements/0140-what-protects-the-base.md) -- what
  protects the base, and what did not
- [memory](memory.md) -- every login bounded in `user.slice`
- [the catalogue of exhaustion attacks](../boot/exhaustion-attacks.md)
