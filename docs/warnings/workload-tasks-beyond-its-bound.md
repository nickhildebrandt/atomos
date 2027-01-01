# workload-tasks-beyond-its-bound

**The workload's units declare more tasks than its bound holds.** ·
Category: configuration sense · Kind: [refused](README.md#four-kinds) -- an
error, never acknowledged.

## What it says

Every machine bounds its workload's tasks by its memory: as many processes
as half of the workload's throttle holds, each at 280 KiB, laid by
`atomos-init` at every start ([decision 0152](../decisions/0152-layer-isolation.md)
§4, [measurement 0432](../measurements/0432-the-cost-of-a-process-and-the-workload-s-task-bound.md)).
The build reckons the same bound at the image's least memory -- what the
image needs at the minimum, as its record says it -- out of the `MemTotal`
a machine of that memory reads, less what the kernel keeps before it
([measurement 0240](../measurements/0240-the-memory-each-built-part-holds.md):
80 MiB, 17.5 MiB a gibibyte, and 64 MiB of bounce buffers above 2 GiB), as
`atomos-init` works it out of `MemTotal` at every start; and it sums the ceilings
the workload's units declare: each unit's `TasksMax=`, times the instances
a socket of its accepts at once (`MaxConnections=`) or the image starts of
a template. Where the sum is more than the bound, the build is refused. It
names each unit with its ceiling, the bound, the least memory, and the
least memory at which the sum fits.

An operator's service declares as many tasks as an eighth of the memory
it says it needs holds processes of 280 KiB (`services.memory_needed`, 256 MiB
and 117 tasks where it says none) -- the rule the workload's own bound is
reckoned by, for one of four such services -- and is counted as any unit
is. A unit that declares no
ceiling -- k3s, a unit whose `TasksMax=` is `infinity` or a share of the
machine's -- is not counted and never refused: it shares what the units with a ceiling leave
of the bound, and the finding names it as doing so. Only the build sees
the units the image carries, so only the build raises it.

## Why it is refused

A unit whose ceiling the workload's bound cannot hold fails at the start
of a process it was promised, on every machine the image may run on, and
nothing in the configuration says so before it happens. The bound itself
is not lowered or raised for it: it is what keeps a fork bomb in the
workload from taking the machine's memory.

## What to do

Give the machine the memory the finding names -- the image's least memory
rises with what its parts need -- or let fewer instances run at once: a
socket's `MaxConnections=`, or fewer instances of a template.
