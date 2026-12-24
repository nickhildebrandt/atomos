# package-unit-disabled

**A package's unit is left disabled: a service runs only through a module.** ·
Category: the run · Kind: [information](README.md#four-kinds) -- said as a
note, never acknowledged: it says what the build did, and warns of nothing.

## What it says

A package of the configuration's `packages` list -- or one such a package
depends on -- ships a unit to be enabled -- its `[Install]` section asks to be
linked in, as its maintainer script enables it -- and the image's preset
leaves that unit disabled. It names the package, the unit, the
package that ships the unit where that is another, and the module that runs
the unit, where atomos has one:

```text
note[package-unit-disabled]: network-manager brings wpa_supplicant.service (from wpasupplicant); it is left disabled -- the `drivers` module runs it
note[package-unit-disabled]: iperf3 brings iperf3.service; it is left disabled -- no module runs it yet
```

## Why it is said

A plain package brings programs; a service runs only through a module
(Q-398). Debian's scripts enable a package's services, sockets, timers and
path units as the package is installed: on a machine somebody administers
that is Debian deciding for them; on an image built from a configuration it
is a daemon nobody declared, confined by nothing, logging where its package
says, on every machine the image boots. So the image's preset enables what a
module runs and disables every other unit, systemd's own kept, and after
every install the build applies it to the units the packages ship
([the package facility](../modules/apt.md#a-plain-package-brings-programs)).
The note is read from the same preset.

An operator who wrote a package under `packages` may expect its running
service. The note says that there is none, and where the service comes
from instead. Where a module of the configuration runs or decides the
unit -- an `ssh` block beside `openssh-server`, say, or the `ssh` module's
step that closes the server's configuration where no block is, and says
that an `ssh` block runs it -- or a module's step
asked for the same package by name -- a [`services`](../modules/services.md)
entry, which runs its program as a unit of its own -- there is nothing to
say, and the build says nothing.

It is said by `atomos build`, from the finished image -- each unit a package
ships whose `[Install]` section names something to link it into, held to the
image's preset -- so a step taken from the cache says it as well. `atomos
validate` does not: what a package ships is known only from the package, and
validate reads no package's.

## What to do

Nothing, where the programs were what was wanted. Where the service was:
use the module the note names. Where it says that no module runs the unit
yet, the machine cannot run it through a package alone; a service of the
operator's own is a [`services`](../modules/services.md) entry, which
installs the package and runs its program under a unit atomos writes.
