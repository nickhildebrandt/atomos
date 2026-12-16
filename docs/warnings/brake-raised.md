# brake-raised

**A limit of the velocity brake is raised above atomos's default.** ·
Category: security · Acknowledgeable: Yes, with a reason in the project's
file, and a build error until it is — [settings that weaken the
machine](README.md#settings-that-weaken-the-machine).

## What it says

The project's `brake` block writes a rate above atomos's default for its
class: how many acts of one class one administrator may make in an hour or
a day before the next is blocked ([decision
0097](../decisions/0097-the-velocity-brake.md)). Said at the rate's line,
naming the class, the window, the rate written and the default, by every
command that reads a machine of the project.

## Why it warns

The brake is what stops a stolen administrator key, or a script gone wrong,
before it adds fifty administrators or deletes every backup: the limits are
how much damage is done before anything stops it. A limit raised lets that
much more through, on every machine that counts the class. Lowering a limit
is never warned of.

## What to do

Leave the default, and approve known bulk work as a plan instead:
`atomos publish --planned`, then `atomos approve --machine <name>` signed
by two administrators — or the one, where the project has one — names
exactly the acts it lets pass. A raised limit takes effect on a machine
only once the version raising it was admitted under the old limits, with
four eyes. Where the project's
ordinary work really is above the default, acknowledge the warning in the
project's `acknowledge` with the reason; it is said with it at every build.
