# blocked-module-asked-for

**A component asks for a kernel module the machine blocks, which stays
blocked.** · Category: the run · Kind: [information](README.md#four-kinds)
-- said as a note, never acknowledged: it says what the build did, and
warns of nothing.

## What it says

A file a component of the image ships into `modprobe.d` asks for a kernel
module the machine keeps from loading -- one the kernel's command line
blocks on every image (`module_blacklist=`), or one a line that takes
effect `blacklist`s -- and the module stays kept from loading. It names
the component's file, the module, who keeps it from loading, and what the
component loses:

```text
note[blocked-module-asked-for]: /usr/lib/modprobe.d/x.conf (shipped by a component) asks for the module dccp, which the kernel's command line (module_blacklist=) keeps from loading: a request its alias leads there loads nothing
```

What the component loses, by its line:

| The line | What it loses |
|---|---|
| an `alias` that leads a request to the module | the request loads nothing |
| an `install` that runs a command in the module's place, the command line blocking it | the command runs, and no load of the module it asks succeeds |
| `options` of the module, the command line blocking it | they set nothing |

A `blacklist` only keeps a module from a request by an alias and from the
modules loaded at boot: a request by the module's own name still loads it,
so an `install` and `options` of a module a file `blacklist`s are judged
as any other line.

## Why it is said

A module the machine's owner blocks stays blocked: atomos's own blocklist,
which every image's command line carries, is the owner's word, and no
component's file takes it back (the coordinator's ruling on [decision
0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md)
point 2, 2026-12-29; roadmap M3.164). A distribution's component ships
its files for every machine it runs on, and asks for what a machine of
atomos's may block; where what it asks only adds a way to the module, the
component works without it, and the build says what it lost. Where the
component cannot work without the module -- it names the module in
`modules-load.d`, and its loader fails at every boot -- the image is
refused instead, naming both.

It is said by `atomos build`, from the finished image; `atomos validate`
does not, as what a package ships is known only from the package.

## What to do

Nothing, where the module was blocked for a reason that holds. Where the
machine needs the module, the block is the thing to change, not the
component's file.
