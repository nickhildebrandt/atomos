# part-not-built

**A field asks for a part of atomos that is not built yet.** · Category:
not built yet · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

A file writes a field whose meaning is settled and whose part of atomos
nothing builds yet: the project's `passwords`, its `workloads` and the
entries that keep their data, a service's `metrics` and `dashboards`, a
pool's `accelerate`, a dataset's `holds` and `zfs`, a test's `upgrade`
step, a period of a class of `retention` nothing keeps -- and a field
built but for one case: `telemetry` where a machine cannot prove who it
is to the receiver, a person's home on a dataset of an encrypted pool, a
pool the standard lays out in several top-level devices. Said as an error
at the field's line, after every other finding of its file, with the part
not built, the roadmap row whose work builds it and what to do meanwhile:

```text
error[part-not-built]: passwords: not built yet: the login daemon, which holds a password policy where a person's password is set or judged
  --> ./atomos.project.yaml:41:1
   |
41 | passwords:
   | ^^^^^^^^^
   = built by roadmap M6.29
   = help: take `passwords` out: no image lays the login daemon or a way to set a person's password yet, and every account's password stays locked until the login's wiring is built
```

The fields nothing builds at all are marked so in the schema
([`fields.md`](../schema/fields.md), "not built" beside the kind, and the
editor's schema's `x-atomos-not-built`); every key a file writes at such a
field is refused wherever it is written, a `${name}` put in among them.

## Why it is refused

A field read and then not acted on is a decision made silently: the
machine would lack what its file says it has, or have something weaker in
its place. atomos refuses it at its line instead -- never a warning that
lets the build go on without the part (the owner, D-20261226-1701 and
D-20261229-1348-3). It is said after every other finding of the file, so
that a file written ahead of the build still has the rest of it checked,
and no acknowledgement answers it.

## What to do

Take the field out, as the help says, until the roadmap row it names is
built; the commit that builds the part puts it back into the examples. A
field built but for one case says what makes the case work today: a vault
opened at boot for a machine that ships its journal, a pool not written
`encrypted: true` for a person's home, a count of disks laid out in one
top-level device.
