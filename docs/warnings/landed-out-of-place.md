# landed-out-of-place

**A program action laid something where it may not land.** · Category:
security · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

A program the build ran for an action laid a path that bytes atomos did not
write may not reach (decision 0326 points 13 and 14, the study
`foreignsoftware`'s D-11 and D-30), and says which rule it broke:

- outside what the action claims -- its `outputs` -- where it is not
  granted to write the tree;
- where a typed kind lives -- a unit's, a drop-in's, a kernel parameter's,
  a kernel module's or systemd-tmpfiles' place -- and not in that kind's
  form, so that its writer cannot render it again;
- an activation point that has a typed form, the kernel's `core_pattern`;
- what the package step owns: dpkg's database, apt's sources and keyrings;
- a unit's program, a link, or a `PATH` or `LD_LIBRARY_PATH` that leads
  into `/var`, `/home`, `/srv`, `/tmp`, `/run` or a pool's dataset, places
  a booted machine writes;
- a link where a file is read for where it reaches -- a user's unit, an
  `environment.d` file -- that leads to no file (a link to `/dev/null`
  masks it, and is laid), or one at, above or within their directories
  that would lead that reading past them.

```text
error[landed-out-of-place]: /root/.npm/_logs/debug-0.log may not be laid by this action: it lies outside what the action claims
error[landed-out-of-place]: /etc/systemd/system/example.service may not be laid by this action: it runs /var/lib/example/bin/example, from a place a booted machine writes (D-30)
```

## Why it is refused

An action's bytes land only where it says they will -- what it claims, and
typed kinds atomos renders again through the same schema and policy as a
person's declaration -- so that one writer decides every object and every
byte that runs is reviewed (decision 0326 point 13). A program run from a
place the machine writes is a program the image does not hold: a
self-updater replaces it, and nothing signed vouches for it (D-30).

## What to do

Claim what the action makes in its `outputs`; declare a unit, a kernel
parameter or a module's setting as its kind rather than a file in its
place; take what the package step owns to the package step; install
programs and libraries under `/usr` or `/opt` and keep only state in
`/var`.
