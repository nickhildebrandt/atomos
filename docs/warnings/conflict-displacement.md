# conflict-displacement

**An addition and atomos's component meet, and one takes effect over the
other.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the object the addition claims, in decision 0275's spelling, as its subject.

## What it says

Something the configuration adds and something atomos holds claim one
object -- a file, a unit, a bus name, a socket, a control of state -- and
one of the two takes effect over the other by a written order, or by the
configuration's own word ([decision
0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md),
point 6). Two such orders are known today:

- **A filesystem the configuration mounts below one the kernel mounts fresh
  at every boot** -- an entry of `mounts`, a pool's dataset, at `/tmp/cache`
  or `/run/data`: the deeper mount takes effect there over atomos's `/tmp`
  or `/run`. `validate` says it from the file alone, about the mount's
  path (`path:/tmp/cache/`), at the mount's line; a mount at the very path
  the kernel mounts is a [contradiction](contradiction.md), refused.
- **A copy that says `replaces_atomos: true`** over a file a module of
  atomos writes (Q-099), atomos's module standing down for it. The build,
  which knows what every module writes, says it, about the file.

Each is said once for each root cause -- the addition, atomos's component,
the outcome -- with every object they meet at, its why-path and its ways
out:

```text
office.atomos.yaml: warning[conflict-displacement] holds the build until it is acknowledged
  --> office.atomos.yaml, line 31, files
   = the copy to /etc/systemd/zram-generator.conf takes path:/etc/systemd/zram-generator.conf over from atomos's memory module: atomos's component stands down there, and what atomos does with it no longer holds -- why: atomos's memory module claims path:/etc/systemd/zram-generator.conf, and the copy to /etc/systemd/zram-generator.conf (files, line 31) claims path:/etc/systemd/zram-generator.conf -- ways out: give the addition up; acknowledge it, with why it is right anyway
```

The same finding is said where atomos's claim takes effect over an
addition's (CD-F8): the addition is the one displaced.

## Why it is held

atomos tests its components as it builds them. A component that stands
down for what the person brings is no longer what atomos tested, and what
it did there -- a hardening, a default the rest of the image relies on --
holds no more. That may well be right: the owner's answer CD-F1 lets the
person replace any of atomos's components, but never silently. On the
locked core nothing is displaced: there a claim is a
[contradiction](contradiction.md), refused. The objects atomos marks so
today are the time service's configuration (`path:/etc/atomos/time.yaml`)
and the clock's discipline (`control:clock`), the firewall's ruleset
(`path:/etc/nftables.conf`) and its aggregate (`aggregate:firewall`), the
EFI system partition (`path:/efi/`) and the ZFS module's presence
(`kmod:zfs`) -- decision 0276, point 9. The firewall's base replaced whole,
the one displacement the core is to allow, waits for its declaration.

## What to do

Take the addition out, or bind it so that it claims nothing atomos holds.
Where the replacement is meant, acknowledge it in the machine's file with
why, naming the object as its subject and the digest of the facts the
refusal prints; the acknowledgement answers those facts alone, and lapses
the day either side or an object changes:

```yaml
acknowledge:
  - warning: conflict-displacement
    subject: path:/etc/systemd/zram-generator.conf
    digest: <the digest the refusal prints>
    because: the machine's swap is sized for its database, not atomos's default
```

The build's record keeps the conflict, its claims and the acknowledgement
that answers it (`conflicts` and `warnings`), for `atomos doctor`, the
publication's plan and the fleet.
