# backups-held-once

**The site's backups are held in one copy, here.** · Category: reliability ·
Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The machine is its site's hub: a pool of it `holds: [backups]`, and it pulls
every single machine of its site that has a pool
([`backup`](../modules/backup.md), [decision
0058](../decisions/0058-the-backup-role.md), Q-454). The backups it holds are
the only copy of them: a second copy, at another site, is not built yet. It
is raised on the hub, once.

## Why it is held

A backup answers for what takes a machine's data: a lost disk, a theft, a
mistake, ransomware. What takes a whole site -- a fire, a flood, a break-in
-- takes the machines and their backups together, where both are kept there.
The rule of 3-2-1 asks for three copies of the data, on two kinds of media,
one of them at another site; the site's backups held once, at the site, are
short of the last.

## What to do

Acknowledge the warning in the hub's file with the reason, while the second
copy at another site is not built:

```yaml
acknowledge:
  - warning: backups-held-once
    digest: <the digest its refusal says>
    because: a studio of four whose hub mirrors its disks; the copy at a second site follows once atomos builds it
```
