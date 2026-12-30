# unbuilt-encrypted-home

**A person's home on an encrypted pool stays root's.** · Category: not
built yet · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A dataset of an encrypted pool holds a person's home: it is mounted at the
home, or at a directory above it, as one at `/home` holds every home. The
finding is said at the first such dataset's `path`.

## Why it is held

Every home a filesystem other than the image's holds is given to its person,
`0700`, at every start: the storage module's rules,
`/etc/tmpfiles.d/atomos-homes.conf`, which `systemd-tmpfiles-setup.service`
applies once the local filesystems are mounted, before any session
([`storage`](../modules/storage.md)). A dataset of an encrypted pool is
mounted later, once the vault gives the pool its key, so the rules find the
image's own home there, not the dataset's. The dataset's top stays as ZFS
made it, `root:root 0755`. The person cannot write in their own home, and
their Secret Service, which keeps its store under `~/.local/share`, fails as
their session starts. Their applications then keep no secret. The home's
claims, `storage:owner<home>`, `storage:group<home>` and
`storage:mode<home>`, say so on the booted machine.

Giving the home to its person after the pool's key is roadmap M6.39's open
item. Until it is built, a home there works for nobody, which is a decision
made silently unless it is said.

## What to do

Acknowledge it in the machine's file, at the dataset's line, where nobody
logs in on the machine until M6.39 is built, or where the person keeps no
secret on it. Or put the home on a pool that is not encrypted, where the
home's data are then kept in the clear on its disks.

```yaml
# <machine>.atomos.yaml
acknowledge:
  - warning: unbuilt-encrypted-home
    digest: <the digest its refusal says>
    because: nobody logs in here until a home on an encrypted pool is given to its person (M6.39)
```
