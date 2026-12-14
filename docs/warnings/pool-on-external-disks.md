# pool-on-external-disks

**A pool's disks may be ones anybody can take out.** · Category: security ·
Acknowledgeable: Yes, with a reason, and a build error until it is where the
pool is not encrypted — [settings that weaken the machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Weighed by the factors on its own path (Q-338, M3.30), never by the
machine's level: the pool's data, two, and one less where the pool is
encrypted. Where they add up to two or more, it is a build error until it is
acknowledged; below, a warning. It says which, by which factors -- and an
acknowledgement the weighing no longer asks for is said to be no longer
needed.

## What it says

A pool says `external: true`: the machine takes a member of it on a disk
anybody can put in or take out — USB, an MMC or SD card, Thunderbolt,
FireWire, a disk the kernel calls removable — where the list of members on
its ESP names it.

## Why it warns

Without the field the machine refuses such a member, whatever the list says
(Q-370): the list is on the ESP, which nothing signs, and the pool's field is
in the image, which the UKI's signature covers. With it two things are open
to whoever stands at the machine:

- **A member carried away.** A disk on USB is taken out in a second, and
  with it everything the pool keeps — readable anywhere, unless the pool is
  encrypted, whose key the vault derives and no disk holds.
- **A copy put in its place.** Whoever can write the ESP as well can list a
  stick of their own as the member, and the machine creates or imports the
  pool on it. On an encrypted pool what they put in lacks the key, and
  opens nothing; on a plain one the machine writes its data to their stick.

A machine fixed in a locked room, whose pool is on a stick because it has no
other disk, is the common case.

## What to do

Put the pool on a disk fixed in the machine and drop `external`. Where it is
on a disk that can be taken out on purpose, encrypt it -- its key in the
vault, which a TPM opens on an installation where nothing says otherwise:

```yaml
pools:
  - name: data
    disks: 1
    mirrored: false
    external: true
    encrypted: true
```

and where it is not, acknowledge the warning with the reason:

```yaml
acknowledge:
  - warning: pool-on-external-disks
    because: the mini PC has one disk, an SD card, and stands in a locked rack
```
