# pool-on-external-disks

**A pool's disks may be ones anybody can take out.** · Category: security ·
Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), naming the pool as its
subject.

## What it says

A pool says `external: true`: the machine takes a member of it on a disk
anybody can put in or take out — USB, an MMC or SD card, Thunderbolt,
FireWire, a disk the kernel calls removable — where the list of members on
its ESP names it. It is said once for each such pool, naming it, and held on
every machine that writes it, encrypted or not.

## Why it is held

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

Encryption closes what is read and what is written, and leaves the disk as
easy to take: what the pool kept goes with it.

The common case is a machine whose only disk is a stick or a card. Whether
nobody can take that disk out of it is for the acknowledgement to say.

## What to do

Put the pool on a disk fixed in the machine and drop `external`. Where it is
on a disk that can be taken out on purpose, encrypt it -- its key in the
vault, which a TPM opens on an installation where nothing says otherwise --
and acknowledge the warning with the reason, naming the pool:

```yaml
pools:
  - name: data
    disks: 1
    mirrored: false
    external: true
    encrypted: true
acknowledge:
  - warning: pool-on-external-disks
    subject: data
    digest: <the digest its refusal says>
    because: the mini PC has one disk, an SD card, and stands in a locked rack
```
