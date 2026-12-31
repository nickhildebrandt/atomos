---
type: how-to
area: building
---

# Give accounts their subordinate ids

Give each account that builds on a machine the range of subordinate ids the
build sandbox maps, whether the account is local or comes from a directory
such as LDAP, Active Directory or FreeIPA. A step that installs Debian's
packages runs dpkg in a user namespace that maps 65,536 ids of the person
building: their own as root, and a range set aside for them as every other
account an image has. `newuidmap` and `newgidmap` map that range, and only
one their source gives the person.

## Before you begin

- Root on the build machine, and `uidmap` installed (Fedora: `shadow-utils`).
- Where the accounts come from a directory: that directory's highest
  `uidNumber` and `gidNumber`, and the ranges of ids it hands out, so that no
  range given here overlaps an id an account has or may be given.
- Which source the machine reads ranges from. The first line of
  `/etc/nsswitch.conf` that begins with `subid:` names one source, never a
  list. With no such line, or with `subid: files`, the source is
  `/etc/subuid` and `/etc/subgid`. With `subid: sss` it is SSSD, which
  serves FreeIPA's ranges, and then `/etc/subuid` and `/etc/subgid` are not
  read at all. `grep -i '^subid:' /etc/nsswitch.conf` prints that line:

```text
subid:          sss
```

## Plan the ranges

Every account gets 65,536 ids of each kind, and no two ranges overlap: an id
that two people's builds both map belongs to both, and a file one build
leaves behind is the other's. No range holds an id that an account of the
machine or of its directory has or may be given, and every range ends below
4,294,967,295.

- **Local accounts** take the ranges Debian's and Fedora's `useradd` give,
  from 100,000 upward in steps of 65,536, past the ids `useradd` gives the
  accounts themselves, which end at 59,999 on Debian. `useradd` gives one to every
  account it makes; an account made before has none.
- **A directory's accounts** take ranges higher than the directory's highest
  `uidNumber` and `gidNumber` and past the end of every range of ids it
  hands out, in steps of 65,536, one block per account. Write the plan down
  once, for every build machine of the directory, so that an account has the
  same range on each.
- **FreeIPA** plans its own: each account's range has 65,536 ids, from
  2,147,483,648 upward, apart from the ids FreeIPA gives accounts. Use these,
  and give no FreeIPA account a line of its own.

## Give a local account its range

```text
# usermod --add-subuids 100000-165535 --add-subgids 100000-165535 <user>
```

The start is the next free block of the plan.

## Give a directory's accounts their ranges

With FreeIPA, give each account its range in the directory with
`ipa subid-generate --owner <user>`, and name SSSD as the source on every
build machine, the `subid:` line of `/etc/nsswitch.conf` reading:

```text
subid:          sss
```

SSSD's IPA provider serves the range to `newuidmap` through
`libsubid_sss.so`, and atomos asks SSSD for it the same way. Install the
package of your distribution that brings `libsubid_sss.so`, SSSD's own in
most: where the library is missing, `newuidmap` reads `/etc/subuid` and
`/etc/subgid` instead, and where it then refuses the range, atomos says so.

A directory that serves no ranges, LDAP or Active Directory through SSSD's
other providers, takes lines in `/etc/subuid` and `/etc/subgid` instead,
written by your configuration management the same on every build machine,
each account by its name, with no `subid:` line naming another source:

```text
ada:2147483648:65536
grace:2147549184:65536
```

## Verify

`getsubids <user>` and `getsubids -g <user>` ask the source `newuidmap`
asks, and list each range with its start and its count, the same for both:

```text
0: <user> 2147483648 65536
```

`atomos doctor`, run by the account, maps the range as a build does and
says `build.subordinate-ids` is held. Where no source gives the person
building a range, a build asks for the conventional one from 100,000, and
where `newuidmap` refuses it, the refusal says what atomos read and names
both ways to a range.

## Related

- [How atomos builds](../../concepts/how-atomos-builds.md)
- [Troubleshoot a build](troubleshoot-a-build.md)
