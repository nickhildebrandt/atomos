# keyring

## Summary

What [`atomos-keyring`](../boot/atomos-keyring.md) — the one process on a
running machine that holds its vault open
([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)) — needs of
the image: **the libraries it is linked against**, as Debian's packages
([decision 0039](../decisions/0039-linked-against-debian.md)): OpenSSL,
`libssl3t64`, which the vault derives, opens and seals with
([decision 0040](../decisions/0040-openssl-everywhere.md)); the C library is
every image's. NetworkManager is answered through atomos's own D-Bus
client, which links nothing
([decision 0150](../decisions/0150-atomos-dbus.md), amending
[decision 0041](../decisions/0041-libdbus.md)).

What the keyring issues and gives is said by the tables the build writes
under `/etc/atomos/credentials.d/`, each line a rule -- `give`, `keep`,
`issue`, `peer` and `pool`; [its page](../boot/atomos-keyring.md) explains
what it issues. `peer` is a router pair's
member's certificate for its DHCP failover, for its own name under the
instance's domain, issued at every start from the pair's own root -- an
entry whose name begins with `pair_`, never `ca_root` -- and the root
itself as the anchor the partner's must chain to ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md),
[`kea`](kea.md#a-router-pair)). It is the one thing issued that is also
kept, in the machine's runtime vault, so that a vault that no longer holds
the pair's authority, or does not issue, gives the member the one issued
last, said as critical, rather than nothing.

The program, the vault file, the runtime vault and the keyring's unit are not
written here: the build puts them into the image with the vault the
configuration names, and refuses an image that lacks a library the program
asks for, before the machine could fail at boot. This module makes sure the
image has it by asking for the package — rather than counting on a package
somebody else asked for to bring it along, which is what nothing in the
shadow rules out (CONTRIBUTING §6a).

## Parameters

None of its own. It acts on the `vault` block: with one, its step runs; without
one there is no keyring, and nothing of it.

## Prerequisites

- **Declares** [`apt`](apt.md), which installs the packages.
- **Needs** a `vault` block, which the check refuses unless something
  references a secret in it.

## Declared ports

None. The keyring answers a Unix socket and the system bus, and never a
network (its unit: [`atomos-keyring`](../boot/atomos-keyring.md#its-unit)).

## Hardening

Nothing here runs: a package is installed. The program's own confinement is
its unit's, written by the build and described on
[its page](../boot/atomos-keyring.md#its-unit).

## Tests

| Assertion | Why it is there |
| --- | --- |
| Every package `keyring::LINKS` names is asked of apt with a vault | The library the program is linked against is in the image because this module asked for it |
| A machine without a vault has no step of this module | Nothing without the block |
| The build refuses an image without a library the keyring's binary needs (`deliver::loadable`) | What the module asks for is checked against what the program asks for, at every build |

**Derived claims**: none of its own. That the keyring started and opened the
vault is what every claim of a secret from the vault shows on the booted
machine — `networks:secret_from_vault`, the SSH host key kept, the DynDNS
secret given.

**Who carries what it asks for** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
the module writes nothing a program reads; it installs the packages of the
libraries the keyring is linked against. `atomos_keyring::LINKED` names those
libraries, and the program's own test holds it to them;
`debian_says_the_keyring_s_libraries_come_with_the_packages_its_module_installs`
asks Debian's package database, `dpkg -S`, which package carries each: every
one is in `keyring::LINKS` or the C library's own, which every image has. The
`mechanism` stage runs it.

## Pitfalls

- **A library added to the keyring is a package added here.** The build stops
  with the library's name when the image lacks it; the package that holds it
  goes into `LINKS`.

## Example

A machine that dials its uplink with a password from the vault, and so carries
the keyring and OpenSSL:

```yaml
# gw01.atomos.yaml
networks:
  - network: external
    pppoe:
      username: isp
      password: vault:isp

vault:
  unlock: passphrase
```

## See also

- [atomos-keyring](../boot/atomos-keyring.md) — the program, and its unit
- [decision 0039](../decisions/0039-linked-against-debian.md) — why it links Debian's libraries
- [dyndns](dyndns.md) — the other program atomos ships for a machine, which does the same for its own
