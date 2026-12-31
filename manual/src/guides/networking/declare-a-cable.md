---
type: how-to
area: networking
listing: networking/office-cable
---

# Declare a cable and its MACsec key

Declare a cable that joins a socket of one of the project's machines to a
socket of another, with the networks it carries, and the build makes the
cable's MACsec key in the project's vault and gives it to those two
machines alone. MACsec on the wire, which this key is for, is not built
yet: until it is, the cable's networks cross it in the clear. This page
joins an office's router to its file server by a cable of their own.

## Before you begin

- A project whose networks are declared, as [Define networks and
  VLANs](define-networks-and-vlans.md) declares them.
- The two machines, each a single machine of the project, with a vault,
  and the networks the cable is to carry, each one both machines are on.
- The wiring: which networks share the socket at each end. MACsec secures
  a whole socket, so the cable carries every network on it; and a socket
  of one wire, never a bond.

## Declare the cable in the project

A cable is declared once, in the project file, beside the networks. The
office's router and its file server share the network `servers`, and
nothing else is on the sockets the cable joins:

```yaml
{{#include ../../../listings/networking/office-cable/atomos.project.yaml}}
```

Each field of a cable says one thing:

- `name` is the cable's name: its key's in the vault, `macsec_gw-files`,
  and the claims'. It is one among the networks, the links and the cables,
  and written as a network's name is, 15 characters at most.
- `between` is the two machines it joins, each a single machine of the
  project: never a class, whose devices are any number, nor a router pair,
  which is two machines.
- `networks` is the networks it carries, each one both machines are on.

Each machine's file says it is on those networks, as on any other. The
router runs `servers`:

```yaml
{{#include ../../../listings/networking/office-cable/gw.atomos.yaml}}
```

The file server is on it, and its vault carries the cable's key as the
router's does:

```yaml
{{#include ../../../listings/networking/office-cable/files.atomos.yaml}}
```

`atomos validate` refuses a cable it cannot wire, at its line: a machine
the project does not have, the same machine twice, a network one of its
ends is not on, a network another cable of the same machine carries, a
network that shares a socket with one of the cable's without being on the
cable, the cable's networks on two sockets of one machine, and one of them
on a bond, which is several wires. The sockets are a machine's `socket:`
lines, and its settings file's where a build is given one.

## The cable's key

The build that first needs the key makes it, once, and says so in its
summary: a connectivity association key of 256 bits and the name MKA
sends for it in the clear, both in the project's vault as
`macsec_gw-files`, and the name beside the project's keys as
`macsec-gw-files.ckn`. The vaults of the router and the
file server carry it; no other machine's does, so a machine taken away
knows the keys of its own cables alone. Nobody types the key in: `atomos
vault set` refuses the name.

`atomos key rotate macsec --of gw-files` makes the key anew, and says that
both machines are to be built again. Revoking one of them with `atomos
device revoke` says the key among what is to be made anew.

MKA, the key agreement that runs on the cable with this key, and the
networks laid on the device MACsec secures, are not built yet (roadmap
M5.123): until they are, the cable's networks cross it as before.

## Verify

Check the project. `atomos validate` reads each machine with the cable at
its end, and refuses, at its line, what it cannot wire:

```console
$ atomos validate
Validate ./gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
 ✓ [4/6] Check secret references against the vault [..] s
 ✓ [5/6] Gather the files and values the build reads [..] s
 ✓ [6/6] Derive build plan [..] s
...
Validate ./files.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
 ✓ [4/6] Check secret references against the vault [..] s
 ✓ [5/6] Gather the files and values the build reads [..] s
 ✓ [6/6] Derive build plan [..] s
...
```

## Related

- [Define networks and VLANs](define-networks-and-vlans.md)
- [Trust and keys](../../concepts/trust-and-keys.md)
- [Ethernet, MAC addresses and ARP](../../foundations/networking/ethernet-and-arp.md)
- `atomos key rotate` and `atomos device revoke`
