---
type: how-to
area: networking
listing: networking/office-networks
---

# Define networks and VLANs

Declare each network once in the project, with its addresses and its VLAN,
say what each machine is on it -- the machine that runs it, a machine with
a static address, one that takes an address handed out -- and bind the
networks to a machine's sockets in its settings file. This page gives the
office of [Create a project and add
machines](../projects/create-a-project.md) a network for its printers and
its intranet server a static address.

## Before you begin

- A project, as [Create a project and add
  machines](../projects/create-a-project.md) makes one.
- For each network: the range of its addresses, the VLAN identifier the
  switches carry it under, and, where devices nobody names join it, the
  run of addresses its router hands out. [VLANs, tags and
  trunks](../../foundations/networking/vlans.md) and [Subnets, prefixes and
  CIDR](../../foundations/networking/subnets-and-cidr.md) explain these
  from the ground up.
- For each machine installed on hardware: the hardware address of each of
  its network cards, which its settings file names.

## Declare the networks in the project

Every network is declared once, in the project file, with what is the
network's own. Write the office's:

```yaml
{{#include ../../../listings/networking/office-networks/atomos.project.yaml}}
```

Each field of a network says one thing:

- `name` is the network's name in every file and on every machine: its
  interface's name, its name in the firewall's rules and its name below
  the project's domain, so it is short, 15 characters at most.
- `range` is its addresses, an IPv4 network with its prefix length. No two
  networks of the project share an address.
- `vlan` is the identifier the network is carried under, from 1 to 4094,
  which every machine on it and every switch agree on. It belongs to the
  network, not to a machine's wiring, and no two networks of one site
  share one.
- `dhcp` is the run of addresses the router hands out, inside the range,
  on a network the project runs. A network without it hands out no
  address: each device on it has an address set on it.
- `internet` says what the internet is to a network the project does not
  run: `none`, the default, where the internet is not behind it;
  `outbound`, a network behind somebody else's router that the internet
  does not reach into; `exposed`, a line on which the internet reaches in,
  such as a provider's.

## Say what each machine is on each network

A machine's file says which of the project's networks the machine is on,
and what it is there. The router runs the office's networks, each as their
`provider`: it addresses them -- at the range's first host unless its entry
writes another `address` -- hands out the `dhcp` run, and answers the
names of the machines on them. It is on `uplink` as one of its clients:

```yaml
{{#include ../../../listings/networking/office-networks/gw.atomos.yaml}}
```

The intranet server joins `staff` at a static address, which its entry
writes as `address`, and `admin` at the address atomos derives from its
name:

```yaml
{{#include ../../../listings/networking/office-networks/intranet.atomos.yaml}}
```

A static address on a network with a `range` is the address alone, its
prefix the range's. It is one host's across the project -- not another
machine's, not the router's -- and lies outside the run the router hands
out. A machine whose entry writes no `address` on a network a machine of
the project runs takes one derived from its name, which stays the same
from one build to the next, and the router answers its name with it. On a
network that nobody of the project runs, a machine that writes no address
asks for one by DHCP.

## Bind the networks to the sockets

Which socket of a machine carries which network is known only in front of
the hardware, so it is not in the machine's file but in its settings file,
which atomos Setup writes when it installs the machine. Where you know the
wiring before, write it yourself. The router's, `gw.settings.yaml`, with
`uplink` on one socket and the three networks of the office on the other:

```yaml
{{#include ../../../listings/networking/office-networks/gw.settings.yaml}}
```

A socket is named by its card's hardware address, or by the PCI slot the
card is in, as udev names it: `pci-0000:03:00.0`. A card named by its
address is listed under `adapters` with where it was found: `bus: pci`, or
`bus: usb` with the `vendor`, `product` and `serial` udev reads from it.
An address alone is any adapter's that says it -- a second one plugged in,
or the link the machine makes for the untagged network, which wears its
card's address -- and where it was found is what tells them apart. Exactly
one network on each socket arrives untagged, `tagged: false`; every other
network on it arrives `tagged: true` with its VLAN, on top of it. A socket
with one network takes that network's name. A socket that carries VLANs as
well is named after its untagged network, `staff_port` for `staff`, and
the untagged network is a link of its own on top of it, which no VLAN's
frame reaches. The switch port the socket is plugged into carries the
same: the untagged network as its native VLAN, the others tagged. `uplink`
has a socket of its own: were it the untagged network of the office's
socket, in place of `staff`, the provider's side of the line would be the
switch port's native VLAN, open to [double
tagging](../../foundations/networking/vlans.md#caveats).

## Verify

Check the settings file by itself. `atomos validate --settings` reads it,
refuses one that contradicts itself, and says what it binds:

```console
$ atomos validate --settings gw.settings.yaml
Check gw.settings.yaml · 1 step
 ✓ [1/1] Read settings and check them for contradictions [..] s
┌─ Settings usable ─[..]
│ File      gw.settings.yaml [..]
│ Checked   the settings file alone; name a configuration to check it against [..]
│ Hostname  gw [..]
│ Layout    none recorded, so no storage was installed against it [..]
├─ Adapters ─[..]
│ Adapter            Bus [..]
│ a4:bb:6d:00:1f:01  pci [..]
│ a4:bb:6d:00:1f:02  pci [..]
├─ Networks ─[..]
│ Network   Socket             How [..]
│ uplink    a4:bb:6d:00:1f:01  untagged, and the socket answers to this name [..]
│ staff     a4:bb:6d:00:1f:02  untagged beside VLANs, on the socket named staff_port [..]
│ admin     a4:bb:6d:00:1f:02  tagged, on top of staff_port [..]
│ printers  a4:bb:6d:00:1f:02  tagged, on top of staff_port [..]
├─ Pools ─[..]
│ no pool bound yet [..]
└─[..]
```

Then check the router's configuration as bound by it, as `atomos build
--settings` binds it:

```console
$ atomos validate gw --settings gw.settings.yaml
Validate ./gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
...
```

An address the configuration does not write is one of the decisions
`atomos validate` says, with where it comes from. The intranet server's
on `admin`:

```console
$ atomos validate intranet
...
│ address         192.168.11.4 on admin, from its  intranet writes no address on admin, which gw [..]
│                 name                             provides: one is derived from its name, among [..]
...
```

## Related

- [The network manager](../../concepts/the-network-manager.md), what runs
  the networks on a machine.
- [How atomos protects each
  network](../../concepts/how-atomos-protects-each-network.md)
- [Expose a service](../services/expose-a-service.md), to make a service
  reachable from a network.
- [VLANs, tags and trunks](../../foundations/networking/vlans.md)
- `atomos validate` and
  `atomos build`
