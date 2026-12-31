---
type: overview
area: networking
---

# Networking

A project declares each network once, with its addresses and its VLAN, and
each machine says which networks it is on and what it is there: the machine
that runs one, or one of its clients. These pages show how to declare and
wire networks, how to declare a cable between two machines and its key, and
how to bond, tunnel and multiply a machine's ways out.

| Page | What it shows |
| --- | --- |
| [Define networks and VLANs](define-networks-and-vlans.md) | how to declare networks and their VLANs, give a machine a static address, and bind the networks to its sockets |
| [Declare a cable and its MACsec key](declare-a-cable.md) | how to declare a cable between two machines, whose MACsec key the build makes and gives to those two alone |
| [Bond interfaces](bond-interfaces.md) | how to bond two interfaces, with LACP or for failover |
| [Connect sites and devices with WireGuard](connect-with-wireguard.md) | how to link two sites, and let a device in with a key the project generates |
| [Use several uplinks](use-several-uplinks.md) | how to give a machine more than one uplink, with priorities, failover and failback |
| [Keep a dynamic DNS name](keep-a-dynamic-dns-name.md) | how to keep the project's domain pointing at a machine whose public address changes |
