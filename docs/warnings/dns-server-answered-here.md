# dns-server-answered-here

**A DNS server a route reaches is answered for by this machine.** ·
Category: configuration sense · Kind: [held until
acknowledged](README.md#four-kinds) · Impact: low · Acknowledged by the
route, by its networks -- `lan->dmz`.

## What it says

A route carries every port from a network whose names this machine
serves to another network, and a machine of the project speaks DNS there
-- a service of its own with `speaks: [dns]`, reachable from that network,
a domain controller's for example. It is said once for each such route.

## Why it warns

On every network whose names this machine serves, its firewall turns a
client's question to port 53 of any address but its own to its own
resolver, and drops DNS over TLS (roadmap M5.61,
[the firewall](../modules/firewall.md)): the client is answered in its
network's view -- its filtering, the project's names -- whatever resolver
it was told or chose. A question to the DNS server the route reaches is
one of them. The route says every port; the server is never asked from
that network, and its answers -- an Active Directory domain's records, a
name only it holds -- never reach the route's clients.

A route that names port 53 or 853 says it would carry DNS, and is refused
at its line. One of every port says nothing of DNS, and so is kept, and
said here.

## What to do

Where the route's clients are to ask that server, leave their network's
names out of this machine's: `without: [dns, ntp]` on the project's
network (the clock goes with the names, as it is asked by name). Its
clients then ask the resolver DHCP tells them -- the project's server that
speaks DNS there, where this machine hands out the addresses -- and the
bypass stays open on that network alone.

Where the route is for other traffic and the clients are meant to ask this
machine, acknowledge it with that reason.
