# DynDNS — how it is built

What the owner decided — a service of its own, `atomos-dyndns`, which makes
outbound requests and answers nothing, and reaches the vault for its own
secret and no other (Q-019); written in Rust because a client of somebody
else's would be an external command at run time (master prompt §13); two
protocols, dyndns2 and RFC 2136 signed with TSIG, each held to a test server
in the harness, a block of its own, and the instance's `domain` as the name it
keeps (Q-135); where the address comes from — the public network's own, or,
behind somebody else's NAT, a service asked every so often — and that the last
known address is kept and the failure said loudly when that service cannot be
reached (§13) — and how it is built, step by step.

## The order it is built in

1. **The block and its check.** `dyndns:` as Q-135 writes it: `protocol`,
   `server`, the credentials each protocol takes — `username` and a `vault:`
   `password` for dyndns2, `key_name` and a `vault:` `key` for RFC 2136 —
   `address_from` and `every`. *Built.*
2. **The program**, `atomos-dyndns`, shipped as `atomos-keyring` is: the
   address, from the public network's interface as the kernel announces each
   change, or from `address_from` every `every`; an update when it differs from
   the last one made; dyndns2 over HTTPS as its provider documents it — the
   return codes that say stop, and the ones that say wait; RFC 2136 as a DNS
   UPDATE signed with TSIG (HMAC-SHA256), over DNS over TLS (RFC 7858; over TCP
   until the amendment of 2026-12-23 to decision 0038), to the server the block
   names, the zone found as `nsupdate` finds it. The last address it knows is
   kept, and what it could not do is said, never guessed past. *Built*
   ([decision 0038](../decisions/0038-the-dyndns-program.md)).
3. **The module**: the program's unit, confined as every unit is, with the
   secret a credential the keyring gives it (decision 0033); the system's
   certificate store, which every server it asks over TLS is checked
   against; its settings, written
   by the build. *Built* ([the module](../modules/dyndns.md)), with the claims
   a machine answers from inside: what the program says it read, the secret
   given, the service confined.
4. **The claims**: the service running and confined; and, asked by the prober
   standing for the world, the record updated with the machine's public
   address — the prober running the dyndns2 and the RFC 2136 servers there, as
   it runs the world's resolvers. *Built* (`dyndns:kept`,
   [the world's provider of the domain](../boot/testd.md#the-worlds-provider-of-the-domain)):
   the daemon holding dyndns2's TLS itself (socat until 2026-12-28), the daemon the zone's
   primary server, each held to BIND's tools and the program's own clients;
   a test image trusting the world's authority for it alone (Q-169), and the
   prober handed the secret from the test's copy of the vault (Q-170).

## Not here

The address of a machine that is not the router and has no `address_from` is
a private one: the service says so on every check — loudly — and updates
nothing with it.
