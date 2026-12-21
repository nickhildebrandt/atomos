# state-in-memory

**What the machine's services keep is in memory, and lost at every reboot.**
· Category: security · Acknowledgeable: Yes, with a reason —
[acknowledging a warning](README.md#acknowledging-a-warning) · Required:
yes, weighed by the risk analysis — the build stops until the machine has a
pool or the warning is acknowledged.

## What it says

The machine has no pool, so every place its services keep state in is in
the writable layer, in memory, and is gone at the next start ([decision
0094](../decisions/0094-one-state-model.md)). The build says so as a
decision too. A place is one only where its loss leaves somebody
unprotected; the warning names each the machine has, with what is lost:

- **Kea's leases**, where the machine hands addresses out: after a reboot
  Kea knows no lease it handed out, and may hand an address a client still
  holds to another. RFC 2131, section 4.2, asks a DHCP server to keep its
  leases in non-volatile storage for exactly this reason.
- **The threat feeds' zones and lists**, where the machine runs threat
  protection ([decision 0089](../decisions/0089-dns-threat-feeds.md),
  [decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)):
  after a reboot the resolver refuses nothing a feed lists, and the firewall
  drops nothing a list names, until the first fetch succeeds -- and nothing
  at all while a feed's server is unreachable or limits its rate, although a
  version was believed for days before.
- **BlueZ's bonds**, where the machine has Bluetooth: after a reboot every
  headset, keyboard and mouse is a stranger, and must be paired again -- in
  whatever place its person is, where anybody near may be the one that
  answers -- and a device that still holds the old keys is refused.

What a service makes again at its next start is no place, on any machine:
chrony's NTS cookies and drift among it, which cost a key agreement with
each server and a few measurements at every start. Kept, chrony's place
would be required by chrony's start, and a pool that did not import would
leave the machine without its clock. Said once, naming every place.

## Why it warns, and why it is required

The loss is silent. A router reboots after a power cut, and nothing says
that its clients may now be handed one another's addresses, or that the
threat protection its users rely on is off until the network comes back.

It is a security warning, and so it stops the build until it is fixed or
acknowledged (the owner's rule of 2026-12-16). The risk analysis weighs it
by the places it names: each is one whose loss leaves somebody unprotected,
and weighs two on its own, so the warning is required wherever it is
raised (`atomos_config::risk::state_in_memory`).

## What to do

Give the machine a pool: each place is then kept on the first one, in a
dataset of its own -- `<pool>/atomos-kea` at `/var/lib/kea`,
`<pool>/atomos-feeds` at `/var/lib/atomos-feeds` -- and outlives every
reboot, which a claim of its own holds (`state:outlived<path>`). Where the
machine is meant to begin every start afresh -- a test bench, a router
whose clients hold static addresses -- acknowledge the warning with why.
