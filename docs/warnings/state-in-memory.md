# state-in-memory

**What the machine's services keep is in memory, and lost at every reboot.**
· Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding);
`validate` and `build` stop until the machine has a pool or the warning is
acknowledged.

## What it says

The machine has no pool, so every place its services keep state in is in
the writable layer, in memory, and is gone at the next start ([decision
0094](../decisions/0094-one-state-model.md)). The build says so as a
decision too. The warning is raised where a place's loss leaves somebody
unprotected, and names each place the machine has, with what is lost:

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
- **The keys of the scanners a person confirmed**, where the machine runs
  the scan service ([decision
  0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md))
  -- a desktop, once the Desktop root takes it, which it does not until the
  service's reach is held to the scanners a browse found (roadmap M22.130):
  after a reboot a scanner whose key changed since it was confirmed is no
  longer refused as changed, but shown as one nobody confirmed, and its
  person is asked to confirm every scanner again at every start -- and
  learns to confirm whatever key is shown.
- **The timers' records**, on every machine (roadmap M24.61): systemd keeps
  when each persistent calendar timer last fired in
  `/var/lib/systemd/timers`, and with no record a timer waits for its next
  moment -- a run missed while the machine was off or restarting is not made
  up. Its loss leaves nobody unprotected, only the machine's upkeep behind
  -- on a machine without a pool, the memory controllers' daily check -- so
  it is named here where another place raises the warning, and said as the
  build's decision on every machine without a pool, but it never raises the
  warning alone.

What a service makes again at its next start is no place, on any machine.
Nor is a place whose loss leaves nobody unprotected one this warning names:
**the last time the clock was known synchronised**, which the time service
keeps in `/var/lib/systemd/timesync` and raises the clock to as it starts
([`time`](../modules/time.md#the-clock-at-start)), is a place of the model
that nothing waits for (decision 0094, amended 2026-12-22). In memory, a
machine whose real-time clock lost the time starts at its image's date
rather than at the time it last knew, until a time server answers -- and
the time service sets the clock from servers that prove who they are
either way. Nor is **what the atomos Network Manager's scheduled renewal
learnt of each `PPPoE` line**, which it keeps in
`/var/lib/atomos-network-manager` (decision 0094, amended 2026-12-25): in
memory, the deadline is learnt again from two of the provider's cuts, and
the line is cut by its provider meanwhile as it would be without atomos.
The build says them among its decisions, and does not warn of them. Said
once, naming every place.

## Why it is held

The loss is silent. A router reboots after a power cut, and nothing says
that its clients may now be handed one another's addresses, or that the
threat protection its users rely on is off until the network comes back.

It is a security finding, and so it stops `validate` and `build` until it is
fixed or acknowledged (the owner's rule of 2026-12-16), wherever it is
raised: it is raised only for places a pool is declared for
(`state::Loss::Holding`), never for the timers' records alone.

## What an acknowledgement answers

The warning's facts -- what its [digest](README.md#acknowledging-a-finding)
is taken over -- are the places a pool is declared for that the machine
has, by name and nothing else: `in memory: Kea's leases` on a router that
hands addresses out and runs no threat protection. A place of upkeep --
the timers' records today, and any place of upkeep the model gains later --
is named in the warning's text but is none of its facts, so the model
gaining one leaves every acknowledgement standing. The machine gaining a
place a pool is declared for -- threat protection switched on where only
leases were acknowledged -- changes the facts, and the acknowledgement
answers them no more: `validate` names the digest to write for the new
facts.

## What to do

Give the machine a pool: each place is then kept on the first one, in a
dataset of its own -- `<pool>/atomos-kea` at `/var/lib/kea`,
`<pool>/atomos-feeds` at `/var/lib/atomos-feeds`, `<pool>/atomos-scand` at
`/var/lib/atomos-scand`, `<pool>/atomos-timers` at `/var/lib/systemd/timers`
-- and outlives every reboot, which a claim of its own holds
(`state:outlived<path>`). Where the machine is meant to begin every start
afresh -- a test bench, a router whose clients hold static addresses, a
desk whose person confirms a scanner again after a start -- acknowledge
the warning with why.
