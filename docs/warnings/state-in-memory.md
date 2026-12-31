# state-in-memory

**What the machine keeps is in memory, and lost at every reboot.**
· Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding);
`validate` and `build` stop until the machine has a pool or the warning is
acknowledged.

## What it says

The machine has no pool, so every place its services keep state in is in
the writable layer, in memory, and is gone at the next start ([decision
0094](../decisions/0094-one-state-model.md)) -- and so is every home of
the people its desktop is for. The build says so as a decision too. The
warning is raised where a place's loss leaves somebody unprotected, or
where the machine has a desktop, and names each place the machine has and
each home, with what is lost:

- **Kea's leases**, where the machine hands addresses out: after a reboot
  Kea knows no lease it handed out, and may hand an address a client still
  holds to another. RFC 2131 has a DHCP server keep "a database of
  allocated addresses and leases in local permanent storage" (section 4,
  its opening) and commit each binding "to persistent storage" before it
  acknowledges it (section 3.1, step 4) for exactly this reason. How long
  the harm lasts follows from how atomos configures Kea, and is read from
  that configuration, not measured: Kea probes no address before it offers
  it (RFC 2131 has a server probe a reused address, section 2.2 and
  section 3.1, step 2; Kea does so only through a hook atomos does not
  load), so a client that asks may be handed a held address at once. Both
  may then use it until its holder next renews, at half its lease: up to six
  hours after the reboot, the lease being twelve hours. Renewing, the
  holder is refused the address, now another's, and asks for a new one.
  A client that probes an address before it uses it, as RFC 5227 has a
  host do, finds the holder, declines the address and asks again some ten
  seconds later; one that does not takes it, and the two clients'
  connections break wherever the network's devices follow whichever of
  them spoke last.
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
- **The home of each person the desktop is for** (`desktop.users`), named
  by their account -- `the home of ada`, at `/home/ada`: everything they
  save there, their files, their settings, their browser's profile, is
  lost at every start, and while the machine runs it shares the writable
  layer's half of the memory (`atomos.upper_size`) with everything else the
  machine writes. The person records lie in memory with the homes
  (`/var/lib/atomos-persons`), so every sign-in after a start is a
  person's first on the machine: a person of Identity signs in only while
  Identity is in reach (D-20261231-0841-3), and a local person's record is
  made anew at their next sign-in. A person's home lies on a pool
  (D-20261229-1348), and on a machine without one it has nowhere else to
  lie. A home is no place of the model: on a pool it lies in a dataset of
  the pool at the home or above it. An account that logs in to a
  machine without a desktop -- an administrator's on a router or a server
  -- begins anew at every start as well, which the build's persistence
  decision says of everything written, and is not named here.

What a service makes again at its next start is no place, on any machine.
Nor is a place whose loss leaves nobody unprotected one this warning names:
**the last time the clock was known synchronised**, which the time service
keeps in `/var/lib/systemd/timesync` and raises the clock to as it starts
([`time`](../modules/time.md#the-clock-at-start)), is a place of the model
that nothing waits for (decision 0094, amended 2026-12-22). In memory, a
machine whose real-time clock lost the time starts at its image's date
rather than at the time it last knew, until a time server answers -- and
the time service sets the clock from servers that prove who they are
either way. The build says it among its decisions, and does not warn of
it. Said once, naming every place.

## Why it is held

The loss is silent. A router reboots after a power cut, and nothing says
that its clients may now be handed one another's addresses, or that the
threat protection its users rely on is off until the network comes back.
A laptop is switched off at the end of the day, and nothing says that the
document its person saved is gone in the morning -- validate passed, and
only one row among the decisions said that nothing outlives a boot.

A desktop without a pool is warned of, never refused (D-20261231-0841-2,
the coordinator's ruling of 2026-12-31 by the owner's general rule Q-172: a
configuration without persistence that makes no sense is warned of, not
refused): its homes in memory hold the build until it is acknowledged.

It is a security finding, and so it stops `validate` and `build` until it is
fixed or acknowledged (the owner's rule of 2026-12-16), wherever it is
raised: it is raised only for places a pool is declared for
(`state::Loss::Holding`) and for a desktop's homes, never for the timers'
records alone.

## What an acknowledgement answers

The warning's facts -- what its [digest](README.md#acknowledging-a-finding)
is taken over -- are the places a pool is declared for that the machine
has, and the homes, by name and nothing else: `in memory: Kea's leases` on
a router that hands addresses out and runs no threat protection, `in
memory: the home of ada` on ada's laptop. A place of upkeep --
the timers' records today, and any place of upkeep the model gains later --
is named in the warning's text but is none of its facts, so the model
gaining one leaves every acknowledgement standing. The machine gaining a
place a pool is declared for -- threat protection switched on where only
leases were acknowledged -- changes the facts, and the acknowledgement
answers them no more: `validate` names the digest to write for the new
facts. So does a person added to the desktop: each home is acknowledged
by name.

## What to do

Give the machine a pool: each place is then kept on the first one, in a
dataset of its own -- `<pool>/atomos-kea` at `/var/lib/kea`,
`<pool>/atomos-feeds` at `/var/lib/atomos-feeds`, `<pool>/atomos-scand` at
`/var/lib/atomos-scand`, `<pool>/atomos-timers` at `/var/lib/systemd/timers`
-- and outlives every reboot, which a claim of its own holds
(`state:outlived<path>`): of Kea's, that every lease still to run before
the reboot is there after it, the same address held by the same card,
read from Kea's files as Kea reads them back. A person's home lies in a
dataset of the pool at the home or above it -- one at `/home` holds every
home ([`pools`](../schema/README.md)). Where the machine is meant to begin
every start afresh -- a test bench whose clients go with it, a router
whose clients hold static addresses, a desk whose person confirms a
scanner again after a start, a classroom's or a lending laptop that
starts clean for its next person -- acknowledge the warning with why.
