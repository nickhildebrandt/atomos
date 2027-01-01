# 0465 -- A ceiling per address is sized for an address many share

**Date:** 2027-01-01 · **Status:** proposed 2027-01-01 by the
sharedaddress block (open-reds 96957b3ea8), for the coordinator's review;
the coordinator agreed its shape on 2027-01-01 (one guard on the loopback
and one set per port, a refusal before the SYN proxy answers, the set of
the refused kept short, a connection already made never touched); laid
by foldtrainr2 on line.base 21d504b5d7b beside provensenders, SSH's
raised ceiling and the receiver's waiting with `sshd`'s bound per address
for question sshd-1 (the coordinator's ruling of 2027-01-01 on
archreview-r187 R187-2) ·
**Amends:** [0086](0086-xdp-and-the-dhcp-limit.md) (its point on SYN
floods: what the SYN proxy hands on is counted once a port, and an address
past its ceiling refused at its SYN) and
[0309](0309-the-ruleset-proved-from-its-text.md) (a set a rule writes on an
arriving packet's way asked, not refused, holding from a write on what it
wrote) · **Joins:** the block provensenders (720296868b8, 0309's amendment
of 2026-12-29 and 2026-12-30, attack-r9-1): laid on it 2027-01-01 ·
**Paragraphs:** §12 ·
**Cites:** [Q-036](../QUESTIONS.md#settled),
[Q-156](../QUESTIONS.md#settled),
[0128](0128-a-router-pair-shares-its-leases-through-kea.md)

## Context

Every service a machine opens is limited per client, high, and on without
anybody switching it on (§12, Q-036). SSH's ceiling, thirty new
connections a minute and five at once from one address, came with the
limits themselves (roadmap M4.115); no record decided its numbers, which
were a person's: "a person's few terminals untouched". The pushed
versions' receiver took the same, the keys of the clock thirty a minute
and ten at once.

**An address is not a person.** An office goes out by one address, a
mobile carrier puts thousands of subscribers behind one of its own, a
school's pupils share one, and every test's logins reach their machine
from QEMU's one, 10.0.2.2. Twenty people starting their sessions at the
same moment, after a power cut or at nine in the morning, are twenty new
connections from one address at once.

Where the internet reaches a port, nftables' SYN proxy answers its SYNs
above a threshold (0086), and the ceiling is counted again where the
handshake the proxy checked reaches the service, over the loopback, so
that a flood of forged SYNs spends nobody's allowance. Three faults were
found there.

1. **Each handshake paid on every way.** The guard on the loopback was
   one rule for each way the port was opened on (`fibre`, `lte`), each
   updating its own way's set. On the loopback no rule can tell the way
   -- the interface is the loopback's, and two ways' addresses may be one
   -- so every handshake met every rule and drew a token in each set. In
   the protection matrix's records (keepers of 7b51f0c9407), fibre's round
   of ten connections and the speaking client spent lte's allowance, and
   lte's speaking client was then held with lte's own tokens unspent. On
   one way the checked handshake pays once (archreview-r173, strand F2:
   118 SYNs on the loopback, 50 passed at a burst of 50).
2. **Past the ceiling, silence.** The proxy completes the client's
   handshake itself; the guard's drop of the SYN it then sends the server
   leaves a client that believes itself connected and hears nothing --
   for good, where the server speaks first, as SSH's does. Of 120 clients
   of one address over the ceiling, 68 got a handshake and then silence
   (strand F2, M4).
3. **One person's numbers for many.** Twenty honest clients behind one
   address meet five at once.

## Decision

1. **One guard a port.** Each port the SYN proxy answers has one guard on
   the loopback, counting in sets of its own (`proven.tcp<port>`), whatever
   way a handshake came by: one opening, one token. Where two kinds of
   opening share a port on two ways, the greater of their rates and the
   greater of their bursts, each on its own, so that neither kind's
   clients are held below their own ceiling in either part. The guard sets
   the mark of a connection counted (`0x40000000`, provensenders'), so that
   the count on the wire, at the connection's first packet past its
   handshake, passes a proxied connection by: one handshake, one token,
   on the wire or on the loopback.

   **Provensenders' guard on the loopback is taken out as superfluous.**
   It was the rule of fault 1: one for each way the port is opened on,
   `iif lo tcp dport <port> ... ct mark set ct mark | 0x40000000 update
   @<way's set> { ip saddr limit rate over <rate> } drop`, meeting the
   same SYN the proxy sends the server as this decision's guard does.
   Kept beside it, every proxied handshake would draw a token in each, and
   past either ceiling meet the silent drop of fault 2. This guard does
   all that rule did -- a sender's ceiling spent only by a handshake the
   proxy checked, and the connection marked counted so that the wire's
   count passes it by -- once a port, and answers past the ceiling; so
   that rule goes and this guard stays. Held: a port's loopback has this
   guard's two rules and no other (atomos-modules'
   `a_public_port_counts_only_the_senders_that_answered_the_cookie`); the
   guard laid twice, as the rule for a second way laid it, passes an
   address's ceiling within twenty handshakes and refuses what it begins
   after, red in atomos-testd's namespace oracle (`tests/forged.rs`, its
   breaker `doubled`). What provensenders
   keeps whole: the count on the wire at a connection's first packet past
   its handshake, refused with a reset past the ceiling, for every
   connection the proxy does not hand on; the guard of the handshakes one
   address begins; and the refused bit's drop. None of this decision's is
   made superfluous by those: a proxied handshake's last packet is the
   proxy's, so the wire's count would meet a proxied connection only once
   the server had taken it, and the guard of the handshakes begun counts
   the SYNs the tracker sees, below the proxy's threshold alone.
2. **A refusal the client sees, never silence.** Past the ceiling the
   handshake is still handed on, and the sender's address goes into the
   port's set of the refused (`refused.tcp<port>`) for as long as the
   ceiling takes to give its burst back, in whole seconds and at least one:
   one second for an operator's service (300 a second, 50 at once), four
   for the clock's key exchange (600 a minute, 32 at once), ten for the
   receiver of pushed versions (a person's thirty a minute, five at once).
   On every network
   the port is proxied on, before the proxy answers, a SYN from a refused
   address -- tracked, or kept from the tracker above the threshold -- is
   answered with a TCP reset, which its client sees at once. Nothing else
   is matched: a connection already made is never touched.
3. **Nothing remembered on an administrators' way in** (the
   coordinator's ruling of 2027-01-01, on A-8 (a) as 0092's amendment of
   2026-12-23 and 0309 write it: "no set the machine fills itself may cut
   the administrators' way in"). A port that is one on any network the
   proxy answers it on -- SSH, a WireGuard access into a network SSH is
   reached from -- has neither the refused set nor the rule on the wire:
   its guard is the one meter, `... update @proven.tcp<port> { ip saddr
   limit rate over <rate> } counter drop`, and a handshake past it is
   dropped alone, the next asked of the ceiling anew. The proof keeps it
   so: the refused set laid on the administrators' way in is red by V2
   (atomos-modules' `a_refusal_remembered_on_the_administrators_way_in_is_refused`).
4. **A drop only past a flood's share.** The handshakes one address has in
   flight past the ceiling, those completed before its address was
   refused, are handed on up to 256 at once (or the port's own burst where
   more), as many as a hub's peers behind one translated address
   (WireGuard's 256). Only past that -- a flood of real handshakes from one
   address, no crowd of people -- is one dropped, silently.
5. **Numbers of its own for an address many share, where its server
   bounds one address's share.** The clock's key exchange: 600 new
   connections a minute and 32 at once, its own numbers, counted as
   provensenders counts a connection -- once its handshake completed, at
   its first packet past it, and past the ceiling refused with a reset.
   What one address may take of the server is the server's own bound:
   `atomos-time` runs at most four exchanges of one address at once
   (`serve::PER_PEER`), of 32 in all, and closes one more at once. Twenty
   machines behind one address each agreeing their clock's keys in one
   instant are all let through by the firewall, where a person's numbers
   let ten (atomos-modules'
   `the_machines_behind_one_address_all_agree_their_clock_s_keys_at_once`,
   its breaker the key exchange's thirty a minute and ten at once). SSH
   and the receiver of pushed versions keep a person's thirty a minute and
   five at once (point 6); the backup's endpoint keeps them too: it admits
   one machine's address alone. The failover of a router pair keeps its
   own (0128).
6. **SSH's ceiling for an address many share waits with `sshd`'s bound per
   address.** At 600 a minute and 32 at once, nothing of the ruleset's
   would bound what one address holds of `sshd`'s unauthenticated places:
   32 and ten a second over `LoginGraceTime`'s twenty seconds, past
   `MaxStartups`' sixty. The bound is `sshd`'s own, `PerSourceMaxStartups
   10`, and past it `sshd` refuses with a line in the clear -- which is
   asked of the owner (question sshd-1), not set. So the raise and the
   bound wait together, as one block of their own, with the crowd of eight
   at SSH's port that `sshd`'s ten unauthenticated places would size (the
   coordinator's ruling of 2027-01-01 on archreview-r187 R187-2). The
   receiver of pushed versions waits with it: no bound of its server's per
   address is named here. `sshd`'s own bounds -- `MaxStartups 10:30:60`,
   `LoginGraceTime 20` and the default `PerSourcePenalties` -- stay.
7. **The proof reads it** (0309): a set a rule writes on an arriving
   packet's way is asked as one filled at run time -- it may hold any
   address -- and from a write on, on the packet's own way, holds what the
   write put into it; `reject with tcp reset` is provensenders' own fate,
   "refused with a reset" (0309's amendment of 2026-12-29), read once for
   both. Held against the interpreter of the kernel's semantics by
   atomos-ruleset's exhaustive evaluation test, the family of rules grown
   by a write of the looked-up set and a reset of an address it holds.
8. **Counted at every step.** Each rule of the guard has its counter --
   taken in, past the ceiling, dropped -- and the refusal on the wire its
   own, which the machine's ruleset says where `atomos test` asks for it,
   once a claim asked across the machine failed; and beside every flood's
   claim, held or failed, what the kernel counted of the handshakes it was
   sent. The ruleset is not asked after a flood that held: the sets of a
   guard below the proxy's threshold then hold thousands of the flood's
   forged sources, whose lines the machine's console takes longer to say
   than `atomos test` waits (measured: past 30 s, the next question
   unanswered).

## Alternatives

- **The limit before the proxy**, counting SYNs on the wire: a forged SYN
  carries any source, so a flood forging a victim's address would spend
  the victim's allowance -- the reason the guard stands behind the proxy.
- **No second limit**, `sshd`'s `MaxStartups`, `PerSourceMaxStartups` and
  `PerSourcePenalties` the one that counts: Q-036 asks a limit of every
  service, in the ruleset, never off, and the connection table needs a
  bound per address that a server cannot give for the other proxied ports
  (an operator's service, the receiver). What it does best, the bound of
  SSH's unauthenticated places per address, waits for the owner (point 6).
- **A ceiling that grows with proved openings**: proving a handshake costs
  a real address nothing, so it grows for one attacker's address as fast
  as for an office's.
- **A reset in place of the drop on the loopback**: it answers the SYN the
  proxy sent the server, whose sequence the client never saw, and the
  client's window refuses it: as silent as the drop (the filtering
  oracle's breaker, measured below).
- **Telling the ways apart on the loopback by destination address**: two
  ways may answer at one address (the test world's 198.18.0.10 for both),
  and the machine's own addresses are known to the ruleset only where a
  set learns them.
- **A bound on the connections one address holds**, nftables' own example
  of a per-address bound (below): twenty people behind one address hold
  their twenty sessions for hours, so a count high enough for them bounds
  no flood of real handshakes, which is what this ceiling counts -- how
  fast one address begins them.

What the manuals and others' work say, as read for this record:

- **nftables' manual**, nft(8) of nftables 1.1.3 (Debian 13): the
  `synproxy` statement completes the TCP handshake in netfilter "to protect
  either local or backend system" and needs connection tracking, its
  example making SYNs untracked and `nf_conntrack_tcp_loose` 0 so that
  out-of-flow packets are invalid -- the shape 0086 derives; `reject with
  tcp reset` sends an error packet back and is "otherwise ... equivalent to
  drop", valid only in chains of the prerouting, input, forward and output
  hooks -- the reading of point 7; `limit rate [over]` is a token bucket
  whose burst is the bucket's size, `over` matching above the rate -- the
  guard's meter; and its example of a per-address bound is `add @ssh_flood
  { ip saddr ct count over 2 } reject`, connections held at once, refused
  with an answer -- the alternative above.
- **OpenSSH's manual**, sshd_config(5) of OpenSSH 10.0p2 (Debian 13):
  `MaxStartups` bounds unauthenticated connections, further ones "dropped
  until authentication succeeds or the LoginGraceTime expires", with random
  early refusal from start to full (`10:30:60`); `PerSourceMaxStartups`
  applies "in addition to MaxStartups, whichever is lower", default none,
  each address counted alone (`PerSourceNetBlockSize 32:128`) -- point 6;
  `PerSourcePenalties`, on by default, refuses a source address and its
  net block for a period once fifteen seconds of penalties have accrued
  (`authfail` 5 s, `noauth` 1 s, `grace-exceeded` 10 s, at most ten
  minutes), connections in progress untouched -- the server's own bounds
  are an address's, as this record's are, which is why "no second limit"
  does not spare an address many share (the trade below).
- **Cloudflare**, "How to drop 10 million packets per second", as the
  coordination's research `gateway-security.md` reports it (its source 4;
  the page itself not read: the block's fetch of it was refused,
  2027-01-01):
  about 1.7 Mpps dropped in the `raw` stage, far more than after the
  connection tracker -- the reason a flood's SYNs are kept from the
  tracker above the threshold and counted only once the proxy has proved
  a handshake. Brouer's measurement in the same note (its source 1): 173
  kpps of SYNs with a listening socket and the tracker, 2.87 Mpps through
  the SYN proxy, no tracker entry existing before the handshake.
- **Google's work on SYN cookies and SYN proxies**: not read. The one
  search for a paper by Google's authors on SYN cookies or a SYN proxy in
  XDP was refused to the block (2027-01-01), and no note of the
  coordination's research holds one; left open (roadmap M5.297).

## Trades (§12)

- **Behind one address, one person can get the others refused for a
  second or a few**, on a port open to the world: whoever completes more
  handshakes than the port's burst at once, or more than its rate, from an
  address others share, gets that address's next SYNs refused until the
  burst is back. Each refused client is told at once and may try again; a
  session already made is not touched. Without a ceiling per address
  there would be no such refusal, and §12 has one.
- **On the administrators' way in, one person can hold the others'
  handshakes, silently.** Nothing is remembered there, so whoever keeps
  an address others share past SSH's ceiling has each handshake past it
  dropped -- the administrator's own among them, behind the same address
  -- and that client learns it only when it sends again, when the meter
  may have a token back. The trade A-8 (a) makes: no set the machine
  fills itself, and so no refusal remembered, on that way. Measured
  (below): 8 of 11 of the administrator's tries greeted under such a
  flood, where the refused set would have refused all 13.
- **Until question sshd-1 is answered, twenty people logging in in the
  same instant from one address meet a person's ceiling**: five at once
  and one more every two seconds. Below the proxy's threshold each past
  it is refused with a reset once its handshake completed, and its client
  sees it; on the administrators' way in above the threshold it is
  dropped alone and sent again by its client. The clock's key exchange is
  sized for them already (point 5).
- **`sshd`'s penalties are an address's.** A person behind a shared
  address whose client fails to authenticate gets that address refused by
  `sshd` for seconds once fifteen seconds of penalties have accrued
  (OpenSSH's defaults). Left as OpenSSH sets them; an open product
  question (the block's report).
- **Below the proxy's threshold the device's guard drops a SYN silently**,
  as before: a SYN dropped there is sent again by its client after a
  second, as any lost SYN is; no handshake was completed, so nobody is
  left believing they are connected. No honest address meets it.
- **The connection table:** at the clock's key exchange's ten new
  connections a second for the two
  minutes a closed connection is kept, one address may leave about 1,200
  entries -- a hundredth of the least table of 131,072 and far inside the
  sixteenth a client may hold (Q-156).

## Measured

On an Azure build machine (AMD EPYC 9V45, 64 cores, a load of 35 to 46
beside the measurement, one core pinned; nftables 1.1.3, Linux 6.12), in a
user namespace: the public server's ruleset of 1e482aeb1c7 (old), of this
decision as a port open to the world (world) and as an administrators' way
in (admin), each with every SYN proxied, against the kernel's SYN cookies
with no ruleset and a ruleset of one drop (floor).

- **The price of a hostile SYN**, 200,000 forged SYNs a round, eight
  rounds, the order turned each round, in microseconds of the sender's
  wall time per SYN, median (least to most): floor 3.80 (3.60--4.65),
  cookies 6.35 (6.15--6.80), old 9.25 (7.95--10.10), world 9.68
  (8.20--11.50), admin 8.18 (7.90--10.00), and a SYN of a refused address
  answered with a reset 8.80 (8.55--11.05). Round by round, world less
  old spreads from -1.5 to +2.5 and admin less old from -1.9 to +0.55:
  the one lookup of the refused set on the wire is below what eight
  rounds tell apart on a loaded machine. Eight rounds on a loaded host
  show no difference in price between the old guard, the world's form, the
  administrators' form and a refusal; they do not show that there is none.
- **The administrator behind the flooder's own address**: the flooder
  begins real connections from it as fast as one thread can for 30 s, the
  administrator tries a new one every 2 s and waits 3 s for the server's
  first line. At SSH's ceiling as an administrators' way in, 8 of 11 tries
  greeted (10 to 20 ms), 3 silent -- the flooder's handshakes on the
  loopback 1,998, 1,667 of them dropped; at 300 a second, 7 of 11. The
  worst case measured: at 300 a second the first four tries, 12 s of
  waiting (each silent try waits its 3 s), were all silent before the fifth was greeted. As a port open to the world instead, at SSH's
  ceiling all 13 tries refused at once: the flooder keeps the address in
  the refused set, four seconds at a time (8 entries over 30 s, 45,504 of
  its SYNs reset on the wire) -- the case of point 3.
- **Below the proxy's threshold**, a flooder of 50 connections a second
  from the same address meets the device's guard, not this one: at SSH's
  ceiling, 4 of 10 of the administrator's tries greeted within 3 s in one
  run and 13 of 13 in the other, a SYN dropped there sent again after a
  second (one greeted at 1,004 ms).
- **A reset on the loopback in place of the drop** leaves the client as
  silent as the drop: the filtering oracle's breaker, red in three rounds
  of three, as the old drop is; the guard of this decision greeted or
  refused every client of the crowd, none silent.
- **What passes the SYN proxy and meets `ct state invalid drop`**
  (archreview-r173's sixteen): traced after a flood of real handshakes
  from one address, each is a client's FIN|ACK, sent again three times in
  the trace's 8 s, from a port of that flood: a client closing a
  connection the tracker holds in no state a FIN may follow -- one whose
  handshake the proxy completed and whose SYN to the server was dropped
  on the loopback is held so -- and, without loose tracking, invalid.
  Nothing is lost by the drop: the client has closed. A traced connection
  without a flood before it meets no such packet.

- **Ten of ten, in QEMU**, on the block's own base, with SSH at 600 a
  minute and 32 at once and its crowd of eight (atomos-cli's
  `a_router_goes_out_by_its_next_way_when_the_first_fails_and_by_the_first_again`,
  the fixture `uplinks`, 2027-01-01, Azure build machines atomos-build2, -5,
  -8, -11 and -19, two or three runs at once): each run asks the four
  flood claims -- fibre and lte, tcp/22 with a crowd of eight and tcp/8080
  with twenty -- in the steady pass, with the fibre gone and with it back,
  twelve a run. A first series of nine runs: eight held every claim; run 8
  held every flood claim, twelve of twelve (9 of 9 and 21 of 21 handed on
  within 100 ms, the slowest after 0.34 to 3.87 ms), and failed
  `services:steady/answers`: `exhaustion:fork_bomb` held the workload's
  tasks while a flood reached tcp/8080, socat's fork for a connection was
  refused (`E fork(): Resource temporarily unavailable`), socat ended and
  its manager started it again. The fixture's socat was given `forever`,
  under which it listens again where a fork is refused (on a build
  machine, every fork refused: without it socat ended at the first
  connection, with it it stayed and answered three of three; `unit-steady`'s
  breaker, its runs ended after three seconds, still started it again
  three times in twelve seconds). The second series, ten runs on the
  mended fixture: ten of ten held every claim, 120 flood claims of 120. A
  run took 528 to 683 s of the test's own time.
- **A person's own service under the same load**: a program that ends
  where its fork is refused goes down while an attacker above the base
  holds the workload's tasks, and its manager starts it again -- the
  workload's bound at work (0152), no fault of the SYN proxy; the fixture's
  socat was the case.

## Consequences

- The protection matrix's flood (`synproxied`, docs/boot/testd.md): twenty
  connections from one shared address at once and one after them, each
  handed on within 100 ms -- half of Linux's least retransmission timeout
  -- and the speaking client from the prober's own address, the flood's
  sender's. At a port whose ceiling is still a person's -- SSH's, the
  receiver's -- the claim carries a crowd of one, so that two ways'
  claims, each with the one after it, stay within the port's five; the
  crowd of eight, which `sshd`'s ten unauthenticated places would size,
  waits with point 6. The twenty are asked of a
  port of another server behind the same proxy: the fixture `uplinks`
  declares a service of the operator's on both ways out for it (tcp/8080,
  socat, which answers nothing and listens again where its fork is
  refused). Twenty at the clock's key exchange's ceiling, 600 a minute
  and 32 at once, are held in the namespace oracle (atomos-testd's
  `tests/forged.rs`, `a_forged_handshake_is_answered_as_the_machine_s_guards_say`),
  whose breakers are the guard doubled, as it was for two ways, and the
  old ceiling.
- The filtering oracle's crowd (atomos-modules' `tests/filtering.rs`): 120
  clients of one address over the ceiling, each greeted or refused, none
  left silent; its breakers the old drop and a reset in its place.
- The clock's key exchange from an address many share: twenty at once,
  all served, in the limits oracle (atomos-modules' `tests/limits.rs`),
  counted on the wire at each connection's first packet past its
  handshake -- the router's private network, where no proxy answers.
  The server then runs four of one address's exchanges at once and closes
  one more at once, whose client asks again; and the clock's own
  questions after it (`openings::CLOCK`, sixty a minute and eight at once
  from one address) are not raised here.
