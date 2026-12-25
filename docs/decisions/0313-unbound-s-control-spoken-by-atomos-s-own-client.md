# 0313 -- Unbound's control spoken by atomos's own client: `atomos-unbound-control`

**Date:** 2026-12-23 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed 2026-12-23 by the
controlclients block (the dependency audit's item 4), for the coordinator's
review · **Paragraphs:** §3 (no external command), §5, §5d rules 17 and
28, §7, §12b

## Context

The threat feeds' loader (`atomos-feeds-load.service`, decision 0089) told
Unbound to read each feed's zone again by starting Debian's
`unbound-control auth_zone_reload <zone>`, one program a zone, an
`ExecStartPre=` line each. `unbound-control` reads Unbound's whole
configuration to find its socket, and lists the machine's addresses
(`getifaddrs`, over netlink) to resolve `control-interface:`: the loader
had to be given `AF_NETLINK` for it (the stage-3 fix of 2026-12-14), and a
foreign program ran in it for each zone of each change. More programs of
atomos's are to tell Unbound: the Network Manager's ways out (a VPN's split
DNS, roadmap M21.10) and its PPPoE renewal (`flush_infra`, M21.33), and the
lease names once they are Rust (M21.21). CONTRIBUTING §3 lets no new one
start a program for it.

Unbound's remote control on a local socket is a small protocol
(`daemon/remote.c`, `handle_req`, and `smallapp/unbound-control.c`,
`go_cmd`, read at Unbound 1.26.3, the version Debian 13's security archive
pins): one connection carries one command; the client writes the six bytes
`UBCT1 ` and the command on one line of at most 1,023 bytes; Unbound runs
it, writes its answer as lines and closes the connection. Over a path no
TLS is spoken. Its own client takes an answer whose first line begins
with `error` for a refusal.

## Decision

`atomos-unbound-control`, a crate depending on `atomos-dns` alone, is the
one client of Unbound's remote control in atomos:

- **One protocol, one client.** `tell(socket, command, within)` connects
  to the socket, writes the request whole, and reads the answer
  until Unbound closes the connection. `atomos_unbound_control::SOCKET`
  (`/run/unbound/control`) is the one place the socket is named: the
  resolver's configuration writes it from there.
- **A command is a type.** The commands atomos gives are the variants of
  `command::Command` -- `auth_zone_reload`, and `local_datas` and
  `local_datas_remove` with their records (A and PTR, `command::Record`)
  -- each written as the one line Unbound reads as that command, then for
  records a line each and a line of the byte 0x04, as Unbound's own client
  sends them. A name's every byte that is no ASCII letter, digit, `-` or
  `_` is written as `\DDD`, which Unbound's readers read back as that
  byte: no name can end its argument, a record's field or the line early,
  or add a command or a record. No line is longer than Unbound reads, by
  construction: a name is at most 255 bytes on the wire, which is 1,003
  characters escaped; `auth_zone_reload` with it is 1,020 of the 1,023
  bytes Unbound reads of a command, and the longest record, a pointer from
  such a name to another, 2,027 of the 2,047 it reads of one.
- **Records are done only where Unbound took every one.** Unbound answers
  `local_datas` with a line for each record it refused and then `added <n>
  datas`, whose first line begins with `error` only where the first record
  was refused; its own client calls the rest done. `command::judged` calls
  such a command done only where the answer is `added <n> datas` (or
  `removed <n> datas`) for all it was given, and refused with the whole
  answer otherwise.
- **The answer read within bounds.** At most 64 KiB, within a time the
  caller gives for the exchange once connected (the connect itself
  unbounded, see Threats); read by `reply::read` (fuzzed) as
  done (`ok` alone), said, or refused (a first line beginning with
  `error`), and refused as no answer where it is empty, cut within a line,
  too long, or holds a byte that is no text.
- **The feeds' loader** is `atomos-feeds reload <zone>...`, after `take
  changed`: each zone told apart, in the unit's order with the versions'
  zone last, each within 60 s; a zone Unbound does not read is said at
  `error` and the rest are read all the same; the run fails where one was
  not read. Its unit no longer has `AF_NETLINK`: `AF_UNIX` alone.

## Threats

What the client is trusted with, each threat with what answers it and the
test that holds it (STRIDE):

| Threat | Answer | Held by |
| --- | --- | --- |
| Tampering: a name a feed or a lease gives -- a space, a line's end, a 0x04 -- makes a second argument, record or command, and with it an answer Unbound was never asked for | Every byte of a name that is no ASCII letter, digit, `-` or `_` written as `\DDD`, the command and its records written by one writer from a type | the unit and property tests of `command` (REQ-UNBOUND-1); the oracle's name of a space, a `;`, a dot within a label, a line's end and a byte past ASCII, answered by Unbound as the very name |
| Tampering: a line longer than Unbound reads is cut, its rest read as the next line | No line can be longer, by construction (1,020 of 1,023 bytes, 2,027 of 2,047) | `the_longest_names_every_byte_escaped_are_lines_unbound_reads_whole`; property `any_name_s_line_is_within_what_unbound_reads` |
| Spoofing: another program listens where Unbound's socket is | The socket is in `/run/unbound`, which root and Unbound's group alone write; the client is only run by units of root's or of that group | the module's hardening tests; the loader's unit (`the_fetcher_has_the_internet_and_the_loader_the_resolver_s_socket_alone`) |
| Denial of service: an answer without end, or one that never comes, holds the caller | At most 64 KiB read; once connected, each read and write bounded by what is left of the time the caller gives, a stop and continue of the caller not mistaken for the end. The connect itself is not bounded: it waits while Unbound's queue of connections is full (a hung Unbound with callers still connecting), which the standard library's local socket cannot bound; bounding it would take a socket other than the standard library's, which the crate's one dependency rules out; the loader's unit then stays starting until Unbound answers or is restarted | `tests/exchange.rs`, `tests/interrupted.rs` (REQ-UNBOUND-3) |
| Repudiation, information disclosure: a refusal not seen | Every answer that is not `ok` -- and every count of records short of all -- reported as said or refused, whole, to the caller's journal | `records_are_done_only_where_unbound_took_every_one`; the feeds' `a_zone_the_resolver_does_not_read_fails_the_run_and_the_rest_are_read` |
| Elevation of privilege | None: the client opens a socket, writes and reads; it runs nothing and adds no right to its caller's | -- |

## Alternatives

- **Keep `unbound-control`.** A program a zone, netlink for a lookup the
  loader does not need, and no way for the Network Manager's engines to
  tell Unbound without starting one (§3).
- **The client inside `atomos-feeds`.** The Network Manager would then
  depend on the feeds' fetcher, or write a second client: a crate both
  reach, named for what it holds (§5d rule 28).
- **Unbound's control over TCP with TLS.** Certificates to make, keep and
  rotate for a socket only the machine reaches, which Unbound's own
  documentation advises a local path for.
- **A command line text the caller writes.** Nothing would stop a name
  with a space or a line's end from becoming two arguments or a second
  line; a type with one writer makes that impossible.

## Consequences

- No program of Unbound's runs on a machine for the threat feeds; the
  lease names (`/usr/lib/atomos/lease-names`, a shell program, decision
  0076) still start `unbound-control local_datas` and `local_datas_remove`
  until the block that rebuilds them in Rust (04-leasenames, roadmap
  M21.21) tells Unbound through this client's record commands, built and
  held to Unbound here, and takes `unbound-control` out of the image. No
  shell glue is built in between: a program of atomos's that only stood
  in for `unbound-control` in a shell script would be a second way to the
  same thing.
- **A departure, ending no later than 2027-01-15, removed by
  04-leasenames:** Unbound's own unit (roadmap M4.141) is reloaded by
  `ExecReload=/usr/sbin/unbound-control reload`, measured to return once
  the configuration is read (measurement 0225). This client says `reload`
  as well, but systemd needs a program to run, and no program of atomos's
  that tells Unbound is in an image yet: 04-leasenames builds the Rust
  program that tells it the leases' names, moves the reload onto this
  client with it, and takes `unbound-control` out of the image. Until then
  `unbound-control` is in every image that runs Unbound, and nothing
  claims it absent.
- **Amended 2026-12-25** (leasenames): the lease names are Rust,
  `atomos-lease-names`, and tell Unbound over this client's `local_datas`
  and `local_datas_remove`; no program of atomos's starts `unbound-control`
  any more. Unbound's own reload still does (the departure above, its end
  unchanged): taking it over needs a program of atomos's in every image
  that runs Unbound, where the lease names are in those that hand out
  addresses alone, and the claims and breakers that ask Unbound through
  `unbound-control` (`view_local_zone`, the neighbours' breakers) moved
  onto this client with it -- the block unboundreload (roadmap M4.200), ruled
  by the coordinator on 2026-12-25, before 2027-01-15.
- An oracle holds the client to Unbound itself: the pinned Unbound told
  each command by this client and by its own `unbound-control`, which
  answer alike word for word, and the zone read again as asked.
- A new user adds its command as a variant, with its line, its unit tests
  and a case of the oracle.
- Not done here, and open -- the dependency audit's item 4 is not closed
  by this decision: the `systemctl` that the ingress module's udev rule
  runs to restart a network's unit when a card of its bond appears again
  (decision 0086), and the drop-in by which a reload of `nftables.service`
  restarts the firewall's sets (decision 0092). systemd has no directive
  that restarts a unit when a device appears -- a start wanted by a device
  is no restart, and a reload propagated reaches an active unit alone -- so
  neither line becomes a directive as it is. The first is replaced by a
  design of its own, the block **cardattach** with a row of its own: a
  unit per card that attaches it to its bond, wanted and bound by the
  card's device, in place of restarting the network's unit, amending what
  decision 0086 guarantees. The second goes with `atomos-firewall`, which
  names the drop-in among what it removes (roadmap M21.19).
  *Amended 2026-12-25 (cardattach, roadmap M21.50):* the first is done --
  the rule names each card of a bond for systemd and runs nothing, and a
  unit per card, bound to and upheld by the card's device, judges the
  card for the bond's networks; nothing of the bond's restarts (decision
  0086, *A card of a bond*). The card's membership of its bond stays
  NetworkManager's, and the network manager's after it (M21.3, M21.5);
  the unit attaches the program to the card, not the card to the bond,
  and the network manager's own attach before it brings a link up
  (M21.20) retires the card units and the naming rule. Item 4 is open now
  for the second alone.
