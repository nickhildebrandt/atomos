# 0313 -- Unbound's control spoken by atomos's own client: `atomos-unbound-control`

**Date:** 2026-12-23 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed 2026-12-23 by the
controlclients block (the dependency audit's item 4), for the coordinator's
review; amended 2026-12-25 (leasenames), 2026-12-26 (unboundreload: the
departure ended), 2026-12-27 (the claim's flush and list of zones; the
flushes of a way out's return and of a name asked anew, block outagedns)
and 2026-12-28 (a view's record) ·
**Paragraphs:** §3 (no external command), §5, §5d rules 17 and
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

## Threat model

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
- **Amended 2026-12-26** (unboundreload, roadmap M4.200): **the departure
  above has ended.** Unbound's unit is reloaded by
  `ExecReload=/usr/lib/atomos/atomos-unbound-reload`, a program of its own
  (`crates/atomos-unbound-reload`: one job, run as Unbound's account in
  Unbound's own sandbox, opening no socket but `AF_UNIX`, on every image
  that runs Unbound -- the lease names run
  only where addresses are handed out), and no image carries
  `unbound-control`, `unbound-control-setup` or munin's plugin, a shell
  script that runs it (dpkg `path-exclude`,
  `atomos_config::expectations::RESOLVER_CONTROL_NOT_UNPACKED`; the claim
  `hardening:not_shipped/unbound_control`, broken by a program put where
  Debian's was). The client gained four commands, each a variant with its
  line, its unit tests and a case of the oracle:
  - `reload` (`Command::Reload`) and `status` (`Command::Status`). Read at
    Unbound 1.26.3, `reload` is answered `ok` *before* Unbound reads
    anything (`do_reload`: the loop is told to end, then the answer is
    sent); Unbound then reads its configuration, builds everything again
    and says `RELOADING=1` and `READY=1`, while its control socket stays
    open, so a second connection is accepted only by the loop that runs
    with the configuration read again. The program therefore tells
    `reload` and then asks `status`: it returns once Unbound serves the new
    configuration -- by Unbound's code, where `unbound-control reload`
    returned at the first answer, which measurement 0225 found systemd to
    outrun 30 times of 30 without a promise of it.
    [Measurement 0441](../measurements/0441-unbound-s-reload-by-atomos-s-own-program.md)
    holds it to the pinned Unbound: the program ended after `RELOADING=1`
    and `READY=1` in 30 reloads of 30, where `reload`'s answer alone came
    before `READY=1` in 30 of 30. The `reload` and the view's commands
    are done only where Unbound answered `ok`.
  - **A changed property, accepted:** a configuration Unbound cannot parse
    now ends the resolver at the reload. Before, Debian's client parsed
    the whole configuration before it told Unbound, refused the reload,
    and Unbound answered on with the configuration it had (0225); this
    client reads no configuration and starts no program, and Unbound
    itself checks nothing before it ends its loop. The reload fails, its
    line naming the configuration and the directory of its fragments
    (`atomos_unbound_control::CONFIGURATION`, `FRAGMENTS`), and Unbound's
    own words, the file and the line it could not parse
    (`<file>:<line>: error: ...`, then `fatal error: Could not read config
    file`), stand before that line in the unit's journal (measurement
    0441); systemd starts the resolver again as its unit says, and it
    stays down until the file is mended. Accepted by the coordinator's
    ruling on the block's review (2026-12-26, finding 1), for these
    reasons: every line of the configuration is written by a typed
    generator (`atomos_modules::unbound`), and `unbound-checkconf` reads
    what it writes -- the configuration of every shape the build serves,
    and every breaker's fragment, in the modules' oracles
    (`unbound_reads_every_file_this_build_writes_for_it`,
    `every_breaker_of_the_resolver_leaves_a_configuration_unbound_reads`)
    -- and the round asks the running resolver of every name it answers;
    and the reload starts nothing, where a check before it would start
    `unbound-checkconf` (§3). A writer at run time -- the Network
    Manager's split DNS to come (roadmap M21.10) -- writes through the
    same generator, so that no line Unbound cannot parse comes from there
    either. `fast_reload`, which keeps the old configuration where the new
    fails, stays out: its manual calls it experimental, and it refuses a
    change of interfaces, ports or threads.
  - `view_local_zone` and `view_local_zone_remove` (`Command::ViewLocalZone`,
    `Command::ViewLocalZoneRemove`), for the breaker of a name a network's
    view answers, which the test daemon now runs
    (`atomos-testd view-local-zone`). Threat (tampering): a view's name
    Unbound reads up to the first space with no escapes, so it is a type,
    `View`, of ASCII letters, digits, `-`, `_` and `.` alone; and a zone of
    escaped bytes with a view's name could make a line longer than Unbound
    reads, so a zone in a view (`InView`) is made only where its longest
    line is within 1,023 bytes. A view Unbound has not is answered `no
    view with name: <view>`, which Unbound's own client calls done; this
    client calls it refused.
  The oracles keep the pinned `unbound-control` as the differential
  reference. A departure, open, from the block's brief, which moved every
  test onto the client as well, owned by roadmap **M4.232**: five oracle
  files still use the pinned `unbound-control` beside the differential
  oracle -- none of it on an image. They wait for Unbound by `status`
  asked again a tenth of a second apart (`networks.rs`:
  `serving_router_script`, `unbound_asks_over_tls_as_the_build_says_or_not_at_all`,
  `a_machine_s_own_name_is_answered_by_the_router_as_its_claim_asks`,
  `a_neighbour_s_names_fail_from_the_network_while_their_breakers_hold`;
  `threats.rs`: `published`; the test daemon's `resolvers.rs`:
  `the_world_s_resolvers_over_tls_answer_the_machine_as_a_test_image_trusts_them`,
  `asked_of`), stop it by `stop` (`networks.rs`:
  `serving_router_script`, `a_client_s_lease_is_named_as_kea_hands_it_out`,
  `a_breaker_of_a_lease_s_name_gives_the_name_it_refuses_and_its_mending_takes_it_back`;
  `threats.rs`:
  `unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed`;
  the client's own `oracle.rs`: `contained`), read its state by it
  (`networks.rs`: `list_local_data` in `serving_router_script`,
  `view_list_local_zones` and `view_list_local_data` in
  `a_neighbour_s_names_fail_from_the_network_while_their_breakers_hold`;
  `resolvers.rs`: `lookup` and `list_local_zones` in `asked_of`), ask
  its status as a member of its group and as a stranger (`hardened.rs`:
  `a_member_of_the_resolver_s_group_reaches_its_socket_as_its_unit_starts_and_reloads_it`),
  and reload two zones by `auth_zone_reload` (`threats.rs`:
  `unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed`).
  Their end is the wait the reload's own oracle uses, on Unbound's
  `READY=1` to a notification socket of the test's, and the client's
  commands for the rest, run by the test daemon's verbs. The lease names'
  oracle no longer uses it.
- **Amended 2026-12-27** (the coordinator's ruling, train I): the claim
  `dns:nothing_in_the_clear` asked Debian's `unbound-control` on the
  running machine, which no image carries since unboundreload. Two
  commands more, which it asks through the test daemon's verbs
  (`atomos-testd flush-infra`, `list-auth-zones`), as the root the daemon
  runs as, on the socket's rule as it was:
  - `flush_infra` (`Command::FlushInfra`): what Unbound learnt of the
    servers it asks forgotten. Threat (tampering): its argument is a word
    Unbound reads as `all` or an address, so it is a type, `Servers::All`
    or `Servers::At` an `IpAddr`, written as Rust writes the address --
    never a text the caller writes; done only where Unbound answers `ok`.
    Unbound forgets the server's at the address and port 53 alone --
    `ipstrtoaddr` reads no port and `infra_del_host` compares it, so a
    resolver asked over TLS at 853 is forgotten with all alone, which the
    claim asks -- marking it expired, and all of them by emptying its
    table.
  - `list_auth_zones` (`Command::ListAuthZones`): Unbound's authority
    zones, a line each, read by `reply::auth_zones` (REQ-UNBOUND-22,
    fuzzed with the reply's reader): the name, the state, and after a
    serial when Unbound acquired the zone, which its 1.26.3 writes as
    `\t since <s> <local time>`. Threat (denial of service): Unbound
    writes nothing at all where it holds no zone -- no `ok` after the lines
    (`do_list_auth_zones`) -- so for this command alone an empty answer is
    the list of none, not a refusal; a line that is no zone's refuses the
    whole list, saying which.
  Each has a case of the differential oracle: what Unbound learnt of two
  forwarders at port 53, by `dump_infra`, before, after one is forgotten
  and after all are; the list of a zone read and one not yet, and of none.
- **Amended 2026-12-27** (block outagedns, roadmap M5.248, REQ-UNBOUND-19):
  the Network Manager tells Unbound, when a way out is up again, what to
  forget of the time it was gone (`WAY_OUT_BACK`: `flush_infra all`, then
  the three below), and the claim `dns:answers_for_the_world` forgets its
  name before it asks it anew (`answers-anew`). Four commands more:
  - `flush <name>` (`Command::Flush`): what Unbound keeps of the name
    forgotten. Threat (tampering): its argument is a `Name`, written as
    every name is, each byte that is no letter, digit, `-` or `_` as
    `\DDD`, so no caller's text reaches the line; done only where Unbound
    answers `ok`. Threat (information disclosure): its one caller in a
    shipped program is the claim, with the name the build fixes for it
    (`atomos-config`'s `REACHED`, carried in the image's claims); no name
    a person asked for is ever flushed or logged by it.
  - `flush_requestlist` (`Command::FlushRequestlist`): the questions still
    waiting on a server dropped; no argument; done only on `ok`.
  - `flush_negative` and `flush_bogus` (`Command::FlushNegative`,
    `Command::FlushBogus`): the failed, negative and bogus answers and the
    keys not fetched forgotten; no argument. Threat (repudiation): Unbound
    answers `ok removed <n> rrsets, <n> messages and <n> key entries`, not
    `ok`, so each is done only where its answer is that one line, its
    counts digits, and refused with the whole answer otherwise.
  The infrastructure is flushed of all servers, never by address: the
  resolvers are asked over TLS at 853, which an address does not reach
  (above). Each has a case of the differential oracle, answered as
  Unbound's own client is answered.
  Threat (elevation of privilege), of the new caller rather than of its
  commands: Unbound's control socket admits whoever may open it, by its
  mode alone (`0660`, group `unbound`), and has no list of commands per
  caller. So the `SupplementaryGroups=unbound` the Network Manager's
  telling needs would give it every command, not just the four flushes:
  `local_data`, `view_local_zone` and `stop` too. A fault in the Network
  Manager, which reads DHCP's answers off the network, could then forge
  any name for every client of the resolver, or stop it. Its bound today
  is absence: no image starts the Network Manager with that group, nor
  any unit of it beside the engines' (roadmap M21.27 writes it), so the
  telling meets a socket it may not open, says so at the warning priority
  and tells nothing more, and the resolver waits for its probe. The group is granted only with a bound of its own
  that M21.27 settles first, as its open item says: the telling handed
  to a unit whose one verb is `WAY_OUT_BACK` and which holds the group in
  the Network Manager's place, or a Network Manager whose reading of the
  network runs in processes that never hold it.
- **Amended 2026-12-28** (train foldtraint3): the breaker of an operator's
  test of a name turned round (roadmap M3.229) told Debian's
  `unbound-control` a zone of the name's own in the view, `static`, and
  the name's one address in it. It tells them through the test daemon's
  verbs (`atomos-testd view-local-zone <view> <zone> static`,
  `view-local-data <view> <name> <address>`):
  - the local zone type `static` (`LocalZoneType::Static`), beside
    `always_nxdomain`; the longest type's word, which bounds a zone in a
    view, is still `always_nxdomain`'s.
  - `view_local_data` (`Command::ViewLocalData`): a record added to a
    view, which Unbound reads as the rest of the command's own line
    (`do_view_data_add`), written as the records `local_datas` carries are.
    Threat (tampering): a record's line may be up to 2,027 characters, so a
    record in a view (`RecordInView`) is made only where the command's
    line is within 1,023 bytes; the test daemon makes the record itself,
    an A record of an IPv4 address kept 300 s, never from a text the
    caller writes. Done only where Unbound answers `ok`: `no view with
    name: <view>` is refused, as for a view's zone.
  Each has a case of the differential oracle: the printer of a view made
  a static zone of its own at another address, answered so, and shown
  again once the zone is taken away; a record in a view Unbound has not.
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
