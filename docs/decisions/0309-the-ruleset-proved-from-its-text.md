# 0309 -- The firewall's ruleset proved from its text before a version exists

**Date:** 2026-12-23 · **Status:** accepted 2026-12-23, the implementation
details of roadmap M21.24's first slice (the evaluator, its atoms, V1 and
V2, wired into `atomos validate` and the build), decided by the
developer session within the owner's A-8 (a) of 2026-12-18 and the
coordinator's brief `rulesproof` with its addenda (archreview-r6: Kani held,
exhaustive enumeration on stable; archreview-r25 R25-5: V4 and the service
forwards) · **Amends:** [0092](0092-ip-reputation-and-country-narrowing.md)
(the administrators' way in exempt from the feeds' screen) · **Amended
by:** [0465](0465-a-ceiling-per-address-is-sized-for-an-address-many-share.md)
(proposed: a set a rule writes on an arriving packet's way) ·
**Paragraphs:**
§12, §12b · roadmap M21.24, M21.42, M21.43, M21.44 · [the
specification](../specification/firewall.md) (REQ-FIREWALL-1 to
REQ-FIREWALL-6) · [measurement
0222](../measurements/0222-the-proof-s-run-time.md) · [the
manual](../modules/firewall.md#the-proof-before-the-version)

**Amended 2027-01-01 (block baseruleset, roadmap M21.57):** the 2026-12-30 amendment carried out. The value holds every part the kernel is given, not only what the evaluation reads: a set whole (its flags, size, timeout and sweep in milliseconds, its elements; a set of an address and a port together), a limit's rate of packets or bytes and its burst, a counter, a timeout policy, a log's prefix and level, the SYN proxy's options, and each part's comment as a person is shown it. The `firewall` module builds it of typed parts (`atomos_ruleset::rules::make`), the step carries it in the owner's declaration (`atomos_firewall_interface::file`, read by one reader for the owner and for `ExplainPacket`), and the proof evaluates that value. The SYN proxy's thresholds are named limits of the least table's rate marked sized (`rules::Sized`), which the owner sizes to the connection table in force as it loads them by the one `rules::threshold`; the variables, `define`, `redefine`, `include` and `flush` of the 2026-12-28 amendment are gone with the files that carried them, and so are `Included` and its refusals. The reader of the text stays as the tests' fixture language and the shown text's round-trip oracle, behind the crate's feature `text`, which no product build enables (`testing-only`). The redirect of the 2026-12-31 amendment is a verdict of the value (`Verdict::Redirect`), evaluated as that amendment says and compiled to the kernel's `redir` with no attributes -- the machine's own address, the port kept.

**Amended 2026-12-31 (block gatewayprotections, roadmap M5.61, M5.124, M5.293; registered as written by the coordinator's ruling of 2027-01-01 on the block's review):** one translation of destinations is modelled before the block `42-serviceforward`: `redirect`, with no `to`, in a chain of type nat on the prerouting hook -- the DNS bypass closed, a client's question to port 53 of any resolver turned to the machine's own. A class it matches in a state the tracker keeps a connection for -- new, established, related -- is accepted there and goes on addressed to the machine: to its address on the interface it came in on, of which the plan names none, so any; leaving by no interface. An invalid or untracked class, which the kernel has no connection to translate by, goes on to the next rule as it came. As every translation chain, the evaluation runs it for every packet where the kernel runs it for a connection's first: an established or related class is followed both ways -- translated, as a connection whose first packet the redirect met is, and on as it came, as one the tracker kept from before the ruleset was loaded is. `redirect to` a port, a nat chain on the output hook and a redirect anywhere else are still refused at their line. And a crossing of the intent may **withhold** part of what it carries (`proof::Withheld`): addresses -- those no router forwards (norms-r6) -- or ports of a transport protocol -- the denylist of the egress default, the questions the machine answers itself and DNS over TLS. V1 then asks that the ruleset accept what the crossing carries less what it withholds, and nothing else: a ruleset that let a withheld part through is refuted as one that opens what no crossing permits, and the boundaries are cut at the withheld parts' edges. `42-serviceforward` adds `dnat` beside it. **Why:** the egress protections are default-on on every router (the decided gateway protections); a template change the proof does not model stops the build, and the redirect is the smallest translation there is -- to the machine itself, on the port asked.

**Amended 2026-12-30 (block firewallowner, roadmap M21.19; the coordinator's re-decision of 2026-12-23 20:20 on archreview-r39 R39-8):** the consequence "One reading, text to data to netlink" is replaced. The `firewall` module builds the typed ruleset once; the proof evaluates that value, and `atomos-firewall` loads that value over netlink (decision 0450, roadmap M21.57). The nftables template with its substitutions and the reader of atomos's own text leave the product; the text stays only as what a person is shown, written from the value, and `nft --check` as an oracle in tests, with network names holding a hyphen, a digit and fifteen characters. **Why:** text between two programs of ours was a second form of one fact -- written by one and read back by the other, it can lose what the value says and never add to it -- and a reader of it is a parser the product need not carry.

**Amended 2026-12-27 (ipv6firewall2, roadmap M4.181, M21.29; REQ-FIREWALL-158, REQ-FIREWALL-159):** IPv6 is held to the properties. A set of interfaces' names (`type ifname`) is read on the interfaces' atoms of the fold foldp above, never beside them: its elements are names, an interfaces' pattern among them refused at its line. A set the machine fills at run time may be **bounded** by the caller (`evaluation::Additions`): its lookups are then held to the elements the ruleset gives it and what its one writer may add -- an interface the plan does not name, a link joined on a network of layer U (decision 0245) -- never to anything. That bound is an **obligation of the writer** (roadmap M21.19, not built yet): it adds no interface the plan names and never the loopback, or the proof is no proof of what it lets in (`Additions::Joined`; the test `a_joined_link_is_never_the_loopback_or_one_the_plan_names` and the bounded property of `tests/evaluation.rs` hold the proof to it); a bound on a set that is constant, written by a rule or filled by an included file, or on a set no table declares, is refused, so no bound hides a writer. IPv6's hop limit is a dimension of its own (`ip6 hoplimit`, 0 to 255), `exthdr frag exists` is read where the kernel has not reassembled fragments and refused above, and the types of `ICMPv6` the kernel's tracker leaves untracked when new (Linux `nf_conntrack_proto_icmpv6.c`, `noct_valid_new`: 130 to 136 and 143) arrive untracked or invalid, never new. A sixth property, **V6, the IPv6 boundary**: (a) every IPv6 packet arriving on an interface the plan does not let IPv6 be on is dropped on the prerouting hook before the kernel reassembles fragments (priority below -400), whatever the sets hold and however loaded the limits are, so that no fragment from such a link is held waiting for the rest -- the module draws the boundary in a chain of its own at -500, and the oracle `a_fragment_from_a_link_outside_the_set_is_never_held` finds a first fragment dropped at once there and held where the chain is at raw; (b) on an interface IPv6 may be on, a new, invalid or untracked IPv6 conversation to the machine is accepted only as one of the plan's essentials of `ICMPv6` (RFC 4890 4.4: by type and by the hop limit that proves it was sent on the link, 255, or 1 from a link-local source) or where a new IPv4 conversation on the same interface, protocol and port is accepted in some state -- from a link-local source alone where IPv4 takes it only from a site's addresses (RFC 1918, RFC 6598, RFC 3927). V1 now asks of both families and of the untracked state too, a crossing of the plan being IPv4's alone; V2 stays IPv4's. A bound is said only of the set a machine with a desktop adds the links it joins to; on every other machine the module declares the set constant, so the kernel holds it to the elements the proof reads. The set `bogons.6` is declared constant as `bogons` is. IPv6's rules past the boundary -- the unspecified source, the reverse path, `bogons.6`, the essentials of `ICMPv6`, the fragments' -- are written only where a link may take IPv6 (`atomos_config::ipv6::taken_anywhere`): a machine whose set is constant and empty carries the boundary alone, REQ-FIREWALL-159 as it reads (the coordinator's ruling of 2026-12-27). Not yet held: that a new IPv6 conversation's source is no IPv6 bogon -- a ruleset without the rule over `bogons.6` still proves (roadmap M4.181). The property is held to the kernel by the oracle `the_proof_and_the_kernel_agree_where_ipv6_is_let_in` (`atomos-modules`, `tests/ipv6.rs`: nftables in a network namespace, links inside and outside the set and an empty set, against the drop left out, the comparison turned round and a link too many), by the reader's fields and interpreter tests over both families (`atomos-ruleset`, `tests/fields.rs`, `tests/evaluation.rs`) and by the reader's fuzz target, seeded with the boundary.

**Amended 2026-12-29 (block provensenders, roadmap M4.303, attack-r9-1), amended again 2026-12-30 (review 1):** what the firewall writes so that a sender's ceiling is spent only by what its address proved, and so that a flood of handshakes in another's name is told apart, is modelled rather than refused. For each TCP opening and interface it writes, in this order: a new connection's count per family, `ct state new update @<set>.begun { ip saddr limit rate over 68/second burst <burst> packets } ct mark set ct mark | 0x20000000` (the IPv6 twin into `@<set>.6.begun`, keyed `ip6 saddr and ffff:ffff:ffff:ffff::`), which sets the guard's bit past its meter alone; the guard's bit logged, `ct mark & 0x20000000 == 0x20000000 limit rate 10/second burst 20 packets log prefix "..." level warn`, a rule with no verdict; the guard's bit counted and dropped, `ct mark & 0x20000000 == 0x20000000 counter name "forged.<set>" drop`, its counter declared in the table; the refused bit dropped, `ct mark & 0x80000000 == 0x80000000 drop`; and an established connection's count per family, `meta nfproto ipv4 ct state established ct direction original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 update @<set> { ip saddr limit rate over <rate> } ct mark set ct mark | 0x80000000 reject with tcp reset` (the IPv6 twin keyed `ip6 saddr and ffff:ffff:ffff:ffff::`): a connection counted once, at its first packet after its handshake, which its sender completed at the address it claimed, and past its client's ceiling its refused bit set and that packet refused with a reset. Review 1 put this form back, which on 2026-12-29 a drop past the ceiling and a rule marking the connection after both counts had stood for, and added the guard. nftables 1.1.3 prints the IPv6 mask back after `&` and the log without its level, the default; the reader reads both forms. A log and a named counter decide nothing: a rule of them alone and no verdict lets the packet go on.

- **A connection's mark.** `ct mark & <mask> == <value>` (hexadecimal of up to 32 bits, `==` alone) and `ct mark set ct mark | <bits>` are the tracker's state as earlier packets left it, asked bit by bit. A bit some statement of the ruleset sets may be set or not: a path follows both answers, keeping what it assumed and what its own statements set. A bit no statement sets is clear, which rests on no program of the image writing a connection's mark -- the ruleset is its only writer, and a connection the tracker expects from another takes that one's mark. A bit a path's own statement sets is read so by the later rules of its chain, on the same packet as on the connection's next. Below the limits, a bit set only by statements after a limit or meter that goes over is clear too: the guard's bit, set past a new connection's meter, and the refused bit, set past an established one's ceiling, are clear there, so that neither the guard's drop nor the refused bit's drop nor the reset cuts a way in (V2); above them each may be set.
- **A connection's time left.** `ct expiration <op> <time>` (`==`, `!=`, `<`, `<=`, `>`, `>=`; d, h, m, s, ms) is the tracker's to say as packets come, asked both ways under either load. A packet of no connection, invalid or untracked, meets neither test and ends the rule there, as the kernel's `ct` expression breaks it.
- **A set written on the way out, looked up on the way in.** A set that only rules of the output hook write -- `WireGuard`'s `@<set>.answered`, the addresses the machine answered -- is filled at run time where an arriving packet's way looks it up, never fixed. The update key `ip6 daddr and <mask>` (and its `&` form, as nftables prints it back) is read.
- **`reject with tcp reset`** is a fate of its own, "refused with a reset", followed on the input, forward and output hooks in filter chains and taking TCP alone; another protocol goes on as if the rule were absent, as nftables puts its test of the protocol before the rule's statements in `inet` (the kernel oracle showed it). The firewall writes it past an established connection's ceiling.

Still refused at their line: a mark compared with `!=` or without a mask; any other `ct mark set`; a value outside its mask; any other `reject`; a reset outside those hooks or in a chain of type nat; a connection's mark or time left read before the tracker; a set looked up on an arriving packet's way that a rule of a hook such a packet meets writes (*lifted 2027-01-01 by [0465](0465-a-ceiling-per-address-is-sized-for-an-address-many-share.md)*: asked as one filled at run time, holding from a write on what the write put into it); a set looked up on the output or postrouting hook that a rule of the output hook writes. Each has its breaker: `atomos-ruleset`'s `tests/reading.rs` (the firewall's rules for a way in as nftables 1.1.3 prints them back -- the guard's count, log and drop, the refused bit's drop, the count refused with a reset -- and each departure refused), `tests/fields.rs` (the mark and time left read of a tracked packet alone, the reset of TCP's alone), `tests/unmodelled.rs`, the exhaustive model check `tests/evaluation.rs` (marks, time left and resets, telling a ruleset from its mutants), `tests/proof.rs` (the guard and the count keep the way in below the limits and drop or reset above them alone; the guard's bit set without its meter, and the refused bit set before its meter, refuted), and the oracle `the_kernel_decides_every_packet_where_the_evaluation_says` (`atomos-modules`, `tests/rule_evaluation.rs`: marks set and read, resets of TCP and of others). `ct expiration` is held to the kernel by the limits oracle (`atomos-modules`, `tests/limits.rs`), not by that oracle. The proof's transcripts, the firewall goldens, were blessed with `ATOMOS_BLESS=1`.

**Amended 2026-12-28 (block startwritesinrun, decision 0094's amendment of the same day):** a table's variables that name a limit -- `define <name> = "<limit>"`, and `redefine` of one defined before, in the table or in a file it includes -- and a rule's `limit name $<name>` are read rather than refused: the SYN proxy's thresholds are the image's for the least table, included from `/etc/atomos/handshakes.nft`, which defines each port's variable, and then the start's, included by the wildcard `/run/atomos-connection-table/*.nft` where `atomos-connection-table` wrote them, which redefine it. The evaluation takes each rule's limit as the one its variable names once the table and its includes are read; the reader refuses a `define`, a `redefine` or an `include` after a chain of the table, since nftables binds a reference to the variable as it stands where the rule is (measured with Debian's nft 1.1.3), and the evaluation refuses a variable no `define` names. The evaluation holds each named limit reduced to its kind from the start, an anonymous limit over its rate or within it, and no longer by its name or rate: no fate turns on either. The start's file is read by the same reader as an `Included::Redefinitions` file, and refused where it holds anything but limits and redefinitions of the table's variables to them, each to a limit of the kind of the one the variable named: a limit of the other kind, a name the table does not declare and any other statement are each refused (`Unmodelled::Redefinition`). So the file changes no fate whether the start wrote it or not, and the `firewall` module proves its ruleset once, with the start's file (`firewall::proof`); a second whole proof had raised `atomos validate`'s count from 2,702 M to 3,940 M instructions.

**Amended 2026-12-26 (synproxywindow, roadmap M4.205, measurement 0354 section 6):** a write of the window, `tcp window set <n>` -- a payload statement, the segment's checksum mended with it -- is modelled rather than refused. Where the evaluation follows a packet, on the arriving way, the statement holds nftables' dependency of its header, `meta l4proto tcp`, as a test of the rule -- what is not TCP ends the rule there -- and from there on the class's window is the one written, which every later test reads; the written value is a literal the dimension is cut at. A write before the reassembly is refused as a read is. What the machine sends the evaluation runs through no chain, so a write there decides nothing it follows; a rule that reads the window after a rule writes it on that way -- later in the chain, or in a chain of the output hook at its priority or above, or on the postrouting hook -- would decide by a value the evaluation never sees, and is refused at its line: "the window read on the way of what the machine sends after the rule at line N writes it". One read is let stand: where the read's rule, before the read, and the write's, before the write, test one field for values none of which both hold, so that no packet the write changed reaches the read -- the firewall's own answers of several ports, each port's rule its own. Only a field nothing changes on that way parts them: the family, the protocol and the ICMP type; the addresses and ports within one chain, and across two only where no chain of type `nat` is in the ruleset -- once one is, on any hook, the kernel translates a connection's packets at its own places on every hook, whatever the chain's priority; never an interface, which a new route may change, a connection's field, or the window. A read of the window's bits by offset, `@th,96,32`, is a read of it. A write in a chain of type `nat`, which the kernel runs for a connection's first packet alone, is refused. The firewall writes it once per proxied port, on the SYN proxy's own answer in `early_output`, the last term of its rule, which no rule reads after. The model is held by the exhaustive model check (`tests/evaluation.rs`: the packets of each state and window evaluated as they came, a class of their own, so that the fate a write decides is compared with the interpreter's, with writes in the early and the input and forward chains read again by the window's tests, and a mutant whose write is taken out told apart), the kernel's own oracle (`tests/rule_evaluation.rs`: a bare ACK of window 0 written to 1 and no longer dropped by `tcp window 0`, and a write before a drop that a datagram and an echo pass), and the refusals and the modelled cases each at its line (`tests/unmodelled.rs`: a read parted by an interface, or by a port with a translation on the way, refused).

**Amended 2026-12-28 (clientdns, roadmap M5.132, D-20261224-0545):** `reject with tcp reset` is read, and is a drop to a packet's fate wherever it stands -- refused in a chain of type nat as a drop is. The rule that needs it is the wall before Unbound's port of the DNS-over-TLS front ([the resolver's manual](../modules/unbound.md)), on the output hook's filter chain by the socket's account, as the amendment of 2026-12-26 models both. The questions of who reaches what are answered in groups, one for each value of what a question carries (`reach::Carrying`, a kind with its port), each group as one class: one class of every question is a product, which held each question's sources with every other's port -- TCP 853 beside UDP 53 made it hold TCP 53, TCP 123 and UDP 853 for every network, which no question asks -- and raised `atomos validate`'s count by 47 M instructions. The groups answer each question as the one class did, which their tests hold them to. Since 2027-01-01 (cut 8) the reset is no drop but a fate of its own, "refused with a reset", as the amendment of 2026-12-29 says: the front's wall refuses another account's TCP so, and its tests read that fate exactly.

**Amended 2026-12-30 (block linkroutes, roadmap M5.283; realuse-r12-1, the coordinator's ruling of 2026-12-30):** a link's crossing in the intent is the networks its `networks` names: each it names of this end with each it names of the other, both ways, and no other network of either end -- where it read every network the other end provides. The claims that name the other site's network (`links:crosses`, `links:apart`) are asked of the ruleset across the link's tunnel, the network's range its sources or destinations.

**Amended 2026-12-25 (synproxyack, roadmap M4.205, measurement 0354 section 5):** the window a TCP segment announces, `tcp window`, is modelled rather than refused: a dimension of its own, its domain 0 to 65,535, cut at its literals as the ports are, read only above the reassembly as any transport header. The ruleset keeps the SYN proxy's own answer, a SYN-ACK of window 0, from the tracker by it in `early_output`; the output hook is beside an arriving packet's way, so the dimension parts the classes the input and forward chains judge and changes no fate there. The model is held to the kernel's own matching by the oracle `the_kernel_decides_every_packet_where_the_evaluation_says` (`atomos-modules`, `tests/rule_evaluation.rs`: a bare ACK of window 0 beside the others, through `tcp window 0`), the reader's fields test (`atomos-ruleset`, `tests/fields.rs`) and the exhaustive model check (`tests/evaluation.rs`, whose packets announce two windows).

**Amended 2026-12-24 (fold foldp, roadmap M5.1, decision 0148):** an interfaces' pattern whose one `*` ends it after a prefix -- `veth*`, a cluster member's pods' interfaces, which flannel names at random -- is modelled rather than refused: each such pattern is an atom of the interface dimensions of its own, every interface no name of the ruleset or the plan is whose name begins with its prefix and with no longer prefix of a pattern there, so the atoms still part every name; a pattern stands for its atom, those of the longer patterns within it and every name it begins (`space::Space::matching`), and a packet of its atom is said as an interface the plan does not name, its name beginning so. A `*` anywhere else, a bare `*` and `\` are still refused at their line.
The model is held to the kernel's own matching by an oracle
(`atomos-modules`, `tests/rule_evaluation.rs`,
`the_kernel_matches_an_interface_s_pattern_where_the_evaluation_says`:
`veth0`, `vethabc`, `vet`, `xveth0` and the plan's `vethx` through rulesets
of patterns, each verdict the evaluation's), a property test that the atoms
of random names and patterns part every interface with no gap and no
overlap (`atomos-ruleset`, `tests/space.rs`), and the reader's fuzz target,
seeded with patterns.

What the member's rule then rests on: **every interface whose name begins
`veth` is a pod's.** The rule holds such an interface's sources to the
member's own pods' addresses in place of the reverse-path check, so an
interface of another kind named so would be held as a pod. On a member, an
interface is made only by what holds `CAP_NET_ADMIN` in the host's network
namespace: the network backend, which makes only what the configuration
names; k3s's unit -- containerd and the CNI plugins it runs, of which
flannel's bridge plugin makes the host's end of each pod's link, `veth` and
eight random hexadecimal digits, on the bridge `cni0`, and flannel itself
its tunnel `flannel-wg`; and root -- an administrator at the console, who
is trusted with the machine as a whole. The configuration names no
interface so: a network's, a bond's or a link's name beginning `veth` is
refused (S-NAME-2, `schema::units::not_a_pod_s`), and every name derived
from a network's begins with it. A member's test holds every interface its
ruleset names but the pattern to another beginning (`atomos-modules`,
`tests/k3s.rs`, `on_a_member_no_interface_but_a_pod_s_begins_as_a_pod_s_does`).

The same model is the one for every interfaces' set: the firewall's
`ifname` sets of IPv6 (fold foldl, `ipv6firewall1`) enter the same proof,
and the block after it (`ipv6firewall2`) builds on this model rather than
a second one.

**Amended 2026-12-26 (block routerplainwall, roadmap M4.215):** what the
machine sends is followed as well (`Evaluation::sending`): the output
chains in the order of their priorities, then the postrouting chains,
first match as on the way in -- the routing decision made before the
output hook, so `oifname` is read there; no interface it came in on, so
`iifname` reads an empty name there, and the reverse-path check and `fib
... iif` -- which the kernel does not load on a hook a packet leaves by --
are refused on both hooks; the connection tracker at -200 there too. A chain of type `route`
that sets a packet's mark has it routed again, as the kernel does
(`ip_route_me_harder`), so after one every way out is followed. A drop on
the output and postrouting hooks is therefore followed rather than
refused; a drop in a chain of type `nat` still is, and so is a `nat`
chain on the output hook (a translation of the destination the machine
sends to). A set looked up on the output hook that a rule of the output
hook writes is refused, as one on the way in is.

`meta skuid` -- the account owning the socket a packet leaves by -- is a
dimension of its own (`Dimension::SocketUser`), read by the account's
name alone: a number is refused, since the plan names accounts, not
their numbers, and the image numbers them as it builds. Its atoms are
the accounts the ruleset and the plan name, one for every account they
do not, and one for **no process's socket**: a packet the kernel sends
itself -- a TCP reset for a port nothing listens on, an ICMP error, the
SYN proxy's answers, WireGuard's packets -- has no socket with a file,
so the kernel's `meta` expression breaks the rule (`NFT_BREAK`), and
neither `meta skuid "x"` nor `meta skuid != "x"` matches it. The model
rests on **distinct accounts having distinct names**, which the image's
accounts database holds. The model is held to the kernel's own by an
oracle (`atomos-modules`, `tests/rule_evaluation.rs`,
`the_kernel_decides_what_the_machine_sends_where_the_evaluation_says`: a
process's TCP and UDP and the kernel's own reset and ICMP error through
rulesets of the output and postrouting hooks, `meta skuid` of the
namespace's root and of an account no socket is of, positive, negated
and in sets, each verdict the evaluation's), by the exhaustive comparison
with an interpreter and its mutants (`atomos-ruleset`,
`tests/evaluation.rs`), and by the reader's tests and fuzz target.

V2 now follows the administrators' answers out as well: the answer to
the way in's first packet -- `syn`+`ack` and `ack` for TCP, a datagram for
UDP -- sent by the account the service runs as (sshd, root's), from the
way in's port to its sources, must leave by the interface it arrived on,
or the finding says which rule or policy keeps it in. The firewall uses
the new model for the resolver's wall (REQ-FIREWALL-217): Unbound's
questions to port 53 beyond the house reach the servers its
configuration names for it in the clear, and nobody else.

## Context

The owner's A-8 (a) of 2026-12-18 answers "how is a version that locks the
administrators out kept from ever existing?" with a proof at build time:
the ruleset a version would load is held to what the plan intends before
the version is made, and a plan whose ruleset breaks a property is refused
the way a plan that does not read is refused. Roadmap M21.24 names the
properties: V1 the isolation matrix, V2 the administrators' way in with
every set filled at run time able to hold anything, V3 every interface name
matched, V4 no route from the internet, V5 marks and route tables agreeing.

On develop there is no rule IR to evaluate: the `firewall` module renders
nftables' text from a template, and that text is what the kernel loads.
Anteater (Mai et al., SIGCOMM 2011) and Batfish (Fogel et al., NSDI 2015)
both learnt the same lesson: a proof of the configuration a generator meant
proves the generator's intent, and the bugs live between the intent and the
artefact. Header-space analysis (Kazemian et al., NSDI 2012) and atomic
predicates (Yang and Lam, ICNP 2013) give the shape of an exact evaluator:
cut each field at every literal any rule or the intent names, and the
packets between two cuts are alike to every rule.

## Decision

**The proof reads the text the kernel will load.** A new leaf crate,
`atomos-ruleset`, reads the subset of nftables' language the `firewall`
module writes -- one `inet` table, its sets, limits, counters, timeout
policies, base chains, and the rules' tests, statements and verdicts -- to
data, and refuses everything else at its line: a construct read and
passed over would be a construct the proof is silent about. An included
file is what its writer says it is: declarations of the table that
includes it (`handshakes.nft`, read as nftables would) or elements of
named sets filled at run time (the feeds' floor), and nothing else.

**Atoms from both sides.** Twenty-two dimensions -- the interfaces in and
out, the family, the protocol, the addresses of either family, IPv6's hop
limit, the ports, the ICMP type, the TCP flags and window, the connection's state and
direction, the mark, what the destination is to the machine (`fib daddr`'s
answer), whether a route leads back, whether the source is the machine's
own, whether the packet is a fragment -- are each cut at every literal of
the ruleset and at every boundary of the intent. A class is a cube, a set
of atoms per dimension; a rule splits the cube it meets into disjoint cubes
where its tests hold and where they do not.

**First-match semantics, as the kernel runs a packet.** The prerouting
chains in the order of their priorities (the connection tracker at -200,
which a chain below it cannot read and above which `notrack` cannot act;
fragments reassembled at -400, so that a fragment's offset is read only
below it and a transport header only above), the routing decision by the
destination's dimension, then the input chains, or the forward and
postrouting chains; in each chain the rules in order, the first verdict
deciding, an `accept` ending only its chain, a drop policy dropping what no
rule decided. The SYN proxy takes a TCP segment of `syn` or `ack` alone
among `fin`, `syn`, `rst` and `ack`, which every kernel's takes, and passes
every other packet on to the next rule -- so that where a kernel takes
more, the evaluation's accepted is the larger, never the smaller.

**What it does not follow, it refuses.** The output hook is never followed
-- an arriving packet does not meet it, and V2's replies leave through it
-- so a drop there or on postrouting is refused, as is one in a chain of
type `nat`, which the kernel runs for a connection's first packet alone.
Also refused, each at its line: a ruleset that does not begin with `flush
ruleset` (it would be merged with what the kernel holds), a table declared
twice (nftables merges the two), an interface name with `*` or `\` (a
pattern), `oifname` before the routing decision (empty there), the SYN
proxy outside the input hook's filter chains (in forward it completes a
crossing), and a set looked up on an arriving packet's way that a rule of
its table writes (the answer would change on the path; a lookup on the
output hook, such as the ways out's learnt addresses, is never on it).
*Amended 2027-01-01 by
[0465](0465-a-ceiling-per-address-is-sized-for-an-address-many-share.md):*
such a set is no longer refused but asked as one filled at run time, the
path knowing from a write on that the set holds what the write put into
it -- what the guard of a port the SYN proxy answers needs, whose loopback
rule writes the set of the refused that the wire's rule looks up. Its
reset on the wire is the fate provensenders' amendment reads, "refused
with a reset".

**What the build cannot know is never guessed.** A set is fixed only where
it is declared `flags constant` -- the kernel then lets no program add an
element or take one away while a rule refers to it -- no rule writes it and
no included file fills it; its elements are those the ruleset gives. A set
given elements but not constant may be filled further at run time by any
program with the right to, and is not fixed: the module declares the set
of bogons constant. Every other set may hold any value, and both answers are
followed, each path keeping what it assumed so that the same set asked of
the same field answers alike. A limit or meter is followed both ways under
`Load::Any`, and held within under `Load::Within`.

**V1 and V2, as properties of classes.**
- V1 soundness: no new or invalid IPv4 conversation crossing between two
  interfaces -- each network's and every interface the plan does not name,
  the loopback aside -- is accepted, in any run-time state and however
  loaded, where no crossing of the plan permits it. V1 completeness: every
  crossing's ordinary first packet (a SYN, a route back through its
  interface, whole, a source neither martian nor the machine's own) is
  accepted below the limits in some state of the sets.
- V2: every packet of each administrators' way in -- SSH on each interface
  of a network `ssh.reachable_from` names, and the `WireGuard` access into
  such a network -- its first and an established one, from every address
  the plan lets an administrator come from, is accepted below the limits
  **whatever every set filled at run time holds**. A way in with no such
  address is itself a finding: nothing to prove is no proof.
- Martians -- `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/3` (RFC 1122 §3.2.1.3,
  RFC 1812 §5.3.7) -- are no administrator's and no crossing's.

**One finding per root cause (Q-338).** V1 is refuted once for each place
that accepts what nothing permits, naming every pair of interfaces it opens;
once for each crossing never accepted; V2 once for each way in. Each says a
packet of the class, the rule or policy that decided -- its line, text and
comment -- and what the path assumed of the run-time sets and the limits.

**Wired where the plan is made.** The `firewall` module proves the ruleset
its step writes in `steps()`: `atomos validate`, `atomos render` and a
build all derive the plan, and all refuse alike -- the module's `Unsupported` refusal
with every finding said whole. (There is no `atomos check`; `atomos
machine check` reads a settings file, not a plan.) The intent is said from
the configuration's meaning, not from the ruleset: each route by what it
carries (Q-255), each network's clients among themselves unless it keeps
them apart (Q-199), a link between the networks it names at its two ends,
both ways (Q-274; amended 2026-12-30, realuse-r12-1),
and the administrators' sources from where the internet is (Q-330, RFC
6890's bogons). What the configuration's words name -- the networks a
route's ends name, the ports it carries, a network's devices, the
administrators' openings -- the module reads once, for the rules and the
intent alike: one reading of the schema, not two that could drift apart.
The proof guards the reading that would leave it nothing to prove: a
network `ssh.reachable_from` names where no way in arrives is refused.

**The first-match core proved by enumeration on stable.** Kani is held
(archreview-r6); the evaluator is compared with an interpreter of its own
-- one packet, one state of the world, the kernel's semantics said again
-- on every packet of a bounded domain that reaches every atom its rules
tell apart, in every state of its sets and limits, for every ruleset of a
generated family and every rule of it alone; and with the kernel itself:
rulesets of a second family loaded by `nft` between network namespaces of
a test's own, packets sent, and the rule each one ended at read from the
rules' counters. A mutant of the oracle's input is held to be told apart.

**The administrators' way in is exempt from every feed's screen.** V2 found
it on its first run: a threat feed's address in the sets the machine fills
itself dropped every new connection from it at the input screen, SSH from
the administrators' network included. Each feed's rule now carries
`iifname . meta l4proto . th dport != { "<device>" . tcp . 22, ... }`
before its set, every way in the module lists; the threat stays
dropped everywhere else, and a forward from it stays refused. A country's
set is one the machine fills itself as well, so V2 honours no narrowing by
country of the way in either (the coordinator's ruling, 2026-12-23).

The cost, plainly: where `ssh.reachable_from` names a network the internet
reaches into, an address on a feed's drop list reaches sshd there, as any
other address does -- held by keys alone, password logins being off, and
by the per-client meter of new connections. That is the owner's A-8 (a):
every set filled at run time is taken as able to hold anything, so no feed
may close the administrators' way in. `atomos validate` says it in the one
finding it already makes of SSH reached from the internet
([`reached-from-the-internet`](../warnings/reached-from-the-internet.md),
Q-338), held until acknowledged; a WireGuard access keeps SSH off the
internet altogether.

## Consequences

- A plan whose ruleset breaks V1 or V2 never becomes a version: validate
  and build stop with the findings, before anything is written.
- The proof costs every validation its run time (measurement 0222).
- The reader refuses what it does not model, so a new construct in the
  `firewall` module's template is read here first or it stops every build:
  the template and the proof change together.
- **One reading, text to data to netlink** -- replaced by the amendment
  of 2026-12-30 above: the typed value is loaded, not its text read
  again -- (the coordinator's ruling, 2026-12-23, on roadmap M21.19,
  `atomos-firewall` the kernel's owner):
  when `atomos-firewall` loads the base ruleset itself as one netlink batch
  in place of `nft -f`, it builds that batch from this crate's
  [`Ruleset`](../../crates/atomos-ruleset/src/rules/mod.rs) -- the
  module's text read once, by this reader -- so that the proof evaluates
  exactly what is loaded and no second reading exists. "Begins with `flush
  ruleset`" then becomes "the owned table replaced whole", and the tables
  of other writers are modelled or refused; the brief of that block says
  so.
- **A translation of destinations is refused today**, but a `redirect`
  to the machine itself (amended 2026-12-31, above); the block
  `42-serviceforward`, which derives the router's `dnat` for a service the
  internet reaches, models it in this evaluation (the destination rewritten
  before the routing decision, V1 admitting the forwards it derives) --
  the coordinator's ruling, 2026-12-23. Until then such a plan would be
  refused as unmodelled, so neither lands without the other.
- V3, V4 and V5 are roadmap M21.42, M21.43 and M21.44. V4 admits exactly
  the forwards the block `42-serviceforward` derives for a service the
  internet reaches, read from the same derivation function (archreview-r25
  R25-5); with no such service it holds as written.
- A set the machine fills at run time is fixed for the proof only where it
  is declared constant, so a set some program will write -- a responder's,
  a request through `atomos-firewall`'s element writer -- is never proved
  as if it held only what the ruleset gives it.
- IPv6 is held to V6 and to V1 (amended 2026-12-27, below); the classes
  V2 asks about are IPv4's.

## Alternatives considered

- **A rule IR in the generator, evaluated before rendering.** It would
  prove what the generator meant, not what the kernel loads; the template's
  text would stay unproved, and every bug between the two would stay. Once
  `atomos-firewall` loads by netlink, the data read here is that IR -- read
  from the text, not beside it.
- **An SMT solver or BDDs.** Exact and general, but a dependency the size
  of the problem many times over, for a ruleset whose literals cut each
  dimension into a few dozen atoms; the cube algebra is a few hundred lines
  a reviewer can read.
- **Kani for the first-match core.** Needs a nightly toolchain the build
  does not otherwise carry; held by archreview-r6. Exhaustive enumeration
  over the atoms gives the same assurance for the family it enumerates.
