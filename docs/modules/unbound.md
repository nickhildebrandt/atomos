# unbound

## Summary

The one place a network this machine runs is answered names, and the
resolver a machine that runs one asks itself: NLnet Labs'
Unbound, Debian 13's 1.26, validating every answer it passes on
([decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md), which put it
where dnsmasq was, and [M5.4](../planning/roadmap.md)). It is a base module
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)): it
contributes no steps of its own and the configuration cannot name it. The
[`networks`](networks.md) module calls it for the `dns` block and for every
network with `role: provider`, so that what a served network is answered is
decided once, here. Addresses are [`kea`](kea.md)'s.

| File | Written when | What it says |
| --- | --- | --- |
| `/etc/unbound/unbound.conf` | The machine asks its own resolver ([`networks`](networks.md), who the machine asks): a `dns` block exists, the machine provides a network, or it is on a network a machine of its project runs and names no resolvers | The machine's part, whole ([below](#why-the-configuration-is-written-whole)): the loopback, `ip-freebind`, no IPv6, no user to switch to (its unit's is the one it starts as) and no chroot, nothing said about itself, EDNS answers of 1232 bytes; the root's keys from `dns-root-data` (or, with `dns.dnssec: false`, the validator left out); every `harden-*` option said ([below](#hardening)); rebinding refused where every resolver is on the internet; the control socket `/run/unbound/control`; one `forward-zone` for `.` with `forward-first: no` and a `forward-addr` per resolver -- or, with no way out, `local-zone: "." refuse` and none (Q-268), or, on a machine that names none and runs no network and whose every network that tells it a resolver is the project's, the project's resolvers over TLS ([below](#dns-over-tls-for-the-projects-machines)); on a machine on networks the project's machines run, a `forward-zone` per zone of the project's names -- the instance's domain and those networks' reverse zones, past a `/24` each address's own name, as the `/24`'s zone holds a neighbour's names too -- to the resolver of the machine that runs them, over TLS on port 853 under its name there (`forward-tls-upstream: yes`, `forward-addr: <address>@853#<name>`), each zone `transparent` (above any default zone, a private network's reverse zone, and above the refusal of `.`), `domain-insecure` and, where rebinding is refused, a `private-domain` (the coordinator's decision of 2026-12-22 on item 11.8, which the owner's answer to cp-1 confirmed (D-20261231-1858-2)); on a machine that serves DNS over TLS, `interface: 127.0.0.1@8853`, `proxy-protocol-port: 8853` and `incoming-num-tcp: 256`, the loopback port `atomos-resolver-tls.service` hands it each query on, its client's address before it (PROXY v2; [below](#dns-over-tls-for-the-projects-machines)); and what it reads after: `/etc/unbound/atomos.d/*.conf`, root's, and nothing else |
| `/etc/unbound/atomos.d/10-<network>.conf` | Once per `provider` network whose `without` leaves its DNS in ([networks](networks.md#the-services-of-a-network-one-by-one)) | `interface: <address>` and `access-control: <subnet> allow`; the subdomain as a `static` zone where it has one -- the declared one, or its name where it has a pool; this machine's name, whole name and name under the subdomain as its address there, and its address in reverse; the project's other machines with an address of their own ([below](#the-projects-other-machines)); and a view of the same records, which a client of the network is answered from first |
| `/etc/systemd/system/unbound.service` | With `unbound.conf` | Unbound's unit, atomos's own, written by the [unit module](systemd-unit.md) ([below](#hardening)): `Type=notify`, `/usr/sbin/unbound -d -p` as the `unbound` account from its first instruction, `CAP_NET_BIND_SERVICE` alone, reloaded by atomos's own `atomos-unbound-reload`; never anything of the keyring's, and never port 853: DNS over TLS is served by the unit below, so that a vault that waits, or a keyring that cannot issue, costs the networks DNS over TLS alone and never port 53 (decision 0152 §7) |
| `/etc/systemd/system/atomos-resolver-tls.socket` | It serves DNS over TLS: a machine that runs networks under the instance's domain | For each address it serves on -- each `provider` network's own address, and a router pair's shared one -- a stream socket on 853, bound by systemd at boot whether the machine holds the address yet or not (`FreeBind=yes`), open to the served networks alone (`IPAddressAllow=`, every other address refused), and whether the keyring has opened or not: a client that connects before the service below starts waits in the socket's backlog, never in the clear ([below](#dns-over-tls-for-the-projects-machines)) |
| `/etc/systemd/system/atomos-resolver-tls.service` | The same | The **front** ([below](#the-front-atomos-resolver-tls)), `/usr/lib/atomos/atomos-resolver-tls 127.0.0.1:8853 unbound 256 <network>...`, Unbound's account by its name and each network it serves by its prefix: its own account, `atomos-resolver-tls`, with no capability, its own `/dev` of pseudo devices alone, the loopback its one reach, and netlink to ask the kernel whose a socket is; `Requires=` and `After=` the keyring, `After=` Unbound, wanted by `multi-user.target`; given the certificate and key as its credentials `dns.pem` and `dns.key` (`LoadCredential=` from the keyring), and started again by the keyring's watch when it issues them anew. It takes the sockets above, and hands each query to Unbound on the loopback |
| `/etc/atomos/credentials.d/atomos-resolver-tls` | It serves DNS over TLS: a machine that runs networks under the instance's domain | The keyring's table, named for the unit it issues to, as every table is, its one `issue` line: `atomos-resolver-tls.service` is issued, at every start, a certificate from the instance's CA for this machine's names on the networks it runs, and its key, given as `dns.pem` and `dns.key` -- written by the one writer of an `issue` line, which the clock's server's is written by too |

The call that writes `unbound.conf` also installs `unbound`, `dns-root-data`
and `bind9-dnsutils` through [`apt`](apt.md) and enables its own
`unbound.service` in `multi-user.target`. Debian's unit, the
`unbound-resolvconf.service` beside it and `/usr/libexec/unbound-helper`,
which both ran, are not unpacked (dpkg's `path-exclude`, [`apt`](apt.md)):
the image holds one unit of Unbound's, atomos's. `bind9-dnsutils` is there because the derived claims ask
with `dig` -- whether a resolver answers is a question only a query settles --
and because `dig` is the first thing anybody reaches for when a name does not
resolve.

### Why the configuration is written whole

Debian's `unbound.conf` reads `/etc/unbound/unbound.conf.d/`, whose
`root-auto-trust-anchor-file.conf` tracks the root's keys by RFC 5011 in a file
Debian's helper copied at every start. Unbound refuses a static anchor beside an
automatic one for the same zone ("anchor cannot be with and without
autotrust"), and a fragment cannot take a line of another back -- so the file
is configuration, and §12a makes it atomos's to rewrite.
Debian's two fragments stay on disk, and nothing reads them. The root's keys
are `dns-root-data`'s, static: a new root key reaches a machine as every other
update of Debian's does, with the next image -- as dnsmasq's anchors did.

### The machine's own name, per network

`/etc/hosts` gives this machine's name as `127.0.1.1`, which is right for the
machine and, answered to a client, is the client. Each served network has a
view of its own -- `access-control-view: <subnet> <network>`, `view-first:
yes` -- holding the machine's names as its address on that network: a client
is answered from its network's view first, and from the global records after.
The machine itself, asking on the loopback, is answered from the global ones.
The view also answers NXDOMAIN (`local-zone: "<name>." always_nxdomain`) for
what a client asks to find a service that would take its traffic elsewhere:
Firefox's canary `use-application-dns.net`, and `wpad` and `isatap` alone
and beneath the network's domain and every parent of it of two labels or
more, as a client devolves its search (roadmap M5.61, REQ-NET-609;
`atomos_config::egress::answered_absent`). The firewall turns every
question a client sends to port 53 of another resolver to this one
([firewall](firewall.md#what-leaves-the-networks-it-serves)), so the view
answers it whatever resolver the client chose.

On a member of a router pair (`instances: pair`,
[decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)),
each network the pair provides is served on the pair's virtual address as
well as on the member's own: `interface: <virtual address>`, bound whether
or not the member holds the address at the moment (`ip-freebind`), and
answered whenever it does -- the address the network's clients are told is
their resolver. The network's view answers the pair's name, alone, under
the instance and under the network's domain, with the virtual address, and
the virtual address in reverse with the pair's name; the member's own name
stays at its own address. A pair is refused where it would be built until the
network subsystem's VRRP engine holds that address (roadmap M21.11).

### The project's other machines

On a machine of a project, the machine that runs a network is told of the
project's other machines on it (round 15). Each is answered by its name, its
whole name under the instance's domain, and the name of each site it serves to
the network:

- one with an address of its own, by records in the network's file:
  `local-data: "files.office.example.com. 300 IN A 192.168.10.5"`, and its
  address in reverse;
- one that takes its address by DHCP, by the name its lease answers: the
  service that reads Kea's leases tells Unbound the lease's name and, from
  `/etc/atomos/lease-names/<network>.conf`, its whole name and its sites,
  each as an address record ([`kea`](kea.md#the-names-of-the-leases)). Unbound does not follow a
  `CNAME` in its own data to a name it was told later, so an alias is an
  address of its own, and it goes when the lease does.

A class (`instances: many`) is not among them: a name that is any number of
machines is no name to answer. A name one network would answer for two things
is refused when the project is read, naming both lines.

### Over TLS

Every resolver is asked over TLS on port 853, each proving its name against
atomos's own store, `/etc/atomos/roots.pem`, which never holds an
organisation's authority (Q-568): the name atomos knows for Quad9's, Cloudflare's
and Google's addresses (`atomos_config::schema::dns::KNOWN`), said
among the decisions and refused written; `dns.tls_name: <name>` for any other,
required there. Only `tls_name: none` asks in the clear, on port 53, a
weakening that holds the build until the project acknowledges it
(`dns-in-the-clear`). A question asked in the clear is one a forger off
the path could answer, had it the question's ID and source port: Unbound
draws both anew for each question, the ports from those above 1024 IANA
has not assigned, and the module writes the floor of that range,
`outgoing-port-avoid: 0-1024`, from the one constant the claim
`dns:unpredictable` holds the ports it saw to
(`atomos_config::schema::dns::QUESTION_PORTS`, RFC 5452). It does not
widen the range to the ports IANA assigned: a question's socket on one of
them could take the port a service of the machine's listens on next. Over
TLS, each proving `<name>` against atomos's own store
(`tls-cert-bundle`,
[`trust`](trust.md)): `forward-tls-upstream: yes`, `forward-addr:
<address>@853#<name>`. The cryptography standard's outbound default (O10)
applies as to every client of atomos's -- TLS 1.3 alone and the two 256-bit
suites, `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` -- from the
machine's [`openssl.cnf`](openssl.md), not from Unbound's own words: its
`tls-protocols` and `tls-ciphersuites` hold only the TLS it serves
(`unbound.conf(5)`, 1.26.3), which the oracle proves -- with the machine's
file hidden, a resolver of TLS 1.2 alone and one of a 128-bit suite alone
are asked although both lines are written -- so `unbound.conf` says neither. The key
groups -- `SecP384r1MLKEM1024:*X25519MLKEM768`, the highest post-quantum
exchange listed and the middle level's share sent, no classical group
([decision 0066](../decisions/0066-post-quantum-key-exchange.md) as amended
on 2026-12-28) -- are the machine's: Unbound says nothing of them, so
OpenSSL takes them, as for every program that says nothing, from the
machine's one configuration, `/etc/ssl/openssl.cnf`, which the
[`openssl`](openssl.md) module writes from
`atomos_cryptography::tls::GROUPS`, the policy's one list. Unbound has no
configuration of OpenSSL's of its own, and its unit names none: no unit may
(`OPENSSL_CONF` is refused where a unit is built, [the unit
module](systemd-unit.md)).

Unbound makes one TLS context for every upstream, so a declared exception
named for one server (`cryptographic_exceptions`) cannot apply to it: a
resolver without a post-quantum exchange is refused. Quad9's, Cloudflare's
and Google's agree `X25519MLKEM768`; DNS4EU's agree X25519 alone (measured
2026-12-28), so they left the resolvers atomos knows, and a project that
names one over TLS is refused when it is read, at its line, with why -- and
no exception advised, as Unbound could apply none
(`atomos_config::schema::dns::WITHOUT_POST_QUANTUM`). Quad9's are the
European resolvers that have it. An exception a project declares for one
of the machine's resolvers asked over TLS -- by its address, or by the name
they prove -- is refused at its line in the same way, rather than accepted
and never applied (`atomos_config::schema::cryptography::for_a_resolver`,
the coordinator's ruling of 2026-12-30).

An oracle proves it against a resolver of its own over TLS
(`unbound_asks_over_tls_as_the_build_says_or_not_at_all`): answered by one
offering TLS 1.3 and the hybrid group with a certificate for the name; refused
by one offering TLS 1.2 alone, finite-field groups alone, a 128-bit suite
alone, a certificate for another name, or one of an authority the trust store
does not hold, and by one answering in plain text on the port. The hello
Unbound sends offers the machine's groups, the hybrid first, as the server it
reaches reports them.

In a test the world the prober stands for answers over TLS as well, with a
certificate for the name the resolvers prove, signed by the test world's
authority ([the world's resolvers](../boot/testd.md#the-worlds-resolvers)). A test
image's Unbound trusts that authority beside the bundle above: `tls-system-cert:
yes` in the test's own fragment, and `SSL_CERT_DIR` in a drop-in of the test's
over the unit. An image that ships carries neither.

One name for all the resolvers, because a public resolver's addresses all prove
the same one (`dns.quad9.net`, `cloudflare-dns.com`); a list of resolvers of
different operators over TLS is not a shape the schema has yet.

### When a way out comes back

The rule: **a resolver that failed while the way out was gone is asked again
within seconds of its return, by Unbound's own probing, wherever nobody can
say it is back; and where the machine's own Network Manager says it, Unbound
is told at that moment to forget what it learnt while the way was gone**
([measurement 0440](../measurements/0440-names-after-the-way-out-returns.md),
roadmap M5.248).

What Unbound 1.26.3 does by default: each question to a resolver that times
out, is reset or finds the route unreachable doubles the resolver's timeout in
the infrastructure cache (`util/rtt.c`, `rtt_lost`), up to
`infra-cache-max-rtt`, two minutes; from twelve seconds on it asks the
resolver nothing until a delay as long as that timeout has passed, and at
the cap nothing until the entry's time is up, `infra-host-ttl`, fifteen
minutes from its making (`services/cache/infra.c`, `infra_host` and
`infra_get_lame_rtt`; `iterator/iter_utils.c`, the server's selection; the
lines in the measurement). With both resolvers so, every name is `SERVFAIL`
after the way is back: 34 seconds after a minute of refusals, 586 after a
five-minute cut, in the measurement. `unbound-control reload`
keeps that cache. A link that goes down does not teach it: a connect with no
route fails at once and is counted nowhere (`services/outside_network.c`), so
a cable pulled and put back answers at once.

Two means, each Unbound's own, both written:

- **Probing, in every image** -- `infra-keep-probing: yes` and
  `infra-cache-max-rtt: 12000`. A resolver counted out of reach is still asked,
  one question of the clients' at a time, once the probe's delay is past --
  `(timeout + 1999) / 1000` seconds after its last probe, 13 at the cap of
  12 seconds -- so a way out back is found by a question soon after. It
  needs nobody to know the way is back: a black hole behind a modem that
  keeps its carrier, a machine behind another's router, a resolver that was
  down itself. Measured, Unbound reloaded as an image's boot reloads it:
  the first right answer 0.6 s after a minute's hole, 15.9 s where the
  resolvers refused every connection all along; at most 3.6 connections a
  second while the way is gone. **12000 is the least cap a reload keeps.**
  Unbound works out the timeout from which a resolver is probed
  (`PROBE_MAXRTO`) anew at every start and reload, from the one it had
  (`util/config_file.c:527-531`, `probe_maxrto`; `:2544`): the cap where
  that is above it, twelve seconds otherwise. Below 12000, the first reload
  sets it to twelve seconds, which a timeout held under them never
  reaches -- a resolver at the cap is asked nothing until its entry ends,
  15 minutes on, worse than Unbound's defaults; a second reload sets it
  back. A cap of two seconds answered within 3.0 s where Unbound was never
  reloaded, and not at all in the image, whose boot reloads it.
- **Told, where the owner of the way out knows** -- the Network Manager
  (decision 0121), when a way out's network is configured again, tells Unbound
  through atomos's own client of its control socket
  ([decision 0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md)):
  `flush_infra all`, `flush_requestlist`, `flush_negative`, `flush_bogus` --
  `flush_negative` beside the three NLnet Labs' `dnssec-trigger` tells it at
  a wake. Measured (measurement 0440): told `flush_infra all` and
  `flush_requestlist` alone, the first right answer within 1.4 s in the
  lab in every form a way died by -- a hole, ICMP unreachable, refused
  connections, the link lost, a hole and then the link --, 0.25 s at most
  after five minutes; told all four, in one form alone, the oracle's
  `told-60` (a minute in which the resolvers refused every connection),
  within its two seconds. And the failed answers Unbound keeps
  five seconds a name, and the keys and answers it could not validate a
  minute, forgotten with it. No timer and no poll: the model's change that
  brings the way up is the event (`atomos_network_manager::resolver`,
  REQ-UNBOUND-19). Today's images run Debian's NetworkManager, which tells it
  nothing; the probing above bounds them.

Both, because neither covers the other: probing alone answers within the
probe's delay -- up to 15.9 s measured where the resolvers refused the machine,
and a name asked while the way was gone stays failed its five seconds -- and
the telling alone needs an owner who knows: nobody knows a black hole has
closed. The telling counts where the way's owner sees it go and come back:
a line whose session ends after it died, a lease lost, a laptop that wakes
or joins another network -- each the Network Manager's way out coming up,
told the same; and a way out handed another network's lease while it stays
up, as a laptop that leaves one network for another between two of the
model's changes, is told as well, where a lease renewed is not. The Network
Manager's tests hold each: a lease lost and given again, another lease in
its place, the link down and up as at a wake
(`atomos-network-manager`, `tests/program.rs`); a wake on hardware was not
measured. A machine with
no `dns` block runs no Unbound and asks its router, whose own rule this is.

### DNS over TLS for the project's machines

A machine that runs networks serves DNS over TLS (RFC 7858) on port 853 of
its address on every network it runs, beside port 53, under its own name
there -- the pair's on a member of a pair, on the virtual address too
(Q-634, on by default; roadmap M5.132). Its certificate is the internal CA's
for its names on those networks, and names alone, never an address (Q-365:
the authority certifies none), issued by the keyring at every start through
the table `/etc/atomos/credentials.d/atomos-resolver-tls` and given
`atomos-resolver-tls.service` as its credentials `dns.pem` and `dns.key`.
One certificate carries every name. It is issued from the machine's own
issuing intermediate, the one it carries for its clock's NTS: the front is
that intermediate's second user, and only on a machine that carries it for
the time it serves already -- no machine is issued one for the front alone
([decision
0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)
point 2, as amended 2027-01-01). A machine that would serve DNS over TLS and
serves the time of no network, its networks leaving `ntp` out, is refused by
`atomos validate` (REQ-VAULT-365; [`networks`](networks.md#the-services-of-a-network-one-by-one)).

Unbound itself never serves port 853. Port 853 is the front's,
`atomos-resolver-tls` ([below](#the-front-atomos-resolver-tls)), a service
of its own which alone waits for the keyring; it hands each query to Unbound
on the loopback, `127.0.0.1@8853`, over a connection that begins with the
client's address (PROXY v2, `proxy-protocol-port: 8853`), so that Unbound
answers it from the same access control and the same view as the same
client on port 53. Nothing of Unbound waits for the keyring: a vault still
shut costs the networks DNS over TLS alone, never port 53 (decision 0152
§7). Systemd binds port 853 at boot, the vault shut or not, so a client
that connects before the front has its certificate waits in the socket's
backlog -- answered over TLS once the vault is opened, where it waits that
long, and asking again by itself where it gave up (the machine test
`served_over_tls`); it is never answered in the clear. A port 53 stays for the network's clients that speak
nothing else.

Why a front of atomos's own, and not Unbound's own `tls-port` -- measured
on Unbound 1.26.3, 2026-12-28:

- **Unbound binds its ports only when it starts.** Neither `unbound-control
  reload` nor `fast_reload +p` binds a port a fragment read since names, so
  Unbound could serve 853 only if it waited for the certificate before it
  started -- which would hold port 53 behind the vault.
- **A `tls-port` without its key answers in the clear.** Port 853 read
  before `tls-service-key` is there is plain DNS over TCP (a `dig +tcp -p
  853` answered), which a client of DNS over TLS must never be offered.
- **A second Unbound for port 853 alone** (the coordinator's form (e),
  forwarding to the first for its cache) **answers otherwise:** a lease's
  name told the first at run time (`unbound-control local_data` measured;
  the DHCP server's program tells it the same over the control socket) is
  answered `192.168.10.50` by the first and `NXDOMAIN` by the second. Its
  memory was not measured, as its answers already rule it out.
- **Unbound's `proxy-protocol-port` takes the PROXY v2 address for the
  client's,** in its access control and its views: a stranger's address is
  `REFUSED`, the lan's is answered from the lan's view and the guest
  network's from the guest network's. So the front, form (d), is what was
  built. A reload reads a certificate given anew (measured the same day),
  which no longer matters: the front reads its own.
- **The same over IPv6, and in its log** (measured again the same day,
  `log-queries: yes`): a header naming `fd00:10::7` is answered from the
  view of `fd00:10::/64` and one naming `2001:db8::9`, which no
  `access-control` line allows, is `REFUSED`, as the IPv4 ones are, and
  through the front over IPv6 alike; each log line names the header's
  address, never the loopback's. An IPv4 address mapped into IPv6
  (`::ffff:192.168.10.7`) is judged as an IPv6 one and refused, so the
  front writes an IPv4 client's header as IPv4, as both its ends are. A
  connection to the port without the header is reset unanswered (`could
  not parse PROXYv2 header`), and a header sent to port 53 is answered
  nothing.
- **Unbound takes the header from whoever connects to the port.** A process
  of the machine's own other than the front, connecting to
  `127.0.0.1:8853` with a header that names a lan or a guest address, was
  answered as that client, from its view, and logged as it: the port is on
  the loopback alone, which no network reaches, and Unbound has no way of
  its own to tell the front from another process there -- so the firewall
  tells them apart, by account ([below](#the-front-atomos-resolver-tls)).

The project's machines ask it over TLS alone, under its name on the network
they share, its certificate checked against the project's root (from
2027-01-15 DNS to the project's router is always encrypted,
D-20261224-0545):

- **A machine with its own resolver** (a `dns` block, or one that runs
  networks) asks the project's zones so: `forward-tls-upstream: yes`,
  `forward-addr: <address>@853#<name>`.
- **A machine that names no resolvers and runs no network** but is on a
  network a machine of its project runs -- at a fixed address or by DHCP --
  and whose every network that tells it a resolver (by DHCP, or a fixed
  address the project's machine names) is the project's, runs a resolver
  of its own too (Q-053 as amended by the coordinator's decision of
  2026-12-22 on item 11.8, which the owner's answer to cp-1 confirmed,
  D-20261231-1858-2; roadmap M3.196's first sentence), which checks every
  answer itself and forwards
  `.` and the project's zones to the project's resolvers so, and nothing
  else (`Forwarding::Project`). Its profiles name no resolver, and
  NetworkManager is told to write none. Every answer of the world's is
  checked against the root's keys there as on every machine. A machine a
  network of somebody else's hands a resolver -- a DHCP uplink beside a
  network of the project's -- asks that one, as it is told.
- **Nothing falls back:** `forward-first: no`, and no zone that names TLS
  holds an address of port 53. A handshake that fails -- another name, no
  listener on port 853, an authority it does not trust -- is a failed
  answer, SERVFAIL, and nothing is asked in the clear: a client that finds
  no TLS says so, and never falls back. Unbound counts each failed try of
  the resolver in its infrastructure cache (`unbound-control dump_infra`,
  the line of `<address>@853`), and that count is what the runtime
  catalogue's
  [`project-resolver-unreached`](../warnings/runtime/project-resolver-unreached.md)
  judges -- Unbound offers no event of its own for a server it cannot
  reach, beyond its log lines, which are words for a person: its count is
  its own account, read when the machine's status is asked, never polled.
  Once the resolver answers on port 853 again, Unbound asks it by itself
  when its own backoff has passed (14 s after a few failed questions, two
  minutes at most), with no restart.
- **What it checks a certificate against:** the project's root alone
  (`/usr/local/share/ca-certificates/atomos-instance.crt`, which the
  [`trust`](trust.md) module puts in) where every resolver it asks over TLS
  is the project's; the machine's trust store where it asks resolvers on
  the internet over TLS as well, since Unbound holds one `tls-cert-bundle`.
  **Said openly:** there, a public authority's certificate for a name of
  the project's domain that is delegated publicly would be taken for the
  project's resolver too; atomos's own resolver ends that with a root for
  each zone (roadmap M5.132, 01-dnsservice2's addendum). An image built
  before the project's root was made (the configuration warns of it) holds
  no root to check against; its Unbound checks against the trust store,
  which holds no authority the project's resolver is certified by, so every
  handshake with it fails and Unbound still starts and answers its own
  names.
- **Said openly:** no revocation is checked on this path, as nowhere in
  atomos yet (D-20261227-1555-6); the one check of the project's own
  certificates (05-privaterevocation) takes this path when it lands. No
  session ticket is resumed: a connection is kept open, not resumed (0261's
  amendment).
- **A certificate issued anew** is given the front by the keyring, whose
  watch starts it again; it reads its credentials at its start, and the
  oracle
  `the_router_answers_over_tls_under_its_name_as_it_answers_the_same_client_on_53`
  (atomos-resolver-tls) starts it with a second certificate and is shown
  that one.
- **The issuer:** the keyring's `issue` row, on develop from the instance's
  root. The router's own issuing intermediate (06-issuingkey, roadmap
  M4.207, the coordinator's ruling R2 of 2026-12-28) is what this block is
  laid above; its validity begins no later than the oldest image's clock
  epoch, so that a machine whose clock stands at its image's epoch (Q-277)
  is never shown a certificate "not yet valid". Until then, and wherever a
  clock is wrong, the machine's time service asks the router for its
  servers' names over TLS itself, judging the chain by the image's date
  while its clock is not set ([decision
  0207](../decisions/0207-the-time-service.md), "names over TLS"). Past
  the intermediate's end the router issues no leaf, and its DNS over TLS
  stops: nothing falls
  back to port 53, and the keyring says it as critical after its 30 days of
  warnings (D-20261224-0545; the border, which 06-issuingkey's policy sets).

### The front, `atomos-resolver-tls`

`atomos-resolver-tls` is a program of atomos's own (crate
`atomos-resolver-tls`), carried in `/usr/lib/atomos` of an image that
serves DNS over TLS, and run by `atomos-resolver-tls.service` as
`atomos-resolver-tls 127.0.0.1:8853 unbound 256 <network>...` --
Unbound's loopback port, the only address it reaches, the account Unbound
runs as, how many connections it carries at once, and the prefixes of the
networks it serves, which share them.

The front answers unpadded and one query of a connection at a time,
departing from RFC 8310 section 11.1 (padding of responses) and from RFC
7766's concurrent processing (sections 6.2.1.1 and 7, both SHOULDs) until
atomos-resolver serves DNS over TLS itself (01-dnsservice2; the
coordinator's ruling D-20261230-1800-3, dotfront-1: measured by norms-r7,
72 octets of an answer against 468 on Unbound's own TLS port). It serves
the visitor's profile of the TLS profiles by peer, as a router's networks
have devices other than the project's machines (D-20261231-0725-3).

- **Each connection to Unbound reaches Unbound's account, or is sent
  nothing:** before the PROXY header's first byte, the front asks
  atomos-peer which account holds the connection's other end
  (`atomos_peer::tcp`, the one owner of who is at the other end; coretech-r66
  E-2), and goes on only where it is Unbound's, read by name from the
  account database as the front starts -- never root's. atomos-peer asks
  the kernel's sockets' diagnostics (`sock_diag(7)`) for the exact
  four-tuple -- the one TCP socket whose local address is `127.0.0.1:8853`
  and whose remote one is the front's own -- and refuses ends that are not
  both of this machine, no socket, more than one, one not established,
  and one no file holds: the kernel says a socket's account by its file, so
  an end waiting in its listener's queue reads as root's until a process
  accepts it, then as the accepting account's (measured on Linux 6.12,
  2026-12-29, SYN cookies or not, log
  `~/tcc/offload-logs/foldtrainr4-cli-measure-peer-uid.log`), and
  atomos-peer says it as accepted by nobody. The front asks again -- 1 ms
  after, the wait doubled up to 128 ms by atomos-serving's one backoff,
  waiting on the connection itself -- until the end is Unbound's, within
  the 5 s the connection is given, then closes it with no byte sent and
  the client's query unanswered. An end another account holds, one nobody
  accepted, or none the kernel finds, is waited for alike and never
  taken; any other refusal ends the question at once: a holder of the connection
  can delay, never read, as the front sends no query to an end that is not
  Unbound's. One question a connection,
  none a query: a question and its answer took 7.2 µs, the program
  framing them included (measured the same day, 20,000 asked); where
  Unbound accepted at once, the first question found its account. The
  unit grants `AF_NETLINK` for it, which `RestrictAddressFamilies=` holds
  by family, not by protocol: with no capability the process may read
  over it -- the sockets of the machine's network namespace with their
  accounts, its interfaces, addresses and routes, the uevents anybody may
  hear -- and change nothing, nor close another's socket (`SOCK_DESTROY`),
  which want `CAP_NET_ADMIN`. Shown by its unit tests; its claim on the
  running machine comes back typed by roadmap M5.298.
- **Its sockets are systemd's** (`atomos-resolver-tls.socket`, `LISTEN_FDS`):
  it binds nothing, and holds no capability. Started without one, it says
  so and ends.
- **Its own AppArmor profile, enforced:** the front runs under a profile
  compiled from its manifest, loaded before it starts by the one loader of
  the machine's enforced profiles and never run unconfined -- built before
  D-20270101-0213, which keeps it ([hardening](hardening.md),
  "Enforced profiles"). It starts with glibc's arenas bounded at eight
  (`GLIBC_TUNABLES=glibc.malloc.arena_max=8`): a connection is served on a
  thread of its own, and past eight arenas glibc 2.41 counts the
  processors by reading `/sys/devices/system/cpu/online`, which the profile
  refuses. With the bound, glibc reads nothing, and the ninth thread on
  shares an arena. And it starts with `TZ=UTC0`, the one zone every unit
  that is given one is given: it says no local time, but glibc reads a
  zone as it first converts a time, even to UTC, and OpenSSL converts its
  certificate's. `UTC0` is UTC in POSIX's form, which glibc reads from the
  words themselves once it finds no zone file of that name, so the front
  reads no zone file at all, never the machine's own, which the profile
  does not name.
- **The handshake** is atomos-cryptography's `ResolverServer`: TLS 1.3
  alone under the server profile -- its hybrid groups, X25519MLKEM768 first
  ([decision 0066](../decisions/0066-post-quantum-key-exchange.md)), and its
  256-bit suites -- showing `dns.pem` and the chain above it, with the key
  `dns.key`, both read from systemd's credentials at its start. ALPN's `dot`
  is agreed with a client that offers it; a client that offers other
  protocols alone is refused with the fatal `no_application_protocol`
  (RFC 7301 section 3.2), and one that offers none -- Unbound's own client
  offers none -- is served without a protocol, as RFC 7301 has it.
- **No certificate outside its validity** ([decision
  0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md),
  the coordinator's ruling D-20261231-2226): the dates of `dns.pem` and of
  the chain above it are read once, as the server is made, and each
  connection is judged by the machine's clock as it is taken, before a byte
  of TLS -- the keyring never issues past the issuing intermediate's end,
  and in the intermediate's last cycle a running front would otherwise
  show a certificate that has ended. Outside the window -- ended, not
  begun, or no certificate given at all (systemd's words for a credential
  the keyring did not give) -- the connection is closed with nothing sent,
  and the front does not end: a clock wrong at its start, a dead battery or
  one not synchronised yet, makes a good certificate look ended or not
  begun, and once the clock is set right the next connection is served. It
  says so once at critical as it stops serving
  (`dns-over-tls-no-valid-certificate`, the certificate's dates and what
  the clock says) and once as it serves again
  (`dns-over-tls-serving-again`), nothing between. A step of the wall clock,
  which the loop's monotonic timers never see, is judged at the next
  connection. A new certificate reaches the front only as it starts: the
  keyring restarts it when it issues one anew, and the front judges it as
  it is given. Tested in `atomos-resolver-tls`'s tests of its front: the
  clock past the end and set right, before the start and set right, a new
  certificate given, and none given.
- **Each connection to Unbound begins with the client's address** in a
  PROXY v2 header (an IPv4-mapped address as IPv4), and then carries the
  client's queries and Unbound's answers, framed as DNS over TCP, one by
  one until either side closes (`atomos_dns::tcp`, the one framing reader).
- **Its port of Unbound is its own.** Unbound believes the header of
  whoever connects to `127.0.0.1:8853` (measured, above), and of whoever
  sends it a datagram there: it listens on the port over UDP as well, and
  answered a datagram from another account whose header named a lan
  client as that client (measured on Unbound 1.26.3, 2026-12-29, `ss -ulnp`
  and `dig +notcp +proxy=` on the configuration this module writes, in the
  oracle's environment). It cannot be told to take the port over TCP
  alone: `do-udp` is the whole server's, port 53's datagrams among them,
  and no option of an interface's says it. So the front runs as an account
  of its own, `atomos-resolver-tls`, and the firewall's output chain lets
  that account's datagrams and connections alone reach the port:
  `oifname "lo" meta l4proto { tcp, udp } th dport 8853 meta skuid
  "atomos-resolver-tls" accept`, then the same port's
  `tcp flags & (syn|ack) == syn reject with tcp reset` for every other
  account's connection, and `udp dport 8853 meta skuid !=
  "atomos-resolver-tls" ct direction original drop` for every other
  account's datagram, root's among them, over IPv4 and IPv6 alike. A
  connection is reset at its first packet, so that what the machine sends
  on a connection it did not open there, sshd's answer to an administrator
  whose own port is 8853, is no connection to the port; a datagram is
  dropped only the way its exchange began, so that an answer to a client
  of the machine's own whose port is 8853 passes; and a datagram no socket
  sent, the kernel's own, has no account, and passes. **What leaves the
  port is Unbound's alone:** `oifname "lo" tcp sport 8853 meta skuid !=
  "unbound" drop` and its `udp` twin, first, so that another account
  that binds the port while Unbound is stopped answers nobody. Measured on
  Linux 6.12 (2026-12-29, the oracle's nftables, log
  `~/tcc/offload-logs/foldtrainr4-cli-measure-answer-wall.log` on the
  workstation the lane ran on): the kernel gives a handshake's SYN-ACK the
  account of the listening socket's, so Unbound's passes and another
  account's is dropped, and the front's connection is never made; that
  account's datagrams are dropped too; the kernel's reset for the port
  closed has no account and passes, so the front is refused at once, as
  is a datagram by the kernel's ICMP. Where the kernel answers with SYN
  cookies -- always set, or under a flood of SYNs -- a SYN-ACK has no
  socket and passes the wall, and the other account's handshake completes
  (measured: what it wrote then left once it closed its socket, 3.5 s
  late): the front's own question stops it there, and it is sent nothing.
  The wall, proven without QEMU by the ruleset evaluated account by
  account (atomos-modules' firewall tests, `reserved`) and claimed on the
  running machine again by roadmap M5.298, is the second
  layer beside that question. What is left: a
  process of Unbound's own account, which is Unbound's to the kernel; and
  an account bound to the port while Unbound is down holds each of the
  front's connections to it for 5 s at most, sent nothing, while no
  client is answered anyway. The front treats a connection refused, one
  never made within 5 s, and one whose other end is not Unbound's, as a
  query unanswered: the client's connection ends with no answer, and
  nothing else is asked, in the clear or otherwise. The port and the
  account are named once, in atomos-config's `dns` schema (`SERVED_PROXIED`,
  `SERVED_ACCOUNT`), and the firewall module writes the rules from the
  resolver's declaration of them (`atomos_modules::unbound::FRONT_ONLY`) --
  the account by its name, which nftables reads as a uid from the image's
  account database as the ruleset loads, not by the unit's control group,
  whose path it would resolve then too, before the unit has one. **The
  rules stand before Unbound opens the port:** `nftables.service` loads the
  ruleset `Before=network-pre.target`; NetworkManager, which brings every
  network up, `Requires=` and is `After=nftables.service` (the firewall
  module's drop-in) and is `Before=network.target`; and Unbound, which
  binds its ports as it starts, is `After=network.target`. **Who can still forge the
  header:** root, which can take the rules away, as it can read Unbound's
  memory; and root or any account holding `CAP_NET_RAW` -- Kea's, `_kea`,
  today, by its unit's `AmbientCapabilities=CAP_NET_RAW` -- can write a
  frame on the loopback by a packet socket, which passes no output hook
  and so no wall of it. **The guarantee against such a frame is two of
  the kernel's settings, `accept_local` and `route_localnet`, 0 on every
  interface** -- `all`, `default` and each the kernel holds, claimed by
  `dns:proxied_frames_martian/<setting>`, a claim each, broken as its kind is:
  with both 0, a frame for `127.0.0.1` that did not come from the
  loopback's own output is a martian, dropped before input. Measured on
  Linux 6.12 (2026-12-29, log
  `~/tcc/offload-logs/foldtrainr4-cli-measure-packet-socket-lo.log`), such
  a frame from `127.0.0.1` to `127.0.0.1` passed the netdev hooks of the
  loopback and prerouting, its sender's account known at the egress hook,
  and the kernel dropped it as a martian unless `route_localnet` and
  `accept_local` were both on; so no chain at the loopback's egress is
  written, which would only repeat what the settings already decide.
  The wall is against every other account of the machine's.
- **Bounded:** 256 connections at once -- the number Unbound takes on each
  of its ports of TCP, `incoming-num-tcp: 256`, both written from one
  constant (`SERVED_CONNECTIONS`), so that the front never holds more than
  Unbound takes -- and 16 of one client's address, of IPv4 or of IPv6; one
  more is closed at once. A client of IPv6 is its whole address, not its
  /64: a network the machine serves is one /64 its clients all share, so
  the /64 that counts a stranger from outside as one host would count the
  whole network as one client here. One device of many addresses --
  privacy addresses, or thousands made up -- is held by the next bound,
  its network's share. That Unbound is never asked for more than it takes rests
  on three proofs: the front never opens more connections to Unbound than
  its shares' places, tested at each share's bound
  (`atomos-resolver-tls`'s tests of its slots); Unbound's
  `incoming-num-tcp` is the same constant, which the golden of the
  module's files shows; and Unbound enforces it, measured on Unbound
  1.26.3 with idle connections held to it (2026-12-29, log
  `~/tcc/offload-logs/foldtrainr4-cli-measure-unbound-idle-shrink.log`).
- **Each network its share:** the 256 are shared among the networks the
  machine serves, by their prefixes its unit names, so that one network's
  clients -- a guest network's -- can never take every place: each network
  `256 / n` of them for `n` networks, as equal as whole connections make
  them, the first networks in the unit's order one more where they do not
  divide evenly (three networks: 86, 85 and 85). The shares add up to the
  256, so each is guaranteed whatever the other networks' clients do; a
  client of no served network is closed at once. A network's share full,
  its connection that has waited longest -- for its handshake and first
  query, counted from its start, or for its client's next query, never one
  that carries a query -- is closed to give a new one its place, and said
  in the journal; none waiting, the new one is closed at once. So one
  device of many addresses that opens connection after connection takes
  no more than its network's share and leaves its neighbours a place: each
  new connection of the network takes the place of the one that has waited
  longest, the device's own idle or half-open ones first. Only while every
  connection of the share carries a query is a neighbour refused, until
  the first of them is answered and waits again (tested in
  `atomos-resolver-tls`'s tests of its slots). A client silent for 30 s -- within a step of its
  handshake or between two queries -- is closed, Unbound's own
  `tcp-idle-timeout`. However its bytes trickle in, its whole handshake
  ends at 30 s, and so does every frame from its first byte to its last --
  a query and an answer alike, read or written, on the client's side and
  on Unbound's -- so that a side that sends a byte just inside each step
  holds a frame no longer than a silent one holds the connection. An
  answer Unbound has not begun within 120 s ends the connection; a
  connection to Unbound not made within 5 s ends it too.
- **Asked once more:** Unbound closes a connection that waits for a query
  after a fraction of its `tcp-idle-timeout` once more than half its
  connections are in use -- 1 % (0.3 s) of it past half, 0.2 % past about
  two thirds, never under 0.2 s, for the connections it accepts then
  (measured on Unbound 1.26.3, 2026-12-29, the oracle's environment, log
  `~/tcc/offload-logs/foldtrainr4-cli-measure-unbound-idle-shrink.log` on
  the workstation the lane ran on). The front's connection of a client
  that paused between two queries may be gone when the next comes: a
  query whose connection Unbound closed or reset before any byte of its
  answer came is asked once more, on a new connection begun as the first;
  never a second time, and never once a byte of the answer came. The firewall's
  limit of new connections per source on port 853 is the one rate limit.
- **What the 256 cost:** `incoming-num-tcp` is Unbound's for every port of
  TCP it listens on -- port 53 of the loopback and of every network it
  serves among them, not the front's alone -- and Unbound reserves a buffer
  of its message size for each connection, which it touches only as a
  connection uses it. Measured on Unbound 1.26.3 (2026-12-29, the oracle's
  environment on a build machine): 256 on each of three ports holds about
  4 MB more resident at rest than Unbound's default of 10 (17.3 MB against
  21.2 MB); its address space grows by the buffers' whole size, about
  48 MB more. The measurement's log is
  `~/tcc/offload-logs/foldtrainr4-cli-measure-unbound-rss.log` on the
  workstation the lane ran on.

The oracle
`the_router_answers_over_tls_under_its_name_as_it_answers_the_same_client_on_53`
runs Unbound on the configuration and the served networks' files this
module writes and the front before it on sockets `systemd-socket-activate`
hands it, and holds that `dig +tls`, checking the certificate against the
authority and the name, is answered as `dig` is on port 53 from the same
address: the lan's view, the guest network's view, a lease told at run time,
a reverse name, and a stranger refused; and that another name is refused
the handshake.

### Response policy zones

Wherever it asks upstream, every answer is held to response policy zones
(RPZ) before its signatures are checked -- `module-config: "respip validator
iterator"`, or `"respip iterator"` where `dns.dnssec: false` says so -- and
the [`threats`](threats.md) module calls this one's `protect` with what it
derived ([decision 0089](../decisions/0089-dns-threat-feeds.md)). The
fragment `atomos.d/20-threats.conf` names the zones in the order Unbound asks
them, and the first that matches decides:

```text
  question / answer
        |
        v
  passthru.atomos.ts13.de      the names never refused   -> answered, search ends
        |
  allow-<n>.atomos.ts13.de     the project's allowances, by client tag  -> answered, search ends
        |
  versions.threats.atomos.ts13.de  each feed's kept version -> TXT, local data
        |
  <feed>.threats.atomos.ts13.de  each feed's zone        -> NXDOMAIN, logged
        |
  absent.atomos.ts13.de        beneath any zone above, what none holds -> NXDOMAIN, logged
        |
        v
  answered as it was
```

The names the machine answers from its own data -- its name, its leases,
the project's machines -- are answered before any zone. A feed's zone is a
file the fetcher keeps under `/var/lib/atomos-feeds`; until its first
version is there, Unbound says once that it has no file for it and refuses
nothing by it; a provider's own zone (URLhaus, ThreatFox) is kept unchanged
beside it and included by it (`$INCLUDE`). Every refusal is answered
NXDOMAIN whatever a zone says (`rpz-action-override`) and logged with the
feed's word (`rpz-log-name`). A name a feed lists by name is answered with
authority and recursion said unavailable (`rpz-signal-nxdomain-ra`), which
tells it from a name that does not exist; an answer refused for an address a
feed lists keeps recursion available, as Unbound answers response-IP
refusals, and only the log tells it from a name that does not exist. A client of an allowance scoped to networks is told
apart by a tag, its network's by its range.

**Beneath the zones, nothing leaves.** Unbound holds each zone of a policy's
as an authority's zone, and resolves a name beneath an authority's zone by
itself, from the root's servers, in the clear, unless a zone forwarded stands
at that very name: it punches a hole in its forwarding at every such zone
(`make_auth_holes` in its `iter_fwd.c`; `forward-first: no` on `.` does not
reach it). So it did, until 2026-12-26 (rootleak): with its resolvers over
TLS out of reach and no feed fetched yet, a router asked the root's servers
in plain DNS for the canary of Feodo's zone and for Feodo's version -- the
claims `dns:threats/feodo` and `dns:threats/feodo/version` asking them -- and
with its resolvers in reach it would have, for any name beneath its zones
that no zone held. Never for a name a client asks elsewhere: those were
forwarded as written. Since then, each zone of a policy's is written beside
its cover, a zone forwarded at its name to the machine's resolvers, by the one
writer of the fragment's zones; and the last zone, `absent.atomos.ts13.de`,
holds every name beneath each zone above and beneath itself, answered
NXDOMAIN here and logged `rpz: applied [absent] <name>`: the machine's own
names, asked of nobody, not even its resolvers. A feed fetched later comes
first: its zone is read again as the fetcher keeps it, and its canary is its
own refusal from the next question on, since a zone's answer is no answer
Unbound keeps in its cache. Meanwhile a name of the world fails, SERVFAIL. No
log says which name, as no log of a client's question is kept but a refusal's
(decision 0089): Unbound 1.26.3 tells the asking client the reason for such a
failure, as an Extended DNS Error, only where it is told to log the reasons
too (`log-servfail`), so the client is told none. Which resolver is out of
reach the machine's claims say, asking each resolver themselves over TLS,
`dns:reaches/<address>`; a running machine says it nowhere yet (roadmap
M7.89).

**A second wall behind the configuration.** Whatever a hole of the next
such kind would send, the [firewall](firewall.md#hardening) keeps it in:
what Unbound's account sends to port 53 by a way out reaches only the
servers its configuration names for it in the clear -- the project's
resolvers, and `dns.upstream` where `dns.tls_name: none` says so -- and
anything else is dropped, counted in `clear.unbound` and logged
`atomos-in-the-clear unbound.service:` (REQ-FIREWALL-217). The claim
`firewall:resolver_walled` reads the wall and its counter as they stand
and holds that the resolver sent it nothing to hold; that the wall drops
what such a hole would send is the kernel's word in the ruleset's
evaluation oracle.

A client refused by the name it asked is told so by that flag alone, and one
refused for an address in the answer by nothing at all: Unbound 1.26
attaches no Extended DNS Error (RFC 8914) to an answer a response policy
decides, by name or by address, under the action atomos writes
(`rpz-action-override: nxdomain`; the others were not measured), nor to any
refusing `local-zone` type -- measured with the pinned 1.26.3 and `ede: yes` ([measurement
0374](../measurements/0374-extended-dns-errors-from-unbound-to-chromium.md),
roadmap M5.199; [NLnet Labs' issue
1191](https://github.com/NLnetLabs/unbound/issues/1191) asks for it). It
says why where it has a reason of its own (below, under Hardening).

## Parameters

Unbound has no block of its own. What it writes follows from these fields,
documented in full on the [`networks`](networks.md#parameters) page and in
[the schema](../schema/README.md#where-this-machine-asks-about-everything-else):

| Field | What it becomes here |
| --- | --- |
| `networks.network` of a `provider` network | The file name `10-<name>.conf` and the view's name |
| `networks.role` | Whether a network is served at all. A `consumer` network gets no file |
| `networks.address` | This machine's address **without** its prefix length, which Unbound binds, and the subnet, which it answers |
| `networks.subdomain`, with `domain` -- or `networks.name` for a network with a pool and no subdomain | `local-zone: "<subdomain>.<domain>." static`, and the machine's name under it |
| `hostname`, or the build's name | The machine's names in each network's file and view |
| `dns.upstream` | One `forward-addr` each. Unbound asks a zone's forwarders by their measured round trip, not in the order written: none is a fallback for another |
| `dns.tls_name` | Asked over TLS 1.3, as [above](#over-tls) |
| `dns.dnssec` | `false`: `module-config: "respip iterator"`, no anchor, every answer passed on unchecked; the claims `dns:validates` and `dns:refuses_forgeries` are not made, `dns:passes_answers_unchecked` is, at the line, and every build warns, [`dns-without-dnssec`](../warnings/dns-without-dnssec.md) (Q-151, Q-220). Absent, every answer is checked; `true` is the standard written, and refused |

Decided here, and not fields, because none has an answer a person would look
up:

- **A network is answered on its own address, bound before it is there.**
  `ip-freebind` binds the address the network will have: the network phase can
  give it after Unbound starts, and a socket bound to an address that went and
  came back is still bound when it is back -- the fault dnsmasq's
  `bind-dynamic` had ([measurement 0058](../measurements/0058-a-cable-pulled-out.md)).
- **The names we serve are ours.** A served subdomain is a `static` zone: a
  name under it is answered here or refused here, never asked of the internet.
  A network with a pool has one whether it declares it or not -- its name --
  so that a lease's name is never directly under the project's domain, where
  a client calling itself `mail` would shadow the public name
  ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)).
- **These resolvers and nothing else.** `forward-first: no`: when the named
  resolvers do not answer, Unbound does not resolve from the root by itself,
  which would be servers nobody named.
- **A record lives five minutes** (`300`): a lease that moved is answered
  anew within that.

## Prerequisites

- **Runs after** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md) and [`apt`](apt.md).
- **Reached only through [`networks`](networks.md).** A machine with no
  `provider` network has no Unbound at all. The check step refuses a
  `provider` network without a `dns` block on a machine with a way out.
- **No device needed.** Unbound binds addresses, not interfaces, and binds
  them before they exist: it starts on a machine built without its wiring and
  answers on the loopback at once.

## Declared ports

Unbound declares nothing itself; [`firewall`](firewall.md) derives these from
`role: provider` and writes them into `/etc/nftables.conf`
([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)):

| Port | For | Opened on | Limit, per client |
| --- | --- | --- | --- |
| 53/udp | The resolver | The interface of each `provider` network | 200 a second, by source address, every packet counted |
| 53/tcp | The resolver, for an answer too long for one packet | The same | 200 a second, by source address |
| 853/tcp | The resolver over TLS (RFC 7858), which the project's machines ask it by (Q-634) | The same | 200 new connections a second, by source address |

The machine reaching its own resolver on `127.0.0.1` needs no opening. None of
these faces outward: the check step refuses a `provider` network the internet
is behind. Unbound's own `access-control` answers each network's subnet alone
and refuses every other source, beneath the ruleset.

On a member of a cluster ([k3s](k3s.md), roadmap M5.245) the pods ask it
on the member's address on the cluster's network, 53/udp and 53/tcp: let
in from the pods' bridge `cni0` and the pods' range `10.42.0.0/16` alone,
and answered to that range and to the member itself there, in
`/etc/unbound/atomos.d/20-pods.conf`, which binds the address and answers
the member unless the member serves that network already, whose own file
does both.

## Hardening

**The daemon runs confined, under a unit of atomos's own** (Q-091, amended
2026-12-23: the owner's rule of 07:20 that one description per program makes
the unit, and the ban on a `+` prefix of 07:45). Debian's unit hardens nothing
-- `systemd-analyze security` scores it 9.4 -- and ran its reload as root
outside every sandbox (`ExecReload=+/bin/kill -HUP $MAINPID`) and its helper as
root around every start; it is not unpacked, nor the package's other unit,
its helper or its System V script, which ran the same helper. The [unit module](systemd-unit.md)
writes `/etc/systemd/system/unbound.service` from the module's one description
(`unbound::unit`), under the baseline every unit of atomos's carries:

- **Its own account from its first instruction.** `User=unbound`, with
  `CAP_NET_BIND_SERVICE` ambient and nothing else in its bounding set: no
  moment as root, and no capability to change its user, its group or a
  file's owner. Its configuration says `username: ""`: there is nobody to
  become. Debian's package makes the account.
- **Its control socket its group's.** `RuntimeDirectory=unbound` is made
  `unbound:unbound`, mode 0750; Unbound makes `/run/unbound/control` its own
  and its group's to write (0660) whatever the umask, so that the service
  that names the leases and the loader of the threat feeds reach it as
  members of the group, and nobody else does -- but root: on a test image
  the test daemon, which runs as root, tells it a breaker's zone and what
  the claim that nothing leaves in the clear asks (`flush-infra`,
  `list-auth-zones`), and nothing widens the rule for it. The directory goes with each
  run (no `RuntimeDirectoryPreserve=`): Unbound makes the socket anew at
  every start, and the unit module keeps a runtime directory only for a
  oneshot whose last word is read after it ended. Nothing of DNS over TLS
  lies there: the front reads its certificate and key from its own
  credentials.
- **Started again after every failure**, a second after the first and up
  to a minute apart after, for as long as it fails, and never given up
  (`Restart=on-failure`, `RestartSteps=`, `StartLimitIntervalSec=0`): a
  passing fault -- a packet that crashed it, an address not there yet -- must
  not leave the networks it serves unanswered for good, nor a version on
  trial fall back for it.
- **Ready when it says so** (`Type=notify`), and **reloaded by atomos's own
  program** (`ExecReload=/usr/lib/atomos/atomos-unbound-reload`, as its own
  account, [decision 0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md)).
  It tells Unbound `reload` over the control socket by atomos's own client,
  and then asks its `status`. Unbound answers the reload with `ok` before it
  reads anything -- it leaves its loop after the answer, reads its
  configuration, builds everything again and says `RELOADING=1` and
  `READY=1` on the way (`daemon/remote.c`, `do_reload`, of 1.26.3) -- while
  its control socket stays open: the status is accepted and answered only by
  the loop that runs with the configuration read again. So a `systemctl
  reload` returns once Unbound serves the new configuration, by Unbound's
  code rather than by a race: Debian's `unbound-control reload` returned at
  the first answer, which systemd outran 30 times of 30 in measurement 0225
  and which no order of Unbound's promised.
  [Measurement 0441](../measurements/0441-unbound-s-reload-by-atomos-s-own-program.md)
  holds it to the pinned Unbound with 60,000 records, the program built and
  run as the unit runs it: it ended after `RELOADING=1` and `READY=1` in 30
  reloads of 30, the status naming the modules read anew, where `reload`'s
  answer alone came before `READY=1` in 30 of 30. What is told Unbound after its configuration is told it again
  after every reload all the same, since a reload forgets it: the names of
  the leases are, by `atomos-lease-names`'s own reload, a job systemd queues
  once Unbound's is done and counts done once every name was told again
  ([kea](kea.md#the-names-of-the-leases)) -- after `systemctl reload
  unbound` returns, the names are gone for that one round, and answered
  again once systemd's job queue is empty. No image carries
  `unbound-control` (dpkg `path-exclude`, the claim
  `hardening:not_shipped/unbound_control`), so no reload goes past systemd.
  **A changed property:** a configuration Unbound cannot parse now ends
  the resolver at the reload. Debian's program parsed the configuration
  itself before it told Unbound, refused the reload, and Unbound answered
  on with the configuration it had; atomos's reads none and starts no
  program (the client reads no configuration, decision 0313). The reload
  fails, its line naming the configuration and the directory of its
  fragments (`/etc/unbound/atomos.d`), and Unbound's own words, the file
  and the line it could not parse, stand before it in the unit's journal
  (measurement 0441); systemd starts the resolver again as after any
  failure, and it comes up once the file is mended. Accepted by the
  coordinator's ruling of 2026-12-26 (decision 0313, its amendment): every
  line of the configuration is written by a typed generator, this
  module's, and `unbound-checkconf` reads what it writes in the modules'
  oracles -- every shape the build serves, and every breaker's fragment;
  a writer at run time, the Network Manager's split DNS to come (roadmap
  M21.10), writes through the same generator.
  `Type=notify-reload` is not used: Unbound 1.26.3 says `RELOADING=1`
  without the `MONOTONIC_USEC=` systemd matches it to its signal by, and
  systemd 257 waits for a reload it is never told of; a signal sent by the
  unit returns before the configuration is read
  ([measurement 0225](../measurements/0225-unbound-as-its-own-account.md)).
- `AF_UNIX`, `AF_INET`, and `AF_NETLINK`, over which it lists the machine's
  addresses (`getifaddrs`) before it binds the ones its configuration names
  -- without it, Unbound refuses to start; no IPv6, which is off as a stack;
  a `/dev` of its own; it writes nothing.

That scores 1.7, and the ceiling is 1.9 -- the same unit started as root
scores 2.0, and with what becoming its own account took before, 2.1: an
oracle holds Debian's unit over the ceiling and atomos's under it offline,
another runs Unbound as its unit runs it and reaches its socket as a member
of its group, through a reload by `atomos-unbound-reload` as its unit runs
it, where a stranger is refused, and the claims
`hardening:confined/unbound.service` and `hardening:running/unbound.service`
ask the running machine, and `hardening:own_unit/unbound.service` that
systemd reads atomos's unit and nothing of Debian's is there. A build of a
router from Debian's archive is asked the same of its image (the network
test `resolver_unit`).

What the files apply:

- **Each network answered on its address, to its subnet.** What a client is
  not on, it is not answered from.
- **No rebinding**, where every resolver is on the internet -- at no
  address of a network of somebody's own, private, shared or link-local:
  `private-address` for every network that IANA's special-purpose and
  address space registries mark not globally reachable and that names the
  machine or a network of somebody's own, drawn from the one scope table by
  its scopes (decision 0364): RFC 1918's three, RFC 6598's and link-local,
  and those no answer from the internet names honestly either -- "this
  network" and the loopback, at which a browser reaches the machine itself,
  IANA's own blocks of special purposes but the anycast it routes, the
  documentation's and the broadcast address; and IPv6's in an AAAA answer,
  as dnsmasq refused them (Q-570) -- the unspecified address, the
  loopback, every IPv4-mapped address (which a dual-stack socket reaches
  over IPv4), link-local, the former site-local, unique local and the
  documentation's two -- strips an answer from upstream that names one --
  not the benchmarks' networks, multicast or reserved space, which are
  nobody's network, and in the first of which the test world stands its
  servers -- which is how
  a page in a browser on a served network is pointed at something behind
  the firewall. The record goes
  before the answer is validated: a signed answer stripped of it is bogus,
  and a client is told SERVFAIL; one that asks with checking disabled
  (`+cd`) is told NOERROR, and no address. An office's own
  resolver answers with its private addresses as a matter of course; with one
  in the list, the file says why it is not refused instead.
- **A reverse question about a private address is answered here.** Unbound's
  own default zones (RFC 6303) answer them without asking anybody, and serve
  the reverse of the networks it runs from their records.
- **Nothing said about itself**: `hide-identity`, `hide-version`.
- **Why an answer is what it is, said to the client that asked and to
  nobody else**: `ede: yes` puts an Extended DNS Error (RFC 8914) into the
  answer where Unbound has a reason -- a client of no network this machine
  serves is refused with 18, Prohibited; a forged answer with 6, DNSSEC
  Bogus; a signed answer stripped of a private address with 10, RRSIGs
  Missing -- and `dns-error-reporting: no`, Unbound's default said so that no
  default moves it, sends no report of a failure (RFC 9567) to the agent a
  zone names, who would learn from it what was asked here: measured, a
  forwarding Unbound told `yes` asks its upstream for
  `_er.1.<name>.<code>._er.<agent>` after such a refusal, and told `no` asks
  it nothing but the names its clients' questions need (roadmap M5.199,
  [measurement 0374](../measurements/0374-extended-dns-errors-from-unbound-to-chromium.md)).
- **Every hardening option said, not left to a default** -- as the EDNS size
  is, so that no default moves it: `harden-glue`, `harden-dnssec-stripped`,
  `harden-below-nxdomain`, `harden-unknown-additional`, `harden-short-bufsize`
  and `harden-large-queries` (a query over 512 bytes, which no client of a
  served network sends, dropped); `unwanted-reply-threshold: 10000000`, which
  clears the caches under a flood of forged replies; `aggressive-nsec`, which
  answers from a signed denial without asking again.

**The front runs as an account of its own**, `atomos-resolver-tls` -- the
one the firewall lets reach Unbound's port of it -- with no capability at all, a `/dev` of the pseudo devices alone and the loopback its
one reach (Unbound's port there); its sockets are systemd's, open to the
served networks alone. Its `systemd-analyze security` exposure is held to
the ceiling its unit says, which the unit builder derives from its walls
([the exposure each unit says](systemd-unit.md#the-exposure-each-unit-says);
Q-634).

What it does not do: ship Debian's `unbound.service`, its
`unbound-resolvconf.service`, its `unbound-helper` or its
`/etc/init.d/unbound` beside its own -- dpkg does not unpack them, which is
no removal
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)). The rate
limit is the firewall's. A name without a dot is forwarded like any other
(dnsmasq's `domain-needed` kept it): the root answers it `NXDOMAIN`, and the
resolver the operator named sees it.

Debian builds Unbound with its Python module, so `libpython3.13` and Python's
standard library come with it on every machine that serves a network --
loaded, and never given a script: an interpreter's library a router does not
use at run time, beside Q-402's rule that such things leave an image.

**AppArmor.** Debian ships a profile for Unbound, which images do not load
yet ([M4.9](../planning/roadmap.md)); when they do, it has to let
the service that names the leases and the loader of the DNS threat feeds,
each speaking the control protocol by atomos's own client (decision 0313),
reach the socket, and Unbound read the feeds' zones,
`/var/lib/atomos-feeds/*.rpz`.

## Cut to atomos

**Checked:** 2026-12-14; 2026-12-25 for Extended DNS Errors (M5.199)

What was read:

- Unbound's [unbound.conf(5)](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html)
  and [unbound-control(8)](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html)
  for 1.26, the version Debian 13 ships, and Debian's unit and helper;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, whose word on a DNS server is to run it where it is needed (2.2.x);
- [DNS Flag Day 2020](https://www.dnsflagday.net/2020/), for the size of an
  answer; RFC 6303 and RFC 6761, for the zones Unbound answers itself;
- the cryptography standard's outbound default (O10) and
  [decision 0066](../decisions/0066-post-quantum-key-exchange.md), for TLS.
- RFC 8914 (Extended DNS Errors) and RFC 9567 (DNS Error Reporting), for
  what an answer says of its reason and to whom.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | Validating, against `dns-root-data`'s static keys (Q-151, Q-191) | A forged answer is refused, for the machine and for every client it serves. Unbound refuses an unsigned answer where the zone above says it is signed, as dnsmasq's `dnssec-check-unsigned` did (Q-234) |
| Security | `private-address` where every resolver is on the internet | As dnsmasq's `stop-dns-rebind` |
| Security | TLS 1.3 alone, the 256-bit suites, the post-quantum groups alone, the highest first | The cryptography standard's outbound default (O10), as for every client of atomos's |
| Privacy | `ede: yes`, `dns-error-reporting: no` | The reason for an answer goes to the client that asked, in the answer, and to nobody else (RFC 8914; RFC 9567's reports off) |
| Stability | `ip-freebind` | Bound before the network's address is there, and still bound when it comes back (measurement 0058) |
| Stability | `edns-buffer-size: 1232` | Unbound's default since 1.12, written so that no default moves it: an answer that would be fragmented is one a firewall may drop |
| Speed | Unbound's own caches, 4 MiB of messages and 4 MiB of records | They kept every one of 2,000 names, as dnsmasq's 10,000 did; Unbound takes 17.5 MB at rest and 18.7 MB after them, against dnsmasq's 4.4 ([measurement 0094](../measurements/0094-unbound-and-kea.md)) |

**No clock gate yet.** A machine whose clock is far behind -- a dead clock
battery, an image weeks old -- refuses signed answers until the clock is set;
the time service asks the names of its servers with checking disabled (RFC
4035 section 3.2.2), which its key exchange's TLS makes harmless, so the
clock is set all the same ([decision
0207](../decisions/0207-the-time-service.md)). A machine whose resolver
asks every name of the project's resolvers over TLS cannot have even
those names answered while its clock is behind the router's certificate:
its time service asks the project's resolvers itself, over TLS, their
chain judged by the image's date until the clock is set (*Names over TLS*
in the same decision). dnsmasq was no
different: its `dnssec-timestamp` file began at 2015, behind every clock an
image starts from (Q-244), so it checked times from the start too. Unbound can
be told to ignore signatures' times (`val-override-date: -1`) until the clock
is set and then read its configuration again; that is not built.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/networks.rs` runs the planner
and the modules against an in-memory image:

| Assertion | Why it is there |
| --- | --- |
| `10-private.conf` says `interface: 192.168.10.1` and `access-control: 192.168.10.0/24 allow`, and does not mention `external` | Answered on the network it serves, to it, and no other |
| A network an access joins is served by the same file as without: its peers hold its addresses | Unbound answers an address, not an interface |
| `local-zone: "lan.office.example.com." static` | Our names are answered here |
| A second network's file binds its own address and says nothing of the first | Each network's own |
| The view holds `<host>.`, `<host>.lan.office.example.com.` and `<host>.office.example.com.` as `192.168.10.1`, `view-first: yes`, `access-control-view`, and the reverse | The machine's name is its address on the network that asks |
| A `consumer` network gets no file; one `10-` file for one `provider` | Not served |
| `forward-first: no` and a `forward-addr` per resolver, no `strict-order` | These resolvers, and nothing else |
| Its configuration reads `atomos.d` alone, with a pool or without | What atomos writes, and nothing Debian left beside it nor anything another service writes |
| `private-address` for every network of the machine's or somebody's own, and every other the registries mark not globally reachable that dnsmasq refused; not with an office's resolver, with the reason | Rebinding refused where it is an attack |
| Every `harden-*` option, `unwanted-reply-threshold` and `aggressive-nsec` said | No default moves them |
| `ede: yes` and `dns-error-reporting: no` said | The reason for an answer goes to the client that asked, and to nobody else |
| `infra-keep-probing: yes` and `infra-cache-max-rtt: 12000` | A resolver that failed while the way out was gone is asked again within seconds of its return, after a reload too ([above](#when-a-way-out-comes-back)) |
| The anchor file, or `module-config: "iterator"` and no anchor | Checked unless the configuration says not |
| `forward-tls-upstream`, `@853#<name>`, the bundle, TLS 1.3 and the suites; the groups left to the machine's `openssl.cnf`; none of it in the clear | DoT, as the cryptography standard has it; the groups are the machine's, `atomos_cryptography::tls::GROUPS` |
| When the sandbox refuses to install anything, `unbound.conf` is not written; a tree that will not take a file names it | A configuration for a program that is not there is a file nothing reads |
| A step that reaches this module is refused, naming `unbound::serve` | It contributes no steps |

**Oracles.**

Each runs Debian's own programs at the versions an image installs, from the
pinned packages laid over `/usr` and `/etc` in a namespace of the test's own
([decision 0077](../decisions/0077-oracles-from-pinned-debian-packages.md)).

- `unbound_reads_every_file_this_build_writes_for_it`: `unbound-checkconf`
  reads six shapes -- pools, a network without one, an access,
  over TLS, unchecked, a router with no way out and one with neighbours on two
  networks -- each with the test world's key beside the root's, in a mount
  namespace that puts the files where the configuration says.
- `every_breaker_of_the_resolver_leaves_a_configuration_unbound_reads`: each
  claim's breaker that tells the resolver a fragment of its own
  (`zz-atomos-broken.conf`) -- the validator left out, a feed's canary or
  version answered -- laid beside what the build wrote, checked and taken
  away one at a time: a breaker Unbound refused stops the resolver, and
  every claim after it fails for that alone (stage 3 at 28ae9d3e).
- `a_client_s_lease_is_named_as_kea_hands_it_out`: Unbound, Kea and the
  service that names the leases running as the router's, a DHCP client on a
  wire to them, `dig` asking: a lease's name, its whole name and its address
  in reverse; a lease asking for the router's name, `com` or
  `www.example.org` named nothing; the name answered again after a reload and
  after a restart; and gone with the lease ([`kea`](kea.md#tests)).
- `unbound_asks_over_tls_as_the_build_says_or_not_at_all`: the
  [TLS](#over-tls) the build writes, against an upstream of the test's own in
  eight shapes.
- `unbound_answers_soon_after_its_way_out_returns` (`way_out_returns`):
  what the build writes, Unbound reloaded once after its start as the
  image's boot reloads it,
  over TLS to a world of the test's own across a pair of cards, a client
  asking a new name five times a second, the way out cut and given back
  ([above](#when-a-way-out-comes-back)): the first right answer within two
  seconds of a 10 and a 60 second hole, within the probe's delay, 18 s,
  where the resolvers refused every connection for a minute -- a debt
  until the Network Manager's telling ships (M21.27,
  `ci/test-durations.tsv`); one resolver
  gone alone, two answers lost at most and every answer right after the
  return; nothing to port
  53 and at most four connections a second. The breakers: Unbound's
  defaults, the mend taken out, answer nothing right in the twenty seconds
  after the refusing minute, nor does a cap of two seconds, which the
  reload leaves unprobed; told what the Network Manager tells it, right
  within two seconds again.
- `unbound_asks_nothing_in_the_clear_while_its_resolvers_over_tls_are_out_of_reach`
  (`threats`): the club's router, its resolvers over TLS resetting every
  connection and no feed fetched, asked for a name beneath each of its zones
  of a policy's and one of the world's, the kernel counting what leaves its
  uplink: every name beneath the zones `NXDOMAIN`, logged as absent, and
  forwarded were it resolved (`unbound-control lookup`), the world's
  `SERVFAIL`, with no reason told the client and nothing of it in the log,
  and not one packet to port 53; the feed fetched and its zone read again, its canary
  its own refusal ([Response policy
  zones](#response-policy-zones)). Before the cover, 67 packets left for the
  root's servers.
- `the_breaker_of_nothing_in_the_clear_sends_a_question_to_port_53_from_a_desk_that_forwards_all`
  (`networks`): the desk that joins a project, every name forwarded over
  TLS, under the cut `dns:nothing_in_the_clear` makes -- port 853 reset,
  port 53 counted: honest, nothing to port 53 and the world's name answered
  `SERVFAIL`, the same whether port 53 drops or refuses; with the claim's
  breaker run as the daemon runs it, the name forwarded to port 53 of the
  address it forwards to, counted, and, refused at once, answered all the
  same -- and so to an address of IPv6's, and over TCP of either family --
  so that the claim fails by its count and never by a resolver gone
  silent. A zone of a policy's, the
  breaker before, went over TLS on such a desk with every other name, and
  the claim held while broken (the protection matrix, 2027-01-01).
- `a_machine_s_own_resolver_asks_the_project_s_over_tls_under_its_name_and_nothing_in_the_clear`
  (atomos-testd, an oracle and a property): over the lab's machines with a
  resolver of their own, the project's names asked of the project's
  resolver over TLS under its name and nothing to its port 53 -- counted by
  nftables as TLS by its record type, the first byte of a segment to port
  853 a handshake's (`0x16`, RFC 8446 section 5.1), so that DNS in the clear
  on port 853 is never taken for TLS. Its breakers -- a certificate for
  another name, no listener on port 853, the project's root missing -- are
  each a SERVFAIL with nothing asked in the clear, and Unbound's
  infrastructure cache, read by the runtime entry's own reader
  (`infra_failures`), judged a fault, and fine once mended.
- `the_router_answers_over_tls_under_its_name_as_it_answers_the_same_client_on_53`
  (atomos-resolver-tls, an oracle): the front before Unbound
  ([above](#the-front-atomos-resolver-tls)), each answer over TLS the same
  as on port 53 from the same address, and a second certificate read at
  its next start.
- `cut_off::a_router_whose_resolvers_refuse_it_from_its_first_boot_says_no_name_in_the_clear`
  (QEMU, `atomos-cli`): the wired router, its feeds Feodo Tracker's and
  Spamhaus DROP's, booted with the prober as its world, whose resolvers
  answer in the clear alone, so that every connection to port 853 is refused
  from the router's first frame on and no feed is fetched: neither resolver
  reached, `dns:nothing_in_the_clear` held, and QEMU's capture of its way
  out, from its first boot through Unbound's start and every claim asked,
  judged by `traffic:encrypted`'s classification with no finding.
- `way_out_returns::a_router_s_resolver_answers_within_the_probe_s_delay_of_its_way_out_s_return`
  (QEMU, `atomos-cli`): the wired router, its world the prober, its way out
  cut three times -- the world's end of the wire unplugged, so that the
  router keeps its carrier and what it sends reaches nobody, and past the
  world's minute-long lease loses its address -- for 10, 60
  and 300 seconds while `dns:answers_for_the_world` is asked all along and
  fails; each time the wire is back, `networks:up/uplink` asked until the
  address is back from the world's DHCP server, and from then
  `dns:answers_for_the_world` held within each cut's own bound: 2 s for
  the ten-second cut, which keeps the address (the oracle's `hole-10`;
  0.21 s to 1.02 s in QEMU), and the probe's delay, 18 s (REQ-UNBOUND-23),
  for the cuts that take the address too, answered whenever the next probe
  goes -- 2.82 s after five minutes in one run; the two seconds for these
  come with the Network Manager's telling (M5.248 and M21.27, by
  2027-01-31; [above](#when-a-way-out-comes-back)). Its breaker:
  Unbound's defaults, the mend taken out, answer nothing right in the 30 s
  after the five-minute cut (measurement 0440).
- `the_names_a_router_answers_fail_from_the_network_while_their_breakers_hold`:
  the router's Unbound across a pair of cards from a client on its network,
  told a lease's name as the service that reads Kea's leases tells it,
  asked with `dig` for its neighbour's name and whole name and for the
  names of the operator's tests -- held by the network's view, or not, to
  resolve or not: the answer, then `NXDOMAIN`, or the one address, while
  each claim's breaker holds, then the answer again once mended, and the
  view as it was written; and asked at the router's address on a network
  it does not serve, by a client there, answered by no resolver at all.
- `a_machine_s_own_name_is_answered_by_the_router_as_its_claim_asks`: the
  `networks:named` claim, asked across a pair of cards of a router running
  Unbound, broken and mended.
- `unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed`
  (the [threats](threats.md) module's): the router's Unbound on what the
  build wrote, asked by `dig` from each network it serves and from a stranger
  on a network it does not serve, which is refused and told why, Extended
  DNS Error 18, Prohibited; its breaker, `unbound-control set_option ede: no`,
  and the stranger is refused unexplained; and an operator's test that a
  listed name is not answered on `lan`, broken by its breaker -- answered
  from the view, before the feeds' zones -- and refused again once mended.
- `unbound_validates_the_world_it_forwards_to_and_refuses_it_under_another_key`
  (`atomos-testd`): an Unbound as every machine runs it, forwarding to the
  world the prober serves -- authenticated answers and denials, the forged
  name refused, rebinding refused -- SERVFAIL checked, and NOERROR without
  the address unchecked, as `dns:refuses_rebinding` asks -- and nothing
  passed on under another key; each refusal with its reason, 6 for the
  forgery, 10 for the stripped answer, also from the cache in the order the
  claims ask, and, told `ede: no`, without it.
- `unbound_validates_and_reports_a_refusal_to_no_agent_its_answer_names`
  (`atomos-testd`): the world's forged answer names an agent for error
  reports (RFC 9567, option 18); the resolver refuses it with its reason,
  and the world is asked for nothing but the names the client asked, the
  zones above them and the resolver's signal of its keys (RFC 8145). Its
  breaker, `dns-error-reporting: yes`: the world is asked for
  `_er.1.bogus.example.6._er.agent.example`.

**Derived claims.** Asked on the running machine
([§7](../../CONTRIBUTING.md#expectations-derived-from-the-configuration)):

| Claim | Level | What is asked |
| --- | --- | --- |
| `networks:served/<network>` | L1 | `10-<network>.conf` says `interface: <address>` |
| `networks:subdomain/<network>` | L1 | `10-<network>.conf` says `local-zone: "<subdomain>.<domain>." static`, the subdomain the declared one or the network's name where it has a pool |
| `dns:upstream/<address>` | L1 | `unbound.conf` says `forward-addr: <address>`, with `@853#<name>` over TLS -- on a machine that asks the project's resolvers alone, each of them so under its name on the network it shares |
| `dns:asks_nowhere_else` | L1 | `unbound.conf` says `forward-first: no` |
| `dns:asks_the_project/<zone>` | L1 | Where the machine runs its own resolver and is on networks the project's machines run: `unbound.conf` forwards `<zone>` -- the instance's domain, or a reverse zone of such a network -- to exactly the resolvers of those machines that answer it, `forward-first: no`, `forward-tls-upstream: yes`, each `forward-addr: <address>@853#<name>` under its name on the network the two share (M5.132) |
| `dns:served_over_tls/<network>` | L4 | Where the machine runs networks under the instance's domain: on port 853 of its address on `<network>`, a TLS handshake answered with a certificate that chains to the project's root and is for the machine's name there -- the pair's on a pair -- checked by the prober with the root alone (`tls`, [the daemon](../boot/testd.md#as-the-prober)). Broken by the port refused on its way in |
| `dns:served_over_tls_audited/<network>` | L4 | And what port 853 shows a client there, audited by the daemon's own TLS checker as every TLS server of the machine's is (Q-249), met as a client of DNS over TLS meets it, `dot` offered by ALPN: TLS 1.3 alone, the key agreed in the hybrid X25519MLKEM768 with a client that offers atomos's groups ([decision 0066](../decisions/0066-post-quantum-key-exchange.md)), a client without the hybrid still served, `dot` agreed, no suite with a short tag nor a group under 128 bits, a certificate for the name within its lifetime and of a key strong enough, chained to the instance's root where the test was handed it (`tls-audited`, [the checks](../boot/testd.md#a-tls-server-audited)). Broken by the port refused on its way in |
| `dns:proxied_frames_martian/<setting>` | L2 | `accept_local`, and `route_localnet`, a claim each: the setting 0 on every interface -- `all`, `default` and each the kernel holds -- as the test daemon reads it (`kernel-setting`), so that a frame a packet socket writes for the loopback, past every wall of Unbound's port of the front, is a martian. Broken as its kind is, another value on the last interface the name matches |
| `dns:answered_over_tls/<network>` | L4 | On each network the machine serves DNS over TLS on: its name there asked over TLS of its address there by the test daemon itself (`resolved-over-tls`), the front's certificate proving the name against the machine's store, and answered with that address, as the network's view answers it; a response code, an empty answer or another address is said whole. Broken by the machine's resolver stopped: the front takes the question, reaches no Unbound, and closes the connection unanswered |
| `dns:served_over_tls_given` | L1 | The keyring's table `/etc/atomos/credentials.d/atomos-resolver-tls` holds the line that issues `atomos-resolver-tls.service` its certificate, `dns.pem`, and key, `dns.key` |
| `dns:over_tls` | L1 | Asked over TLS: `forward-tls-upstream: yes`; its version and suites are the machine's, which `system:openssl-policy` asks ([`openssl`](openssl.md)) |
| `dns:nothing_in_the_clear` | L4 | Asked over TLS: for the claim's moment, what leaves for port 853 refused at once (a reset) and what would leave for port 53 counted and refused at once -- a datagram by ICMP's port unreachable, a connection by a reset -- kept from the wire, in a table of nftables' of its own -- the project's resolvers' as any other's, since it asks them over TLS too; Unbound started again under the cut (`systemctl restart`), the time its start took and whether every name was answered said beside the count; a name it does not hold asked beneath every zone Unbound lists (`atomos-testd list-auth-zones`, its `list_auth_zones` over atomos's own client), and one of the world's, each answered; nothing counted; the table taken away, Unbound read again and its infrastructure cache flushed (`atomos-testd flush-infra all`, its `flush_infra all`: a reload keeps it, and with it both resolvers out of reach for 900 s) on every way out, two minutes at most; a question that left is answered all the same and fails it by its count alone, never by a resolver gone silent. Broken by the world's name forwarded in the clear, to port 53 of the first address the resolver forwards to, of either family, or of the name's own address in the world where it forwards to none, the resolver read again: a question leaves on every machine given the claim, one that forwards every name over TLS among them |
| `dns:the_machine_asks_itself` | L1 | `/etc/resolv.conf` says `nameserver 127.0.0.1` |
| `dns:answers_on_the_loopback` | L1 | `unbound.conf` says `interface: 127.0.0.1` |
| `dns:answers_its_own_name` | L3 | With no way out: its own name answered (Q-268). Broken by stopping Unbound |
| `dns:refuses_the_world_at_once` | L3 | With no way out: `a.root-servers.net` answered `REFUSED` at once. Broken by telling Unbound, for a moment, to forward that name to a port of the loopback -- an address it never asks (`do-not-query-localhost`), so the name is answered `SERVFAIL` at once instead |
| `dns:resolves_through_itself` | L3 | `dig localhost` through `/etc/resolv.conf`: `status: NOERROR`. Broken by stopping Unbound |
| `hardening:confined/unbound.service`, `hardening:running/unbound.service` | L3 | Under 1.9, and active |
| `hardening:own_unit/unbound.service` | L3 | systemd reads the unit from `/etc/systemd/system/unbound.service`, as `unbound`, reloaded by `/usr/lib/atomos/atomos-unbound-reload`, nothing run before its start or after its stop; none of Debian's units, its helper or its System V script on the machine. Broken by a command run before its start, laid over the unit by a drop-in |
| `hardening:not_shipped/unbound_control` | L2 | Neither `/usr/sbin/unbound-control`, `/usr/sbin/unbound-control-setup` nor munin's plugin that runs it (`/usr/share/munin/plugins/unbound_munin_`) on the machine: atomos's own client tells Unbound (decision 0313). Broken by a program put where Debian's was, and taken away again |
| `dns:reaches/<address>` | L4 | `dig @<address> a.root-servers.net` -- over TLS with the name checked, but where `dns.tls_name` is `none` -- answers `198.41.0.4`; of a project's resolver a machine asks alone, its own name, answered with its address on a line of its own (`dig +short`, `grep -x`: `dig`'s own words where nothing answers name the address too), over TLS with its name checked against the project's root (`+tls-ca`) -- answered whether or not it has a way out (Q-268); over TLS to a resolver of `dns.upstream`, where anything can set the clock, asked once the boot's wait for it (`atomos-time-wait.service`) is over, as its manager says it (`once-started`, 200 s at most), since a certificate is checked by the clock. Broken by dropping port 53, or 853, to it |
| `dns:resolves_by_the_project` | L4 | On a machine that asks the project's resolvers alone: the first one's own name, asked as every program on the machine asks it -- of its own resolver, which asks the project's over TLS for every name -- answered with the address of one of the project's resolvers (`dig +short`, every line an address): the whole chain at once, which `dns:reaches/<address>`, `dig` straight to the resolver, passes by. Broken by the machine's resolver stopped |
| `dns:answers_for_the_world` | L4 | The same through this machine's resolver, asked anew: what it kept of the name forgotten first (`flush <name>`, through atomos's own client of the control socket, `answers-anew`), so that it holds only where the resolver reaches its servers now. Asked again after each of `atomos test`'s disturbances of a way out (its provider hung up, its cables pulled, the world's resolvers gone), the claim that a way out cut and back leaves the resolver answering ([above](#when-a-way-out-comes-back)) |
| `dns:validates`, `dns:refuses_forgeries` | L4 | `ad` on an answer; for `bogus.example`, its forged address with checking disabled (the CD bit, RFC 4035, section 3.2.2) and `SERVFAIL` without -- a `SERVFAIL` alone is said by a resolver that reaches nothing as well. Broken by leaving the validator out, for a moment, `module-config: "respip iterator"`: the response policy zones need `respip`, and without it Unbound refuses its configuration |
| `dns:explains_refusals` | L4 | Where it validates: `bogus.example`, asked as a client asks it, is refused with its reason in the answer, `; EDE: 6 (DNSSEC Bogus)` (RFC 8914, roadmap M5.199) -- which only a resolver that reached the world's forgery and refused it for its signature says. Broken by telling Unbound `ede: no`, its validation kept |
| `dns:authenticated/<network>/A`, `dns:authenticated/<network>/TLSA` | L4 | Where it validates, from each network it serves, as a client that checks nothing itself asks it: `dane.example`'s address and its TLSA record of DANE (`_443._tcp.dane.example`, RFC 6698), each asked with DNSSEC's bit, answered with the signature over them and marked authenticated (`ad`) -- TR-03148-P's procedures TP.G.4.1 and TP.G.5.1. Broken as `dns:validates` is, the validator left out |
| `dns:unpredictable` | L4 | Where it asks in the clear (`dns.tls_name: none`) and serves a network: 200 names never asked before beneath the world's `unsigned.example`, a zone delegated and not signed, asked from that network below the firewall's limit on one client's questions, are each asked of the world from source ports and with IDs RFC 5452 holds a resolver to, as the world's resolver saw them -- 95 in a hundred distinct, the ports over half the range the module lets it use, none outside it, no step repeated (TR-03148-P's procedure TP.G.3.1). Broken by telling it one source port alone, `outgoing-port-permit` the range's first after every port avoided |
| `dns:passes_answers_unchecked` | L2 | Where `dns.dnssec: false`: the modules Unbound runs, as `unbound-checkconf -o module-config` reads its configuration, hold no `validator`. Broken by telling it `module-config: "respip validator iterator"` |
| `dns:refuses_rebinding` | L4 | `rebinding.example` answered -- NOERROR or NXDOMAIN -- with nothing of `192.168.1.5`. Asked with checking disabled (`dig +cd`, RFC 4035, 3.2.2): Unbound strips the address before it validates, and a signed answer stripped of its record is bogus, which a validating resolver says as SERVFAIL, the same as a resolver that reached nothing. Asked, where anything can set the clock, once the boot's wait for it is over (`once-started`): the resolver forwards over TLS and validates by the clock. Broken by declaring it a private domain, for a moment |
| `networks:answers/…`, `networks:named/<network>`, `networks:apart/<network>` | L4 | The project's names, as [the networks page](networks.md) has them. A name is the lease's that asked for it first, while it lasts; a project machine's on DHCP is its card's alone ([`kea`](kea.md#the-names-of-the-leases)) |
| `services:resolver/<network>`, `services:resolver_closed/…` | L4 | Port 53 reachable from the network served, and not from another |
| `services:resolver_tls/<network>`, `services:resolver_tls_closed/…` | L4 | Port 853 the same |

Breakers that tell the resolver something write
`/etc/unbound/atomos.d/zz-atomos-broken.conf`, readable by all, and reload
Unbound; the mend removes it and reloads again. A reload returns once Unbound
has read its configuration again ([below](#hardening)). A reload forgets the leases'
names Unbound was told, and the service that reads Kea's leases tells them
again in its own reload, which systemd runs once Unbound's is done.

A name a client on a served network asks -- one of the project's other
machines (`networks:answers/<network>/<name>`), and an operator's own test of
a name (`tests:<name>` of a `resolves` test) -- is broken where it is
answered from: the asking network's view, which a client on the network is
answered from first (`view-first`). The view holds the records of the names
the network is told -- the machine's own, its pair's, its neighbours' -- so a
zone of the server's alone is never asked for them from there.
The breaker tells the running Unbound, through its control socket -- by the
test daemon, with atomos's own client: no image carries Debian's
`unbound-control` (decision 0313) -- of a zone of the name's own in that view,
the closest to the name whether the view holds it or not: that the name is
nowhere (`atomos-testd view-local-zone <network> <name>. always_nxdomain`,
Unbound's `view_local_zone`) -- or, for a test that the name does not
resolve, or not to an address, that it is there alone, at that address or
at one of TEST-NET-1's (`atomos-testd view-local-zone <network> <name>.
static`, then `atomos-testd view-local-data <network> <name>. <address>`,
Unbound's `view_local_data` of the record `<name>. 300 IN A <address>`). The mend takes that zone away
again, with what it was given (`atomos-testd view-local-zone-remove`), which
leaves the view as it was written; a view Unbound has not fails the breaker,
where Debian's client called it done. Nothing is read again: the resolver
answers throughout, so a client asking while the name is broken is told it
does not exist, or the address, never left without an answer, and the
service that tells Unbound the leases' names, which tells the server alone,
leaves the view as the breaker made it.
A name a feed lists is broken the same way: the view's zone of the name's
own is asked before the feeds' zones, so an operator's test that such a
name is not answered fails while it is broken, and holds once the zone is
taken away and the feed refuses the name again.
An operator's test of a name is never broken on a network the machine does
not serve, where Unbound answers none of its clients -- bound there for a
cluster's pods alone, or not at all -- and what answers, if anything does,
is the operator's own. One asked at the machine's address on one network
from another is refused when the configuration is read: the firewall's
baseline drops it on its way in, whatever the routes
(`services:resolver_closed`), and it could never hold.

**Where they stand today.** The office gateway's claims are judged where
`atomos test` binds its networks and stands the prober around it as the
world (`the_flagship_bound_by_atomos_test_holds_every_claim`): every claim
above holds there, the ones that ask the world among them, and fails while it
is broken.

## Pitfalls

**A served network needs somewhere to forward to, where there is a way out.**
A `provider` network with no `dns` block, on a machine with a way out, is
refused: its clients are told to ask this machine, and this machine would know
only its own names.

```yaml refused networks.role
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
```

**A machine with no way out needs none** (Q-268). It answers its own names --
the machine, its services, the devices DHCP knows -- and refuses every other at
once.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 7699ab765d7418ee9d7504f2c2dc83c3f4cbf005b8053cf4eb61cbdcaa5839b4
    because: what it keeps is fetched or handed out again at every start
```

**A resolver nothing reaches is refused** (Q-268): one on no network of the
machine's, from a machine with no way out.

```yaml refused dns.upstream
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
```

**And two different resolvers, never one.** One is a single point of failure
whose failure looks like the internet being down.

```yaml refused dns.upstream
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
dns:
  upstream: [9.9.9.9]
```

**The name over TLS is a name.** Not an address and not one label: what the
resolver's certificate proves.

```yaml refused dns.tls_name
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
dns:
  upstream: [192.0.2.53, 192.0.2.54]
  tls_name: 192.0.2.53
```

## Example

A gateway asking Quad9, over TLS under the name atomos knows Quad9's
certificate proves:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:11.0
    tagged: false
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

`unbound.conf` then forwards `.` to `9.9.9.9@853#dns.quad9.net` and
`149.112.112.112@853#dns.quad9.net` over TLS 1.3, and `10-private.conf`
answers the private network on the gateway's address there.

## See also

- [`networks`](networks.md) -- the module that calls this one
- [`kea`](kea.md) -- the addresses, and the names of the leases
- [`networkmanager`](networkmanager.md) -- who writes `/etc/resolv.conf`, and
  why it is not NetworkManager on a machine like this
- [`firewall`](firewall.md) -- the openings and the limits
- [The schema: where this machine asks about everything else](../schema/README.md#where-this-machine-asks-about-everything-else)
