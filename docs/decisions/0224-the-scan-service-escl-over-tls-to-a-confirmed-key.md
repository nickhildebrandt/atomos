# 0224 -- The scan service: eSCL over TLS to a key a person confirmed, DNS-SD asked once, each page a descriptor

**Date:** 2026-12-21 · **Status:** amended; accepted (roadmap M22.22, first part;
the owner's narrowing of 2026-12-18 ~18:15: eSCL over the network and over
IPP-USB only, no device drivers before 1.0; DQ-14 as decided by the
coordinator's disposition of 2026-12-20, Q-616) · **Paragraphs:** §4, §5,
§7, §12 · **Amends:** nothing · **Amended by:** [0248](0248-the-project-file-is-openraster-with-atomos-s-namespace.md),
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md),
D-20261227-1953-2 (the owner, 2026-12-27 19:53: quick-xml replaced by
atomos's own XML reader)

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the interface, now `de.ts13.atomos.Scanner`, and its socket's name -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

**Amended 2026-12-24** (block moveprepare, roadmap M3.81; the coordinator's
ruling C1 of 2026-12-23 on block movedomain's report): the crate this record
names `atomos-scand`, the scan service, is named `atomos-scan-service` from
the repository's move (roadmap M3.82), as its manifest's `renamed` declares
(CONTRIBUTING §5d rule 2), so that its path changes once: its folder and its
name say the product it is a part of, as the standards' rule of names asks,
and the move writes the new name wherever the tree says the old one -- its
package, its program and what names it. Until the move it is `atomos-scand`;
this record keeps the name it was written with. So is its client, the
Document Scanner's `atomos-scanner-interface`:
`atomos-document-scanner-interface` from the move.

## Context

The atomos Desktop scans through one service, never through SANE in an
app (rulebook R22.23, R22.60; desktop-quality §9, SC-1 to SC-23). The owner
narrowed scanning on 2026-12-18 to eSCL -- the protocol of Apple's AirScan
and of Mopria -- over the network and over IPP-USB, with no device driver
ported before 1.0. DQ-14, decided by the research's recommendation
(Q-616), makes plain-HTTP eSCL and TLS 1.2 to a scanner a declared
exception to a named peer, with the device's certificate pinned, and
leaves WS-Scan "later or never".

What a scanner and the local network send is untrusted: sane-airscan's
WS-Discovery parser had an unauthenticated overflow (CVE-2026-24424),
ippusbxd a stack overflow from a malicious USB device (CVE-2024-45062),
and sane-airscan checks no TLS certificate at all.

## Decision

**Three crates, each a responsibility of its own** (CONTRIBUTING §5):

- `atomos-mdns` -- DNS-SD over multicast DNS, asked once: a question for a
  service sent as a legacy-unicast query from an ephemeral port (RFC 6762
  §6.7), the answers read and joined into instances (PTR, SRV, TXT, A,
  AAAA), bounded in number (64 instances), size (a TXT record of 1,300
  bytes) and rate (10 queries a second). The query goes out on every
  interface that is up, running and can multicast, the loopback aside, over IPv4 to `224.0.0.251`
  and over IPv6 to `ff02::fb`, each interface named to the kernel
  (`IP_MULTICAST_IF`, `IPV6_MULTICAST_IF`): the route alone would pick
  one interface -- a full-tunnel VPN's, or the docked laptop's Ethernet
  and never its Wi-Fi. No socket is bound to port 5353 and none outlives
  the browse: no resident multicast listener (SC-2, SC-15). The reader is a general mDNS message reader, so that
  `atomos-reflect` (M5.68) reads the same way.
- `atomos-escl` -- eSCL as a client speaks it: the scanner's capabilities
  and status read, the settings chosen -- lossless first (PNG, then TIFF),
  JPEG at the least compression the device names, PDF last (SC-11) -- and
  written, the job's pages fetched as a stream into whatever the caller
  writes them to, through 64 KiB at a time, retried as SC-22 says, quirks
  as rows of one table each with a simulator scenario that fails without
  it (SC-23), and every device state that stops a job named (SC-21). HTTP
  is the one HTTPS client's (`atomos-https`, Q-237); XML is quick-xml's
  namespace reader under the crate's bounds (1 MiB, depth 32, 10,000
  elements, no DTD, no entity beyond the predefined ones). The project
  has no XML reader of its own to take: quick-xml is the one the Wayland
  protocol generator takes too, at the same version, a pull reader that
  builds no tree and resolves no external entity. The alternatives
  weighed: roxmltree, a read-only tree of the whole document, as sound
  but a second way the workspace reads XML; xml-rs, slower and less kept;
  and a reader of the project's own for the subset eSCL uses (elements,
  text, namespace declarations, the five predefined entities), a few
  hundred lines more to write, fuzz and keep. Dropping quick-xml costs one
  file: `crates/atomos-escl/src/xml.rs` alone reads with it, into the
  crate's own element tree, which every other module, test and fuzz target
  reads -- a reader of our own replaces that file and nothing else.
  (Amended by [0248](0248-the-project-file-is-openraster-with-atomos-s-namespace.md):
  that file now reads through `atomos-xml`, the one XML reader the project
  file shares, on which `atomos-escl` depends; its item 8 lists what it
  refuses beyond the reader before.)
  (Amended 2026-12-28 by the owner's decision D-20261227-1953-2, block
  ownxml: quick-xml is gone; `atomos-xml` is atomos's own reader, its
  tokeniser adopted from quick-xml 0.43.0 and held to every
  well-formedness rule of XML 1.0 and Namespaces in XML 1.0.)
  Written from
  devices' observed behaviour, sane-airscan's and ipp-usb's, and the
  owner's LiDE 400's recorded capabilities -- not from the Mopria text,
  whose licence allows no derivative.
- `atomos-scand` -- the service: `de.ts13.atomos.Scanner` over Varlink
  (decision 0136; the lower layer speaks Varlink alone), socket-activated,
  ending after 60 s with nobody connected (SC-17), the one owner of each
  scanner (SC-19).

**A scanner is taken by the key a person confirmed** (SC-14, DQ-14).
`atomos-cryptography` gains `tls::Device`: no authority, no host name
and no server name sent -- a scanner's certificate is one it made itself
for an address the network handed it -- and the device taken by the
SHA-256 of its `SubjectPublicKeyInfo`, as DANE-EE `3 1 1` takes a server
(RFC 7671): the key, not the certificate, so that a certificate the
device renews for the same key is still the device. A device not yet
confirmed is never spoken to: its handshake ends at the certificate, and
what it showed comes back (`KeyUnconfirmed`) for a person to compare with
what the device itself shows -- in each form a person meets, since none
shows the key as atomos writes it: the whole certificate's SHA-256 in
colon-separated hex (`certificateSha256`), as Firefox and most scanners'
own web pages show it; the key's SHA-256 in the same form (`keySha256`),
as Chrome shows a certificate's public key; and the fingerprint as atomos
writes and keeps it, `SHA256:` and base64 (`fingerprint`), which
`ConfirmKey` takes. The app says which to compare with what. Then
`ConfirmKey`, which the service keeps only where the device
shows that key now -- asked for its capabilities by it -- so that no call
pins a key no device at the scanner's address holds; the user who
confirmed is said in the journal. A device that shows another key is
refused (`KeyChanged`). Trust on first use without a person would take whoever
answers first; pinning without the device directory (Q-487) is what a
desktop has today, and the directory's pins become one more source when
M18.14 lands. `atomos-https` gains the client for one device
(`Client::for_device`), so that no second HTTPS client exists.

**TLS 1.3 alone, plain eSCL refused**, until the configuration can name
the exception DQ-14 asks for: `tls::Device` offers TLS 1.3 only, and a
scanner that speaks only plain HTTP is listed, `secure: false`, and
answered `Unencrypted`. DQ-14 makes both plain eSCL and TLS 1.2 an
exception declared for a named peer -- not a default -- and many scanners
speak TLS 1.2 at most, so until the YAML class policy that names such a
peer exists (roadmap M22.97) they answer `Unreachable`.

**Each page is a descriptor** (SC-5, SC-10). A scan is a call with
`more`: for each page the service makes a pipe as the page's first byte
arrives and hands its reading end to the app beside a reply, then feeds
the writing end at most `PIPE_BUF` at a time, waiting on the pipe and on
the connection, never holding a page; once the page is whole a second
reply names its format and size. The app cancels by closing its
connection, which a thread beside the pages sees at once, or the page's
descriptor, which the next bytes the scanner sends meet; the service then
sends the job's `DELETE` (SC-8). An app that reads nothing for 60 s ends
the scan (`ReaderStalled`), so that no stuck reader holds a scanner.

**Synchronous, with threads** (R22.60, CONTRIBUTING §14): a thread per
connection, at most 16 and 4 for one user, so that one user's apps cannot
crowd out another's; a wait on the scanner's retry pauses is a poll of
the app's connection, which a hang-up ends at once. Idle, the service
holds no timer, socket or listener of the network beyond systemd's socket.

**Discovery on the local network only.** A browse is answered by anybody
on the segment, so a record that names an address outside the local
network -- not private, shared, link-local or unique local -- is passed
over, and so is one that names any address of this machine's own --
loopback or one of its interfaces', asked of the kernel by a bind to it
at each browse -- which anybody answering a browse could name to reach
this machine's own listeners. The service is no way to reach the
internet or this machine. An IPv6 link-local address needs its interface
named, which an `https` address cannot carry, and is passed over too.

**Reach: the local networks, not the one scanner.** The brief of this
block asked that the service reach the local scanner's address alone.
What is built reaches every address of the local networks
(`IPAddressAllow=` in M22.96) and speaks to one only after a browse named
it and a person confirmed its key: to any other device it sends at most a
TLS ClientHello, and the handshake ends at the certificate. That is a
departure: a browse answer can still point the service at any device of
the local network, for a ClientHello. Holding the service to the
addresses each browse found needs a cgroup BPF map the service fills
(roadmap M22.130); a transient unit per scanner with its own
`IPAddressAllow=` was weighed and is heavier for the same effect. Until
M22.130 has landed the service is carried by no image (the coordinator,
2026-12-24, on block scandimage2's review): `atomos-scand` is declared
`carried = false` in the programs' table, and its unit, its socket, its
account, its kept place, the firewall's way in for its browse and what is
claimed of it follow the one fact
`atomos_config::schema::desktop::scans` -- so no image sends a ClientHello
to an address a browse answer names; block 02-scanaddress carries it, with
its test. Devices are one scanner per UUID,
TLS preferred where one answers under both services.

**No WS-Discovery or WS-Scan**: DQ-14 leaves them "later or never", and
SC-15 forbids a WS-Discovery listener without a decision. The brief of
this block asked for WSD discovery and scanning; the decision stands
against it, and 64 of 205 network devices sane-airscan's users report
(Brother most of all) stay unserved until the owner says otherwise.

## Consequences

- The owner's Canon LiDE 400 is served once eSCL over IPP-USB lands
  (roadmap M22.95): it needs the usbfs calls in `atomos-syscall`, the
  device's interfaces claimed at their alternate setting 1, and HTTP over
  their bulk endpoints -- `atomos-escl` is written over any agent, so that
  transport is one connector more.
- The service is not in an image yet: its units (a stream socket at
  `/run/atomos-scand/de.ts13.atomos.Scanner`, `StandardInput=socket`, its own
  user, no capabilities, `StandardOutput=journal` and
  `StandardError=journal` -- the socket is its standard input, and would
  otherwise be its output too -- `IPAddressAllow=` the local networks and the
  multicast DNS groups `224.0.0.251` and `ff02::fb`, SC-18), the
  program laid by the build, and the QEMU acceptance with eSCL simulators
  and mDNS responders in a network namespace are roadmap M22.96.
  (Amended 2026-12-23: in every image with a desktop since M22.96, below.)
- A page's body is bounded by its total, 10 minutes, and each request's
  connection and sending by 30 s: a network lost in the middle of a page
  is noticed after the page's total, not after SC-7's 10 s without a
  byte. The idle bound between bytes needs a transport of `atomos-https`'s
  own beneath ureq, which M22.96 adds with the network-loss acceptance.
  (Amended 2026-12-23, below: not an idle bound but the kernel's probes.)
- A key confirmed is written down whole beside the old file, synced and
  renamed; where the keys cannot be read or written, no scanner is asked
  and nothing is confirmed (`KeysUnavailable`).
- The caller is judged by `SO_PEERCRED` alone until `atomos-peer` (M22.2)
  judges it by its unit and session; `ConfirmKey` then belongs to the
  active session (SC-10).
- Tested by an in-process eSCL scanner (`atomos_escl_simulator`, since
  2026-12-23 a crate of its own that the test daemon serves too, served by
  the one server of a simulated device, `atomos-device-simulator`, as the
  IPP printer of the print service's tests is) over HTTP, TLS and IPP over
  USB, with every fault and quirk; DNS-SD by responders on loopback;
  the interface end to end through the service; the readers by property
  tests and five afl targets (`read_mdns_message`,
  `read_escl_capabilities`, `read_escl_status`, `read_escl_location`,
  `read_scanner_call`).

**Amended 2026-12-23 -- the network lost, the scanner moved, the unit**
(roadmap M22.96, block scandimage):

- **A network lost is told from a scanner that is slow by the kernel's
  probes, not by an idle bound.** This departs from roadmap M22.96's
  words, which asked for an idle bound between a page's bytes; the
  coordinator ruled it on 2026-12-23, on the review of block scandimage,
  for the reason that follows: an idle bound cannot cover the wait for a
  page's head. SC-7 asks that a scan end within 10 s of a network loss.
  An idle bound between a page's bytes cannot tell the two apart: a
  flatbed at its highest resolution, or a feeder fetching the next sheet,
  may send nothing for longer than 10 s and is no lost scanner, and while
  the page's head is awaited -- the longest silence of all -- an idle
  bound between body bytes waits the page's ten minutes still. So every
  connection `Client::for_device` makes is watched (`SO_KEEPALIVE`, probed
  after 2 s quiet and every second after, `TCP_USER_TIMEOUT` 8 s; tcp(7),
  RFC 5482): it is ended within 10 s of the scanner's last word wherever
  the request is, its head and its body alike. The read fails with
  `ETIMEDOUT` -- or with the soft error the kernel recorded meanwhile,
  `EHOSTUNREACH` where the scanner's address no longer resolves on the
  wire (`tcp_write_err`), as the desktop machine's runs showed both -- and
  the call is `Unreachable`. The bound is held to SC-7 at
  compile time (`atomos-https`, `tcp::NEARBY`).

  **Why 8 s cuts off no scanner that is only slow -- argued from the
  standards, not measured.** eSCL is HTTP/1.1 over TCP (RFC 9112): what a
  device does while it scans, it does above its TCP, in the program that
  holds back the answer to `NextDocument`. A keep-alive probe is a TCP
  segment that the device's TCP acknowledges by TCP's own rules (RFC 9293
  section 3.8.4; RFC 1122 section 4.2.3.6), whatever the program above it
  does or waits for: a slow scan is a silent connection whose probes are
  answered, and is never cut. What the user timeout ends is a connection
  over which nothing the machine sent -- a probe included -- was
  acknowledged for 8 s: eight probes in a row unanswered, which a device
  whose TCP runs does not do, and which a network gone does. What it would
  cut off is a device whose network stack itself stops for 8 s while it
  scans; no standard lets one, and none is known to, but no device was
  measured here, where no scanner is: a run on a real device -- the
  Canon LiDE 400 the IPP-over-USB work is tried on -- is to measure the
  silence of its connection during a scan at its highest resolution, and
  hold this argument to it.
  A device's connection is not kept idle in the agent's pool between
  requests: each is closed once its answer is read, so that nothing is
  probed while nothing is asked of the device (the coordinator's ruling of
  2026-12-23), at the price of a handshake on the local network for each
  of a job's few requests.
- **A job is told to stop on a thread of its own.** The `DELETE` after an
  app went is sent on a thread of its own, so that the connection's end
  never waits on a scanner that does not answer; that thread holds the
  scanner's claim until the scanner was told, so another scan of it is
  `Busy` meanwhile. Such threads are counted, at most as many as a browse
  keeps scanners (64); past them a stop is sent on the thread that asks,
  which waits for it. A claim may be of an older browse's scanner, so the
  claims alone would bound nothing. The unit's `TasksMax=` is twice the
  service's count of its threads, since a thread is counted out a moment
  before the kernel sees it end.
- **The keys a person confirmed outlive a start where the machine has a
  pool** (roadmap M22.261, folded into block scandimage by the
  coordinator; [decision 0094](0094-one-state-model.md), amended
  2026-12-23): `/var/lib/atomos-scand` is a place of the state model, a
  dataset of its own on the state pool, so that a key other than the one
  confirmed is refused as changed after a start too -- lost, it would be
  shown as unconfirmed, and a person asked at every start learns to
  confirm any key. On a machine without a pool the keys are in memory,
  said and acknowledged as every such place is (`state-in-memory`).
- **A scanner that moved is found again.** A call to a scanner that cannot
  be reached where the last browse found it browses again at once, and a
  scanner of the same id -- its device's UUID -- found at another address
  is asked there before the call is refused.
- **The unit reaches netlink too.** The browse lists the interfaces through
  the C library's `if_nameindex`, which asks the kernel over netlink, so
  the unit's address families are `AF_UNIX AF_INET AF_INET6 AF_NETLINK`, as
  SC-18 lists them. The local networks it may reach (`IPAddressAllow=`) are
  `atomos-scand`'s one list (`found::LOCAL_NETWORKS`, typed prefixes whose
  every flaw is a compile error): those a scanner's
  address may be in, and IPv6's link-local network, which a browse's
  answers come from, with the multicast DNS groups. (Amended 2026-12-25 by
  [decision 0364](0364-one-vocabulary-of-an-address-s-prefix-and-scope.md):
  the list is drawn from the one scope table, the blocks of the local
  network's scopes, in order of their addresses; an IPv6 link-local
  address is admitted as local and reached never, by the shared rule
  `atomos_ip_address::zoned`; the unit builder refuses a network of no
  bits or with a bit set past its prefix.)
- **The firewall lets a browse's answers in.** They come unicast from
  port 5353 to the port the query left by, and the connection tracker does
  not tie them to a query sent to a group, so a ruleset that accepts only
  what it tracks drops them. The desktop's ruleset takes them for that
  port alone: the service's own account's query (`meta skuid`) adds its
  source address and port to a set whose entries last the browse's window
  (1.5 s), and an answer from port 5353 of the local networks to an
  address and port in the set is accepted, for IPv4 and IPv6 alike. A
  query of another account opens nothing. IPv6 is off on every atomos
  machine today (the hardening module's `disable_ipv6`), and the input
  chain takes no neighbour discovery: the IPv6 half -- the unit's
  `fe80::/10` and `ff02::fb`, the ruleset's IPv6 set -- is written so that
  the service is one for both families, and is held by the ruleset's
  packet test in namespaces of its own with IPv6 on, not by a machine.
- **Tested on a machine** (QEMU): ten simulated scanners, each answering
  DNS-SD from its own address, in a network namespace behind a desktop
  machine (`atomos-testd serve-scanners`), asked through the service by
  its person (`atomos-testd ask-scanner`): listed, scanned, cancelled, a
  network lost mid-page, a scanner moved, no listener left.
