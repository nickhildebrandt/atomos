# 0440 -- One reader and writer of a packet's headers: `atomos-packet`

**Date:** 2026-12-29 · **Status:** proposed 2026-12-29 by the
packetheaders block (architecture review r4, amended by r11 and by
coretech-r32; roadmap M3.241), for the coordinator's review; the
intrusion detection engine's decoder moved onto it in the same commit by
the coordinator's ruling of 2026-12-29 21:0x (architecture reviews r109,
r116, r123 and r130) ·
**Paragraphs:** §4, §5, §5d rule 28, §7, §7a rules 10 and 11 · **Cites:**
[0137](0137-dhcpv4-a-state-machine-of-atomos-s-own.md),
[0145](0145-the-pppoe-client.md),
[0364](0364-one-vocabulary-of-an-address-s-prefix-and-scope.md)

## Context

On develop (bac338b08a0) a packet's headers were read and written by hand
in six places, each with the part of the stack it needed:

| site | what it read or wrote |
|---|---|
| atomos-dhcp `arp.rs`, `datagram.rs` | ARP's packet; IPv4's and UDP's headers around a DHCP message, RFC 1071's checksum and the pseudo-header |
| atomos-pppoe `ethernet.rs` | the Ethernet frame a PPPoE packet travels in |
| atomos-testd `segment.rs` | IPv4's header and TCP's, its options and the window scale, the checksum a third time |
| atomos-testd `ingress/frames.rs` | Ethernet, an 802.1Q tag, ARP, IPv4, UDP and TCP for the forged floods, the checksum a fourth time |
| atomos-provider-simulator `beyond.rs` | ARP's packet and IPv4's header beyond the line |
| atomos-config `expectations/traffic.rs` | pcap's records, Ethernet, the tag, a PPPoE session, IPv4, IPv6, TCP and UDP, walked for the traffic expectations |
| atomos-intrusion-detection `decode/` (since d30ff5ff884) | Ethernet, IEEE 802.1Q's and 802.1ad's tags, IPv4 and its options, IPv6 and its extension headers, TCP and its options, UDP, ICMP and `ICMPv6` of every frame a served network carries, the checksum a fifth time (`internet_checksum`) |

Each was tested against what its own writer made, so a misreading shared
by the reader and the writer of one site passed, and none was held to a
capture another program made; the capture walker's miss passes an image
that leaks (Q-144).

## Decision

1. **One leaf, `atomos-packet`**, on nothing of this project, with no
   input or output; of the libraries it uses the error derive every
   library of the workspace uses until atomos's own error library takes
   its place (D-20261227-1953-2, the brief 03-ownerrors), and leaves it
   with them. It holds, each as a module with a reader and a writer:
   `ethernet` (IEEE 802.3's frame, IEEE 802.1Q's tag, and IEEE 802.1ad's
   service tag read where a reader asks for either kind), `arp` (RFC 826,
   RFC 5227's probe and announcement), `ipv4` (RFC 791, its options read
   as their list), `ipv6` (RFC 8200's fixed header; its extension headers
   and a hop-by-hop or destination options header's options read one at
   a time), `icmp` (RFC 792; `ICMPv6`'s header has its form), `udp` (RFC
   768), `tcp` (RFC 9293 with its options), `options` (the list IPv4's and
   TCP's headers share, which says where it stopped at an option that
   cannot be), and `checksum` (RFC 1071, given whole or in parts of any
   length, and the pseudo-headers of IPv4 and of IPv6, RFC 8200 section
   8.1).
2. **A reader refuses what is not there; a writer takes raw fields.**
   Every header of Ethernet, IP, ICMP, UDP and TCP is a record of all its
   fields, IP's version among them: C-FORMATS-3 keeps a version out of the
   members of a serde type of atomos's own, and a format that is somebody
   else's keeps its own (CONTRIBUTING §13a). A writer writes the fields as
   given -- another version, a wrong checksum, a length that lies, a header
   length below the least, TCP's reserved bits -- so that the test
   daemon's forging probes make malformed frames by reading a frame,
   changing a field and writing it again, never by a byte at a place of
   their own; `sealed` gives a header the checksum that holds (`ICMPv6`'s
   over IPv6's pseudo-header), and `ipv4::Header::new` makes an atomic
   datagram's header (RFC 6864). ARP's packet is the exception: it is
   Ethernet's and IPv4's alone, its hardware and protocol types and
   lengths written as those and refused otherwise, and its operation is a
   request or a reply. A reader judges a field as
   soon as its byte is there -- IPv4's version and header length, its
   total length before its options, TCP's data offset -- and is lenient
   only where a capture cuts a frame: an IPv4 packet's payload, an IPv6
   packet's, UDP's data, a capture's last record and a PPPoE session's
   (`atomos_pppoe::session::read_kept`) are read as far as their bytes go,
   and each says whether they held it all. Where a reader of hostile
   traffic must see a malformed header to report it, the reader hands the
   header with its refusal, never a second reader: a UDP datagram whose
   length is below its header's is refused with the header read
   (`udp::Error::Length`).
3. **`frame::walk` and `capture`** are the capture walker of the traffic
   expectations: pcap's format (draft-ietf-opsawg-pcap, either byte order,
   micro- or nanoseconds) read into records, and each frame walked through
   its tag, its network header and its transport, a layer cut short said
   unread, an IPv4 fragment that does not begin its datagram said a
   fragment, `ICMPv6` read as IPv6's ICMP. atomos-config keeps the
   classification alone.
4. **What a protocol above the headers decides stays its crate's.**
   PPPoE's header and PPP stay `atomos-pppoe`'s (decision 0145), over
   `atomos-packet`'s Ethernet; DHCP's datagram policy -- a fragment, a
   protocol other than UDP, a checksum the kernel did not compute
   refused -- stays `atomos-dhcp`'s (decision 0137), over its headers;
   the prober's TCP probe and its errors stay `atomos-testd`'s.
5. **Fuzzed and held to a reference.** `read_arp_packet`,
   `read_tcp_segment`, `read_pppoe_frame` and `read_capture` read through
   the leaf, `read_tcp_segment` through the prober's reader too, and
   `read_captured_frame` and `drive_packet_path` through the intrusion
   detection engine's decoder, which reaches the option lists, the
   service tags and IPv6's extension headers; the
   capture fixture `tests/fixtures/capture/linux.pcap` was made by tcpdump 4.99.5
   of what Linux sent on a build VM, in a throwaway namespace -- IPv4's
   options and fragments, IPv6's fragments and `ICMPv6` among it -- and
   every field of every frame is held to what TShark 4.4.19 read of it
   (`linux.tsv`, its checksum verdicts among them), and every frame cut at
   every length to what the whole one reads.

6. **The intrusion detection engine reads every header through it.** Its
   decoder (`atomos-intrusion-detection`'s `decode/`) lost its readers of
   Ethernet, the tags, IPv4, IPv6, TCP, UDP and ICMP and its checksum;
   what is the engine's own stays there: which of what the leaf read or
   refused is an anomaly and which of Suricata's events says it, how many
   tags (three) and extension headers (eight) are read through, an
   extension chain's order and repetitions (RFC 8200 section 4.1), which
   option types are assigned and whether a route's or timestamp's pointer
   holds, the fields the flows and the rules are handed, its flows and its
   defragmentation. Where the engine's reading and the leaf's differed on
   a malformed header, the stricter stands -- the engine still refuses an
   IPv4 or IPv6 packet the bytes hold less of than its length says, the
   leaf's finding (`whole`) its reason -- but for the datagram the engine
   must see to report it (a UDP length below or past what the packet
   holds), which the leaf hands over with its finding. Before the old
   readers were deleted, a differential test read the engine's fuzz seeds
   (whole, cut at every length, every bit flipped), an AFL queue of
   `read_captured_frame` and frames of a generator of every layer through
   both and found them the same, field by field and event by event. The
   packet path keeps its speed: its budget's pass over 65,536 packets,
   timed against the old decoder's in 24 paired rounds on one build
   machine, took at least 7.74 ms (118 ns a packet) against 8.33 ms (127
   ns), less in 17 rounds of the 24; decoding allocates nothing. The
   leaf's readers are `#[inline]` for it: without that a test build,
   which links no crate whole, read a third slower.

## Alternatives

- **Each crate keeps its own codec**, as before: up to six readers of one
  header and four copies of the checksum, each tested against its own
  writer.
- **A foreign crate** (etherparse, pnet's packet, smoltcp's wire): each
  holds the headers, but the owner's rule of 2026-12-26 refuses a foreign
  crate for what atomos builds, and each brings its own policy on what a
  malformed header may be; a leaf of about 2,000 lines needs no library
  (`ci/formats.tsv`: a format of atomos's own code names none).
- **PPPoE in the leaf too**: its header is the protocol's, read by its
  automaton and its simulator alone (decision 0145); the leaf would hold a
  protocol's half.

## Consequences

- A header is read one way by the DHCP client, the PPPoE client, the
  provider's simulator, the prober, the traffic expectations and the
  intrusion detection engine; a fix of one reader fixes every user.
- The leaf is critical where the traffic expectations read through it
  (Q-144: `capture`, `frame`, `ethernet`, `ipv4`, `ipv6`, `icmp`, `tcp`,
  `udp`), and so are `atomos-pppoe`'s header, session and PPP's protocol
  field (REQ-NET-842), at the depth §7a rule 11 sets; every module of the
  leaf is of the core (`ci/core-paths.tsv`).
- The classification sees what it saw for every frame a stack sends whole
  and for every frame cut after its headers; what it read before of a
  malformed frame of the machine's own it now reads as a frame of its
  type that holds no packet the classification reads, a finding -- an ARP
  packet of another kind or operation, a PPPoE session of another version
  or code or a lying length, an IPv4 header below twenty bytes, cut in its
  options or longer than its total, a transport header cut short -- where
  it read fields out of it before; a nanosecond capture is read where it
  was refused. Frames of other cards are not judged.
- Not yet on it: the frames `atomos-cli`'s tests write by hand
  (`connections.rs`, `running.rs`; their captures' pcap is the leaf's
  writer's), its acceptance test `cut_off.rs`,
  the Network Manager's LLDP engine's Ethernet header and its media
  flows' capture reader; and, not landed, the VRRP engine's `arp.rs`
  and `packet.rs` -- whichever lands second moves onto it.
- On it since ipv6firewall2 (2026-12-30): `atomos-modules`' IPv6 oracle
  writes its frames -- Ethernet, ARP, IPv4, IPv6, TCP and `ICMPv6` with
  their checksums -- and reads the machine's answers through the leaf;
  IPv6's fragment and hop-by-hop headers it still writes itself, the
  leaf having no writer of an extension header.
- Reversing it is moving the modules back into their crates, each with a
  copy of the checksum.
