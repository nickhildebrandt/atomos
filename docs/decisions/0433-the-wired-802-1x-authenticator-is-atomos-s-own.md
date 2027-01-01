# 0433 -- The wired 802.1X authenticator is atomos's own, and hostapd leaves 1.0

**Date:** 2026-12-28 · **Status:** accepted: the wired 802.1X authenticator
on router ports atomos's own in Rust, hostapd out of 1.0, and Wi-Fi access
points not planned for 1.0, the owner's (chat, 2026-12-27 ~10:55,
D-20261227-1045-2); the design below the builder's, recorded by the block
wiredauth and proposed for the coordinator's review; built in two parts: the authenticator's codecs and machines
(`atomos-port-access`, built), and the program that runs them with its
RADIUS/1.1 client and RFC 5176's server (owed, roadmap M5.72) ·
**Amends:** Q-448 (hostapd as the wired authenticator), Q-348 (as Q-448
amended it), D-20261215-2325 and Q-560 ("hostapd only as the wired 802.1X
and Wi-Fi authenticator"),
[0085](0085-atomos-as-a-switch.md) (802.1X by hostapd's wired driver),
[0355](0355-wi-fi-frames-protected-wherever-the-card-can.md) (the
hotspot's protections, points 2 to 4),
[0243](0243-wi-fi-personal-over-wpa-supplicant.md) (the hotspot in its
scope), [0245](0245-a-person-s-network-profiles.md) (the hotspot in its
Left) ·
**Research:** atomos-coordination `research/network-isolation.md` sections
3.2 and 3.4; the study routerown (2026-12-27), "hostapd: split by role" and
its strand B · **Paragraphs:** §3 ("Own Rust for control logic"), §5, §7,
§12

## Context

Every LAN port of an atomos router or switch admits by 802.1X (Q-448,
Q-493, `admission: certificate` the default). Q-448 and D-20261215-2325
named hostapd as the wired authenticator, and roadmap M5.72 planned one
hostapd per bridge port, its sessions read from its control socket by
`atomos-switch-events`, and the RADIUS hop through `radsecproxy`.

The study routerown (2026-12-27) found that plan unable to work and costly:

- atomos's RADIUS server accepts RADIUS/1.1 inside TLS 1.3 alone
  (its record, handed with radius1 for roadmap M18.16, is not yet on
  develop);
  neither radsecproxy 1.11.5 nor hostapd 2.12.2 speaks RADIUS/1.1, and
  hostapd's RADIUS/TLS is "preliminary". The hop was owed and had no form.
- hostapd is 490,000 lines in its release; its 2026 advisories are half
  memory defects, one of them (w1.fi 2026-5, RADIUS Message-Authenticator,
  out-of-bounds read and write) in the wired authenticator's own path.
- A wired authenticator passes EAP through to RADIUS and derives no key
  (MACsec between atomos's machines is MKA by wpa_supplicant with a
  pre-shared key, Q-560). It is control logic, which atomos writes itself
  (Q-572, CONTRIBUTING §3); the cryptographic protocol -- EAP-TLS -- runs
  between the supplicant and the RADIUS server, untouched by it.

The owner decided (chat, 2026-12-27 ~10:55, translated): "Build that part
ourselves, and hostapd out for now, because Wi-Fi access points are
expressly not planned for 1.0."

## Decision

**1. The wired 802.1X authenticator is atomos's own, in Rust.** It speaks
EAPOL (IEEE 802.1X), runs the authenticator's port access control for
each station -- not read against IEEE 802.1X-2020 (Consequences) -- with
RFC 4137's backend in pass-through beneath it, passes EAP to RADIUS (RFC 3579) as
RADIUS/1.1 inside TLS 1.3 to atomos's RADIUS server (roadmap M18.16), and
serves the
server's Disconnect and CoA requests (RFC 5176). It derives no key and
speaks no EAP method: it reads an EAP packet's header and a
Response/Identity's identity, and nothing else of EAP. Q-572 holds: no key
is negotiated on a wired port.

**2. Two parts, as atomos-dhcp is built.**

- `atomos-port-access`, a crate of its own with no input or output: EAPOL's
  PDUs and EAP's packet header read and written once, and the authenticator
  of a port as a state machine that decides and does nothing -- told what
  the port heard, whether its link operates, what the server answered and
  when; answering with PDUs to send, requests to the server, the port
  opened or closed to a station, and the time to be woken. Its server side
  is RFC 4137's AAA interface, not RADIUS, so it holds no cryptography and
  no RADIUS of its own. Built (this record's block).
- `atomos-port-authenticator`, the program (owed, roadmap M5.72): one
  process per machine for all its 802.1X ports; the frames of the PAE's
  EtherType heard and sent on one packet socket; RFC 4137's AAA interface
  spoken to the RADIUS server through `atomos-radius`'s packets and
  `atomos-cryptography`'s TLS -- RADIUS's State kept per attempt,
  User-Name, Calling-Station-Id, NAS-Port-Type Ethernet and Framed-MTU sent
  (RFC 3580), Session-Timeout and Termination-Action read -- and RFC 5176's
  Disconnect-Request and CoA-Request answered over the same RADIUS/1.1
  connection. It is confined as a parser of strangers' input
  ([0086](0086-xdp-and-the-dhcp-limit.md)): `CAP_NET_RAW` only to open its
  packet socket, given up before the first frame is read; no
  `CAP_NET_ADMIN`: it opens a port to a station by a typed session fact,
  and the machine's one writer of the bridge -- the Network Manager's
  reconciler (M5.72, the owner's architecture of 2026-12-18) -- writes the
  locked port's forwarding entry. Its sessions are typed in-process, so no
  control-socket parser exists (`atomos-switch-events`' parser of hostapd's
  socket is not built).

**3. What the authenticator decides, and why** (each held by a test of
`atomos-port-access`):

- **A port opens to a station only after an Access-Accept of the
  station's current attempt.** An answer to an older attempt is ignored;
  a challenge whose EAP is no request, or longer than one frame carries,
  fails the attempt. Every attempt the server was asked of ends once --
  admitted, failed or withdrawn -- so that the program drops RADIUS's
  State of every attempt that is over, and a station looping Start,
  identity and challenge grows nothing.
- **An identity of one to 253 octets** is passed on, as RADIUS's
  User-Name carries it (RFC 2865, section 5.1); an empty or longer one
  fails the attempt.
- **One session per station.** A port may carry several stations behind
  an unmanaged switch (research section 3.2): each authenticates on its
  own, keyed by its address, and the port opens to it alone; which
  networks several stations of one port may reach is the role table's
  (M5.72). A port holds at most 32 sessions; a new station takes the place
  of the oldest one not authorised, and finds none where every one is, so
  a flood of forged addresses holds a bounded few kilobytes and never
  closes the port to an admitted station.
- **The link lost is every station's logoff.** A port whose link stops
  operating closes to every station; a supplicant stopped while unplugged
  never leaves its port open.
- **The server lost.** An authentication the server does not answer
  within 30 seconds fails and is held for 60. A *re*authentication it does
  not answer keeps the station admitted and asks again after 60 seconds:
  admitted sessions are kept while RADIUS is down, and nothing is opened
  without an Accept -- no fail-open network (research section 3.2). The
  session then lasts as long as its link and its station's answers do;
  a Disconnect ends it once a server answers again.
- **Reauthentication** every 3,600 seconds (the period D-20261225-0427
  set where a site answers its own ports), or after the
  Session-Timeout the Accept carried with Termination-Action
  RADIUS-Request; a Session-Timeout without it ends the session (RFC 3580's
  Session-Timeout and Termination-Action) at that very time, whatever reauthentication is
  under way and though the server is lost: it is the most service the
  server grants. A Session-Timeout with RADIUS-Request below 60 seconds is
  raised to 60, so that no server makes a station authenticate over and
  over; one that ends the session is kept as given, and one longer than
  the period is reauthenticated meanwhile. The port stays open to the
  station while it reauthenticates.
- **A failure is held** for 60 seconds: the station's EAPOL-Start,
  EAPOL-Logoff and responses are disregarded meanwhile, so that no
  station cuts its hold short by logging off and starting again.
- **A Disconnect closes the port to the station and begins its
  authentication again at once.** A wired supplicant hears nothing of a
  Disconnect; the authenticator asks it, so a station whose standing
  changed is admitted again -- or refused -- without a person, and with no
  removal timer between (47-dot1x's breaker of a restart lost).
- **A station that stops answering** a request sent again four times --
  after one second, doubling, the last 31 seconds after the first: the
  machine's own schedule, as RFC 3748 section 4.3 leaves it to the
  authenticator -- fails its attempt; one never authorised is forgotten.
- **The port asks first.** When its link comes up, and every 30 seconds
  while it knows no station, the port sends a Request/Identity to the PAE
  group address, which a supplicant that sent no EAPOL-Start answers; every
  later frame of a session goes to its station's own address. This departs
  from research section 3.2, which named hostapd with
  `use_pae_group_addr=1`: with several stations behind a port, a frame to
  the group address reaches every one of them, and each conversation is
  its station's alone. A supplicant that answers only frames to the group
  address is the lab's to find (Consequences).
- **A station seen is asked.** The group request goes out only while the
  port knows no station, so a supplicant that waits to be asked -- a
  printer plugged in beside an admitted PC behind an unmanaged switch --
  or one whose EAPOL-Starts went unheard (a full port, the program
  restarting) and that stopped sending them would wait until every other
  session ended. The machine therefore takes a notice of a station seen
  on the link by other than EAPOL (`Input::Seen`): a station it holds no
  session of is asked for its identity at once, bounded by the port's
  sessions like any newcomer. The notice is the kernel's -- the locked
  bridge port's of a source it does not know -- and the program feeds it
  (M5.72); hostapd's wired driver likewise learns stations from more than
  EAPOL. A Request/Identity to the group every 30 seconds whatever the
  stations was weighed and refused: it restarts EAP on every admitted
  supplicant twice a minute (the coordinator's ruling of 2026-12-28).
- **EAPOL version 3** is sent; a PDU of any version is read as version 3
  reads it, and padding after
  its body is ignored. EAPOL-Key, EAPOL-MKA and the announcements are
  heard and never acted on.

**4. RADIUS/1.1 alone, and no hop.** The authenticator is a RADIUS client
of that server's form; `radsecproxy` is not used anywhere, and no UDP RADIUS
leaves an atomos machine. A foreign switch is unchanged by this record: it
speaks to atomos's server as roadmap M18.16 and the declared exceptions of
Q-411 and
Q-412 allow.

**5. hostapd leaves 1.0.** No image of 1.0 carries hostapd: the wired role
is this record's, and Wi-Fi access points -- the laptop's hotspot of roadmap
M21.30 among them -- are not planned for 1.0. Access-point images come
after 1.0 with an established implementation, as Q-348 and Q-572 say.
hostapd and wpa_supplicant stay in the test world as independent peers:
wpa_supplicant's wired driver as the supplicant of the claims, and hostapd's
wired authenticator as a differential oracle in the lab, never in an image.
wpa_supplicant stays in images as the Wi-Fi station and MACsec's MKA
(D-20261215-2325, 0243).

## Threat model

**What is worked on:** an authenticator that reads every frame of the
PAE's `EtherType` any station on a port sends, before anything is known of
it, asks the site's RADIUS server, and opens the port to a station by the
server's Accept. **Its trust boundaries:** (L) the port's link, where any
station speaks; (R) the RADIUS/1.1 connection, the server authenticated by
TLS 1.3 with atomos CA's certificates (M18.16); (N) the session facts the
program hands the reconciler, within the machine. **What can go wrong, and
what is done about it** (STRIDE per boundary):

| Boundary | Threat | Answer | Held by |
| --- | --- | --- | --- |
| L | Spoofing: a station takes an admitted station's address and rides its open port | Accepted for 1.0: wired 802.1X without MACsec binds a session to an address, not to frames. On another port the locked bridge port refuses the address (its forwarding entry is the admitted port's); on the same port -- an unmanaged switch -- the two share the admission. MACsec between atomos's machines (Q-560) answers it where both ends are atomos's | -- (accepted) |
| L | Spoofing: a neighbour behind an unmanaged switch forges a station's EAPOL-Logoff, closing its port | Accepted for 1.0: EAPOL-Logoff carries no proof, by the standard; a neighbour on a shared segment can disturb a station in worse ways (ARP). The station is admitted again at its next EAPOL-Start; a forged EAPOL-Start only reauthenticates it, the port open | REQ-NET-815, REQ-NET-820 (accepted threat, behaviour tested) |
| L | Tampering: a forged response joins another station's attempt | Responses are keyed by the frame's source and matched by identifier; the verdict is the server's, over EAP-TLS's own integrity, which the authenticator never reads | REQ-NET-812, REQ-NET-813 |
| L | Elevation of privilege: a frame opens a port without the server, or opens it to the group | The port opens only at an Accept of the station's current attempt asked of the server; never to a group address; no fail-open when the server is lost | REQ-NET-812, REQ-NET-816; the property and fuzz target's invariants |
| L | Denial of service: a flood of forged addresses -- by EAPOL or by sources the kernel reports seen -- fills the port's memory or pushes admitted stations out | At most 32 sessions a port; a newcomer, heard or seen, takes the place of the oldest not admitted, never an admitted one | REQ-NET-817, REQ-NET-829 |
| L | Denial of service: each forged station's identity becomes an Access-Request at once, flooding the server | The program bounds the requests outstanding per port and per machine | REQ-NET-825 (owed, M5.72) |
| L | Denial of service: a refused station retries at once, or cuts its hold short by Logoff and Start | A failure is held 60 seconds, deaf to Start, Logoff and responses | REQ-NET-818 |
| L | Elevation of privilege, tampering: a malformed frame reaches a defect in the reader | One reader of EAPOL and of EAP's header, bounded, fuzzed; the program holds `CAP_NET_RAW` only to open its socket, never `CAP_NET_ADMIN` (0086) | REQ-NET-813, REQ-NET-823; `read_eapol_pdu`, `drive_port_authenticator` |
| R | Spoofing, information disclosure: another answers as the server, or reads the identities and EAP | RADIUS/1.1 inside TLS 1.3 alone, the server's certificate atomos CA's; no UDP RADIUS leaves the machine | REQ-NET-824 (owed, M5.72) |
| R | Denial of service: the server is lost | Admitted sessions kept, new ones wait; never fail-open | REQ-NET-816 |
| R | Tampering: an Accept of an attempt that is over, replayed or late | Answers matched to the station's current attempt; every other ignored | REQ-NET-812 |
| N | Repudiation: a port opened or closed unseen | Every opening, closing, failure and disregard is an output with its reason, which the program journals | REQ-NET-812, REQ-NET-813, REQ-NET-815 |

**Did we do a good job:** the machine's rules are held by its tests, its
reader and machine by fuzz targets; the program's three rows (REQ-NET-823
to REQ-NET-825) are owed with it (M5.72), and its claims against
wpa_supplicant and hostapd in the lab are what proves the whole.

## Alternatives

- **Keep hostapd per port** (routerown's (a)): the RADIUS/1.1 hop owed
  beside it (3 to 5 days), the control-socket parser and its fuzz target,
  and hostapd's wired advisories kept. The owner chose otherwise.
- **hostapd with its own RADIUS/TLS client** (a'): "preliminary" upstream,
  no RADIUS/1.1, so the server would need a declared exception for every
  port of atomos's own.
- **The authenticator inside the Network Manager**: one process fewer, but
  the process that writes the machine's links would parse every stranger's
  frames; 0086's rule keeps parsers of others' input apart from power.
- **One process per port**: as hostapd ran; the RADIUS connection and the
  bridge's writer are per machine, and one process holds every port's
  sessions in a few kilobytes.

## Consequences

- Roadmap M5.72 loses hostapd per port, `atomos-switch-events`' parser and
  the RADIUS hop, and gains the program of item 2; M5.73 loses the
  `radsecproxy` hop; M5.76's spikes S-2 (hostapd's VLAN reports) and S-4
  (radsecproxy with the device key) fall away; M7.19's hostapd journal
  parser has no subject; M21.30 is "not in 1.0".
- The briefs 47-portroles, 47-radiuspolicy, 47-radius, 47-radiusdisconnect,
  47-dot1x and 47-switchisolation are amended (wiredauth, 2026-12-28):
  their tests reach atomos's RADIUS server through this authenticator,
  wpa_supplicant's wired driver as the supplicant.
- What the authenticator decides is tested without a network, every rule
  above by a state-transition test and the invariants -- no port opened
  without an Accept, a bounded port -- by properties over any input and by
  a fuzz target that drives it with any frames and answers.
- **Not yet proven against a peer:** the claims -- wpa_supplicant's wired
  driver through the program to atomos-radiusd, and hostapd's transcript
  beside it as the differential -- are the program's (M5.72), on a build
  VM.
- **Not read against IEEE 802.1X-2020.** Its text was not at hand: the
  standard is handed out only against an account and its terms, which the
  owner alone takes, and its copy is on the owner's list (the
  coordinator, 2026-12-28). The machine's states and times are its own,
  resting on RFC 3748, RFC 4137, RFC 3580 and RFC 5176 and the research,
  as each requirement names; hostapd's source was not read either. No
  text of this record or its code claims conformance to the standard.
  **The reading of its clauses 8 and 12 against the machine is the
  program's precondition (M5.72): no image runs the program before it**,
  and a difference found amends this record and its requirements first.
  The frames to each station's own address are measured against
  supplicants in the lab (item 3).
