# 0243 — Wi-Fi Personal over wpa_supplicant, the station and its policy

**Date:** 2026-12-21 · **Status:** amended; accepted (coordinator, 2026-12-23: a
builder's decision; proposed by lane wifi, roadmap M21.12) · **Amended by:**
[0355](0355-wi-fi-frames-protected-wherever-the-card-can.md) (point 4: the
block's fields), [0316](0316-a-person-s-credentials.md); [0433](0433-the-wired-802-1x-authenticator-is-atomos-s-own.md)
(2026-12-28: the hotspot not in 1.0); supplicantsocket 2027-01-02 (points 1
and 9) · **Paragraphs:** §3, §5, §7 · roadmap M21.12, M21.6, M21.8, M21.31, M4.28 ·
decisions [0121](0121-the-network-manager-speaks-route-netlink-itself.md),
[0137](0137-dhcpv4-a-state-machine-of-atomos-s-own.md), [0150](0150-atomos-dbus.md) ·
research atomos-network-manager §4, §11.1 row 21.12; A-4 (2026-12-18)

## Context

The atomos Network Manager joins wireless networks through `wpa_supplicant`
2.10, Debian trixie's (`2:2.10-24+deb13u2`), which owns the 802.11 state
machines -- authentication, association, the four-way handshake, SAE,
roaming between access points of one network. What remains atomos's is the
policy: which networks are joined and how, what the card's address is on
each, how a wrong passphrase is told from a bad radio, and what the
desktop is told. The research places this client in the unprivileged engine
of a card (§4, M21.6), which parses what comes from the air and from
`wpa_supplicant`, never in the reconciler.

Owner decision A-4 (2026-12-18) scopes Wi-Fi: WPA2 and WPA3 Personal, open
networks (with their captive portals), hidden networks, Enterprise (M21.13)
and the hotspot (M21.30; not in 1.0 since 2026-12-28, decision 0433: no
Wi-Fi access point is); no WEP, no mobile broadband. Decision 0137 makes
every network reached over the air without 802.1X foreign: on it the card's
address is not its own.

`wpa_supplicant` 2.10 has no `PskMismatch` signal (2.11 added it): a wrong
passphrase shows only as a failed handshake.

## Decision

1. **The client is a module of the Network Manager's crate, `supplicant`**,
   *(amended 2027-01-02, supplicantsocket)* that speaks to the card's own
   `wpa_supplicant` over its control interface: hostap's per-interface
   datagram protocol, never `fi.w1.wpa_supplicant1`.
   - A request is one datagram and its answer one datagram: `SCAN`,
     `ADD_NETWORK`, `SET_NETWORK`, `SELECT_NETWORK`, `REMOVE_NETWORK all`,
     `STATUS`, `BSS ... MASK=`, `GET_CAPABILITY`, `SET`, `BSS_EXPIRE_AGE`,
     `BSS_EXPIRE_COUNT`, `MAC_RAND_SCAN`.
   - What the supplicant says unasked comes on a second socket that asked
     for it (`ATTACH`).
   - **Both sockets are the reconciler's to make and the card's engine's to
     use** (the engines' pattern, M21.6). The reconciler makes each
     `AF_UNIX` datagram socket, has the kernel bind it, connects it to the
     card's control socket, and hands both into the engine's fixed slots
     with a pidfd of the supplicant. The engine makes no socket, connects
     nowhere, and sends only on what it was handed.
   - **Whom it hears is the kernel's to say:** a connected datagram socket
     takes datagrams from its peer alone. No other process can hand the
     engine an answer or an event, however it addresses it. No sender
     check, match rule or follower of a name's owner is built.
   - A supplicant that ends (`CTRL-EVENT-TERMINATING`, or its pidfd
     readable) ends the engine's sockets. The reconciler makes them anew
     once the card's supplicant is there again, and the station looks for
     its profile again.
   - **Requests are made of typed parts alone:** the block's fixed fields,
     an SSID in hexadecimal, a passphrase quoted and free of control
     characters. No value can end a request or begin another.
   - **One reader for each thing that comes back** (point 2): the answers
     (`status`, `bss`, `capability`) and the events (`event::read`), every
     field bounded and fuzzed (`read_supplicant_answer`,
     `read_supplicant_event`). A line that cannot be read is said at
     `warning` and passed over.
   - **A BSS's elements are asked for alone** (`MASK=0x400`). hostap holds
     an answer to 4,096 bytes, so at most 2,045 bytes of elements. A BSS
     whose answer is empty is unreadable and refused (point 4), said once
     at `notice` with its BSSID.
   - **The supplicant says no change of its state on this interface** (that
     event is built for Android alone). The station's states come from its
     events (`CONNECTED`, `DISCONNECTED` with its reason, `AUTH-REJECT` and
     `ASSOC-REJECT` with their status, `SSID-TEMP-DISABLED` with its
     reason, `NETWORK-NOT-FOUND`, `SCAN-RESULTS`, `OCV-FAILURE`), from the
     link's facts the reconciler hands, and from `STATUS` asked after each
     of the engine's own steps, never on a timer.
   - **The events are read before anything else in each round:** the
     supplicant drops a listener that cannot take them and remakes its
     socket on a full queue. That is the restart above. A socket remade
     says nothing to the sockets connected to the old one: the card's
     engine (47-wifiengine, M21.6) has the reconciler watch the card's
     control directory, where the socket is made anew, and hand new
     sockets; until that watch is built a socket remade is found only at
     the engine's next own request. *(Added 2027-01-02, supplicantclient;
     the coordinator's ruling 1 on its review.)*
2. **One reader for each thing that comes from `wpa_supplicant`**: the
   events (`event::read`), the answers (`answer`, every field bounded: an
   answer's or an event's 4,096 bytes, a word's 64, 1,024 BSSs, an SSID's
   32 bytes, 2,045 bytes of elements; re-pointed 2027-01-02,
   supplicantsocket), and the information elements it relays from the air
   (`elements::read`: SSID, RSN with its optional fields' defaults, RSNXE's
   H2E bit, Microsoft's WPA1 and the Wi-Fi Alliance's OWE transition
   element; a vendor element of an organisation and no type passed over,
   as the standard allows). Each is fuzzed: `read_bss_ies`,
   `read_supplicant_answer`, `read_supplicant_event`, with
   `read_rfkill_event` for the kernel's radio switches.
3. **The interface's settings**: `Pmf=1` (protection where the network
   offers it; a block requires it where the network allows),
   each scan's probes from a random address of the driver's making
   (`MACAddressRandomizationMask`, `scan` with a mask that keeps nothing:
   the card's own address untouched -- a driver that cannot randomise
   scans, which 2.10 refuses the mask, leaves them on the random address
   the card holds between networks, point 7, said by the driver), and BSSs
   expired after 250 s or two scans unseen. Not
   `PreassocMacAddr`: 2.10 then sets a random address on the card itself
   before a scan and, before it associates, puts back the address it found
   when it started (`wpas_update_random_addr_disassoc`,
   `wpas_restore_permanent_mac_addr`, read in the source) -- the factory
   address, or another network's -- undoing point 7's address. **SAE's
   password element is each join's**, since 2.10 holds `SaePwe` for the
   interface alone: `SaePwe=1` (hash-to-element alone) for a network the
   plan declares -- atomos's own access points offer H2E alone (M4.28),
   so a twin cannot make the client derive the password element by hunting
   and pecking at all -- and `SaePwe=2` otherwise (either, H2E where the
   access point's RSNXE says so). On such a network a twin that hides H2E
   does make the client hunt and peck: the RSNXE is protected by the
   four-way handshake, so the downgrade never completes a join, but the
   derivation has run by then. What guards the password there is 2.10's
   own derivation, which since the Dragonblood fixes (CVE-2019-9494)
   loops a fixed number of times with blinding, so its timing says
   nothing of the password; what is left is the residual cache side
   channel those authors described, which needs code on the client's own
   machine. *(Amended 2027-01-02, supplicantsocket: over the control socket
   these are `SET pmf 1`; `MAC_RAND_SCAN scan enable=1`, the driver's own
   random address for each scan, which a driver that cannot randomise
   refuses (`FAIL`); `BSS_EXPIRE_AGE 250` and `BSS_EXPIRE_COUNT 2`; and
   each join's `SET sae_pwe 1` or `2`.)*
4. **The security policy** (`wifi::security`): a network is classed from
   its elements -- open, OWE transition, OWE, WPA2/WPA3 Personal by its
   AKM suites, Enterprise, or refused. WEP, WPA1, TKIP (as the group cipher
   or the only pairwise one), a group cipher no block names, and
   unreadable elements are refused, never joined. SAE's extended-key
   suites (24, 25) are passed over: trixie's 2.10 has no `SAE-EXT-KEY`.
   **SAE alone wherever SAE is in reach**: where any access point of the
   SSID offers SAE, the plan declares the network, or it was joined by SAE
   before (`sae_proven`, WPA3's transition disable trusted on first use),
   the block is SAE alone with protection required -- a twin offering a
   pre-shared key alone would otherwise be handed the four-way handshake's
   second message, from which the passphrase is guessed offline. Else the
   block carries every pre-shared-key suite offered. A WPA2 passphrase (8
   to 63 printable ASCII) and an SAE password (up to 128 characters,
   UTF-8) are held to their standards. A profile with a passphrase never
   joins the open or OWE twin of its network; without one, OWE is
   preferred over open, and a network declared, proved to ask a secret,
   or any access point of which in range asks one is never joined open or
   by OWE (amended 2026-12-22): a profile whose passphrase is not to hand
   -- the person's store still locked *(the word amended 2026-12-24 by
   decision 0316)* -- is asked for it, never downgraded
   to an open twin; a beacon forged to ask a secret can only keep an open
   network from being joined, as jamming can. **A network declared in the plan is joined by
   SAE alone, by hash-to-element alone.** The block's fields are a fixed
   list -- no path, no engine, no module. (Amended 2026-12-24, decision
   [0355](0355-wi-fi-frames-protected-wherever-the-card-can.md): a block
   that protects management frames asks operating channel validation and
   beacon protection beside them, which `wpa_supplicant` takes where the
   card's driver can.)
5. **The station** (`wifi::station`) is a pure state machine over time and
   `wpa_supplicant`'s events: searching with scans at 3 s, then 20 s more
   each time up to two minutes, the profile's last four frequencies tried
   once first, by name where hidden; joining, joined, lost and waiting.
   **A wrong passphrase on 2.10** is two attempts in a row that reached the
   four-way handshake and ended with reason 2 or 15 (previous
   authentication no longer valid, four-way handshake timeout), or that
   SAE refused with status 1 or 15 before association; one such attempt is
   radio, two are the passphrase: said once, the network left, and the
   passphrase tried again after a minute, the wait doubling to an hour --
   not sooner for the radio switched off and on or the supplicant
   restarted -- until one is given anew. *(Amended 2027-01-02,
   supplicantsocket, on hostap 2.12.2's events: a refusal is
   `SSID-TEMP-DISABLED` with `reason=WRONG_KEY` for a pre-shared key, unless
   operating channel validation refused that join's handshake
   (`OCV-FAILURE` first, measurement 0539), and `AUTH-REJECT` of SAE
   (`auth_type=3`) with status 1 or 15. An association refused, another
   authentication refused, an OCV failure, and a disconnection no
   `WRONG_KEY` can follow -- a join by SAE, one OCV refused, or reason 4 or
   17 said by the card itself -- end the run of refusals. The paragraph read
   from 2.10's source below is kept for its reason.)* A refusal can be forged from the
   air before management frames are protected, so the passphrase is never
   dropped and the network never given up for good. **Read from the
   source** (Debian's `2:2.10-24+deb13u2`, 2026-12-21): `events.c` sets
   and flushes `AuthStatusCode` after every authentication frame, SAE's
   included, once `sme_event_auth` has run; for SAE that call has already
   set `disconnected` where `sme_sae_auth` refused the frame
   (`sme.c`: any status but success, H2E or SAE-PK). A wrong SAE password
   is answered by hostapd's refusal of the confirm with status 1
   (`ieee802_11.c`), so the state and the status arrive in one
   `PropertiesChanged` (the state is only marked, the status flushes
   both), and the station reads the status of a change before its state.
   An access point that drops the confirm silently leaves no status: the
   join is then unanswered (below), said as such, never as a wrong
   passphrase. **Never stuck**: a
   join not completed within a minute of being asked -- however often
   `wpa_supplicant` tries again by itself meanwhile -- is left and the
   network looked for again; a network not joinable as its profile asks -- a twin seen first,
   a forged beacon -- is said once and looked for again. A completion on
   another network's BSS (an earlier block's, said late) is no join. **A
   loss** is said only after 15 s without the network: a roam or a short
   disconnection inside that grace is no loss, so the address and its
   lease stay (decision 0137, INIT-REBOOT with the same card address). A
   join reports how it was authenticated (`CurrentAuthMode`). *(Since 2027-01-02: `STATUS`'s
   `key_mgmt`, asked once the join completes.)* A property
   test holds that whatever `wpa_supplicant` and the air say -- twins,
   requests, restarts, time -- a passphrase is never handed to an open or
   OWE twin, never by a pre-shared key while SAE is in range, and never
   tried sooner than the wait after a refusal.
6. **The driver** (`wifi::driver`) carries out what the station asks over
   the client, learns a BSS its own interface joined that it had not heard
   of before handing the change on (another card's never), re-attaches
   when the supplicant's name changes owner or its interface is removed and
   has the station look for its profile again, and returns an error where
   the card's interface cannot be made again -- the card unplugged --,
   after which the card's driver is made anew. A signal that cannot be
   read is said to the journal at `warning` and passed over.
   *(Amended 2027-01-02, supplicantsocket: the driver reads the events
   first in each round; the BSSs are read after a scan's results alone,
   and anew for a `CONNECTED` to a BSS it has not read; `STATUS` is asked
   after each of the driver's own steps (a scan, a join, a leave: point 1)
   and at each `CONNECTED`, never on a timer, and its `key_mgmt` taken only
   while it says `COMPLETED`. A supplicant whose sockets refuse
   a request (it ended, or remade its socket on a full queue, after which
   it says nothing more: point 1) or that says `TERMINATING` leaves the
   driver `Gone`; it is handed new sockets (`attach`) and the station
   looks for its profile again. An event that cannot be read is said at
   `warning` and passed over; what an event needs that goes unanswered is
   said at `warning`, and the event handed on all the same. A request the
   socket has no room for is unanswered, never waited on; after one
   unanswered, the next is preceded by a `PING`, whatever comes before the
   first `PONG` is passed over, and so is a `PONG` wherever an answer is
   waited for: any `PONG` will do, so none the supplicant dropped for a
   full queue is waited for, and a supplicant gone is found by the next
   `PING`'s refusal.)*
7. **The card's address on each network** (`wifi::address`) is derived by
   HKDF-SHA-256 from the machine's address secret, the card's permanent
   address and the SSID, locally administered and unicast: stable on one
   network, so that a lease and a captive portal's sign-in survive, and
   unlinkable across networks. Every Wi-Fi Personal network is foreign
   (decision 0137); Enterprise with a verified server certificate (M21.13)
   is the one way a wireless network becomes the project's own. **It is
   set before each join** (`wifi::card`): the driver reads the card's
   address and its permanent one over route netlink (`IFLA_ADDRESS`,
   `IFLA_PERM_ADDRESS`) and, where they differ from the network's, takes
   the link down, writes the address and brings the link up, as
   NetworkManager sets a cloned address; a card that says no permanent
   address joins nothing. `wpa_supplicant` sees the card disabled and
   enabled, reads its address anew (2.10's `EVENT_INTERFACE_ENABLED`) and
   keeps it -- with no address policy of its own (`mac_addr` 0) and no
   random address before association (point 3) it sets none itself, and so
   puts none back (`wpas_restore_permanent_mac_addr` runs only after one,
   read in the source). **Between networks, a random address of its
   own** (amended 2026-12-22, after the coordinator's security pass): a
   network's address is set only for its join, and whenever the card is
   joined to none it holds a random address -- locally administered and
   unicast, from OpenSSL's generator, never derived from a network and
   never the permanent one --, drawn each time the driver attaches to the
   card's interface (found or made, any block an earlier driver left in it
   left first) and drawn anew each time a network is left and each time
   the radio comes on again, before anything is scanned
   (`address::Custody`, which the driver consults before each command and
   after each step, and which records an address only once the card took
   it). A block is always left before a random address is set, so that
   2.10 never joins by itself under it. Without it a card whose
   driver cannot randomise scans would probe with its permanent address
   until the first join -- for a hidden network by name -- and after a
   join with that network's address everywhere, which links the cafe to
   the airport; and even a card that randomises its probes would keep the
   last network's address between networks. A card whose radio is off is
   given its address once the radio is on again, before anything is sent:
   its link is down meanwhile, as cfg80211 takes it down, and the station
   leaves any block at once, so that 2.10, the radio on again, joins
   nothing by itself under the old network's address. A link that is down
   is given its address and left down; one the radio's switch keeps down
   meanwhile (`ERFKILL`) has its address all the same. Within the 15 s
   grace of a disconnection (point 5) the network is not yet left:
   `wpa_supplicant` looks for it again by itself, under its address, as a
   roam must, and its lease and INIT-REBOOT rest on that address (decision
   0137); once the grace is past the network is left and a random address
   set before anything else. The grace and every deadline count on the
   boot clock (`CLOCK_BOOTTIME`), so a machine that slept at the cafe and
   woke at the airport leaves the cafe's network at its first step. What
   this cannot close: `wpa_supplicant`'s own first attempt to find the
   network again after the wake may come before that step; leaving the
   network before the machine sleeps (logind's `PrepareForSleep`) is the
   card's engine's, M21.6. **A card that refuses an address**
   twice -- the second time read anew, as its link may have gone up or
   down meanwhile -- is left unused: the driver says `NotPrivate` with the
   card's refusal, writes it to the journal at `err`, and answers every
   later call with `Unused`, scanning and joining nothing -- it would
   otherwise do both under its permanent address, or a network's. A card
   that says no permanent address joins nothing (`NoPermanentAddress`) and
   scans from its random address; one that cannot be read, as when it was
   unplugged, is the driver's error, and the driver is made anew. No setting lets a person allow the permanent
   address instead: neither decision 0137 nor roadmap M21.12 foresees one,
   and the declared networks' permanent address is not taken (below). The
   station is told of each address set with the link taken down and up,
   and takes the `interface_disabled` that follows for the address, not
   the radio, for 10 s: a radio switched off in that moment is found once
   the 10 s are past. *(Since 2027-01-02 the link's facts come
   from the reconciler, not `wpa_supplicant`'s state: the station takes the
   link down that follows an address for the address.)* The wireless card's address is the card's engine's
   alone to write; the reconciler writes none.
8. **The radio switches** (`wifi::rfkill`): `/dev/rfkill` read
   non-blocking, events of 8 bytes and of 9 (Linux 5.11 and later), each
   radio's soft and hard state kept; `CHANGE_ALL` written to switch a kind.
9. **Each card and each port has a `wpa_supplicant` of its own**
   *(amended 2027-01-02, supplicantsocket)*.
   - **The unit:** `atomos-wpa-supplicant@<card>.service`, bound to its
     device, runs `wpa_supplicant -i <card> -D nl80211 -C
     /run/atomos-wpa-supplicant/<card>`. It has no configuration file, no
     global control interface and no D-Bus. It runs as a user of the
     moment, its group `atomos-wpa-control`, with `CAP_NET_ADMIN
     CAP_NET_RAW` alone, beside measurement 0064's hardening.
   - **Who may reach it is the socket's group and mode, set once where it
     arises.** systemd makes the runtime directory `0750`. hostap makes the
     socket `0770`. Both belong to `atomos-wpa-control`, whose one other
     member is the reconciler's user. No engine holds a path to it.
   - **One process per card or port:** a card's, a wired port's (M18.31,
     M21.13) and a cable's MKA (M5.123) are each another process with
     another socket. A card's engine, or whoever took it over, reaches its
     own card's supplicant and nothing else. A fault one card's air brings
     about ends that card's supplicant alone.
   - **The build loads no code by a path a caller names.** With
     `CONFIG_SMARTCARD` off, hostap's OpenSSL glue is built without engines
     (`OPENSSL_NO_ENGINE`), so `pkcs11_engine_path`, `pkcs11_module_path`
     and `opensc_engine_path` load nothing, and CVE-2024-5290's
     trusted-path check has nothing to check. `CONFIG_NO_CONFIG_WRITE`
     leaves no `SAVE_CONFIG`.
   - **Tested:** by the module's tests and golden tree (the unit, the
     directory's and socket's group and mode), and on a running machine by
     the claim that each card's control socket answers the reconciler and
     refuses another user. Its breaker is the directory's mode widened.
     This claim replaces `hardware:wifi/supplicant_callers`.
   - **Until the switch (M21.27):** the images whose Wi-Fi is
     NetworkManager's keep Debian's form, which NetworkManager alone
     speaks. That is one supplicant on the system bus, its callers as
     supplicantcallers wrote them (2026-12-23). The one build (decision
     0318) keeps `CONFIG_CTRL_IFACE_DBUS_NEW` on hostap's default event
     loop for them. The switch takes the switch, the policy writer, the
     activation and the claim away.

## Alternatives

- **zbus** or **`wpa_cli`'s control socket**: a second D-Bus stack beside
  decision 0150's, or an external text protocol parsed from a socket; the
  D-Bus API is the documented one and the client already exists.
- **A crate of its own for the client**: it has one user, the card's
  engine, which is the Network Manager's (§5d rule 4); it moves with the
  engine if the engine becomes a program of its own (M21.6).
- **`SaePwe=1`, H2E alone, on every network**: access points without H2E
  could not be joined -- WPA3 asks H2E of an access point only on 6 GHz.
  On a person's network a twin can make the client hunt and peck; the
  RSNXE check keeps the join from completing, and 2.10's fixed-iteration
  derivation keeps its timing from saying anything of the password
  (point 3). Declared networks, whose access points are atomos's own,
  take H2E alone.
- **The union of every access point's offers** (the first draft): a twin
  offering a pre-shared key alone beside a WPA3 network would put
  `WPA-PSK` in the block, and `wpa_supplicant` could join the twin.
- **The passphrase forgotten after two refusals** (the first draft): two
  forged deauthentications would disable a network until its passphrase
  was given again.
- **The permanent address on networks the plan declares**: decision 0137
  makes every network over the air without 802.1X foreign; a declared
  SSID can be set up by anyone near.
- **A wrong passphrase on the first failed handshake**: a frame lost at the
  edge of range reads the same; 2.11's `PskMismatch` replaces the heuristic
  when Debian's successor to trixie carries it.
- **Debian's unit and policy** (root, group `netdev`): any member of
  `netdev` could add networks with paths and set engine paths; atomos's
  policy has one caller.
- **`fi.w1.wpa_supplicant1`, as first decided** (point 1 until
  2027-01-02):
  - One supplicant serves every card and port on one bus name. A bus
    policy cannot hold a caller to one interface's objects, whose paths are
    numbered as they are made.
  - The engine would need a bus connection of its own, which the engines'
    pattern gives no engine, or the reconciler's, which speaks to the bus
    as the reconciler.
  - The interface says no OCV failure, no MKA state, and no OCV or beacon
    protection in its capabilities.
  - In 2.12.2 it calls a WPA2 join that OCV refused a wrong passphrase
    (`PskMismatch`, measurement
    [0539](../measurements/0539-wpa-supplicant-over-d-bus-and-over-its-control-socket.md)).
  - Its every-state property and whole elements are met by the events, the
    link's facts and a bound.
- **One supplicant for every card, with a control socket per interface for
  each engine:** this holds an engine to its socket. But every interface's
  socket also ends the whole process (`TERMINATE`), and one card's fault
  ends every card's supplicant. A process per card costs about 3.4 MB of
  its own memory (measured 0539), only on machines with more than one card
  or port.
- **(Refused 2026-12-21, kept for its reason)** "an external text protocol
  parsed from a socket" (the first row): each answer and event now has one
  bounded, fuzzed reader, as the property maps had.

## Consequences

- The client, the station, the policy, the address derivation and its
  setting on the card (tested on a pair of virtual wire in a network
  namespace of the test's own), the radio switches and `wpa_supplicant`'s
  own user are built, with 100 % line coverage, tested against a
  `wpa_supplicant` of the tests' own on a private bus -- every call the
  client makes and every error it answers, every signal the station reads
  (`PropertiesChanged`, `BSSAdded`, `BSSRemoved`, `ScanDone`,
  `NetworkRequest`, `InterfaceRemoved`, `NameOwnerChanged`), a stranger's
  forged signals, the holder's forged change of hands, another card's
  join, the supplicant gone and back, the card unplugged -- and fuzzed.
- *(Added 2027-01-02, supplicantsocket.)* The client over the control
  socket is built and tested against a `wpa_supplicant` of the tests' own
  on two socket pairs, answering as hostap 2.12.2's control interface does
  -- every request the client makes and every refusal it answers, the
  events of every kind, an event that cannot be read, a BSS whose elements
  do not fit, the supplicant's socket remade after a full queue -- and
  each reader fuzzed (`read_supplicant_answer`, `read_supplicant_event`);
  the kernel's part, that a connected datagram socket hears its peer
  alone, is tested on real sockets. The client no longer uses atomos-dbus.
  The unit per card, its group and the engine's slots for the two sockets
  and the supplicant's pidfd are the card's engine's (M21.6); the bus
  policy writer of the drivers module stays while NetworkManager images
  need it (M21.27).
- A property test holds that whatever is joined, left, scanned, heard
  or restarted, every scan goes out from a random address, never the
  card's own or a network's, every join from its network's, and every
  network left is followed by a fresh random address once the radio is
  on.
- **Left** (roadmap M21.12): the card's engine that hosts the driver
  (M21.6), with the machine's address secret handed to it; rfkill and the
  regulatory domain applied by the reconciler (M21.3); the card's own
  capabilities (`GET_CAPABILITY key_mgmt`, which the client reads since
  2027-01-02) consulted before a block is made (until then a card without
  SAE shows as a join unanswered); profiles from the plan and
  the user, which keep `sae_proven` and `secured` across restarts
  (M21.31); the claims on `mac80211_hwsim` with `hostapd` -- WPA3-SAE,
  WPA2, a wrong password, a roam that keeps the address, the address of
  each network -- which need the service in an image. The order in which
  2.10 says a refusal's properties is read from the source (point 5), not
  yet seen on a radio.
