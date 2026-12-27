# 0226 -- Bluetooth pairs only at the person's word: BlueZ confined, Secure Connections first, and `atomos-bluetooth`

**Date:** 2026-12-21 · **Status:** superseded by
[0406](0406-bluetooth-leaves-atomos-1-0.md) (the owner, 2026-12-27,
D-20261227-1045, replacing D-20261222-1240): Bluetooth leaves atomos 1.0
whole; amended before by 0319; accepted (roadmap M22.20, its first slice)
· **Paragraphs:** §5, §7, §12, §12a, §12e · Q-594,
`peripheral-security.md` P6 and Q5, desktop-quality DQ-21 and ME-14 ·
[decision 0150](0150-atomos-dbus.md) · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md) ·
**Superseded by:** [0406](0406-bluetooth-leaves-atomos-1-0.md)

> **Superseded 2026-12-27** by
> [decision 0406](0406-bluetooth-leaves-atomos-1-0.md): the owner, in
> chat at about 10:55, D-20261227-1045 -- "Bluetooth in itself is always a
> problem for security and I do not really need it. So we leave Bluetooth
> out completely for 1.0." Nothing of this record is built any more; the
> kernel's Bluetooth modules are blocked on every image. Its Secure
> Connections ruling, D-20261222-1240, is replaced with it. What follows is
> the record as it stood.

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the settings daemon's Bluetooth interface, now
`de.ts13.atomos.Bluetooth`, its errors, its description file and its
socket -- built from atomos's one namespace, `de.ts13.atomos`, and the
former names read nowhere (decision 0082).

**Amended 2026-12-23** (the coordinator's brief of 2026-12-22 22:11 for
the test laptop; the owner's decision of 22:27 that every prompt is the
protected dialog's; decision 0216 as amended by M22.168):

- **Only Settings pairs, and nothing pairs while the session is locked or
  not the seat's active one** (Q-594, peripheral-security P6). The service
  names each connection by `atomos-peer` -- its user, and the unit of the
  person's service manager its process runs in -- and lets `Pair`,
  `MakeVisible` and `Answer` be called only from Settings' own unit, as
  `atomos_peer::unit`, the one reader of an app's unit, reads it: the app
  `de.ts13.atomos.SystemSettings` (decision 0239); a scope or any other
  unit that only bears its name is no Settings and is not served at all,
  nor is any other app, which uses Bluetooth only once the person allows
  it (decision 0274, through the permission service, M22.174); every
  other process of the person -- the shell, a terminal's shell -- switches
  the radio, searches, connects, disconnects, forgets and hides, and is
  refused pairing (`PermissionDenied`). Within one user the unit is a hurdle,
  not a boundary (decision 0216, "What it holds"): a process of the
  person's may move itself into Settings' group while it runs, and gains
  what the person may do in Settings anyway. The settings daemon holds the
  service as locked while logind says the session is locked or not active:
  the question asked is declined, the invitation ended and the machine
  hidden, the running pairing cancelled, and a call that would bond a
  device refused (`Locked`) until the session is the person's again.
- **A search lasts as long as its call**: `Discover` is asked with `more`,
  answered once, and the daemon searches on the adapter whenever it is on
  until the caller hangs up -- so a Settings page that closes, or a
  Settings that ends, leaves no search behind. `StopDiscovering` is gone.
- **The person is never asked in an app, nor in a shell role**: the
  pairing agent's questions -- digits to compare or to type -- go to the
  protected dialog (trusteddialog's design names "the Bluetooth service"
  among its askers), whose brief is being written; until it takes them,
  `Answer` is Settings' alone and Settings shows no question, so a pairing
  that asks one is declined when BlueZ's wait ends, and a device that pairs
  by Just Works -- a headset -- pairs from Settings unasked. Whether the
  agent moves into a small unit of its own account that the dialog fills
  is the dialog's brief's to say.
- **`bluetoothd` runs as a user of its own**, `atomos-bluetoothd`
  (M22.104, the deferral below taken): its bus policy, its devices' group
  and the owner of its bonds; see the drivers module.

## Context

The owner decided Bluetooth on laptops (rust-desktop D-10, 2026-12-18
night): BlueZ from Debian, confined, headsets over PipeWire, a Settings
page and a quick-settings toggle. The peripheral research (Q-594, row P6)
recommended Secure Connections only, bonded devices only, pairing only from
Settings and discoverable only while pairing. Before this block an image
had no Bluetooth at all.

The research's question Q5 priced Secure Connections only at "keyboards
and mice older than Bluetooth 4.1/4.2". The price is far higher. The
kernel's Secure Connections Only mode accepts a link only with an
*authenticated* P-256 key (`hci_conn_check_link_mode` for BR/EDR; for LE,
the security level FIPS, which refuses Just Works): a key made by comparing
or typing digits. A device that can neither show nor type digits -- nearly
every headset, speaker and mouse, of any age -- pairs by Just Works, whose
keys are unauthenticated, and would never pair or connect. Secure
Connections only and "headsets over PipeWire" exclude each other.

What GNOME does today, read from gnome-bluetooth and gnome-control-center
on GNOME's main branch:

- **The machine is discoverable whenever Settings' Bluetooth page is
  open**, and for as long: every device around learns the machine's name
  and address for the whole time someone leaves the page on screen.
- **Whichever agent is the default answers a stranger's request with a
  dialog**: a device nearby that asks to pair puts a confirmation in front
  of the person, which a person confirms without reading, and many of which
  are a denial of service in themselves.
- **A search lists every device that advertises**, most of them
  beacons without a name, shown by address.
- BlueZ answers any local program on the system bus, and nothing on the
  client side checks who sends a signal or asks the agent.

## Decision

1. **A hardware category, `bluetooth`**, named in a configuration as
   `audio` is, and not derived from a desktop session: one rule for every
   hardware category (the coordinator, 2026-12-21), whatever M3.51 and
   Q-466 later derive for all of them alike. Debian's `bluez`; PipeWire's
   BlueZ plugin `libspa-0.2-bluetooth` where `audio` is named too -- SBC,
   mSBC, aptX and aptX HD, LDAC, LC3, Opus and FastStream as Debian builds
   them, no AAC (DQ-21); and the controllers' firmware under the project's
   consent for everything proprietary (Q-521), per vendor package. The
   drivers module's page says which and why.
2. **`bluetoothd` confined by a drop-in** (§12, §12a): the baseline, the
   two capabilities Debian's own unit bounds it to, the socket families it
   opens (`AF_UNIX`, `AF_BLUETOOTH`, `AF_ALG`), and the three devices it
   needs (`/dev/rfkill`, `/dev/uhid`, `/dev/uinput`). Its exposure is held
   under a ceiling by the oracle and on the running machine; the scores are
   in the measurement the drivers module names.
3. **BlueZ's own policy, written whole** (`/etc/bluetooth/main.conf` and
   `input.conf`, which BlueZ reads alone): **Secure Connections on** --
   used with every device that has it, which every device since Bluetooth
   4.1 (BR/EDR) and 4.2 (LE) has, Just Works with a headset included; not
   *only*, for the reason above; `JustWorksRepairing = never`;
   `ClassicBondedOnly = true`
   (CVE-2023-45866); never pairable without an agent; **LE privacy in
   device mode**, resolvable private addresses as a phone uses them; a
   discoverable time of 120 s, never 0; the radio powered at start, which
   with no bond is neither discoverable nor connectable.
4. **`atomos-bluetooth`, a crate of its own**, on `atomos-dbus`,
   synchronous, no `unsafe`, **in one process of the session: the settings
   daemon** (M22.19), which owns rfkill already. Settings (M22.18's page)
   and the shell's toggle and pairing role (M22.12) are GTK programs, which
   speak D-Bus through GDBus (decision 0150, unchanged); atomos-dbus's
   client lives where no GLib is linked, and they reach it over Varlink,
   as they reach the Network Manager. One process also means one agent:
   two programs with an agent each would each be asked about the other's
   pairing. Its parts:
   - `model`: BlueZ's adapters, devices and charges, read whole from its
     object manager and followed by its three signals; a property of
     another type than BlueZ's API gives it is refused by name; a device's
     name shown only as a **label** without control and bidirectional
     formatting characters, at most 248 bytes, so that no name can make a
     dialog read as another device's; a device **presentable** in a list
     only when paired or named.
   - `agent`: the pairing agent, registered for the client's own
     connection, and BlueZ's default, **only while the person's pairing
     runs or the person has made the machine visible**, then unregistered. With `AlwaysPairable` false BlueZ makes an
     adapter bondable only while an agent is registered -- any agent,
     default or not, as measurement 0161 shows on BlueZ 5.82 -- so the
     machine takes a new bond only in that window, and refuses one itself
     the rest of the time; being the default brings BlueZ's questions about
     other devices to this agent, to be refused, rather than to another's.
     Any local program may register an agent of its own and so keep the
     machine bondable while Debian's bus policy lets it call BlueZ, which
     M22.105 closes. Within it the agent takes questions about the
     one device the person chose and refuses every other at once, unseen
     -- so no stranger's request reaches a screen. **While the person has
     made the machine visible, it invites one device**: a phone pairs from
     its own side, so the first device that asks the person a question --
     six digits to compare, or six digits it shows to be typed here --
     while no pairing runs is put to the person with its label. A request
     to pair with nothing compared (`RequestAuthorization`, Just Works) is
     refused, and so are digits shown for the device's own keyboard, which
     ask the person nothing; so is a device the machine is paired with
     already: one that asks to replace its bond -- lost its key, or took
     its address -- is forgotten by the person first and paired anew. A
     device the person declines leaves the invitation standing for
     another, so that a stranger who asks first cannot shut out the
     person's own phone; a device that asked connects no service -- BlueZ's
     `AuthorizeService`, which a device may ask before its pairing is over
     -- until the person has answered its question yes, as a device the
     person chose to pair may at once; the first that pairs ends it, is trusted, and the
     machine is hidden again. The invitation ends at its time -- BlueZ
     hides the machine then, and the client releases the agent at the
     same moment rather than at BlueZ's word -- or when the person, or
     BlueZ, hides the machine; a device that asked in it and has not
     paired is then said not to have (`NotPaired`), as BlueZ withdraws
     nothing once the person has answered. It asks the person
     what Secure Simple Pairing asks: compare six digits, type six digits,
     enter six digits; a legacy PIN is refused. One bond the window lets
     in that no agent is asked about: a Classic device that says it can
     neither show nor type, pairing with the machine while the machine
     is bondable, is accepted by the kernel itself when neither side asks
     for protection from a man in the middle. The client forgets every
     device that bonds in the window but the person's choice, at once, and
     says so (`Unbidden`): every device paired that was not paired when
     the agent registered, or has not stayed paired since, from the
     registration until what BlueZ holds is read once more after the
     release -- so a bond whose signal comes only after the release is
     found as well. A device is known by its path, which its address
     names; one the person forgets in the window, whose address another
     may take, is a bond like any other when it bonds again (the
     security review of the rebased commit, 2026-12-22). A bond is
     forgotten once: BlueZ may answer the removal of a device it
     disconnects first and say the device changed before it says it is
     gone. BlueZ's `Release` or `Cancel` withdraws the
     question shown; the pairing still ends with BlueZ's answer to `Pair`.
   - `client`: the asks -- a radio switched, the machine **made
     discoverable for one second to five minutes and only on request**,
     with the invitation above, a
     search that reports each device once (`DuplicateData` false), a
     device paired, connected, disconnected and forgotten -- and what
     happened, as events. Pairing and connecting are sent and answered
     later, since BlueZ asks the agent on the same connection meanwhile; a
     device paired is trusted. **Only BlueZ is believed**: a signal or an
     agent question from any other connection is passed over or refused
     (`AccessDenied`); an answer to a pairing or connection counts only
     from BlueZ's connection, and so does every answer the client waits
     for: `atomos-dbus` takes the answer to a call made to a connection's
     unique name from that connection, or from the bus where it could not
     be delivered, alone, whatever a bus lets through. BlueZ leaving -- or handing its name to
     another -- says so, fails what waited and empties the model; its
     return reads it again. **Nothing is lost on a failure**: an event is
     kept before what follows from it is asked of BlueZ, so a refused
     trust or release says its error and then the event; an agent whose
     release failed -- or whose registration timed out -- is released
     again before anything else, the machine bondable no longer than it
     must be; a change refused part-way, or a reading that failed, is read
     again whole; and where the connection let messages go in a flood,
     the asks that waited then -- BlueZ's answer to one among them,
     perhaps -- are told from what BlueZ holds, read again from whoever
     holds its name now: paired, connected, or failed and the pairing
     cancelled. A wait ends in its time however much a stranger sends.
   - `service`: the interface `de.ts13.atomos.Bluetooth`
     (`data/de.ts13.atomos.Bluetooth.varlink`), which the settings daemon
     serves on a socket in the person's runtime directory, and to the
     person's own processes alone -- a peer the kernel names as another
     user is ended at once. `Watch` says what BlueZ holds, the question
     asked and the digits shown, and with `more` says it all again at
     each change, with how a pairing or connection ended; a watcher too
     far behind is told `Behind` and watches again. Every other method is
     one of the client's asks, its refusals named (`UnknownObject`,
     `PairingRuns`, `OutOfBounds`, `Unanswerable`, `Refused`).
   - **An answer names the question it answers.** Each question the agent
     holds has a serial, new for every question and going on across
     BlueZ leaving and coming back, which `Watch` gives with it; `Answer`
     carries it, and a comparison is confirmed by the six digits it
     showed. An answer to another question than the one asked now -- one
     the person saw before BlueZ withdrew it and the same device, with the
     same digits even, asked again -- or a comparison confirmed with other
     digits, is `Unanswerable` and leaves the question asked: a stale or
     racing answer of Settings' or the shell's never approves a pairing
     the person did not see (the security review of the first commit,
     2026-12-21: consent checked at one time and used at another).
   - **Where it meets the settings daemon.** The daemon binds the socket,
     hands its listener to `Service::listening`, and adds to its one
     `poll(2)` the client's descriptor, `Service::watched` and
     `Bluetooth::wakes`; after each wake it calls `Service::round`, and
     polls again at once while `Service::ready` holds. The daemon
     (M22.19's settingsd) had not landed when this was written; its row
     carries the hosting.
5. **Tested** by unit tests of every decision, property tests of the model
   in every order and of any message, a fuzz target (`follow_bluez_objects`),
   integration tests against a BlueZ of the test's own on a bus of the
   test's own -- each way of pairing, a refusal, a stranger's question and
   signal, an unbidden bond, refused trusts, releases and readings, BlueZ
   leaving and coming back, floods while a pairing and a connection wait,
   the invitation, and the service over its socket -- the hardening
   oracle, and a QEMU run with BlueZ's virtual controllers (`btvirt`).
   It proves the system side -- the unit confined, the policy read, the
   adapter powered and neither discoverable nor bondable -- and the
   crate's own: the test reaches the machine's system bus over SSH, as
   `busctl --host` does, and the client makes the first controller
   visible while the second, standing for a phone, pairs with it by
   numeric comparison, both sides showing the same digits; a second
   controller pairing by Just Works is never put to the person, and the
   bond the kernel takes for it is undone at once; the invitation ends at
   its time. With a session's PipeWire running, BlueZ holds PipeWire's
   A2DP and HFP endpoints.

## Consequences

- A pairing is the person's act alone: one they start from the machine,
  or -- a phone pairs from its own side -- the one device they compare
  digits with while they have made the machine visible. A device that asks
  at any other time, or asks with nothing to compare, is refused unseen.
  What the kernel accepts by itself while the machine is bondable -- a
  bond by Just Works in which neither side asks for protection from a man
  in the middle -- is undone at once and said (`Unbidden`); the window it
  has is the pairing's, or the invitation's, and at most five minutes.
- **Secure Connections on, not only, departs from the research's
  recommendation** (Q5, its premise corrected above); confirmed by the
  coordinator on 2026-12-21, since `only` would leave Bluetooth without
  audio, and put on the owner's list. What stays open: a device without Secure Connections
  pairs by Secure Simple Pairing on P-192, and a link whose devices both
  allow legacy authentication is open to the downgrades Secure Connections
  only shuts (BIAS; BLUFFS, CVE-2023-24023). The kernel's least key size of
  seven bytes (the fix of KNOB) holds either way, and a legacy PIN --
  Bluetooth 2.0 -- is still refused by the agent. Secure Connections only
  is one line of `main.conf` for a machine that pairs only keyboards and
  phones.
- **A device paired is trusted**: BlueZ lets its services connect without
  asking the agent, so that a headset reconnects by itself. The person's
  pairing is the consent; a device that took another's keys, or spoofs its
  address with them, is trusted as well -- what a bond means in Bluetooth
  everywhere.
- **The discoverable time is BlueZ's to keep**, in each controller's
  `settings` file under the kept place, so it outlives a reboot: a time
  that differs from `main.conf`'s, and -- where a program set the time to
  0, which is for ever -- the discoverable state itself. While Debian's bus
  policy lets every local connection call BlueZ, any local program can
  make the machine visible for good, across reboots; the client sets the
  time each time before it makes the machine discoverable, and M22.105,
  which closes the bus, closes this too. `main.conf`'s 120 s is the first
  boot's.
- **Bonds are kept only on a machine with a pool**: on one without, BlueZ's
  place is in memory, every pairing is lost at each start, and the build
  asks for the `state-in-memory` warning to be acknowledged (decision 0094
  as amended). A laptop that pairs a headset wants a pool.
- Deferred, each a roadmap row: `bluetoothd` as a service user rather than
  root, as ChromeOS runs it (a bus policy naming its owner, and its
  devices' ownership) -- taken 2026-12-23, see the amendment above; who may call BlueZ at all on the bus (today Debian's
  policy lets every local connection), which the atomos broker's per-app
  policy decides (Q-590); the Settings page and the shell's pairing role,
  which call `de.ts13.atomos.Bluetooth`, and the settings daemon serving it
  (M22.19); BlueZ's
  plugins atomos uses none of -- the SIM Access server among them, which
  every paired device sees on a machine without a SIM -- left out
  (M22.111); a reference headset paired on the test laptop.
