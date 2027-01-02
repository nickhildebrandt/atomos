# 0161 -- bluetoothd confined

**Date:** 2026-12-21
**Question:** What does the drop-in atomos lays over Debian's
`bluetooth.service` (roadmap M22.20) cost `bluetoothd` -- does it still
drive its controllers under it -- and what is its exposure, as
`systemd-analyze security` measures it, before and after? And does the
policy atomos writes into BlueZ's `main.conf` reach the controller?
**Answer:** **Debian's unit scores 6.0, the drop-in brings it to 2.2 --
offline, as the oracle reads the two files, and on the running machine
alike -- and the daemon drives two virtual controllers under it**: both
powered as they appear, neither discoverable nor pairable without an agent,
`DiscoverableTimeout` 120, and the controller's settings `secure-conn` and
`privacy` without `discoverable`, `connectable` or `bondable`. Its journal
and the kernel's say nothing was refused that its work needs. Two things it
said were not known before: the image's audit refused `/var/lib/bluetooth`,
which no part of the state model named -- the bonds would have been lost at
every start -- and systemd said at every start that the configuration
directory's mode was not the unit's. **Amended 2026-12-23:** run as an
account of its own, `atomos-bluetoothd` (roadmap M22.104), it scores 2.0
and drives the same controllers; see the last section.

---

## Input

Debian 13's `bluez` 5.82-1.1, its unit
(`crates/atomos-modules/tests/fixtures/units/bluetooth.service`, byte for
byte), and the drop-in the `drivers` module writes for `hardware:
[bluetooth]` (`BLUEZ` in `crates/atomos-modules/src/drivers.rs`): the
baseline of every atomos unit, `AF_UNIX AF_BLUETOOTH AF_ALG`,
`CAP_NET_ADMIN CAP_NET_BIND_SERVICE`, `/dev/rfkill`, `/dev/uhid` and
`/dev/uinput`, `StateDirectory=bluetooth`.

The machine: the acceptance tests' login fixture (`bounded`, `target:
vm`, no pool) with `hardware: [bluetooth, audio]` and the package
`bluez-test-tools` added, which brings BlueZ's emulator `btvirt` -- the
test's alone, never the product's.

## Hardware

Offline: an AMD Ryzen 7 PRO 8700G, Debian 13, Linux 6.12.121, systemd 257
(257.13-1~deb13u1). Running: QEMU under KVM on the Azure build VM
`atomos-build5`, 2 GiB, Debian's kernel 6.12 in the image.

## Method

Offline, the oracle `systemd_analyze_scores_every_hardened_daemon_under_its_ceiling`
(`crates/atomos-modules/tests/hardened.rs`), which lays Debian's unit alone,
and then with the drop-in a build wrote, in a tree of its own and asks:

```
systemd-analyze security --offline=true --root=<tree> --threshold=25 bluetooth.service
```

Running, the acceptance test
`a_machine_with_bluetooth_drives_its_controllers_confined_and_under_its_pairing_policy`,
on the build VM, [as a QEMU test is run](README.md#running-a-records-commands):
root logs in, loads `hci_vhci`, starts `btvirt -l2` as a transient unit
(`systemd-run`), waits for the second controller to be powered on the bus,
and asks `systemctl show`, `systemd-analyze security --threshold=25
bluetooth.service`, `busctl get-property` of each adapter, `btmgmt --index 0
info`, and the boot's journal of the daemon and the kernel, all of it read
back.

## Raw numbers

| | |
| --- | --- |
| `systemd-analyze security`, offline, Debian's unit | 6.0 MEDIUM |
| The same, under the drop-in | 2.2 OK |
| The same, on the running machine | 2.2 OK |
| The ceiling (`BLUETOOTH_EXPOSURE`) | 2.5 |
| `hci0`, `hci1`: `Powered`, `Discoverable`, `Pairable`, `DiscoverableTimeout` | `b true`, `b false`, `b false`, `u 120` |
| `btmgmt info`, current settings | `powered ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver` |
| `btmgmt info`, supported settings | `powered connectable fast-connectable discoverable bondable link-security ssp br/edr le advertising secure-conn debug-keys privacy static-addr phy-configuration cis-central cis-peripheral` |
| `hci1`, `hci0`: `Name`, `Class` (third run) | `s "bounded"`, `s "bounded #1"`; `u 4194304` |
| From `btvirt` started to both controllers powered | under 1 s (journal: 18.031 s to 18.197 s) |

Three runs: the first stopped at the image's audit (below), the second
answered all of the above, the third with the configuration directory's
mode told (below) and the adapters' names asked as well. The daemon's
journal of the second run, whole:

```
systemd[1]: Started atomos-test-btvirt.service - [systemd-run] /usr/bin/btvirt -l2.
systemd[1]: Starting bluetooth.service - Bluetooth service...
(uetoothd)[1540]: bluetooth.service: ConfigurationDirectory 'bluetooth' already exists but the mode is different. (File system: 755 ConfigurationDirectoryMode: 555)
bluetoothd[1540]: Bluetooth daemon 5.82
systemd[1]: Started bluetooth.service - Bluetooth service.
bluetoothd[1540]: Starting SDP server
bluetoothd[1540]: plugins/hostname.c:hostname_init() open(/proc/sys/kernel/hostname): No such file or directory (2)
bluetoothd[1540]: src/plugin.c:init_plugin() Failed to init sixaxis plugin
bluetoothd[1540]: Bluetooth management interface 1.23 initialized
bluetoothd[1540]: src/adapter.c:load_irk() Unable to load key file from /var/lib/bluetooth/00:AA:01:01:00:01/identity: (No such file or directory)
bluetoothd[1540]: No IRK stored
bluetoothd[1540]: Generated IRK successfully
bluetoothd[1540]: Battery Provider Manager created
(the same three lines for 00:AA:01:00:00:00)
```

## What it found

- **The bonds had no place.** The first build stopped at the image's
  audit: `bluetooth.service` keeps state in `/var/lib/bluetooth`, which the
  state model ([decision 0094](../decisions/0094-one-state-model.md)) did
  not know. That directory holds every paired device's keys and the
  machine's own identity resolving key -- `Generated IRK successfully` above
  is the first start making one. Lost at every start, every headset,
  keyboard and mouse would have to be paired again after each reboot, and
  a device holding the old keys would be refused. It is now a kept place,
  `atomos_config::state::BONDS`: `<pool>/atomos-bluetooth`, `root:root
  0700`, 16 MiB, and on a machine without a pool the required warning
  `state-in-memory` names it.
- **The configuration directory's mode.** Debian's unit asks 0555 of
  `/etc/bluetooth`, which the package lays 0755, and systemd said so at
  every start. The drop-in tells it the package's mode
  (`ConfigurationDirectoryMode=0755`), and the third run's journal said it
  no more, which the acceptance test now asks.
- **The hostname plugin reads no `/proc/sys`.** The baseline's
  `ProcSubset=pid` hides `/proc/sys/kernel/hostname`; the plugin goes on
  and asks `systemd-hostnamed` over the bus for the names and the chassis,
  which is where the adapter's name comes from: `bounded` and `bounded #1`,
  the machine's host name, in the third run. Nothing lifted.
- **The `sixaxis` plugin does not start.** By its source it opens a udev
  monitor at its start -- netlink, which the drop-in does not grant -- to
  see a game controller plugged in by cable and pair it over that cable: a
  pairing nobody began in Settings. That netlink is the cause is read from
  the source, not measured apart; the family stays closed either way, and a
  controller pairs the way every other device does.
- **Not measured: BLE-MIDI.** Where Debian's build carries BlueZ's MIDI
  profile, it writes to ALSA's sequencer, `/dev/snd/seq`, which the drop-in
  does not grant: a MIDI instrument over Bluetooth LE would connect and play
  nothing. No row asks for it; one that does grants the device.
- **The policy reaches the controller.** `secure-conn` and `privacy` are
  set; `discoverable`, `connectable` and `bondable` are not, on a machine
  with nothing paired. The management interface says Secure Connections,
  not whether only them: `only` is the mode `MGMT_OP_SET_SECURE_CONN` 0x02,
  which `btmgmt info` shows as the same bit. These runs were made under
  `SecureConnections = only`, which was then dropped for `on` (below): the
  observation stands for both, as the bit is the same.
- **`only` was dropped for `on`** (review, 2026-12-21). In Secure
  Connections Only mode the kernel takes a BR/EDR link only with an
  authenticated P-256 key, and as responder over LE refuses Just Works: a
  headset, earbuds or a speaker -- no keypad, no display, pairing by Just
  Works alone -- could never pair. Under `on`, Secure Connections wherever
  both sides have them; legacy PIN pairing stays impossible, as the
  pairing agent refuses every PIN request, and the kernel's checks stand
  against a downgrade of the key's size or of Secure Connections.

## When the controller takes a bond

`main.conf` says `AlwaysPairable = false`. Whether that makes the
controller bondable only while a *default* agent is registered, or while
any agent is, decides how the pairing agent registers (decision 0226). The
same machine, fifth run: one `bluetoothctl` -- which registers an agent of
its own as it starts, not as the default -- fed its commands through a
pipe held open, each look a second after it answered, `btmgmt --index 0
info`'s current settings and `Adapter1.Pairable` of `hci0`, verbatim:

```
none: settings: powered ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver | pairable: b false
started: settings: powered bondable ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver | pairable: b true
off: settings: powered ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver | pairable: b false
registered: settings: powered bondable ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver | pairable: b true
default: settings: powered bondable ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver | pairable: b true
ended: settings: powered ssp br/edr le secure-conn privacy cis-central cis-peripheral iso-broadcaster sync-receiver | pairable: b false
```

and what `bluetoothctl` said, its colours and prompts' padding taken out:

```
hci1 new_settings: powered bondable ssp br/edr le secure-conn privacy ...
hci0 new_settings: powered bondable ssp br/edr le secure-conn privacy ...
Agent registered
[CHG] Controller 00:AA:01:01:00:01 Pairable: yes
[CHG] Controller 00:AA:01:00:00:00 Pairable: yes
[bluetoothctl]> agent off
hci1 new_settings: powered ssp br/edr le secure-conn privacy ...
hci0 new_settings: powered ssp br/edr le secure-conn privacy ...
Agent unregistered
[CHG] Controller 00:AA:01:01:00:01 Pairable: no
[CHG] Controller 00:AA:01:00:00:00 Pairable: no
[bluetoothctl]> agent KeyboardDisplay
hci1 new_settings: powered bondable ssp br/edr le secure-conn privacy ...
hci0 new_settings: powered bondable ssp br/edr le secure-conn privacy ...
Agent registered
[CHG] Controller 00:AA:01:01:00:01 Pairable: yes
[CHG] Controller 00:AA:01:00:00:00 Pairable: yes
[bluetoothctl]> default-agent
Default agent request successful
```

**Any registered agent makes every controller bondable and `Pairable`;
the default request changes neither; with the last agent gone, both are
off again** -- the agent unregistered, or its program ended at the end of
its input. So BlueZ 5.82 makes the controller bondable while an agent is
registered, not only while the default one is. "Bondable exactly while the
person pairs" holds for an agent registered when the person starts a
pairing and unregistered when it settles, default or not; and it holds
only while no other program on the bus keeps an agent registered -- any
local program may (Debian's bus policy lets anybody call `org.bluez`). The
daemon's journal said nothing of either. The test asserts all six looks.
The first attempt (fourth run) used one `bluetoothctl` per stage and could
not tell the cases apart: each registered its agent at its start, and its
own `agent KeyboardDisplay` then failed with "Failed to register agent
object".

## A headset's pairing under `SecureConnections = on`

Seventh run, with `on`: the second controller stands for a headset -- no
input, no output. One `bluetoothctl`, its agent `NoInputNoOutput` and the
default, makes the second controller visible, the first scans, finds it
and pairs it. What `bluetoothctl` said, verbatim but for its colours, its
prompts' padding and the settings lines cut short:

```
[bluetoothctl]> pair 00:AA:01:01:00:01
Attempting to pair with 00:AA:01:01:00:01
hci0 device_flags_changed: 00:AA:01:01:00:01 (BR/EDR)
hci1 00:AA:01:00:00:00 type BR/EDR connected eir_len 17
hci0 00:AA:01:01:00:01 type BR/EDR connected eir_len 14
hci0 new_link_key 00:AA:01:01:00:01 type 0x07 pin_len 0 store_hint 1
hci1 new_link_key 00:AA:01:00:00:00 type 0x07 pin_len 0 store_hint 1
[CHG] Device 00:AA:01:01:00:01 Connected: yes
[CHG] Device 00:AA:01:01:00:01 Bonded: yes
[CHG] Device 00:AA:01:01:00:01 Paired: yes
Pairing successful
[bounded #1]> info 00:AA:01:01:00:01
Device 00:AA:01:01:00:01 (public)
	Name: bounded
	Alias: bounded
	Class: 0x00400000 (4194304)
	Paired: yes
	Bonded: yes
	Trusted: no
	Blocked: no
	Connected: yes
	LegacyPairing: no
	UUID: A/V Remote Control Target (0000110c-0000-1000-8000-00805f9b34fb)
	UUID: A/V Remote Control        (0000110e-0000-1000-8000-00805f9b34fb)
	UUID: SIM Access                (0000112d-0000-1000-8000-00805f9b34fb)
	UUID: PnP Information           (00001200-0000-1000-8000-00805f9b34fb)
	UUID: Generic Access Profile    (00001800-0000-1000-8000-00805f9b34fb)
	UUID: Generic Attribute Profile (00001801-0000-1000-8000-00805f9b34fb)
	UUID: Device Information        (0000180a-0000-1000-8000-00805f9b34fb)
	Modalias: usb:v1D6Bp0246d0552
```

and what BlueZ kept, each side's record of the other:

```
/var/lib/bluetooth/00:AA:01:00:00:00/00:AA:01:01:00:01/{attributes,info}
/var/lib/bluetooth/00:AA:01:01:00:01/00:AA:01:00:00:00/{attributes,info}
```

- **The bond forms by Just Works over Secure Connections**: link key type
  0x07 is an unauthenticated combination key from P-256 (Core
  Specification, Vol 4, Part E, 7.7.24) -- the key a headset gets, and
  the one Secure Connections Only mode would have refused.
  `LegacyPairing: no`.
- **Neither side was asked.** No `(yes/no)` came from `bluetoothctl`'s
  agent: with an agent of no input and no output, BlueZ took the incoming
  Just Works pairing without asking it. Whether a `KeyboardDisplay` agent,
  as the pairing agent registers, is asked `RequestAuthorization` there is
  for the agent's own test.
- **The machine offers SIM Access** (`0x112d`): BlueZ's `sap` plugin
  serves the SIM Access Profile on a machine with no SIM. Every paired
  device sees it; nothing here turns it off.
- The daemon's journal said nothing during the pairing.

## Conclusion

The ceiling is 2.5: the measured 2.2 and the room a systemd update moving
a weight needs, under Debian's 6.0, so a drop-in that did not apply fails
the claim `hardening:confined/bluetooth.service`. As measured on
2026-12-21 `bluetoothd` stayed root: only root owns `org.bluez` by
Debian's bus policy, and `/dev/uhid` and `/dev/uinput` are root's. Both
are lifted since, below.

## Run as a user of its own (2026-12-23)

**Question:** Does `bluetoothd` drive its controllers as an account of
its own, `atomos-bluetoothd`, with no root left, and what does BlueZ not
allow that way?

**Input:** the drop-in above and, from the `drivers` module, the
account (no shell, no home, a group of its own), a second drop-in with
`User=` and the two capabilities ambient (`systemd::run_as`, the
supplicant's way, decision 0243), a bus policy of atomos's own
(`/etc/dbus-1/system.d/atomos-bluetoothd.conf`) granting the account
what Debian's grants root and nothing more, and a udev rule giving the
account's group `/dev/uhid` and `/dev/uinput` (0660) and `/dev/rfkill`
(0664). The bonds' place belongs to the account (`atomos_config::state::BONDS`).

**Hardware:** QEMU under KVM on the Azure build VM `atomos-build3`, the
same fixture and test as above.

**What the machine said** (the acceptance test asks each and holds it):

```
user: atomos-bluetoothd
capabilities: 0000000000001400 0000000000001400
threads: 1 of 1
bonds: atomos-bluetoothd atomos-bluetoothd 700
node /dev/uhid: atomos-bluetoothd 660
node /dev/uinput: atomos-bluetoothd 660
node /dev/rfkill: atomos-bluetoothd 664
under-the-ceiling: 0
→ Overall exposure level for bluetooth.service: 2.0 OK :-)
hci0 Powered: b true
hci1 Powered: b true
current settings: powered ssp br/edr le secure-conn privacy ...
```

`0x1400` is `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`, effective and
ambient, and nothing else. Both controllers came up powered, the
policy's settings reached them as before, and the Just Works pairing and
PipeWire's endpoints below passed unchanged.

**What BlueZ does not allow:** nothing it needs is root's alone once the
two capabilities are ambient. The kernel's management channel asks
`CAP_NET_ADMIN`, and binding the profiles' L2CAP numbers below 0x1001
asks `CAP_NET_BIND_SERVICE`; both are capabilities, not a user. Debian's
unit's `LimitNPROC=1`, which root's processes never meet, now binds: the
daemon runs as one task (`threads: 1 of 1`), so the limit holds and
stays. The `sixaxis` plugin still fails to start, as above, for the same
reason.

**What the policy opened, and what closes it.** Debian's grants for
root name interfaces, not destinations: the programs `bluetoothd` calls
(the agent, PipeWire's endpoints, GATT applications) are known only by
unique names. Granted to a user, the `org.freedesktop.DBus.Properties`
grant reaches every service on the bus, and a user's rule overrides what
another service's policy denies everyone. The test asked Debian's
`wpa_supplicant`, whose policy lets only root and `netdev` in, for a
property, with the package added to the fixture:

```
as-root: s "info"
as-bluetoothd: Failed to get property DebugLevel on interface fi.w1.wpa_supplicant1: Access denied
without-the-deny: s "info"
```

With the policy's last rule, `<deny send_destination="fi.w1.wpa_supplicant1"/>`,
the account is refused. With that rule taken out (a copy laid over the
file, the bus told to read its policy again), the same call is answered:
a `bluetoothd` taken over from the radio could have set the supplicant's
properties, among them its networks'. Not measured: every other
system service an image may carry. systemd's own services ask polkit
for what changes the machine, which refuses an account without a
session; a service that trusts its bus policy alone and is added later
needs the same deny.

**Amended 2026-12-24** (displaybushooks, roadmap M4.179): the deny by
name was a patch over a grant too wide. The policy now grants no
`org.freedesktop.DBus.Properties` at all and `ObjectManager`'s
`GetManagedObjects` only at the roots PipeWire and WirePlumber register,
read from bluez 5.82's and PipeWire 1.4's sources: `bluetoothd` sets no
property of a program registered on an atomos machine, and reads only
`hostname1`'s, which that service's own policy grants everyone. The deny
went with the grant it guarded against. The acceptance test now asks how
many of `bluetoothd`'s calls the bus refused while PipeWire's endpoints
were held and a headset paired (none), and its breaker lays Debian's
grant to every destination back into a copy of the policy: the
supplicant answers the account then, and refuses it otherwise.
WirePlumber's BLE-MIDI server, which offers the machine as a Bluetooth
MIDI instrument, is switched off where a sound server meets Bluetooth
(`/etc/wireplumber/wireplumber.conf.d/atomos-bluetooth-midi.conf`): it is
made anew at `/midiserver<N>` each time the session comes back to the
front, a path no exact grant follows. Its device enumeration (`/midi`)
stays. Measured on the acceptance test's machine, the system bus watched
by root as a session's PipeWire starts: WirePlumber registers `/midi` on
each of the two controllers, `bluetoothd` reads it back twice and answers
nothing with an error, and no `/midiserver` path goes by; the bus refused
none of `bluetoothd`'s calls with the server's grant gone. The test now
asks the same.

**Conclusion:** `bluetoothd` runs as `atomos-bluetoothd`. The exposure
falls from 2.2 to 2.0. The ceiling stays 2.5, as the supplicant's stayed
when it got its own account. The test now asks the user, the
capabilities, the task count, the bonds' owner, the three devices'
group and mode, and the supplicant's refusal, so a build that lost any
of them fails.
