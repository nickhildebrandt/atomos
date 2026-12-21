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
directory's mode was not the unit's.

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
on the build VM through `vm-qemu.sh`: root logs in, loads `hci_vhci`, starts
`btvirt -l2` as a transient unit (`systemd-run`), waits for the second
controller to be powered on the bus, and asks `systemctl show`,
`systemd-analyze security --threshold=25 bluetooth.service`, `busctl
get-property` of each adapter, `btmgmt --index 0 info`, and the boot's
journal of the daemon and the kernel, all of it read back.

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
the claim `hardening:confined/bluetooth.service`. `bluetoothd` stays root:
only root owns `org.bluez` by Debian's bus policy, and `/dev/uhid` and
`/dev/uinput` are root's.
