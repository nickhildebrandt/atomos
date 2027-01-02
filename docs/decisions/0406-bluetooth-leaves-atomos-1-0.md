# 0406 -- Bluetooth leaves atomos 1.0: no stack, no driver, no page, and the kernel refuses its modules

**Date:** 2026-12-27 · **Status:** accepted: the owner's decision (chat,
2026-12-27 about 10:55, registered as D-20261227-1045, which replaces
D-20261222-1240); how it is carried out, the lane bluetoothout's ·
**Paragraphs:** §5c, §11b, §12, §12a, §12c · roadmap M22.665 ·
REQ-PERIPHERAL-133 · **Supersedes:**
[0226](0226-bluetooth-pairs-only-at-the-person-s-word.md) (Bluetooth,
whole) · **Amends:**
[0015](0015-coarse-driver-categories.md) (the sixth category, `bluetooth`),
[0094](0094-one-state-model.md) (BlueZ's bonds, a kept place),
[0217](0217-atomos-system-settings-and-its-page-to-service-map.md) (the
Bluetooth page's row),
[0263](0263-the-hardware-test-harness.md) (the `bluetooth` capture),
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (the
`bluetooth` resource),
[0297](0297-one-protected-dialog-for-every-secret-and-approval.md) (the
Bluetooth agent among the askers),
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md) (the
Bluetooth interface's names and BlueZ's `org.bluez`),
[0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md) (the
Bluetooth page)

## Context

The owner, 2026-12-27 about 10:55, in chat (translated): "Bluetooth in
itself is always a problem for security and I do not really need it. So we
leave Bluetooth out completely for 1.0." And with it: no stopgaps and no
dead code -- Bluetooth goes, it is not switched off; it stays readable in
Git's history.

Until then [decision 0226](0226-bluetooth-pairs-only-at-the-person-s-word.md)
gave a machine that named the hardware category `bluetooth` Debian's BlueZ,
confined and run as a user of its own, under a pairing policy of atomos's
(Secure Connections on, D-20261222-1240), PipeWire's Bluetooth plugin and
its codecs beside `audio`, the controllers' firmware, the crate
`atomos-bluetooth` hosted in the settings daemon, a Settings page, a
permission resource, a capture of the hardware harness and a QEMU test with
BlueZ's emulated controllers. A machine that did not name it got none of
that -- but every machine still shipped the kernel's Bluetooth stack and
every controller's driver, and loaded them wherever an adapter was: the
kernel's Bluetooth code ran, and answered radio traffic, on a machine whose
configuration never asked for Bluetooth. Its record is long (BlueBorne,
CVE-2017-1000251; BleedingTooth, CVE-2020-12351 and -12352; the HID
injection CVE-2023-45866; BIAS and BLUFFS against every stack), and most of
it is in the kernel's half, which a missing `bluetoothd` does not close.

## Decision

1. **Nothing of Bluetooth is built, shipped or offered.** Out: the crate
   `atomos-bluetooth` (its client, agent, model, service and fuzz target),
   its hosting in `atomos-settingsd`, the Settings page and its feed, the
   word "Bluetooth" among the Network and Sound pages' search terms and
   every catalogue's words for it in their translations (the coordinator's
   ruling of 2026-12-27; a search for it finds no page), the
   hardware category `bluetooth` (BlueZ, `libspa-0.2-bluetooth` and its
   codecs, the controllers' firmware packages, `bluetoothd`'s drop-in, user,
   bus policy, device rules, configuration files and kept place), the
   permission resource `bluetooth`, the namespace's standard name
   `org.bluez` (and with it the namespace's rule that a standard's bare
   name is a name, which `org.bluez` alone used), the manifests' address
   families `AF_BLUETOOTH` and `AF_ALG` (`bluetoothd` the only program that
   opened a kernel-cipher socket), the fields of a package's daemon's
   hardening that only `bluetoothd` used (its state directory, its
   configuration directory's mode and its ceiling of tasks), the hardware
   harness's `bluetooth` capture, and the QEMU test with `btvirt`. What a
   package that stays still brings of it, dpkg leaves out: network-manager's
   Bluetooth device plugin, `libnm-device-plugin-bluetooth.so`, which
   NetworkManager loads only where its file is; and the Bluetooth
   controllers' firmware that Debian ships beside the Wi-Fi cards' --
   Intel's `intel/ibt-*` in firmware-iwlwifi, Realtek's `rtl_bt/` in
   firmware-realtek, MediaTek's `BT_RAM_CODE_*` and its MT7622 and MT7668
   patches in firmware-mediatek, Qualcomm's `qca/` and Atheros' `ar3k/` and
   `ath3k-1.fw` in firmware-atheros, TI's `TIInit_*` scripts in
   firmware-ti-connectivity, Broadcom's `*.hcd` and NXP's `nxp/uart*` in
   firmware-misc-nonfree -- each by a filter of its own with its reason
   (the coordinator's ruling of 2026-12-27 on the lane's first review). A
   file a Wi-Fi driver names as well stays (MediaTek's MT7663 patch,
   Marvell's combined firmware under `mrvl/`): `atomos-modules`' test
   with real dpkg installs Debian's kernel and the firmware packages and
   holds, by each Wi-Fi driver's own `.modinfo`, that no firmware it names
   is left out and that every such file a package ships is unpacked. A
   configuration that names `hardware: [bluetooth]` is refused at the
   word, saying why and naming this record (decision 0082: nothing is
   translated).
2. **The kernel's Bluetooth modules are blocked on every image**, in the
   one place atomos blocks modules, the blocklist
   (`atomos_config::expectations::blocklist`), as a category of its own:
   the stack (`bluetooth`), what is built on it alone (`bnep`, `hidp`,
   `rfcomm`, `bluetooth_6lowpan`), the kernel's virtual controller
   (`hci_vhci`) and every controller's driver with the vendors' helpers --
   the reverse closure of `bluetooth` in Debian 13's `modules.dep`, 29
   modules. So, as for every category, dpkg leaves their files out of the
   kernel's package, and the build refuses an image in which a module that
   stayed needs one of them, or the kernel has one built in. The kernel
   refuses the stack by its name whoever asks (`module_blacklist=` on the
   signed UKI's line), and every other module of the category with it: each
   needs `bluetooth`, and the kernel loads no module whose symbols are not
   there. The 28 others are not named on the line, which the kernel bounds
   at 2048 bytes and every word of the image shares -- they would take some
   230 of it; the category says which it refuses by name and which need
   those (`Category::refused`, `Category::needing`), and `atomos-modules`'
   oracle proves against the kernel's own `modules.dep` that each of the
   second needs one of the first.
3. **Combined Wi-Fi and Bluetooth chips keep their Wi-Fi.** In Debian's
   kernel every Wi-Fi driver is a module apart from its chip's Bluetooth
   driver -- Intel's `iwlwifi` from `btintel`, Realtek's `rtw88`/`rtw89`
   from `btrtl`, MediaTek's `mt7921e` from `btmtk`, Qualcomm's `ath11k`
   from `btqca`, Broadcom's `brcmfmac` from `btbcm` -- and none needs
   anything of Bluetooth's: in the reverse closure of `bluetooth`, read from
   Debian 13's `modules.dep`, no Wi-Fi driver stands but one. **The one
   exception is Redpine's RS9113 and RS9116** (USB `1618:9113` and
   `1618:9116`): Debian builds `rsi_91x` with `CONFIG_RSI_COEX`, which
   links it to `btrsi` and so to `bluetooth`; its Wi-Fi goes with them, and
   both its modules are on the list. The build's own proof (point 2) holds
   that no other module was missed, on every image's kernel.
4. **A running machine is asked**, on every image: `hardening:not_shipped/bluetooth`
   (no `bluetooth` module in the tree, unknown to `modprobe`), the
   blocklist's whole word as the kernel reports it, and two claims of
   their own -- `hardening:bluetooth/no_socket`, `socket(2)` of
   `AF_BLUETOOTH` answering `EAFNOSUPPORT` (a claim kind of its own,
   `address-family-unsupported`, asked outside any system call filter,
   which answers the same -- or, since the coordinator's ruling of
   2027-01-02 (a), under the claims' unit's, which passes this family to
   the kernel from the one list its daemon counts by), and `hardening:bluetooth/no_controller`,
   `/sys/class/bluetooth` not there (`path-absent`): the class the stack
   registers as it loads, each controller a device of it once its driver
   has bound -- so on a machine with an adapter, its device is there and
   no driver holds it. Neither claim can be broken on a running machine --
   nothing that would make it untrue is in the image or loadable -- so each
   is shown able to fail by `atomos-testkit`'s QEMU guest: Debian's own
   signed `bluetooth` refused by the image's line with `EPERM` and
   `hci_vhci` with it (its symbols not there, `ENOENT`), the family
   unsupported, no controller; and with the line without the word, both
   loaded, the family opened and the kernel's virtual controller driven.
   The guest asks the kernel as the daemon's two answers do -- the same
   `socket(2)` and the same look at the class's directory -- and the
   answers' own tests hold each to its verdict on either outcome; the
   daemon itself is not run in that guest. The coordinator accepted this
   in place of a breaker, as `hardening:modules/blocked` is accepted, on
   2026-12-27 (ruling 3 on the lane's first review).
5. **What stays.** The rfkill reader of the Network Manager decodes the
   kernel's switch types as the kernel numbers them, `Bluetooth` among
   them: an interface's numbers, not a feature. The kiosk's
   `DefaultWebBluetoothGuardSetting` stays at 2: a page's request for a
   Bluetooth device is refused by Chromium before it reaches a kernel that
   has none to give. BlueZ's library, `libbluetooth.so.3`, stays whole in
   its package, libbluetooth3, which network-manager depends on: another
   package an image may take links it (brltty, for one), and without the
   family in the kernel it reaches nothing (ruling 1 of 2026-12-27).
   Measurement 0161 stays as the record of what was measured.

## Alternatives

- **Keep the code and switch Bluetooth off** (the category unnamed by
  default, as it was): the owner's "no stopgaps, no dead code" rules it
  out, and it left the kernel's half loaded wherever an adapter is.
- **Block only `bluetooth`**: every other module needs it, so none of them
  would load either -- but they would ship, a signature check away from the
  kernel, and the build's proof that nothing missed a dropped module would
  refuse the image. Every category lists its whole closure.
- **Leave the modules shipped and only refuse them by name**: §12c and the
  owner's ruling of 2026-12-20 on the blocklist -- a module shipped is
  attack surface, whether anything loads it or not.
- **Keep Redpine's Wi-Fi by shipping `btrsi` and `bluetooth` for it**: the
  family would then exist wherever that driver loads, against point 4.

## Consequences

- No headset, keyboard, mouse, phone or watch connects over Bluetooth to
  an atomos 1.0 machine; a USB headset or a 2.4 GHz receiver of its own
  does. The Settings have no Bluetooth page, the quick settings no toggle,
  the permission model no resource for it.
- A machine whose only Wi-Fi is a Redpine RS9113 or RS9116 has no Wi-Fi.
- What only the test laptop can show: that its combined Intel chip's
  Bluetooth half is present on USB with no driver bound while `iwlwifi`
  drives its Wi-Fi -- the claims of point 4 run there, and the harness's
  `devices` capture records the interface and its driver.
- The requirements of decision 0226 and the others that speak of Bluetooth
  are brought to this record. Superseded by it, each named, as only
  Bluetooth fulfils it: REQ-PERIPHERAL-28, REQ-PERIPHERAL-32,
  REQ-PERIPHERAL-33, REQ-PERIPHERAL-34, REQ-PERIPHERAL-35,
  REQ-PERIPHERAL-36, REQ-PERIPHERAL-37, REQ-PERIPHERAL-38,
  REQ-PERIPHERAL-39, REQ-PERIPHERAL-40, REQ-PERIPHERAL-41,
  REQ-PERIPHERAL-42, REQ-PERIPHERAL-43, REQ-PERIPHERAL-44,
  REQ-PERIPHERAL-45, REQ-PERIPHERAL-46, REQ-PERIPHERAL-47,
  REQ-PERIPHERAL-48, REQ-PERIPHERAL-49, REQ-PERIPHERAL-50,
  REQ-PERIPHERAL-51, REQ-PERIPHERAL-52, REQ-PERIPHERAL-53,
  REQ-PERIPHERAL-54, REQ-PERIPHERAL-55, REQ-PERIPHERAL-56,
  REQ-PERIPHERAL-57, REQ-PERIPHERAL-58, REQ-PERIPHERAL-59,
  REQ-PERIPHERAL-60, REQ-PERIPHERAL-106, REQ-PERIPHERAL-109,
  REQ-PERIPHERAL-110, REQ-PERIPHERAL-112, REQ-MODULE-38, REQ-PERM-193,
  REQ-PERM-194, REQ-PERM-195, REQ-PERM-256, REQ-PERM-257, REQ-PERM-258,
  REQ-SEC-73, REQ-SEC-74, REQ-SEC-182, REQ-STORAGE-53, REQ-STORAGE-78.
  Their tests left with the code they verified; what each says now is that
  it is not built before 1.0, and REQ-PERIPHERAL-133's claims hold the
  absence turned round. Kept in force without their Bluetooth part, as
  they hold for more than Bluetooth: REQ-STORAGE-51, REQ-PERM-220,
  REQ-LOGIN-144, REQ-NAMESPACE-8, REQ-IMAGE-257, REQ-TEST-378,
  REQ-TEST-415.
- Reversing it after 1.0 is a new decision: the crate and everything of
  0226 are in Git's history, at the commit before this record's.
