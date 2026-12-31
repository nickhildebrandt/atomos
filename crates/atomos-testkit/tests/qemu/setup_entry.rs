// SPDX-License-Identifier: Apache-2.0

//! atomos Setup reached by an uncounted entry of its own beside a counted
//! version's system entry (roadmap M8.32, storage design §9.2): one UKI
//! laid out by the build's own `deliver::laid_out` and signed for Secure
//! Boot under `EFI/atomos/`, the version's two entries written by the
//! build's own disk writer (`atomos_image::entries`), started on OVMF by
//! Debian 13's systemd-boot from one disk, and the ESP's names, systemd-
//! boot's variables and PCR 12 read back by a probe the shipped init hands
//! over to after each start.
//!
//! Two parties of a real machine are stood in for by the probe, each doing
//! exactly the rename or the write it does, so that the counting under test
//! is systemd-boot's: the update that puts a version in place with its
//! tries (`atomos_update::esp`, the system's entry `+3-0`), and -- a failed
//! update's state -- a second version's entries, its system out of tries.
//! `systemd-bless-boot` is Debian 13's own, run by the probe as
//! `systemd-bless-boot.service` runs it, with the ESP's checks relaxed as a
//! machine without udev needs them. systemd itself is stood in for too:
//! the probe is the system's init, and runs the shipped
//! `atomos-trial-generator` as systemd runs it before it loads a unit, so
//! that what it lays on each start -- the drop-ins of a version on trial
//! over exactly the units that stop the machine, and over emergency and
//! rescue mode, on a counted start alone -- is read on the same real count
//! (decision 0067).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_image::entries::{self, Kind, Version};
use atomos_image::squashfs::{Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs};
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::{FOR_THE_ESP, FOR_THE_INITRAMFS, drivers_of};
use super::setup::every_image_s_uki;
use super::{
    GUEST_MEMORY, LOADER_VARIABLES, Parts, VERSION, firmware, handed_over_with, machine, reported,
    slot_disk, the_shipped_init_starting, utf_16,
};

/// The variable the host tells the probe what to do by: under a vendor GUID
/// of this test's own.
pub(super) const ACT: &str = "AtomosTestAct";

/// [`ACT`]'s vendor GUID.
pub(super) const ACT_VARIABLES: atomos_uuid::Uuid = atomos_uuid::Uuid::from_bytes([
    0x5e, 0x7a, 0x0b, 0x32, 0x8c, 0x1d, 0x4f, 0x6e, 0x9a, 0x21, 0x7d, 0x30, 0x4b, 0x5c, 0x6e, 0x8f,
]);

/// A version newer than [`VERSION`], of its day, which an update put in
/// place and whose every try failed.
const NEWER: &str = "20261213t1200z";

/// A version older than [`VERSION`], likewise.
const OLDER: &str = "20261212t0000z";

/// The probe the system starts as its init once the shipped init handed
/// over, after every start: the kernel's line, that the writable layer is
/// shown nowhere, as an image fitted for no test shows it (`layer
/// unshown`), PCR 12 as the kernel reads it out of the TPM, systemd-boot's
/// entry, every entry it listed, the profile the stub started and the file
/// it counts the try in, each as its variable says it -- UTF-16 of ASCII,
/// its noughts taken out (an entry list's a space) -- or `none`, and
/// `systemd-bless-boot status`; then each of the acts the host asked of it
/// in [`ACT`] done, in order -- `trial`: the system's entry of every
/// version renamed with its tries, as an update puts a version in place;
/// `bless`: `systemd-bless-boot good`, its exit status said; any other: the
/// files the root carries for it under `/probe/<act>/` laid in, as an
/// update writes a version's entries, the UKI copied under each name
/// `/probe/<act>/ukis` lists, and the entries `/probe/<act>/gone` lists
/// taken away, and where `/probe/<act>/broken` is there the verity
/// partition the root is read through -- the smaller of the device-mapper's
/// two -- written over with noughts, so that the next start finds no slot
/// -- and last the names of the entries and the UKIs on the ESP
/// `atomos-init` mounted at `/efi`. Before them, the shipped
/// `atomos-trial-generator` run as systemd runs it, with three directories
/// of its own, its exit status, the units it laid a drop-in over, then
/// `none`, and what it laid over the unit that stops the machine.
const PROBE: &str = r#"#!/bin/busybox sh
B=/bin/busybox
echo "PROBE handover $$"
echo "PROBE cmdline $($B cat /proc/cmdline)"
$B test -e /run/systemd/overlay-sysroot || echo "PROBE layer unshown"
echo "PROBE pcr12 $($B cat /sys/class/tpm/tpm0/pcr-sha256/12)"
$B mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null
/usr/lib/atomos/atomos-trial-generator /run/generator /run/generator.early /run/generator.late
echo "PROBE generated $?"
echo "PROBE trial $($B ls /run/generator 2>/dev/null | $B tr '\n' ' ')none"
echo "PROBE halts $($B cat /run/generator/atomos-test-halts.service.d/99-atomos-on-trial.conf 2>/dev/null | $B tr '\n' ' ')none"
said() {
  if [ -f "$2" ]; then echo "PROBE $1 $($B tail -c +5 "$2" | $B tr '\000' ' ' | $B sed 's/ \( \)*/\1/g;s/ *$//')"; else echo "PROBE $1 none"; fi
}
for name in LoaderEntrySelected LoaderEntries StubProfile LoaderBootCountPath; do
  said $name /sys/firmware/efi/efivars/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
done
said act /sys/firmware/efi/efivars/AtomosTestAct-5e7a0b32-8c1d-4f6e-9a21-7d304b5c6e8f
BLESS="env SYSTEMD_RELAX_ESP_CHECKS=1 /usr/lib/systemd/systemd-bless-boot"
echo "PROBE status $($BLESS status 2>&1 | $B tr '\n' ' ')"
ACT=$($B tail -c +5 /sys/firmware/efi/efivars/AtomosTestAct-5e7a0b32-8c1d-4f6e-9a21-7d304b5c6e8f 2>/dev/null | $B tr -d '\000')
E=/efi/loader/entries
U=/efi/EFI/atomos
for act in $ACT; do
  case "$act" in
    none) ;;
    trial)
      for entry in $E/atomos_*.conf; do
        case "$entry" in
          *-setup.conf) ;;
          *) $B mv "$entry" "${entry%.conf}+3-0.conf" ;;
        esac
      done
      ;;
    bless)
      $BLESS good 2>&1 | $B sed 's/^/PROBE bless-said /'
      echo "PROBE blessed $($BLESS status 2>&1)"
      ;;
    *)
      for gone in $($B cat /probe/$act/gone 2>/dev/null); do $B rm "$E/$gone"; done
      $B cp /probe/$act/entries/* $E/ 2>/dev/null
      for uki in $($B cat /probe/$act/ukis 2>/dev/null); do $B cp $U/$($B cat /probe/uki) $U/$uki; done
      if [ -e /probe/$act/broken ]; then
        V=
        for slave in /sys/block/dm-*/slaves/*; do
          if [ -z "$V" ] || [ "$($B cat $slave/size)" -lt "$($B cat /sys/class/block/$V/size)" ]; then
            V=${slave##*/}
          fi
        done
        $B dd if=/dev/zero of=/dev/$V bs=65536 conv=fsync 2>/dev/null
        echo "PROBE broken $V"
      fi
      ;;
  esac
done
$B sync
echo "PROBE entries $($B ls $E | $B tr '\n' ' ')"
echo "PROBE uki $(cd $U && $B ls atomos_* | $B tr '\n' ' ')"
echo PROBE done
$B sleep 1
$B poweroff -f
"#;

/// The files an act of the probe lays in, under `/probe/<act>/` ([`PROBE`]):
/// the entries it writes, by their names, the names it copies the UKI under,
/// the entries it takes away, and whether it breaks the slot.
pub(super) struct Act {
    /// Its name, as [`ACT`] asks for it.
    name: &'static str,
    /// The entries, each its file's name and text.
    entries: Vec<(String, String)>,
    /// The UKI's further names.
    ukis: Vec<String>,
    /// The entries taken away.
    gone: Vec<String>,
    /// Whether the verity partition is written over.
    broken: bool,
}

/// A failed update's entries of `version`, as [`Act`] `name` lays them in:
/// its system's out of tries (`+0-3`, a new version's three starts all
/// counted and none completed) and its Setup's, and its UKI beside the
/// running version's -- and those of `before`, a failed update's laid in
/// earlier, taken away.
fn failed_update(name: &'static str, version: &str, before: Option<&str>) -> Act {
    let named = Version::new(version).expect("a version");
    let system = entries::id(named, Kind::System);
    let counted = format!(
        "{}+0-3{}",
        system.trim_end_matches(entries::ENDING),
        entries::ENDING
    );
    Act {
        name,
        entries: vec![
            (counted, entries::installed(named, Kind::System)),
            (
                entries::id(named, Kind::Setup),
                entries::installed(named, Kind::Setup),
            ),
        ],
        ukis: vec![format!(
            "{}.efi",
            atomos_boot_disk::disk::version_name(version)
        )],
        broken: false,
        gone: before.map_or_else(Vec::new, |before| {
            let before = Version::new(before).expect("a version");
            let system = entries::id(before, Kind::System);
            vec![
                format!(
                    "{}+0-3{}",
                    system.trim_end_matches(entries::ENDING),
                    entries::ENDING
                ),
                entries::id(before, Kind::Setup),
            ]
        }),
    }
}

/// The ESP as a power cut leaves it while an update puts [`NEWER`] in
/// place (`atomos_update::esp`), as [`Act`] `name` lays it in: its UKI in
/// place under its name, and -- `with_setup` -- Setup's entry, written
/// before the system's; the system's entry, written last, not yet there.
fn cut_while_put_in_place(name: &'static str, with_setup: bool) -> Act {
    let newer = Version::new(NEWER).expect("a version");
    Act {
        name,
        entries: if with_setup {
            vec![(
                entries::id(newer, Kind::Setup),
                entries::installed(newer, Kind::Setup),
            )]
        } else {
            Vec::new()
        },
        ukis: vec![format!(
            "{}.efi",
            atomos_boot_disk::disk::version_name(NEWER)
        )],
        gone: Vec::new(),
        broken: false,
    }
}

/// `names`, one to a line, as the probe reads a list.
fn lines_of(names: &[String]) -> String {
    names.iter().fold(String::new(), |mut text, name| {
        text.push_str(name);
        text.push('\n');
        text
    })
}

/// The ESP a power cut leaves after a failed update, as [`Act`]
/// `power-cut` lays it in: the newer version's system entry out of its
/// three tries (`+0-3`) and its Setup entry, and the version's own entry,
/// ranked below it with one try (`+1`), counted off by systemd-boot at a
/// start the power cut stopped before it completed (`+0-1`) -- no system
/// entry with a try left -- and the older version's entries an earlier act
/// laid in taken away.
fn power_cut() -> Act {
    let (newer, own) = (
        Version::new(NEWER).expect("a version"),
        Version::new(VERSION).expect("a version"),
    );
    let counted = |version: Version<'_>, count: &str| {
        format!(
            "{}{count}{}",
            entries::id(version, Kind::System).trim_end_matches(entries::ENDING),
            entries::ENDING
        )
    };
    let older = Version::new(OLDER).expect("a version");
    Act {
        name: "power-cut",
        entries: vec![
            (
                counted(newer, "+0-3"),
                entries::installed(newer, Kind::System),
            ),
            (
                entries::id(newer, Kind::Setup),
                entries::installed(newer, Kind::Setup),
            ),
            (counted(own, "+0-1"), entries::installed(own, Kind::System)),
        ],
        ukis: vec![format!(
            "{}.efi",
            atomos_boot_disk::disk::version_name(NEWER)
        )],
        gone: vec![
            counted(older, "+0-3"),
            entries::id(older, Kind::Setup),
            entries::id(own, Kind::System),
        ],
        broken: false,
    }
}

/// The mend taken away, as [`Act`] `unmend` does: atomos's `loader.conf`,
/// whose `default` names system entries alone -- the breaker of
/// [`a_machine_out_of_tries_starts_a_system_and_never_setup`].
fn unmend() -> Act {
    Act {
        name: "unmend",
        entries: Vec::new(),
        ukis: Vec::new(),
        gone: vec![format!(
            "../{}",
            entries::LOADER_CONF.trim_start_matches("loader/")
        )],
        broken: false,
    }
}

/// A version marked good put on trial again with the last of its three
/// tries left (`+1-2`), as [`Act`] `name` lays it in, and its slot broken:
/// the next start counts that try off and stops before a slot is verified,
/// so its trial reads the names of an ESP no verified slot points to.
pub(super) fn last_try_broken(name: &'static str) -> Act {
    let own = Version::new(VERSION).expect("a version");
    let system = entries::id(own, Kind::System);
    Act {
        name,
        entries: vec![(
            format!(
                "{}+1-2{}",
                system.trim_end_matches(entries::ENDING),
                entries::ENDING
            ),
            entries::installed(own, Kind::System),
        )],
        ukis: Vec::new(),
        gone: vec![system],
        broken: true,
    }
}

/// The files `acts` lay in under `/probe/` ([`Act`]), each its path in the
/// root and its text.
fn laid_by(acts: &[Act]) -> Vec<(String, String)> {
    let mut texts: Vec<(String, String)> = Vec::new();
    for act in acts {
        for (name, text) in &act.entries {
            texts.push((format!("probe/{}/entries/{name}", act.name), text.clone()));
        }
        texts.push((format!("probe/{}/ukis", act.name), lines_of(&act.ukis)));
        texts.push((format!("probe/{}/gone", act.name), lines_of(&act.gone)));
        if act.broken {
            texts.push((format!("probe/{}/broken", act.name), String::new()));
        }
    }
    texts
}

/// A root whose init is [`PROBE`], with a shell to run it, the `os-release`
/// `atomos-init` writes the version into, the modules it mounts the ESP
/// with, below the kernel's release as an image carries them, Debian's
/// `systemd-bless-boot` with what it needs to start -- and the shipped
/// `atomos-trial-generator` likewise, the two drop-ins an image carries for
/// it (`atomos_boot_disk::slot::ON_TRIAL`, `RESCUED_ON_TRIAL`), a unit that
/// stops the machine where it fails, a package's unit atomos's drop-in
/// makes stop it, and one that does not; and the files of `acts`.
pub(super) fn root_probing_the_entries(parts: &Parts, acts: &[Act]) -> Vec<u8> {
    fn node(mode: u16, data: &[u8]) -> Node<'_> {
        Node {
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(data),
        }
    }
    let modules: Vec<&str> = FOR_THE_INITRAMFS
        .iter()
        .chain(&FOR_THE_ESP)
        .copied()
        .collect();
    let drivers = drivers_of(parts, &modules);
    let programs = atomos_testkit::elf::with_their_libraries(
        std::path::Path::new("/"),
        vec![
            (
                "usr/lib/atomos/atomos-trial-generator",
                std::fs::read(atomos_testkit::measured::program("atomos-trial-generator"))
                    .expect("the generator is readable"),
            ),
            (super::BLESS_BOOT.1, parts.bless_boot.clone()),
        ],
    );
    let mut tree = Tree::new();
    tree.add("usr/lib/os-release", node(0o644, b"ID=atomos\n"))
        .unwrap();
    tree.add("sbin/init", node(0o755, PROBE.as_bytes()))
        .unwrap();
    tree.add("bin/busybox", node(0o755, &parts.busybox))
        .unwrap();
    // busybox's `env`, which the probe starts systemd-bless-boot by.
    tree.add("usr/bin/env", node(0o755, &parts.busybox))
        .unwrap();
    for (path, bytes) in &drivers {
        tree.add(
            &format!("usr/lib/modules/{}/{path}", parts.release),
            node(0o644, bytes),
        )
        .unwrap();
    }
    for (path, bytes) in &programs {
        // systemd's private library the build of the package's own, which
        // systemd-bless-boot needs exactly; the rest the build host's.
        let bytes = if path == super::SHARED.1 {
            &parts.shared
        } else {
            bytes
        };
        tree.add(path, node(0o755, bytes)).unwrap();
    }
    for (path, text) in [
        (
            atomos_boot_disk::slot::ON_TRIAL,
            "[Unit]\nFailureAction=reboot\n",
        ),
        (
            atomos_boot_disk::slot::RESCUED_ON_TRIAL,
            "[Service]\nRuntimeMaxSec=15min\n",
        ),
        (
            "etc/systemd/system/atomos-test-halts.service",
            "[Unit]\nFailureAction=halt\n",
        ),
        (
            "etc/systemd/system/atomos-test-goes-on.service",
            "[Unit]\nDescription=A unit that fails alone\n",
        ),
        // A package's unit that atomos's drop-in makes stop the machine, as
        // decision 0065's barrier is made to.
        (
            "usr/lib/systemd/system/atomos-test-packaged.service",
            "[Unit]\nDescription=A package's unit\n",
        ),
        (
            "etc/systemd/system/atomos-test-packaged.service.d/10-atomos.conf",
            "[Unit]\nFailureAction=halt\n",
        ),
    ] {
        tree.add(path, node(0o644, text.as_bytes())).unwrap();
    }
    let uki = format!("{}.efi", atomos_boot_disk::disk::version_name(VERSION));
    tree.add("probe/uki", node(0o644, uki.as_bytes())).unwrap();
    let laid = laid_by(acts);
    for (path, text) in &laid {
        tree.add(path, node(0o644, text.as_bytes())).unwrap();
    }
    for directory in ["etc", "proc", "sys", "dev", "run", "tmp", "efi"] {
        tree.add(directory, Node::directory(0o755)).unwrap();
    }
    let mut buffer = std::io::Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// How the machine is started: by default, atomos Setup chosen at the
/// menu, or an entry named in `LoaderEntryOneShot`, as `systemctl reboot
/// --boot-loader-entry` names one.
#[derive(Debug, Clone, Copy)]
enum Chosen<'a> {
    /// Nothing chosen: systemd-boot's default.
    Default,
    /// The entry one key below the first, at the menu.
    AtTheMenu,
    /// The entry of this ID.
    Once(&'a str),
}

/// What the machine started from `disk` in `at` reported, `chosen` as
/// [`Chosen`] says, the probe asked to do `acts`.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn started(at: &Path, disk: &Path, acts: &str, chosen: Chosen<'_>) -> String {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = firmware(at).changed(at, "act.vars.fd", |store| {
        let mut set = |name: &str, guid, value: &str| {
            store
                .set(
                    name,
                    guid,
                    atomos_qemu::variables::BOOT,
                    &utf_16(&format!("{value}\0")),
                )
                .expect("room");
        };
        set(ACT, ACT_VARIABLES, acts);
        match chosen {
            Chosen::Default => {}
            Chosen::AtTheMenu => set("LoaderConfigTimeoutOneShot", LOADER_VARIABLES, "60"),
            Chosen::Once(entry) => set("LoaderEntryOneShot", LOADER_VARIABLES, entry),
        }
    });
    let mut machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: GUEST_MEMORY,
            disks: vec![booted_from(disk)],
            ..described(at)
        },
    );
    if matches!(chosen, Chosen::AtTheMenu) {
        chosen_at_the_menu(&machine);
    }
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    // The evidence, whole, in the run's log as well as in a failure's.
    eprintln!("{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its probe:\n{said}"
    );
    said
}

/// atomos Setup chosen at the menu systemd-boot shows on `machine`'s
/// serial line: once its entry is listed, one key down from the system's,
/// which it is sorted after, and the key that starts it.
fn chosen_at_the_menu(machine: &Machine) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    while !plain(&machine.said()).contains("atomos Setup") {
        assert!(
            Instant::now() < deadline,
            "systemd-boot showed no menu listing atomos Setup:\n{}",
            plain(&machine.said())
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): systemd-boot's menu on the serial line, read again every 200 ms; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
        std::thread::sleep(Duration::from_millis(200));
    }
    machine.press(&["down"]).expect("a key pressed");
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the menu's move to the entry below, given 500 ms before the key that starts it; the event it should wait on instead: the menu redrawn with that entry highlighted, on the serial line"
    )]
    std::thread::sleep(Duration::from_millis(500));
    machine.press(&["ret"]).expect("a key pressed");
}

/// The names the probe listed under `key`.
fn names_probed<'a>(probe: &std::collections::BTreeMap<&str, &'a str>, key: &str) -> Vec<&'a str> {
    probe[key].split_whitespace().collect()
}

/// The file `variable` names, the name after its last `\`.
fn file_of(variable: &str) -> &str {
    variable.rsplit('\\').next().unwrap_or(variable)
}

/// What `probe` said of the generator: it ended well, and laid the
/// drop-ins of a version on trial over exactly the units that stop the
/// machine and emergency and rescue mode where the start is `on_trial`, the
/// image's own drop-in over the unit, and nothing anywhere else.
fn generated(probe: &std::collections::BTreeMap<&str, &str>, on_trial: bool, said: &str) {
    assert_eq!(probe["generated"].trim(), "0", "{said}");
    if on_trial {
        assert_eq!(
            probe["trial"].trim(),
            "atomos-test-halts.service.d atomos-test-packaged.service.d emergency.service.d \
             rescue.service.d none",
            "{said}"
        );
        assert_eq!(
            probe["halts"].trim(),
            "[Unit] FailureAction=reboot none",
            "{said}"
        );
    } else {
        assert_eq!(probe["trial"].trim(), "none", "{said}");
        assert_eq!(probe["halts"].trim(), "none", "{said}");
    }
}

/// Verifies: REQ-BOOT-233, REQ-BOOT-235, REQ-BOOT-236, REQ-BOOT-239 -- roadmap M8.32
/// (atomos Setup starts by an uncounted entry of its own, which counts no
/// try of the version on trial), decision 0260
/// (Setup's PCR 12 apart from the system's noughts), decision 0067 (a
/// version's tries counted in its system entry's name and taken off by
/// `systemd-bless-boot`), class P. Technique: scenario. Oracle:
/// systemd-boot's Boot Loader Interface -- the entry it started, the
/// profile, the file it counted in -- the ESP's names as the kernel lists
/// them, PCR 12 as the TPM reads it, and `systemd-bless-boot` itself.
#[test]
fn setup_started_while_a_version_is_on_trial_counts_no_try_and_the_version_is_blessed() {
    let _machines = declared(Machines::of(
        1,
        GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let policy = atomos_engine::pcr_policy::PolicyKeys::generate().expect("keys of the run's own");
    let acts = [
        cut_while_put_in_place("cut-at-uki", false),
        cut_while_put_in_place("cut-at-setup", true),
        failed_update("failed-newer", NEWER, None),
        failed_update("failed-older", OLDER, Some(NEWER)),
        power_cut(),
        unmend(),
    ];
    let (archive, line, system, written) =
        the_shipped_init_starting(&parts, &root_probing_the_entries(&parts, &acts));
    let image = every_image_s_uki(&parts, &archive, &line, &policy);
    let disk = slot_disk(&parts, &at, &image, (&system, &written), &[]);
    let version = Version::new(VERSION).expect("a version");
    let system_id = entries::id(version, Kind::System);
    let setup_id = entries::id(version, Kind::Setup);
    let counted = |count: &str| {
        format!(
            "{}{count}{}",
            system_id.trim_end_matches(entries::ENDING),
            entries::ENDING
        )
    };
    let uki = format!("{}.efi", atomos_boot_disk::disk::version_name(VERSION));
    let setup_line = String::from_utf8(atomos_engine::deliver::setup_line(line.as_bytes()))
        .expect("a line of text");
    let noughts = "0".repeat(64);

    // Laid out as the installer lays a machine out: its two entries,
    // counting nothing, and the UKI once, outside `EFI/Linux`. The probe
    // puts the version on trial, as an update puts a new one.
    let said = started(&at.join("installed"), &disk, "trial", Chosen::Default);
    handed_over_with(&said, &line);
    installed_as_the_installer_lays_it(
        &said,
        [&system_id, &setup_id],
        &[counted("+3-0"), setup_id.clone()],
        &uki,
    );

    // The version's first try: the system, by default, counted in its
    // entry's name, which the probe leaves unmarked, as a start that did
    // not complete.
    let said = started(&at.join("first-try"), &disk, "none", Chosen::Default);
    handed_over_with(&said, &line);
    let probe = reported(&said);
    generated(&probe, true, &said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(probe["pcr12"], noughts, "{said}");
    assert_eq!(
        file_of(probe["LoaderBootCountPath"].trim()),
        counted("+2-1"),
        "{said}"
    );
    assert_eq!(probe["status"].trim(), "indeterminate", "{said}");
    assert_eq!(
        names_probed(&probe, "entries"),
        [counted("+2-1"), setup_id.clone()],
        "{said}"
    );
    assert_eq!(names_probed(&probe, "uki"), [uki.as_str()], "{said}");

    // atomos Setup, chosen at the menu, one entry below the system's: its
    // own entry, counted nowhere, measured apart from the system.
    let said = started(&at.join("setup"), &disk, "none", Chosen::AtTheMenu);
    let on_trial = [counted("+2-1"), setup_id.clone()];
    setup_counted_nothing(&said, &setup_id, &on_trial);
    let probe = reported(&said);
    assert_eq!(probe.get("handover").copied(), Some("1"), "{said}");
    assert_eq!(probe["cmdline"].trim(), setup_line, "{said}");
    assert_ne!(probe["pcr12"], noughts, "{said}");
    assert_eq!(names_probed(&probe, "uki"), [uki.as_str()], "{said}");

    // atomos Setup named for the next start alone, on the version that
    // counts: as `atomos machine setup` names it.
    let said = started(
        &at.join("setup-once"),
        &disk,
        "none",
        Chosen::Once(&setup_id.to_ascii_lowercase()),
    );
    setup_counted_nothing(&said, &setup_id, &on_trial);

    // The version's second try, not its last: the system again, by
    // default, and marked good by systemd-bless-boot. Then a failed
    // update's entries of a newer version laid in.
    let said = started(
        &at.join("second-try"),
        &disk,
        "bless cut-at-uki",
        Chosen::Default,
    );
    handed_over_with(&said, &line);
    let probe = reported(&said);
    generated(&probe, true, &said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(
        file_of(probe["LoaderBootCountPath"].trim()),
        counted("+1-2"),
        "{said}"
    );
    assert_eq!(probe["blessed"].trim(), "good", "{said}");
    let newer = Version::new(NEWER).expect("a version");
    assert!(
        names_probed(&probe, "entries").contains(&system_id.as_str()),
        "the version is not marked good:\n{said}"
    );

    // A power cut at each write of an update that puts the newer version
    // in place: its UKI there alone, then Setup's entry beside it -- each
    // time the version's own system starts, never the newer one's Setup.
    // Then the update's failed state laid in.
    every_cut_of_an_update_starts_the_running_system(&at, &disk, &line, &system_id, newer);

    // After the failed update: the version before's system by default --
    // the newer version's system is out of tries, and its Setup, which
    // counts none, is sorted after every system. Then the newer version's
    // entries are taken away and an older version's laid in, out of tries.
    the_version_before_s_system_starts(&at, &disk, &line, &system_id, newer);
    // No system entry with a try left, as a power cut leaves it after a
    // failed update (`power-cut`): a system starts, never Setup.
    a_machine_out_of_tries_starts_a_system_and_never_setup(&at, &disk, &line, newer);
}

/// What the probe reported of the start `said`, the version laid out as
/// the installer lays a machine out: the system by default, uncounted and
/// unmeasured, systemd-boot listing the version's two entries `ids` --
/// the system's and Setup's -- and none of its own, the ESP holding
/// `entries` and the UKI `uki` once.
fn installed_as_the_installer_lays_it(said: &str, ids: [&str; 2], entries: &[String], uki: &str) {
    let probe = reported(said);
    generated(&probe, false, said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(probe["pcr12"], "0".repeat(64), "{said}");
    assert_eq!(probe["LoaderBootCountPath"].trim(), "none", "{said}");
    assert!(
        probe["LoaderEntrySelected"].eq_ignore_ascii_case(ids[0]),
        "{said}"
    );
    // Two entries of systemd-boot's for the version, none of its own.
    let listed_by_the_loader = probe["LoaderEntries"].to_ascii_lowercase();
    let listed_by_the_loader: Vec<&str> = listed_by_the_loader.split_whitespace().collect();
    assert!(
        ids.iter()
            .all(|id| listed_by_the_loader.contains(&id.to_ascii_lowercase().as_str()))
            && !listed_by_the_loader.iter().any(|id| {
                Path::new(id)
                    .extension()
                    .is_some_and(|ending| ending.eq_ignore_ascii_case("efi"))
            }),
        "{listed_by_the_loader:?}:\n{said}"
    );
    assert_eq!(names_probed(&probe, "entries"), entries, "{said}");
    assert_eq!(names_probed(&probe, "uki"), [uki], "{said}");
}

/// What the probe reported of the start `said` of atomos Setup's entry
/// `setup_id`: Setup's profile, no try of the version's -- no count path,
/// nothing a start on trial lays down -- and the ESP's entries left as
/// `entries`.
fn setup_counted_nothing(said: &str, setup_id: &str, entries: &[String]) {
    let probe = reported(said);
    generated(&probe, false, said);
    assert_eq!(probe["StubProfile"].trim(), "1", "{said}");
    assert!(
        probe["LoaderEntrySelected"].eq_ignore_ascii_case(setup_id),
        "{said}"
    );
    assert_eq!(probe["LoaderBootCountPath"].trim(), "none", "{said}");
    assert_eq!(names_probed(&probe, "entries"), entries, "{said}");
}

/// The disk `disk` started at `at` after a power cut at each write of an
/// update that puts [`NEWER`] in place (`cut-at-uki`, `cut-at-setup`) --
/// each time the version's own system `system_id`, blessed, by default,
/// handed `line`, never `newer`'s Setup, which the second start lists.
/// Technique: scenario, one start a write. Oracle: systemd-boot's Boot
/// Loader Interface -- the entry it started and the profile.
fn every_cut_of_an_update_starts_the_running_system(
    at: &Path,
    disk: &Path,
    line: &str,
    system_id: &str,
    newer: Version<'_>,
) {
    for (name, acts, setup_listed) in [
        ("cut-at-uki", "cut-at-setup", false),
        ("cut-at-setup", "failed-newer", true),
    ] {
        let said = started(&at.join(name), disk, acts, Chosen::Default);
        handed_over_with(&said, line);
        let probe = reported(&said);
        generated(&probe, false, &said);
        assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
        assert!(
            probe["LoaderEntrySelected"].eq_ignore_ascii_case(system_id),
            "not the running version's system:\n{said}"
        );
        assert_eq!(probe["LoaderBootCountPath"].trim(), "none", "{said}");
        let ids = probe["LoaderEntries"].to_ascii_lowercase();
        assert_eq!(
            ids.contains(&entries::id(newer, Kind::Setup).to_ascii_lowercase()),
            setup_listed,
            "{said}"
        );
        assert!(
            !ids.contains(&entries::id(newer, Kind::System).to_ascii_lowercase()),
            "{said}"
        );
    }
}

/// The disk `disk` started at `at` twice with a failed update's entries
/// beside the version's: `newer`'s, then an older version's, each out of
/// tries -- each time the version's own system `system_id` by default,
/// handed `line`, never the failed version's Setup, which is listed.
fn the_version_before_s_system_starts(
    at: &Path,
    disk: &Path,
    line: &str,
    system_id: &str,
    newer: Version<'_>,
) {
    for (name, acts, failed) in [
        ("after-newer", "failed-older", newer),
        (
            "after-older",
            "power-cut",
            Version::new(OLDER).expect("a version"),
        ),
    ] {
        let said = started(&at.join(name), disk, acts, Chosen::Default);
        handed_over_with(&said, line);
        let probe = reported(&said);
        generated(&probe, false, &said);
        assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
        assert!(
            probe["LoaderEntrySelected"].eq_ignore_ascii_case(system_id),
            "not the version before's system:\n{said}"
        );
        assert_eq!(probe["LoaderBootCountPath"].trim(), "none", "{said}");
        let ids = probe["LoaderEntries"].to_ascii_lowercase();
        assert!(
            ids.contains(&entries::id(failed, Kind::Setup).to_ascii_lowercase()),
            "{said}"
        );
    }
}

/// REQ-BOOT-239 (roadmap M8.32, the coordinator's ruling of 2026-12-28)
/// in the start `out-of-tries`: with no system entry left a try, as an update's three
/// failed tries and a power cut in the version before's one leave the ESP,
/// systemd-boot starts a system by atomos's `default` -- the newest, out of
/// tries -- and never the newer version's Setup entry, which counts none
/// and so sorts before every entry out of tries. The breaker: atomos's
/// `loader.conf` taken away (`unmend`), the next start is that Setup's.
/// This measures too that the shipped systemd-boot takes the set of
/// `entries::DEFAULT`. Technique: scenario with a breaker. Oracle:
/// systemd-boot's Boot Loader Interface -- the entry it started and the
/// profile.
fn a_machine_out_of_tries_starts_a_system_and_never_setup(
    at: &Path,
    disk: &Path,
    line: &str,
    newer: Version<'_>,
) {
    let said = started(&at.join("out-of-tries"), disk, "unmend", Chosen::Default);
    handed_over_with(&said, line);
    let probe = reported(&said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert!(
        probe["LoaderEntrySelected"].eq_ignore_ascii_case(&entries::id(newer, Kind::System)),
        "not the newest system:\n{said}"
    );
    let said = started(&at.join("unmended"), disk, "none", Chosen::Default);
    let probe = reported(&said);
    assert_eq!(probe["StubProfile"].trim(), "1", "{said}");
    assert!(
        probe["LoaderEntrySelected"].eq_ignore_ascii_case(&entries::id(newer, Kind::Setup)),
        "the breaker did not reach Setup:\n{said}"
    );
}
