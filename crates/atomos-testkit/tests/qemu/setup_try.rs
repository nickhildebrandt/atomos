// SPDX-License-Identifier: Apache-2.0

//! atomos Setup started while a version is on trial gives back the try its
//! start was counted as (roadmap M8.32, storage design §9.2): one UKI laid
//! out by the build's own `deliver::laid_out` and signed for Secure Boot,
//! started on OVMF by Debian 13's systemd-boot six times from one disk,
//! the ESP's names and systemd-boot's variables read back by a probe the
//! shipped init hands over to after each start -- and a seventh time as
//! Setup on trial once the probe took the system's slot away, a start that
//! stops before the try is given back and says the try stays counted.
//!
//! Two parties of a real machine are stood in for by the probe, each doing
//! exactly the rename it does, so that the counting under test is systemd-
//! boot's and `atomos-init`'s alone: the update that puts a version in place
//! with its tries (`atomos_update::esp::Esp::put_in_place`, `+3-0`), and
//! `systemd-bless-boot good`, which renames the file `LoaderBootCountPath`
//! names to the name without its count. The host tells the probe which to
//! do by a variable of the test's own in the firmware's store. systemd
//! itself is stood in for too: the probe is the system's init, so what
//! this test shows is `atomos-init`'s give-back and systemd-boot's count,
//! not that Setup's units leave `systemd-bless-boot.service` unstarted --
//! an acceptance test on a real image's (roadmap M8.32, Left). The probe
//! runs the shipped `atomos-trial-generator` too, as systemd runs it before
//! it loads a unit, so that what it lays on each start -- the drop-ins of a
//! version on trial over exactly the units that stop the machine, and over
//! emergency and rescue mode, on a counted start alone -- is read on the
//! same real count (decision 0067).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_image::squashfs::{Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs};
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::{FOR_THE_ESP, FOR_THE_INITRAMFS, drivers_of};
use super::setup::every_image_s_uki;
use super::{
    LOADER_VARIABLES, Parts, VERSION, firmware, handed_over_with, machine, reported, slot_disk,
    the_shipped_init_starting, utf_16,
};

/// The variable the host tells the probe what to do by: under a vendor GUID
/// of this test's own.
pub(super) const ACT: &str = "AtomosTestAct";

/// [`ACT`]'s vendor GUID.
pub(super) const ACT_VARIABLES: atomos_qemu::variables::Guid = atomos_qemu::variables::Guid::new(
    0x5e7a_0b32,
    0x8c1d,
    0x4f6e,
    [0x9a, 0x21, 0x7d, 0x30, 0x4b, 0x5c, 0x6e, 0x8f],
);

/// The probe the system starts as its init once the shipped init handed
/// over, after every start: the kernel's line, that the writable layer is
/// shown nowhere, as an image fitted for no test shows it (`layer
/// unshown`), systemd-boot's entry, the profile the stub started and the
/// file it counts the try in, each as its variable says it -- UTF-16 of
/// ASCII, its noughts taken out -- or `none`; then what the host asked of
/// it in [`ACT`] done -- `trial`: the version's
/// UKI put in place with its tries, as an update does; `bless`: the file
/// counted renamed without its count, as `systemd-bless-boot good` does;
/// `trial-broken`: as `trial`, and the slot's verity partition -- the
/// smaller of the two partitions the verified root reads -- zeroed, so
/// that no disk shows the system at the next start, which stops before the
/// ESP is mounted -- and last the names of the UKIs on the ESP
/// `atomos-init` mounted at `/efi`. Before them, the shipped
/// `atomos-trial-generator` run as systemd runs it, with three directories
/// of its own, its exit status, the units it laid a drop-in over, then
/// `none`, and what it laid over the unit that stops the machine.
const PROBE: &str = r#"#!/bin/busybox sh
B=/bin/busybox
echo "PROBE handover $$"
echo "PROBE cmdline $($B cat /proc/cmdline)"
$B test -e /run/systemd/overlay-sysroot || echo "PROBE layer unshown"
$B mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null
/usr/lib/atomos/atomos-trial-generator /run/generator /run/generator.early /run/generator.late
echo "PROBE generated $?"
echo "PROBE trial $($B ls /run/generator 2>/dev/null | $B tr '\n' ' ')none"
echo "PROBE halts $($B cat /run/generator/atomos-test-halts.service.d/99-atomos-on-trial.conf 2>/dev/null | $B tr '\n' ' ')none"
said() {
  if [ -f "$2" ]; then echo "PROBE $1 $($B tail -c +5 "$2" | $B tr -d '\000')"; else echo "PROBE $1 none"; fi
}
for name in LoaderEntrySelected StubProfile LoaderBootCountPath; do
  said $name /sys/firmware/efi/efivars/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
done
said act /sys/firmware/efi/efivars/AtomosTestAct-5e7a0b32-8c1d-4f6e-9a21-7d304b5c6e8f
ACT=$($B tail -c +5 /sys/firmware/efi/efivars/AtomosTestAct-5e7a0b32-8c1d-4f6e-9a21-7d304b5c6e8f 2>/dev/null | $B tr -d '\000')
L=/efi/EFI/Linux
case "$ACT" in
  trial|trial-broken)
    for uki in $L/atomos_*.efi; do
      $B mv "$uki" "${uki%.efi}+3-0.efi"
    done
    ;;
esac
if [ "$ACT" = trial-broken ]; then
  V=
  for slave in /sys/block/dm-*/slaves/*; do
    if [ -z "$V" ] || [ "$($B cat $slave/size)" -lt "$($B cat /sys/class/block/$V/size)" ]; then
      V=${slave##*/}
    fi
  done
  $B dd if=/dev/zero of=/dev/$V bs=65536 conv=fsync 2>/dev/null
  echo "PROBE broken $V"
fi
case "$ACT" in
  bless)
    COUNTED=$($B tail -c +5 /sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f | $B tr -d '\000' | $B tr '\\' '/')
    $B mv "/efi$COUNTED" "/efi$(echo "$COUNTED" | $B sed 's/+[0-9]*\(-[0-9]*\)\{0,1\}\.efi$/.efi/')"
    ;;
esac
$B sync
echo "PROBE uki $($B ls $L | $B tr '\n' ' ')"
echo PROBE done
# Stopped on the host's word, once it has read every line said before
# (`Machine::finished_after`).
read -r _ < /dev/console
$B poweroff -f
"#;

/// A root whose init is [`PROBE`], with a shell to run it, the `os-release`
/// `atomos-init` writes the version into, and the modules it mounts the
/// ESP with, below the kernel's release as an image carries them -- and
/// the shipped `atomos-trial-generator` with what it needs to start, the
/// two drop-ins an image carries for it (`atomos_init::slot::ON_TRIAL`,
/// `RESCUED_ON_TRIAL`), a unit that stops the machine where it fails, a
/// package's unit atomos's drop-in makes stop it, and one that does not.
pub(super) fn root_probing_the_count(parts: &Parts) -> Vec<u8> {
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
    let generator = atomos_testkit::elf::with_their_libraries(
        std::path::Path::new("/"),
        vec![(
            "usr/lib/atomos/atomos-trial-generator",
            std::fs::read(atomos_testkit::measured::program("atomos-trial-generator"))
                .expect("the generator is readable"),
        )],
    );
    let mut tree = Tree::new();
    tree.add("usr/lib/os-release", node(0o644, b"ID=atomos\n"))
        .unwrap();
    tree.add("sbin/init", node(0o755, PROBE.as_bytes()))
        .unwrap();
    tree.add("bin/busybox", node(0o755, &parts.busybox))
        .unwrap();
    for (path, bytes) in &drivers {
        tree.add(
            &format!("usr/lib/modules/{}/{path}", parts.release),
            node(0o644, bytes),
        )
        .unwrap();
    }
    for (path, bytes) in &generator {
        tree.add(path, node(0o755, bytes)).unwrap();
    }
    for (path, text) in [
        (
            atomos_init::slot::ON_TRIAL,
            "[Unit]\nFailureAction=reboot\n",
        ),
        (
            atomos_init::slot::RESCUED_ON_TRIAL,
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
    for directory in ["etc", "proc", "sys", "dev", "run", "tmp", "efi"] {
        tree.add(directory, Node::directory(0o755)).unwrap();
    }
    let mut buffer = std::io::Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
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

/// What the machine started from `disk` in `at` reported, the probe asked
/// to do `act`: started by default, or -- `setup` -- atomos Setup chosen at
/// systemd-boot's menu, shown once for it by `LoaderConfigTimeoutOneShot`,
/// one entry down from the system's, which it is ranked after (decision
/// 0260). The menu, as a counted file's two entries carry one ID, is the
/// one way to choose it there: `LoaderEntryOneShot` names the system's.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn started(at: &Path, disk: &Path, act: &str, setup: bool) -> String {
    let mut machine = starting(at, disk, act, setup);
    let said = plain(&machine.finished_after("PROBE done", Timeout::Boot.duration()));
    // The evidence, whole, in the run's log as well as in a failure's.
    eprintln!("{said}");
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its probe:\n{said}"
    );
    said
}

/// The machine [`started`] starts, as it starts.
fn starting(at: &Path, disk: &Path, act: &str, setup: bool) -> Machine {
    std::fs::create_dir_all(at).expect("a directory for the start");
    let firmware = firmware(at).changed(at, "act.vars.fd", |store| {
        store
            .set(
                ACT,
                ACT_VARIABLES,
                atomos_qemu::variables::BOOT,
                &utf_16(&format!("{act}\0")),
            )
            .expect("room");
        if setup {
            store
                .set(
                    "LoaderConfigTimeoutOneShot",
                    LOADER_VARIABLES,
                    atomos_qemu::variables::BOOT,
                    &utf_16("60\0"),
                )
                .expect("room");
        }
    });
    let machine = Machine::start(
        &firmware,
        at,
        &machine::Machine {
            memory: machine::mebibytes(2048),
            disks: vec![booted_from(disk)],
            ..described(at)
        },
    );
    if setup {
        chosen_at_the_menu(&machine);
    }
    machine
}

/// Setup's entry, as systemd-boot's menu names it.
const SETUP_ENTRY: &str = "atomos Setup";

/// atomos Setup chosen at the menu systemd-boot shows on `machine`'s
/// serial line: once its entry is listed, one key down from the system's,
/// and once the menu has drawn that entry again -- highlighted, the old
/// one drawn plain before it -- the key that starts it.
fn chosen_at_the_menu(machine: &Machine) {
    drawn(machine, 1, "a menu listing atomos Setup");
    let drawn_before = plain(&machine.said()).matches(SETUP_ENTRY).count();
    machine.press(&["down"]).expect("a key pressed");
    drawn(machine, drawn_before + 1, "the menu's move to atomos Setup");
    machine.press(&["ret"]).expect("a key pressed");
}

/// Waits until systemd-boot has drawn [`SETUP_ENTRY`] `times` times on
/// `machine`'s serial line -- a menu's lines are drawn in place, never
/// ended, so the line left open is counted too ([`Machine::until_said`])
/// -- within the boot's bound; and fails saying `what` was waited for.
fn drawn(machine: &Machine, times: usize, what: &str) {
    if let Err(unheard) = machine.try_until_said(SETUP_ENTRY, times, Timeout::Boot.duration()) {
        panic!(
            "systemd-boot drew no {what}: {}",
            unheard.told(&format!("{SETUP_ENTRY:?} {times} times"))
        );
    }
}

/// The UKIs the probe found on the ESP, as it listed them.
fn ukis<'a>(probe: &std::collections::BTreeMap<&str, &'a str>) -> Vec<&'a str> {
    probe["uki"].split_whitespace().collect()
}

/// The file `variable` names, the name after its last `\`.
fn file_of(variable: &str) -> &str {
    variable.rsplit('\\').next().unwrap_or(variable)
}

/// That `said`, atomos Setup's start stopped before its try was given
/// back, says the try of `counted` stays counted first and the sentence
/// last, under nothing else: the version before, or its Setup, from the
/// boot menu, and the medium last, as Setup shares its root with the
/// system (D-20261224-1352, as ruled on 2026-12-24).
fn setup_stopped_said(said: &str, counted: &str) {
    let sentence = said
        .lines()
        .find(|line| line.starts_with("atomos Setup cannot start: "))
        .unwrap_or_else(|| panic!("no sentence:\n{said}"));
    assert!(
        sentence.starts_with("atomos Setup cannot start: finding the system's slot failed (")
            && sentence.ends_with(
                "choose the version before or its atomos Setup in the boot menu, which holding \
                 the space bar shows as the machine starts; if neither starts, start the \
                 machine from an atomos installation medium."
            ),
        "{sentence}"
    );
    let kept = format!(
        "atomos-init: atomos Setup stopped before it gave back the try systemd-boot counted for \
         its start, so the try stays counted: /EFI/Linux/{counted} has one fewer than before \
         Setup started"
    );
    assert!(
        said.find(&kept)
            .is_some_and(|at| said.rfind(sentence).is_some_and(|sentence| at < sentence)),
        "{said}"
    );
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn setup_started_while_a_version_is_on_trial_gives_back_its_try_and_the_version_is_blessed() {
    // A version put in place with its three tries and started once, as
    // every update's first start is; then atomos Setup chosen at the menu
    // (a person at the console, the one way Setup starts while a version
    // counts, as `atomos machine setup` is refused then): systemd-boot
    // counts Setup's start as a try of the version -- both profiles are
    // entries of the one file -- and `atomos-init` gives it back before
    // systemd. The version's next start then counts its second try, not
    // its last, and once marked good it counts none. Put on trial again
    // with its slot taken away, Setup's start stops before the give-back,
    // and says the try stays counted.
    let at = workspace();
    let parts = Parts::fetched();
    let policy = atomos_engine::pcr_policy::PolicyKey::generate().expect("a key of the run's own");
    let (archive, line, system, written) =
        the_shipped_init_starting(&parts, &root_probing_the_count(&parts));
    let image = every_image_s_uki(&parts, &archive, &line, &policy);
    let disk = slot_disk(&parts, &at, &image, (&system, &written), &[]);
    let file = |count: &str| format!("{}{count}.efi", atomos_image::disk::version_name(VERSION));
    let setup_line = String::from_utf8(atomos_engine::deliver::setup_line(line.as_bytes()))
        .expect("a line of text");

    // Laid out as the installer lays a machine out: counting nothing. The
    // probe puts the version on trial, as an update puts a new one.
    let said = started(&at.join("installed"), &disk, "trial", false);
    handed_over_with(&said, &line);
    let probe = reported(&said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(probe["LoaderBootCountPath"].trim(), "none", "{said}");
    assert_eq!(ukis(&probe), [file("+3-0")], "{said}");
    // Not counted: the generator lays nothing.
    generated(&probe, false, &said);

    // The version's first try: the system, by default -- a counted file's
    // system entry ranked before its Setup on systemd-boot 257 -- which
    // the probe leaves unmarked, as a start that did not complete.
    let said = started(&at.join("first-try"), &disk, "none", false);
    handed_over_with(&said, &line);
    let probe = reported(&said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(
        file_of(probe["LoaderBootCountPath"].trim()),
        file("+2-1"),
        "{said}"
    );
    assert_eq!(ukis(&probe), [file("+2-1")], "{said}");
    // On trial: the unit that would stop the machine starts it again, and
    // the one that would not is left as it is.
    generated(&probe, true, &said);

    // atomos Setup, chosen at the menu: its start counted as the version's
    // second try, and given back by `atomos-init` before it hands over.
    let said = started(&at.join("setup"), &disk, "none", true);
    let probe = reported(&said);
    assert_eq!(probe.get("handover").copied(), Some("1"), "{said}");
    assert_eq!(probe["cmdline"].trim(), setup_line, "{said}");
    assert_eq!(probe["StubProfile"].trim(), "1", "{said}");
    // The entry's ID lost `@setup` with the count (decision 0260).
    assert!(
        probe["LoaderEntrySelected"]
            .trim()
            .eq_ignore_ascii_case(&file("")),
        "{said}"
    );
    assert_eq!(
        file_of(probe["LoaderBootCountPath"].trim()),
        file("+1-2"),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "atomos Setup gave back the try systemd-boot counted for its start: EFI/Linux/{} is \
             {} again",
            file("+1-2"),
            file("+2-1")
        )),
        "{said}"
    );
    assert_eq!(ukis(&probe), [file("+2-1")], "{said}");
    // Setup's start is no try of the version: nothing laid over its units.
    generated(&probe, false, &said);

    // The version's second try, not its last: the system again, by
    // default, and marked good, as `systemd-bless-boot good` marks it.
    let said = started(&at.join("second-try"), &disk, "bless", false);
    handed_over_with(&said, &line);
    let probe = reported(&said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(
        file_of(probe["LoaderBootCountPath"].trim()),
        file("+1-2"),
        "{said}"
    );
    assert_eq!(ukis(&probe), [file("")], "{said}");
    // Its second try on trial as its first was.
    generated(&probe, true, &said);

    // Blessed: the version counts no try any more. The probe puts it on
    // trial again, and takes the system's slot away: no disk shows the
    // system at the next start.
    let said = started(&at.join("blessed"), &disk, "trial-broken", false);
    handed_over_with(&said, &line);
    let probe = reported(&said);
    assert_eq!(probe["StubProfile"].trim(), "0", "{said}");
    assert_eq!(probe["LoaderBootCountPath"].trim(), "none", "{said}");
    assert!(probe.contains_key("broken"), "{said}");
    assert_eq!(ukis(&probe), [file("+3-0")], "{said}");
    // Blessed, the start counts no try: nothing laid over a unit.
    generated(&probe, false, &said);

    // atomos Setup chosen again, its start counted as the version's first
    // try, and stopped before the ESP is mounted, where the try is given
    // back: the person who chose it is told why it stopped, and that the
    // try stays counted. Setup's start is not on trial: the machine stops
    // rather than start again.
    let at = at.join("setup-stopped");
    let machine = starting(&at, &disk, "none", true);
    let said = plain(&machine.until_any(&["reboot: System halted"], Timeout::Boot.duration()));
    eprintln!("{said}");
    setup_stopped_said(&said, &file("+2-1"));
    assert!(!said.contains("This version is on trial"), "{said}");
    assert!(said.contains("reboot: System halted"), "{said}");
    // Stopped at once, as every stop on purpose is: nothing holds a halt up
    // (measurement 0358).
    atomos_testkit::timed::stopped_within(&said, atomos_init::boot::SETUP_CANNOT_START)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));
}
