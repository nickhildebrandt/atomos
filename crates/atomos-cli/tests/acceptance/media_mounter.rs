// SPDX-License-Identifier: Apache-2.0

//! The media service's mounter held to the owner's conditions for its
//! walls (the question mm-1, D-20261231-1857-5: mounting and unmounting
//! work reliably and as fast as a plain mount, and what it mounts is seen
//! by every program) as far as a machine under QEMU shows them -- its
//! liveness, not its speed (decisions-r85 R85-2) --, and a read-only mount
//! that writes nothing (acts-r9).
//!
//! The machine starts with two ext4 sticks in, on the xHCI controller's
//! first and second ports, made on the host by `mkfs.ext4`: `PROOF`,
//! holding [`NOTE`], and `DIRTY`, whose journal holds a transaction
//! `debugfs` wrote and no mount replayed (`needs_recovery`). Neither is
//! mounted by itself: they were in at the start (attack-r13, item 2).
//!
//! - **A thousand rounds**: `ada` asks the media service on the system bus
//!   to mount `PROOF` and unmount it again, a thousand times in a row, as
//!   Files asks; none is refused, and nothing is left mounted below her
//!   directory, nor a directory of a round's.
//! - **No hang**: root mounts and unmounts the same stick a thousand times
//!   with `mount(8)` and `umount(8)`, with the very flags and data the
//!   mounter hands `mount(2)`, the same number of programs started a
//!   round. The service's thousand rounds, its two calls through the bus,
//!   the service and the mounter, take at most ten times the plain ones
//!   ([`NO_HANG`]): a bound against a hang or a round that waits for
//!   nothing, not a judgment of speed -- a speed bound judged under QEMU is
//!   liveness alone, and the owner's "as fast as a plain mount" is judged
//!   on the hardware it names (decisions-r85 R85-2). Each round is timed
//!   apart and the test prints each side's mean, median, tenth and
//!   ninetieth percentile, least and most, and the ratio of the means
//!   (simpler-r64-1), so that what a run measured is read off its log.
//! - **Seen by every program**: once mounted, `NOTE` is read the same by
//!   `ada`, by root, and by a unit of the system's manager with a mount
//!   namespace of its own (`ProtectSystem=strict`, `PrivateTmp=`), into
//!   which the machine's mount reaches.
//! - **Read-only writes nothing**: `DIRTY` mounted read-only at `ada`'s
//!   word (`MountReadOnly`, through the service and its mounter: the ext4
//!   row's read-only data, its journal not replayed, `noload`) and
//!   unmounted leaves the device's SHA-256 as it was; the breaker, a plain
//!   `mount -o ro` by root, replays the journal and changes it. XFS's `norecovery` is not shown here: no tool of the
//!   build hosts or the guest leaves an XFS log dirty without a mount by
//!   root and a forced shutdown (`xfs_io -x -c shutdown`), which the guest
//!   does not carry.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_config::schema::Target;
use atomos_qemu::machine;
use atomos_testkit::qemu::beside;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, a_desktop_with};
use super::desktop::its_hardware;

/// What starts every line the test reads off the machine.
const READ: &str = "READ mounter";

/// How the media service is asked on the system bus.
const ASKED: &str = "busctl call de.ts13.atomos.Media /de/ts13/atomos/Media de.ts13.atomos.Media";

/// The stick mounted a thousand times, by its label.
const PROOF: &str = "PROOF";

/// The stick whose journal waits to be replayed, by its label.
const DIRTY: &str = "DIRTY";

/// The file on [`PROOF`], and what it says.
const NOTE: (&str, &str) = ("note", "read by every program\n");

/// How many rounds of a mount and an unmount each side runs.
const ROUNDS: u32 = 1000;

/// How many times the plain rounds' time the service's may take in all: a
/// bound against a hang, not a judgment of speed (decisions-r85 R85-2), set
/// far above what a loaded host's noise between the two phases reaches. As
/// measured on atomos-build3 (mediamounts-report.md), the service's rounds
/// took 1.59 and 1.78 times the plain ones; what they cost is judged on the
/// hardware the coordinator names, never here.
const NO_HANG: u64 = 10;

/// An ext4 stick of 64 MiB at `path`, labelled `label`, holding what
/// `holding` holds, made by the host's `mkfs.ext4` as anybody may.
fn an_ext4_stick(path: &Path, label: &str, holding: &Path) {
    let file = std::fs::File::create(path).expect("a stick");
    file.set_len(64 << 20).expect("its size");
    let path = path.to_str().expect("a path of UTF-8");
    let holding = holding.to_str().expect("a path of UTF-8");
    let made = Run::new("/usr/sbin/mkfs.ext4")
        .args(["-q", "-F", "-L", label, "-d", holding, path])
        .timeout(Timeout::Answer)
        .output()
        .expect("mkfs.ext4 runs");
    assert!(made.status.success(), "{made:?}");
}

/// `path`'s journal given a transaction no mount replayed: a block of `A`s
/// written into it by `debugfs`, which leaves the file system's
/// `needs_recovery` set, as a stick pulled while it was written does.
fn left_dirty(path: &Path, at: &Path) {
    let block = at.join("block");
    std::fs::write(&block, [b'A'; 4096]).expect("a block");
    let commands = at.join("journal");
    std::fs::write(
        &commands,
        format!("jo\njw -b 300 {}\njc\n", block.to_str().expect("UTF-8")),
    )
    .expect("the commands");
    let written = Run::new("/usr/sbin/debugfs")
        .args(["-w", "-f"])
        .args([commands.as_os_str(), path.as_os_str()])
        .timeout(Timeout::Answer)
        .output()
        .expect("debugfs runs");
    assert!(written.status.success(), "{written:?}");
    let header = Run::new("/usr/sbin/dumpe2fs")
        .args(["-h"])
        .args([path.as_os_str()])
        .timeout(Timeout::Answer)
        .output()
        .expect("dumpe2fs runs");
    assert!(
        String::from_utf8_lossy(&header.stdout).contains("needs_recovery"),
        "the journal was not left to be replayed: {header:?}"
    );
}

/// A desktop session for `ada` with [`PROOF`] and [`DIRTY`] in from the
/// start, on the xHCI controller's first and second ports.
pub(crate) fn a_desktop_with_ext4_sticks_in(at: &Path) -> Desktop {
    let holding = at.join("proof");
    std::fs::create_dir_all(&holding).expect("a directory");
    std::fs::write(holding.join(NOTE.0), NOTE.1).expect("the note");
    let proof = at.join("proof.raw");
    an_ext4_stick(&proof, PROOF, &holding);
    let empty = at.join("empty");
    std::fs::create_dir_all(&empty).expect("a directory");
    let dirty = at.join("dirty.raw");
    an_ext4_stick(&dirty, DIRTY, &empty);
    left_dirty(&dirty, at);
    a_desktop_with(
        at,
        "",
        "",
        |network| machine::Machine {
            disks: vec![
                beside(&proof, machine::Bus::UsbRemovable, 0),
                beside(&dirty, machine::Bus::UsbRemovable, 1),
            ],
            ..its_hardware(at, network)
        },
        &[],
        Target::Vm,
    )
    .0
}

/// The words `mount -o` is given for the ext4 row as the mounter mounts
/// it: the four flags, then its data.
fn as_the_mounter_mounts() -> String {
    let row = atomos_media_interface::of("ext4").expect("the owner's");
    let mut words: Vec<String> = atomos_media_interface::FLAGS
        .iter()
        .map(|flag| flag.word().to_owned())
        .collect();
    words.push(row.data(0, 0));
    words.retain(|word| !word.is_empty());
    words.join(",")
}

/// The kernel's name of the stick labelled `label`, as the media service
/// names its volume.
fn stick_named(desktop: &Desktop, label: &str) -> String {
    let device = desktop.as_root(&format!("readlink -f /dev/disk/by-label/{label}"));
    device
        .trim()
        .strip_prefix("/dev/")
        .unwrap_or_else(|| panic!("no device is labelled {label}: {device}"))
        .to_owned()
}

/// [`ROUNDS`] rounds of one side: how many of its commands failed, and
/// each round's microseconds.
struct Rounds {
    /// The commands that failed, of the round's two each.
    failed: u64,
    /// Each round's microseconds, in the order they ran.
    micros: Vec<u64>,
}

impl Rounds {
    /// The microseconds of every round together.
    fn total(&self) -> u64 {
        self.micros.iter().sum()
    }

    /// The mean, the median, the tenth and the ninetieth percentile, the
    /// least and the most, in microseconds, as one line: the spread the
    /// owner's bound is stated from (simpler-r64-1).
    fn said(&self) -> String {
        let mut sorted = self.micros.clone();
        sorted.sort_unstable();
        let at = |share: usize| sorted.get(sorted.len() * share / 100).copied().unwrap_or(0);
        let count = u64::try_from(sorted.len()).expect("a count").max(1);
        format!(
            "{} failed; a round {} us on average, median {} us, 10th to 90th percentile {}..{} us, least {} us, most {} us",
            self.failed,
            self.total() / count,
            at(50),
            at(10),
            at(90),
            sorted.first().copied().unwrap_or(0),
            sorted.last().copied().unwrap_or(0),
        )
    }
}

/// [`ROUNDS`] rounds of `mount` and `unmount`, two shell commands, run by
/// `user`, each round timed apart by one more `date` a round on either
/// side.
fn timed_rounds(desktop: &Desktop, user: &str, mount: &str, unmount: &str) -> Rounds {
    let script = format!(
        "failed=0; i=0; times=; last=$(date +%s%N); \
         while [ $i -lt {ROUNDS} ]; do \
         {mount} >/dev/null 2>&1 || failed=$((failed+1)); \
         {unmount} >/dev/null 2>&1 || failed=$((failed+1)); \
         now=$(date +%s%N); times=\"$times $(( (now - last) / 1000 ))\"; last=$now; \
         i=$((i+1)); done; \
         echo \"$failed$times\""
    );
    let said = if user == "root" {
        desktop.as_root(&script)
    } else {
        desktop.as_ada(&script)
    };
    let mut numbers = said
        .split_whitespace()
        .map(|word| word.parse().unwrap_or_else(|_| panic!("{said}")));
    let failed = numbers.next().unwrap_or_else(|| panic!("no count: {said}"));
    let micros: Vec<u64> = numbers.collect();
    assert_eq!(
        micros.len(),
        usize::try_from(ROUNDS).expect("a count"),
        "a time for each round: {said}"
    );
    Rounds { failed, micros }
}

/// The mounter's rounds, held to a plain mount's and read by every
/// program; then the read-only mount of the dirty stick.
pub(crate) fn the_mounter_held_to_the_owner_s_conditions(desktop: &Desktop) {
    let proof = stick_named(desktop, PROOF);
    let place = format!("/run/media/ada/{PROOF}");
    let service = timed_rounds(
        desktop,
        "ada",
        &format!("{ASKED} Mount s {proof}"),
        &format!("{ASKED} Unmount s {proof}"),
    );
    println!(
        "{READ} {ROUNDS} rounds through the media service: {}",
        service.said()
    );
    assert_eq!(service.failed, 0, "rounds through the media service failed");
    let left = desktop.as_root("cat /proc/self/mountinfo; ls -A /run/media/ada");
    assert!(
        !left.contains(PROOF),
        "a round left a mount or a directory behind:\n{left}"
    );
    desktop.as_root("mkdir -p /run/plain");
    let plain = timed_rounds(
        desktop,
        "root",
        &format!(
            "mount -t ext4 -o {} /dev/{proof} /run/plain",
            as_the_mounter_mounts()
        ),
        "umount /run/plain",
    );
    println!("{READ} {ROUNDS} plain rounds: {}", plain.said());
    assert_eq!(plain.failed, 0, "plain rounds failed");
    let hundredths = service.total() * 100 / plain.total().max(1);
    println!(
        "{READ} a round through the media service takes {}.{:02} times a plain one",
        hundredths / 100,
        hundredths % 100
    );
    assert!(
        service.total() <= plain.total() * NO_HANG,
        "a round through the media service took {}.{:02} times a plain one",
        hundredths / 100,
        hundredths % 100
    );
    where_the_service_s_time_goes(desktop);

    let mounted = desktop.as_ada(&format!("{ASKED} Mount s {proof}"));
    assert_eq!(mounted.trim(), format!("s \"{place}\""), "{mounted}");
    let file = format!("{place}/{}", NOTE.0);
    let read = [
        ("ada", desktop.as_ada(&format!("cat {file}"))),
        ("root", desktop.as_root(&format!("cat {file}"))),
        (
            "a unit with a mount namespace of its own",
            desktop.as_root(&format!(
                "systemd-run --wait --pipe --quiet -p ProtectSystem=strict -p PrivateTmp=yes \
                 -p ProtectHome=yes cat {file}"
            )),
        ),
    ];
    for (reader, bytes) in read {
        assert_eq!(bytes, NOTE.1, "{reader} does not read the stick's file");
    }
    desktop.as_ada(&format!("{ASKED} Unmount s {proof}"));

    a_read_only_mount_writes_nothing(desktop);
}

/// Where a round through the service spends what a plain one does not
/// (decisions-r85 R85-2 item 2), printed and held to no bound: `busctl`
/// started twice a round and a call of the bus's own answered by the bus
/// alone; the same with two calls of the service's that mount nothing
/// (`Volumes`), which adds the service's judging of its caller and its
/// answer; and how often the mounter was started, which the journal of
/// the boot counts. What the mount rounds take beyond the second is the
/// mounter's hop and the round each call makes after it, in which the
/// service finds the machine's volumes again.
fn where_the_service_s_time_goes(desktop: &Desktop) {
    let bare = "busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetId";
    let started = timed_rounds(desktop, "ada", bare, bare);
    println!("{READ} {ROUNDS} rounds of busctl alone: {}", started.said());
    let listed = format!("{ASKED} Volumes");
    let judged = timed_rounds(desktop, "ada", &listed, &listed);
    println!(
        "{READ} {ROUNDS} rounds of two calls of Volumes: {}",
        judged.said()
    );
    let starts = desktop.as_root(
        "journalctl -b -q -o cat -u atomos-media-mounter.service | grep -c '^Started' || true",
    );
    println!("{READ} the mounter started {} time(s)", starts.trim());
}

/// [`DIRTY`] mounted read-only at `ada`'s word through the media service
/// and its mounter, then plainly by root: its device's SHA-256 before and
/// after each.
fn a_read_only_mount_writes_nothing(desktop: &Desktop) {
    let dirty = stick_named(desktop, DIRTY);
    let sum = || {
        desktop
            .as_root(&format!("sha256sum < /dev/{dirty}"))
            .trim()
            .to_owned()
    };
    let before = sum();
    let mounted = desktop.as_ada(&format!("{ASKED} MountReadOnly s {dirty} 2>&1"));
    assert!(
        mounted.contains("/run/media/ada/"),
        "her read-only mount was refused: {mounted}"
    );
    let options = desktop.as_root(&format!("findmnt -n -o OPTIONS --source /dev/{dirty}"));
    println!(
        "{READ} mounted read-only through the service: {}",
        options.trim()
    );
    assert!(
        options.trim().split(',').any(|option| option == "ro"),
        "not mounted read-only: {options}"
    );
    let unmounted = desktop.as_ada(&format!("{ASKED} Unmount s {dirty} 2>&1"));
    assert!(unmounted.trim().is_empty(), "not unmounted: {unmounted}");
    let after = sum();
    println!("{READ} through the service: {before} then {after}");
    assert_eq!(
        before, after,
        "a read-only mount by the mounter wrote to the medium"
    );
    // The breaker: read-only alone replays the journal, and writes.
    let said = desktop.as_root(&format!(
        "mkdir -p /run/ro && mount -t ext4 -o ro /dev/{dirty} /run/ro && umount /run/ro && \
         sha256sum < /dev/{dirty}"
    ));
    println!("{READ} plainly read-only: {before} then {}", said.trim());
    assert_ne!(
        said.trim(),
        before,
        "a plain read-only mount wrote nothing: the stick's journal was not dirty"
    );
}
