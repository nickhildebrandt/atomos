// SPDX-License-Identifier: Apache-2.0

//! The way to sleep and back held in memory (decision 0400): a lid closed
//! on a desktop machine whose disk is held back -- from the lid to the
//! freeze and from the wake to the harness running again -- and none of
//! the way's programs reads it, by a block trace of every read; and, with
//! the service that holds it stopped, the same lid's programs read the
//! disk, and every file they read is one the image's list names.
//!
//! The lid is the hardware harness's own claim, `lid`, run in the guest as
//! it runs on the test laptop: its program copied into the guest's `/run`,
//! a uinput switch logind opens as it opens a machine's, the real-time
//! clock's alarm that wakes it, and the trace that splits the closing. The
//! disk is held back by QEMU's own throttling of the system disk's reads
//! (`block_set_io_throttle`): any read on the way costs a second or more,
//! as the test laptop's USB SSD's first read after an idle hour cost 880 ms
//! (2026-12-26). The page cache is dropped first, so that nothing the
//! service does not hold is in memory by chance; and which of the system's
//! files grew in memory is read before and after by the test daemon's
//! `resident-pages`. Dropping the cache leaves the pages a running process
//! maps, so memory is then reclaimed as pressure reclaims it
//! (`memory.reclaim`) just before the lid, from the control groups its
//! pages are counted to: the units of the programs logind waits for --
//! their delay locks, `atomos_resident_interface::list::DELAYING` -- and the slice of
//! the service that holds the way, which read each file of the list first
//! and so is counted its pages. Those programs are held to no read of the
//! disk over the lid -- their threads' reads in the block trace, those of
//! memory's own swap device apart, which no file list holds -- while with
//! nothing held they read it. Reclaiming the whole machine's
//! memory instead took udev's and the desktop's too, and the harness's new
//! lid was then never opened in time under the throttle; and their
//! major faults count those swapped pages too (measurement 0451, runs 19
//! and 21).
//!
//! The held round is judged by every process that read the disk with
//! nothing held, but the test's own commands -- a control round traces
//! what they read -- and the lid's own readers (`THE_LID_S_OWN`: the
//! harness, the switch it makes through uinput, the session it keeps open,
//! the kernel's workers): a program of the way that the list no longer
//! holds reads there under its own name, whether or not the list names a
//! file of it.
//!
//! What it proves, and what not: every file the way read with nothing held
//! is one the list names, and with the list held none of the way's
//! programs reads the disk -- the list holds at least what the way reads.
//! That the way reads every file of the list is not shown: a file listed
//! needlessly costs its pages and stays green. The closing's time is said,
//! not judged: QEMU's throttle sets what a read costs, so the 200 ms of
//! R22.48 is judged on the test laptop's own disk by the `lid` claim. Only
//! the way into sleep is held; the way back to the first picture and the
//! first answered key is the compositor's (02-wakeheld).

use std::path::Path;

use atomos_test_record::Conclusion;

use super::alarms::Desktop;

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0451";

/// Where the harness's program is laid in the guest, as `cargo xtask
/// hardware` lays it on a machine: a memory file system, read from no disk.
const HARNESS: &str = "/run/atomos-hardware-harness/atomos-hardware-harness";

/// The service that holds the way, by its unit.
const HOLDER: &str = "atomos-resident.service";

/// The test daemon, which says what grew in memory.
const TESTD: &str = "/usr/lib/atomos/atomos-testd";

/// The list it holds, in the image.
const LIST: &str = "/usr/lib/atomos/resident";

/// The system disk's reads held to 64 KiB a second: one block of squashfs
/// read on the way waits a second or more.
const HELD_BACK: &str = r#"{"execute":"block_set_io_throttle","arguments":{"device":"disk0","bps":0,"bps_rd":65536,"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":0}}"#;

/// Where cgroup v2 lies: a unit's control group below it has its own
/// `memory.reclaim`, and what is written to that is taken from the unit's
/// memory as pressure would take it.
const CGROUPS: &str = "/sys/fs/cgroup";

/// More than a unit holds in memory: every page of it that can go, goes.
const RECLAIMED: &str = "1G";

/// The readers of a lid that are neither the way's nor the test's own
/// commands', by the name the block trace knows each by: what the test's
/// lid brings and a machine's own lid does not, and the kernel's workers.
/// A name ending in `/` is a prefix.
const THE_LID_S_OWN: [&str; 5] = [
    // udev's worker and the module loader, which make the harness's switch
    // through uinput: a machine's lid has its switch from its boot.
    "(udev-worker)",
    "modprobe",
    // The harness itself, its program in `/run`, its libraries the drop's.
    "atomos-hardware",
    // The person's session the test keeps open (`exec sleep infinity`),
    // frozen and thawed with her slice.
    "sleep",
    // The kernel's workers, which read for others -- dm-verity's hash
    // blocks among them -- by a name that says no program.
    "kworker/",
];

/// The longest a sync with nothing dirty takes, in microseconds: 0.05 ms
/// on the test laptop (2026-12-26, decision 0400 item 7); a sync that took
/// longer wrote.
const NOTHING_SYNCED: i64 = 1_000;

/// What logind says as it hears the lid close, and `systemd-sleep` just
/// before it writes the sleep to the kernel: the journal's lines from the
/// one to the other are the way's own. The kernel's own lines of the sleep
/// reach journald only after the wake, and are stamped then.
const LID_CLOSED: &str = "Lid closed.";
const SLEEP_OPERATION: &str = "Performing sleep operation";

/// The system disk's reads let go again.
const LET_GO: &str = r#"{"execute":"block_set_io_throttle","arguments":{"device":"disk0","bps":0,"bps_rd":0,"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":0}}"#;

/// One lid, closed and woken with the disk held back: the harness's
/// record, the files that grew in memory meanwhile, each `(path, pages
/// before, pages after)`, and the processes that read a block device
/// meanwhile, by their names, each once.
struct Lid {
    record: Conclusion,
    grown: Vec<(String, usize, usize)>,
    readers: Vec<String>,
    /// Each program logind waits for, by its name, and how many reads of
    /// the disk its threads queued over the lid, swap-ins apart.
    delayed: Vec<(String, usize)>,
}

impl Lid {
    /// The value of the record's measure `name`.
    fn measured(&self, name: &str) -> Option<i64> {
        self.record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }
}

/// The harness's program, built beside the tests' by the effect stage
/// (`cargo build --release --workspace --bins`).
fn harness() -> Vec<u8> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release/atomos-hardware-harness");
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {}; the effect stage builds it: {}",
            path.display(),
            atomos_error::said(&error),
            crate::common::released::lay()
        )
    })
}

/// A lid closed on `desktop`, the page cache dropped first -- and the disk,
/// where `held_back`, held back from before the lid to after the harness
/// recorded the resume --, what grew in memory read against a snapshot
/// taken after the drop.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn closed(desktop: &Desktop, round: &str, held_back: bool) -> Lid {
    let snapshot = format!("/run/resident-pages-{round}");
    desktop.as_root(&format!(
        "rm -f {snapshot} && sync && echo 3 > /proc/sys/vm/drop_caches && \
         {TESTD} resident-pages {snapshot} && echo 2 > /proc/sys/vm/drop_caches"
    ));
    // The snapshot opened every system file, and so laid every name and
    // inode in the kernel's caches again; the second drop takes them out
    // -- a held file's stay, as its descriptor holds them --, so that a
    // name the way looks up and the list does not hold is read here as on
    // a machine whose kernel let go of it.
    //
    // The test's own way in read back before the disk is held: a login
    // over SSH and the harness's start read sshd's, PAM's and the shell's
    // files, which the drop took out too, and which no lid reads -- the
    // control round names them, and no round counts them.
    desktop.as_root(&format!("{HARNESS} --version"));
    // Every block request queued meanwhile, with its process and kernel
    // stack: who read the disk, and for what -- a file's page, a name's
    // lookup --, in a trace instance of the test's own, beside the
    // harness's.
    let traced = tracing(desktop, round);
    let delaying = delaying(desktop);
    // The pages the way's programs map, which no drop takes, reclaimed as
    // memory pressure reclaims them, from each control group they are
    // counted to; a locked page stays. The kernel says it could not reclaim
    // all it was asked (`EAGAIN`) once nothing more can go, which is what
    // is asked; each group's file pages are said before and after.
    let mut groups: Vec<String> = delaying.iter().map(|(_, _, group)| group.clone()).collect();
    groups.push(holders_slice(desktop));
    for group in &groups {
        let mapped = format!("grep -E '^(file|file_mapped) ' {CGROUPS}{group}/memory.stat");
        let before = desktop.as_root(&mapped);
        let (_, reclaimed) = desktop.tried_as_root(&format!(
            "echo {RECLAIMED} > {CGROUPS}{group}/memory.reclaim"
        ));
        let after = desktop.as_root(&mapped);
        println!(
            "{MEASURED} {round} reclaimed {group}: {reclaimed:?}; before {before:?}, after {after:?}"
        );
    }
    // Their threads, which the trace names each by its own ID.
    let threads: Vec<(String, Vec<String>)> = delaying
        .iter()
        .map(|(name, pid, _)| {
            let listed = desktop.as_root(&format!("ls /proc/{pid}/task"));
            (
                name.clone(),
                listed.split_whitespace().map(str::to_owned).collect(),
            )
        })
        .collect();
    let mut qmp = desktop.machine.monitor().expect("QMP");
    if held_back {
        qmp.execute(HELD_BACK).expect("the disk held back");
    }
    // The claim's own verdict is the harness's, over every bound it
    // holds -- a resume in software included; this test reads its
    // measures.
    let (ended, said) = desktop.tried_as_root(&format!("{HARNESS} lid"));
    if held_back {
        qmp.execute(LET_GO).expect("the disk let go");
    }
    let requests = traced_out(desktop, &traced, round);
    let swaps = swaps(desktop, round);
    let delayed: Vec<(String, usize)> = threads
        .iter()
        .map(|(name, threads)| (name.clone(), read_by(&requests, &swaps, threads)))
        .collect();
    println!("{MEASURED} {round} disk reads of those logind waits for {delayed:?}");
    let readers = readers(&requests, &swaps);
    println!("{MEASURED} {round} readers {readers:?}");
    println!("{MEASURED} {round} record (ended well: {ended}) {said}");
    let record: Conclusion = said
        .lines()
        .find_map(|line| atomos_json::from_str(line).ok())
        .unwrap_or_else(|| {
            panic!(
                "the harness said no record (its run ended well: {ended}); the guest's \
                 journal of the minute:\n{said}\n{}",
                desktop.journal("--since=-90s")
            )
        });
    let grown = grown(desktop, &snapshot, round);
    Lid {
        record,
        grown,
        readers,
        delayed,
    }
}

/// A block trace of the test's own started, named after `round`: every
/// block request queued meanwhile, with its process and kernel stack --
/// who read the disk, and for what: a file's page, a name's lookup --, in a
/// trace instance of the test's own, beside the harness's. Answers its
/// directory.
fn tracing(desktop: &Desktop, round: &str) -> String {
    let traced = format!("/sys/kernel/tracing/instances/resident-{round}");
    desktop.as_root(&format!(
        "mkdir {traced} && echo 1 > {traced}/options/stacktrace && \
         echo 1 > {traced}/events/block/block_bio_queue/enable"
    ));
    traced
}

/// The block trace at `traced` stopped, read out whole and taken away.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn traced_out(desktop: &Desktop, traced: &str, round: &str) -> String {
    let requests = desktop.as_root(&format!(
        "echo 0 > {traced}/tracing_on && cat {traced}/trace && rmdir {traced}"
    ));
    println!("{MEASURED} {round} block requests\n{requests}");
    requests
}

/// The devices memory swaps to, as a block trace says a device: each swap
/// of `/proc/swaps`, by its block device's numbers.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn swaps(desktop: &Desktop, round: &str) -> Vec<String> {
    let swaps: Vec<String> = desktop
        .as_root(
            "for swap in $(tail -n +2 /proc/swaps | cut -d ' ' -f 1); do \
             cat /sys/class/block/${swap##*/}/dev; done",
        )
        .lines()
        .map(|numbers| numbers.trim().replace(':', ","))
        .collect();
    println!("{MEASURED} {round} swaps {swaps:?}");
    swaps
}

/// The programs logind waits for on the way to sleep -- the units that take
/// its delay lock ([`atomos_resident_interface::list::DELAYING`]) -- that run on
/// `desktop`: each unit's main process, by its name and its ID, and the
/// unit's control group, below [`CGROUPS`].
fn delaying(desktop: &Desktop) -> Vec<(String, String, String)> {
    atomos_resident_interface::list::DELAYING
        .iter()
        .map(|delaying| delaying.unit)
        .filter_map(|unit| {
            let pid = desktop.as_root(&format!("systemctl show -p MainPID --value {unit}"));
            let pid = pid.trim();
            (!pid.is_empty() && pid != "0").then(|| {
                let name = desktop.as_root(&format!("cat /proc/{pid}/comm"));
                let group =
                    desktop.as_root(&format!("systemctl show -p ControlGroup --value {unit}"));
                (
                    name.trim().to_owned(),
                    pid.to_owned(),
                    group.trim().to_owned(),
                )
            })
        })
        .collect()
}

/// The control group of the slice the service that holds the way runs in,
/// below [`CGROUPS`]: it read each file of the list first, so their pages
/// are counted to it, and to its slice once it has stopped.
fn holders_slice(desktop: &Desktop) -> String {
    let slice = desktop.as_root(&format!("systemctl show -p Slice --value {HOLDER}"));
    let group = desktop.as_root(&format!(
        "systemctl show -p ControlGroup --value {}",
        slice.trim()
    ));
    group.trim().to_owned()
}

/// The reads of the disk a block trace holds, each as the task that queued
/// it -- its name, the kernel's `comm` of at most 15 bytes, and its
/// thread's ID, from the `<name>-<id>` that starts a line of
/// `block_bio_queue` (the name the trace knew the process by when it was
/// read out: the program it went on to execute, where it was PID 1's child
/// then) -- whose flags (`rwbs`, the word after the device) have an `R`;
/// but a read of one of `swaps`, the devices memory swaps to (`<major>,<minor>`
/// as the trace says a device): a page swapped back in, which comes from
/// memory's own swap, not from the disk, and which no file list holds.
fn disk_reads(trace: &str, swaps: &[String]) -> Vec<(String, String)> {
    trace
        .lines()
        .filter_map(|line| {
            let (task, event) = line.split_once(" [")?;
            let (_, request) = event.split_once("block_bio_queue: ")?;
            let mut words = request.split(' ');
            let device = words.next()?;
            let read = words.next()?.contains('R') && !swaps.iter().any(|swap| swap == device);
            let (name, thread) = task.trim().rsplit_once('-')?;
            read.then(|| (name.to_owned(), thread.to_owned()))
        })
        .collect()
}

/// How many reads of the disk ([`disk_reads`]) the threads `threads`, by
/// their IDs, queued in a block trace.
fn read_by(trace: &str, swaps: &[String], threads: &[String]) -> usize {
    disk_reads(trace, swaps)
        .iter()
        .filter(|(_, thread)| threads.contains(thread))
        .count()
}

/// The processes that read the disk ([`disk_reads`]) in a block trace, by
/// their names, each once.
fn readers(trace: &str, swaps: &[String]) -> Vec<String> {
    let mut readers: Vec<String> = disk_reads(trace, swaps)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    readers.sort();
    readers.dedup();
    readers
}

/// What the test's own commands read: the same drop, snapshot, a run of
/// the harness's program that closes no lid and the comparison, with the
/// disk as it is -- each file that grew in memory then is the test's, not
/// the way's --, and the processes that read the disk while it asked what a
/// lid's round asks around its lid, its memory reclaimed as a round's is,
/// traced as a round's are: each reader then, by its name, is the test's.
fn the_test_s_own(desktop: &Desktop) -> (Vec<String>, Vec<String>) {
    let snapshot = "/run/resident-pages-control";
    desktop.as_root(&format!(
        "rm -f {snapshot} && sync && echo 3 > /proc/sys/vm/drop_caches && \
         {TESTD} resident-pages {snapshot} && echo 2 > /proc/sys/vm/drop_caches"
    ));
    desktop.as_root(&format!("{HARNESS} --version"));
    let traced = tracing(desktop, "control");
    let mut groups: Vec<String> = delaying(desktop)
        .into_iter()
        .map(|(_, pid, group)| {
            desktop.as_root(&format!("ls /proc/{pid}/task"));
            group
        })
        .collect();
    groups.push(holders_slice(desktop));
    // Reclaimed as a round reclaims them: what the processes of the test's
    // own commands map and others' control groups were counted first --
    // sshd's libraries among them, counted to the holder's slice -- goes,
    // and is read back by those commands here as in a round.
    for group in &groups {
        desktop.as_root(&format!(
            "grep -E '^(file|file_mapped) ' {CGROUPS}{group}/memory.stat"
        ));
        desktop.tried_as_root(&format!(
            "echo {RECLAIMED} > {CGROUPS}{group}/memory.reclaim"
        ));
    }
    desktop.as_root(&format!("{HARNESS} --version"));
    let requests = traced_out(desktop, &traced, "control");
    let readers = readers(&requests, &swaps(desktop, "control"));
    let files = grown(desktop, snapshot, "control")
        .into_iter()
        .map(|(path, ..)| path)
        .collect();
    (files, readers)
}

/// The readers the held round is judged by: each of `unheld`, the
/// processes that read the disk with nothing held, but those of `own`, the
/// test's own commands' readers, and [`THE_LID_S_OWN`].
fn the_way_s_readers(unheld: &[String], own: &[String]) -> Vec<String> {
    unheld
        .iter()
        .filter(|reader| !own.contains(reader) && !the_lid_s_own(reader))
        .cloned()
        .collect()
}

/// Those of `held`, the processes that read the disk while the way was
/// held, that are `judged`.
fn read_while_held<'a>(held: &'a [String], judged: &[String]) -> Vec<&'a String> {
    held.iter()
        .filter(|reader| judged.contains(reader))
        .collect()
}

/// Whether `reader`, by the name a block trace knows it by, is one of
/// [`THE_LID_S_OWN`].
fn the_lid_s_own(reader: &str) -> bool {
    THE_LID_S_OWN.iter().any(|own| {
        reader == *own
            || own
                .strip_suffix('/')
                .is_some_and(|prefix| reader.starts_with(&format!("{prefix}/")))
    })
}

/// The files that grew in memory since `snapshot`, each `(path, pages
/// before, pages after)`, as the test daemon says them.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn grown(desktop: &Desktop, snapshot: &str, round: &str) -> Vec<(String, usize, usize)> {
    let said = desktop.as_root(&format!("{TESTD} resident-pages {snapshot}"));
    println!("{MEASURED} {round} grown\n{said}");
    said.lines()
        .filter_map(|line| line.strip_prefix("TESTD grown\t"))
        .filter_map(|line| {
            let mut fields = line.splitn(3, '\t');
            let before = fields.next()?.parse().ok()?;
            let after = fields.next()?.parse().ok()?;
            Some((fields.next()?.to_owned(), before, after))
        })
        .collect()
}

/// The list the service holds, held whole, as it says -- each file of it
/// said with its size.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn held_whole(desktop: &Desktop) -> Vec<String> {
    let status = desktop.as_root(&format!(
        "systemctl show -p ActiveState -p StatusText {HOLDER}; grep -E '^(Mlocked|Unevictable):' /proc/meminfo"
    ));
    println!("{MEASURED} held {status}");
    assert!(
        status.contains("ActiveState=active"),
        "the service that holds the way is not active:\n{status}"
    );
    let listed: Vec<String> = desktop
        .as_root(&format!("cat {LIST}"))
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let sized = desktop.as_root(&format!("grep -v '^#' {LIST} | xargs stat -c '%s %n'"));
    println!("{MEASURED} listed\n{sized}");
    assert!(
        status.contains(&format!(
            "holds {} of the {} files",
            listed.len(),
            listed.len()
        )),
        "the service holds less than its list:\n{status}"
    );
    listed
}

/// The way's programs among the list's files, by the name the kernel
/// gives a process that runs one (its `comm`: the file's name, cut to 15
/// bytes): every executable file of the list but the loader and the
/// libraries. A process of PID 1's that has not yet executed its program
/// is named `systemd` too, PID 1's own name.
fn the_way_s_programs(desktop: &Desktop) -> Vec<String> {
    desktop
        .as_root(&format!("grep -v '^#' {LIST} | xargs stat -c '%F %A %n'"))
        .lines()
        .filter_map(|line| line.strip_prefix("regular file -rwx"))
        .filter_map(|line| line.rsplit_once('/'))
        .map(|(_, name)| name)
        .filter(|name| !name.contains(".so"))
        .map(|name| name.chars().take(15).collect())
        .collect()
}

/// What holding adds to memory: the page cache with the service stopped
/// and the cache dropped, then again once it holds.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn memory_held(desktop: &Desktop) {
    let cached = |when: &str| {
        let said = desktop.as_root("grep -E '^(Cached|Mlocked|MemAvailable):' /proc/meminfo");
        println!(
            "{MEASURED} memory {when} {}",
            said.split_whitespace().collect::<Vec<_>>().join(" ")
        );
    };
    desktop.as_root(&format!(
        "systemctl stop {HOLDER} && sync && echo 3 > /proc/sys/vm/drop_caches"
    ));
    cached("unheld");
    desktop.as_root(&format!("systemctl start {HOLDER}"));
    cached("held");
}

/// The way to sleep and back held in memory reads no disk, and the list
/// holds every file the way reads (decision 0400, measurement 0451): on the
/// desktop machine, which may sleep, built for hardware (the way is held
/// there alone, item 12). The page cache and the kernel's names dropped and
/// the system disk held back by QEMU's throttling, the hardware harness's
/// own `lid` claim closes a lid in the guest: from just before the lid to
/// the resume recorded a block trace finds no read by the way's programs,
/// and no file of the list grows in memory. The breaker: the service that
/// holds the way stopped, the same lid's programs read the disk, and every
/// file that grew then and not with the way held is one the list names.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_way_to_sleep_and_back_reads_no_disk(desktop: &Desktop) {
    desktop.as_root("mkdir -p -m 0700 /run/atomos-hardware-harness");
    desktop.write_as_root(HARNESS, &harness());
    desktop.as_root(&format!("chmod 0700 {HARNESS}"));
    let listed = held_whole(desktop);
    // The way's programs, which read no disk while it is held -- but those
    // logind waits for, whose delay locks' lookups of names no lock holds
    // (measurement 0451): theirs is no read of a page, which is what a lock
    // holds of a program.
    let waited_for: Vec<String> = delaying(desktop)
        .into_iter()
        .map(|(name, _, _)| name)
        .collect();
    let programs: Vec<String> = the_way_s_programs(desktop)
        .into_iter()
        .filter(|program| !waited_for.contains(program))
        .collect();
    println!("{MEASURED} the way's programs {programs:?}, those logind waits for {waited_for:?}");

    // What the test's own commands read, which no round counts.
    let (own, own_readers) = the_test_s_own(desktop);
    println!("{MEASURED} the test's own {own:?}, its readers {own_readers:?}");
    let way = |lid: &Lid| -> Vec<String> {
        lid.grown
            .iter()
            .map(|(path, ..)| path.clone())
            .filter(|path| !own.contains(path))
            .collect()
    };

    // Held: the way's programs read nothing. Its verdict is asked last,
    // after the unheld round: a held way that reads shows beside it what
    // the unheld one reads.
    let held = closed(desktop, "held", true);
    // What grew in memory while it was held is the test's way in and the
    // harness's own lid -- uinput's module, udev's database --, never a
    // file of the list: those are held whole.
    let held_grown = way(&held);
    let listed_grown: Vec<&String> = held_grown
        .iter()
        .filter(|path| listed.contains(path))
        .collect();
    assert_eq!(
        listed_grown,
        Vec::<&String>::new(),
        "files of the list were read from the disk while it was held"
    );
    memory_held(desktop);

    // The breaker: the service stopped, the same lid reads the disk, and
    // every file it read is one of the list's. The disk is not held back:
    // a way that reads it waits on every read, past the alarm that wakes
    // the machine, and what it reads is what is asked here. Its closing's
    // time is no figure of the way's: logind acts on a lid closed within
    // its `HoldoffTimeoutSec` (30 s) of a resume only once that has passed.
    // The holder named by its constant, not inside the format string
    // alone: the machine tests' reading sees a program by the items a test
    // reaches (ci/unseen-programs.tsv), and no item within a string.
    let holder = HOLDER;
    desktop.as_root(&format!("systemctl stop {holder}"));
    let unheld = closed(desktop, "unheld", false);
    desktop.as_root(&format!("systemctl start {holder}"));
    assert!(
        unheld
            .measured("system-disk-reads")
            .is_some_and(|reads| reads > 0),
        "the way read nothing with nothing held: the test sees no read\n{:#?}",
        unheld.record
    );
    let way_read: Vec<&String> = unheld
        .readers
        .iter()
        .filter(|reader| programs.contains(reader))
        .collect();
    assert!(
        !way_read.is_empty(),
        "the way's programs read nothing with nothing held: the trace sees no read\n{:#?}",
        unheld.record
    );
    // And those logind waits for read their pages back from the disk,
    // which pressure took, where any runs.
    assert!(
        unheld.delayed.is_empty() || unheld.delayed.iter().any(|(_, reads)| *reads > 0),
        "the programs logind waits for read nothing with nothing held: the test sees no \
         read {:?}",
        unheld.delayed
    );
    // The way's own reads: what grew with nothing held and did not grow,
    // the same harness and the same login, with the way held.
    let read: Vec<String> = way(&unheld)
        .into_iter()
        .filter(|path| !held_grown.contains(path))
        .collect();
    let outside: Vec<&String> = read.iter().filter(|path| !listed.contains(path)).collect();
    println!(
        "{MEASURED} unheld closed-to-frozen {:?} us, {} files read on the way, {} outside the list: {outside:?}",
        unheld.measured("closed-to-frozen"),
        read.len(),
        outside.len()
    );
    assert!(
        !read.is_empty(),
        "nothing grew in memory with nothing held: the test sees no read"
    );
    assert_eq!(
        outside,
        Vec::<&String>::new(),
        "the way read files the list does not name"
    );

    // Every process that read the disk with nothing held, but the test's
    // own commands and the lid's own readers, is judged in the held round:
    // a program of the way the list no longer holds -- by a change to the
    // derivation -- reads there under its own name, whether or not the list
    // names a file of it.
    let judged = the_way_s_readers(&unheld.readers, &own_readers);
    println!("{MEASURED} judged in the held round {judged:?}");
    held_kept(&held, &judged);
}

/// The held round's verdict: none of the readers `judged` -- every process
/// that read the disk with nothing held, but the test's own and the lid's
/// own -- read it, and none of those logind waits for read a page of it.
/// What others read -- the harness's own switch, the test's commands -- the
/// trace names; the harness's `system-disk-reads` counts it (measurement
/// 0451).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn held_kept(held: &Lid, judged: &[String]) {
    let way_read = read_while_held(&held.readers, judged);
    assert_eq!(
        way_read,
        Vec::<&String>::new(),
        "processes that read the disk on the way with nothing held read it while it was \
         held:\n{:#?}",
        held.record
    );
    let read: Vec<&(String, usize)> = held
        .delayed
        .iter()
        .filter(|(_, reads)| *reads > 0)
        .collect();
    assert_eq!(
        read,
        Vec::<&(String, usize)>::new(),
        "a program logind waits for read the disk while the way was held"
    );
    // The closing's time is said, not judged: what is left on the way --
    // NetworkManager's lookup -- costs what QEMU's throttle lets one small
    // read cost, its burst at times nothing, at times 133 ms (measurement
    // 0451); the 200 ms of R22.48 is judged on the test laptop's own disk
    // by the `lid` claim.
    println!(
        "{MEASURED} held closed-to-frozen {:?} us, {:?} system disk reads",
        held.measured("closed-to-frozen"),
        held.measured("system-disk-reads")
    );
}

/// A program of the way that the list no longer holds -- `systemd-sleep`,
/// dropped by a change to the derivation -- reads the disk in the held
/// round under its own name, and is found there: it read with nothing held,
/// and neither the test's commands nor the lid's own readers are it. The
/// list's own executables alone, which no longer name it, find nothing.
/// Traces as the kernel writes them, a swap-in and the test's and the
/// lid's readers among them.
#[test]
fn a_program_the_list_no_longer_holds_is_found_reading_while_the_way_is_held() {
    let line = |task: &str, device: &str, flags: &str| {
        format!(
            "  {task}     [000] .....   1.000000: block_bio_queue: {device} {flags} 8 + 8 [x]\n"
        )
    };
    let swaps = ["252,0".to_owned()];
    let unheld: String = [
        line("systemd-sleep-901", "253,0", "RA"),
        line("systemd-logind-412", "253,0", "R"),
        line("NetworkManager-505", "253,0", "RS"),
        line("NetworkManager-505", "252,0", "RS"),
        line("sshd-session-77", "253,0", "R"),
        line("(udev-worker)-88", "253,0", "R"),
        line("kworker/1:1H-61", "253,0", "R"),
        line("sleep-990", "253,0", "R"),
        line("journald-200", "253,0", "WS"),
    ]
    .concat();
    let held: String = [
        line("systemd-sleep-1201", "253,0", "RA"),
        line("sshd-session-81", "253,0", "R"),
        line("(udev-worker)-90", "253,0", "R"),
        line("kworker/1:1H-61", "253,0", "R"),
        line("sleep-990", "253,0", "R"),
        line("NetworkManager-505", "252,0", "RS"),
    ]
    .concat();
    let control = line("sshd-session-70", "253,0", "R");
    let own = readers(&control, &swaps);
    let judged = the_way_s_readers(&readers(&unheld, &swaps), &own);
    assert_eq!(
        judged,
        ["NetworkManager", "systemd-logind", "systemd-sleep"]
    );
    let held = readers(&held, &swaps);
    assert_eq!(read_while_held(&held, &judged), ["systemd-sleep"]);
    // The list's executables without `systemd-sleep`, as the derivation
    // that dropped it lists them: by them alone the read is missed.
    let listed = ["systemd".to_owned(), "systemd-logind".to_owned()];
    assert_eq!(read_while_held(&held, &listed), Vec::<&String>::new());
}

/// The lines of a journal's `text` from logind's [`LID_CLOSED`] to
/// `systemd-sleep`'s [`SLEEP_OPERATION`], both: what the way to sleep wrote
/// to the journal, which the sleep's sync writes to where the journal is
/// kept. None where the lid's line is not there.
fn the_way_s_lines(text: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = Vec::new();
    for line in text.lines().skip_while(|line| !line.contains(LID_CLOSED)) {
        lines.push(line);
        if line.contains(SLEEP_OPERATION) {
            break;
        }
    }
    lines
}

#[test]
fn the_way_s_lines_are_those_between_the_lid_and_the_sleep_s_entry() {
    let journal = "1.0 m kernel: booted\n2.0 m systemd-logind[1]: Lid closed.\n\
                   2.1 m systemd-logind[1]: The system will suspend now!\n\
                   2.2 m systemd-sleep[9]: Performing sleep operation 'suspend'...\n\
                   2.3 m kernel: PM: suspend entry (deep)\n3.0 m kernel: PM: suspend exit\n";
    assert_eq!(
        the_way_s_lines(journal),
        [
            "2.0 m systemd-logind[1]: Lid closed.",
            "2.1 m systemd-logind[1]: The system will suspend now!",
            "2.2 m systemd-sleep[9]: Performing sleep operation 'suspend'..."
        ]
    );
    assert_eq!(
        the_way_s_lines("1.0 m kernel: booted\n"),
        Vec::<&str>::new()
    );
}

/// A lid closed on the machine with a pool, its journal kept there, as
/// after an idle hour -- every dirty page written and journald synced just
/// before, in the command that closes it, as journald's own interval and
/// OpenZFS's transaction groups have done by an idle hour --, twice: what
/// the kernel's sync before the freeze writes (`closing-sync`, with
/// `dirty-before-closing` and `writeback-before-closing`), and the lines the
/// way wrote to the journal from the lid to the sleep -- what that sync
/// writes to the pool, and what a sleep that did not write them would lose
/// if the machine never woke (decision 0400, item 7). On a disk that slept,
/// a write costs its wake: 868 ms on the test laptop's USB SSD (2026-12-26).
///
/// # Panics
///
/// Where the machine does not boot, the harness says no record, the way
/// wrote no line, or its sync wrote nothing.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_closing_on_a_pool_waits_for_the_way_s_own_lines(at: &Path) {
    use super::login::{handed_as, logged_in_as};
    use super::pooled::{as_root, booted_on_its_pool};
    let (_machine, port, root, _) = booted_on_its_pool(at);
    as_root(port, &root, "mkdir -p -m 0700 /run/atomos-hardware-harness");
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        &format!("cat > {HARNESS} && chmod 0700 {HARNESS}"),
        &harness(),
    );
    assert!(written, "the harness was not handed over: {said}");
    for round in ["first", "second"] {
        let begun = as_root(port, &root, "date +%s");
        let (ended, said) = logged_in_as(
            "root",
            port,
            &root,
            &format!("sync && journalctl --sync && sync && {HARNESS} lid"),
        );
        println!("{MEASURED} pool {round} record (ended well: {ended}) {said}");
        let record: Conclusion = said
            .lines()
            .find_map(|line| atomos_json::from_str(line).ok())
            .unwrap_or_else(|| panic!("the harness said no record: {said}"));
        let journal = as_root(
            port,
            &root,
            &format!(
                "journalctl -b --since @{} -o short-unix --no-pager",
                begun.trim()
            ),
        );
        let lines = the_way_s_lines(&journal);
        let measured = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| measure.value)
        };
        println!(
            "{MEASURED} pool {round} closing-sync {:?} dirty-before-closing {:?} \
             writeback-before-closing {:?} closed-to-frozen {:?}, the way's {} journal \
             lines\n{}",
            measured("closing-sync"),
            measured("dirty-before-closing"),
            measured("writeback-before-closing"),
            measured("closed-to-frozen"),
            lines.len(),
            lines.join("\n")
        );
        assert!(!lines.is_empty(), "the way wrote no line to the journal");
        assert!(
            measured("closing-sync").is_some_and(|sync| sync > NOTHING_SYNCED),
            "the sync before the freeze wrote nothing:\n{record:#?}"
        );
    }
}
