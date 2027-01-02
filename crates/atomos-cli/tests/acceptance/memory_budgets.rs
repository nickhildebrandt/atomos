// SPDX-License-Identifier: Apache-2.0

//! What the atomos Desktop holds in memory, held to its budgets (rulebook
//! R22.7 and R22.9; roadmap M22.165, of M22.32): each app's proportional set size once
//! it has drawn and idles alone in the session, and the memory the machine
//! holds once the session idles with no app -- each against its row of
//! `tests/fixtures/desktop/memory-budgets.tsv`, so that a change that makes
//! an app or the session larger turns the desktop's QEMU test red rather
//! than being found on a person's machine. Beside each number the test says
//! what it is made of -- an app's largest mappings and threads, the
//! machine's memory by the kernel's own accounting -- so that a failure is
//! read, not guessed. What it judges is read by the desktop machine's one
//! memory reader, [`readout`](super::desktop_memory::readout), as root.
//!
//! And whether the desktop draws on a GPU where the machine has one
//! (rulebook R20.1): where a render node of a GPU's driver is in
//! `/sys/class/drm` -- a software driver's, as vgem's, aside -- the
//! compositor and every app must have had work run on the GPU's render
//! engine, as the DRM descriptors they hold count it in
//! `/proc/<pid>/fdinfo`, read by the hardware harness's one reader of
//! `drm-usage-stats` (a descriptor of the GPU alone is not enough: the
//! laptop's compositor held the card and drew in software, 2026-12-22). A
//! driver whose render engine that reader does not know is not judged, as
//! the harness's own claim does not judge it. The test's own machine has no GPU -- its
//! screen is QEMU's VGA, bochs-drm, with no render node -- so there it says
//! that each draws in software, and through what; the check bites only
//! where a test boots on a GPU.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_hardware_harness::claims::gpu::SOFTWARE_DRIVERS;
use atomos_hardware_harness::claims::memory;
use atomos_programs::{Program, Role};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop_memory::{Process, UNNAMED, compositor, every_process, meminfo, processes};

/// The budgets, one row each.
const BUDGETS: &str = include_str!("../fixtures/desktop/memory-budgets.tsv");

/// The budgets' columns, which their first row names as its header.
const BUDGET_ROW: atomos_tsv::Form<5> = atomos_tsv::Form::new([
    "what",
    "budget_mib",
    "measured_mib",
    "measurement",
    "reason",
]);

/// The row of the memory the machine holds with the session idle and no
/// app.
const SESSION: &str = "session-idle";

/// The row of the proportional set size of the person's own processes with
/// the session idle and no app, the compositor's login session and the
/// shell's parts aside: the sound server, her service manager, the buses.
const SESSION_PROCESSES: &str = "session-processes";

/// The row of the proportional set size of the shell's parts with the
/// session idle and no app -- the top bar, the overview and the switcher,
/// each a unit of the person's session (D-20261222-2030), judged apart from
/// her other processes, so that the shell's growth is seen as its own.
const SHELL_PARTS: &str = "shell-parts";

/// The row of the proportional set size of the compositor's login session
/// -- its control group: the compositor and its PAM helper -- with the
/// session idle and no app, judged apart from the person's other
/// processes, so that the compositor's growth is seen as its own.
const COMPOSITOR_SESSION: &str = "compositor";

/// The row of the owner's measure of the desktop at rest (measurement
/// 0389): every process's proportional set size, the measuring's own apart,
/// five minutes after the session last changed -- held to what GNOME on
/// Debian 13 holds on the same machine, read the same way: a ceiling the
/// owner set (2026-12-22), not a regression budget of today's state.
const IDLE_DESKTOP: &str = "idle-desktop";

/// What a process of the test's own names itself, to show the readout
/// reads a name as a name: a field's word, a line break and what would
/// begin a line of [`EVERY`](super::desktop_memory::EVERY)'s, the 15 bytes
/// the kernel keeps of a name.
const NAMED_AS_A_LINE: &str = "Pss:0\nevery 1 0";

/// The unit of the process named [`NAMED_AS_A_LINE`].
const NAMED_UNIT: &str = "atomos-test-named-as-a-line.service";

/// What a breaker's ballast holds beyond the budget's margin, in MiB.
const BALLAST_EXCESS_MIB: u64 = 32;

/// The thread name Mesa's software rasteriser gives each of its threads,
/// followed by the thread's number.
const SOFTWARE_RASTERISER: &str = "llvmpipe-";

/// The compositor's process name, as the kernel cuts it to 15 bytes; its
/// process runs in the person's login session, which PAM moves it into, not
/// in the system unit that starts it.
const COMPOSITOR: &str = "atomos-composit";

/// One row of the budgets.
#[derive(Debug)]
pub(crate) struct Budget {
    /// An app's program, [`SESSION`], [`SESSION_PROCESSES`],
    /// [`SHELL_PARTS`], [`COMPOSITOR_SESSION`] or [`IDLE_DESKTOP`].
    what: String,
    /// The most it may hold, in MiB.
    mebibytes: u32,
}

/// The budgets, read and checked: every row has its budget, the median it
/// rests on below it, a measurement of `docs/measurements/` that exists,
/// and a reason; every app of the kit, the session, its processes, the
/// shell's parts, the compositor's login session and the desktop at rest
/// have one row, and nothing else has any.
pub(crate) fn budgets() -> Vec<Budget> {
    let measurements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/measurements");
    let mut rows = Vec::new();
    let mut header = false;
    for row in BUDGET_ROW.rows(BUDGETS) {
        let fields = row
            .unwrap_or_else(|refused| panic!("the budgets: {}", atomos_error::said(&refused)))
            .values;
        if !header {
            assert_eq!(&fields, BUDGET_ROW.names(), "the budgets' header");
            header = true;
            continue;
        }
        // The reason is written, as every column of a row is.
        let [what, budget, measured, measurement, _] = fields;
        let mebibytes: u32 = budget
            .parse()
            .unwrap_or_else(|_| panic!("{what}'s budget is no whole number of MiB: {budget:?}"));
        let median: f64 = measured
            .parse()
            .unwrap_or_else(|_| panic!("{what}'s median is no number of MiB: {measured:?}"));
        assert!(
            median > 0.0 && median <= f64::from(mebibytes),
            "{what}'s budget, {mebibytes} MiB, is below the median it rests on, {median} MiB"
        );
        assert!(
            measurement
                .strip_prefix("docs/measurements/")
                .is_some_and(|record| measurements.join(record).is_file()),
            "{what}'s budget rests on no measurement of docs/measurements/: {measurement:?}"
        );
        rows.push(Budget {
            what: what.to_owned(),
            mebibytes,
        });
    }
    let mut named: Vec<&str> = rows.iter().map(|row| row.what.as_str()).collect();
    named.sort_unstable();
    let mut expected: Vec<&str> = atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == Role::App)
        .map(|app| app.name)
        .collect();
    expected.extend([
        SESSION,
        SESSION_PROCESSES,
        SHELL_PARTS,
        COMPOSITOR_SESSION,
        IDLE_DESKTOP,
    ]);
    expected.sort_unstable();
    assert_eq!(
        named, expected,
        "the budgets name every app of the kit, the session, the shell's parts, the compositor \
         and the desktop at rest, each once, and nothing else"
    );
    rows
}

/// The budget of `what`, in KiB.
fn budget_of(budgets: &[Budget], what: &str) -> u64 {
    budgets.iter().find(|row| row.what == what).map_or_else(
        || panic!("no budget for {what}"),
        |row| u64::from(row.mebibytes) * 1024,
    )
}

/// The machine's render nodes of a GPU's driver, as a readout's
/// `render-node` lines say them.
fn gpus(said: &str) -> Vec<String> {
    said.lines()
        .filter_map(|line| line.strip_prefix("render-node "))
        .filter(|node| {
            node.split_whitespace()
                .nth(1)
                .is_some_and(|driver| !SOFTWARE_DRIVERS.contains(&driver))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether a GPU's render engine ran work for `process`.
fn drew_on_a_gpu(process: &Process) -> bool {
    process
        .devices
        .iter()
        .any(|device| device.render.is_some_and(|work| work > 0))
}

/// A device `process` holds of a GPU's driver whose render engine the
/// reader of `drm-usage-stats` does not know, or which keeps no statistics:
/// what it draws with there is not judged.
fn unjudged_gpu(process: &Process) -> Option<&str> {
    process
        .devices
        .iter()
        .find(|device| {
            device.render.is_none()
                && device.driver != UNNAMED
                && !SOFTWARE_DRIVERS.contains(&device.driver.as_str())
        })
        .map(|device| device.driver.as_str())
}

/// Its threads of Mesa's software rasteriser.
fn rasteriser_threads(process: &Process) -> usize {
    process
        .threads
        .iter()
        .filter(|name| name.starts_with(SOFTWARE_RASTERISER))
        .count()
}

/// Whether `process` draws as the machine allows: on the GPU where the
/// machine has one, in software where it has none. Answers what it draws
/// with, or why it draws as it may not.
fn drawn_as_it_may(process: &Process, gpus: &[String], who: &str) -> Result<String, String> {
    let held: Vec<String> = process
        .devices
        .iter()
        .map(|device| match device.render {
            Some(work) => format!("{} ({work} of its render engine's work)", device.driver),
            None => format!("{} (no render engine's work said)", device.driver),
        })
        .collect();
    if drew_on_a_gpu(process) {
        return Ok(format!("on the GPU: {}", held.join(", ")));
    }
    if let Some(driver) = unjudged_gpu(process) {
        return Ok(format!(
            "on {driver}, whose render engine's work is not known: not judged ({})",
            held.join(", ")
        ));
    }
    let rasterisers = rasteriser_threads(process);
    let software = if rasterisers > 0 {
        format!("in software, Mesa's llvmpipe with {rasterisers} thread(s)")
    } else if held.is_empty() {
        "in software, holding no DRM device".to_owned()
    } else {
        format!(
            "in software on a DRM device whose render engine ran nothing for it: {}",
            held.join(", ")
        )
    };
    if gpus.is_empty() {
        Ok(format!("{software}, as a machine with no GPU must"))
    } else {
        Err(format!(
            "the machine has a GPU (render node {}), and {who} ({}) draws {software} \
             (rulebook R20.1)",
            gpus.join(", render node "),
            process.name
        ))
    }
}

/// Whether `kib` of `what` is within its budget of `budget` KiB; why not
/// where it is not.
fn within(what: &str, kib: u64, budget: u64) -> Result<(), String> {
    if kib <= budget {
        Ok(())
    } else {
        Err(format!(
            "{what} holds {}, past its budget of {} \
             (tests/fixtures/desktop/memory-budgets.tsv): what it holds is said above",
            memory::held(kib),
            memory::held(budget)
        ))
    }
}

/// The person whose slice a ballast is laid in: the desktop machine's.
const PERSON: &str = "ada";

/// A breaker's ballast laid: `mebibytes` MiB, resident and no compressor
/// shrinks, held by an instance of the person's own service manager's
/// ballast that the test image lays at rest
/// (`atomos_test_image::fitting::Fitting::SessionLoads`), which her manager
/// starts by itself once the daemon, asked on `machine`'s line, connects to
/// its socket of hers as root -- never a transient unit, never a program a
/// login starts, and no one's identity taken (decision 0414, points 2 and
/// 4) -- and which says it holds them all before the daemon says it
/// started. Its main process as her manager says it, asked by `ask`; what
/// it holds said.
fn ballast_laid(
    machine: &mut Machine,
    mebibytes: u64,
    ask: &dyn Fn(&str, &str) -> String,
) -> String {
    use atomos_test_world::fitted::{BALLAST, BALLASTS};

    let answer = machine.started(BALLAST, Some((PERSON, mebibytes)), Timeout::Boot.duration());
    assert_eq!(
        answer.as_str().trim_end(),
        format!("TESTD started {BALLAST}"),
        "the ballast was not started"
    );
    let said = ask(
        &format!(
            "pid=$(systemctl --user show -p MainPID --value '{BALLASTS}') && echo \"ballast $pid\" && \
             grep -E '^(Rss|Pss):' /proc/$pid/smaps_rollup | sed 's/^/ballast-holds /'"
        ),
        "the ballast's process could not be read",
    );
    println!("{said}");
    said.lines()
        .find_map(|line| line.strip_prefix("ballast "))
        .filter(|pid| !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) && *pid != "0")
        .unwrap_or_else(|| panic!("the ballast did not start:\n{said}"))
        .to_owned()
}

/// The ballast stopped: the daemon ends its line, and it ends by itself,
/// on `machine`'s daemon's line.
fn ballast_stopped(machine: &mut Machine) {
    let unit = atomos_test_world::fitted::BALLAST;
    let answer = machine.stopped(unit, Some(PERSON), Timeout::Boot.duration());
    assert_eq!(
        answer.as_str().trim_end(),
        format!("TESTD stopped {unit}"),
        "the ballast could not be stopped"
    );
}

/// The ballast a breaker lays past a budget of `budget` KiB that `held`
/// KiB are within: the margin and [`BALLAST_EXCESS_MIB`], in MiB.
fn past(budget: u64, held: u64) -> u64 {
    budget.saturating_sub(held) / 1024 + BALLAST_EXCESS_MIB
}

/// The processes of `unit` a readout says: those whose control group is
/// the unit's.
fn of_unit(said: &str, unit: &str) -> Vec<Process> {
    let group = format!("/{unit}");
    processes(said)
        .into_iter()
        .filter(|process| process.cgroup.ends_with(&group))
        .collect()
}

/// The proportional set size of `all`. A process whose proportional set
/// size was not read had ended by then -- the readout reads as root, which
/// may read every process -- and holds nothing: it is left out of the sum,
/// and said. The processes a judgement rests on -- an app's own, the
/// compositor -- are each held to have been read where they are found.
fn summed(all: &[&Process]) -> u64 {
    all.iter()
        .filter_map(|process| {
            if process.pss.is_none() {
                println!(
                    "process {} ({:?}) ended while it was read: it holds nothing",
                    process.pid, process.name
                );
            }
            process.pss
        })
        .sum()
}

/// The app's own process among `all`, the processes of its unit: the unit's
/// main process, `main_pid` as its service manager says it -- never one
/// found by its name, which the kernel cuts to 15 bytes, so that a helper
/// of the unit (the Archive Manager's `atomos-archive-reader`, cut to
/// `atomos-archive-` as the app is) could be taken for it. Answers why not
/// where the main process is not among them, was not read whole, or is not
/// the app's program.
fn own_process<'a>(all: &[&'a Process], main_pid: &str, app: &str) -> Result<&'a Process, String> {
    let main = all
        .iter()
        .copied()
        .find(|process| process.pid == main_pid)
        .ok_or_else(|| format!("{app}'s main process, {main_pid:?}, is not of its unit"))?;
    if main.pss.is_none() {
        return Err(format!(
            "{app}'s own process, {main_pid}, ended while it was read"
        ));
    }
    if main.name.is_empty() || !app.starts_with(&main.name) {
        return Err(format!(
            "{app}'s main process, {main_pid}, is {:?}, not the app",
            main.name
        ));
    }
    Ok(main)
}

/// `app`, opened alone -- its `unit` started by the session bus for the
/// call that opened it -- and idle once it has drawn: the
/// proportional set size of every process of the unit, held to the app's
/// budget, and what its own process -- the unit's main process -- draws
/// with. Says each process's memory, threads, DRM devices and largest
/// mappings.
///
/// With `broken`, the breakers too: ballast past the app's margin
/// ([`ballast_laid`] on `machine`), moved into the unit's control group,
/// makes the app past its budget; and on a machine with no GPU, the app's
/// own process, judged as if the machine had one, draws as it may not.
/// `ask` runs a script as the person, `read` reads the machine's memory,
/// saying when.
pub(crate) fn an_app_s_memory(
    budgets: &[Budget],
    (machine, app, unit): (&mut Machine, &Program, &str),
    broken: bool,
    ask: &dyn Fn(&str, &str) -> String,
    read: &dyn Fn(&str) -> String,
) {
    let main_pid = ask(
        &format!("systemctl --user show -p MainPID --value {unit}"),
        &format!("{unit}'s main process could not be read"),
    );
    let said = read(&format!("{} idle and alone", app.name));
    let gpus = gpus(&said);
    let all = of_unit(&said, unit);
    let all: Vec<&Process> = all.iter().collect();
    let pss = summed(&all);
    let main =
        own_process(&all, main_pid.trim(), app.name).unwrap_or_else(|why| panic!("{why}\n{said}"));
    let drawn = drawn_as_it_may(main, &gpus, app.name).unwrap_or_else(|why| panic!("{why}"));
    let budget = budget_of(budgets, app.name);
    println!(
        "{}: {} KiB ({}) proportional set size in {} process(es), budget {}; it \
         draws {drawn}",
        app.name,
        pss,
        memory::held(pss),
        all.len(),
        memory::held(budget)
    );
    within(app.name, pss, budget).unwrap_or_else(|why| panic!("{why}"));
    if !broken {
        return;
    }
    if gpus.is_empty() {
        let refused = drawn_as_it_may(main, &["renderD128 i915".to_owned()], app.name)
            .err()
            .unwrap_or_else(|| panic!("{} drawing in software was taken for the GPU's", app.name));
        println!("broken: judged as if the machine had a GPU, {refused}");
    }
    let ballast_mib = past(budget, pss);
    let pid = ballast_laid(machine, ballast_mib, ask);
    // Moved by the person into the app's unit, as a process of hers may be
    // moved into another unit of hers: the breaker's act.
    let laid = ask(
        &format!(
            "set -e\ngroup=$(systemctl --user show -p ControlGroup --value {unit})\n\
             echo {pid} > /sys/fs/cgroup$group/cgroup.procs\n\
             grep -qx {pid} /sys/fs/cgroup$group/cgroup.procs"
        ),
        &format!("the ballast could not be laid into {unit}"),
    );
    println!("{laid}");
    let moved = read(&format!("{} with {ballast_mib} MiB of ballast", app.name));
    ballast_stopped(machine);
    let all = of_unit(&moved, unit);
    assert!(
        all.iter().any(|process| process.pid == pid),
        "the ballast, {pid}, is not in {unit}:\n{moved}"
    );
    let heavier = summed(&all.iter().collect::<Vec<_>>());
    let refused = within(app.name, heavier, budget).err().unwrap_or_else(|| {
        panic!(
            "{} with {ballast_mib} MiB of ballast in its unit was within its budget:\n{moved}",
            app.name
        )
    });
    println!("broken: with {ballast_mib} MiB of ballast in its unit, {refused}");
}

/// What the person's session holds, as a readout says it: the proportional
/// set size of the compositor's login session -- the processes of the
/// compositor's control group, the compositor and its PAM helper --, of the
/// shell's parts -- the processes of their units -- and of the person's
/// other processes, those of the user the compositor runs as.
#[derive(Debug, PartialEq, Eq)]
struct Person {
    /// The compositor's control group, from the hierarchy's root.
    scope: String,
    /// The compositor's login session's processes' proportional set size,
    /// in KiB.
    compositor: u64,
    /// The top bar's unit's control group, from the hierarchy's root, where
    /// it runs.
    panel: Option<String>,
    /// The shell's parts' processes' proportional set size, in KiB.
    shell: u64,
    /// The person's other processes' proportional set size, in KiB.
    others: u64,
}

/// Whether `cgroup` is the control group of a unit of the shell's parts,
/// `<program>-<part>.service` (`atomos_peer::unit::session_part`); its
/// part's name where it is.
fn shell_part(cgroup: &str) -> Option<&'static str> {
    let unit = cgroup.rsplit('/').next()?;
    atomos_programs::SHELL_PARTS
        .iter()
        .copied()
        .find(|part| unit == atomos_peer::unit::session_part(atomos_programs::SHELL.name, part))
}

/// The person's session in `said` ([`Person`]), the compositor found as
/// the main process of the session's unit and held to have been read.
fn the_person_s(said: &str) -> Person {
    let all = processes(said);
    let pid = compositor(said);
    let main = all
        .iter()
        .find(|process| process.pid == pid)
        .filter(|process| process.name == COMPOSITOR)
        .unwrap_or_else(|| {
            panic!("the session unit's main process, {pid}, is no compositor:\n{said}")
        });
    assert!(
        main.pss.is_some() && !main.owner.is_empty() && !main.cgroup.is_empty(),
        "the compositor, {pid}, ended while it was read:\n{said}"
    );
    let (scope, person) = (main.cgroup.clone(), main.owner.clone());
    let compositor = summed(
        &all.iter()
            .filter(|process| process.cgroup == scope)
            .collect::<Vec<_>>(),
    );
    let theirs = |process: &&Process| process.owner == person && process.cgroup != scope;
    let shell = summed(
        &all.iter()
            .filter(theirs)
            .filter(|process| shell_part(&process.cgroup).is_some())
            .collect::<Vec<_>>(),
    );
    let others = summed(
        &all.iter()
            .filter(theirs)
            .filter(|process| shell_part(&process.cgroup).is_none())
            .collect::<Vec<_>>(),
    );
    let panel = all
        .iter()
        .find(|process| shell_part(&process.cgroup) == Some("panel"))
        .map(|process| process.cgroup.clone());
    Person {
        scope,
        compositor,
        panel,
        shell,
        others,
    }
}

/// The memory the machine holds -- `MemTotal` less `MemAvailable`, less the
/// free pages on the processors' own lists, which `MemAvailable` counts as
/// in use though they are free -- and the kernel's own account of the
/// machine's memory with the person's session's ([`Person`]), a line each.
/// The processors' lists are the kernel's to fill: between runs of the same
/// machine they held 34 to 103 MiB, and an allocation takes from them
/// first, which moves `MemAvailable` not at all (measurement 0186); held
/// without them, the figure is what the services and the session hold, and
/// grows by what they take.
fn accounted(said: &str, person: &Person) -> (u64, String) {
    let field = |name: &str| meminfo(said, name);
    // zram's `mm_stat`, the line after its name: the third number is the
    // memory its compressed pages take.
    let zram = said
        .lines()
        .skip_while(|line| !line.starts_with("== /sys/block/zram0/mm_stat"))
        .nth(1)
        .and_then(|line| line.split_whitespace().nth(2)?.parse::<u64>().ok())
        .unwrap_or(0)
        / 1024;
    // dm-bufio's cache, the hash blocks dm-verity has read, is pages of
    // the kernel's own allocator: on no list and in no counter above.
    let bufio = said
        .lines()
        .find_map(|line| line.strip_prefix("dm-bufio "))
        .and_then(|bytes| bytes.trim().parse::<u64>().ok())
        .unwrap_or(0)
        / 1024;
    // The free pages each processor keeps on its own list, which the zones
    // no longer count as free.
    let processors = said
        .lines()
        .find_map(|line| line.strip_prefix("processors-free-pages "))
        .and_then(|pages| pages.trim().parse::<u64>().ok())
        .unwrap_or_else(|| panic!("the processors' lists of free pages unread:\n{said}"))
        * 4;
    let total = field("MemTotal");
    let used = total.saturating_sub(field("MemAvailable"));
    let held = used.saturating_sub(processors);
    let lists = field("Active") + field("Inactive") + field("Unevictable");
    // Kernel stacks are mapped by vmalloc (Debian's kernels map them
    // virtually), so `VmallocUsed` holds them already.
    let kernel = field("Slab") + field("PageTables") + field("Percpu") + field("VmallocUsed");
    let unexplained =
        total.saturating_sub(field("MemFree") + lists + kernel + zram + bufio + processors);
    // What MemAvailable leaves out of the free memory, the page cache and
    // the reclaimable slab it counts: the zones' watermarks and reserves,
    // which the kernel keeps free -- larger where transparent huge pages
    // raise `min_free_kbytes` -- and so "in use" without being held.
    let reserved = (field("MemFree")
        + field("Active(file)")
        + field("Inactive(file)")
        + field("SReclaimable"))
    .saturating_sub(field("MemAvailable"));
    let mut account = String::new();
    for (what, kib) in [
        ("in use (MemTotal less MemAvailable)", used),
        ("held (in use less the processors' free lists)", held),
        (
            "of it kept free by the kernel's watermarks and reserves",
            reserved,
        ),
        ("free pages on the processors' own lists", processors),
        ("processes' anonymous pages", field("AnonPages")),
        ("shared memory and tmpfs", field("Shmem")),
        (
            "page cache besides that",
            field("Cached").saturating_sub(field("Shmem")),
        ),
        ("slab, reclaimable", field("SReclaimable")),
        ("slab, unreclaimable", field("SUnreclaim")),
        ("vmalloc", field("VmallocUsed")),
        ("of it, kernel stacks", field("KernelStack")),
        ("page tables", field("PageTables")),
        ("per-processor areas", field("Percpu")),
        ("zram's compressed pages", zram),
        ("dm-bufio's cache of dm-verity's hash blocks", bufio),
        ("on no list and in no counter above", unexplained),
        (
            "the compositor's login session, proportional",
            person.compositor,
        ),
        ("the shell's parts, proportional", person.shell),
        ("the person's other processes, proportional", person.others),
    ] {
        let _ = writeln!(account, "  {what}: {kib} KiB ({})", memory::held(kib));
    }
    (held, account)
}

/// That no process of a readout ([`EVERY`](super::desktop_memory::EVERY)'s
/// lines) holds memory in transparent huge pages, and the kernel is set
/// so (decision 0443): nothing on a desktop machine asks for them, and
/// the kernel puts in them only what was asked for -- not, as its default
/// did, 20 to 28 MiB of the session's heaps, a different set each boot
/// (measurement 0535). Each process that holds some is said.
fn in_no_huge_page(said: &str) {
    let setting = said
        .lines()
        .find_map(|line| line.strip_prefix("transparent-hugepages "))
        .unwrap_or_else(|| panic!("the kernel's setting of huge pages unread:\n{said}"));
    assert!(
        setting.starts_with(&format!(
            "always {} never ",
            atomos_config::expectations::HUGE_PAGES_IN_FORCE
        )),
        "the kernel backs memory nobody asked for with huge pages: {setting}"
    );
    let holding: Vec<String> = every_process(said)
        .iter()
        .filter(|process| process.rollup.huge > 0)
        .map(memory::said)
        .collect();
    assert!(
        holding.is_empty(),
        "processes of a desktop machine hold memory in transparent huge pages:\n  {}",
        holding.join("\n  ")
    );
}

/// What the compositor of a readout draws with, as [`drawn_as_it_may`]
/// says it of the compositor's own process and the machine's GPUs.
fn the_compositor_s_drawing(said: &str) -> String {
    let gpus = gpus(said);
    let pid = compositor(said);
    let main = processes(said)
        .into_iter()
        .find(|process| process.pid == pid)
        .unwrap_or_else(|| panic!("the compositor, {pid}, is not in the readout:\n{said}"));
    drawn_as_it_may(&main, &gpus, "the compositor").unwrap_or_else(|why| panic!("{why}"))
}

/// The memory the machine holds once the session idles with no app,
/// `MemTotal` less `MemAvailable` less the processors' free lists, the
/// proportional set size of the compositor's login session and that of the
/// person's other processes, each held to its budget. Says them by the
/// kernel's own accounting -- what processes, the page cache, shared
/// memory and the kernel's own allocators hold, zram's compressed pages,
/// dm-bufio's cache of dm-verity's hash blocks, what the kernel's
/// watermarks and the processors' free lists keep free and `MemAvailable`
/// therefore counts as in use, what is left unexplained -- and what the
/// compositor draws with. And that no process of the machine holds memory
/// in transparent huge pages, the kernel set to give them only where asked
/// ([`in_no_huge_page`], decision 0443).
///
/// Then the breakers: ballast past every margin in the person's service
/// manager ([`ballast_laid`] on `machine`) makes the machine and her other
/// processes past their budgets;
/// the same ballast moved by root (`as_root`) into the compositor's control
/// group makes the compositor's login session past its own. `ask` runs a
/// script as the person, `read` reads the machine's memory, saying when.
pub(crate) fn the_session_s_memory(
    budgets: &[Budget],
    machine: &mut Machine,
    ask: &dyn Fn(&str, &str) -> String,
    as_root: &dyn Fn(&str) -> String,
    read: &dyn Fn(&str) -> String,
) {
    let said = read("the session idle with no app");
    println!("the compositor draws {}", the_compositor_s_drawing(&said));
    let person = the_person_s(&said);
    let (held, account) = accounted(&said, &person);
    in_no_huge_page(&said);
    let rows = [
        ("the idle session's machine", SESSION),
        ("the compositor's login session", COMPOSITOR_SESSION),
        ("the shell's parts", SHELL_PARTS),
        ("the sum of the person's other processes", SESSION_PROCESSES),
    ];
    let figures =
        |held: u64, person: &Person| [held, person.compositor, person.shell, person.others];
    println!(
        "{SESSION}: the machine's memory, accounted:\n{account}  budgets: {} held, {} \
         for the compositor's login session, {} for the shell's parts, {} for the \
         person's other processes",
        memory::held(budget_of(budgets, SESSION)),
        memory::held(budget_of(budgets, COMPOSITOR_SESSION)),
        memory::held(budget_of(budgets, SHELL_PARTS)),
        memory::held(budget_of(budgets, SESSION_PROCESSES))
    );
    for ((what, row), kib) in rows.iter().zip(figures(held, &person)) {
        within(what, kib, budget_of(budgets, row)).unwrap_or_else(|why| panic!("{why}"));
    }
    let ballast_mib = rows
        .iter()
        .zip(figures(held, &person))
        .map(|((_, row), kib)| past(budget_of(budgets, row), kib))
        .max()
        .unwrap_or(BALLAST_EXCESS_MIB);
    let pid = ballast_laid(machine, ballast_mib, ask);
    let loaded = read(&format!(
        "the session idle with {ballast_mib} MiB of ballast"
    ));
    let loaded_person = the_person_s(&loaded);
    let (heavier, account) = accounted(&loaded, &loaded_person);
    for (index, (what, row)) in rows.iter().enumerate() {
        if *row == COMPOSITOR_SESSION || *row == SHELL_PARTS {
            continue;
        }
        let kib = figures(heavier, &loaded_person)[index];
        let refused = within(what, kib, budget_of(budgets, row))
            .err()
            .unwrap_or_else(|| {
                panic!("{what} with {ballast_mib} MiB of ballast was within its budget:\n{account}")
            });
        println!("broken: with {ballast_mib} MiB of ballast, {refused}");
    }
    let group = format!("/sys/fs/cgroup{}/cgroup.procs", person.scope);
    as_root(&format!("echo {pid} > {group} && grep -qx {pid} {group}"));
    let moved = read(&format!(
        "the session idle with {ballast_mib} MiB of ballast in the compositor's login session"
    ));
    let moved_person = the_person_s(&moved);
    // Then into the top bar's unit, root's to move it into as well.
    let panel = person
        .panel
        .clone()
        .unwrap_or_else(|| panic!("the top bar's unit is not in the readout:\n{said}"));
    let group = format!("/sys/fs/cgroup{panel}/cgroup.procs");
    as_root(&format!("echo {pid} > {group} && grep -qx {pid} {group}"));
    let in_the_shell = read(&format!(
        "the session idle with {ballast_mib} MiB of ballast in the top bar's unit"
    ));
    ballast_stopped(machine);
    let shell_person = the_person_s(&in_the_shell);
    for (what, row, kib, readout) in [
        (
            "the compositor's login session",
            COMPOSITOR_SESSION,
            moved_person.compositor,
            &moved,
        ),
        (
            "the shell's parts",
            SHELL_PARTS,
            shell_person.shell,
            &in_the_shell,
        ),
    ] {
        let refused = within(what, kib, budget_of(budgets, row))
            .err()
            .unwrap_or_else(|| {
                panic!("{what} with {ballast_mib} MiB of ballast was within its budget:\n{readout}")
            });
        println!("broken: with {ballast_mib} MiB of ballast moved into {what}, {refused}");
    }
}

/// The owner's measure of a readout ([`EVERY`](super::desktop_memory::EVERY)'s
/// lines), accounted by the hardware harness's [`memory::account`], and its
/// lines: the parts, the huge pages, the ten largest and the setting the
/// kernel's huge pages ran under.
fn at_rest(said: &str) -> (memory::Account, String) {
    // The measuring's own apart: root's logins, which read the machine,
    // and the test images' slice, by the hardware harness's own predicate.
    let account = memory::account(&every_process(said), |process| {
        memory::measuring(process, None)
    });
    let mut lines = format!(
        "  {} processes: {} held -- the logins {}, the system {}; {} of their \
         anonymous memory in transparent huge pages; the measuring's own {} apart\n",
        account.processes,
        memory::held(account.held),
        memory::held(account.session),
        memory::held(account.system),
        memory::held(account.huge),
        memory::held(account.measuring)
    );
    for line in said.lines() {
        // EVERY's own lines of the huge pages: the setting with its
        // collapsing's, and the kernel's counters.
        if line.starts_with("transparent-hugepages ") || line.starts_with("thp_") {
            let _ = writeln!(lines, "  {line}");
        }
    }
    let _ = writeln!(lines, "  {}", memory::apps_said(&account.apps));
    for process in &account.largest {
        let _ = writeln!(lines, "  largest: {}", memory::said(process));
    }
    (account, lines)
}

/// The owner's measure of the desktop at rest (measurement 0389): after the
/// login, every app the session's stand-in for the dock opened is said and
/// stopped -- GNOME's login opens none; reading without them is the
/// coordinator's choice, which the owner is asked (roadmap M22.424) --, and
/// once the desktop has rested the owner's five minutes -- the hardware
/// harness's `idle-memory` claim rests as long ([`memory::SECONDS`]) -- with
/// no app running, every process's proportional set size, the measuring's
/// own apart, is held to [`IDLE_DESKTOP`]'s row, GNOME's figure on the same
/// machine read the same way. Said beside it: the logins' and the system's
/// parts, what is in transparent huge pages, the apps that ran, the ten
/// largest processes, and the same measure with the stand-in's apps open --
/// what a login costs today, 1.4 to 1.75 times GNOME's, until the dock
/// (M22.13) replaces the stand-in --, which is not judged.
///
/// Beside the apps, a process of the test's own slice names itself
/// [`NAMED_AS_A_LINE`] -- a field's word and a line break, as any process
/// may -- and the readout says it as one process by its name, its size its
/// own.
///
/// Then the breaker: ballast past the row's margin in the person's service
/// manager ([`ballast_laid`] on `machine`) makes the desktop past it. `ask`
/// runs a script as the person, `as_root` one as root, `read` reads the
/// machine's memory, saying when, and `stopped` stops every app of the
/// session.
pub(crate) fn the_desktop_s_memory_at_rest(
    budgets: &[Budget],
    machine: &mut Machine,
    ask: &dyn Fn(&str, &str) -> String,
    as_root: &dyn Fn(&str) -> String,
    read: &dyn Fn(&str) -> String,
    stopped: &dyn Fn(&Machine),
) {
    let budget = budget_of(budgets, IDLE_DESKTOP);
    let named = as_root(&format!(
        "systemd-run --quiet --slice=atomos-test.slice --unit={NAMED_UNIT} sh -c \
         'printf \"{escaped}\" > /proc/self/comm; sleep 900; true' && for try in $(seq 100); do \
         p=$(systemctl show -p MainPID --value {NAMED_UNIT}); grep -qx 'every 1 0' \
         /proc/$p/comm 2>/dev/null && break; sleep 0.1; done; cat /proc/$p/comm",
        escaped = NAMED_AS_A_LINE.replace('\n', "\\n"),
    ));
    let said = read("after the login, the stand-in's apps open");
    as_root(&format!("systemctl stop {NAMED_UNIT}"));
    assert!(
        named.contains(NAMED_AS_A_LINE),
        "the process did not name itself: {named:?}"
    );
    let written = NAMED_AS_A_LINE.replace('\n', "\\n");
    let found: Vec<memory::Process> = every_process(&said)
        .into_iter()
        .filter(|process| process.name == written)
        .collect();
    assert!(
        found.len() == 1
            && found[0].rollup.proportional > 0
            && memory::part(&found[0], |process| memory::measuring(process, None))
                == memory::Part::Measuring,
        "the process named {NAMED_AS_A_LINE:?} was not read as one process of the measuring's: \
         {found:?}"
    );
    let (open, lines) = at_rest(&said);
    println!(
        "{IDLE_DESKTOP}: with every app the session's stand-in for the dock opens, {}, not \
         judged:\n{lines}",
        memory::held(open.held)
    );
    stopped(machine);
    #[expect(
        clippy::disallowed_methods,
        reason = "the owner's five minutes at rest are the case's subject: the desktop is read once it has rested them, as GNOME's machine was after its login (measurement 0389)"
    )]
    std::thread::sleep(Duration::from_secs(u64::from(memory::SECONDS)));
    let (rested, lines) = at_rest(&read("the desktop at rest five minutes, no app"));
    println!(
        "{IDLE_DESKTOP}: at rest, {}, its row {} (GNOME's on this machine):\n{lines}",
        memory::held(rested.held),
        memory::held(budget)
    );
    assert_eq!(
        rested.apps,
        Vec::<String>::new(),
        "the desktop at rest is read with no app, as GNOME's was:\n{lines}"
    );
    within("the desktop at rest", rested.held, budget).unwrap_or_else(|why| panic!("{why}"));
    let ballast_mib = past(budget, rested.held);
    ballast_laid(machine, ballast_mib, ask);
    let (loaded, lines) = at_rest(&read(&format!(
        "the desktop at rest with {ballast_mib} MiB of ballast"
    )));
    ballast_stopped(machine);
    let refused = within("the desktop at rest", loaded.held, budget)
        .err()
        .unwrap_or_else(|| {
            panic!("the desktop with {ballast_mib} MiB of ballast was within its row:\n{lines}")
        });
    println!("broken: with {ballast_mib} MiB of ballast, {refused}");
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{COMPOSITOR_SESSION, Person, budgets, in_no_huge_page, own_process, the_person_s};
    use crate::acceptance::desktop_memory::{Process, processes};

    /// A readout's lines of one process: its name, owner, control group
    /// and proportional set size, the last left out where `pss` is none.
    fn said(pid: u32, name: &str, owner: u32, cgroup: &str, pss: Option<u64>) -> String {
        let mut lines =
            format!("process {pid} {name}\nowner {pid} {owner}\ncgroup {pid} {cgroup}\n");
        if let Some(kib) = pss {
            let _ = writeln!(lines, "rollup {pid} Pss: {kib} kB");
        }
        lines
    }

    const UNIT: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.service";

    #[test]
    fn an_app_s_own_process_is_its_unit_s_main_process_whatever_shares_its_name() {
        // The Archive Manager and its reader both cut to `atomos-archive-`.
        let readout = said(10, "atomos-archive-", 1000, UNIT, Some(150_000))
            + &said(11, "atomos-archive-", 1000, UNIT, Some(9_000));
        let all = processes(&readout);
        let all: Vec<&Process> = all.iter().collect();
        let main = own_process(&all, "10", "atomos-archive-manager").expect("the app");
        assert_eq!(main.pid, "10");
        let helper = own_process(&all, "11", "atomos-archive-manager").expect("the main one");
        assert_eq!(
            helper.pid, "11",
            "the unit's main process, as its manager says it"
        );
    }

    #[test]
    fn an_app_s_own_process_is_refused_where_its_main_process_is_absent_unread_or_another() {
        let readout = said(10, "atomos-clocks", 1000, UNIT, None)
            + &said(12, "bash", 1000, UNIT, Some(2_000));
        let all = processes(&readout);
        let all: Vec<&Process> = all.iter().collect();
        for (main_pid, expected) in [
            ("99", "is not of its unit"),
            ("10", "ended while it was read"),
            ("12", "\"bash\", not the app"),
        ] {
            let why = own_process(&all, main_pid, "atomos-clocks").expect_err(expected);
            assert!(why.contains(expected), "{why}");
        }
    }

    #[test]
    fn the_compositor_s_login_session_and_the_shell_are_counted_apart_from_her_other_processes() {
        let scope = "/user.slice/user-1000.slice/session-c1.scope";
        let manager = "/user.slice/user-1000.slice/user@1000.service/init.scope";
        let shell = atomos_programs::SHELL.name;
        let panel =
            &format!("/user.slice/user-1000.slice/user-1000-session.slice/{shell}-panel.service");
        let switcher = &format!(
            "/user.slice/user-1000.slice/user-1000-session.slice/{shell}-switcher.service"
        );
        let readout = String::from("compositor 20\n")
            + &said(20, "atomos-composit", 1000, scope, Some(190_000))
            + &said(21, "(sd-pam)", 1000, scope, Some(1_800))
            + &said(22, "wireplumber", 1000, manager, Some(8_700))
            + &said(23, "systemd", 1000, manager, Some(4_400))
            + &said(
                24,
                "systemd-logind",
                0,
                "/system.slice/systemd-logind.service",
                Some(3_000),
            )
            + &said(25, "pipewire", 1000, manager, None)
            + &said(26, "atomos-shell", 1000, panel, Some(16_000))
            + &said(27, "atomos-shell", 1000, switcher, Some(9_900));
        assert_eq!(
            the_person_s(&readout),
            Person {
                scope: scope.to_owned(),
                compositor: 191_800,
                panel: Some(panel.to_owned()),
                shell: 25_900,
                others: 13_100,
            }
        );
    }

    /// [`EVERY`](crate::acceptance::desktop_memory::EVERY)'s lines of a
    /// kernel set to `setting`, its first process holding `huge` KiB in
    /// transparent huge pages.
    fn every(setting: &str, huge: u64) -> String {
        format!(
            "transparent-hugepages {setting} defrag always defer defer+madvise [madvise] never \
             max_ptes_none 511\nthp_fault_alloc 0\n\
             every 812 1000 /user.slice Pss:9000 Pss_Anon:3000 Pss_File:6000 Pss_Shmem:0 \
             AnonHugePages:{huge} pipewire\n\
             every 1 0 /init.scope Pss:12 Pss_Anon:12 Pss_File:0 Pss_Shmem:0 AnonHugePages:0 \
             systemd\n"
        )
    }

    /// Verifies: REQ-MODULE-257. Technique: partition -- the kernel set
    /// as the image sets it, every process at 0. Oracle: specification,
    /// `transhuge.rst`'s form of `enabled` and proc(5)'s `AnonHugePages`.
    #[test]
    fn a_machine_whose_kernel_asks_and_whose_processes_hold_no_huge_page_passes() {
        // Decision 0443: `madvise` bracketed, every process at 0 -- its
        // defrag's own `[madvise]` beside it is no setting of the pages'.
        in_no_huge_page(&every("always [madvise] never", 0));
    }

    /// Verifies: REQ-MODULE-257. Technique: partition -- a process with
    /// memory in a huge page. Oracle: specification, as above.
    #[test]
    #[should_panic(expected = "812 pipewire: 8.8\u{a0}MiB")]
    fn a_process_holding_a_huge_page_is_said_by_name_and_fails() {
        in_no_huge_page(&every("always [madvise] never", 4096));
    }

    /// Verifies: REQ-MODULE-257. Technique: partition -- the kernel's
    /// default mode in force. Oracle: specification, as above.
    #[test]
    #[should_panic(
        expected = "backs memory nobody asked for with huge pages: [always] madvise never"
    )]
    fn a_kernel_set_to_back_any_memory_with_huge_pages_fails_whatever_its_processes_hold() {
        in_no_huge_page(&every("[always] madvise never", 0));
    }

    /// Verifies: REQ-MODULE-257. Technique: error guessing -- a readout
    /// without the setting's line. Oracle: specification, as above.
    #[test]
    #[should_panic(expected = "the kernel's setting of huge pages unread")]
    fn a_readout_without_the_kernel_s_setting_fails() {
        in_no_huge_page(
            "every 1 0 /init.scope Pss:12 Pss_Anon:12 Pss_File:0 Pss_Shmem:0 AnonHugePages:0 systemd\n",
        );
    }

    #[test]
    #[should_panic(expected = "is no compositor")]
    fn a_session_whose_main_process_is_no_compositor_is_refused() {
        let readout = String::from("compositor 20\n")
            + &said(
                20,
                "bash",
                1000,
                "/user.slice/user-1000.slice/session-c1.scope",
                Some(1),
            );
        let _ = the_person_s(&readout);
    }

    #[test]
    fn the_table_names_the_compositor_s_login_session_with_every_app_and_the_session() {
        assert!(
            budgets().iter().any(|row| row.what == COMPOSITOR_SESSION),
            "the compositor's row"
        );
    }
}
