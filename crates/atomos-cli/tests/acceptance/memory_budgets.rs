// SPDX-License-Identifier: Apache-2.0

//! What the atomos Desktop holds in memory, held to its budgets (rulebook
//! R22.7 and R22.9, roadmap M22.32): each app's proportional set size once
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
//! `/sys/class/drm` -- vgem's, which renders nothing, aside -- the compositor
//! and every app must have had work run on the GPU's engines, as the DRM
//! descriptors they hold count it in `/proc/<pid>/fdinfo` (a descriptor of
//! the GPU alone is not enough: the laptop's compositor held the card and
//! drew in software, 2026-12-22). The test's own machine has no GPU -- its
//! screen is QEMU's VGA, bochs-drm, with no render node -- so there it says
//! that each draws in software, and through what; the check bites only
//! where a test boots on a GPU.

use std::fmt::Write as _;
use std::path::Path;

use atomos_config::schema::desktop::{APPS, App};
use atomos_testkit::timeout::Timeout;

use super::desktop_memory::{Process, compositor, meminfo, processes};

/// The budgets, one row each.
const BUDGETS: &str = include_str!("../fixtures/desktop/memory-budgets.tsv");

/// The row of the memory the machine holds with the session idle and no
/// app.
pub(crate) const SESSION: &str = "session-idle";

/// The row of the proportional set size of the person's own processes with
/// the session idle and no app: the compositor, the sound server, the
/// buses.
pub(crate) const SESSION_PROCESSES: &str = "session-processes";

/// A render node's driver that renders nothing: the kernel's virtual GEM
/// provider, which a render node of its own does not make a GPU.
const NO_GPU_DRIVER: &str = "vgem";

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
    /// An app's program, [`SESSION`] or [`SESSION_PROCESSES`].
    pub(crate) what: String,
    /// The most it may hold, in MiB.
    pub(crate) mebibytes: u32,
}

/// The budgets, read and checked: every row has its budget, the median it
/// rests on below it, a measurement of `docs/measurements/` that exists,
/// and a reason; every app of the kit, the session and its processes have
/// one row, and nothing else has any.
pub(crate) fn budgets() -> Vec<Budget> {
    let measurements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/measurements");
    let mut rows = Vec::new();
    let mut header = false;
    for line in BUDGETS.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if !header {
            assert_eq!(
                fields,
                [
                    "what",
                    "budget_mib",
                    "measured_mib",
                    "measurement",
                    "reason"
                ],
                "the budgets' header"
            );
            header = true;
            continue;
        }
        let [what, budget, measured, measurement, reason] = fields[..] else {
            panic!("a budget's row has five columns, separated by tabs: {line:?}");
        };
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
        assert!(!reason.trim().is_empty(), "{what}'s budget gives no reason");
        rows.push(Budget {
            what: what.to_owned(),
            mebibytes,
        });
    }
    let mut named: Vec<&str> = rows.iter().map(|row| row.what.as_str()).collect();
    named.sort_unstable();
    let mut expected: Vec<&str> = APPS.iter().map(|app| app.program).collect();
    expected.extend([SESSION, SESSION_PROCESSES]);
    expected.sort_unstable();
    assert_eq!(
        named, expected,
        "the budgets name every app of the kit and the session, each once, and nothing else"
    );
    rows
}

/// `kib` in MiB, to a tenth.
fn mib(kib: u64) -> String {
    format!("{}.{}", kib / 1024, kib % 1024 * 10 / 1024)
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
        .filter(|node| node.split_whitespace().nth(1) != Some(NO_GPU_DRIVER))
        .map(str::to_owned)
        .collect()
}

/// Whether a GPU's engines ran work for `process`.
fn drew_on_a_gpu(process: &Process) -> bool {
    process.devices.iter().any(|(_, work)| *work > 0)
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
        .map(|(driver, work)| format!("{driver} ({work} of work)"))
        .collect();
    if drew_on_a_gpu(process) {
        return Ok(format!("on the GPU: {}", held.join(", ")));
    }
    let rasterisers = rasteriser_threads(process);
    let software = if rasterisers > 0 {
        format!("in software, Mesa's llvmpipe with {rasterisers} thread(s)")
    } else if held.is_empty() {
        "in software, holding no DRM device".to_owned()
    } else {
        format!(
            "in software on a DRM device whose engines ran nothing for it: {}",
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
            "{what} holds {} MiB, past its budget of {} MiB \
             (tests/fixtures/desktop/memory-budgets.tsv): what it holds is said above",
            mib(kib),
            budget / 1024
        ))
    }
}

/// A breaker's ballast: `mebibytes` MiB of a shell's string, resident, in a
/// service of the person's own service manager, until the test stops it.
/// The shell says its process in a file once the string is whole, which
/// the script waits for within [`Timeout::Start`]; a command after its
/// `sleep` keeps bash from replacing itself with `sleep`, which would free
/// the string; systemd expands no variable of the command (`$$` would be
/// its own escape of a `$`). The line `ballast PID` says which process
/// holds it, and `ballast-holds` what it holds.
fn ballast(mebibytes: u64) -> String {
    let tenths = Timeout::Start.duration().as_secs() * 10;
    format!(
        r#"marker="$XDG_RUNTIME_DIR/atomos-test-ballast"
rm -f "$marker"
systemd-run --user --quiet --collect --expand-environment=no --unit=atomos-test-ballast bash -c 'x=$(head -c {bytes} /dev/zero | tr "\0" a); echo $$ > "$XDG_RUNTIME_DIR/atomos-test-ballast.new"; mv "$XDG_RUNTIME_DIR/atomos-test-ballast.new" "$XDG_RUNTIME_DIR/atomos-test-ballast"; sleep infinity; :'
for i in $(seq 1 {tenths}); do [ -s "$marker" ] && break; sleep 0.1; done
pid=$(cat "$marker")
echo "ballast $pid"
grep -E '^(Rss|Pss):' /proc/$pid/smaps_rollup | sed "s/^/ballast-holds /"
"#,
        bytes = mebibytes * 1024 * 1024
    )
}

/// The ballast's process, as [`ballast`]'s script says it.
fn ballast_said(said: &str) -> String {
    said.lines()
        .find_map(|line| line.strip_prefix("ballast "))
        .filter(|pid| !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) && *pid != "0")
        .unwrap_or_else(|| panic!("the ballast did not start:\n{said}"))
        .to_owned()
}

/// Stops the ballast, `pid`, and its service.
fn ballast_stopped(pid: &str, ask: &dyn Fn(&str, &str) -> String) {
    ask(
        &format!(
            "kill {pid}; systemctl --user stop atomos-test-ballast 2>/dev/null; \
             rm -f \"$XDG_RUNTIME_DIR/atomos-test-ballast\"; true"
        ),
        "the ballast could not be stopped",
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

/// The proportional set size of `all`, every one of which must have been
/// read whole -- a process that ended or could not be read is never taken
/// for one that holds nothing.
fn summed(all: &[&Process], said: &str) -> u64 {
    all.iter()
        .map(|process| {
            assert!(
                !process.name.is_empty(),
                "process {} ended while it was read:\n{said}",
                process.pid
            );
            process.pss.unwrap_or_else(|| {
                panic!(
                    "the proportional set size of {} ({}) was not read:\n{said}",
                    process.pid, process.name
                )
            })
        })
        .sum()
}

/// `app`, started alone by its `unit` and idle once it has drawn: the
/// proportional set size of every process of the unit, held to the app's
/// budget, and what it draws with. Says each process's memory, threads,
/// DRM devices and largest mappings.
///
/// With `broken`, the breakers too: ballast past the app's margin, moved
/// into the unit's control group, makes the app past its budget; and on a
/// machine with no GPU, the app's own process, judged as if the machine had
/// one, draws as it may not. `ask` runs a script as the person, `read`
/// reads the machine's memory, saying when.
pub(crate) fn an_app_s_memory(
    budgets: &[Budget],
    (app, unit): (&App, &str),
    broken: bool,
    ask: &dyn Fn(&str, &str) -> String,
    read: &dyn Fn(&str) -> String,
) {
    let said = read(&format!("{} idle and alone", app.program));
    let gpus = gpus(&said);
    let all = of_unit(&said, unit);
    let all: Vec<&Process> = all.iter().collect();
    let pss = summed(&all, &said);
    let mains: Vec<&Process> = all
        .iter()
        .copied()
        .filter(|process| app.program.starts_with(&process.name))
        .collect();
    let [main] = mains[..] else {
        panic!(
            "{unit} runs {} process(es) of {}:\n{said}",
            mains.len(),
            app.program
        );
    };
    let drawn = drawn_as_it_may(main, &gpus, app.program).unwrap_or_else(|why| panic!("{why}"));
    let budget = budget_of(budgets, app.program);
    println!(
        "{}: {} KiB ({} MiB) proportional set size in {} process(es), budget {} MiB; it \
         draws {drawn}",
        app.program,
        pss,
        mib(pss),
        all.len(),
        budget / 1024
    );
    within(app.program, pss, budget).unwrap_or_else(|why| panic!("{why}"));
    if !broken {
        return;
    }
    if gpus.is_empty() {
        let refused = drawn_as_it_may(main, &["renderD128 i915".to_owned()], app.program)
            .err()
            .unwrap_or_else(|| {
                panic!(
                    "{} drawing in software was taken for the GPU's",
                    app.program
                )
            });
        println!("broken: judged as if the machine had a GPU, {refused}");
    }
    let ballast_mib = past(budget, pss);
    let laid = ask(
        &format!(
            "set -e\n{}group=$(systemctl --user show -p ControlGroup --value {unit})\n\
             echo $pid > /sys/fs/cgroup$group/cgroup.procs\n\
             grep -qx $pid /sys/fs/cgroup$group/cgroup.procs",
            ballast(ballast_mib)
        ),
        &format!("the ballast could not be laid into {unit}"),
    );
    println!("{laid}");
    let pid = ballast_said(&laid);
    let moved = read(&format!(
        "{} with {ballast_mib} MiB of ballast",
        app.program
    ));
    ballast_stopped(&pid, ask);
    let all = of_unit(&moved, unit);
    assert!(
        all.iter().any(|process| process.pid == pid),
        "the ballast, {pid}, is not in {unit}:\n{moved}"
    );
    let heavier = summed(&all.iter().collect::<Vec<_>>(), &moved);
    let refused = within(app.program, heavier, budget)
        .err()
        .unwrap_or_else(|| {
            panic!(
                "{} with {ballast_mib} MiB of ballast in its unit was within its budget:\n{moved}",
                app.program
            )
        });
    println!("broken: with {ballast_mib} MiB of ballast in its unit, {refused}");
}

/// The memory the machine holds -- `MemTotal` less `MemAvailable`, less the
/// free pages on the processors' own lists, which `MemAvailable` counts as
/// in use though they are free -- the proportional set size of the
/// person's processes, and the kernel's own account of the machine's
/// memory, a line each. The processors' lists are the kernel's to fill:
/// between two runs of the same machine they held 65 and 103 MiB, and an
/// allocation takes from them first, which moves `MemAvailable` not at all
/// (measurement 0186); held without them, the figure is what the services
/// and the session hold, and grows by what they take.
fn accounted(said: &str) -> (u64, u64, String) {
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
    // The person's processes: those of the user the compositor runs as.
    let all = processes(said);
    let person = all
        .iter()
        .find(|process| process.pid == compositor(said))
        .map(|process| process.owner.clone())
        .filter(|owner| !owner.is_empty())
        .unwrap_or_else(|| panic!("the compositor's owner unread:\n{said}"));
    let own: u64 = all
        .iter()
        .filter(|process| process.owner == person)
        .filter_map(|process| process.pss)
        .sum();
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
        ("the session person's processes, proportional", own),
    ] {
        let _ = writeln!(account, "  {what}: {kib} KiB ({} MiB)", mib(kib));
    }
    (held, own, account)
}

/// The memory the machine holds once the session idles with no app,
/// `MemTotal` less `MemAvailable` less the processors' free lists, and the
/// proportional set size of the person's own processes, each held to its
/// budget. Says them by the
/// kernel's own accounting -- what processes, the page cache, shared
/// memory and the kernel's own allocators hold, zram's compressed pages,
/// dm-bufio's cache of dm-verity's hash blocks, what the kernel's
/// watermarks and the processors' free lists keep free and `MemAvailable`
/// therefore counts as in use, what is left unexplained -- and what the
/// compositor draws with. Then the breaker: ballast past the margin in the
/// person's service manager makes both past their budgets.
pub(crate) fn the_session_s_memory(
    budgets: &[Budget],
    ask: &dyn Fn(&str, &str) -> String,
    read: &dyn Fn(&str) -> String,
) {
    let said = read("the session idle with no app");
    let gpus = gpus(&said);
    let pid = compositor(&said);
    let main = processes(&said)
        .into_iter()
        .find(|process| process.pid == pid)
        .filter(|process| process.name == COMPOSITOR)
        .unwrap_or_else(|| {
            panic!("the session unit's main process, {pid}, is no compositor:\n{said}")
        });
    println!(
        "the compositor draws {}",
        drawn_as_it_may(&main, &gpus, "the compositor").unwrap_or_else(|why| panic!("{why}"))
    );
    let (held, own, account) = accounted(&said);
    let budget = budget_of(budgets, SESSION);
    let processes_budget = budget_of(budgets, SESSION_PROCESSES);
    println!(
        "{SESSION}: the machine's memory, accounted:\n{account}  budgets: {} MiB held, {} MiB \
         for the person's processes",
        budget / 1024,
        processes_budget / 1024
    );
    within("the idle session's machine", held, budget).unwrap_or_else(|why| panic!("{why}"));
    within("the idle session's processes", own, processes_budget)
        .unwrap_or_else(|why| panic!("{why}"));
    let ballast_mib = past(budget, held).max(past(processes_budget, own));
    let laid = ask(
        &ballast(ballast_mib),
        "the ballast could not be laid into the session",
    );
    println!("{laid}");
    let pid = ballast_said(&laid);
    let loaded = read(&format!(
        "the session idle with {ballast_mib} MiB of ballast"
    ));
    ballast_stopped(&pid, ask);
    let (heavier, heavier_own, account) = accounted(&loaded);
    for (what, kib, budget) in [
        ("the idle session's machine", heavier, budget),
        (
            "the idle session's processes",
            heavier_own,
            processes_budget,
        ),
    ] {
        let refused = within(what, kib, budget).err().unwrap_or_else(|| {
            panic!("{what} with {ballast_mib} MiB of ballast were within the budget:\n{account}")
        });
        println!("broken: with {ballast_mib} MiB of ballast, {refused}");
    }
}
