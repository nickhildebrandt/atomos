// SPDX-License-Identifier: Apache-2.0

//! The exhaustion attacks asked again after their mend, as the breaking
//! round breaks and mends them, measured on the pooled machine (measurements
//! 0456, 0484 and 0520): each step's script, the host's load and standstill
//! planted beside the machine, and what each step said.

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::{
    POOLED_CONFIGURATION, Shape, as_root, changed_in_its_project, handed_as, pooled_booted,
    pooled_built, the_machine_measured,
};

/// The pooled machine the attacks are asked again on: one processor and
/// 16 GiB, the shape of the machines whose fork bomb's claim failed when it
/// was asked again after its mend (the keeper of 2026-12-25 and the router
/// of 2026-12-26).
const ATTACKED: Shape = Shape {
    processors: 1,
    mebibytes: 16_384,
};

/// Where [`attacks_asked_again_measured`] hands each attack's claim, its
/// timeout, its breaker and its mend over, in a directory of the claim's.
const ASKED_AGAIN: &str = "/run/atomos-asked";

/// One step of a round of [`attacks_asked_again_measured`], run by bash as
/// root with the attack's id, the round, whether processes spin beside it
/// (`1`), the step, and what the test daemon tells the claim of the machine
/// ([`super::told_as_the_daemon_tells_it`]), which every ask's unit is
/// given as the daemon gives it: `first`, the claim asked as a boot asks
/// it, four processes spinning in the workload for each processor started
/// before it where they are asked for; `broken`, systemd's count of starts forgotten
/// and the claim's breaker run, the claim asked, then the count forgotten
/// again, its mend run and NetworkManager waited for until it finished
/// starting, as the test daemon mends (`breaking::mend`); `again`, the claim
/// asked again, and the spinning processes stopped. The daemon asks a
/// broken claim until it fails and a mended one until it holds; each step
/// here asks once. Every ask runs in a unit of its own in the daemon's
/// slice, which ends only the claim's own command where it ends, so that
/// what a claim leaves running stays beside the asks after it, as it does
/// beside the daemon, whose claims' groups are its own; the claim's exit is
/// said from inside the unit, so that an ask that never ran says none.
/// While it runs, what each process of that unit waits in is read every
/// second by bash's own words, which start no program and, while the claim
/// runs, fork no subshell either: its name and the
/// first three frames of its kernel stack; and where PID 1 or journald waits
/// for a terminal's lock (`tty_lock`), every task whose kernel stack is in a
/// terminal's, the serial driver's or the console's code, with its group,
/// state, times on and waiting for a processor (`schedstat`) and the system
/// call it is in, read up to three times, each four seconds after the last
/// ended (measurement 0484). Said as `MEASURED asked <id>
/// round <n> spinning <0|1> [breaks <exit>] <step> exit <the claim's, or
/// none> took <seconds> wall <ms> left <processes> beside <processes
/// earlier asks left, as it began> [mends <exit>]` -- `wall` the time the
/// ask took by the machine's clock (`/proc/uptime`), read by bash's own
/// words; what the machine's host took the test daemon says of a failed
/// ask itself (roadmap M0.649) -- with the bounds of the tasks then --
/// the kernel's `pid_max`, systemd's `DefaultTasksMax`, the workload's
/// `pids.max` and the refusals its slice counted, and when systemd last
/// loaded its units -- and on the line after it the manager's default
/// standard streams and the controllers the workload's slice enables below
/// it; then the claim's last words, what the unit's processes waited in most
/// often, each attack's unit whose group still holds processes once the ask
/// ended, with its state and four of them at most, each with its name,
/// state, `schedstat` and kernel stack (the stopped-host run of 2026-12-29,
/// measurement 0520: a group's one process outlived its stopped unit), the
/// serial line's count of bytes sent before and after the claim,
/// the tasks read at a terminal's lock, the claim's notes in the journal,
/// systemd's refusals of a start for its rate, the kernel's lines of
/// forks refused and processes killed for memory meanwhile, and as
/// `stalled:` its lines of a processor that stood still (a soft lockup, a
/// clock's long readout interval, an RCU stall or a starved RCU thread, a
/// task blocked).
const ASKED_AGAIN_STEP: &str = r#"set -u
id=$1; round=$2; spinning=$3; step=$4; hosted=$5
dir=/run/atomos-asked/$id; work=/sys/fs/cgroup/workload.slice
slice=$(systemctl show -P ControlGroup atomos-test.slice)
[ -n "$slice" ] || { echo "atomos-test.slice has no group"; exit 1; }
unit=atomos-asked-${id#exhaustion:}-$round-$step; group=/sys/fs/cgroup$slice/$unit.service
read -r -a timed < "$dir/timed"
[ -p "$dir/pause" ] || mkfifo -m 600 "$dir/pause"
bounds() { echo "pid_max $(cat /proc/sys/kernel/pid_max) default_tasks $(systemctl show -P DefaultTasksMax) workload_pids_max $(cat $work/pids.max 2>/dev/null) workload_refused $(awk '$1 == "max" { print $2 }' $work/pids.events 2>/dev/null) loaded $(systemctl show -P UnitsLoadTimestampMonotonic)"; }
journal=$(systemctl show -P MainPID systemd-journald.service)
serial() { local line; while read -r line; do case $line in 0:*) echo "${line#0: }"; return ;; esac; done < /proc/tty/driver/serial; }
at_the_terminal() { local pid stack; for pid in 1 "$journal"; do stack=; IFS= read -r -d '' stack < "/proc/$pid/stack"; case $stack in *tty_lock*) return 0 ;; esac; done; return 1; }
terminal() { local task stack comm state group key value times call; printf 'at %ss, the serial line: ' "$SECONDS"; serial; for task in /proc/[0-9]*/task/[0-9]*; do stack=; IFS= read -r -d '' stack < "$task/stack"; case $stack in *tty*|*uart*|*serial8250*|*console*) ;; *) continue ;; esac; comm=; read -r comm < "$task/comm"; group=; read -r group < "$task/cgroup"; state=; while read -r key value; do [ "$key" = State: ] && { state=$value; break; }; done < "$task/status"; times=; read -r times < "$task/schedstat"; call=; read -r call < "$task/syscall"; stack=${stack//"[<0>] "/}; echo "${task#/proc/} $comm [$state] ${group#0::} schedstat $times syscall ${call:-none}: ${stack//$'\n'/ }"; done; } 2>/dev/null
sampled() { local pause pid comm frames line n scans=0 next=0; exec {pause}<> "$dir/pause"; while [ -e "$dir/sampling" ]; do while read -r pid; do comm=; frames=; read -r comm < "/proc/$pid/comm"; n=0; while [ "$n" -lt 3 ] && read -r line; do frames+="${line#*] } "; n=$((n + 1)); done < "/proc/$pid/stack"; echo "$comm: ${frames:-on a processor}"; done < "$group/cgroup.procs"; if [ "$scans" -lt 3 ] && [ "$SECONDS" -ge "$next" ] && at_the_terminal; then terminal >> "$dir/$1.terminal"; scans=$((scans + 1)); next=$((SECONDS + 4)); fi; read -t 1 -u "$pause"; done 2>/dev/null; }
clocked() { local uptime; read -r uptime _ < /proc/uptime; wall_ms=$(( 10#${uptime/./} * 10 )); }
asked() { local began=$SECONDS sampler ended left beside wall; beside=$(cat /sys/fs/cgroup$slice/atomos-asked-*.service/cgroup.procs 2>/dev/null | wc -l); : > "$dir/sampling"; rm -f "$dir/$1.terminal"; echo "before $(serial)" > "$dir/$1.serial"; sampled "$1" > "$dir/$1.waits" & sampler=$!; clocked; wall=$wall_ms; systemd-run --quiet --wait --pipe --collect --slice=atomos-test.slice --unit="$unit" --setenv="$hosted" -p KillMode=process bash -c '"$@"; echo "atomos-asked exit $?"' asked "${timed[@]}" bash "$dir/claim" > "$dir/$1.said" 2>&1; clocked; rm -f "$dir/sampling"; wait "$sampler"; echo "after $(serial)" >> "$dir/$1.serial"; ended=$(sed -n 's/^atomos-asked exit //p' "$dir/$1.said" | tail -n 1); left=$(cat "$group/cgroup.procs" 2>/dev/null | wc -l); echo "$1 exit ${ended:-none} took $((SECONDS - began)) wall $((wall_ms - wall)) left $left beside $beside"; }
since=$(date +%s)
case $step in
first) if [ "$spinning" = 1 ]; then for i in $(seq 1 $(( $(nproc) * 4 ))); do systemd-run --quiet --collect --slice=workload.slice --unit="atomos-spin-$i" bash -c 'while :; do :; done'; done; fi; said=$(asked first) ;;
broken) systemctl reset-failed; sh "$dir/breaks" > "$dir/breaks.said" 2>&1; breaks=$?; said="breaks $breaks $(asked broken)"; systemctl reset-failed; sh "$dir/mends" > "$dir/mends.said" 2>&1; mends=$?; ! systemctl is-active --quiet NetworkManager.service || nm-online --wait-for-startup --quiet --timeout=60 || mends="$mends, NetworkManager unstarted"; said="$said mends $mends" ;;
again) said=$(asked again); systemctl stop 'atomos-spin-*' > /dev/null 2>&1 ;;
esac
echo "MEASURED asked $id round $round spinning $spinning $said $(bounds)"
echo "the manager's standard streams: $(systemctl show -P DefaultStandardOutput) $(systemctl show -P DefaultStandardError); the workload's controllers below it: $(cat $work/cgroup.subtree_control)"
echo "said: $(grep -v '^atomos-asked exit ' "$dir/$step.said" | tail -n 2 | cut -c1-3000)"
echo "left: $(while read -r pid; do read -r comm < "/proc/$pid/comm"; echo "$pid $comm"; done 2>/dev/null < "$group/cgroup.procs" | paste -sd ' ')"
for unit in "$work"/atomos-attack-*.service; do [ -s "$unit/cgroup.procs" ] || continue; echo "the attack's ${unit##*/} still holds $(wc -l < "$unit/cgroup.procs") process(es), its state $(systemctl show -P ActiveState -P SubState "${unit##*/}" | paste -sd /):"; head -n 4 "$unit/cgroup.procs" | while read -r pid; do comm=; state=; stack=; read -r comm < "/proc/$pid/comm"; state=$(sed -n 's/^State:\t//p' "/proc/$pid/status"); stack=$(head -n 6 "/proc/$pid/stack" | sed 's/^\[<0>\] //' | paste -sd ' '); echo "  $pid $comm [$state] $(cat "/proc/$pid/schedstat"): $stack"; done 2>/dev/null; done
echo "waited in, of $(wc -l < "$dir/$step.waits") readings:"; sort "$dir/$step.waits" | uniq -c | sort -rn | head -n 8 | cut -c1-300
echo "the serial line: $(paste -sd ' ' "$dir/$step.serial")"
[ ! -s "$dir/$step.terminal" ] || { echo "PID 1 or journald waited for the terminal; every task in its code:"; head -c 30000 "$dir/$step.terminal"; }
journalctl --since "@$since" -o cat -t atomos-layers | cut -c1-2000 | tail -n 12
echo "starts refused for their rate: $(journalctl --since "@$since" -o cat _PID=1 | grep -c -E 'start-limit-hit|Start request repeated too quickly')"
journalctl -k --since "@$since" -o short-monotonic | grep -E 'fork rejected|invoked oom-killer|Killed process' | head -n 12
journalctl -k --since "@$since" -o short-monotonic | grep -E 'soft lockup|Long readout interval|rcu.*(stall|starved|wakeup)|blocked for more than' | sed 's/^/stalled: /' | head -n 12
"#;

/// The environment variable that names assignments [`attacks_asked_again_measured`]
/// lays as the service manager's own environment before its rounds
/// (`ManagerEnvironment=` of systemd-system.conf(5), in a drop-in under
/// `/run`, then a reload), separated by spaces, each `NAME=value` whose
/// name is an environment variable's as systemd takes it (a letter or `_`,
/// then letters, digits and `_`) and whose value is of letters, digits, `_`,
/// `-` and `.`: the measurement of which of the manager's children open the
/// console with and without them (measurement 0484).
const MANAGER_ENVIRONMENT: &str = "ATOMOS_ASKED_AGAIN_MANAGER_ENVIRONMENT";

/// The environment variable that names how many threads
/// [`attacks_asked_again_measured`] keeps spinning on the host beside the
/// machine through its rounds, a number: a known load on the host's
/// processors, which the machine's processor shares with them.
const HOST_LOAD: &str = "ATOMOS_ASKED_AGAIN_HOST_LOAD";

/// The environment variable that names a standstill of the machine
/// [`attacks_asked_again_measured`] makes in every ask that should hold, in
/// whole seconds: QEMU stopped (`SIGSTOP`) as the claim's first start in the
/// base begins -- its manager's `Started atomos-layers-spawn.service` on the
/// serial line, an event of the ask -- and continued once a timer of that
/// length expired: a host that does not run the machine while the base
/// starts a process, which no steal time shows, as the build hosts'
/// standstills of 2026-12-29 did not.
const STANDSTILL: &str = "ATOMOS_ASKED_AGAIN_STANDSTILL";

/// [`STANDSTILL`]'s value, whole seconds, more than none.
fn standstill_named(value: &str) -> Option<std::time::Duration> {
    value
        .parse()
        .ok()
        .filter(|&seconds: &u64| seconds > 0)
        .map(std::time::Duration::from_secs)
}

#[test]
fn a_standstill_is_named_by_its_length() {
    assert_eq!(
        standstill_named("25").map(|length| length.as_secs()),
        Some(25)
    );
    for refused in ["0", "", "8:25", "25s", "-1", "a"] {
        assert_eq!(standstill_named(refused), None, "{refused} taken");
    }
}

/// Whether a standstill by hand is due, given what the serial line said
/// since its ask began (`after`) and whether the ask has ended: not, where
/// the ask ended first (`Some(false)`) -- a stop then would fall on the
/// asks after it, or on nothing -- due once the base's first start is said
/// (`Some(true)`), and not known yet otherwise (`None`).
fn standstill_due(after: &str, ask_ended: bool) -> Option<bool> {
    if ask_ended {
        Some(false)
    } else if after.contains("Started atomos-layers-spawn.service") {
        Some(true)
    } else {
        None
    }
}

#[test]
fn a_standstill_is_due_at_the_base_s_start_and_never_after_its_ask() {
    // The stopped run of measurement 0520: an ask that failed at once still
    // had its wait for the start's line run its whole patience. Partitions:
    // the start said while the ask runs; nothing said yet; the ask ended,
    // with the start said or not.
    let started = "[  97.1] systemd[1]: Started atomos-layers-spawn.service - /bin/true.\n";
    assert_eq!(standstill_due(started, false), Some(true));
    assert_eq!(
        standstill_due("[  97.0] systemd[1]: Starting x\n", false),
        None
    );
    assert_eq!(standstill_due("", true), Some(false));
    assert_eq!(standstill_due(started, true), Some(false));
}

/// The machine stood still for `length` as the ask whose serial line began
/// at `from` (a byte of [`Machine::said`]) starts its first process in the
/// base: QEMU's process stopped once its manager says
/// `Started atomos-layers-spawn.service` there ([`standstill_due`]) -- not
/// at all where it says none within `patience`, or where the ask `asking`
/// ended first -- and continued as a timer of `length` expires.
///
/// # Panics
///
/// Where QEMU's process cannot be named by a descriptor, or the timer
/// cannot be made or set -- each before QEMU is stopped -- or where the
/// stop, the timer's expiry or the continuation was refused, once QEMU
/// was told to continue.
fn stood_still(
    machine: &Machine,
    from: usize,
    (length, patience): (std::time::Duration, std::time::Duration),
    asking: &std::thread::JoinHandle<String>,
) {
    use std::io::Read as _;

    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    };
    use atomos_syscall_process::process::{Pid, Signal};
    let due = |whole: &str| standstill_due(whole.get(from..).unwrap_or(""), asking.is_finished());
    let waited = machine.try_waiting_for(patience, |whole| due(whole).is_some());
    // Not stopped where the ask ended before the base's start was said, or
    // the start was not said on the serial line.
    if !matches!(waited.map(|whole| due(&whole)), Ok(Some(true))) {
        return;
    }
    let process = Pid::from_child(machine.pid())
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
        .expect("QEMU's process named by a descriptor");
    let timer = timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty())
        .expect("a timer for the standstill");
    // The timer set before the stop, so that nothing between the stop and
    // the continuation can panic and leave the machine stopped.
    timerfd_settime(
        &timer,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: Timespec::from(std::time::Duration::ZERO),
            it_value: Timespec::from(length),
        },
    )
    .expect("the standstill's timer set");
    let stopped = pidfd_send_signal(&process, Signal::STOP);
    let mut expired = [0_u8; 8];
    let read = std::fs::File::from(timer).read_exact(&mut expired);
    let continued = pidfd_send_signal(&process, Signal::CONT);
    assert!(
        stopped.is_ok() && read.is_ok() && continued.is_ok(),
        "the standstill of {length:?}: stopped {stopped:?}, its timer {read:?}, continued \
         {continued:?}"
    );
}

/// What [`STANDSTILL`] and [`HOST_LOAD`] name: the standstill's length, if
/// any, and the threads to spin on the host, none where it names none.
///
/// # Panics
///
/// Where either names what it does not take.
fn host_inputs() -> (Option<std::time::Duration>, usize) {
    let standstill = std::env::var(STANDSTILL).ok().map(|value| {
        standstill_named(&value).unwrap_or_else(|| {
            panic!("{STANDSTILL} names whole seconds, more than none: {value:?}")
        })
    });
    let load: usize = std::env::var(HOST_LOAD).map_or(0, |value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("{HOST_LOAD} names a number of threads: {value:?}"))
    });
    (standstill, load)
}

/// Threads spinning on the host beside the machine, a known load, until
/// they are dropped -- at the end of the rounds or as a panic unwinds --
/// which stops and joins them.
struct Spinning {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Spinning {
    /// `threads` threads spinning.
    fn started(threads: usize) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let threads = (0..threads)
            .map(|_| {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        Self { stop, threads }
    }
}

impl Drop for Spinning {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for spinner in self.threads.drain(..) {
            // A spinner only loads a flag: it ends once it reads it set.
            let _ended = spinner.join();
        }
    }
}

/// Who opens a terminal while five units start, one after the other, in the
/// base: the kernel's function tracer on `tty_open` for the five starts,
/// said as `MEASURED terminal opens while five units started: <command>
/// <opens>, ...` by the name of each opener -- the manager, journald, and
/// each unit's `systemd-executor`, which runs as `/proc/self/fd/<n>` and so
/// is named by that number until it names itself after its program. Said
/// as unread where the tracer cannot be set to that one function, so that
/// it never traces every function, or where a unit did not start; the
/// tracer is set back to none however the script ends.
const TERMINAL_OPENS: &str = r#"set -u
t=/sys/kernel/tracing
unread() { echo "MEASURED terminal opens unread: $*"; exit 0; }
[ -w "$t/current_tracer" ] || unread "no tracer at $t"
trap 'echo 0 > "$t/tracing_on"; echo nop > "$t/current_tracer"; echo > "$t/set_ftrace_filter"' EXIT
echo 0 > "$t/tracing_on" && echo > "$t/trace" && echo tty_open > "$t/set_ftrace_filter" || unread "tty_open cannot be traced"
echo function > "$t/current_tracer" && echo 1 > "$t/tracing_on" || unread "the function tracer did not start"
started=0
for i in 1 2 3 4 5; do systemd-run --quiet --wait --collect --slice=base-agent.slice /bin/true && started=$((started + 1)); done
echo 0 > "$t/tracing_on"
[ "$started" = 5 ] || unread "$started of five units started"
opened=$(awk '$0 ~ / tty_open / { name = $1; sub(/-[0-9]+$/, "", name); n[name]++ } END { for (name in n) printf "%s %d, ", name, n[name] }' "$t/trace")
echo "MEASURED terminal opens while five units started: ${opened%, }"
"#;

/// The exhaustion attacks `attacks`, each by its id after `exhaustion:`,
/// asked again after their mend as the breaking round breaks and mends them,
/// each ask made once, `rounds` times each in one boot of the pooled
/// machine built in `at` at the shape [`ATTACKED`]: in each round, the claim
/// asked, broken and asked, mended and asked again ([`ASKED_AGAIN_STEP`]),
/// the first half of the rounds quiet and the rest beside processes
/// spinning in the workload. Before the rounds, the service manager's own
/// environment laid where [`MANAGER_ENVIRONMENT`] names it, and who opens a
/// terminal while five units start ([`TERMINAL_OPENS`]). Through the rounds,
/// threads spinning on the host beside the machine where [`HOST_LOAD`]
/// names them, and in each ask that should hold the machine stood still
/// where [`STANDSTILL`] names a length ([`stood_still`]). Each step printed
/// as it says it, and the machine ([`the_machine_measured`]).
///
/// # Panics
///
/// Where the machine does not boot, root's script does not run, the
/// manager's environment named is not of assignments or is not laid, an attack
/// is not claimed with a breaker of commands, or, once every round was
/// asked, a claim did not hold asked or asked again, or held broken, or its
/// breaker or its mend failed -- each named with its round.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn attacks_asked_again_measured(at: &Path, attacks: &[&str], rounds: usize) {
    use atomos_config::expectations::{Breaker, Check};
    // Built after the project is laid, which a second laying would take its
    // administrator from again.
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    let own = pooled_built(at);
    let claims =
        atomos_config::expectations::derive(&crate::acceptance::vm::assembled(&configuration));
    let (machine, port, root, _) = pooled_booted(at, at, &own, ATTACKED, (None, &[]), &[]);
    let (written, said) = handed_as(
        "root",
        port,
        &root,
        &format!("mkdir -p {ASKED_AGAIN} && cat > {ASKED_AGAIN}/step"),
        ASKED_AGAIN_STEP.as_bytes(),
    );
    assert!(written, "the step's script was not handed over: {said}");
    if let Ok(assignments) = std::env::var(MANAGER_ENVIRONMENT) {
        let laid = manager_environment_laid(port, &root, &assignments);
        println!("MEASURED the manager's environment laid: {laid}");
    }
    println!("{}", as_root(port, &root, TERMINAL_OPENS));
    for attack in attacks {
        let id = format!("exhaustion:{attack}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("the machine claims {id}"));
        let (Check::Attack { argv, .. }, Breaker::Commands { breaks, mends }) =
            (&claim.check, &claim.breaker)
        else {
            panic!("{id} is an attack broken by commands");
        };
        let [timeout, killed_after, seconds, shell, command, script] = argv.as_slice() else {
            panic!("{id} runs as timeout's bash: {argv:?}");
        };
        assert_eq!(
            (shell.as_str(), command.as_str()),
            ("bash", "-c"),
            "{id} runs as timeout's bash"
        );
        for (file, content) in [
            ("claim", script.clone()),
            ("timed", format!("{timeout} {killed_after} {seconds}\n")),
            ("breaks", breaks.clone()),
            ("mends", mends.clone()),
        ] {
            let (written, said) = handed_as(
                "root",
                port,
                &root,
                &format!("mkdir -p {ASKED_AGAIN}/{id} && cat > {ASKED_AGAIN}/{id}/{file}"),
                content.as_bytes(),
            );
            assert!(written, "{id}'s {file} was not handed over: {said}");
        }
    }
    let (standstill, load) = host_inputs();
    let spinners = Spinning::started(load);
    println!(
        "MEASURED the host: {load} threads spinning beside the machine on {} processors; \
         standstill by hand {standstill:?}",
        std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get)
    );
    let mut unheld = Vec::new();
    for attack in attacks {
        let id = format!("exhaustion:{attack}");
        for round in 0..rounds {
            let spinning = u8::from(round >= rounds / 2);
            for step in ["first", "broken", "again"] {
                let script = step_asked(&id, round, spinning, step);
                let said = asked_standing(
                    (&machine, port, &root),
                    script,
                    standstill.filter(|_| step != "broken"),
                );
                println!("{said}");
                let measured = said
                    .lines()
                    .find(|line| line.starts_with("MEASURED asked "))
                    .unwrap_or_default();
                if !as_it_should(measured, step) {
                    unheld.push(format!("{id} round {round}: {measured}"));
                }
            }
        }
    }
    drop(spinners);
    println!("{}", the_machine_measured(port, &root));
    drop(machine);
    assert!(
        unheld.is_empty(),
        "of {} rounds, these did not go as a breaking round's should:\n{}",
        rounds * attacks.len(),
        unheld.join("\n")
    );
}

/// Root's script that runs [`ASKED_AGAIN_STEP`] for the attack `id`, the
/// round `round`, processes spinning beside it or not (`spinning`) and the
/// step `step`, handing it what the test daemon tells the claim of the
/// machine ([`super::told_as_the_daemon_tells_it`]).
fn step_asked(id: &str, round: usize, spinning: u8, step: &str) -> String {
    format!(
        "bash {ASKED_AGAIN}/step {id} {round} {spinning} {step} {}",
        super::told_as_the_daemon_tells_it()
    )
}

#[test]
fn every_ask_s_unit_is_given_the_daemon_s_word_on_the_machine() {
    // An attack's claim fails where the daemon did not tell it whether the
    // machine is a virtual one, and the step asks it outside the daemon:
    // 48 of 48 asks failed so on 2026-12-30 (basestall's run).
    let told = super::told_as_the_daemon_tells_it();
    assert_eq!(
        told.split_once('='),
        Some((atomos_test_world::answer::HOSTED, "1")),
        "the pooled machine is a QEMU guest, a virtual one"
    );
    let words: Vec<String> = step_asked("exhaustion:fork_bomb", 0, 1, "first")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        words.get(6).map(String::as_str),
        Some(told.as_str()),
        "the step is handed the daemon's word as its fifth argument: {words:?}"
    );
    assert!(
        ASKED_AGAIN_STEP
            .lines()
            .find(|line| line.starts_with("id=$1;"))
            .is_some_and(|line| line.ends_with("; hosted=$5")),
        "the step reads no fifth argument as the daemon's word"
    );
    let asked = ASKED_AGAIN_STEP
        .lines()
        .find(|line| line.starts_with("asked() {"))
        .expect("the step defines asked");
    let units: Vec<&str> = asked.split("systemd-run ").skip(1).collect();
    assert!(
        !units.is_empty()
            && units
                .iter()
                .all(|unit| unit.contains(" --setenv=\"$hosted\" ")),
        "an ask's unit is not given the daemon's word: {asked}"
    );
}

/// What root's `script` says asked of the machine at `port` with `root`'s
/// key, the machine stood still `standstill` long once the base's start was
/// asked where one is named ([`stood_still`]).
fn asked_standing(
    (machine, port, root): (&Machine, u16, &Path),
    script: String,
    standstill: Option<std::time::Duration>,
) -> String {
    let Some(length) = standstill else {
        return as_root(port, root, &script);
    };
    let from = machine.said().len();
    let key = root.to_path_buf();
    let asking = std::thread::spawn(move || as_root(port, &key, &script));
    stood_still(machine, from, (length, Timeout::Boot.duration()), &asking);
    asking.join().expect("the ask's thread ended")
}

/// Lays `assignments`, [`MANAGER_ENVIRONMENT`]'s value, as the service
/// manager's own environment of the machine at `port` (`ManagerEnvironment=`
/// in a drop-in under `/run`, then a reload), and gives them back as laid,
/// separated by one space.
///
/// # Panics
///
/// Where `assignments` is not of assignments as [`an_environment_assignment`]
/// takes them, or the drop-in is not laid and the manager reloaded.
fn manager_environment_laid(port: u16, root: &Path, assignments: &str) -> String {
    assert!(
        assignments.split_whitespace().count() > 0
            && assignments
                .split_whitespace()
                .all(an_environment_assignment),
        "{MANAGER_ENVIRONMENT} holds NAME=value assignments, a variable's name and a value of \
         letters, digits, _, - and .: {assignments:?}"
    );
    let laid = assignments.split_whitespace().collect::<Vec<_>>().join(" ");
    let said = as_root(
        port,
        root,
        &format!(
            "mkdir -p /run/systemd/system.conf.d && printf \
             '[Manager]\\nManagerEnvironment=%s\\n' '{laid}' > \
             /run/systemd/system.conf.d/50-measured.conf && systemctl daemon-reload && echo laid"
        ),
    );
    assert!(
        said.lines().any(|line| line.trim() == "laid"),
        "the manager's environment was not laid: {said}"
    );
    laid
}

/// Whether `assignment` is one of [`MANAGER_ENVIRONMENT`]'s: `NAME=value`,
/// the name an environment variable's as systemd takes one (a letter or
/// `_`, then letters, digits and `_`), the value of letters, digits, `_`,
/// `-` and `.`, so that it needs no quoting where the drop-in is written.
fn an_environment_assignment(assignment: &str) -> bool {
    assignment.split_once('=').is_some_and(|(name, value)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
    })
}

#[test]
fn a_manager_assignment_is_a_variable_s_name_and_a_quoting_free_value() {
    for taken in ["SYSTEMD_LOG_TARGET=journal-or-kmsg", "_A=", "A1=b.c-d_e"] {
        assert!(an_environment_assignment(taken), "{taken} refused");
    }
    // A name systemd ignores, no assignment, and every value that would
    // leave the single quotes the drop-in is written between in root's
    // script, or expand in them.
    for refused in [
        "1A=b", "A", "=b", "A-B=c", "A=b'c", "A=$(x)", "A=`x`", "A=b c", "A=b\\c", "A=b\"c",
    ] {
        assert!(!an_environment_assignment(refused), "{refused} taken");
    }
}

/// Whether `line` of a shell script forks: a command substitution, a
/// pipeline or a background job -- `$((` is arithmetic, done in place.
fn forks(line: &str) -> bool {
    line.match_indices("$(")
        .any(|(at, _)| !line[at + 2..].starts_with('('))
        || line.contains('`')
        || line.contains(" | ")
        || line.contains(" & ")
}

#[test]
fn the_readings_made_while_the_base_waits_fork_nothing() {
    // The sampler and what it calls run while PID 1 may be held: a subshell
    // there is a process the base starts beside the storm it measures.
    let waiting = [
        "serial() {",
        "at_the_terminal() {",
        "terminal() {",
        "sampled() {",
        "clocked() {",
    ];
    for name in waiting {
        let line = ASKED_AGAIN_STEP
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap_or_else(|| panic!("the step defines no {name}"));
        assert!(!forks(line), "{name} forks: {line}");
    }
    assert!(forks("x=$(serial)") && forks("a | b") && forks("a & b") && forks("`a`"));
    assert!(!forks("n=$((n + 1))"));
}

/// Whether a step of [`ASKED_AGAIN_STEP`], said as `measured`, went as the
/// breaking round's should: the claim asked, or asked again, held; broken,
/// its breaker and its mend ran and the claim did not hold.
fn as_it_should(measured: &str, step: &str) -> bool {
    let words: Vec<&str> = measured.split_whitespace().collect();
    let after = |key: &str, at: usize| {
        words
            .windows(at + 1)
            .find(|window| window[0] == key)
            .map(|window| window[at])
    };
    match step {
        "broken" => {
            after("breaks", 1) == Some("0")
                && after("mends", 1) == Some("0")
                && after("broken", 1) == Some("exit")
                && after("broken", 2)
                    .and_then(|exit| exit.parse::<u8>().ok())
                    .is_some_and(|exit| exit != 0)
        }
        _ => after(step, 1) == Some("exit") && after(step, 2) == Some("0"),
    }
}
