// SPDX-License-Identifier: Apache-2.0

//! The power service on every machine, whatever its image (decision 0202,
//! roadmap M12.50, M12.104; Q-631): `atomos-power` started at boot on the
//! socket systemd holds for it, answering anybody's call there, stopped by
//! systemd at once and with status 0, and started again by the next call on
//! the socket -- so that no caller waits and asks again -- on a desktop
//! session's machine and on a kiosk alike. A virtual machine has no
//! battery, and nobody chose a profile on it: its service says the
//! machine's own settings stand. And the empty battery's power-off (roadmap
//! M22.73), asked of systemd's own manager over the system bus from the
//! service's confinement (decision 0327). And the way into sleep and back,
//! held in memory where the machine may sleep (decision 0400). And no key
//! ends a machine's run (D-20261229-2358-3): Ctrl-Alt-Del, once or in a
//! burst, in the initramfs, at a console and in a desktop session.

use std::path::Path;

use atomos_config::expectations::{CTRL_ALT_DEL_MANAGER, reading};
use atomos_qemu::machine::Display;
use atomos_test_world::answer::{Answer, Verdict};
use atomos_testkit::qemu::{self, Machine, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, it_handed_over, tail};
use crate::acceptance::desktop;
use crate::acceptance::login::a_machine_of_its_project_started;
use crate::acceptance::pooled::{RESTARTING, as_root};
use crate::acceptance::prober;
use crate::acceptance::realtime::a_seated_desktop;
use crate::acceptance::session_scope::a_kiosk_to_log_in_to;
use crate::acceptance::vm::root_logs_in;
use crate::common::shown_property;
use crate::nothing_failed_to_start;

/// The power service's socket, as the claim and the program name it.
const SOCKET: &str = atomos_config::expectations::POWER_SOCKET;

/// A call of `GetState` on the power service's socket, by systemd's own
/// Varlink client, its answer on one line.
fn get_state() -> String {
    format!("varlinkctl --json=short call {SOCKET} de.ts13.atomos.Power.GetState '{{}}'")
}

/// What systemd 257 says of a `PrivatePIDs=` unit's program its manager
/// took over before the executor that forked it had ended: no child of its
/// own, so that a stop then waits for nothing and its exit is never
/// recorded (service.c at v257.13; mended by systemd 698ac172aa, from
/// v258).
const NOT_OUR_CHILD: &str = "which is not our child";

/// The first systemd that waits for such a program's exit (698ac172aa).
const WAITS_FOR_ITS_CHILD: u32 = 258;

/// How a run's clean exit at its stop is judged, by the systemd that runs
/// it, `major`, and whether it said it supervises the run's program as no
/// child of its own, `alien`.
#[derive(Debug, PartialEq, Eq)]
enum ExitJudged {
    /// systemd supervised the program: its exit, code and status, judged.
    Judged,
    /// systemd before 258 lost its child: the exit is not recorded, and
    /// not judged -- said, never silently (roadmap M24.78).
    NotJudged,
}

/// How the clean exit of a run is judged ([`ExitJudged`]).
///
/// # Panics
///
/// Where a systemd that waits for its child (258 and later) says it lost
/// one: the race this exception stands for is gone, so the exception is.
fn exit_judged(major: u32, alien: bool) -> ExitJudged {
    match (alien, major >= WAITS_FOR_ITS_CHILD) {
        (false, _) => ExitJudged::Judged,
        (true, false) => ExitJudged::NotJudged,
        (true, true) => panic!(
            "systemd {major} supervises atomos-power as no child of its own, though it waits \
             for its child from {WAITS_FOR_ITS_CHILD} on: the exception for systemd 257 \
             (M24.78) is to go"
        ),
    }
}

/// The major version of the systemd `systemctl --version` names, as its
/// first line says it: `systemd 257 (257.13-1~deb13u1)`.
fn systemd_major(said: &str) -> u32 {
    said.lines()
        .next()
        .and_then(|line| line.strip_prefix("systemd "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|major| major.parse().ok())
        .unwrap_or_else(|| panic!("no systemd version in: {said}"))
}

/// The power service in the agent's layer (decision 0152), asked by
/// `as_root`: under the base's floor of memory, never in the workload, as
/// systemd placed it, and the floor still holding the whole base with it.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn in_the_agent_layer_under_the_base_s_floor(as_root: &dyn Fn(&str) -> String) {
    // In the agent's layer (decision 0152): under the base's floor of
    // memory, never in the workload, as systemd placed it.
    let placed = as_root(
        "systemctl show atomos-power.service -p Slice -p ControlGroup -p MemoryCurrent \
         -p MemoryPeak; echo BaseCurrent=$(cat /sys/fs/cgroup/base.slice/memory.current); \
         echo BaseFloor=$(cat /sys/fs/cgroup/base.slice/memory.min)",
    );
    println!("READ power: its layer and its memory\n{placed}");
    assert_eq!(
        shown_property(&placed, "Slice"),
        "base-agent.slice",
        "{placed}"
    );
    assert_eq!(
        shown_property(&placed, "ControlGroup"),
        "/base.slice/base-agent.slice/atomos-power.service",
        "{placed}"
    );
    // And the floor still holds the whole base with it: what the base's
    // slice holds, the power service among it, is within the memory the
    // kernel keeps for it, so that none of it is reclaimed for the
    // workload (measured on a kiosk's virtual machine: the service at most
    // 2.7 MiB, the base 58 MiB, of a floor of 485 MiB).
    let bytes = |property: &str| -> u64 {
        shown_property(&placed, property)
            .parse()
            .unwrap_or_else(|error| panic!("{property}: {}", atomos_error::said(&error)))
    };
    assert!(
        bytes("BaseCurrent") <= bytes("BaseFloor"),
        "the base outgrows its floor: {placed}"
    );
}

/// The power service of a booted machine, asked by `as_root` -- a command
/// run by root on it -- and by `as_caller`, a command run there by a user
/// of no privilege: listening on systemd's socket and running since boot,
/// as root in a PID namespace of its own; the caller answered on the
/// socket; then the breaker of a stop of the run named by its invocation,
/// whichever start began it -- it ends the service, said, while the socket
/// keeps listening -- and the caller's next call starts it again and is
/// answered, a new run of the unit. That systemd's SIGTERM ended the run at
/// once with status 0 -- not by SIGKILL after its patience -- is judged
/// where systemd supervised its program; systemd 257 can take it over as no
/// child of its own, and then kills it at the stop and records no exit:
/// that part is said as not judged, never silently (roadmap M24.78), and
/// fails the test on a systemd that waits for its child ([`exit_judged`]).
/// Answers the first answer.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn answered_stopped_and_started_again(
    as_root: &dyn Fn(&str) -> String,
    as_caller: &dyn Fn(&str) -> String,
) -> String {
    let shown = |unit: &str| {
        as_root(&format!(
            "systemctl show {unit} -p ActiveState -p SubState -p Listen -p InvocationID \
             -p ExecMainCode -p ExecMainStatus -p NRestarts"
        ))
    };
    let socket = shown("atomos-power.socket");
    println!("READ power: the socket\n{socket}");
    // Its service holds it since boot: systemd says a socket whose service
    // is active "running", and an idle one "listening" (systemd.socket(5)).
    assert_eq!(shown_property(&socket, "SubState"), "running", "{socket}");
    assert_eq!(
        shown_property(&socket, "Listen"),
        format!("{SOCKET} (Stream)")
    );
    let service = shown("atomos-power.service");
    println!("READ power: the service as the test finds it\n{service}");
    assert_eq!(shown_property(&service, "SubState"), "running", "{service}");
    assert_eq!(shown_property(&service, "NRestarts"), "0", "{service}");
    let first = shown_property(&service, "InvocationID").to_owned();
    // The run that goes on, read by systemd's lines of it -- its own
    // `INVOCATION_ID`, which PID 1 writes and never loses -- and by the
    // program's, its unit's of its main process: never by the run's
    // invocation as journald names a line's, which a stream journald takes
    // up once the run has ended does not carry (decision 0256 §1,
    // measurement 0523). Synced first: every line written before is there
    // (journalctl(1), --sync).
    let begun = as_root(&format!(
        "pid=$(systemctl show atomos-power.service -p MainPID --value) && journalctl --sync \
         && journalctl -b -q --no-pager -o cat _PID=1 UNIT=atomos-power.service \
         INVOCATION_ID={first} + _SYSTEMD_UNIT=atomos-power.service _PID=\"$pid\""
    ));
    println!("READ power: run {first} before the stop\n{begun}");
    let version = as_root("systemctl --version");
    let judged = exit_judged(
        systemd_major(&version),
        begun.lines().any(|line| line.contains(NOT_OUR_CHILD)),
    );
    in_the_agent_layer_under_the_base_s_floor(as_root);
    let namespace = as_root(
        "pid=$(systemctl show atomos-power.service -p MainPID --value); \
         readlink /proc/$pid/ns/pid /proc/1/ns/pid; awk '/^NSpid/' /proc/$pid/status",
    );
    println!("READ power: its PID namespace\n{namespace}");
    let lines: Vec<&str> = namespace.lines().collect();
    assert_eq!(lines.len(), 3, "{namespace}");
    assert_ne!(
        lines[0], lines[1],
        "the machine's PID namespace: {namespace}"
    );
    assert!(
        lines[2].ends_with("\t1"),
        "not the first of its own: {namespace}"
    );
    let answered = as_caller(&get_state());
    println!("READ power: the caller's call\n{answered}");
    assert!(answered.contains("\"profile\""), "{answered}");

    // Where the journal ends before the stop: the run's last lines, which
    // its program writes on its stream as it ends, are read after it by the
    // unit, systemd's lines of the stop beside them.
    let cursor = as_root(&reading::cursor());
    let cursor = cursor.lines().next().unwrap_or_default().trim();
    as_root("systemctl stop atomos-power.service");
    let stopped = shown("atomos-power.service");
    println!("READ power: run {first} stopped\n{stopped}");
    // The stop judged is the run named above, no later one.
    assert_eq!(shown_property(&stopped, "InvocationID"), first, "{stopped}");
    assert_eq!(
        shown_property(&stopped, "ActiveState"),
        "inactive",
        "{stopped}"
    );
    let journal = as_root(&format!(
        "journalctl --sync && journalctl -b -q --no-pager -o cat -u atomos-power.service \
         --after-cursor='{cursor}'"
    ));
    println!("READ power: run {first}'s journal\n{journal}");
    match judged {
        ExitJudged::Judged => {
            // Exited of itself (CLD_EXITED, 1) with 0: SIGTERM read and
            // handled.
            assert_eq!(shown_property(&stopped, "ExecMainCode"), "1", "{stopped}");
            assert_eq!(shown_property(&stopped, "ExecMainStatus"), "0", "{stopped}");
            assert!(
                journal
                    .lines()
                    .any(|line| line == "atomos-power: stopping, as SIGTERM asked"),
                "{journal}"
            );
            assert!(
                !journal
                    .lines()
                    .any(|line| line.contains("with signal SIGKILL")),
                "run {first} was killed, not stopped:\n{journal}"
            );
        }
        ExitJudged::NotJudged => println!(
            "NOT JUDGED power: run {first}'s clean exit at its stop -- systemd before \
             {WAITS_FOR_ITS_CHILD} loses its child (M24.78)"
        ),
    }
    let socket = shown("atomos-power.socket");
    assert_eq!(shown_property(&socket, "SubState"), "listening", "{socket}");

    let again = as_caller(&get_state());
    println!("READ power: the caller's call after the stop\n{again}");
    assert!(again.contains("\"profile\""), "{again}");
    let started = shown("atomos-power.service");
    println!("READ power: the service started by the call\n{started}");
    assert_eq!(shown_property(&started, "SubState"), "running", "{started}");
    assert_ne!(shown_property(&started, "InvocationID"), first, "{started}");
    answered
}

#[test]
fn a_desktop_session_s_power_service_answers_on_systemd_s_socket_and_is_started_by_it() {
    // Decision 0202, roadmap M12.50, D-20261223-0720-2: booted with every
    // claim held -- `power:answers` and the unit's `hardening:confined/`
    // and `hardening:running/` among them --, the service answers ada, at
    // no privilege, as `answered_stopped_and_started_again` asks: the run
    // judged is named by its invocation, whichever start began it -- the
    // attack round's `layers:lower_layers_serve` kills the workload and
    // starts the service again, so it need not be the boot's.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let seated = a_seated_desktop(&at);
    answered_stopped_and_started_again(&|script| seated.as_root(script), &|script| {
        seated.as_ada(script)
    });
    nothing_failed_to_start(&plain(&seated.machine.said()), &seated.machine);
}

#[test]
fn a_kiosk_s_power_service_answers_on_systemd_s_socket_and_says_the_machine_s_defaults() {
    // Q-631, roadmap M12.104: a kiosk, which has no desktop and no program
    // that asks the power service, runs it as every machine does. Its own
    // claim held at boot (`power:answers`, asked by the test daemon); then
    // `nobody`, a user of no privilege, answered on the socket, the stop
    // and the start by a call, as `answered_stopped_and_started_again`
    // asks. And what the hardware decides: a virtual machine without a
    // battery, on which nobody chose or holds a profile, has its own
    // settings left as they are (decision 0202, "When"): `defaults`, held
    // by nobody, no low battery and no power-off under way.
    // The kiosk on its screen, and the prober standing as its world.
    let _machines = qemu::declared(
        Machines::of(1, qemu::MEMORY, Display::Vga).and(Machines::of(
            1,
            prober::MEMORY,
            Display::None,
        )),
    );
    let at = workspace();
    let kiosk = a_kiosk_to_log_in_to(&at);
    let said = kiosk.machine.transcript();
    let claimed: Vec<Verdict> = said
        .lines()
        .filter_map(Answer::read)
        .filter(|answer| answer.id == "power:answers")
        .map(|answer| answer.verdict)
        .collect();
    assert_eq!(claimed, [Verdict::Ok], "the claim at boot");
    let answered = answered_stopped_and_started_again(&|script| kiosk.as_root(script), &|script| {
        kiosk.as_root(&format!(
            "setpriv --reuid=nobody --regid=nogroup --clear-groups {script}"
        ))
    });
    let reply: atomos_json::Value = atomos_json::from_str(answered.trim())
        .unwrap_or_else(|error| panic!("{answered}: {}", atomos_error::said(&error)));
    let state = &reply["state"];
    assert_eq!(
        (
            &state["defaults"],
            &state["holds"],
            &state["lowBattery"],
            &state["poweringOff"],
        ),
        (
            &atomos_json::json!(true),
            &atomos_json::json!([]),
            &atomos_json::json!(false),
            &atomos_json::json!(false),
        ),
        "{answered}"
    );
    nothing_failed_to_start(&plain(&kiosk.machine.said()), &kiosk.machine);
}

/// Requirement: the coordinator's ruling of 2026-12-26 on the power red --
/// the clean exit judged where systemd supervised the program, said as not
/// judged where systemd 257 lost its child, and the exception failing once
/// a systemd that waits for its child loses one. Technique: decision table,
/// a breaker for each branch. Oracle: the ruling.
#[test]
fn the_clean_exit_is_judged_where_systemd_supervised_the_program() {
    assert_eq!(exit_judged(257, false), ExitJudged::Judged);
    assert_eq!(exit_judged(258, false), ExitJudged::Judged);
    assert_eq!(exit_judged(257, true), ExitJudged::NotJudged);
    let lost = std::panic::catch_unwind(|| exit_judged(258, true));
    assert!(lost.is_err(), "a systemd that waits for its child lost one");
    assert_eq!(
        systemd_major("systemd 257 (257.13-1~deb13u1)\n+PAM +AUDIT"),
        257
    );
    assert_eq!(systemd_major("systemd 258 (258.3)"), 258);
}

/// A battery's `uevent` at `/sys/class/power_supply/BAT0`: discharging,
/// holding `energy` µWh of 50 Wh -- 10,000,000 is 20 %, 1,000,000 is 2 % --,
/// written beside it and renamed over it, so that the service, reading at
/// any moment, reads the one file or the other whole.
fn draining(energy: u64) -> String {
    format!(
        "printf 'DEVTYPE=power_supply\\nPOWER_SUPPLY_NAME=BAT0\\nPOWER_SUPPLY_TYPE=Battery\\n\
         POWER_SUPPLY_STATUS=Discharging\\nPOWER_SUPPLY_PRESENT=1\\n\
         POWER_SUPPLY_ENERGY_FULL=50000000\\nPOWER_SUPPLY_ENERGY_NOW={energy}\\n' \
         > /sys/class/power_supply/BAT0/uevent.new && \
         mv /sys/class/power_supply/BAT0/uevent.new /sys/class/power_supply/BAT0/uevent"
    )
}

/// A supply tree laid over the machine's `/sys/class/power_supply` -- the
/// adapter online but too weak for the load, a battery discharging at
/// 20 % of 50 Wh -- and the service started again on it, as Debian's
/// kernel builds no `test_power` (decision 0202): its new mount namespace
/// is made from the machine's with the tree in it, and its start reads the
/// supplies. The tree is the machine's tmpfs, so that a battery's file
/// written there later is what the service reads at its next look.
fn a_battery_draining_beside_a_weak_charger() -> String {
    format!(
        "mount -t tmpfs -o mode=0755 supplies /sys/class/power_supply && \
         mkdir /sys/class/power_supply/AC /sys/class/power_supply/BAT0 && \
         printf 'POWER_SUPPLY_NAME=AC\\nPOWER_SUPPLY_TYPE=Mains\\nPOWER_SUPPLY_ONLINE=1\\n' \
         > /sys/class/power_supply/AC/uevent && {} && \
         systemctl restart atomos-power.service",
        draining(10_000_000)
    )
}

#[test]
fn an_empty_battery_powers_the_machine_off_over_the_system_bus_under_its_hardening() {
    // Decision 0327 as the coordinator ruled the power service's way to the
    // manager (2026-12-27, condition 3), roadmap M22.73: booted with every
    // claim held -- `hardening:manager_out_of_reach` among them, which asks
    // the service's unit from inside its confinement --, the service runs
    // as root in a user namespace of its own, and of /run it sees one of
    // its own: the notify socket, the bus's directory and logind's records,
    // never the manager's private socket. Then a battery that discharges
    // beside a charger online, too weak for the load (decision 0448): at
    // 20 % the low battery's hold, said; at 2 % the service holds the
    // battery, and after the hold systemd's own manager, asked over the
    // system bus, powers the machine off.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let mut seated = a_seated_desktop(&at);
    let confined = seated.as_root(
        "pid=$(systemctl show atomos-power.service -p MainPID --value); \
         awk '/^Uid/' /proc/$pid/status; \
         readlink /proc/$pid/ns/user /proc/1/ns/user; echo ---; \
         nsenter -t $pid -m ls -A /run/systemd; echo ---; \
         nsenter -t $pid -m ls -A /run/dbus; echo ---; \
         nsenter -t $pid -m test -e /run/systemd/private; echo \"private $?\"",
    );
    println!("READ power: its confinement\n{confined}");
    let parts: Vec<Vec<&str>> = confined
        .split("---\n")
        .map(|part| part.lines().collect())
        .collect();
    let [account, systemd, bus, private] = parts.as_slice() else {
        panic!("four parts: {confined}")
    };
    // Root, in a user namespace of its own.
    assert_eq!(account.first(), Some(&"Uid:\t0\t0\t0\t0"), "{confined}");
    assert_eq!(account.len(), 3, "{confined}");
    assert_ne!(account.get(1), account.get(2), "{confined}");
    // Of systemd's directory the notify socket and logind's records, and
    // the directory systemd binds into every unit's namespace to hand it
    // a mount later (`/run/systemd/incoming`): no socket of the manager's.
    for shown in ["notify", "sessions", "users"] {
        assert!(systemd.contains(&shown), "{shown}: {confined}");
    }
    assert!(
        systemd
            .iter()
            .all(|name| ["notify", "sessions", "users", "incoming"].contains(name)),
        "{confined}"
    );
    assert!(bus.contains(&"system_bus_socket"), "{confined}");
    assert_eq!(private.as_slice(), ["private 1"], "{confined}");

    // Decision 0448: a battery that discharges beside a charger online --
    // too weak for the load -- is on battery. Started again on it at 20 %,
    // ready once it read the supplies: the low battery's hold placed and
    // said at `notice`, the charger said beside the fact.
    seated.as_root(&a_battery_draining_beside_a_weak_charger());
    let low = seated.as_ada(&get_state());
    println!("READ power: the state at 20 % beside a weak charger\n{low}");
    // systemd's JSON, whatever its spacing.
    let compact: String = low.split_whitespace().collect();
    for said in [
        "\"mains\":false",
        "\"outside\":true",
        "\"lowBattery\":true",
        "\"poweringOff\":false",
    ] {
        assert!(compact.contains(said), "{said}: {low}");
    }
    let notice = seated.as_root(
        "journalctl --sync && journalctl -b -q --no-pager -o cat -p notice \
         -u atomos-power.service",
    );
    println!("READ power: its lines at notice and above\n{notice}");
    assert!(
        notice.lines().any(|line| line
            == "atomos-power: on battery though a supply from outside is online, the battery \
                at 20 %: power-saver is held until the machine is on mains"),
        "{notice}"
    );
    // The battery at 2 %, the charger still online, unannounced: read at
    // the service's next look, within its minute, and held 20 s; then the
    // power-off -- systemd's ordinary shutdown, ended by the kernel's own
    // line.
    seated.as_root(&draining(1_000_000));
    let said = plain(&seated.machine.finished(Timeout::Boot.duration()));
    assert!(
        said.contains("reboot: Power down"),
        "the machine did not power off:\n{}",
        said.lines().rev().take(40).collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn the_way_to_sleep_and_back_reads_no_disk() {
    // Decision 0400, measurement 0451: the desktop built for hardware holds
    // its way into sleep in memory; acceptance::sleeping says how it is judged.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let desktop = crate::acceptance::alarms::a_desktop_installed_to_log_in_to(&at);
    crate::acceptance::sleeping::the_way_to_sleep_and_back_reads_no_disk(&desktop);
}

/// What systemd says as it starts, PID 1 handed over from the initramfs.
const SYSTEMD_RUNS: &str = "running in system mode";

/// The machine's boot disk read at no more than `bytes_per_second`, or at
/// its own pace again where it is 0: QEMU's own throttle on the drive
/// (`block_set_io_throttle`), nothing changed in the machine, which runs on
/// all the while -- a disk slower than a build VM's. QMP asked anew, and let
/// go at once: it takes one client at a time, and the keys are another.
///
/// # Panics
///
/// Where QEMU cannot be asked, or refuses.
fn reads_limited(machine: &Machine, bytes_per_second: u64) {
    machine
        .monitor()
        .and_then(|mut qmp| {
            qmp.execute(&format!(
                r#"{{"execute":"block_set_io_throttle","arguments":{{"device":"disk0","bps":0,"bps_rd":{bytes_per_second},"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":0}}}}"#
            ))
        })
        .unwrap_or_else(|why| panic!("the disk's reads limited to {bytes_per_second}: {why}"));
}

/// What the boot disk is read at while the chord is pressed in the
/// initramfs: so slowly that `atomos-init`, which reads systemd and the
/// root it runs from off that disk, cannot hand over before the keys are
/// in -- however soon after its first line the limit arrives.
const CRAWLING: u64 = 4096;

/// The boot's id, as the kernel says it to `port`'s root by `root`'s key:
/// one for each start of the machine.
fn boot_id(port: u16, root: &Path) -> String {
    as_root(port, root, crate::acceptance::ctrl_alt_del::BOOT_ID)
        .trim()
        .to_owned()
}

/// The chord pressed in `machine`'s initramfs, and what the start goes on
/// to: from `atomos-init`'s first line, its disk crawling ([`CRAWLING`]),
/// the chord pressed once and then in a burst of
/// [`BURST`](crate::acceptance::ctrl_alt_del::BURST) before systemd says it
/// runs, and the disk let go; one start to its end, which systemd never
/// heard the chord in, and every claim held.
///
/// # Panics
///
/// Where the press came too late, or ended the start.
fn the_initramfs_takes_the_chord(machine: &Machine) {
    use crate::acceptance::ctrl_alt_del::{BURST, ctrl_alt_del_pressed, refused_in};

    // In the initramfs, from atomos-init's first line, its disk crawling.
    let runs = format!("atomos-init {} (", env!("CARGO_PKG_VERSION"));
    let _ = machine.until(&[&runs], Timeout::Boot.duration());
    reads_limited(machine, CRAWLING);
    ctrl_alt_del_pressed(machine, 1);
    ctrl_alt_del_pressed(machine, BURST);
    // Every press is in the machine once the presses return, none queued
    // in QEMU behind them: what the console said by then, it said while
    // they came, the disk still crawling.
    let pressed_in = plain(&machine.said());
    reads_limited(machine, 0);
    assert!(
        !pressed_in.contains(SYSTEMD_RUNS),
        "the machine was past its initramfs when the chord was pressed:\n{}",
        tail(&pressed_in)
    );
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    assert!(
        !said.contains(RESTARTING) && said.matches(runs.as_str()).count() == 1,
        "Ctrl-Alt-Del in the initramfs started the machine again:\n{}",
        tail(&said)
    );
    assert_eq!(
        refused_in(&said),
        0,
        "systemd heard the chord pressed in the initramfs: it came too late to say anything \
         of the initramfs"
    );
    every_claim_it_makes_about_itself(&said, &[], 20);
}

/// Verifies: REQ-POWER-25. Technique: state-transition, scenario. Oracle: specification.
///
/// D-20261229-2358-3 and the coordinator's ruling D-20261230-0504-2: a
/// keyboard ends no machine's run -- here a machine without a desktop, at its
/// console, as an administrator's remote console sends the chord to the wrong
/// host. In the initramfs: as soon as `atomos-init` says it runs -- its first
/// act, the kernel's Ctrl-Alt-Del handed to itself, done by then -- its boot
/// disk's reads slowed to a crawl ([`CRAWLING`]), the machine running on, the
/// chord pressed once and then in a burst while systemd has not yet said it
/// runs, and the disk let go: the start goes on to its end, one start, and
/// systemd never hears the chord, which the initramfs took. (The kernel's own
/// Ctrl-Alt-Del would restart the machine at the press, without a sync: what a
/// start of an `atomos-init` without its first act shows.) At the console:
/// pressed once, systemd refuses it by its target's mask, and the boot is the
/// same; a burst of [`BURST`](crate::acceptance::ctrl_alt_del::BURST), each
/// press refused alike -- a burst's action `none`, systemd takes every press
/// as one --: the boot the same. And the breakers, each on the running
/// machine: the target unmasked, one press restarts it; the target masked and
/// `CtrlAltDelBurstAction=` left to systemd's own default, a burst restarts
/// it.
#[test]
fn ctrl_alt_del_ends_no_run_in_the_initramfs_nor_at_the_console_once_or_in_a_burst() {
    use crate::acceptance::ctrl_alt_del::{
        BURST, BURST_TAKEN, SYSTEMD_S_JOURNAL, TAKEN_ONE_BY_ONE, ctrl_alt_del_pressed,
        refused_at_the_console, refused_in, refused_in_the_journal,
    };

    // The machine of its project, given its 1 GiB or what its image needs
    // where that is more (`on_what_it_needs`).
    let _machines = qemu::declared(Machines::of(
        1,
        atomos_qemu::machine::mebibytes(1024).max(crate::acceptance::atomos_test::image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (machine, port, _) =
        a_machine_of_its_project_started(&at, atomos_qemu::machine::mebibytes(1024), |_| ());
    let root = at.join("keys/ssh-root");

    the_initramfs_takes_the_chord(&machine);
    root_logs_in(&machine, port, &root);
    let first = boot_id(port, &root);

    // At the console, once: refused by the target's mask, the boot the same.
    let from = machine.said().len();
    ctrl_alt_del_pressed(&machine, 1);
    let once = refused_at_the_console(&machine, from, 1);
    assert!(!once.contains(RESTARTING), "{once}");
    assert_eq!(boot_id(port, &root), first, "one press ended the run");
    // What systemd's journal says of it: the one press, as the console
    // said it -- the journal the desktop's test reads, heard here.
    let journal = as_root(port, &root, SYSTEMD_S_JOURNAL);
    assert_eq!(refused_in_the_journal(&journal), 1, "{}", tail(&journal));

    // The breaker: the target unmasked, one press restarts the machine.
    as_root(
        port,
        &root,
        "systemctl unmask --quiet ctrl-alt-del.target && systemctl daemon-reload",
    );
    let from = machine.said().len();
    let transcript = machine.transcript().len();
    ctrl_alt_del_pressed(&machine, 1);
    let again = machine.waiting_for(
        "a restart by one press, its target unmasked, and its claims after it",
        Timeout::Boot.duration() * 2,
        |said| {
            said.get(from..).is_some_and(|own| own.contains(RESTARTING))
                && said
                    .transcript()
                    .get(transcript..)
                    .is_some_and(|own| own.contains("TESTD summary"))
        },
    );
    let (before, after) = again
        .get(from..)
        .and_then(|own| own.split_once(RESTARTING))
        .expect("the restart said");
    assert_eq!(
        refused_in(before),
        0,
        "the unmasked target refused the press:\n{}",
        tail(&plain(before))
    );
    it_handed_over(&plain(after));
    root_logs_in(&machine, port, &root);
    let second = boot_id(port, &root);
    assert_ne!(second, first, "the breaker's restart left the boot");

    // At the console, a burst: every press refused by the target's mask --
    // its action `none`, systemd takes each as one -- the boot the same.
    let from = machine.said().len();
    ctrl_alt_del_pressed(&machine, BURST);
    let burst = refused_at_the_console(&machine, from, BURST);
    assert_eq!(boot_id(port, &root), second, "a burst ended the run");
    assert!(
        !burst.contains(RESTARTING) && !burst.contains(BURST_TAKEN),
        "{}",
        tail(&burst)
    );

    // The breaker: the manager's drop-in moved aside and read again, the
    // target still masked, a burst restarts the machine at once -- systemd's
    // own default, `reboot-force`.
    let default = as_root(
        port,
        &root,
        &format!(
            "mv {CTRL_ALT_DEL_MANAGER} /run/atomos-broken-ctrl-alt-del && \
             systemctl daemon-reload && systemctl show --property=CtrlAltDelBurstAction"
        ),
    );
    assert_eq!(
        default.trim(),
        "CtrlAltDelBurstAction=reboot-force",
        "{default}"
    );
    let from = machine.said().len();
    ctrl_alt_del_pressed(&machine, BURST);
    let forced = machine.waiting_for(
        "a restart by a burst, its action systemd's own",
        Timeout::Boot.duration(),
        |said| said.get(from..).is_some_and(|own| own.contains(RESTARTING)),
    );
    let forced = plain(forced.get(from..).unwrap_or_default());
    assert!(
        forced.contains(BURST_TAKEN) && refused_in(&forced) <= TAKEN_ONE_BY_ONE,
        "the restart was not the burst's:\n{}",
        tail(&forced)
    );
    drop(machine);
}

/// Verifies: REQ-POWER-25. Technique: scenario. Oracle: specification.
///
/// D-20261229-2358-3 in a person's desktop session: the compositor holds
/// the keyboard, and Ctrl-Alt-Del is a key like any other there -- pressed
/// once and in a burst of [`BURST`](crate::acceptance::ctrl_alt_del::BURST),
/// systemd never hears it, neither at the console nor in its journal (which
/// the console test shows says every press systemd hears), the boot is the
/// same and nothing failed. (A kiosk's is
/// `a_kiosk_shows_its_one_program_full_screen_and_lets_nobody_out`'s, among the
/// chords that would lead out of a session.)
#[test]
fn ctrl_alt_del_in_a_desktop_session_is_a_key_and_ends_no_run() {
    use crate::acceptance::ctrl_alt_del::{
        BOOT_ID, BURST, SYSTEMD_S_JOURNAL, ctrl_alt_del_pressed, refused_after,
        refused_in_the_journal,
    };

    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let seated = a_seated_desktop(&at);
    let boot = seated.as_root(BOOT_ID);
    let from = seated.machine.said().len();
    ctrl_alt_del_pressed(&seated.machine, 1);
    ctrl_alt_del_pressed(&seated.machine, BURST);
    // Asked once every press is in the machine: the presses return when
    // QEMU has handed its keyboard the last key event, so the root's
    // command comes after them.
    assert_eq!(
        seated.as_root(BOOT_ID),
        boot,
        "Ctrl-Alt-Del ended the session's machine's run"
    );
    // Counted on the raw console after `from`, the offset taken of it.
    let raw = seated.machine.said();
    assert_eq!(
        refused_after(&seated.machine, from),
        0,
        "systemd heard Ctrl-Alt-Del from under the compositor:\n{}",
        tail(&plain(raw.get(from..).unwrap_or_default()))
    );
    let said = plain(&raw);
    let journal = seated.as_root(SYSTEMD_S_JOURNAL);
    assert_eq!(
        refused_in_the_journal(&journal),
        0,
        "systemd's journal says it heard Ctrl-Alt-Del from under the compositor:\n{}",
        tail(&journal)
    );
    assert!(!said.contains(RESTARTING), "{}", tail(&said));
    nothing_failed_to_start(&said, &seated.machine);
}
