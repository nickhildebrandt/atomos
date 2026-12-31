// SPDX-License-Identifier: Apache-2.0

//! The login screen as a unit of the system manager on a desktop machine
//! (roadmap M22.366; Q-652 answered 2026-12-25): the greeter's compositor
//! started by its unit, `atomos-greeter-session.service`, the leader of a
//! logind session of the greeter class on the first console through the
//! PAM service `atomos-greeter`, and the login screen, the real
//! `atomos-greeter`, in its own unit beside it, `atomos-greeter.service`,
//! as the account `atomos-greeter` in that account's session slice; the
//! compositor serving it, and the login daemon answering it, by that unit
//! -- and nobody else: a process of the greeter's account elsewhere, and a
//! unit of the same name in the account's own service manager, are closed
//! by both, said. A login screen killed is started again with its
//! compositor still up, three starts in a minute at most, and failed then,
//! which stops its compositor (DQ-18); a compositor killed comes back with
//! a login screen of its own. The login daemon killed, its socket -- its
//! socket unit's, systemd's -- listens on, and the next call is answered
//! by the daemon systemd starts for it.
//!
//! The login daemon runs here behind its own socket unit
//! (`atomos_login::protocol::SOCKET_UNIT`), as a service of root's laid
//! beside it for the test: its own unit and account, and the boot to the
//! login screen, are the wiring's (greeter2, M22.16). What it reads -- the units, the session, the
//! groups, the journal lines -- is printed under a line that starts with
//! `READ greeter`.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::realtime::{Seated, a_seated_desktop};
use crate::common::shown_property;
use crate::nothing_failed_to_start;

/// The login screen's compositor's unit.
const COMPOSITOR: &str = "atomos-greeter-session.service";

/// The login daemon's unit, as the wiring will name its own: started by its
/// socket unit of the same name.
const DAEMON: &str = "atomos-login.service";

/// What the login daemon says, at debug, of each connection it answers.
const ANSWERED: &str = "atomos-login: a connection is answered";

/// Where the test lays the login daemon's units: systemd's directory of
/// units for this boot alone.
const RUNTIME_UNITS: &str = "/run/systemd/system";

/// The greeter's compositor's socket.
const WAYLAND: &str = atomos_modules::desktop::GREETER_SOCKET;

/// The compositor's word for a connection it closes in greeter mode
/// (`shell::grant::GREETER_ALONE`).
const CLOSED_UNREAD: &str =
    "a connection is closed unread: a greeter's compositor serves the login screen's unit alone";

/// What a caller reads of a connection closed with its call unread
/// (`ECONNRESET`, strerror(3)): the daemon's refusal, at the caller.
const RESET: &str = "Connection reset by peer";

/// The login screen's unit, by the name the daemon and the compositor
/// know it by.
fn login_screen_unit() -> String {
    atomos_login::caller::greeter_unit()
}

/// What systemd says of `unit`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn unit_state(seated: &Seated, unit: &str) -> String {
    let shown = seated.as_root(&format!(
        "systemctl show {unit} -p ActiveState -p SubState -p Result -p MainPID -p NRestarts \
         -p ControlGroup -p InvocationID"
    ));
    println!("READ greeter: {unit}\n{shown}");
    shown
}

/// The journal's cursor now: what [`journal_awaited`] reads after.
fn cursor(seated: &Seated) -> String {
    let said = seated.as_root("journalctl -b -n 1 --no-pager --show-cursor -o cat");
    said.lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("no cursor in:\n{said}"))
        .to_owned()
}

/// The first line of the login screen's, its compositor's or the daemon's
/// journal after `after` that holds `needle`: the journal followed as it
/// is written, never asked again and again, and given up after an answer's
/// time (`Timeout::Answer`). The compositor's own lines are told by its
/// name: its process is in its session's scope, which journald names it
/// by, not in its unit; systemd's lines of each unit by the unit.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn journal_awaited(seated: &Seated, after: &str, needle: &str) -> String {
    let seconds = Timeout::Answer.duration().as_secs();
    let screen = login_screen_unit();
    // Within single quotes, a single quote is ended, escaped and begun
    // again.
    let quoted = needle.replace('\'', "'\\''");
    let line = seated.as_root(&format!(
        "coproc journal {{ exec journalctl -b -q --no-pager -o cat -f --after-cursor='{after}' \
         _SYSTEMD_UNIT={screen} + UNIT={screen} + UNIT={COMPOSITOR} + _SYSTEMD_UNIT={DAEMON} + \
         UNIT={DAEMON} + SYSLOG_IDENTIFIER=atomos-compositor; }}\n\
         timeout {seconds} grep -m 1 -F -e '{quoted}' <&\"${{journal[0]}}\"; found=$?\n\
         kill \"$journal_PID\"\n\
         exit $found"
    ));
    println!("READ greeter: awaited {needle:?}\n{line}");
    line
}

/// The id of the account `atomos-greeter` on the machine.
fn greeter_uid(seated: &Seated) -> u32 {
    let said = seated.as_root(&format!("id -u {}", atomos_login::caller::GREETER_ACCOUNT));
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("no id: {said}"))
}

/// The login screen's process, as systemd says it, and its compositor's.
fn main_pids(seated: &Seated) -> (String, String) {
    let screen = unit_state(seated, &login_screen_unit());
    let compositor = unit_state(seated, COMPOSITOR);
    (
        shown_property(&screen, "MainPID").to_owned(),
        shown_property(&compositor, "MainPID").to_owned(),
    )
}

/// Verifies: REQ-LOGIN-36, REQ-LOGIN-65, REQ-PERM-99. Technique: scenario
/// on the desktop image, with three breakers -- a process of the greeter's
/// account elsewhere, a unit of the same name in the account's own
/// service manager, a login screen and a compositor killed. Oracle: what
/// systemd, logind and the kernel say of the units, the session and the
/// processes, and the compositor's and the daemon's own lines.
#[test]
fn a_desktop_machine_s_login_screen_is_a_unit_its_compositor_and_the_login_daemon_answer_alone() {
    // The seated desktop, as `acceptance::desktop` gives its machine.
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::desktop::MEMORY,
        Display::Vga,
    ));
    let at = workspace();
    let seated = a_seated_desktop(&at);
    let (uid, screen_pid, compositor_pid) = greeter_started(&seated);
    refused_elsewhere(&seated, uid);
    a_compositor_killed(&seated, &screen_pid, &compositor_pid);
    a_login_screen_killed_until_its_starts_are_spent(&seated);
    the_daemon_killed_is_started_again_by_its_socket(&seated);
}

/// The shell's words that lay the login daemon's socket unit, the one the
/// wiring lays (`atomos_login::protocol::SOCKET_UNIT`), and beside it the
/// service `unit` of root's that the socket starts at its first
/// connection -- `options`, each a line of its `[Service]`, then the
/// daemon's start line: the program, then `serve` and its two options in
/// the words its own tree declares (`atomos_login::command_line`), so that
/// a change of the daemon's grammar changes the start line with it, its
/// failed sign-ins kept in `attempts` and its tries at the TPM in
/// `offline` --, and start the socket. The service names no runtime
/// directory: the socket's is the socket unit's.
pub(crate) fn login_socket_laid(
    unit: &str,
    options: &str,
    attempts: &str,
    offline: &str,
) -> String {
    use atomos_login::command_line::{ATTEMPTS, OFFLINE, SERVE};
    format!(
        "cat > {RUNTIME_UNITS}/atomos-login.socket <<'UNIT'\n{socket}UNIT\n\
         cat > {RUNTIME_UNITS}/{unit} <<'UNIT'\n\
         [Service]\nType=notify\n{options}ExecStart={program} {serve} --{flag}={attempts} \
         --{tries}={offline}\n\
         UNIT\n\
         systemctl daemon-reload && systemctl start atomos-login.socket",
        socket = atomos_login::protocol::SOCKET_UNIT,
        program = atomos_programs::LOGIN.path,
        serve = SERVE.name,
        flag = ATTEMPTS
            .long
            .expect("the attempts' option, by its long name"),
        tries = OFFLINE
            .long
            .expect("the offline tries' option, by its long name"),
    )
}

/// The login screen and its compositor started by their units, the
/// person's session stopped and the login daemon's socket listening before
/// them -- the login screen's connection starts the daemon --:
/// the compositor's session, the login screen's group and owner, and
/// their words of each other, held. The greeter account's id, the login
/// screen's process and the compositor's.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn greeter_started(seated: &Seated) -> (u32, String, String) {
    let screen = login_screen_unit();
    // The person's session stopped: the first console is free for the
    // login screen's.
    seated.as_root("systemctl stop atomos-desktop.service");
    // The login daemon's socket unit, the one the wiring lays, and a service
    // of root's beside it, which the socket starts: the wiring's service is
    // not built yet. The attempts' and the offline tries' files in the
    // socket's directory, which the socket unit makes. Its detail raised as
    // a machine's image raises a component's, by systemd's one signal
    // (decision 0352): whom it answers, said once a connection, is said at
    // debug alone.
    seated.as_root(&login_socket_laid(
        DAEMON,
        &format!("Environment={}=1\n", atomos_journal::detail::SIGNAL),
        "/run/atomos-login/attempts",
        "/run/atomos-login/offline",
    ));
    let uid = greeter_uid(seated);
    let start = cursor(seated);
    seated.as_root(&format!("systemctl start {COMPOSITOR} {screen}"));
    let (screen_pid, compositor_pid) = main_pids(seated);

    // The compositor leads a session of the greeter class on the first
    // console, opened through the login screen's PAM service as its
    // account.
    // The session by its scope, which the compositor's process is in:
    // these sessions have no audit id (no `pam_loginuid`).
    let session = seated.as_root(&format!(
        "id=$(sed -n 's|^0::.*/session-\\(.*\\)\\.scope$|\\1|p' /proc/{compositor_pid}/cgroup); \
         loginctl show-session \"$id\" -p Class -p Service -p Leader -p Name -p TTY -p Seat"
    ));
    println!("READ greeter: the compositor's session\n{session}");
    for line in [
        "Class=greeter".to_owned(),
        "Service=atomos-greeter".to_owned(),
        format!("Leader={compositor_pid}"),
        "Name=atomos-greeter".to_owned(),
        "TTY=tty1".to_owned(),
        "Seat=seat0".to_owned(),
    ] {
        assert!(
            session.lines().any(|said| said == line),
            "{line}: {session}"
        );
    }
    // The login screen in its unit's own group in the account's session
    // slice, as the account.
    let placed = seated.as_root(&format!(
        "cat /proc/{screen_pid}/cgroup; stat -c %u /proc/{screen_pid}"
    ));
    println!("READ greeter: the login screen's group and owner\n{placed}");
    assert_eq!(
        placed.lines().collect::<Vec<_>>(),
        [
            format!("0::{}", atomos_peer::unit::session_group(uid, &screen)),
            uid.to_string(),
        ],
        "{placed}"
    );
    // Served by its compositor, and answered by the daemon, by that unit.
    let served = journal_awaited(
        seated,
        &start,
        &format!("the greeter is served, process {screen_pid} of its unit {screen}"),
    );
    assert!(served.contains(&screen), "{served}");
    // Answered by the daemon, which says each connection it answers at
    // debug, the kind of caller in a field of its own: the greeter's.
    let answered = journal_awaited(seated, &start, ANSWERED);
    assert!(answered.contains(ANSWERED), "{answered}");
    let greeter = seated.as_root(&format!(
        "journalctl -b -q --no-pager -o cat --after-cursor='{start}' _SYSTEMD_UNIT={DAEMON} \
         {field}={caller} MESSAGE='{ANSWERED}'",
        field = atomos_journal::message::login::CALLER.word(),
        caller = atomos_login::caller::Caller::Greeter.word(),
    ));
    println!("READ greeter: the greeter answered\n{greeter}");
    assert!(greeter.lines().any(|line| line == ANSWERED), "{greeter}");
    (uid, screen_pid, compositor_pid)
}

/// A process of the greeter's account in a unit of another name, and a
/// unit of the same name in the account's own service manager, each
/// refused by the login daemon and closed unread by the compositor.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn refused_elsewhere(seated: &Seated, uid: u32) {
    let screen = login_screen_unit();
    // A process of the greeter's account in a unit of another name: closed
    // by the daemon and by the compositor, each saying why.
    let elsewhere = cursor(seated);
    let refused = seated.as_root(&format!(
        "systemd-run --uid={account} --wait --pipe --collect --unit=atomos-greeter-elsewhere \
         varlinkctl call {daemon} de.ts13.atomos.Login.ListPeople '{{}}' 2>&1 || true; \
         systemd-run --uid={account} --wait --pipe --collect --unit=atomos-greeter-elsewhere-drawn \
         varlinkctl call {WAYLAND} org.varlink.service.GetInfo '{{}}' 2>&1 || true",
        account = atomos_login::caller::GREETER_ACCOUNT,
        daemon = atomos_login::protocol::SOCKET,
    ));
    println!("READ greeter: a process of the account elsewhere\n{refused}");
    let unanswered = journal_awaited(seated, &elsewhere, "a connection is not answered");
    assert!(
        unanswered.contains(&format!(
            "of user {uid} is admitted by none of the rules: not user 0; not in \
             atomos-greeter.service of user {uid}'s session slice"
        )),
        "{unanswered}"
    );
    let closed = journal_awaited(seated, &elsewhere, CLOSED_UNREAD);
    assert!(closed.contains(CLOSED_UNREAD), "{closed}");

    // A unit of the same name in the account's own service manager: its
    // group is another, and it is closed by both. Each unit run is
    // unloaded once it ended, failed as it is, so that the name is free
    // for the next (`--collect`). The daemon says a refusal once a minute
    // at most, and said the last a moment ago: its refusal is read where
    // the caller meets it, its connection closed unanswered -- not started
    // anew, which would end the login screen's connection, and spend one
    // of the login screen's starts.
    let named_alike = cursor(seated);
    let refused = seated.as_root(&format!(
        "systemctl start user@{uid}.service && \
         systemd-run --uid={account} --wait --pipe --collect --setenv=XDG_RUNTIME_DIR=/run/user/{uid} \
         systemd-run --user --wait --pipe --collect --unit={screen} \
         varlinkctl call {daemon} de.ts13.atomos.Login.ListPeople '{{}}' 2>&1 || true; \
         systemd-run --uid={account} --wait --pipe --collect --setenv=XDG_RUNTIME_DIR=/run/user/{uid} \
         systemd-run --user --wait --pipe --collect --unit={screen} \
         varlinkctl call {WAYLAND} org.varlink.service.GetInfo '{{}}' 2>&1 || true",
        account = atomos_login::caller::GREETER_ACCOUNT,
        daemon = atomos_login::protocol::SOCKET,
    ));
    println!("READ greeter: a unit of the same name in the account's manager\n{refused}");
    // Closed unanswered, and so, the call written, unread: the kernel resets
    // the connection, which a refusal of any other kind -- the socket out
    // of reach, a permission denied, an error answered -- would not say.
    assert!(
        refused.contains(&format!(
            "Failed to issue de.ts13.atomos.Login.ListPeople() call: {RESET}"
        )),
        "{refused}"
    );
    let closed = journal_awaited(seated, &named_alike, CLOSED_UNREAD);
    assert!(closed.contains(CLOSED_UNREAD), "{closed}");
    nothing_failed_to_start(&plain(&seated.machine.said()), &seated.machine);
}

/// The compositor killed: started again, and the login screen, whose
/// display ended, with it -- served by the new compositor, started again
/// once.
fn a_compositor_killed(seated: &Seated, screen_pid: &str, compositor_pid: &str) {
    let screen = login_screen_unit();
    // A compositor killed: started again, and the login screen, whose
    // screen ended, with it -- served by the new compositor.
    let killed = cursor(seated);
    seated.as_root(&format!("kill -KILL {compositor_pid}"));
    let again = journal_awaited(seated, &killed, "the greeter is served, process ");
    let (later_screen, later_compositor) = main_pids(seated);
    assert!(
        again.contains(&format!("process {later_screen} of its unit {screen}")),
        "{again}"
    );
    assert_ne!(later_compositor, compositor_pid);
    assert_ne!(later_screen, screen_pid);
    assert_eq!(
        shown_property(&unit_state(seated, COMPOSITOR), "NRestarts"),
        "1"
    );
    // The login screen started again once, behind its compositor: no start
    // of its three spent on a compositor not there yet.
    assert_eq!(
        shown_property(&unit_state(seated, &screen), "NRestarts"),
        "1"
    );
}

/// The login screen killed: started again alone, until its three starts in
/// a minute are spent, and failed then, its compositor stopped with it.
fn a_login_screen_killed_until_its_starts_are_spent(seated: &Seated) {
    let screen = login_screen_unit();
    // A login screen killed: started again alone, its compositor the same,
    // until its three starts in a minute are spent -- counted from a start
    // of both anew, the first of the three: its count reset while it is
    // loaded, a stopped unit being unloaded.
    seated.as_root(&format!(
        "systemctl reset-failed {screen} && systemctl stop {COMPOSITOR} && \
         systemctl start {COMPOSITOR} {screen}"
    ));
    let (mut current, compositor_pid) = main_pids(seated);
    for restart in 1..=2 {
        let killed = cursor(seated);
        seated.as_root(&format!("kill -KILL {current}"));
        let again = journal_awaited(seated, &killed, "the greeter is served, process ");
        let (next, compositor) = main_pids(seated);
        assert!(
            again.contains(&format!("process {next} of its unit {screen}")),
            "{again}"
        );
        assert_ne!(next, current);
        assert_eq!(
            compositor, compositor_pid,
            "the compositor was started again"
        );
        assert_eq!(
            shown_property(&unit_state(seated, &screen), "NRestarts"),
            restart.to_string()
        );
        current = next;
    }
    // The third failure in the minute, whose start would be the fourth:
    // failed, and its compositor stopped with it -- stopped, not failed.
    let spent = cursor(seated);
    seated.as_root(&format!("kill -KILL {current}"));
    // systemd refuses the fourth start, and keeps the third failure's
    // cause as the unit's result (systemd 257: `signal`, the kill).
    let failed = journal_awaited(seated, &spent, "Start request repeated too quickly");
    assert!(failed.contains(&screen), "{failed}");
    let stopped = journal_awaited(
        seated,
        &spent,
        &format!("{COMPOSITOR}: Deactivated successfully"),
    );
    assert!(stopped.contains(COMPOSITOR), "{stopped}");
    let ended = unit_state(seated, &screen);
    assert_eq!(shown_property(&ended, "ActiveState"), "failed");
    assert_eq!(shown_property(&ended, "Result"), "signal");
    let ended = unit_state(seated, COMPOSITOR);
    assert_eq!(shown_property(&ended, "ActiveState"), "inactive");
    assert_eq!(shown_property(&ended, "Result"), "success");
}

/// The login daemon killed: its socket, systemd's, listens on, and a call
/// made at once -- queued on that socket while nothing serves it -- is
/// answered by the daemon systemd starts for it (systemd.socket(5)), which
/// says it serves the socket again.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_daemon_killed_is_started_again_by_its_socket(seated: &Seated) {
    let killed = shown_property(&unit_state(seated, DAEMON), "MainPID").to_owned();
    let start = cursor(seated);
    // Root's processes are answered: `org.varlink.service`'s own call.
    let answered = seated.as_root(&format!(
        "systemctl kill -s KILL {DAEMON} && \
         varlinkctl call {} org.varlink.service.GetInfo '{{}}' 2>&1",
        atomos_login::protocol::SOCKET
    ));
    println!("READ greeter: the login daemon killed, then called\n{answered}");
    assert!(
        answered.contains(atomos_login::protocol::INTERFACE),
        "{answered}"
    );
    let serving = journal_awaited(
        seated,
        &start,
        &format!(
            "serving {} on {}",
            atomos_login::protocol::INTERFACE,
            atomos_login::protocol::SOCKET
        ),
    );
    assert!(
        serving.contains(atomos_login::protocol::SOCKET),
        "{serving}"
    );
    // Another process, started by the socket: the service has no restart of
    // its own.
    let again = unit_state(seated, DAEMON);
    assert_ne!(shown_property(&again, "MainPID"), killed, "{again}");
    assert_eq!(shown_property(&again, "NRestarts"), "0", "{again}");
    assert_eq!(shown_property(&again, "ActiveState"), "active", "{again}");
}
