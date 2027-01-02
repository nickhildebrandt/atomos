// SPDX-License-Identifier: Apache-2.0

//! The login screen as a unit of the system manager on a desktop machine
//! (roadmap M22.366; Q-652 answered 2026-12-25): the greeter's compositor
//! started by its unit, `atomos-greeter-session.service`, the leader of a
//! logind session of the greeter class on the second console through the
//! PAM service `atomos-greeter`, and the login screen, the real
//! `atomos-greeter`, in its own unit beside it, `atomos-greeter.service`,
//! as the account `atomos-greeter` in that account's session slice; the
//! compositor serving it, and the login daemon answering it, by that unit
//! -- and nobody else: a process of the greeter's account elsewhere, and a
//! unit of the same name in the account's own service manager, are closed
//! by both, said. A login screen killed is started again with its
//! compositor still up, three starts in a minute at most, and failed then,
//! which stops its compositor (DQ-18) and puts the consoles back on the
//! screen, where nobody signs in: atomos Setup is the one way out
//! (D-20261226-1715); a compositor killed comes back with a login screen
//! of its own.
//!
//! The machine opens its one person's session as it starts, until persons
//! have their ways to sign in (07-setuppersons turns the boot to the login
//! screen; decisions-r110 R110-1): each case starts the login screen by
//! root over SSH, her session stopped
//! (`acceptance::desktop_keys::the_login_screen_started_by_root`), as the
//! product has no mode of a test's. The login daemon's own unit,
//! `atomos-login.service`, runs at boot as its account, in `shadow` by its
//! unit, its memory kept off the disk; the person's session started once
//! she signed in, in decision 0269's order, by her keys at the login
//! screen, a wrong password let in nowhere
//! (`acceptance::desktop_keys::signed_in_by_her_keys`). What it reads --
//! the units, the session, the groups, the journal lines -- is printed
//! under a line that starts with `READ greeter`.

use std::path::PathBuf;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machine, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::connection::logins_ended;
use crate::acceptance::desktop::PERSON;
use crate::acceptance::desktop_keys::{
    HER_PASSWORD, NOT_HER_PASSWORD, signed_in_by_her_keys, the_login_screen_started_by_root,
    waited_out_by_her_keys,
};
use crate::acceptance::realtime::{Seated, a_seated_desktop};
use crate::common::shown_property;
use crate::nothing_failed_to_start;

/// The login screen's compositor's unit.
const COMPOSITOR: &str = "atomos-greeter-session.service";

/// The login daemon's unit.
const DAEMON: &str = atomos_config::expectations::LOGIN_UNIT;

/// What the login daemon says, at debug, of each connection it answers.
const ANSWERED: &str = "atomos-login: a connection is answered";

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

/// A desktop machine root runs scripts on over SSH: the seated desktop, or
/// the pooled one of
/// [`the_ledger_of_attempts_outlives_two_starts_of_the_machine`].
trait Rooted {
    /// What `script` says, run by root; the test fails where it fails.
    fn as_root(&self, script: &str) -> String;
}

impl Rooted for Seated {
    fn as_root(&self, script: &str) -> String {
        Seated::as_root(self, script)
    }
}

/// The desktop machine whose person's home is a dataset of its pool
/// (`acceptance::versions`), reached by root over SSH: the places the state
/// model keeps are on its pool, where a start does not lose them.
struct Pooled {
    /// The machine.
    machine: Machine,
    /// The port its SSH is reached at.
    port: u16,
    /// root's key, which the build made.
    root: PathBuf,
}

impl Rooted for Pooled {
    fn as_root(&self, script: &str) -> String {
        crate::acceptance::pooled::as_root(self.port, &self.root, script)
    }
}

/// The journal's cursor now: what [`journal_awaited`] reads after.
fn cursor(seated: &impl Rooted) -> String {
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
fn journal_awaited(seated: &impl Rooted, after: &str, needle: &str) -> String {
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
/// processes, and the compositor's and the daemon's own lines. And the
/// daemon's PAM service as the module lays it, an empty password field
/// signing nobody in (REQ-LOGIN-35, acts-r33).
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
    the_login_daemon_s_unit(&seated);
    let (uid, screen_pid, compositor_pid) = greeter_started(&seated);
    refused_elsewhere(&seated, uid);
    a_compositor_killed(&seated, &screen_pid, &compositor_pid);
    a_login_screen_killed_until_its_starts_are_spent(&seated);
    an_empty_password_field_signs_nobody_in(&seated);
}

/// The login daemon's PAM service as the booted image carries it is the
/// desktop module's (`atomos_modules::desktop::PAM_SERVICES`, acts-r33):
/// its stack, with nothing included and no `nullok`. And the daemon
/// started by the image's unit judges by it: [`PERSON`]'s password field
/// emptied in the guest's `/etc/shadow` -- which `pam_unix` reads, and no
/// test's own stack could stand in for --, an empty password and a wrong
/// one are each refused, the daemon's own word of each a failure, never
/// `authenticated`.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn an_empty_password_field_signs_nobody_in(seated: &Seated) {
    use atomos_login::command_line::{SOCKET, VERIFY};
    let [.., login] = atomos_modules::desktop::PAM_SERVICES;
    let laid = seated.as_root(&format!("cat {}", login.path()));
    println!("READ greeter: the login daemon's PAM service\n{laid}");
    assert!(laid.ends_with(login.stack), "{laid}");
    assert!(
        !laid.contains("@include") && !laid.contains("nullok"),
        "{laid}"
    );
    // No `passwd` is on the image: her line's second field emptied in place.
    let emptied = seated.as_root(&format!(
        "sed -i 's/^{PERSON}:[^:]*:/{PERSON}::/' /etc/shadow && \
         getent shadow {PERSON} | cut -d: -f2 | wc -c"
    ));
    // The field and its line's end: nothing in it.
    assert_eq!(emptied.trim(), "1", "{PERSON}'s password field: {emptied}");
    for (password, said) in [
        ("", "an empty password"),
        (NOT_HER_PASSWORD, "a wrong password"),
    ] {
        let after = cursor(seated);
        let answered = seated.as_root(&format!(
            "printf '%s\\n' '{password}' | PAM_USER={PERSON} {program} {verify} \
             --{socket}={place}; echo \"exit=$?\"",
            program = atomos_programs::LOGIN.path,
            verify = VERIFY.name,
            socket = SOCKET.long.expect("the socket's option, by its long name"),
            place = atomos_login::protocol::SOCKET,
        ));
        let judged = journal_awaited(seated, &after, &format!("asked to authenticate {PERSON}: "));
        println!("READ greeter: {said} against an empty password field\n{answered}\n{judged}");
        assert!(!answered.contains("exit=0"), "{said}: {answered}");
        assert!(
            judged.contains(&format!("asked to authenticate {PERSON}: failed"))
                || judged.contains(&format!("asked to authenticate {PERSON}: refused")),
            "{said}: {judged}"
        );
    }
}

/// The start line of the login daemon served on `socket`, keeping its
/// failed sign-ins in `attempts` and its tries at the TPM in `offline`:
/// the program, then `serve` and its three options in the words its own
/// tree declares (`atomos_login::command_line`), so that a change of the
/// daemon's grammar changes the start line with it.
pub(crate) fn login_served(socket: &str, attempts: &str, offline: &str) -> String {
    use atomos_login::command_line::{ATTEMPTS, OFFLINE, SERVE, SOCKET};
    format!(
        "{} {} --{}={socket} --{}={attempts} --{}={offline}",
        atomos_programs::LOGIN.path,
        SERVE.name,
        SOCKET.long.expect("the socket's option, by its long name"),
        ATTEMPTS
            .long
            .expect("the attempts' option, by its long name"),
        OFFLINE
            .long
            .expect("the offline tries' option, by its long name")
    )
}

/// Verifies: REQ-LOGIN-40, REQ-LOGIN-69, REQ-LOGIN-15, M22.17. Technique:
/// scenario on the desktop image, by the keys a person presses at the
/// login screen -- her name chosen, a wrong password, then hers; then wrong
/// ones past the policy's free failures, its wait shown and waited out, and
/// hers -- the login screen started by root once the session the machine
/// opened at boot is stopped
/// (`acceptance::desktop_keys::signed_in_by_her_keys`), the daemon under its own
/// profile enforced, and a breaker: the daemon's program under that
/// profile, made to read a person's home. Oracle: the login daemon's own
/// word of each authentication, and systemd's and logind's of her session:
/// none after the wrong password; after hers, her unit active, its session
/// in front on the first console, the login screen's compositor ended
/// after it (the gap of decision 0269, measured); the attempts' file the
/// daemon's alone, 0600; the wait's seconds the policy's first, counted
/// down on the screen, and hers taken after it; the kernel's word of the
/// daemon's confinement and of the read it refused.
#[test]
fn a_person_signs_in_at_the_login_screen_by_her_keys_and_a_wrong_password_lets_nobody_in() {
    let at = workspace();
    let mut seated = a_seated_desktop(&at);
    // The breaker's refusals, which the test provokes, excused by name:
    // any other refusal of the daemon's profile fails it as ever.
    for provoked in breaker_s_refusals() {
        seated.machine.excusing(provoked);
    }
    let signed = signed_in_by_her_keys(&seated.machine, seated.port(), seated.root());
    assert!(
        signed
            .refused
            .contains(&format!("asked to authenticate {PERSON}: failed")),
        "{signed:#?}"
    );
    assert_eq!(
        signed.after_the_wrong.trim(),
        "ActiveState=inactive",
        "{signed:#?}"
    );
    assert!(
        signed
            .authenticated
            .contains(&format!("asked to authenticate {PERSON}: authenticated")),
        "{signed:#?}"
    );
    let lines: Vec<&str> = signed.session.lines().collect();
    assert_eq!(lines.first(), Some(&"ActiveState=active"), "{signed:#?}");
    assert_eq!(lines.last(), Some(&"ActiveState=inactive"), "{signed:#?}");
    for line in [
        "Name=ada",
        "Service=atomos-desktop",
        "Active=yes",
        "TTY=tty1",
    ] {
        assert!(lines.contains(&line), "{line}: {signed:#?}");
    }
    // The attempts' file the daemon's alone, mode 0600 (REQ-LOGIN-15).
    assert_eq!(
        signed.attempts.trim(),
        "600 atomos-login atomos-login",
        "{signed:#?}"
    );
    // Decision 0269's order: her session's unit up before the login
    // screen's compositor ends -- the gap measured, never a dark screen
    // between.
    assert!(signed.gap > 0, "{signed:#?}");
    println!(
        "READ greeter: the gap of decision 0269, from her unit up to the login screen's end: \
         {} ms",
        signed.gap / 1000
    );
    // The password policy's wait, shown with its seconds, and never a
    // permanent lock: hers taken once it ran out.
    let waited = waited_out_by_her_keys(&seated.machine, seated.port(), seated.root());
    assert!(
        (1..=atomos_password_policy::throttle::FIRST_WAIT).contains(&waited.seconds),
        "{waited:#?}"
    );
    assert!(waited.counted_down, "{waited:#?}");
    assert!(
        waited
            .locked_out
            .contains(&format!("asked to authenticate {PERSON}: locked out for ")),
        "{waited:#?}"
    );
    assert!(
        waited
            .authenticated
            .contains(&format!("asked to authenticate {PERSON}: authenticated")),
        "{waited:#?}"
    );
    a_daemon_reading_a_person_s_home_is_refused(&seated);
}

/// What logind answers the login screen's account, of the id `uid`, and a
/// person's account the seat is not for, of each act of the power menu: asked
/// by root's timer once the test's own connections have ended -- root's and the
/// person's, kept for their logins, each a session logind counts as another
/// account's, which would make each act one "with other sessions"
/// ([`logins_ended`]) --, each answer on the serial line in two halves, so that
/// no line of the unit's own start holds the marker; and, where the login
/// screen's is offered, its Power Off asked as it asks it. The login screen's
/// account asks from where the login screen's unit runs, a unit directly in its
/// account's session slice (`atomos_peer::unit::session_slice`), which the
/// authority counts its session's (`atomos_authority`'s resolution of a
/// subject); the other from the system's slice, no session's.
fn power_asked(seconds: u64, uid: u32) -> String {
    let greeter = atomos_login::caller::GREETER_ACCOUNT;
    let slice = atomos_peer::unit::session_slice(uid);
    let asked = |account: &str, method: &str| {
        let placed = if account == greeter {
            format!("--slice={slice} ")
        } else {
            String::new()
        };
        format!(
            "systemd-run --uid={account} {placed}--wait --pipe --collect --quiet busctl call \
             org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager \
             {method} 2>&1"
        )
    };
    format!(
        "systemd-run --unit=greeter-power --on-active={seconds}s \
         --timer-property=AccuracySec=1us sh -c '\
         off=$({off}); restart=$({restart}); elsewhere=$({elsewhere}); \
         printf \"%s-%s off=%s restart=%s elsewhere=%s\\n\" GREETER POWER \
         \"$off\" \"$restart\" \"$elsewhere\" > /dev/ttyS0; \
         case \"$off\" in *yes*) {power_off} ;; esac'",
        off = asked(greeter, "CanPowerOff"),
        restart = asked(greeter, "CanReboot"),
        elsewhere = asked("nobody", "CanPowerOff"),
        power_off = asked(greeter, "PowerOff b false"),
    )
}

/// Verifies: M22.17 (clarity-r14 G14-1). Technique: scenario on the
/// desktop image, at its login screen, with a breaker -- the same asked by
/// an account the seat is not for. Oracle: logind's answers to the login
/// screen's account, read by root, and the machine's own end (the
/// kernel's word as it powers off): Power Off and Restart offered -- the
/// authority's grant to the active local session, which the greeter offers
/// its items by (`atomos_greeter::power::offered`) --, Power Off ending the
/// machine, and the other account's question refused, its answer recorded.
#[test]
fn the_login_screen_offers_power_off_and_restart_and_its_power_off_ends_the_machine() {
    let at = workspace();
    let mut seated = a_seated_desktop(&at);
    let back = cursor(&seated);
    the_login_screen_started_by_root(seated.port(), seated.root());
    journal_awaited(&seated, &back, "the greeter is served, process ");
    seated.as_root(&power_asked(20, greeter_uid(&seated)));
    for account in ["root", PERSON] {
        logins_ended(account, seated.port());
    }
    let said = plain(&seated.machine.finished(Timeout::Boot.duration()));
    let answers = said
        .lines()
        .find(|line| line.contains("GREETER-POWER "))
        .unwrap_or_else(|| panic!("logind's answers were not said:\n{said}"));
    println!("READ greeter: the power menu's answers\n{answers}");
    for (asked, answer) in [("off", "s \"yes\""), ("restart", "s \"yes\"")] {
        assert!(
            answers.contains(&format!("{asked}={answer}")),
            "{asked}: {answers}"
        );
    }
    assert!(!answers.contains("elsewhere=s \"yes\""), "{answers}");
    assert!(said.contains("reboot: Power down"), "{said}");
}

/// A wrong password of [`PERSON`]'s judged by the login daemon, asked by
/// root as PAM asks it for every other way to the machine -- `atomos-login
/// verify`, the password on its standard input, the account in `PAM_USER`
/// (decision 0270 §3) -- and the daemon's word of it in this start's
/// journal.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn a_wrong_password_asked(seated: &impl Rooted) -> String {
    use atomos_login::command_line::{SOCKET, VERIFY};
    let after = cursor(seated);
    let answered = seated.as_root(&format!(
        "printf '%s\\n' '{NOT_HER_PASSWORD}' | PAM_USER={PERSON} {program} {verify} \
         --{socket}={place}; echo \"exit=$?\"",
        program = atomos_programs::LOGIN.path,
        verify = VERIFY.name,
        socket = SOCKET.long.expect("the socket's option, by its long name"),
        place = atomos_login::protocol::SOCKET,
    ));
    let said = journal_awaited(seated, &after, &format!("asked to authenticate {PERSON}: "));
    println!("READ greeter: a wrong password asked by root\n{answered}");
    said
}

/// The machine started again by root -- asked a moment after root's
/// script has ended, so that its answer is not cut by the stop -- and
/// watched until its test daemon said the summary of that start; the
/// kernel's id of the start it came to.
fn restarted_by_root(pooled: &Pooled) -> String {
    let from = pooled.machine.transcript().len();
    pooled.as_root("systemd-run -q --no-block --on-active=2 systemctl reboot");
    let _ = pooled.machine.waiting_for(
        "the summary of the start after the reboot",
        Timeout::Boot.duration() * 2,
        |said| {
            said.transcript()
                .get(from..)
                .is_some_and(|own| own.contains(atomos_testkit::claims::SUMMARY))
        },
    );
    pooled.as_root("cat /proc/sys/kernel/random/boot_id")
}

/// Verifies: REQ-LOGIN-15, REQ-LOGIN-12, M6.44. Technique: scenario on
/// a desktop image with a pool, across two starts of it, with a breaker --
/// every failure the policy lets cost nothing spent before the first.
/// Oracle: the machine's own claims of its kept places, the kernel's id of
/// each start, the ledger's bytes as root reads them before and after, and
/// the login daemon's own word of the attempts: the wait the policy gives
/// after its free failures said before the starts and again, within two
/// attempts, after them -- which a ledger begun anew at a start could not
/// say before five failures more. A desktop without a pool keeps its ledger
/// in memory, as `state-in-memory` says of it (decision 0094 as amended
/// 2027-01-01).
#[test]
fn the_ledger_of_attempts_outlives_two_starts_of_the_machine() {
    let at = workspace();
    let (machine, port, _, root) =
        crate::acceptance::versions::a_desktop_whose_home_is_a_dataset(&at, "");
    let pooled = Pooled {
        machine,
        port,
        root,
    };
    let said = pooled
        .machine
        .until(&[atomos_testkit::claims::SUMMARY], Timeout::Boot.duration())
        .plain();
    crate::acceptance::booted::every_claim_it_makes_about_itself(&said, &[], 30);
    the_daemon_waits_for_its_places(&pooled);
    pooled.as_root(&format!(
        "printf '%s\\n' '{PERSON}:{HER_PASSWORD}' | chpasswd"
    ));
    let failed = format!("asked to authenticate {PERSON}: failed");
    let locked = format!("asked to authenticate {PERSON}: locked out for ");
    for _ in 0..atomos_password_policy::throttle::FREE {
        let said = a_wrong_password_asked(&pooled);
        assert!(said.contains(&failed), "{said}");
    }
    let said = a_wrong_password_asked(&pooled);
    assert!(said.contains(&locked), "{said}");
    let ledger = format!("cat {}", atomos_modules::desktop::LOGIN_ATTEMPTS);
    let before = pooled.as_root(&ledger);
    println!("READ greeter: the ledger before the starts\n{before}");
    assert!(
        before.lines().any(|line| line.starts_with(PERSON)),
        "{before}"
    );
    let first = pooled.as_root("cat /proc/sys/kernel/random/boot_id");
    let second = restarted_by_root(&pooled);
    let third = restarted_by_root(&pooled);
    assert!(
        first != second && second != third && first != third,
        "{first}{second}{third}"
    );
    let after = pooled.as_root(&ledger);
    println!("READ greeter: the ledger after two starts\n{after}");
    assert_eq!(before, after);
    // The policy's first wait may have run out over the two starts: then
    // the attempt after them fails, the run's sixth, and the next waits
    // twice as long. A ledger begun anew would let both fail.
    let said = a_wrong_password_asked(&pooled);
    let said = if said.contains(&locked) {
        said
    } else {
        assert!(said.contains(&failed), "{said}");
        a_wrong_password_asked(&pooled)
    };
    assert!(said.contains(&locked), "{said}");
}

/// The login daemon's unit ordered after each of its places' mounts and
/// requiring it, each place a dataset mounted there: the daemon starts
/// once its places are on their datasets and stops before they are
/// unmounted, so that what it writes at its stop reaches them (the
/// coordinator's ruling of 2027-01-02 09:24; throttleclocks' note of
/// 2027-01-01 19:21) -- by `RequiresMountsFor=`, no state directory.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_daemon_waits_for_its_places(pooled: &Pooled) {
    let shown = pooled.as_root(&format!(
        "printf 'After=%s\\nRequires=%s\\n' \"$(systemctl show -p After --value {DAEMON})\" \
         \"$(systemctl show -p Requires --value {DAEMON})\"; \
         for place in /var/lib/atomos-persons /var/lib/atomos-login; do \
         printf 'mount=%s %s\\n' \"$(systemd-escape -p --suffix=mount \"$place\")\" \
         \"$(findmnt -n -o FSTYPE --mountpoint \"$place\")\"; done"
    ));
    println!("READ greeter: the login daemon's places' mounts\n{shown}");
    // Each unit as systemd says it, a name that holds a backslash quoted
    // and the backslash doubled: `"var-lib-atomos\\x2dlogin.mount"`.
    let words = |property: &str| -> Vec<String> {
        shown_property(&shown, property)
            .split(' ')
            .map(|word| word.trim_matches('"').replace("\\\\", "\\"))
            .collect()
    };
    let (after, requires) = (words("After"), words("Requires"));
    let mounts: Vec<&str> = shown
        .lines()
        .filter_map(|line| line.strip_prefix("mount="))
        .collect();
    assert_eq!(mounts.len(), 2, "{shown}");
    for mount in mounts {
        let (unit, kind) = mount.split_once(' ').unwrap_or((mount, ""));
        assert_eq!(kind, "zfs", "{shown}");
        assert!(after.iter().any(|word| word == unit), "{unit}: {shown}");
        assert!(requires.iter().any(|word| word == unit), "{unit}: {shown}");
    }
}

/// The file in a person's home the breaker gives the daemon's program as
/// its attempts.
fn breaker_s_file() -> String {
    format!("/home/{PERSON}/attempts-of-a-breaker")
}

/// What the breaker provokes, by the daemon's profile: the read of the
/// file in the person's home and of the home itself, the directory the
/// attempts' file is kept in, and of the kernel's highest capability's
/// number, which the program reads as its own process where its unit does
/// not run it.
fn breaker_s_refusals() -> [atomos_test_world::refusal::Borne; 3] {
    let profile = DAEMON.trim_end_matches(".service");
    [
        breaker_s_file(),
        format!("/home/{PERSON}/"),
        "/proc/sys/kernel/cap_last_cap".to_owned(),
    ]
    .map(|read| {
        // AppArmor's record names the program by its command, the daemon's
        // name, which its profile's is too.
        atomos_test_world::refusal::Borne::of(profile, "apparmor", profile, &format!("open {read}"))
            .expect("an enforcer's refusal")
    })
}

/// The daemon's program, under the daemon's profile, made to read a file in
/// a person's home as its attempts (coretech-r116 B116-1's breaker). It runs
/// as the person herself, whose own home her file permissions let her read:
/// the profile alone refuses it, not the file's mode, and not a capability
/// root would need to enter her home. Its socket is bound in a directory
/// made hers in the daemon's runtime directory, which the profile lets it
/// bind in. Its own word that the attempts could not be read, and the
/// kernel's record of the refusal (the journal's, as every `AppArmor`
/// record the tests read), by the profile and the file, are awaited.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn a_daemon_reading_a_person_s_home_is_refused(seated: &Seated) {
    const BREAKER: &str = "atomos-login-breaker.service";
    let profile = DAEMON.trim_end_matches(".service");
    let home_file = breaker_s_file();
    let place = "/run/atomos-login/breaker";
    let seconds = Timeout::Answer.duration().as_secs();
    let after = cursor(seated);
    let said = seated.as_root(&format!(
        "printf '' > {home_file} && chown {PERSON}: {home_file} && \
         mkdir -m 0700 {place} && chown {PERSON}: {place} && \
         systemd-run --quiet --unit={BREAKER} -p User={PERSON} \
         -p AppArmorProfile={profile} {served} || exit 1\n\
         coproc journal {{ exec journalctl -b -q --no-pager -o cat -f \
         --after-cursor='{after}' _SYSTEMD_UNIT={BREAKER}; }}\n\
         timeout {seconds} grep -m 1 -F -e 'could not be read' <&\"${{journal[0]}}\"; \
         found=$?\n\
         kill \"$journal_PID\"\n\
         systemctl stop {BREAKER}; rm -r {place} {home_file}\n\
         journalctl -b -q --no-pager -o cat --after-cursor='{after}' | \
         grep -F 'apparmor=\"DENIED\"' | grep -F 'profile=\"{profile}\"' | \
         grep -F 'name=\"{home_file}\"'\n\
         exit $found",
        served = login_served(
            &format!("{place}/socket"),
            &home_file,
            &format!("{place}/offline")
        ),
    ));
    println!("READ greeter: a daemon reading a person's home\n{said}");
    assert!(said.contains(&home_file), "{said}");
    assert!(
        said.lines().any(|line| line.contains("apparmor=\"DENIED\"")
            && line.contains(&format!("profile=\"{profile}\""))
            && line.contains(&format!("name=\"{home_file}\""))),
        "{said}"
    );
}

/// The login daemon's own unit, as the image lays it and systemd reads it:
/// up at boot, said ready once it serves (`Type=notify`), as its account,
/// in `shadow` and `tss` by its unit alone, the persons' records and its
/// attempts each in a state directory of its own alone, the TPM in its
/// role (`tss`, `/dev/tpmrm0`),
/// none of its memory to a swap device or the kernel's compressed
/// cache of one, no core of it, and its process under its own profile,
/// enforced.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_login_daemon_s_unit(seated: &Seated) {
    let shown = seated.as_root(&format!(
        "systemctl show {DAEMON} -p ActiveState -p Type -p User -p MemorySwapMax \
         -p MemoryZSwapMax -p LimitCORE -p StateDirectory -p ReadWritePaths \
         -p RequiresMountsFor -p RuntimeDirectory -p PrivatePIDs -p SupplementaryGroups -p DeviceAllow; \
         printf 'Confined=%s\\n' \"$(cat /proc/$(systemctl show -p MainPID --value \
         {DAEMON})/attr/apparmor/current)\"; \
         id -nG atomos-login"
    ));
    println!("READ greeter: the login daemon's unit\n{shown}");
    for (property, value) in [
        ("ActiveState", "active"),
        ("Type", "notify"),
        ("User", "atomos-login"),
        ("MemorySwapMax", "0"),
        ("MemoryZSwapMax", "0"),
        ("LimitCORE", "0"),
        // Its two places by their paths, whose mounts it requires (the
        // coordinator's ruling of 2027-01-02 09:24).
        (
            "ReadWritePaths",
            "/var/lib/atomos-persons /var/lib/atomos-login",
        ),
        ("SupplementaryGroups", "shadow tss"),
        ("RuntimeDirectory", "atomos-login"),
        ("PrivatePIDs", "no"),
        // Under its own profile, enforced: the kernel's word of the
        // process.
        ("Confined", "atomos-login (enforce)"),
    ] {
        assert_eq!(shown_property(&shown, property), value, "{shown}");
    }
    // No state directory, which would give its places their owner and
    // mode again at its start: systemd says an empty one, or nothing.
    assert!(
        !shown.lines().any(|line| line
            .strip_prefix("StateDirectory=")
            .is_some_and(|said| !said.is_empty())),
        "{shown}"
    );
    // Both places among the paths whose mounts it requires, which systemd
    // says in its own order, beside its runtime directory's, which it adds
    // by itself.
    let required: Vec<&str> = shown_property(&shown, "RequiresMountsFor")
        .split(' ')
        .collect();
    for place in ["/var/lib/atomos-persons", "/var/lib/atomos-login"] {
        assert!(required.contains(&place), "{place}: {shown}");
    }
    // The TPM among its devices: systemd says each on a line of its own,
    // the baseline's first.
    assert!(
        shown
            .lines()
            .any(|line| line == "DeviceAllow=/dev/tpmrm0 rw"),
        "{shown}"
    );
    // The account in no group but its own: `shadow` and `tss` are its
    // unit's.
    assert_eq!(shown.lines().last(), Some("atomos-login"), "{shown}");
}

/// The login screen and its compositor started by their units, the
/// person's session stopped and the login screen's compositor started by
/// root ([`the_login_screen_started_by_root`]) -- and the login daemon's
/// own unit up since the boot: the compositor's session, the login screen's
/// group and owner, and their words of each other, held. The greeter
/// account's id, the login screen's process and the compositor's.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn greeter_started(seated: &Seated) -> (u32, String, String) {
    let screen = login_screen_unit();
    // The login daemon's own unit, its detail raised as a machine's image
    // raises a component's, by systemd's one signal (decision 0352): whom
    // it answers, said once a connection, is said at debug alone.
    seated.as_root(&format!(
        "mkdir -p /run/systemd/system/{DAEMON}.d && \
         printf '[Service]\\nEnvironment={}=1\\n' > /run/systemd/system/{DAEMON}.d/50-detail.conf && \
         systemctl daemon-reload && systemctl restart {DAEMON}",
        atomos_journal::detail::SIGNAL
    ));
    // The person's session stopped, and the login screen started by root.
    let back = cursor(seated);
    the_login_screen_started_by_root(seated.port(), seated.root());
    let started = journal_awaited(seated, &back, "the greeter is served, process ");
    assert!(started.contains(&screen), "{started}");
    let uid = greeter_uid(seated);
    let start = back;
    let (screen_pid, compositor_pid) = main_pids(seated);

    // The compositor leads a session of the greeter class on the second
    // console, the first the session's that opens at boot, opened through the login screen's PAM service as its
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
        "TTY=tty2".to_owned(),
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
    // Its starts counted from here: the compositor's start asks the login
    // screen's while it waits to start again, which systemd counts as a
    // start and then restarts it at once, a second one -- two of its three
    // in a minute, beside the boot's start and the one after her session's end.
    seated.as_root(&format!("systemctl reset-failed {screen}"));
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
/// a minute are spent, and failed then, its compositor stopped with it and
/// the consoles put back on the screen by its own failure (decisions-r84
/// R84-3: no way in follows, atomos Setup the one way out).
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
    // Its own failure starts the consoles' unit (its `OnFailure=`), its
    // compositor's stop none.
    let consoles = journal_awaited(seated, &spent, "Triggering OnFailure= dependencies");
    assert!(consoles.contains(&screen), "{consoles}");
    let ended = unit_state(seated, &screen);
    assert_eq!(shown_property(&ended, "ActiveState"), "failed");
    assert_eq!(shown_property(&ended, "Result"), "signal");
    let ended = unit_state(seated, COMPOSITOR);
    assert_eq!(shown_property(&ended, "ActiveState"), "inactive");
    assert_eq!(shown_property(&ended, "Result"), "success");
}
