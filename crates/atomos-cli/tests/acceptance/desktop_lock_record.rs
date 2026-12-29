// SPDX-License-Identifier: Apache-2.0

//! A crash is no way past the lock, and the lock's record is no person's
//! to reach (the security review's S3, decision 0365), held on a desktop
//! machine: the compositor killed by its person comes back as its record
//! says, and nothing of hers reaches the record, the session's seat while
//! its compositor holds it, or a new run of the session's unit.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_journal::message::compositor::{
    COMPOSITOR_SERVING, COMPOSITOR_STARTS_LOCKED, COMPOSITOR_STARTS_UNLOCKED,
};
use atomos_peer::session::OWN_SESSION;
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::compositor;
use super::desktop::{as_ada, instances_of, unit_property};
use super::graphics_device::SYSTEM_BUS_CLIENT;
use super::login::logged_in;

/// What `ada` -- any program of hers -- tries on the running machine to
/// reach the lock's record or the session's seat (decision 0365), each way
/// on a line of its own with what refused it: the compositor's program's
/// mode and owner, and its bytes read; the compositor's descriptors
/// listed, its record -- at 3 in a compositor systemd started again --
/// opened anew for writing, its memory opened; systemd's descriptors
/// listed; a compositor of her own started, as the session's compositor
/// is, its last line of error and its exit status;
/// the session's unit restarted, its failure reset and the unit started,
/// each with its exit status and what systemctl said; and the unit's main
/// process before all this and after it.
const REACHING_THE_RECORD: &str = "\
    pid=$(systemctl show -p MainPID --value atomos-desktop.service); \
    stat -c 'program %a %U' /usr/lib/atomos/atomos-compositor; \
    echo \"read $( (cat /usr/lib/atomos/atomos-compositor > /dev/null) 2>&1)\"; \
    echo \"descriptors $( (ls /proc/$pid/fd > /dev/null) 2>&1)\"; \
    echo \"record $( (: 9<> /proc/$pid/fd/3) 2>&1)\"; \
    echo \"memory $( (: 9<> /proc/$pid/mem) 2>&1)\"; \
    echo \"manager $( (ls /proc/1/fd > /dev/null) 2>&1)\"; \
    runtime=$(mktemp -d); \
    second=$(RUNTIME_DIRECTORY=$runtime timeout 60 \
        /usr/lib/atomos/atomos-compositor --device /dev/dri/card0 2>&1); \
    echo \"second $? $(printf '%s\\n' \"$second\" | grep '^<3>' | tail -n 1)\"; \
    printf '%s\\n' \"$second\" | grep -c '^<6>\\[[a-z-]*\\] serving ' | sed 's/^/served /'; \
    rm -r \"$runtime\"; \
    for asked in restart reset-failed start; do \
        told=$(systemctl --no-ask-password \"$asked\" atomos-desktop.service 2>&1); \
        echo \"$asked $? $told\"; \
    done; \
    echo \"main $pid $(systemctl show -p MainPID --value atomos-desktop.service)\"";

/// No program of the person's reaches the lock's record, nor takes the
/// session's seat from its compositor while it holds it (that, asked of
/// the session itself, is
/// `nothing_of_the_control_is_another_program_s_of_hers`'s), nor begins a
/// new run of the session's unit (decision 0365), on the running machine,
/// once its compositor was started again and holds the record systemd
/// handed it at 3: the compositor's program is executable and not readable
/// by `ada`, root's; its descriptors -- the record among them -- and its
/// memory are refused to her for want of permission, and so are systemd's;
/// a compositor of her own ends without serving, as the one session it may
/// take the control of is the one it runs in -- her login's, on no seat
/// (decision 0365, amended 2026-12-28); the unit's restart, the reset of
/// its failure and its start, by which a new run with no record would
/// begin, are refused to her; and the session's compositor serves on,
/// never started again.
///
/// A regression net, not the proof of the change: these probes run long
/// after the compositor made itself undumpable by its own call, so the
/// descriptors and the record are refused on a readable program too, its
/// memory by Yama's `ptrace_scope` -- 1 on a machine with a desktop session
/// (`hardening:ptrace`, Q-577), under which a process attaches only to what
/// it started, or to what runs in a user namespace it holds
/// `CAP_SYS_PTRACE` in, and PID 1 started the compositor in the machine's
/// -- and
/// systemd's by its owner, root. Of these lines only the program's mode
/// and its bytes refused tell the change apart. The moment between the
/// exec and the program's first instruction, in which the record would
/// fall to her, is held open by the compositor's program tests alone
/// (`tests/program.rs`, with their breaker on a readable program).
pub(crate) fn no_program_of_hers_reaches_the_lock_s_record(port: u16, key: &Path) {
    let before = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read");
    let (_, said) = logged_in(port, key, REACHING_THE_RECORD);
    let tried = |way: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(&format!("{way} ")))
            .unwrap_or_else(|| panic!("{way} not tried: {said}"))
            .trim()
            .to_owned()
    };
    assert_eq!(tried("program"), "711 root", "{said}");
    for way in ["read", "descriptors", "record", "memory", "manager"] {
        let refused = tried(way);
        assert!(
            refused.ends_with("Permission denied"),
            "{way} was not refused for want of permission: {refused}\n{said}"
        );
    }
    let second = tried("second");
    // Her own compositor takes the session it runs in, her login's, which
    // is on no seat: it never names the session's.
    assert!(
        second.starts_with("1 <3>") && second.ends_with("the session is on no seat"),
        "a second compositor of hers did not end for want of a seat of its own: \
         {second}\n{said}"
    );
    assert_eq!(tried("served"), "0", "{said}");
    // systemctl's exit status for a job refused is the LSB init scripts'
    // "insufficient privilege", 4; a call that starts no job fails with 1.
    for (asked, status, what) in [
        ("restart", 4, "restart atomos-desktop.service"),
        (
            "reset-failed",
            1,
            "reset failed state of unit atomos-desktop.service",
        ),
        ("start", 4, "start atomos-desktop.service"),
    ] {
        assert_eq!(
            tried(asked),
            format!("{status} Failed to {what}: Access denied"),
            "the unit's {asked} was not refused her\n{said}"
        );
    }
    let main = tried("main");
    let (was, is) = main.split_once(' ').unwrap_or((&main, ""));
    assert_eq!(
        was, is,
        "the session's compositor was started again: {said}"
    );
    let after = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read again");
    for line in ["NFileDescriptorStore=1", "ActiveState=active"] {
        assert!(after.lines().any(|kept| kept == line), "{line}: {after}");
    }
    let restarts = |read: &str| {
        read.lines()
            .find(|line| line.starts_with("NRestarts="))
            .map(str::to_owned)
    };
    assert_eq!(restarts(&after), restarts(&before), "{after}");
    println!("the lock's record out of ada's reach; a second compositor of hers: {second}");
}

/// What `ada` reads of the session's unit: what systemd keeps for its
/// compositor across a restart, and how often it was started again.
const THE_UNIT_S_STORE: &str = "systemctl show -p FileDescriptorStoreMax -p NFileDescriptorStore \
     -p NRestarts -p ActiveState atomos-desktop.service";

/// A crash is no way past the lock (the security review's S3), and none
/// into it either, held on the machine: systemd keeps the compositor's
/// record of its lock -- one descriptor, in the session unit's store of
/// one -- and the compositor killed by `SIGKILL`, by `ada` whose process it is,
/// is started again, takes the record back, says that it starts unlocked
/// as the session was -- an entry of [`COMPOSITOR_STARTS_UNLOCKED`] more,
/// none of [`COMPOSITOR_STARTS_LOCKED`] --, and keeps the record; the screen shows the session
/// again, not a lock's solid colour. The case of a session killed while
/// locked needs a lock client on the machine (roadmap M22.109); the
/// compositor's own tests hold it (`tests/lock.rs`).
pub(crate) fn a_killed_compositor_takes_its_lock_s_record_back(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    // The session's own picture before the kill: its top bar drawn across
    // its background, and no window, as the session opens no app at login
    // -- waited for, as the bar's clock may change.
    let before = super::desktop_shell::bar_drawn(
        machine,
        "the session's own picture before its compositor is killed",
    );
    let kept = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read");
    for line in [
        "FileDescriptorStoreMax=1",
        "NFileDescriptorStore=1",
        "ActiveState=active",
    ] {
        assert!(kept.lines().any(|kept| kept == line), "{line}: {kept}");
    }
    let restarts = |said: &str| {
        unit_property(said, "NRestarts")
            .and_then(|count| count.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("no restarts said: {said}"))
    };
    let first = restarts(&kept);
    let starts = [&COMPOSITOR_STARTS_UNLOCKED, &COMPOSITOR_STARTS_LOCKED];
    let started = compositor::read_by_root(port, root, &starts)
        .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let unlocked = instances_of(&started, &COMPOSITOR_STARTS_UNLOCKED);
    as_ada(
        port,
        key,
        "kill -KILL \"$(systemctl show -p MainPID --value atomos-desktop.service)\"",
        "the compositor killed",
    );
    let again_started = compositor::awaited(
        machine,
        (port, root),
        &starts,
        Timeout::Boot.duration(),
        |entries| instances_of(entries, &COMPOSITOR_STARTS_UNLOCKED) > unlocked,
    );
    assert_eq!(
        instances_of(&again_started, &COMPOSITOR_STARTS_LOCKED),
        instances_of(&started, &COMPOSITOR_STARTS_LOCKED),
        "{}",
        compositor::Listing(&again_started)
    );
    let again = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read again");
    assert_eq!(restarts(&again), first + 1, "{again}");
    for line in ["NFileDescriptorStore=1", "ActiveState=active"] {
        assert!(again.lines().any(|kept| kept == line), "{line}: {again}");
    }
    // The session's own picture, its top bar drawn over its background by
    // the shell the session starts again for the new compositor, as before
    // -- never the one colour of a lock held by no lock screen, which is
    // the background's alone, and which a locked compositor never leaves.
    let (colour_before, share_before) = before.commonest();
    let (colour, share) = super::desktop_shell::bar_drawn(
        machine,
        "the session's own picture once its compositor was killed and is back",
    )
    .commonest();
    println!(
        "killed and back: the commonest colour {colour:?} at {share:.3} of the screen, \
         {colour_before:?} at {share_before:.3} before"
    );
}

/// How long, in seconds, [`TAKER`] holds a control logind gave it before it
/// lets it go: long enough for the session's compositor, started again, to
/// reach logind and say what it was answered.
const TAKER_HOLDS: u32 = 8;

/// What `ada` -- any program of hers -- runs to take the seat of the
/// session the compositor is started again in (decision 0365, "Not closed
/// by this decision"), after [`SYSTEM_BUS_CLIENT`]: it listens on the
/// system bus for logind's `SessionNew`, and once the bus has its rule it
/// kills the compositor whose process its first word names; the moment
/// logind announces the session systemd opens for the compositor's
/// successor, it asks logind for that session's control (`TakeControl`,
/// without force). It says, each with the machine's uptime, what logind
/// answered, the session's PAM service, and -- where it was given the
/// control -- what logind answered its ask for the session's card
/// (`TakeDevice`, the device numbers of `/dev/dri/card0`), the device a
/// compositor draws the screen with; it holds what it was given for its
/// second word's seconds, and ends, which lets it go.
const TAKER: &str = r#"
sub now { open(my $u, '<', '/proc/uptime') or return '?'; (split / /, scalar <$u>)[0] }
sub say_ { printf "taker: %s at uptime %s\n", $_[0], now() }
my ($compositor, $holds) = @ARGV;
call('/org/freedesktop/DBus', 'org.freedesktop.DBus', 'Hello', 'org.freedesktop.DBus', '', '');
my $rule = '';
str_(\$rule, "type='signal',sender='org.freedesktop.login1',path='/org/freedesktop/login1',interface='org.freedesktop.login1.Manager',member='SessionNew'");
say_('listens for SessionNew: ' . call('/org/freedesktop/DBus', 'org.freedesktop.DBus', 'AddMatch', 'org.freedesktop.DBus', 's', $rule));
kill('KILL', $compositor) or die "taker: kill $compositor: $!\n";
say_("her compositor $compositor killed");
my ($id, $path);
until (defined $path) {
    my ($type, $fields, $body) = message();
    next unless $type == 4 && index($fields, "SessionNew\0") >= 0;
    my $length = unpack('V', $body);
    $id = substr($body, 4, $length);
    my $at = 4 + $length + 1;
    $at += (-$at) % 4;
    $path = substr($body, $at + 4, unpack('V', substr($body, $at, 4)));
}
my $session = 'org.freedesktop.login1.Session';
my $taken = call($path, $session, 'TakeControl', 'org.freedesktop.login1', 'b', pack('V', 0));
say_("session $id announced; TakeControl $taken");
my $asked = '';
str_(\$asked, $session);
str_(\$asked, 'Service');
my ($got, $value) = call($path, 'org.freedesktop.DBus.Properties', 'Get', 'org.freedesktop.login1', 'ss', $asked);
say_('the session\'s service ' . ($got eq 'returned' ? substr($value, 8, unpack('V', substr($value, 4, 4))) : $got));
exit 0 unless $taken eq 'returned';
my $card = (stat('/dev/dri/card0'))[6] // die "taker: /dev/dri/card0: $!\n";
my ($major, $minor) = (($card >> 8) & 0xfff, ($card & 0xff) | (($card >> 12) & 0xfff00));
say_("TakeDevice $major:$minor " . call($path, $session, 'TakeDevice', 'org.freedesktop.login1', 'uu', pack('VV', $major, $minor)));
sleep $holds;
say_("lets the control go after $holds s");
"#;

/// The seat of the session its compositor is started in again is that
/// compositor's alone (decision 0365, "Not closed by this decision";
/// roadmap M22.109): a program of `ada`'s, [`TAKER`], that listens for
/// logind's announcement of a new session, kills her compositor, and asks
/// for the new session's control the moment it is announced, before the
/// successor can, is refused by the system bus -- `AccessDenied`, by the
/// bus's policy, which lets `TakeControl` through on the caller's own
/// session alone, whoever reaches logind first -- and the session's compositor,
/// started again, takes the control and serves.
///
/// Red where any process of the session's person may take the control of
/// a session nobody controls (logind's own rule, `TakeControl` without
/// force): the program is given the control, and with it the session's
/// card, and the successor is refused the control it needs to serve.
pub(crate) fn the_seat_of_a_restarted_session_is_its_compositor_s_alone(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let started = compositor::read_by_root(port, root, &[&COMPOSITOR_SERVING])
        .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let served = instances_of(&started, &COMPOSITOR_SERVING);
    let (ran, said) = logged_in(
        port,
        key,
        &format!(
            "perl - \"$(systemctl show -p MainPID --value atomos-desktop.service)\" \
             {TAKER_HOLDS} <<'TAKER'\n{SYSTEM_BUS_CLIENT}{TAKER}\nTAKER\n"
        ),
    );
    // The session's compositor serves again: an entry of
    // [`COMPOSITOR_SERVING`] more, read by root as its lines come on the
    // console.
    let again = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_SERVING],
        Timeout::Boot.duration(),
        |entries| instances_of(entries, &COMPOSITOR_SERVING) > served,
    );
    let lines = compositor::Listing(&again);
    println!("ada's taker:\n{said}\nthe session meanwhile:\n{lines}");
    assert!(ran, "ada's taker did not run to its end: {said}");
    let told = |what: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix("taker: ")?.strip_prefix(what))
            .map_or_else(
                || panic!("the taker never said {what:?}: {said}"),
                str::trim,
            )
    };
    assert!(
        told("listens for SessionNew: ").starts_with("returned"),
        "{said}"
    );
    assert!(
        told("her compositor ").contains(" killed at uptime "),
        "{said}"
    );
    assert!(
        told("the session's service ").starts_with("atomos-desktop at uptime "),
        "the taker raced for another session than the one opened for the compositor: {said}"
    );
    let taken = said
        .lines()
        .find_map(|line| line.split_once("; TakeControl ").map(|(_, taken)| taken))
        .unwrap_or_else(|| panic!("the taker never asked for the control: {said}"));
    assert!(
        taken.starts_with("failed:") && taken.contains("org.freedesktop.DBus.Error.AccessDenied"),
        "a program of hers was given the control of the session her compositor was started \
         again in, which the compositor's alone may have: {taken}\n{said}\n{lines}"
    );
    assert!(
        instances_of(&again, &COMPOSITOR_SERVING) > served,
        "the session's compositor did not serve again:\n{lines}"
    );
}

/// What `ada` -- any program of hers -- asks of the session her compositor
/// controls, after [`SYSTEM_BUS_CLIENT`]: the session in front of `seat0`
/// (its `ActiveSession`), and on it each method logind answers a session's
/// controller -- `ReleaseControl`, `SetType` to `x11`, `TakeDevice` of the
/// card (`/dev/dri/card0`'s numbers) -- and `TakeControl`, each with what
/// it was answered.
const CONTROL_ASKER: &str = r#"
sub say_ { printf "asker: %s\n", $_[0] }
call('/org/freedesktop/DBus', 'org.freedesktop.DBus', 'Hello', 'org.freedesktop.DBus', '', '');
my $asked = '';
str_(\$asked, 'org.freedesktop.login1.Seat');
str_(\$asked, 'ActiveSession');
my ($got, $value) = call('/org/freedesktop/login1/seat/seat0', 'org.freedesktop.DBus.Properties', 'Get', 'org.freedesktop.login1', 'ss', $asked);
die "asker: no session in front: $got\n" unless $got eq 'returned';
# A variant of (so): its signature in 6 bytes, the structure at 8 -- the
# ID's length, the ID, and the path's length at the next multiple of 4.
my $length = unpack('V', substr($value, 8, 4));
my $at = 12 + $length + 1;
$at += (-$at) % 4;
my $path = substr($value, $at + 4, unpack('V', substr($value, $at, 4)));
say_('session ' . substr($value, 12, $length) . " at $path");
my $session = 'org.freedesktop.login1.Session';
my $card = (stat('/dev/dri/card0'))[6] // die "asker: /dev/dri/card0: $!\n";
my ($major, $minor) = (($card >> 8) & 0xfff, ($card & 0xff) | (($card >> 12) & 0xfff00));
my $type = '';
str_(\$type, 'x11');
say_('ReleaseControl ' . call($path, $session, 'ReleaseControl', 'org.freedesktop.login1', '', ''));
say_('SetType ' . call($path, $session, 'SetType', 'org.freedesktop.login1', 's', $type));
say_('TakeDevice ' . call($path, $session, 'TakeDevice', 'org.freedesktop.login1', 'uu', pack('VV', $major, $minor)));
say_('TakeControl ' . call($path, $session, 'TakeControl', 'org.freedesktop.login1', 'b', pack('V', 0)));
"#;

/// Nothing of a session's control is a program of its person's to use
/// while the session's compositor holds it (decision 0365, amended
/// 2026-12-28): a program of `ada`'s, [`CONTROL_ASKER`], asks on her
/// session in front each method logind answers the session's controller
/// alone -- letting the control go, changing the session's type, taking
/// its card -- and logind refuses each as she is not in control; and the
/// control itself, which the bus refuses her on any session but the one
/// she asks from. The session's compositor serves on: its process the
/// same before and after, and the session's type `wayland`. And the
/// session her programs run in, her SSH login's, is on no seat: `self`
/// names no seat's session for any program of hers there (decision 0365,
/// "What it rests on", its second premise).
pub(crate) fn nothing_of_the_control_is_another_program_s_of_hers(port: u16, key: &Path) {
    let (ran, said) = logged_in(
        port,
        key,
        &format!(
            "before=$(systemctl show -p MainPID --value atomos-desktop.service); \
             perl - <<'ASKER'\n{SYSTEM_BUS_CLIENT}{CONTROL_ASKER}\nASKER\n\
             echo \"main $before $(systemctl show -p MainPID --value atomos-desktop.service)\"; \
             loginctl show-session -p Type \
             \"$(loginctl show-seat seat0 -p ActiveSession --value)\"; \
             echo \"her own session's seat $(busctl --system get-property \
             org.freedesktop.login1 {OWN_SESSION} org.freedesktop.login1.Session Seat 2>&1)\""
        ),
    );
    println!("ada's asker:\n{said}");
    assert!(ran, "ada's asker did not run to its end: {said}");
    let told = |what: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix("asker: ")?.strip_prefix(what))
            .map_or_else(
                || panic!("the asker never said {what:?}: {said}"),
                str::trim,
            )
    };
    for method in ["ReleaseControl ", "SetType ", "TakeDevice "] {
        assert!(
            told(method).starts_with("failed:")
                && told(method).contains("org.freedesktop.login1.NotInControl"),
            "{method}was not refused her as not in control: {said}"
        );
    }
    assert!(
        told("TakeControl ").contains("org.freedesktop.DBus.Error.AccessDenied"),
        "{said}"
    );
    let main = said
        .lines()
        .find_map(|line| line.strip_prefix("main "))
        .unwrap_or_else(|| panic!("no main process said: {said}"));
    let (was, is) = main.split_once(' ').unwrap_or((main, ""));
    assert_eq!(
        was, is,
        "the session's compositor was started again: {said}"
    );
    assert!(said.lines().any(|line| line == "Type=wayland"), "{said}");
    // No seat: an empty name and logind's root for its object.
    assert!(
        said.lines()
            .any(|line| line == "her own session's seat (so) \"\" \"/\""),
        "her SSH login's session is on a seat: {said}"
    );
}
