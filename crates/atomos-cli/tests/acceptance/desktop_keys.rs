// SPDX-License-Identifier: Apache-2.0

//! A person signing in at the login screen by the keys she types (roadmap
//! M22.17): her password typed, a wrong one first, and the login daemon's
//! word of each; the password policy's wait shown and waited out; and the
//! refusal each authentication through the daemon provokes, which every
//! test that authenticates through it declares.

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::desktop::{PERSON, first_screen_that, settled};

/// The login screen, started by root over SSH: [`PERSON`]'s session, which
/// the machine opens as it starts, stopped, and the login screen's
/// compositor's unit started, with the login screen bound to it -- on the
/// second console, which its holder brings to the front. The machine
/// starts to its login screen only once persons have their ways to sign in
/// (07-setuppersons; decisions-r110 R110-1), and the product has no mode
/// of a test's: root's act stands in for that start.
pub(crate) fn the_login_screen_started_by_root(port: u16, root: &Path) {
    super::pooled::as_root(
        port,
        root,
        &format!(
            "systemctl stop {} && systemctl start {}.service",
            atomos_config::schema::desktop::session_unit(PERSON),
            atomos_modules::desktop::GREETER_SESSION,
        ),
    );
}

/// `text` typed on `machine`'s keyboard, a key a character, then Enter.
pub(crate) fn typed(machine: &Machine, text: &str) {
    let keys: Vec<String> = text
        .chars()
        .map(|character| match character {
            ' ' => "spc".to_owned(),
            other => other.to_string(),
        })
        .chain(["ret".to_owned()])
        .collect();
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    machine
        .press(&keys)
        .unwrap_or_else(|error| panic!("typed: {}", atomos_error::said(&error)));
}

/// The password a test gives [`PERSON`] where she signs in by her keys
/// ([`signed_in_by_her_keys`]): words and spaces, which QEMU types key by
/// key.
pub(crate) const HER_PASSWORD: &str = "ada signs in at her login screen";

/// A password that is not hers: one letter off [`HER_PASSWORD`].
pub(crate) const NOT_HER_PASSWORD: &str = "ada signs in at her login scream";

/// What the login daemon, the login screen and its compositor, and systemd
/// of their units and of [`PERSON`]'s, wrote after the journal's cursor
/// `after`: the first line that holds `needle`, the journal followed as it
/// is written and given up after an answer's time (`Timeout::Answer`).
fn written_after(port: u16, root: &Path, after: &str, needle: &str) -> String {
    let seconds = Timeout::Answer.duration().as_secs();
    let units = [
        atomos_config::expectations::LOGIN_UNIT.to_owned(),
        atomos_login::caller::greeter_unit(),
        format!("{}.service", atomos_modules::desktop::GREETER_SESSION),
        atomos_config::schema::desktop::session_unit(PERSON),
    ]
    .iter()
    .flat_map(|unit| [format!("_SYSTEMD_UNIT={unit}"), format!("UNIT={unit}")])
    // And the compositors' own lines, whose processes are in their
    // sessions' scopes, which journald names them by, not in their units.
    .chain(std::iter::once(
        "SYSLOG_IDENTIFIER=atomos-compositor".to_owned(),
    ))
    .collect::<Vec<_>>()
    .join(" + ");
    // Within single quotes, a single quote is ended, escaped and begun
    // again.
    let quoted = needle.replace('\'', "'\\''");
    super::pooled::as_root(
        port,
        root,
        &format!(
            "coproc journal {{ exec journalctl -b -q --no-pager -o cat -f \
             --after-cursor='{after}' {units}; }}\n\
             timeout {seconds} grep -m 1 -F -e '{quoted}' <&\"${{journal[0]}}\"; found=$?\n\
             kill \"$journal_PID\"\n\
             exit $found"
        ),
    )
}

/// The journal's cursor now: what [`written_after`] reads after.
fn the_journal_s_cursor(port: u16, root: &Path) -> String {
    let said = super::pooled::as_root(
        port,
        root,
        "journalctl -b -n 1 --no-pager --show-cursor -o cat",
    );
    said.lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("no cursor in:\n{said}"))
        .to_owned()
}

/// What [`signed_in_by_her_keys`] read: the login daemon's word of the
/// wrong password and of hers, her unit's state after the wrong one, and
/// systemd's and logind's word of her session and the login screen's
/// compositor once she is in.
#[derive(Debug)]
pub(crate) struct SignedIn {
    /// The daemon's line of the wrong password.
    pub(crate) refused: String,
    /// Her session's unit's state after it.
    pub(crate) after_the_wrong: String,
    /// The daemon's line of hers.
    pub(crate) authenticated: String,
    /// Her unit's state, her session's, and the login screen's
    /// compositor's.
    pub(crate) session: String,
    /// The login daemon's file of attempts after the wrong password: its
    /// mode, owner and group.
    pub(crate) attempts: String,
    /// The gap of decision 0269's order, in microseconds: from her
    /// session's unit active up to the login screen's compositor's end, by
    /// systemd's own monotonic timestamps -- positive where her session is
    /// up before the login screen goes.
    pub(crate) gap: i64,
}

/// [`PERSON`] signed in at the login screen as a person does, on a machine
/// that opened her session as it started: her password set by root to
/// [`HER_PASSWORD`], her session ended and the login screen started by root
/// ([`the_login_screen_started_by_root`]), her name chosen by Enter,
/// [`NOT_HER_PASSWORD`] typed and refused, and [`HER_PASSWORD`] typed: each by
/// the machine's keyboard once the screen is still -- the login screen's
/// list, then its prompt drawn, each picture kept among the machine's files
/// --, each awaited by the daemon's own word in the journal, and her session
/// by the login screen's compositor's end, which follows it.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn signed_in_by_her_keys(machine: &Machine, port: u16, root: &Path) -> SignedIn {
    let unit = atomos_config::schema::desktop::session_unit(PERSON);
    let compositor = format!("{}.service", atomos_modules::desktop::GREETER_SESSION);
    super::pooled::as_root(
        port,
        root,
        &format!("printf '%s\\n' '{PERSON}:{HER_PASSWORD}' | chpasswd"),
    );
    let back = the_journal_s_cursor(port, root);
    the_login_screen_started_by_root(port, root);
    // The login screen's window shown, and its content revealed, by its
    // compositor's word: keys pressed before go to no window.
    written_after(port, root, &back, "the content was revealed");
    // And the screen still, the list drawn with the focus on its first
    // row: what the person sees before she presses a key. Kept among the
    // machine's files, which a failed run keeps.
    let list = settled(machine, "the login screen's list");
    machine
        .keep(&list, "signed-in-by-her-keys-1-list.ppm")
        .unwrap_or_else(|why| panic!("the picture of the list: {why}"));
    // Her name, the first of the list, which holds the keys; the prompt
    // drawn and still; then a wrong password.
    let wrong = the_journal_s_cursor(port, root);
    typed(machine, "");
    let prompt = settled(machine, "the login screen's prompt");
    machine
        .keep(&prompt, "signed-in-by-her-keys-2-prompt.ppm")
        .unwrap_or_else(|why| panic!("the picture of the prompt: {why}"));
    typed(machine, NOT_HER_PASSWORD);
    let refused = written_after(
        port,
        root,
        &wrong,
        &format!("asked to authenticate {PERSON}: "),
    );
    let after_the_wrong =
        super::pooled::as_root(port, root, &format!("systemctl show {unit} -p ActiveState"));
    let attempts = super::pooled::as_root(
        port,
        root,
        &format!(
            "stat -c '%a %U %G' {}",
            atomos_modules::desktop::LOGIN_ATTEMPTS
        ),
    );
    // Hers, once the prompt is drawn again and still.
    let again = settled(
        machine,
        "the login screen's prompt after the wrong password",
    );
    machine
        .keep(&again, "signed-in-by-her-keys-3-again.ppm")
        .unwrap_or_else(|why| panic!("the picture of the prompt again: {why}"));
    let right = the_journal_s_cursor(port, root);
    typed(machine, HER_PASSWORD);
    let authenticated = written_after(
        port,
        root,
        &right,
        &format!("asked to authenticate {PERSON}: "),
    );
    written_after(port, root, &right, &format!("{compositor}: Deactivated"));
    let session = super::pooled::as_root(
        port,
        root,
        &format!(
            "systemctl show {unit} -p ActiveState; \
             id=$(loginctl show-seat seat0 -p ActiveSession --value); \
             loginctl show-session \"$id\" -p Name -p Service -p Active -p TTY; \
             systemctl show {compositor} -p ActiveState"
        ),
    );
    let stamps = super::pooled::as_root(
        port,
        root,
        &format!(
            "systemctl show -P ActiveEnterTimestampMonotonic {unit}; \
             systemctl show -P InactiveEnterTimestampMonotonic {compositor}"
        ),
    );
    let stamp = |index: usize| -> i64 {
        stamps
            .lines()
            .nth(index)
            .and_then(|line| line.trim().parse().ok())
            .unwrap_or_else(|| panic!("systemd's timestamps: {stamps}"))
    };
    let signed = SignedIn {
        refused,
        after_the_wrong,
        authenticated,
        session,
        attempts,
        gap: stamp(1) - stamp(0),
    };
    println!("READ desktop: {PERSON} signed in by her keys\n{signed:#?}");
    signed
}

/// What [`signed_in_after_the_automatic_login_failed`] read: the login
/// daemon's word of her password, and logind's and systemd's of her session
/// once she is in.
#[derive(Debug)]
pub(crate) struct SignedInAgain {
    /// The daemon's line of her password.
    pub(crate) authenticated: String,
    /// Her unit's state, the seat's session in front, and the console in
    /// front.
    pub(crate) session: String,
}

/// [`PERSON`] signed in by her keys at the login screen her session's
/// failure for good gave the screen to, on a machine that signs her in as
/// it starts (the coordinator's note of 2027-01-01 08:3x: a person at the
/// seat signs in there): her password set by root to [`HER_PASSWORD`]; the
/// list, which says the automatic login failed, drawn and still, her name
/// chosen by Enter, the prompt drawn and still, and her password typed --
/// each picture kept among the machine's files --; her session awaited by
/// the login screen's compositor's end, which follows it. Then her session
/// is stopped by root, as the test goes on from a session that is not
/// running.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn signed_in_after_the_automatic_login_failed(
    machine: &Machine,
    port: u16,
    root: &Path,
) -> SignedInAgain {
    let unit = atomos_config::schema::desktop::session_unit(PERSON);
    let compositor = format!("{}.service", atomos_modules::desktop::GREETER_SESSION);
    super::pooled::as_root(
        port,
        root,
        &format!("printf '%s\\n' '{PERSON}:{HER_PASSWORD}' | chpasswd"),
    );
    let list = settled(machine, "the login screen's list after the automatic login");
    machine
        .keep(&list, "automatic-login-failed-1-list.ppm")
        .unwrap_or_else(|why| panic!("the picture of the list: {why}"));
    typed(machine, "");
    let prompt = settled(
        machine,
        "the login screen's prompt after the automatic login",
    );
    machine
        .keep(&prompt, "automatic-login-failed-2-prompt.ppm")
        .unwrap_or_else(|why| panic!("the picture of the prompt: {why}"));
    let right = the_journal_s_cursor(port, root);
    typed(machine, HER_PASSWORD);
    let authenticated = written_after(
        port,
        root,
        &right,
        &format!("asked to authenticate {PERSON}: "),
    );
    written_after(port, root, &right, &format!("{compositor}: Deactivated"));
    let session = super::pooled::as_root(
        port,
        root,
        &format!(
            "systemctl show {unit} -p ActiveState; \
             id=$(loginctl show-seat seat0 -p ActiveSession --value); \
             loginctl show-session \"$id\" -p Name -p Active -p TTY; \
             printf 'front %s\\n' \"$(cat /sys/class/tty/tty0/active)\"; \
             systemctl stop {unit}"
        ),
    );
    let signed = SignedInAgain {
        authenticated,
        session,
    };
    println!("READ desktop: {PERSON} signed in after the automatic login failed\n{signed:#?}");
    signed
}

/// What [`waited_out_by_her_keys`] read: the login daemon's word of the
/// wait, its seconds, and its word of her password after the wait.
#[derive(Debug)]
pub(crate) struct WaitedOut {
    /// The daemon's line of the wait.
    pub(crate) locked_out: String,
    /// Its seconds, as the daemon said them.
    pub(crate) seconds: u64,
    /// Whether the screen changed while the wait ran: its seconds counted
    /// down, as the login screen shows them.
    pub(crate) counted_down: bool,
    /// The daemon's line of her password, typed once the wait ran out.
    pub(crate) authenticated: String,
}

/// [`PERSON`] at the login screen again, on a machine she signed in on by
/// her keys ([`signed_in_by_her_keys`]): her session ended and the login
/// screen started by root ([`the_login_screen_started_by_root`]), her name
/// chosen, and [`NOT_HER_PASSWORD`] typed until the password policy's
/// failures that cost nothing are spent
/// (`atomos_password_policy::throttle::FREE`), each awaited by the daemon's
/// word, her name chosen again where the login screen showed its list; the
/// wait the daemon then says, with its seconds, shown on the screen -- two
/// pictures of it kept, the second once the screen changed again, its
/// seconds counted down --; and, once the screen is still again, the wait
/// over, [`HER_PASSWORD`] typed and taken: never a permanent lock.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn waited_out_by_her_keys(machine: &Machine, port: u16, root: &Path) -> WaitedOut {
    let back = the_journal_s_cursor(port, root);
    the_login_screen_started_by_root(port, root);
    written_after(port, root, &back, "the content was revealed");
    let list = settled(machine, "the login screen's list");
    typed(machine, "");
    let prompt = settled(machine, "the login screen's prompt");
    // Whether `now` shows the list rather than the prompt: the page nearer
    // to it, pixel by pixel.
    let is_the_list = |now: &Picture| {
        now.differing(&list, 0).unwrap_or(usize::MAX)
            < now.differing(&prompt, 0).unwrap_or(usize::MAX)
    };
    // The failures that cost nothing (`atomos_password_policy::throttle::
    // FREE`), each awaited, the login screen then asking again by itself --
    // or, after its own failures in a row
    // (`atomos_greeter_model::conversation::ALLOWED_FAILURES`, three),
    // showing its list, where her name is chosen again. After the last, the
    // login screen asks again by itself (the fifth is the greeter's second
    // in a row), and the daemon says the wait the next attempt costs.
    let free = atomos_password_policy::throttle::FREE;
    let mut fifth = None;
    for failure in 1..=free {
        let wrong = the_journal_s_cursor(port, root);
        typed(machine, NOT_HER_PASSWORD);
        written_after(
            port,
            root,
            &wrong,
            &format!("asked to authenticate {PERSON}: failed"),
        );
        if failure == free {
            fifth = Some(wrong);
            break;
        }
        let now = settled(machine, "the login screen after a wrong password");
        if is_the_list(&now) {
            typed(machine, "");
            settled(machine, "the login screen's prompt again");
        }
    }
    let fifth = fifth.unwrap_or_else(|| panic!("no failure typed"));
    let locked_out = written_after(
        port,
        root,
        &fifth,
        &format!("asked to authenticate {PERSON}: locked out for "),
    );
    let seconds: u64 = locked_out
        .split("locked out for ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("no seconds in {locked_out}"));
    // The wait on the screen, its seconds counted down: the first picture
    // that differs from the screen as the daemon said it -- the wait drawn
    // --, and the first after that which differs again: a second counted.
    let said = machine
        .screen()
        .unwrap_or_else(|error| panic!("the wait: {}", atomos_error::said(&error)));
    let waiting = first_screen_that(machine, "the wait drawn", |now| {
        said.differing(now, 0) != Some(0)
    });
    machine
        .keep(&waiting, "waited-out-by-her-keys-1-waiting.ppm")
        .unwrap_or_else(|why| panic!("the picture of the wait: {why}"));
    let counted = first_screen_that(machine, "the wait counted down", |now| {
        waiting.differing(now, 0) != Some(0)
    });
    machine
        .keep(&counted, "waited-out-by-her-keys-2-counted.ppm")
        .unwrap_or_else(|why| panic!("the picture of the wait counted down: {why}"));
    // The wait over, the prompt still again: hers, taken.
    settled(machine, "the login screen's prompt after the wait");
    let right = the_journal_s_cursor(port, root);
    typed(machine, HER_PASSWORD);
    let authenticated = written_after(
        port,
        root,
        &right,
        &format!("asked to authenticate {PERSON}: "),
    );
    let waited = WaitedOut {
        locked_out,
        seconds,
        counted_down: waiting.differing(&counted, 0) != Some(0),
        authenticated,
    };
    println!("READ desktop: {PERSON} waited out at the login screen\n{waited:#?}");
    waited
}
