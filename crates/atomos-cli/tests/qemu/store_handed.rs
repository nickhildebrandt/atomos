// SPDX-License-Identifier: Apache-2.0

//! A person's store key on a desktop machine and its own TPM (decision
//! 0316 point 4 as amended 2026-12-30; roadmap M6.36): the login daemon
//! opens the person's record with the password the login screen was given,
//! derives the key from it, has systemd start the person's
//! store and waits for its readiness before it hands the key, hands it to
//! the store's own unit alone, and every wrong password the TPM is asked
//! with is counted by the TPM -- read back from the TPM's state once the
//! machine is off (`TPM2_PT_LOCKOUT_COUNTER`), the oracle no code of
//! atomos's answers --; and the TPM's own count holds a guess at the
//! password before once it stands at four, across a restart of the daemon,
//! until the TPM has healed failures after its time (D-20261230-0240-6).
//!
//! What stands in, and why: the login daemon runs as a transient unit of
//! root's, as in the login screen's claim (`greeter.rs`) -- its own unit is
//! the wiring's (greeter2, M22.16) --, with a PAM stack of the test's whose
//! password is a file the test changes, as a password changed elsewhere
//! is; the login screen is the guest's program of this test
//! (`tests/programs/store_handed_guest.rs`) run in the login screen's own
//! unit, in place of the real one, which a test cannot type into; and the
//! person's store, which no image carries before M6.29, is that program
//! again, in a unit made of a template the test lays where systemd reads
//! runtime units. What the guest's programs and the daemon say is printed
//! under a line that starts with `READ store-handed`.

use std::path::Path;

use atomos_journal::message::Message;
use atomos_journal::message::login::{
    LOGIN_OFFLINE_TRIES_USED_UP, LOGIN_STORE_KEY_HANDED, LOGIN_STORE_KEY_NOT_HANDED,
    LOGIN_STORE_KEY_RESEALED,
};
use atomos_login::server::{NOT_HANDED, PREVIOUS, PREVIOUS_WRONG, stays_locked};
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::desktop;
use crate::acceptance::realtime::{Seated, a_seated_desktop};

/// The login daemon's transient unit, as the wiring will name its own.
const LOGIN_UNIT: &str = "atomos-login.service";

/// The login screen's unit, where the guest's program stands in for it.
const SCREEN_UNIT: &str = "atomos-greeter.service";

/// The directory of the test's files on the machine.
const HERE: &str = "/run/store-handed";

/// The guest's program on the machine.
const GUEST: &str = "/run/store-handed/guest";

/// The pipe a login is written to, and the one its replies are read from.
const LOGINS: &str = "/run/store-handed/logins";
const REPLIES: &str = "/run/store-handed/replies";

/// The file the test's PAM stack reads the person's password from.
const PASSWORD: &str = "/run/store-handed/password";

/// The test's PAM stacks' directory, bound over `/etc/pam.d` for the
/// daemon alone.
const STACKS: &str = "/run/store-handed/pam.d";

/// The person whose key it is.
const PERSON: &str = "ada";

/// The person's passwords: the first, the one it is changed to elsewhere,
/// a typo of the first, and one PAM refuses -- none on the list of
/// compromised passwords.
const FIRST: &str = "store claim 7Qx first";
const SECOND: &str = "store claim 9Rv second";
const TYPO: &str = "store claim 7Qx frist";
const REFUSED: &str = "store claim 2Lp third";

/// The guest's program, built from its one file with the standard library
/// alone, linked statically: the machine has no Rust of its own.
fn store_guest_built(at: &Path) -> Vec<u8> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/store_handed_guest.rs");
    let program = at.join("store-handed-guest");
    let built = atomos_testkit::run::command("rustc")
        .args([
            "--edition",
            "2024",
            "-D",
            "warnings",
            "-C",
            "opt-level=2",
            "-C",
            "panic=abort",
            "-C",
            "target-feature=+crt-static",
            "-o",
        ])
        .arg(&program)
        .arg(&source)
        .output()
        .expect("rustc runs: the test was built by it");
    assert!(
        built.status.success(),
        "the guest's program was not built:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );
    std::fs::read(&program).expect("the guest's program")
}

/// The machine readied: the guest's program on it; the person's session
/// stopped, so that the login screen's compositor takes the first
/// console; the daemon started on the test's PAM stack, the person's
/// password [`FIRST`]; and the login screen's unit running the guest's
/// program. The person's user ID.
fn store_claim_readied(seated: &Seated, guest: &[u8]) -> u32 {
    let said = seated.as_root(&format!("id -u {PERSON}"));
    let uid: u32 = said
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no id: {said}"));
    seated.as_root(&format!(
        "mkdir -p {HERE} {STACKS} /run/systemd/system/{SCREEN_UNIT}.d \
         /run/systemd/system/atomos-credentials-store@{uid}.service.d && \
         mkfifo -m 0644 {LOGINS} && mkfifo -m 0622 {REPLIES}"
    ));
    seated.written_by_root(GUEST, guest);
    seated.written_by_root(PASSWORD, FIRST.as_bytes());
    // The checker pam_exec runs, given the password on its standard input
    // with `expose_authtok` and a NUL after it, holds it to the file's.
    seated.written_by_root(
        &format!("{STACKS}/atomos-login"),
        format!(
            "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet \
             /bin/sh -c [test \"$(tr -d '\\000')\" = \"$(cat {PASSWORD})\"]\n\
             auth requisite pam_deny.so\n\
             auth required pam_permit.so\n\
             account required pam_permit.so\n"
        )
        .as_bytes(),
    );
    seated.written_by_root(
        &format!("/run/systemd/system/{SCREEN_UNIT}.d/50-store-handed.conf"),
        format!(
            "[Service]\nExecStart=\nExecStart={GUEST} greeter {} {LOGINS} {REPLIES}\n",
            atomos_login::protocol::SOCKET
        )
        .as_bytes(),
    );
    seated.as_root(&format!("chmod 0755 {GUEST} && chmod 0644 {PASSWORD}"));
    seated.as_root("systemctl daemon-reload && systemctl stop atomos-desktop.service");
    store_daemon_started(seated);
    seated.as_root(&format!("systemctl start {SCREEN_UNIT}"));
    uid
}

/// The login daemon started as its transient unit, on the test's PAM
/// stack: the persons' records in their place, `/var/lib/atomos-persons`,
/// and its failed attempts in its own state directory, as its unit will
/// keep them -- both on the machine's disk, which no start of the daemon
/// clears.
fn store_daemon_started(seated: &Seated) {
    seated.as_root(&format!(
        "systemd-run --unit={LOGIN_UNIT} --service-type=notify -p RuntimeDirectory=atomos-login \
         -p StateDirectory=atomos-login -p StateDirectory=atomos-persons \
         -p BindReadOnlyPaths={STACKS}:/etc/pam.d \
         {} --socket {} --attempts /var/lib/atomos-login/attempts",
        atomos_programs::LOGIN.path,
        atomos_login::protocol::SOCKET
    ));
}

/// The replies of one login of the person's at the login screen, with
/// `answers`, each in turn: written to the login screen, and its replies
/// read, each wait bounded by an answer's time.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn store_login(seated: &Seated, answers: &[&str]) -> Vec<String> {
    let seconds = Timeout::Answer.duration().as_secs();
    let login = std::iter::once(PERSON)
        .chain(answers.iter().copied())
        .collect::<Vec<_>>()
        .join("\t");
    seated.written_by_root(&format!("{HERE}/login"), format!("{login}\n").as_bytes());
    let said = seated.as_root(&format!(
        "timeout {seconds} sh -c 'cat {HERE}/login > {LOGINS}' && timeout {seconds} cat {REPLIES}"
    ));
    println!("READ store-handed: a login's replies\n{said}");
    said.lines()
        .filter_map(|line| line.strip_prefix("REPLY "))
        .map(str::to_owned)
        .collect()
}

/// The replies of one login of the person's, as [`store_login`], made by
/// the machine itself once `seconds` of its running time have passed: a
/// timer of its own on its monotonic clock, which the daemon's wait is
/// counted on, starts it, and the login's end is said on the serial line
/// -- the event the test waits for, never a pause of its own.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn store_login_after(seated: &Seated, seconds: u64, answers: &[&str]) -> Vec<String> {
    let answer = Timeout::Answer.duration().as_secs();
    let login = std::iter::once(PERSON)
        .chain(answers.iter().copied())
        .collect::<Vec<_>>()
        .join("\t");
    seated.written_by_root(&format!("{HERE}/login"), format!("{login}\n").as_bytes());
    // The marker is printed in two halves, so that no line of the unit's
    // own start, which the journal forwards to the console, holds it.
    seated.as_root(&format!(
        "systemd-run --unit=store-handed-later --description='a login after its wait' \
         --on-active={seconds}s --timer-property=AccuracySec=1us \
         sh -c 'timeout {answer} sh -c \"cat {HERE}/login > {LOGINS}\" && \
         timeout {answer} cat {REPLIES} > {HERE}/later; \
         printf \"%s-%s\\n\" STORE-HANDED LATER > /dev/ttyS0'"
    ));
    let ended = seated.machine.until(
        &["STORE-HANDED-LATER"],
        std::time::Duration::from_secs(seconds) + Timeout::Scenario.duration(),
    );
    assert!(ended.contains("STORE-HANDED-LATER"), "{ended}");
    let said = seated.as_root(&format!("cat {HERE}/later"));
    println!("READ store-handed: a login's replies after its wait\n{said}");
    said.lines()
        .filter_map(|line| line.strip_prefix("REPLY "))
        .map(str::to_owned)
        .collect()
}

/// The journal's cursor now: what [`store_said`] reads after.
fn store_cursor(seated: &Seated) -> String {
    let said = seated.as_root("journalctl -b -n 1 --no-pager --show-cursor -o cat");
    said.lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("no cursor in:\n{said}"))
        .to_owned()
}

/// The daemon's first entry of `message` after `after`, by its identity:
/// the journal followed as it is written, never asked again and again,
/// and given up after an answer's time.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn store_said(seated: &Seated, after: &str, message: &Message) -> String {
    let seconds = Timeout::Answer.duration().as_secs();
    let line = seated.as_root(&format!(
        "coproc journal {{ exec journalctl -b -q --no-pager -o cat -f --after-cursor='{after}' \
         _SYSTEMD_UNIT={LOGIN_UNIT} MESSAGE_ID={id}; }}\n\
         timeout {seconds} head -n 1 <&\"${{journal[0]}}\"; found=$?\n\
         kill \"$journal_PID\"\n\
         exit $found",
        id = message.id()
    ));
    println!("READ store-handed: {}\n{line}", message.name);
    line
}

/// How often the store's unit `unit` said it took a key, this boot.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn store_takings(seated: &Seated, unit: &str) -> usize {
    let said = seated.as_root(&format!(
        "journalctl --sync && journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT={unit} || true"
    ));
    println!("READ store-handed: {unit}\n{said}");
    said.lines()
        .filter(|line| line.starts_with("STORE taken"))
        .count()
}

/// The TPM's count of authorization failures, read from a copy of its
/// state with the machine off, so that nothing the asking does reaches the
/// machine's own TPM.
fn store_lockout_counter(at: &Path) -> u32 {
    let state = atomos_qemu::tpm::Tpm::named(at, "tpm")
        .expect("the TPM's name")
        .state();
    let copy = at.join("store-handed-tpm");
    std::fs::create_dir_all(&copy).expect("a directory");
    for entry in std::fs::read_dir(&state).expect("the TPM's state") {
        let entry = entry.expect("an entry");
        std::fs::copy(entry.path(), copy.join(entry.file_name())).expect("copied");
    }
    let emulator = atomos_testkit::tpm::Emulator::on(copy.clone());
    let said = emulator.asked("tpm2_getcap", &["properties-variable"]);
    drop(emulator);
    std::fs::remove_dir_all(&copy).expect("the copy removed");
    let said = String::from_utf8_lossy(&said.stdout);
    let value = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("TPM2_PT_LOCKOUT_COUNTER:"))
        .unwrap_or_else(|| panic!("the lockout counter in {said}"))
        .trim();
    u32::from_str_radix(value.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("{value}"))
}

/// Verifies: REQ-SECRETS-78, REQ-SECRETS-79, REQ-SECRETS-80. Technique:
/// scenario on the desktop image, with a breaker -- another unit's process
/// at the store's socket. Oracle: what the machine's TPM counted, read
/// back from its state, and what the daemon and the store's unit said.
///
/// The person's first login makes their key, and with no store to start
/// the hand-over is said, to them and in the journal; at the next login
/// the daemon has systemd start the store and hands it the key once it is
/// ready. A password changed elsewhere opens nothing, and the password
/// before -- after a typo of it -- seals the key anew and hands it. A
/// process of another unit at the store's socket is handed nothing, said.
/// A password PAM refuses never reaches the TPM. The TPM counted the
/// changed password and the typo: two failures, and nothing else.
#[test]
fn a_person_s_store_key_reaches_their_store_alone_and_the_tpm_counts_each_wrong_password() {
    // The seated desktop, as `acceptance::desktop` gives its machine.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let guest = store_guest_built(&at);
    let mut seated = a_seated_desktop(&at);
    let uid = store_claim_readied(&seated, &guest);
    let store = format!("atomos-credentials-store@{uid}.service");
    // The TPM's protection as REQ-VAULT-98 sets a machine's, which
    // 05-setupdeviceact2 lays: before it, a TPM has its maker's -- the
    // reference's three tries, at which the daemon holds a guess at the
    // password before after two failures, as it reads that TPM's own
    // figures.
    let set = seated.as_root(&format!("{GUEST} dictionary-attack 32 900 86400"));
    assert!(set.contains("DICTIONARY-ATTACK set"), "{set}");

    // The first login: the key made; no store there to start, said.
    let first = store_cursor(&seated);
    let replies = store_login(&seated, &[FIRST]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(replies[1].contains(NOT_HANDED), "{replies:?}");
    let unstarted = store_said(&seated, &first, &LOGIN_STORE_KEY_NOT_HANDED);
    assert!(
        unstarted.contains(&format!("{store} was not started")),
        "{unstarted}"
    );

    // The store's template laid: the next login starts it, waits for it to
    // be ready, and hands it the key.
    seated.written_by_root(
        "/run/systemd/system/atomos-credentials-store@.service",
        format!(
            "[Unit]\nDescription=The store-key claim's stand-in for a person's store\n\
             [Service]\nType=notify\nExecStart={GUEST} store %i\n\
             RuntimeDirectory=atomos-credentials-store/%i\n"
        )
        .as_bytes(),
    );
    let inactive = seated.as_root(&format!(
        "systemctl daemon-reload && systemctl is-active {store} || true"
    ));
    assert_eq!(inactive.trim(), "inactive", "{inactive}");
    let second = store_cursor(&seated);
    let replies = store_login(&seated, &[FIRST]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(!replies[1].contains(NOT_HANDED), "{replies:?}");
    let handed = store_said(&seated, &second, &LOGIN_STORE_KEY_HANDED);
    assert!(handed.contains(PERSON), "{handed}");
    assert_eq!(store_takings(&seated, &store), 1);

    // Changed elsewhere: the password before asked for, a typo of it said
    // and asked again, and the right one seals the key anew and hands it.
    seated.written_by_root(PASSWORD, SECOND.as_bytes());
    let changed = store_cursor(&seated);
    let replies = store_login(&seated, &[SECOND, TYPO, FIRST]);
    assert_eq!(replies.len(), 4, "{replies:?}");
    assert!(replies[1].contains(PREVIOUS), "{replies:?}");
    assert!(replies[2].contains(PREVIOUS_WRONG), "{replies:?}");
    assert!(replies[2].contains(PREVIOUS), "{replies:?}");
    assert!(!replies[3].contains(PREVIOUS), "{replies:?}");
    assert!(!replies[3].contains(NOT_HANDED), "{replies:?}");
    store_said(&seated, &changed, &LOGIN_STORE_KEY_RESEALED);
    store_said(&seated, &changed, &LOGIN_STORE_KEY_HANDED);
    assert_eq!(store_takings(&seated, &store), 2);

    // A process of another unit at the store's socket, the store's own
    // unit running a store that does not listen: handed nothing, said.
    seated.written_by_root(
        &format!("/run/systemd/system/{store}.d/50-idle.conf"),
        format!("[Service]\nExecStart=\nExecStart={GUEST} idle\n").as_bytes(),
    );
    seated.as_root(&format!(
        "systemctl daemon-reload && systemctl restart {store} && \
         systemd-run --unit=store-handed-impostor.service --service-type=notify \
         {GUEST} store {uid}"
    ));
    let broken = store_cursor(&seated);
    let replies = store_login(&seated, &[SECOND]);
    assert!(
        replies
            .last()
            .is_some_and(|reply| reply.contains(NOT_HANDED)),
        "{replies:?}"
    );
    let refused = store_said(&seated, &broken, &LOGIN_STORE_KEY_NOT_HANDED);
    assert!(
        refused.contains("not judged the person's store"),
        "{refused}"
    );
    assert_eq!(
        store_takings(&seated, "store-handed-impostor.service"),
        0,
        "the impostor took a key"
    );

    // A password PAM refuses: never the TPM's to count.
    let replies = store_login(&seated, &[REFUSED]);
    assert!(
        replies
            .last()
            .is_some_and(|reply| reply.contains("AuthenticationFailed")),
        "{replies:?}"
    );

    seated
        .machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    assert_eq!(
        store_lockout_counter(&at),
        2,
        "the TPM counted the changed password and the typo alone"
    );
}

/// Verifies: REQ-VAULT-356, REQ-VAULT-98. Technique: scenario on the
/// desktop image, boundary. Oracle: D-20261230-0240-6, what the daemon
/// said, and what the machine's TPM counted, read back from its state.
///
/// The person's password changed elsewhere: the password PAM took is
/// refused by the TPM, which counts it, and three guesses at the password
/// before are tried; with four failures counted the fourth is not tried --
/// the TPM not asked -- and the person is let in all the same, their store
/// shut, told to sign in again after the TPM's own interval, as the journal
/// says. The daemon started again keeps the count, which is the TPM's: the
/// password PAM took is asked once more and counted, and the person is let
/// in at once, not asked for the password before, told twice the
/// interval. After
/// that wait and one interval more -- for the password PAM took, which
/// the login asks the TPM with first --, the password before is tried, and
/// seals the record anew. The TPM counted each failure, read by the guest
/// as it went -- below REQ-VAULT-98's 32 -- and never a refused guess. The
/// TPM heals one failure a minute here, so that the claim waits minutes,
/// not the machine's quarter of an hour: the gate reads the TPM's figures,
/// whichever they are.
#[test]
fn the_machine_s_offline_tries_hold_a_guess_across_a_restart_until_one_comes_back() {
    // The seated desktop, as `acceptance::desktop` gives its machine.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let guest = store_guest_built(&at);
    let seated = a_seated_desktop(&at);
    store_claim_readied(&seated, &guest);
    // The TPM's protection as REQ-VAULT-98 sets a machine's, which
    // 05-setupdeviceact2 lays, but healing one failure a minute: before it,
    // a TPM has its maker's -- the reference's three tries.
    let set = seated.as_root(&format!("{GUEST} dictionary-attack 32 60 86400"));
    assert!(set.contains("DICTIONARY-ATTACK set"), "{set}");
    let replies = store_login(&seated, &[FIRST]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(store_failures(&seated), 0, "nothing counted yet");

    // Changed elsewhere: four failures counted, the fifth guess not tried,
    // and the person let in with their store shut.
    seated.written_by_root(PASSWORD, SECOND.as_bytes());
    let spent = store_cursor(&seated);
    let replies = store_login(
        &seated,
        &[
            SECOND,
            "guess one",
            "guess two",
            "guess three",
            "guess four",
        ],
    );
    assert_eq!(replies.len(), 6, "{replies:?}");
    assert!(replies[1].contains(PREVIOUS), "{replies:?}");
    for reply in &replies[2..5] {
        assert!(reply.contains(PREVIOUS_WRONG), "{replies:?}");
    }
    assert!(replies[5].contains(&stays_locked(Some(60))), "{replies:?}");
    let said = store_said(&seated, &spent, &LOGIN_OFFLINE_TRIES_USED_UP);
    assert!(said.contains("the TPM counts 4 failures of 32"), "{said}");
    assert_eq!(store_failures(&seated), 4, "the fifth never reached it");

    // The daemon started again: still held, as the count is the TPM's --
    // the person let in at once, not asked for the password before.
    seated.as_root(&format!("systemctl restart {LOGIN_UNIT}"));
    let replies = store_login(&seated, &[SECOND]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(!replies[1].contains(PREVIOUS), "{replies:?}");
    let wait = 120;
    assert!(
        replies[1].contains(&stays_locked(Some(wait))),
        "{replies:?}"
    );
    assert_eq!(store_failures(&seated), 5, "the password PAM took, counted");

    // After the wait and one interval more, the TPM has healed three: the
    // password PAM took counted once more, the password before opens the
    // record and seals it anew.
    let back = store_cursor(&seated);
    let replies = store_login_after(&seated, wait + 60, &[SECOND, FIRST]);
    assert_eq!(replies.len(), 3, "{replies:?}");
    assert!(replies[1].contains(PREVIOUS), "{replies:?}");
    assert!(!replies[2].contains("LockedOut"), "{replies:?}");
    assert!(!replies[2].contains(PREVIOUS), "{replies:?}");
    store_said(&seated, &back, &LOGIN_STORE_KEY_RESEALED);

    // The TPM healed what its own time gave back: never more than it
    // counted, never its lockout.
    let after = store_failures(&seated);
    assert!(
        after <= 5,
        "never more than it counted, never its lockout: {after}"
    );
}

/// The TPM's count of authorization failures now, as the guest asks it.
fn store_failures(seated: &Seated) -> u32 {
    let said = seated.as_root(&format!("{GUEST} failures"));
    said.lines()
        .find_map(|line| line.strip_prefix("FAILURES "))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or_else(|| panic!("no count in {said}"))
}
