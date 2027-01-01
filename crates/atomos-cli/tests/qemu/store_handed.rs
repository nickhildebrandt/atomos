// SPDX-License-Identifier: Apache-2.0

//! A person's store key on a desktop machine and its own TPM (decision
//! 0316 point 4 as amended 2026-12-30; roadmap M6.36): the login daemon
//! opens the person's record with the password the login screen was given,
//! derives the key from it, has systemd start the person's
//! store and waits for its readiness before it hands the key, hands it to
//! the store's own unit alone, and every wrong password the TPM is asked
//! with is counted by the TPM -- read back from the TPM's state once the
//! machine is off (`TPM2_PT_LOCKOUT_COUNTER`), the oracle no code of
//! atomos's answers --; and every try at the TPM is held by the person's
//! own wait and by the machine's gate, the TPM's own count, read before
//! each, so that one person's wrong tries hold that person alone
//! (D-20261230-0939 and D-20261230-0240-6 as amended 2026-12-31,
//! REQ-VAULT-356).
//!
//! What stands in, and why: the login daemon runs as a transient unit of
//! root's, as in the login screen's claim (`greeter.rs`) -- its own unit is
//! the wiring's (greeter2, M22.16) --, with a PAM stack of the test's whose
//! password is a file of each person's the test changes, as a password
//! changed elsewhere is, and whose accounts are the machine's and one more
//! person's, bound over `/etc/passwd` for the daemon alone; the login screen is the guest's program of this test
//! (`tests/programs/store_handed_guest.rs`) run in the login screen's own
//! unit, in place of the real one, which a test cannot type into; and the
//! person's store, which no image carries before M6.29, is that program
//! again, in a unit made of a template the test lays where systemd reads
//! runtime units. The persons' records' key the keyring hands the daemon's
//! own unit is a test's key handed as a credential, and the lay of atomos's
//! NV indices a desktop's first start asks once its device vault is derived
//! (part 2 of 03-ledgergeneration) is `atomos test`'s stand-in, run once.
//! What the guest's programs and the daemon say is printed under a line
//! that starts with `READ store-handed`.

use std::path::Path;

use atomos_journal::message::login::{
    LOGIN_OFFLINE_TRIES_USED_UP, LOGIN_OFFLINE_TRY_WAITS, LOGIN_RECORDS_UNANCHORED,
    LOGIN_STORE_KEY_HANDED, LOGIN_STORE_KEY_NOT_HANDED, LOGIN_STORE_KEY_RESEALED,
    LOGIN_TPM_START_UNORDERLY,
};
use atomos_login::server::{
    NOT_HANDED, NOT_OPENED, PREVIOUS, PREVIOUS_WRONG, opens_later, stays_locked,
};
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

/// The directory of the files the test's PAM stack reads each person's
/// password from, one named by the account.
const PASSWORDS: &str = "/run/store-handed/passwords";

/// The accounts the daemon reads: the machine's, and [`OTHER`]'s.
const PASSWD: &str = "/run/store-handed/passwd";

/// The daemon's file of each account's tries at the TPM, and where the
/// test keeps an older copy of it, on the machine's disk.
const OFFLINE: &str = "/var/lib/atomos-login/offline";
const OLDER: &str = "/var/lib/store-handed-offline";

/// The test's PAM stacks' directory, bound over `/etc/pam.d` for the
/// daemon alone.
const STACKS: &str = "/run/store-handed/pam.d";

/// The persons' records' key the test hands the daemon, as the keyring
/// derives one from the machine's unlock key on a machine whose wiring is
/// built (decision 0316 point 4 as amended 2026-12-31; M22.16).
const RECORDS_KEY: &str = "/run/store-handed/records-key";

/// The stand-in for the installation's lay of atomos's NV indices, which a
/// desktop's first start asks once its device vault is derived (decision
/// 0094 as amended 2026-12-31): `atomos test`'s own program.
const LAY: &str = "/run/store-handed/lay";

/// The persons' records as the daemon kept them before the password was
/// changed: what is put back behind their anchor.
const BEFORE: &str = "/run/store-handed/persons-before";

/// Where the daemon keeps the persons' records.
const RECORDS: &str = "/var/lib/atomos-persons";

/// The person whose key it is.
const PERSON: &str = "ada";

/// Another person at the same machine, an account the daemon alone reads,
/// and her password.
const OTHER: &str = "bea";
const OTHERS: &str = "store claim 4Hm her own";

/// Her user ID, which no account of the machine's has.
const OTHER_UID: u32 = 1999;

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

/// The machine readied: the guest's program on it; atomos's NV indices laid
/// in its TPM by the installation's lay ([`LAY`]), the persons' records'
/// anchor among them; the person's session stopped, so that the login
/// screen's compositor takes the first console; the daemon started on the
/// test's PAM stack, the person's password [`FIRST`], handed the records'
/// key ([`RECORDS_KEY`]); and the login screen's unit running the guest's
/// program; and [`OTHER`] among the accounts the daemon reads, her
/// password [`OTHERS`]. The person's user ID.
fn store_claim_readied(seated: &Seated, guest: &[u8]) -> u32 {
    let said = seated.as_root(&format!("id -u {PERSON}"));
    let uid: u32 = said
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no id: {said}"));
    seated.as_root(&format!(
        "mkdir -p {HERE} {STACKS} {PASSWORDS} /run/systemd/system/{SCREEN_UNIT}.d \
         /run/systemd/system/atomos-credentials-store@{uid}.service.d && \
         mkfifo -m 0644 {LOGINS} && mkfifo -m 0622 {REPLIES} && \
         ! getent passwd {OTHER} && ! getent passwd {OTHER_UID} && cp /etc/passwd {PASSWD} && \
         echo '{OTHER}:x:{OTHER_UID}:{OTHER_UID}:Bea:/nonexistent:/bin/sh' >> {PASSWD}"
    ));
    seated.written_by_root(GUEST, guest);
    password_set(seated, PERSON, FIRST);
    password_set(seated, OTHER, OTHERS);
    seated.written_by_root(RECORDS_KEY, &[0x5a; atomos_secret::KEY]);
    let lay = crate::acceptance::building::shipped("atomos-test-setup");
    seated.written_by_root(LAY, &std::fs::read(&lay).expect("the stand-in"));
    seated.as_root(&format!("chmod 0600 {RECORDS_KEY} && chmod 0755 {LAY}"));
    let laid = seated.as_root(&format!(
        "{LAY} {} 360 && echo STORE-HANDED-LAID",
        atomos_test_world::SETUP_NV
    ));
    assert!(laid.contains("STORE-HANDED-LAID"), "{laid}");
    // The checker pam_exec runs, given the password on its standard input
    // with `expose_authtok` and a NUL after it, holds it to the file of the
    // account pam_exec names.
    seated.written_by_root(
        &format!("{STACKS}/atomos-login"),
        format!(
            "auth [success=1 default=ignore] pam_exec.so expose_authtok quiet \
             /bin/sh -c [test \"$(tr -d '\\000')\" = \"$(cat {PASSWORDS}/$PAM_USER)\"]\n\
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
    seated.as_root(&format!("chmod 0755 {GUEST} && chmod 0644 {PASSWD}"));
    seated.as_root("systemctl daemon-reload && systemctl stop atomos-desktop.service");
    store_daemon_started(seated);
    seated.as_root(&format!("systemctl start {SCREEN_UNIT}"));
    uid
}

/// `person`'s password, as the test's PAM stack reads it, made `text`.
fn password_set(seated: &Seated, person: &str, text: &str) {
    let file = format!("{PASSWORDS}/{person}");
    seated.written_by_root(&file, text.as_bytes());
    seated.as_root(&format!("chmod 0644 {file}"));
}

/// The login daemon started as its transient unit, on the test's PAM
/// stack and accounts, handed the persons' records' key as a credential,
/// as the keyring hands its unit one: the persons' records in their place,
/// [`RECORDS`], and its failed attempts and each account's tries at the TPM
/// in its own state directory, as its unit will keep them
/// (`atomos_config::state::ATTEMPTS`) -- both on the machine's disk, which
/// no start of the daemon or of the machine clears.
fn store_daemon_started(seated: &Seated) {
    seated.as_root(&format!(
        "systemd-run --unit={LOGIN_UNIT} --service-type=notify -p RuntimeDirectory=atomos-login \
         -p StateDirectory=atomos-login -p StateDirectory=atomos-persons \
         -p BindReadOnlyPaths={STACKS}:/etc/pam.d -p BindReadOnlyPaths={PASSWD}:/etc/passwd \
         -p LoadCredential={}:{RECORDS_KEY} {}",
        atomos_login::store_key::RECORDS_KEY,
        super::greeter::login_served("/var/lib/atomos-login/attempts", OFFLINE)
    ));
}

/// The replies of one login of [`PERSON`]'s, as [`store_login_as`].
fn store_login(seated: &Seated, answers: &[&str]) -> Vec<String> {
    store_login_as(seated, PERSON, answers)
}

/// The replies of one login of `person`'s at the login screen, with
/// `answers`, each in turn: written to the login screen, and its replies
/// read, each wait bounded by an answer's time.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn store_login_as(seated: &Seated, person: &str, answers: &[&str]) -> Vec<String> {
    let seconds = Timeout::Answer.duration().as_secs();
    let login = std::iter::once(person)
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
fn store_said(seated: &Seated, after: &str, message: &atomos_catalogue::Entry) -> String {
    let seconds = Timeout::Answer.duration().as_secs();
    let line = seated.as_root(&format!(
        "coproc journal {{ exec journalctl -b -q --no-pager -o cat -f --after-cursor='{after}' \
         _SYSTEMD_UNIT={LOGIN_UNIT} MESSAGE_ID={id}; }}\n\
         timeout {seconds} head -n 1 <&\"${{journal[0]}}\"; found=$?\n\
         kill \"$journal_PID\"\n\
         exit $found",
        id = atomos_journal::message::id(message)
    ));
    println!("READ store-handed: {}\n{line}", message.id);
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

/// Verifies: REQ-SECRETS-78, REQ-SECRETS-79, REQ-SECRETS-80,
/// REQ-VAULT-356, REQ-VAULT-363. Technique: scenario on the desktop image,
/// with breakers -- another unit's process at the store's socket; the
/// records put back; the TPM in its lockout. Oracle: what the machine's
/// TPM counted, read back from its state, and what the daemon and the
/// store's unit said.
///
/// The person's first login makes their key, and with no store to start
/// the hand-over is said, to them and in the journal; at the next login
/// the daemon has systemd start the store and hands it the key once it is
/// ready. A password changed elsewhere opens nothing, and the password
/// before -- after a typo of it -- seals the key anew and hands it. A
/// process of another unit at the store's socket is handed nothing, said.
/// A password PAM refuses never reaches the TPM. The TPM counted the
/// changed password and the typo: two failures, and nothing else. In the
/// TPM's lockout -- its tries made one, and one wrong authorization of an
/// index of the test's -- the daemon started again still names the person's record, as
/// the naming key is sealed under `noDA` (attack-r46, D-20261230-0939 as
/// amended 2026-12-31), and holds the password PAM took at the machine's
/// gate, letting the person in; nothing of the daemon's counts at the TPM.
/// The records from before the change put back behind their anchor
/// (attack-r21-3), the anchor read under `noDA` in the lockout too:
/// refused with the first password, said, never asked of the TPM.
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
    // The records as they are, under the first password: kept aside, as
    // whoever holds the disk can.
    seated.as_root(&format!("cp -a {RECORDS} {BEFORE}"));

    // Changed elsewhere: the password before asked for, a typo of it said
    // and asked again, and the right one seals the key anew and hands it.
    password_set(&seated, PERSON, SECOND);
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
    assert_eq!(
        store_failures(&seated),
        2,
        "the TPM counted the changed password and the typo alone"
    );

    let counted = store_held_in_the_lockout(&seated);
    store_records_put_back_are_refused(&seated);

    seated
        .machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    assert_eq!(
        store_lockout_counter(&at),
        counted,
        "nothing of the daemon's reached the TPM in its lockout"
    );
}

/// Verifies: REQ-VAULT-356, REQ-VAULT-98. Technique: scenario on the
/// desktop image, boundary, with breakers -- an older copy of the file of
/// tries put back, again and again; a cut of the machine's power. Oracle:
/// D-20261230-0939 and D-20261230-0240-6 as amended 2026-12-31, what the
/// daemon said, and what the machine's TPM counted, read by the guest as
/// it went and back from its state at the end.
///
/// The TPM's protection as a machine's is set (REQ-VAULT-98: 32 tries, its
/// lockout authorization set), so the machine's gate stands at 28; it
/// heals one failure an hour, so that none is healed while the claim
/// runs. Two persons sign in. The first's password is changed elsewhere:
/// the password PAM took and her guesses at the one before are each
/// counted by the TPM until her own wait and her share of its count hold
/// the sixth, five in all, and she is let in with her store shut, as
/// again at once with the password PAM took, which is not tried -- and
/// again with the machine's clock two hours on and the daemon started
/// again, her wait run out and her share holding her alone. The second
/// signs in at once, her store opened, the TPM's count five, below the
/// gate. An older copy of the file of tries put back, the daemon started
/// again, gives the first person their own share again and no more; put
/// back again and again, it brings the TPM's count to the gate and not
/// past it: there every try is held, the first person's and the second's,
/// and both are let in, told when their stores open. The machine's power
/// cut, the daemon started again says the TPM's start after no shutdown
/// as a security event with the count the TPM keeps, and still tries
/// nothing at or past the gate, not even the password her record was
/// sealed under; nothing it tries after the cut is counted.
#[test]
fn one_person_s_wrong_tries_hold_her_alone_and_an_older_copy_buys_nothing_past_the_gate() {
    // The seated desktop, as `acceptance::desktop` gives its machine.
    let _machines = qemu::declared(Machines::of(1, desktop::MEMORY, Display::Vga));
    let at = workspace();
    let guest = store_guest_built(&at);
    let mut seated = a_seated_desktop(&at);
    store_claim_readied(&seated, &guest);
    let set = seated.as_root(&format!(
        "{GUEST} dictionary-attack 32 3600 86400 && {GUEST} lockout-authorization 'store claim lockout'"
    ));
    assert!(set.contains("DICTIONARY-ATTACK set"), "{set}");
    assert!(set.contains("LOCKOUT-AUTHORIZATION set"), "{set}");

    // Both persons' records made, and opened: each try charged and given
    // back, nothing counted; the file of tries as it stands kept.
    for (person, password) in [
        (PERSON, FIRST),
        (OTHER, OTHERS),
        (PERSON, FIRST),
        (OTHER, OTHERS),
    ] {
        let replies = store_login_as(&seated, person, &[password]);
        assert_eq!(replies.len(), 2, "{replies:?}");
        assert!(replies[1].contains(NOT_HANDED), "{replies:?}");
    }
    assert_eq!(store_failures(&seated), 0, "nothing counted yet");
    seated.as_root(&format!("cp -p {OFFLINE} {OLDER}"));

    store_tries_put_back_to_25(&seated);

    // At 25, her tries reach the gate and stop there.
    let gate = store_cursor(&seated);
    let replies = store_login(&seated, &[SECOND, "guess one", "guess two", "guess three"]);
    assert_eq!(replies.len(), 5, "{replies:?}");
    for reply in &replies[2..4] {
        assert!(reply.contains(PREVIOUS_WRONG), "{replies:?}");
    }
    assert!(replies[4].contains(&stays_locked(3600)), "{replies:?}");
    let said = store_said(&seated, &gate, &LOGIN_OFFLINE_TRIES_USED_UP);
    assert!(
        said.contains("it counts 28 failures, at or past the machine's gate of 28, of 32"),
        "{said}"
    );
    assert_eq!(store_failures(&seated), 28, "held at the gate");
    // There every person's try is held, and each is let in, told when:
    // she, whose password before is still to be found, when she is asked
    // for it; the other, the password PAM took not tried, when her store
    // opens.
    let replies = store_login(&seated, &[SECOND]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(replies[1].contains(&stays_locked(3600)), "{replies:?}");
    let replies = store_login_as(&seated, OTHER, &[OTHERS]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(replies[1].contains(&opens_later(3600)), "{replies:?}");
    assert_eq!(store_failures(&seated), 28, "nothing tried at the gate");

    let after = store_said_after_the_cut(&seated, &guest);

    seated
        .machine
        .power_off(Timeout::Boot.duration())
        .expect("the machine shut down");
    assert_eq!(
        store_lockout_counter(&at),
        after,
        "nothing of the daemon's counted after the cut"
    );
}

/// The TPM put in its lockout -- its tries made one, and one wrong
/// authorization of an index of the guest's spends it --, the daemon
/// started again: it opens the naming key anew, which a lockout would
/// refuse were it under the protection, and holds the password PAM took at
/// the gate, not tried, the person let in and told when. The TPM's count.
fn store_held_in_the_lockout(seated: &Seated) -> u32 {
    let set = seated.as_root(&format!("{GUEST} dictionary-attack 1 900 86400"));
    assert!(set.contains("DICTIONARY-ATTACK set"), "{set}");
    let guessed = seated.as_root(&format!("{GUEST} guessed"));
    assert!(guessed.contains("GUESSED refused"), "{guessed}");
    let counted = store_failures(seated);
    assert!(counted >= 1, "the TPM is in its lockout: {counted}");
    seated.as_root(&format!("systemctl restart {LOGIN_UNIT}"));
    let locked = store_cursor(seated);
    let replies = store_login(seated, &[SECOND]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(!replies[1].contains(NOT_OPENED), "{replies:?}");
    assert!(
        replies[1].contains(&opens_later(900 * (u64::from(counted) + 1))),
        "{replies:?}"
    );
    let held = store_said(seated, &locked, &LOGIN_OFFLINE_TRIES_USED_UP);
    assert!(
        held.contains(&format!(
            "it counts {counted} failures, at or past the machine's gate of 0, of 1"
        )),
        "{held}"
    );
    counted
}

/// The first person's password changed elsewhere, five rounds: the
/// password PAM took and four guesses counted by the TPM, the fifth held by
/// her own wait and her share -- in the first, again at once and past her
/// wait, and the other person signs in at once --; after each, the older
/// copy of the file of tries put back and the daemon started again on it,
/// which enters the failures counted since as nobody's, ahead of hers. The
/// TPM counts 25.
fn store_tries_put_back_to_25(seated: &Seated) {
    password_set(seated, PERSON, SECOND);
    let mut counted = 0;
    for round in 1..=5 {
        let waits = store_cursor(seated);
        let replies = store_login(
            seated,
            &[
                SECOND,
                "guess one",
                "guess two",
                "guess three",
                "guess four",
                "guess five",
            ],
        );
        assert_eq!(replies.len(), 7, "round {round}: {replies:?}");
        assert!(replies[1].contains(PREVIOUS), "{replies:?}");
        for reply in &replies[2..6] {
            assert!(reply.contains(PREVIOUS_WRONG), "{replies:?}");
        }
        // Held by her own wait and her share of the TPM's count, which the
        // TPM forgives one an hour as it runs, the oldest first: told an
        // hour for each failure until her oldest -- after the first round,
        // the rounds' before hers, which the older copy put back makes
        // nobody's, the oldest.
        let share = 3600 * (u64::from(counted) + 1);
        assert!(replies[6].contains(&stays_locked(share)), "{replies:?}");
        let said = store_said(seated, &waits, &LOGIN_OFFLINE_TRY_WAITS);
        assert!(
            said.contains(&format!(
                "waits {share} s for its own wrong tries, 5 of them in the TPM's count and not \
                 yet healed, its share"
            )),
            "{said}"
        );
        if round == 1 {
            store_share_holds_past_her_wait(seated);
        }
        counted += 5;
        assert_eq!(store_failures(seated), counted, "her own five alone");
        if round == 1 {
            // The other person signs in at once, her store opened -- and
            // handed, but that no store runs here --, the count below the
            // gate.
            let replies = store_login_as(seated, OTHER, &[OTHERS]);
            assert_eq!(replies.len(), 2, "{replies:?}");
            assert!(replies[1].contains(NOT_HANDED), "{replies:?}");
            for refusal in [PREVIOUS, NOT_OPENED, &stays_locked(30)] {
                assert!(!replies[1].contains(refusal), "{replies:?}");
            }
            assert_eq!(store_failures(seated), 5, "nothing more counted");
        }
        // The older copy put back, and the daemon started again on it.
        seated.as_root(&format!(
            "cp -p {OLDER} {OFFLINE} && systemctl restart {LOGIN_UNIT}"
        ));
    }
}

/// Her share holds her whatever the wall clock says: signing in again at
/// once, nothing is tried, and she is let in, told an hour; the machine's
/// clock then set two hours on -- her wait long run out, as after a night
/// with the machine off -- and the daemon started again, the password PAM
/// took is held all the same, by her share alone, as the TPM has forgiven
/// nothing, and she is told when her store opens; the TPM counts nothing
/// more. The clock is set back after.
fn store_share_holds_past_her_wait(seated: &Seated) {
    let replies = store_login(seated, &[SECOND]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(replies[1].contains(&stays_locked(3600)), "{replies:?}");
    seated.as_root(&format!(
        "date -s @$(( $(date +%s) + 7200 )) && systemctl restart {LOGIN_UNIT}"
    ));
    // Started again, the daemon no longer knows her password was changed:
    // the password PAM took is the try, held before the TPM sees it.
    let later = store_cursor(seated);
    let replies = store_login(seated, &[SECOND]);
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(replies[1].contains(&opens_later(3600)), "{replies:?}");
    let said = store_said(seated, &later, &LOGIN_OFFLINE_TRY_WAITS);
    assert!(
        said.contains(
            "the password the sign-in took of ada is not tried at the TPM now: the account waits \
             3600 s for its own wrong tries, 5 of them"
        ),
        "{said}"
    );
    assert_eq!(store_failures(seated), 5, "nothing tried past her share");
    seated.as_root("date -s @$(( $(date +%s) - 7200 ))");
}

/// The machine's power cut, the claim readied again -- her password the
/// test's first, the one her record was sealed under --: the daemon says
/// the TPM's start after no shutdown as a security event, with the count
/// the TPM keeps after it -- the gate's 28 and the cut's own, 29 --, and
/// tries nothing at or past the gate: held, she is let in, told when. The
/// TPM's count after the cut.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn store_said_after_the_cut(seated: &Seated, guest: &[u8]) -> u32 {
    let before = seated.machine.said();
    let since = before.transcript().len();
    seated
        .machine
        .reset()
        .unwrap_or_else(|why| panic!("pressing the reset button: {why}"));
    let _back = seated.machine.waiting_for(
        "its claims told again after the cut",
        Timeout::Boot.duration(),
        |said| {
            said.transcript()
                .get(since..)
                .is_some_and(|own| own.contains("TESTD summary"))
        },
    );
    // Readied again, her password the test's first: the one her record
    // was sealed under, held at the gate all the same.
    store_claim_readied(seated, guest);
    let unorderly = seated.as_root(&format!(
        "journalctl --sync && journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT={LOGIN_UNIT} \
         MESSAGE_ID={}",
        atomos_journal::message::id(&LOGIN_TPM_START_UNORDERLY)
    ));
    println!(
        "READ store-handed: {}\n{unorderly}",
        LOGIN_TPM_START_UNORDERLY.id
    );
    assert!(unorderly.contains("followed no shutdown"), "{unorderly}");
    // The cut counted as one more failure, and said.
    let after = store_failures(seated);
    assert_eq!(after, 29, "the gate's 28 and the cut's own");
    assert!(
        unorderly.contains("it counts 29 failures, the machine's gate stands at 28"),
        "{unorderly}"
    );
    // What the machine kept of the daemon's places through the cut: the
    // test image lays neither as a kept place (the login daemon's unit,
    // M22.16, does), so her record may be gone. Gone, it is refused as
    // behind its anchor; kept, it is opened below the gate and, at the
    // gate, held.
    let places = seated.as_root(&format!("ls -l {OFFLINE} {RECORDS} 2>&1 || true"));
    println!("READ store-handed: the daemon's places after the cut\n{places}");
    let kept = seated.as_root(&format!("ls -A {RECORDS} 2>/dev/null | wc -l"));
    if kept.trim() == "0" {
        store_gone_after_the_cut(seated, after);
        return after;
    }
    for _ in 0..2 {
        let replies = store_login(seated, &[FIRST]);
        assert_eq!(replies.len(), 2, "{replies:?}");
        for refusal in [PREVIOUS, NOT_OPENED] {
            assert!(!replies[1].contains(refusal), "{replies:?}");
        }
        assert_eq!(
            store_failures(seated),
            after,
            "no failure counted after the cut"
        );
    }
    let replies = store_login(seated, &[FIRST]);
    assert!(
        replies[1].contains(&opens_later(3600 * 2)),
        "held at the gate: {replies:?}"
    );
    assert_eq!(
        store_failures(seated),
        after,
        "no failure counted after the cut"
    );
    after
}

/// Her records gone through the cut while their anchor in the TPM stands
/// at its count: every sign-in refused before the TPM is asked, said as
/// behind the anchor, and nothing counted past `after`, the count the cut
/// left.
fn store_gone_after_the_cut(seated: &Seated, after: u32) {
    let cut = store_cursor(seated);
    for _ in 0..3 {
        let replies = store_login(seated, &[FIRST]);
        assert_eq!(replies.len(), 2, "{replies:?}");
        assert!(replies[1].contains(NOT_OPENED), "{replies:?}");
        assert_eq!(
            store_failures(seated),
            after,
            "no failure counted after the cut"
        );
    }
    let refused = store_said(seated, &cut, &LOGIN_RECORDS_UNANCHORED);
    assert!(
        refused.contains("behind"),
        "the records gone were not refused as behind their anchor: {refused}"
    );
}

/// The records from before the password was changed ([`BEFORE`]) put back
/// behind their anchor, the daemon stopped meanwhile, and the first
/// password taken again: every record refused before the TPM is asked,
/// said, and no key handed. The breaker, a daemon that reads no anchor,
/// opens the old record with the old password; the TPM would count
/// nothing new either way, so the journal says which.
fn store_records_put_back_are_refused(seated: &Seated) {
    // The daemon stopped, its records put back, and the same unit started
    // again, as the other claim restarts it: a transient unit stopped stays
    // loaded while another names it, as the login screen's orders itself
    // after it, and systemd refuses a second of its name.
    seated.as_root(&format!(
        "systemctl stop {LOGIN_UNIT} && rm -rf {RECORDS} && cp -a {BEFORE} {RECORDS} && \
         systemctl start {LOGIN_UNIT}"
    ));
    password_set(seated, PERSON, FIRST);
    let put_back = store_cursor(seated);
    store_login(seated, &[FIRST]);
    let refused = store_said(seated, &put_back, &LOGIN_RECORDS_UNANCHORED);
    assert!(
        refused.contains("behind"),
        "the records put back were not refused as behind their anchor: {refused}"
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
