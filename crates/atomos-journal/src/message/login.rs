// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-login, the login daemon between the greeter, the
//! lock screens and PAM: its start and end, the callers it does not answer,
//! and each authentication's outcome -- what an administrator reads after
//! an attack. Each attempt's entry is one message for each kind of outcome,
//! with the account, the caller and the failures in a row its throttle
//! holds as fields of their own, so that a reader counts the
//! attempts on an account by `MESSAGE_ID` and [`ACCOUNT`], never by words.

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// The daemon serves its socket.
    LOGIN_SERVING = {
        id: "login-serving",
        message_id: 0x16d3_cb3e_0532_4639_9a5f_0382_cace_37cd,
        kind: Information,
        category: Build,
        title: "The login daemon serves its socket",
        explanation: "The login daemon bound its socket and answers the greeter, the \
                      lock screens and the machine's services that ask a person's \
                      password through PAM. The entry names the interface and the \
                      socket.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The daemon ends on a signal.
    LOGIN_ENDING = {
        id: "login-ending",
        message_id: 0x70b8_5919_c647_4a5d_a827_5365_2fb3_4abb,
        kind: Operational,
        category: Build,
        title: "The login daemon ends on a signal",
        explanation: "The login daemon was told to end -- systemd stops it, or the \
                      machine stops -- and ends: nobody can log in or unlock a screen \
                      until it is started again. The entry names the signal.",
        remedy: "Nothing, where the machine or the unit was stopped on purpose; \
                 otherwise start the daemon's unit again.",
        finding: None,
    };

    /// The daemon could not start, or stopped for a fault.
    LOGIN_NOT_SERVING = {
        id: "login-not-serving",
        message_id: 0x834b_e05a_5a76_4337_8734_21c7_c345_6f98,
        kind: Operational,
        category: Reliability,
        title: "The login daemon could not serve",
        explanation: "The login daemon could not start or stopped serving: its \
                      command line was not as its unit writes it, the list of \
                      compromised passwords the release ships did not read, its \
                      socket could not be bound, or a signal or a thread could not \
                      be had. Nobody can log in on the screen or unlock it until it \
                      serves. The entry says why, with every cause.",
        remedy: "Mend what the entry names and start the daemon's unit again; a \
                 list that does not read is a damaged image, which an update or a \
                 rollback replaces.",
        finding: None,
    };

    /// The failed attempts' file did not read; written anew holding every
    /// account.
    LOGIN_ATTEMPTS_UNREAD = {
        id: "login-attempts-unread",
        message_id: 0xfe6a_15a3_2bd7_4ce8_9e56_a7b6_8cb3_c170,
        kind: Operational,
        category: Security,
        title: "The failed attempts did not read, and every account waits an hour",
        explanation: "The file that keeps every account's failed attempts to log in \
                      held something it never writes, or could not be read. The \
                      throttle fails closed: every account waits the longest wait, an \
                      hour, from now, and the file was written anew so, so that the \
                      machine opens again an hour later rather than at no start. The \
                      entry names the file.",
        remedy: "Wait the hour, or log in through another way an administrator has. \
                 Where it comes again, the state directory's disk is failing: look \
                 at the kernel's messages about it.",
        finding: None,
    };

    /// The failed attempts' file did not read, nor could it be written
    /// anew.
    LOGIN_ATTEMPTS_UNREAD_UNWRITTEN = {
        id: "login-attempts-unread-unwritten",
        message_id: 0xa30a_f160_b3c0_40c1_8f3e_aec9_0968_c13c,
        kind: Operational,
        category: Security,
        title: "The failed attempts did not read, nor could they be written anew",
        explanation: "The file that keeps every account's failed attempts to log in \
                      could not be read, and the throttle, failing closed, holds \
                      every account at the longest wait, an hour, from now; the file \
                      could not be written anew either, so every start of the daemon \
                      holds every account again, and no attempt can be counted. The \
                      entry names the file and why it could not be written.",
        remedy: "Mend the daemon's state directory -- its disk, its room, its \
                 owner -- and start the daemon's unit again.",
        finding: None,
    };

    /// A connection's process could not be judged, and was not answered.
    LOGIN_CONNECTION_NOT_ANSWERED = {
        id: "login-connection-not-answered",
        message_id: 0x181a_a1b8_e8cf_4016_a5db_c076_6c42_950b,
        kind: Operational,
        category: Security,
        title: "A connection to the login daemon is not answered",
        explanation: "A process connected to the login daemon that it could not judge \
                      to be the greeter, a lock screen or root: it is in no session \
                      the daemon answers, ended while it was judged, or lies outside \
                      the daemon's namespace. The connection is closed unanswered and \
                      holds no place. Said once a minute at most: the entry counts the \
                      connections not said since the last.",
        remedy: "Nothing, where no program of the machine is meant to ask the daemon; \
                 many of them are a process trying to reach it, whose unit the \
                 journal names by its other entries.",
        finding: None,
    };

    /// A connection is answered, said at the level of a trace.
    LOGIN_CONNECTION_ANSWERED = {
        id: "login-connection-answered",
        message_id: 0x5cef_4821_8fa3_4d24_ba25_8cc7_e506_d901,
        kind: Operational,
        category: Security,
        title: "A connection to the login daemon is answered",
        explanation: "The greeter, a lock screen or root connected to the login \
                      daemon, was judged as the entry's caller says, and is \
                      answered. Said once a connection at debug priority, as \
                      the connections not answered are said: a trace of who \
                      asks the daemon.",
        remedy: "Nothing: the entry records a connection answered.",
        finding: None,
    };

    /// A connection was refused, every place being taken.
    LOGIN_CONNECTIONS_FULL = {
        id: "login-connections-full",
        message_id: 0xcd5c_b92b_47e4_494d_9a47_97ae_f6ca_9b10,
        kind: Operational,
        category: Security,
        title: "A connection to the login daemon is refused, every place taken",
        explanation: "The greeter, a lock screen or a service of the machine's that \
                      asks through PAM as root -- the console's login, polkit's \
                      helper -- connected while the daemon served as many \
                      connections as it serves at once; the last place is the \
                      greeter's alone. The connection is closed unanswered. The entry \
                      names the caller.",
        remedy: "Nothing, where it passes; where it stays, lock screens or services \
                 that never close their connections hold the places: log the persons \
                 out and in again, or restart the service the entry's caller names.",
        finding: None,
    };

    /// An answer was refused, its failure not being countable.
    LOGIN_ATTEMPT_NOT_COUNTED = {
        id: "login-attempt-not-counted",
        message_id: 0xcdb1_c458_6a5b_4931_ae29_c573_94ba_d08d,
        kind: Operational,
        category: Security,
        title: "An attempt to log in is not made, as it could not be counted",
        explanation: "Every attempt is counted as a failure on the disk before PAM \
                      judges it, so that no guess is ever free; this one could not be \
                      written, so it was not made, and the caller told the daemon is \
                      unavailable. The entry names the account and why \
                      the file could not be written.",
        remedy: "Mend the daemon's state directory -- its disk, its room -- and \
                 log in again.",
        finding: None,
    };

    /// An attempt's verdict could not be written to the file.
    LOGIN_ATTEMPT_NOT_SETTLED = {
        id: "login-attempt-not-settled",
        message_id: 0xb572_5eb0_37b1_48f7_b850_cdf9_6798_d729,
        kind: Operational,
        category: Security,
        title: "An attempt's verdict could not be kept",
        explanation: "An attempt to log in was judged -- right, ending the account's \
                      run of failures, or ended for a reason that spends no guess, \
                      taking its failure back -- and the file that keeps the failures \
                      could not be written. While the daemon runs the verdict holds; \
                      after a restart the failure counts again, the side that fails \
                      closed. The entry names the account and why.",
        remedy: "Mend the daemon's state directory -- its disk, its room.",
        finding: None,
    };

    /// An authentication was not begun, as many run already.
    LOGIN_TRANSACTIONS_FULL = {
        id: "login-transactions-full",
        message_id: 0xd10d_9387_e998_4a90_bc64_560d_8d3f_d7d0,
        kind: Operational,
        category: Security,
        title: "An authentication is not begun, as many run already",
        explanation: "A caller asked to authenticate an account while the most \
                      authentications the daemon runs at once were under way: PAM's \
                      modules wait on something, or callers begin and never answer. \
                      The caller is told the daemon is unavailable, and no guess is \
                      spent. The entry names the account and the caller.",
        remedy: "Nothing, where it passes; where it stays, read the entries of the \
                 PAM modules before it, which say what they wait on.",
        finding: None,
    };

    /// An account's next attempt waits, after failures in a row.
    LOGIN_LOCKED_OUT = {
        id: "login-locked-out",
        message_id: 0x83ad_9a00_0a83_4155_8df4_c8b6_c611_983a,
        kind: Operational,
        category: Security,
        title: "An attempt to log in waits after failures in a row",
        explanation: "An account's last failures in a row make its next attempt wait \
                      -- from the fifth, thirty seconds doubling to an hour at most, \
                      never a lock that lasts -- and an attempt came before the wait \
                      was over: it was refused, and its caller told how long. The entry \
                      names the account, the caller, the seconds left and the failures \
                      in a row. Many of them for one account are somebody guessing its \
                      password.",
        remedy: "Nothing, where the person mistyped and waits; where nobody of the \
                 machine tried, somebody guesses the account's password: find the \
                 caller's way to the machine, and give the person a stronger \
                 password.",
        finding: None,
    };

    /// A person was authenticated.
    LOGIN_AUTHENTICATED = {
        id: "login-authenticated",
        message_id: 0xe942_4f7b_27cf_4759_a6b6_d030_3319_d2bf,
        kind: Operational,
        category: Security,
        title: "A person was authenticated",
        explanation: "The answers given for an account were right, and its run of \
                      failures ends. The entry names the account and the caller: the \
                      greeter, before a session, a lock screen, before it unlocks, or \
                      a service of the machine's through PAM.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A guess was wrong, and counts against the account.
    LOGIN_GUESS_FAILED = {
        id: "login-guess-failed",
        message_id: 0x3118_0b40_7b7f_487a_9a99_64ae_8a3a_d348,
        kind: Operational,
        category: Security,
        title: "An attempt to log in failed, and counts against the account",
        explanation: "The answer given for an account was wrong, or a module's own \
                      limit was reached: the failure counts against the account's run, \
                      and from the fifth in a row its next attempt waits. The entry \
                      names the account, the caller, PAM's verdict and the failures in \
                      a row now.",
        remedy: "Nothing, where the person mistyped; many in a row on one account, \
                 that nobody of the machine made, are somebody guessing its \
                 password.",
        finding: None,
    };

    /// An attempt was refused without spending a guess.
    LOGIN_REFUSED = {
        id: "login-refused",
        message_id: 0x137e_b540_8a14_49e0_a1fe_3caa_fd4e_df42,
        kind: Operational,
        category: Security,
        title: "An account may not log in now",
        explanation: "PAM refused the account for a reason that is no wrong answer: it \
                      expired, it is refused, a new password was refused, or a module \
                      changed the account asked for. No guess was spent. The entry \
                      names the account, the caller, PAM's verdict and the failures in \
                      a row.",
        remedy: "Where the person is to log in, an administrator renews the account \
                 in the project's configuration, as PAM's verdict names.",
        finding: None,
    };

    /// An attempt failed for a reason of the system's.
    LOGIN_FAILED_CLOSED = {
        id: "login-failed-closed",
        message_id: 0xec38_4962_883c_4eef_8065_2197_a3d0_268d,
        kind: Operational,
        category: Security,
        title: "An attempt to log in failed closed",
        explanation: "The attempt failed for a reason of the system's -- a module that \
                      could not reach what it needs, or took too long -- or its caller \
                      abandoned it: nobody was authenticated, and no guess was spent. \
                      The entry names the account, the caller, PAM's verdict and the \
                      failures in a row.",
        remedy: "Read the entries of the PAM modules before it, which say what they \
                 could not reach.",
        finding: None,
    };

    /// A right password is on the list of compromised passwords.
    LOGIN_PASSWORD_COMPROMISED = {
        id: "login-password-compromised",
        message_id: 0x49e7_bf54_6cd9_4891_bb3a_a80a_cdba_1a3a,
        kind: Operational,
        category: Security,
        title: "A person's password is on the list of compromised passwords",
        explanation: "A person was authenticated with a password that is on the list \
                      of passwords known from breaches, which are guessed first. The \
                      person was told to change it; nothing else changes. The entry \
                      names the account, never the password.",
        remedy: "Have the person change the password now.",
        finding: None,
    };

    /// A person's session was started.
    LOGIN_SESSION_STARTED = {
        id: "login-session-started",
        message_id: 0xf2c6_0e22_bca8_4ccf_88f3_703c_a4eb_8be6,
        kind: Operational,
        category: Security,
        title: "A person's session is started",
        explanation: "The greeter asked for the session of the person it \
                      authenticated, and systemd took the session's unit. The entry \
                      names the account.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An authentication given up: PAM's next step did not come within the
    /// daemon's bound, or the transaction's thread was gone (REQ-LOGIN-44);
    /// the caller was answered `Unavailable`.
    LOGIN_STEP_MISSING = {
        id: "login-step-missing",
        message_id: 0x0277_780a_7868_6501_289d_2e78_7883_1140,
        kind: Operational,
        category: Security,
        title: "An authentication given up: PAM's next step did not come",
        explanation: "The login daemon waits a bounded time for each step of a \
                      PAM transaction -- a prompt, a message or the verdict -- \
                      and fails closed where none comes, so that a module that \
                      hangs never holds a person or the daemon. The entry names \
                      the account and the caller, and the bound, or says that \
                      the transaction's thread was gone.",
        remedy: "Read the entries of the PAM modules of the stack just before \
                 this one: a module that waits on a network, a device or a \
                 service that is not there takes this long. Mend that module's \
                 cause; the authentication is not retried by itself.",
        finding: None,
    };

    /// A person's session could not be started.
    LOGIN_SESSION_NOT_STARTED = {
        id: "login-session-not-started",
        message_id: 0xd578_3681_de76_4806_bb13_0132_e8e6_61ba,
        kind: Operational,
        category: Reliability,
        title: "A person's session could not be started",
        explanation: "The greeter asked for the session of the person it \
                      authenticated, and systemd did not take the session's unit, or \
                      could not be asked: the person stays at the greeter. The entry \
                      names the account and what systemd said.",
        remedy: "Read the entries of systemd and of the person's session unit about \
                 it, mend what they name, and log in again.",
        finding: None,
    };
}

/// The field that names the account an entry is about, as `/etc/passwd`
/// names it: every entry of an attempt, a lock-out and a session.
pub const ACCOUNT: FieldName = FieldName::new("ATOMOS_LOGIN_ACCOUNT");

/// The field that gives the failures in a row the throttle holds for the
/// [`ACCOUNT`] after the attempt, as a number: 0 where it holds none.
pub const FAILURES: FieldName = FieldName::new("ATOMOS_LOGIN_FAILURES");

/// The field of [`LOGIN_LOCKED_OUT`] that gives the seconds left until the
/// account's next attempt may begin.
pub const WAIT: FieldName = FieldName::new("ATOMOS_LOGIN_WAIT");

/// The field that names who asked, as a word: `greeter`, `lock-screen`,
/// `root` -- a service of the machine's, through PAM -- or `other`.
pub const CALLER: FieldName = FieldName::new("ATOMOS_LOGIN_CALLER");

/// The field of an attempt that failed that names PAM's verdict, as
/// Linux-PAM's headers name it: `PAM_AUTH_ERR`.
pub const STATUS: FieldName = FieldName::new("ATOMOS_LOGIN_STATUS");

/// The field of [`LOGIN_CONNECTION_NOT_ANSWERED`] that counts the
/// connections not answered since the entry before it, which were not
/// said.
pub const PASSED_OVER: FieldName = FieldName::new("ATOMOS_LOGIN_PASSED_OVER");

/// Every field of the login daemon's entries, each named once: what a
/// reader of the journal asks for by name.
pub const FIELDS: [FieldName; 6] = [ACCOUNT, FAILURES, WAIT, CALLER, STATUS, PASSED_OVER];

#[cfg(test)]
mod tests {
    use super::FIELDS;

    /// Requirement: every field of the login daemon's entries is its own
    /// (decision 0256 §2), each named once. Oracle: the names written out.
    #[test]
    fn every_field_is_the_login_daemon_s_and_named_once() {
        let fields = FIELDS;
        let mut names: Vec<&str> = fields.iter().map(super::FieldName::word).collect();
        assert!(
            names.iter().all(|name| name.starts_with("ATOMOS_LOGIN_")),
            "{names:?}"
        );
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), fields.len());
    }
}
