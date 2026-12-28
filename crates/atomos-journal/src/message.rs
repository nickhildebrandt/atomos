// SPDX-License-Identifier: Apache-2.0

//! The catalogue of the journal's messages atomos says (decision 0256):
//! every entry that matters to whoever reads the journal after the fact --
//! a person at the machine, an administrator, `atomos doctor`, a test --
//! is an instance of a [`Message`], which names it by a 128-bit identifier
//! (`MESSAGE_ID`, as `sd-id128(3)` writes one), a name, a subject, what it
//! means and what to do about it.
//!
//! The catalogue is written once, here, and said as systemd's message
//! catalogue (`journalctl(1)`, `--catalog`; systemd's "Journal Message
//! Catalogs"), which every image carries under `/usr/lib/systemd/catalog/`:
//! `journalctl -x` explains an entry of atomos's as it explains one of
//! systemd's. A test reads what entries a test or a reader matches by their
//! identifier, never by their prose, which may be reworded (M0.112).

use std::fmt::Write as _;

use crate::entry::FieldName;

/// The account a message is about, by its name: `ATOMOS_ACCOUNT`, of
/// [`AUTHENTICATION_SUCCEEDED`] and [`AUTHENTICATION_FAILED`].
pub const ACCOUNT: FieldName = FieldName::new("ATOMOS_ACCOUNT");

/// Who asked for what a message records, by a word of its sayer's:
/// `ATOMOS_CALLER`, of [`AUTHENTICATION_SUCCEEDED`] and
/// [`AUTHENTICATION_FAILED`].
pub const CALLER: FieldName = FieldName::new("ATOMOS_CALLER");

/// The status a message's act ended with, by its name in its library's
/// headers -- PAM's `PAM_AUTH_ERR`: `ATOMOS_STATUS`, of
/// [`AUTHENTICATION_FAILED`].
pub const STATUS: FieldName = FieldName::new("ATOMOS_STATUS");

/// The unit that says [`AUTHENTICATION_SUCCEEDED`] and
/// [`AUTHENTICATION_FAILED`]: the login daemon's, named as its program
/// (roadmap M22.16). A SIEM is sent those messages only where journald says
/// this unit wrote them (decision 0356), so the daemon's carrier gives its
/// unit this name, read from here.
pub const LOGIN_UNIT: &str = "atomos-login.service";

/// One message of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    /// Its identifier, 128 bits drawn at random once and never reused.
    pub id: u128,
    /// Its name, in kebab case, as a terminal shows it beside the text.
    pub name: &'static str,
    /// What it is about, in a line: the catalogue's `Subject`.
    pub subject: &'static str,
    /// What it means.
    pub explanation: &'static str,
    /// What to do about it.
    pub remedy: &'static str,
}

impl Message {
    /// The identifier as the journal writes it: 32 lower-case hexadecimal
    /// digits.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{:032x}", self.id)
    }
}

/// A mediator decided a request for access and recorded it (decision 0297
/// point 6): every access record of `atomos-access`, whichever mediator
/// wrote it.
pub static ACCESS_DECISION: Message = Message {
    id: 0xd9f7_be5b_06ff_4e81_94f5_934c_ed7b_67e3,
    name: "access-decision",
    subject: "A request for access decided",
    explanation: "A mediator of atomos -- the authority, a consent, an \
                  admission -- decided whether a subject may do something \
                  with an object, and recorded its decision here. \
                  ATOMOS_ACCESS_SUBJECT names who asked, ATOMOS_ACCESS_OBJECT \
                  what for and ATOMOS_ACCESS_VERB to do what; \
                  ATOMOS_ACCESS_VERDICT is the answer (allow, once, ask or \
                  refuse), ATOMOS_ACCESS_SOURCE where it came from, and \
                  ATOMOS_ACCESS_PRESENT whether the person was present. An \
                  entry counts as a record only where a mediator's system \
                  unit wrote it, as journald's own fields say.",
    remedy: "Nothing, where the decision was the one meant. Where a request \
             was refused that should have been granted, the source names \
             what decided it: the project's signed configuration, a \
             package's rule, the person's answer or a failure, which the \
             mediator's entries around this one name.",
};

/// A person's authentication succeeded: the login daemon judged the
/// password -- or whatever else PAM asked -- right for the account, for the
/// greeter, a session's lock screen or a service of the machine's that asks
/// a person's password through PAM.
pub static AUTHENTICATION_SUCCEEDED: Message = Message {
    id: 0x87be_9985_4094_46bd_a54a_d784_726c_6c44,
    name: "authentication-succeeded",
    subject: "A person authenticated",
    explanation: "The login daemon ran PAM's authentication for an account and \
                  it succeeded: the person proved they are who the account \
                  is. ATOMOS_ACCOUNT names the account, ATOMOS_CALLER who \
                  asked -- the greeter, a session's lock screen, or root for \
                  a service of the machine's such as the text console's \
                  login or polkit. Shipped to a security receiver as OCSF's \
                  Authentication, a logon that succeeded.",
    remedy: "Nothing, where the person was meant to log in. Where nobody \
             should have, the account's password is known to someone else: \
             change it, and read the entries of the same account before this \
             one for the guesses that led to it.",
};

/// A person's authentication failed: the login daemon judged what was
/// given wrong, the account may not log in now, or PAM could not judge and
/// the daemon failed closed.
pub static AUTHENTICATION_FAILED: Message = Message {
    id: 0x92a8_b61d_9b0a_4ced_a9a5_47d2_fcf6_4ce6,
    name: "authentication-failed",
    subject: "A person's authentication failed",
    explanation: "The login daemon ran PAM's authentication for an account and \
                  it did not succeed. ATOMOS_ACCOUNT names the account, \
                  ATOMOS_CALLER who asked, and ATOMOS_STATUS PAM's status, \
                  which says why: a wrong password (PAM_AUTH_ERR), an \
                  account that may not log in now (PAM_ACCT_EXPIRED, \
                  PAM_NEW_AUTHTOK_REQD, PAM_PERM_DENIED), or a stack that \
                  could not judge (PAM_SYSTEM_ERR, PAM_AUTHINFO_UNAVAIL), \
                  where the daemon fails closed. Shipped to a security \
                  receiver as OCSF's Authentication, a logon that failed.",
    remedy: "One failure is a mistyped password. Many for one account in a \
             short time are guesses, which the password policy's throttle \
             slows down: find who asked, and whether the account's password \
             must be changed. A stack that could not judge needs its PAM \
             configuration and the entries around this one read.",
};

/// A program left out entries of one line of its source, for their number:
/// [`crate::limit`].
pub static ENTRIES_LEFT_OUT: Message = Message {
    id: 0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10,
    name: "entries-left-out",
    subject: "Entries left out for their number",
    explanation: "One line of the program's source said more entries within \
                  the interval than the journal takes from it, and the rest \
                  were left out, counted. The entry names the line, how many \
                  were left out and in how long. A program that says the same \
                  thing that often is usually caught in a loop: something it \
                  needs failing again at once, such as a permission refused \
                  or a peer that is not there.",
    remedy: "Read the entries of the same program just before this one: the \
             first of the run says what failed. Mend that cause; the entries \
             stop by themselves.",
};

/// The hardware test harness measured a claim of the machine's hardware
/// and recorded it (decision 0263): every record of the program.
pub static HARDWARE_CLAIM: Message = Message {
    id: 0x7d7c_86db_3e45_46c5_a5ce_95cb_b7ef_a89f,
    name: "hardware-claim",
    subject: "A claim of the hardware measured on this machine",
    explanation: "The hardware test harness measured one claim of this \
                  machine's hardware -- sleep, the lid, power, heat, the \
                  GPU, the input's latency -- and recorded it here, beside \
                  what the machine's services said at the time. \
                  ATOMOS_CLAIM names the claim, ATOMOS_VERDICT says whether \
                  it held, failed, was unmet or invalid, or was recorded for \
                  its trend, ATOMOS_REQUIREMENTS names what it verifies, \
                  each ATOMOS_MEASURE_ field is a measure with its unit, and \
                  ATOMOS_RECORD is the record whole.",
    remedy: "Nothing, where it held or was recorded. Where it failed, read \
             the record's evidence and the entries of the machine's \
             services around it; where it was invalid, measure it again; \
             where it was unmet, give the claim what it needs.",
};

/// The hardware test harness began or ended a step of a run -- a
/// recording of the machine's displays, sleep or gestures -- and said so as
/// it happened (decision 0263).
pub static HARDWARE_STEP: Message = Message {
    id: 0x4544_2b84_5293_4b0b_a8f9_1088_937d_b3d3,
    name: "hardware-step",
    subject: "A step of a hardware measurement on this machine",
    explanation: "The hardware test harness began or ended one step of a \
                  run on this machine -- a recording of its displays, its \
                  sleep or its gestures -- and said so as it happened, so \
                  that the entries of the machine's services between a \
                  step's start and its end are read beside it. The record \
                  of the claim the step measured follows as a hardware-claim \
                  entry.",
    remedy: "Nothing: the entry marks a step. Where a step began and no end \
             follows, the harness stopped within it; read its controller's \
             output.",
};

/// The keyring said at its start which periods it keeps its certificates
/// by (Q-266): every start of `atomos-keyring`.
pub static KEYRING_PERIODS: Message = Message {
    id: 0x7140_dfc3_22fe_44f7_9222_80d7_458c_1fb8,
    name: "keyring-periods",
    subject: "The periods the keyring keeps the internal CA's certificates by",
    explanation: "The keyring said at its start which periods it keeps. \
                  ATOMOS_PERIODS is shipped where they are an image's own, \
                  and short where the keyring's configuration says so: the \
                  long run's, which only the image of a machine under test \
                  on the virtual clock is given. The entry's message says \
                  how long the internal CA's servers' intermediate lasts, \
                  how long before its end another is issued, and how often \
                  the watch looks.",
    remedy: "Nothing, where it says shipped, or short on a machine under \
             test. Short anywhere else means the machine carries a keyring \
             configuration no build of its image writes: install the image \
             as its build made it.",
};

/// A process ended by a signal whose action is a core dump, said by the
/// crash handler the kernel hands every such crash to
/// (`atomos-crash-handler`, `kernel.core_pattern`): its program, its unit,
/// the signal and where it was, and never its environment, its arguments,
/// its files or its memory.
pub static PROCESS_CRASHED: Message = Message {
    id: 0xe8f4_9f59_2c9c_4cb4_be4e_cc05_60ac_0900,
    name: "process-crashed",
    subject: "A process crashed",
    explanation: "A process was ended by a signal whose action is a core \
                  dump -- SIGSEGV, SIGABRT, SIGBUS and their kind -- and the \
                  kernel handed it to the crash handler, which keeps no copy \
                  of its memory. COREDUMP_PID, COREDUMP_UID and \
                  COREDUMP_SIGNAL_NAME name the process, its user and the \
                  signal, COREDUMP_UNIT and COREDUMP_USER_UNIT the units it \
                  ran in, ATOMOS_PROGRAM and ATOMOS_BUILD_ID its program's \
                  file and the build it is, and ATOMOS_CRASH_MODULE, \
                  ATOMOS_CRASH_MODULE_BUILD_ID and ATOMOS_CRASH_ADDRESS the \
                  instruction it was at, as an address within that file. \
                  The process's environment, its arguments, its open files \
                  and its memory are never read into the entry: they may \
                  hold a secret or a document's name.",
    remedy: "A program that crashes has a defect. The build identifiers \
             name the exact files: the crash address resolved against the \
             module of that build identifier's debugging information names \
             the function. Read the unit's entries before this one for what \
             the program was doing, and report the crash with this entry.",
};

/// A program said, as it ended, what the unit it ran in held at most
/// (measurement 0240, amended 2026-12-26): every part of the updater a unit
/// starts.
pub static UNIT_MEMORY_PEAK: Message = Message {
    id: 0x6959_6718_e1b3_455e_80f2_933f_aa90_733f,
    name: "unit-memory-peak",
    subject: "The most memory a unit held",
    explanation: "A program of atomos's ended and said the most memory the \
                  unit it ran in held until then, as the kernel counts it for \
                  the unit's group (memory.peak). _SYSTEMD_UNIT names the \
                  unit and ATOMOS_MEMORY_PEAK is the number of bytes. systemd \
                  says the same of a unit that stops only where it used a \
                  second of processor time, 64 MiB or a mebibyte of a disk, \
                  and a unit made for one connection is gone once it ends: \
                  the program says it itself, so that every run of it can be \
                  held to the share of the memory its measurement gives it.",
    remedy: "Nothing: the entry is a reading. Where the number is above the \
             part's share in measurement 0240, the part grew: measure it \
             again and find what it holds.",
};

/// Every message of the catalogue, in the order of their names.
pub static MESSAGES: &[&Message] = &[
    &ACCESS_DECISION,
    &AUTHENTICATION_FAILED,
    &AUTHENTICATION_SUCCEEDED,
    &ENTRIES_LEFT_OUT,
    &HARDWARE_CLAIM,
    &HARDWARE_STEP,
    &KEYRING_PERIODS,
    &PROCESS_CRASHED,
    &UNIT_MEMORY_PEAK,
];

/// The catalogue as systemd's message catalogue writes it: for each
/// message, `-- ` and its identifier, its headers, an empty line and its
/// text. Every image carries it as `/usr/lib/systemd/catalog/atomos.catalog`.
#[must_use]
pub fn catalogue() -> String {
    let mut text = String::from(
        "#  SPDX-License-Identifier: Apache-2.0\n#\n\
         #  atomos's messages, as journalctl -x explains them (decision 0256).\n",
    );
    for message in MESSAGES {
        let _ = write!(
            text,
            "\n-- {}\nSubject: {}\nDefined-By: atomos\n\n{}\n\nWhat to do: {}\n",
            message.id(),
            message.subject,
            message.explanation,
            message.remedy
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ENTRIES_LEFT_OUT, MESSAGES, catalogue};

    #[test]
    fn each_message_has_an_identifier_and_a_name_of_its_own_in_name_order() {
        let ids: BTreeSet<u128> = MESSAGES.iter().map(|message| message.id).collect();
        let names: Vec<&str> = MESSAGES.iter().map(|message| message.name).collect();
        assert_eq!(ids.len(), MESSAGES.len());
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
        for message in MESSAGES {
            assert_ne!(message.id, 0, "{}", message.name);
            assert!(
                message
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "{}",
                message.name
            );
            for text in [message.subject, message.explanation, message.remedy] {
                assert!(!text.is_empty() && !text.contains('\n'), "{}", message.name);
            }
        }
    }

    #[test]
    fn an_identifier_is_said_as_thirty_two_hexadecimal_digits() {
        assert_eq!(ENTRIES_LEFT_OUT.id(), "fdace22a75b84508b6bb5001fb225e10");
    }

    #[test]
    fn the_catalogue_is_said_as_systemd_s_message_catalogue() {
        let text = catalogue();
        assert!(text.contains(
            "\n-- fdace22a75b84508b6bb5001fb225e10\nSubject: Entries left out for their number\nDefined-By: atomos\n\nOne line of"
        ));
        assert_eq!(text.matches("\n-- ").count(), MESSAGES.len());
    }
}
