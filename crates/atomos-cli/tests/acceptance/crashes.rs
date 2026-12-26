// SPDX-License-Identifier: Apache-2.0

//! A crash and what the journal says of it (roadmap M4.208, measurement
//! 0410): a marked program crashed on a running machine, and its entry and
//! the journal since read back. The mark is one random word, put where a
//! person's program holds a secret or a document's name -- its
//! environment, its argument, the name of a file it holds open, its working
//! directory -- and the crash is said once, by atomos's handler, without
//! it.

use atomos_config::expectations::CRASH_ACCOUNT;
use atomos_config::expectations::reading::TESTD;

/// The catalogue's message of a crash atomos's handler said, by its
/// identifier (`atomos_journal::message::PROCESS_CRASHED`).
pub(crate) const CRASHED: &str = "e8f49f592c9c4cb4be4ecc0560ac0900";

/// A new mark: a word no machine holds before the test puts it there.
pub(crate) fn mark() -> String {
    format!(
        "atomos-crash-mark-{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    )
}

/// The shell's words that take the journal's cursor into `$cursor`: where
/// it ends before the crash.
pub(crate) const CURSOR: &str =
    "cursor=$(journalctl -n 0 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')";

/// The shell's words, run as root after the crash of process `$pid` and a
/// cursor in `$cursor`, that say what the journal says of it: how many of
/// the handler's entries name it, once the test daemon saw the first
/// within a minute (`journal-says`); the entry's fields of the handler and
/// systemd's, and the user journald saw send it (`_UID`); the handler's
/// own account's user ID; how many lines of any entry since the cursor hold `mark`,
/// and those lines -- of every entry but those the crashed process said
/// itself while it ran, which are its own and not the crash's: journald
/// stamps each with the process's command line (`_CMDLINE`,
/// `systemd.journal-fields(7)`), a document's name among it where the
/// program was given one, whether it crashes or not. Those are said
/// after, for the record (measurement 0410, "What remains").
pub(crate) fn the_crash_s_journal(mark: &str) -> String {
    let since = "journalctl --no-pager --output=export --after-cursor=\"$cursor\" \
                 | awk -v RS= -v own=\"_PID=$pid\"";
    let others = format!("'index($0, \"{mark}\") && !index($0, \"\\n\" own \"\\n\")'");
    let own = format!("'index($0, \"{mark}\") && index($0, \"\\n\" own \"\\n\")'");
    format!(
        "{TESTD} journal-says --within 60 --contains \"Process $pid \" -- --boot \
         MESSAGE_ID={CRASHED} COREDUMP_PID=$pid || true; \
         echo \"said $(journalctl --boot --no-pager --output=cat MESSAGE_ID={CRASHED} \
         COREDUMP_PID=$pid | grep -c \"^Process $pid \" || true)\"; \
         journalctl --boot --no-pager --output=export MESSAGE_ID={CRASHED} COREDUMP_PID=$pid \
         | grep -a -e '^MESSAGE=' -e '^COREDUMP_' -e '^ATOMOS_' -e '^_UID='; \
         echo \"account=$(id -u {CRASH_ACCOUNT})\"; \
         echo \"marked $({since} {others} | grep -ac {mark} || true)\"; \
         {since} {others} | grep -a {mark} | cut -c1-200; \
         echo 'its own:'; {since} {own} | grep -a -e '^SYSLOG_IDENTIFIER=' -e '^_TRANSPORT=' \
         -e '^MESSAGE=' -e {mark} | cut -c1-200"
    )
}

/// What [`the_crash_s_journal`] said, read.
#[derive(Debug)]
pub(crate) struct CrashEntry<'a> {
    /// All of it, for the failure's message.
    pub(crate) whole: &'a str,
}

impl<'a> CrashEntry<'a> {
    /// `whole`, read.
    pub(crate) const fn of(whole: &'a str) -> Self {
        Self { whole }
    }

    /// The value of the entry's field `name`, where it has one.
    pub(crate) fn field(&self, name: &str) -> Option<&'a str> {
        let prefix = format!("{name}=");
        self.whole
            .lines()
            .find_map(|line| line.strip_prefix(prefix.as_str()))
    }

    /// The crash said once, by the program named `program`, `signal`'s
    /// name and a build identifier, of `user`, with its crash site -- a
    /// module, its build identifier and an address -- and sent by the
    /// handler as its own account's, not root's; and no line since the
    /// cursor holding the mark, but in the crashed process's own entries.
    pub(crate) fn said_once_without_the_mark(&self, program: &str, signal: &str, user: u32) {
        let whole = self.whole;
        assert!(
            whole.contains("said 1\n"),
            "the crash was not said once by atomos's handler:\n{whole}"
        );
        assert_eq!(
            (
                self.field("ATOMOS_PROGRAM"),
                self.field("COREDUMP_SIGNAL_NAME"),
                self.field("COREDUMP_UID"),
            ),
            (Some(program), Some(signal), Some(user.to_string().as_str())),
            "the crash's entry names another program, signal or user:\n{whole}"
        );
        let hexadecimal = |name: &str| {
            let value = self.field(name).unwrap_or_default();
            value.len() >= 2 && value.bytes().all(|digit| digit.is_ascii_hexdigit())
        };
        assert!(
            hexadecimal("ATOMOS_BUILD_ID") && hexadecimal("ATOMOS_CRASH_MODULE_BUILD_ID"),
            "the crash's entry names no build identifier of its program or its module:\n{whole}"
        );
        assert!(
            self.field("ATOMOS_CRASH_MODULE")
                .is_some_and(|module| module.contains(".so"))
                && self
                    .field("ATOMOS_CRASH_ADDRESS")
                    .is_some_and(|address| address.starts_with("0x")),
            "the crash's entry names no crash site:\n{whole}"
        );
        let account = self.field("account").map(str::trim);
        assert!(
            account.is_some_and(|id| !id.is_empty() && id != "0") && self.field("_UID") == account,
            "the crash's entry was not sent by the handler's own account:\n{whole}"
        );
        assert!(
            whole.contains("marked 0\n"),
            "the journal holds what the crashed program held:\n{whole}"
        );
    }
}

/// The unit a person's crashed program runs in, started by the test.
const DOCUMENT_UNIT: &str = "atomos-crash-document.service";

/// A person's program crashed with a document's name as its argument: the
/// Text Editor, started by `ada`'s service manager in a session that runs
/// -- the session's own editor stopped first, so that this one is the
/// app's one instance and keeps its own arguments -- with the mark in its
/// environment, its working directory and the document's name it is
/// given, and ended by `SIGABRT` once it is on the session's bus. Said
/// once by atomos's handler, by the program, its unit in `ada`'s manager,
/// the signal and a build identifier, of `ada`; the mark in no entry since
/// but the editor's own, which journald stamps with its command line.
/// Root's key is `root`, `ada`'s `key`.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_person_s_crashed_program_is_said_without_its_document(
    port: u16,
    key: &std::path::Path,
    root: &std::path::Path,
) {
    use super::desktop::{as_ada, as_ada_until};
    use super::pooled::as_root;

    let mark = mark();
    let identifier = atomos_programs::TEXT_EDITOR
        .identifier
        .expect("the Text Editor's identifier");
    let editor = atomos_peer::unit::app_unit(identifier);
    let cursor = as_root(port, root, &format!("{CURSOR}; echo \"$cursor\""));
    let cursor = cursor.trim();
    let uid = as_ada(port, key, "id -u", "ada's user ID");
    let folder = format!("/home/ada/{mark}-folder");
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{editor}' && mkdir -p {folder} && \
             echo 'a letter' > {folder}/{mark}-document.txt && \
             systemd-run --user --quiet --unit={DOCUMENT_UNIT} --slice=app.slice \
             --description='a document opened' --working-directory={folder} \
             --setenv=ATOMOS_CRASH_MARK={mark}-environment {} {folder}/{mark}-document.txt",
            atomos_programs::TEXT_EDITOR.path
        ),
        "the Text Editor could not be started with a document",
    );
    let up = as_ada_until(
        port,
        key,
        &format!(
            "echo \"pid $(systemctl --user show -P MainPID {DOCUMENT_UNIT})\"; \
             busctl --user --no-pager --no-legend list | grep -c '^{identifier} ' || true"
        ),
        "the Text Editor on the session's bus",
        |said| !said.contains("pid 0\n") && said.ends_with("1\n"),
    );
    let pid = up
        .lines()
        .find_map(|line| line.strip_prefix("pid "))
        .expect("its process")
        .to_owned();
    as_ada(
        port,
        key,
        &format!("systemctl --user kill --kill-whom=main -s ABRT {DOCUMENT_UNIT}"),
        "the Text Editor could not be sent SIGABRT",
    );
    let said = as_root(
        port,
        root,
        &format!(
            "pid={pid}; cursor='{cursor}'; {}",
            the_crash_s_journal(&mark)
        ),
    );
    eprintln!("a person's program crashed:\n{said}");
    let entry = CrashEntry::of(&said);
    entry.said_once_without_the_mark(
        "atomos-text-editor",
        "SIGABRT",
        uid.trim().parse().expect("a user ID"),
    );
    assert_eq!(
        entry.field("COREDUMP_USER_UNIT"),
        Some(DOCUMENT_UNIT),
        "the crash's entry names another unit of the person's:\n{said}"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user reset-failed {DOCUMENT_UNIT} || true; rm -r {folder}"),
        "the document could not be taken away",
    );
}
