// SPDX-License-Identifier: Apache-2.0

//! A crash and what the journal says of it (roadmap M4.208, measurement
//! 0410): a marked program crashed on a running machine, and its entry and
//! the journal since read back. The mark is one random word, put where a
//! person's program holds a secret or a document's name -- its
//! environment, its argument, the name of a file it holds open, its working
//! directory -- and the crash is said once, by atomos's handler, without
//! it; and nothing in the journal holds it, a person's program having been
//! handed its document by `Open` (roadmap M22.439).

use atomos_config::accounts::CRASH_HANDLER;
use atomos_config::expectations::reading::TESTD;

/// A new mark of `what` -- `crash`, `document`, `typed` --: a word no
/// machine holds before the test puts it there.
pub(crate) fn mark(what: &str) -> String {
    format!(
        "atomos-{what}-mark-{:x}",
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
/// own account's user ID; how many lines of any entry since the cursor
/// hold `mark` -- the crashed process's own entries among them, which
/// journald stamps with its command line (`_CMDLINE`,
/// `systemd.journal-fields(7)`), so that a program given a document's
/// name on its command line says it in each (roadmap M22.439) -- and
/// those lines.
pub(crate) fn the_crash_s_journal(mark: &str) -> String {
    let since = "journalctl --no-pager --output=export --after-cursor=\"$cursor\" \
                 | awk -v RS=";
    let marked = format!("'index($0, \"{mark}\")'");
    // The catalogue's message of a crash atomos's handler said, by its
    // identifier, read from the catalogue itself: no copy to fall behind.
    let crashed = atomos_journal::message::PROCESS_CRASHED.id();
    format!(
        "{TESTD} journal-says --within 60 --contains \"Process $pid \" -- --boot \
         MESSAGE_ID={crashed} COREDUMP_PID=$pid || true; \
         echo \"said $(journalctl --boot --no-pager --output=cat MESSAGE_ID={crashed} \
         COREDUMP_PID=$pid | grep -c \"^Process $pid \" || true)\"; \
         journalctl --boot --no-pager --output=export MESSAGE_ID={crashed} COREDUMP_PID=$pid \
         | grep -a -e '^MESSAGE=' -e '^COREDUMP_' -e '^ATOMOS_' -e '^_UID='; \
         echo \"account=$(id -u {account})\"; \
         echo \"marked $({since} {marked} | grep -ac {mark} || true)\"; \
         {since} {marked} | grep -a -e '^SYSLOG_IDENTIFIER=' -e '^_TRANSPORT=' -e '^_PID=' \
         -e {mark} | cut -c1-200",
        account = CRASH_HANDLER.name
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
    /// cursor holding the mark.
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

/// A person's program crashed holding a document: the Text Editor, started
/// by its own unit in a session that runs, with the mark in its
/// environment, and handed a document whose name and folder hold the mark
/// by `Open` -- as every launcher hands an app its documents (decision
/// 0238, roadmap M22.439) -- then ended by `SIGABRT`. Said once by
/// atomos's handler, by the program, its unit in `ada`'s manager, the
/// signal and a build identifier, of `ada`; the mark in no entry since,
/// the editor's own among them. The test's own call holds the mark on its
/// command line and goes to the editor running, so that the bus starts
/// nothing for it: the bus says the command line of a process whose call
/// starts a service. Root's key is `root`, `ada`'s `key`.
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

    let mark = mark("crash");
    let identifier = atomos_programs::TEXT_EDITOR
        .identifier
        .expect("the Text Editor's identifier");
    let editor = atomos_peer::unit::app_unit(identifier);
    let cursor = as_root(port, root, &format!("{CURSOR}; echo \"$cursor\""));
    let cursor = cursor.trim();
    let uid = as_ada(port, key, "id -u", "ada's user ID");
    let folder = format!("/home/ada/{mark}-folder");
    let document = format!("{folder}/{mark}-document.txt");
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{editor}' && \
             systemctl --user set-environment ATOMOS_CRASH_MARK={mark}-environment && \
             mkdir -p {folder} && echo 'a letter' > {document} && \
             systemctl --user start '{editor}' && \
             busctl --user call {identifier} {} org.freedesktop.Application Open 'asa{{sv}}' \
             1 file://{document} 0",
            atomos_activation::object_path(identifier)
        ),
        "the Text Editor could not be handed a document",
    );
    let up = as_ada_until(
        port,
        key,
        &format!(
            "echo \"pid $(systemctl --user show -P MainPID '{editor}')\"; \
             grep -q '{mark}-document.txt' ~/.local/share/{identifier}/session.json \
             2>/dev/null && echo held || echo waiting"
        ),
        "the Text Editor holding the document",
        |said| !said.contains("pid 0\n") && said.ends_with("held\n"),
    );
    let pid = up
        .lines()
        .find_map(|line| line.strip_prefix("pid "))
        .expect("its process")
        .to_owned();
    as_ada(
        port,
        key,
        &format!("systemctl --user kill --kill-whom=main -s ABRT '{editor}'"),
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
        Some(editor.as_str()),
        "the crash's entry names another unit of the person's:\n{said}"
    );
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment ATOMOS_CRASH_MARK && \
             systemctl --user stop '{editor}' && rm -r {folder}"
        ),
        "the document could not be taken away",
    );
}

#[cfg(test)]
mod tests {
    /// The journal is asked for the handler's entry by the catalogue's own
    /// identifier of it, each of the three times: a copy of the identifier
    /// would fall behind a change of the catalogue's, and the crash test
    /// would count none said and blame the handler (crashsecrets2's
    /// review, finding 4). Technique: example. Oracle: the shell's words.
    #[test]
    fn the_crash_s_journal_asks_by_the_catalogue_s_identifier() {
        let words = super::the_crash_s_journal("atomos-crash-mark-0");
        let asked = format!(
            "MESSAGE_ID={}",
            atomos_journal::message::PROCESS_CRASHED.id()
        );
        assert_eq!(words.matches(&asked).count(), 3, "{words}");
        assert_eq!(words.matches("MESSAGE_ID=").count(), 3, "{words}");
    }
}
