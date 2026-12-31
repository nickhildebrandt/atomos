// SPDX-License-Identifier: Apache-2.0

//! How a claim that prepares something starts a unit for the run it is
//! judged by, and reads that run's lines: by the test daemon's
//! `service-manager run`, never by `systemctl start`.
//!
//! systemd merges a start into a run of the unit under way, and into a
//! start already queued: `systemctl start` after a preparation may return a
//! run begun before it, which read the machine as it was. The threat feed's
//! `tests:a-needed-address-is-taken-out-of-a-version` was judged so on
//! 2026-12-27 -- a start of the fetcher queued as the claim before's run
//! ended had begun a run, and the claim's start joined it. And a run is
//! read by its unit after a cursor (decision 0256 §1,
//! [`run_of`](super::reading::run_of)), which holds that run's lines alone
//! only where no run before it wrote after the cursor. The daemon's step
//! waits until no run of the unit is under way or queued, takes the
//! journal's cursor -- once journald has written what the run before
//! wrote, however late it read it -- starts the unit, and waits for the
//! first run begun after that to end, or says which run it got instead
//! (`atomos-testd`'s `fresh_run`).

use super::reading::TESTD;

/// A script's words that start `unit` -- one word, as the shell reads it --
/// for a run of its own, begun after whatever the script did before, within
/// `within` seconds in all, and hold in `$cursor` the journal's end taken
/// before the start, from which the run's lines and no other run's are
/// read ([`run_of`](super::reading::run_of)). They fail where no such run
/// was named in time, and, as `systemctl start` fails, where the start's
/// job ended otherwise than `done`: a oneshot's run that failed, whose
/// lines are read after `$cursor` as well. `$cursor` is empty where the step took none --
/// the unit never came to rest, or the journal's end could not be read.
/// Written with no quotation mark and no backslash, so that they stand in a
/// quoted text of YAML as they are -- a test's command of a project's
/// (`atomos-cli`'s threat feed tests) -- its `${` written `$${` there.
#[must_use]
pub fn started(unit: &str, within: u32) -> String {
    format!(
        "{{ step=$({TESTD} service-manager run {unit} {within}); stepped=$?; case $step in \
         *Cursor=*) cursor=${{step#*Cursor=}}; cursor=${{cursor%%[[:space:]]*}} ;; *) cursor= ;; \
         esac; [ $stepped = 0 ]; }}"
    )
}

#[cfg(test)]
mod tests {
    use super::started;
    use crate::expectations::reading::TESTD;

    /// What `started` runs as the shell runs it, the daemon a stand-in
    /// that answers `answer` and exits `exit` -- read by `sh`, never
    /// executed, so that no fork of another test's thread holds it open for
    /// writing (`ETXTBSY`): the script's exit, and what `$cursor` held.
    fn ran(answer: &str, exit: u8) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory");
        let daemon = directory.path().join("atomos-testd");
        std::fs::write(
            &daemon,
            format!(
                "[ \"$*\" = 'service-manager run a.service 60' ] || exit 9\nprintf '{answer}'\n\
                 exit {exit}\n"
            ),
        )
        .expect("the stand-in");
        let words = started("a.service", 60).replace(TESTD, &format!("sh {}", daemon.display()));
        let output = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(format!(
                "cursor=before; {words}; e=$?; printf '%s' \"$cursor\"; exit $e"
            ))
            .output()
            .expect("the shell runs");
        (
            output.status.success(),
            String::from_utf8(output.stdout).expect("UTF-8"),
        )
    }

    #[test]
    fn the_words_ask_the_daemon_and_hold_the_cursor_it_took_before_the_start() {
        assert_eq!(
            started("'a.service'", 60),
            format!(
                "{{ step=$({TESTD} service-manager run 'a.service' 60); stepped=$?; case $step \
                 in *Cursor=*) cursor=${{step#*Cursor=}}; cursor=${{cursor%%[[:space:]]*}} ;; *) \
                 cursor= ;; esac; [ $stepped = 0 ]; }}"
            )
        );
        // A cursor as journalctl writes it: fields joined by `;`.
        let cursor = "s=6f;i=2a;b=1c;m=9;t=5;x=7";
        let named = format!("InvocationID={}", "0f".repeat(16));
        // Taken after a run it waited out: the cursor, alone.
        assert_eq!(
            ran(
                &format!("Waited={}\\nCursor={cursor}\\n{named}\\n", "0e".repeat(16)),
                0
            ),
            (true, cursor.to_owned())
        );
        assert_eq!(
            ran(&format!("Cursor={cursor}\\n{named}\\n"), 0),
            (true, cursor.to_owned())
        );
        // A failed start: the words fail, as a start does, and the cursor
        // is held, for the run's lines that say why.
        assert_eq!(
            ran(&format!("Cursor={cursor}\\n{named}\\n"), 1),
            (false, cursor.to_owned())
        );
        // Started, and no run named by the deadline: the cursor its last
        // line, held as well.
        assert_eq!(
            ran(&format!("Cursor={cursor}\\n"), 1),
            (false, cursor.to_owned())
        );
        // None taken: the words fail, and no cursor of before is held.
        assert_eq!(ran("Waited=\\n", 1), (false, String::new()));
        // Within a list of a script's: one command, whatever its words.
        let words = started("a.service", 60);
        assert!(words.starts_with("{ ") && words.ends_with("; }"), "{words}");
    }
}
