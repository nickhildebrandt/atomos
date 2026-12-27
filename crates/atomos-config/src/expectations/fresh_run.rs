// SPDX-License-Identifier: Apache-2.0

//! How a claim that prepares something starts a unit for the run it is
//! judged by: by the test daemon's `service-manager run`, never by
//! `systemctl start`.
//!
//! systemd merges a start into a run of the unit under way, and into a
//! start already queued: `systemctl start` after a preparation may return a
//! run begun before it, which read the machine as it was. The threat feed's
//! `tests:a-needed-address-is-taken-out-of-a-version` was judged so on
//! 2026-12-27 -- a start of the fetcher queued as the claim before's run
//! ended had begun a run, and the claim's start joined it. The daemon's
//! step waits until no
//! run of the unit is under way or queued, starts it, and names the first
//! run begun after that -- one begun after the preparation -- by its
//! invocation, or says which run it got instead (`atomos-testd`'s
//! `fresh_run`).

use super::reading::TESTD;

/// A script's words that start `unit` -- one word, as the shell reads it --
/// for a run of its own, begun after whatever the script did before, within
/// `within` seconds in all, and hold that run's invocation in `$run`, as
/// the journal's `_SYSTEMD_INVOCATION_ID` names it. They fail where no such
/// run was named in time, and, as `systemctl start` fails, where the
/// start's job ended otherwise than `done`: a oneshot's run that failed.
#[must_use]
pub fn started(unit: &str, within: u32) -> String {
    format!("run=$({TESTD} service-manager run {unit} {within}) && run=${{run##*InvocationID=}}")
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::started;
    use crate::expectations::reading::TESTD;

    /// What `started` runs as the shell runs it, the daemon a stand-in
    /// that answers `answer` and exits `exit` -- read by `sh`, never
    /// executed, so that no fork of another test's thread holds it open for
    /// writing (`ETXTBSY`): the script's exit, and what `$run` held.
    fn ran(answer: &str, exit: u8) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory");
        let daemon = directory.path().join("atomos-testd");
        let mut file = std::fs::File::create(&daemon).expect("the stand-in");
        write!(
            file,
            "[ \"$*\" = 'service-manager run a.service 60' ] || exit 9\nprintf '{answer}'\nexit {exit}\n"
        )
        .expect("written");
        drop(file);
        let words = started("a.service", 60).replace(TESTD, &format!("sh {}", daemon.display()));
        let output = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(format!("{words}; e=$?; printf '%s' \"$run\"; exit $e"))
            .output()
            .expect("the shell runs");
        (
            output.status.success(),
            String::from_utf8(output.stdout).expect("UTF-8"),
        )
    }

    #[test]
    fn the_words_ask_the_daemon_and_hold_the_run_it_named() {
        assert_eq!(
            started("'a.service'", 60),
            format!(
                "run=$({TESTD} service-manager run 'a.service' 60) && \
                 run=${{run##*InvocationID=}}"
            )
        );
        // Named after a run it waited out: the run named, alone.
        let named = "0f".repeat(16);
        assert_eq!(
            ran(
                &format!("Waited={}\\nInvocationID={named}\\n", "0e".repeat(16)),
                0
            ),
            (true, named.clone())
        );
        assert_eq!(
            ran(&format!("InvocationID={named}\\n"), 0),
            (true, named.clone())
        );
        // A failed start, or none named: the words fail, as a start does.
        let (worked, _) = ran(&format!("InvocationID={named}\\n"), 1);
        assert!(!worked);
        let (worked, held) = ran("", 1);
        assert!(!worked && held.is_empty(), "{held}");
    }
}
