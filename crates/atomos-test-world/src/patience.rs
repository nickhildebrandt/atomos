// SPDX-License-Identifier: Apache-2.0

//! How long the test daemon gives a command a claim runs: [`PATIENCE`], or
//! what the command's own `timeout(1)` lets it run, read from its argument
//! vector -- which `atomos test` reads too, to wait for the daemon's answers
//! no shorter than the daemon waits for a claim's.

use std::time::Duration;

/// How long a command a claim runs may take.
///
/// Every claim's command answers in well under a second on a machine that
/// works; one that has not answered in this long is a question that will not
/// be answered, and waiting on it would leave every claim after it unasked and
/// the run without the summary a harness waits for.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// How long `atomos test` waits for the answer to one of the operator's
/// tests asked by its id -- the prober's, or a test's step of the image's
/// daemon: the longest a test may take, ten minutes (Q-186), and a minute
/// to ask it in. The daemon's answer to a step, every read it makes
/// included, stays within it, so that a failure comes with what it says.
pub const A_TEST: Duration = Duration::from_mins(11);

/// How long `argv` is given: [`PATIENCE`] -- or, where it runs what it runs
/// under a `timeout` of its own, as an operator's test does for as long as
/// the test says (Q-186, up to ten minutes), that and ten seconds more, for
/// `timeout` to end it and say so -- its kill after the `TERM` counted in,
/// where it is given one (`--kill-after`), so that a script whose cleanup
/// takes its time is not given up on while `timeout` still waits for it.
#[must_use]
pub fn patience_of(argv: &[&str]) -> Duration {
    (0..argv.len())
        .filter(|&at| argv.get(at) == Some(&"timeout"))
        .find_map(|at| argv.get(at + 1..).and_then(timed))
        .map_or(PATIENCE, |seconds| {
            PATIENCE.max(Duration::from_secs(seconds + 10))
        })
}

/// How long `timeout(1)`, given `words`, lets what it runs run, in whole
/// seconds: its duration, and its kill after it, read past the options it
/// takes before its duration.
fn timed(words: &[&str]) -> Option<u64> {
    let mut words = words.iter();
    let mut kill_after = 0;
    loop {
        let word = *words.next()?;
        if let Some(seconds) = word.strip_prefix("--kill-after=") {
            kill_after = seconds.parse().ok()?;
        } else if matches!(word, "-k" | "--kill-after") {
            kill_after = words.next()?.parse().ok()?;
        } else if matches!(word, "-s" | "--signal") {
            words.next()?;
        } else if !(word.starts_with("--signal=")
            || matches!(
                word,
                "--foreground" | "--preserve-status" | "-v" | "--verbose"
            ))
        {
            return word.parse::<u64>().ok().map(|seconds| seconds + kill_after);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PATIENCE;

    #[test]
    fn a_command_under_a_timeout_of_its_own_is_given_that_long() {
        // An operator's test of five minutes was ended after one: the
        // daemon's own limit came first (Q-186).
        use std::time::Duration;
        assert_eq!(
            super::patience_of(&["timeout", "300", "/bin/bash", "loop.sh"]),
            Duration::from_secs(310)
        );
        assert_eq!(
            super::patience_of(&["sh", "-c", "\"$@\"", "sh", "timeout", "120", "/bin/false"]),
            Duration::from_secs(130),
            "turned round, the timeout inside"
        );
        assert_eq!(
            super::patience_of(&["timeout", "10", "/bin/true"]),
            PATIENCE
        );
        assert_eq!(super::patience_of(&["nmcli", "-g", "x"]), PATIENCE);
    }

    #[test]
    fn a_command_killed_after_its_timeout_is_given_its_kill_as_well() {
        // Pairwise v1 of 2026-12-25 on build11: exhaustion:fork_bomb's
        // cleanup ran past its `timeout`, and the daemon gave the claim up
        // while it ran. Requirement: a command `timeout(1)` kills some time
        // after its `TERM` is given that time too, however the option is
        // spelled and whatever other options come before its duration.
        // Partitions: `--kill-after=`, and `-k` and `--kill-after` apart
        // from their value, with a signal or `--foreground` beside them; an
        // option without its value or duration. Oracle: timeout(1)'s
        // options.
        use std::time::Duration;
        for argv in [
            ["timeout", "--kill-after=20", "582", "bash", "-c", "true"].as_slice(),
            &["timeout", "-k", "20", "582", "bash"],
            &[
                "timeout",
                "--kill-after",
                "20",
                "--foreground",
                "582",
                "bash",
            ],
            &["timeout", "-s", "INT", "--kill-after=20", "582", "bash"],
            &["timeout", "--signal=INT", "-k", "20", "582", "bash"],
        ] {
            assert_eq!(
                super::patience_of(argv),
                Duration::from_secs(612),
                "{argv:?}"
            );
        }
        assert_eq!(
            super::patience_of(&["timeout", "--preserve-status", "300", "/bin/true"]),
            Duration::from_secs(310)
        );
        assert_eq!(super::patience_of(&["timeout", "-k"]), PATIENCE);
        assert_eq!(super::patience_of(&["timeout", "-k", "x", "300"]), PATIENCE);
    }
}
