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

/// The kind of a claim asked once a unit's start is over
/// (docs/boot/testd.md): `once-started`, the unit and the seconds its start
/// is waited for at most, then the claim inside it.
pub const ONCE_STARTED: &str = "once-started";

/// How long `argv` is given: [`PATIENCE`] -- or, where it runs what it runs
/// under a `timeout` of its own, as an operator's test does for as long as
/// the test says (Q-186, up to ten minutes), that and ten seconds more, for
/// `timeout` to end it and say so -- its kill after the `TERM` counted in,
/// where it is given one (`--kill-after`), so that a script whose cleanup
/// takes its time is not given up on while `timeout` still waits for it.
/// And a claim's line asked once a unit's start is over ([`ONCE_STARTED`])
/// is given each wait's seconds besides, as the daemon waits them before it
/// asks the claim inside.
#[must_use]
pub fn patience_of(argv: &[&str]) -> Duration {
    let waited: u64 = (0..argv.len())
        .filter(|&at| argv.get(at) == Some(&ONCE_STARTED))
        .filter_map(|at| argv.get(at + 2)?.parse::<u64>().ok())
        .sum();
    (0..argv.len())
        .filter(|&at| argv.get(at) == Some(&"timeout"))
        .find_map(|at| argv.get(at + 1..).and_then(timed))
        .map_or(PATIENCE, |seconds| {
            PATIENCE.max(Duration::from_secs(seconds + 10))
        })
        .saturating_add(Duration::from_secs(waited))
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
    fn a_claim_asked_once_a_unit_s_start_is_over_is_given_its_waits_besides() {
        // Requirement: a claim's line whose daemon waits for a unit's start
        // before it asks the claim inside is waited for that long besides,
        // each wait of the ones around it counted, whatever the claim
        // inside is given. Partitions: one wait, two around each other, a
        // wait around a command under a `timeout` of its own, and a wait
        // whose seconds are no number, which counts none. Oracle:
        // docs/boot/testd.md, `once-started`.
        use std::time::Duration;
        let line = |fields: &[&'static str]| {
            let mut line = vec!["time:synchronised", "4", "time:-"];
            line.extend(fields);
            line
        };
        assert_eq!(
            super::patience_of(&line(&[
                super::ONCE_STARTED,
                "atomos-time-wait.service",
                "200",
                "command-succeeds",
                "sh",
                "-c",
                "true"
            ])),
            Duration::from_secs(260)
        );
        assert_eq!(
            super::patience_of(&line(&[
                super::ONCE_STARTED,
                "atomos-time-wait.service",
                "200",
                super::ONCE_STARTED,
                "atomos-time-synchronised.target",
                "200",
                "command-succeeds",
                "true"
            ])),
            Duration::from_secs(460)
        );
        assert_eq!(
            super::patience_of(&line(&[
                super::ONCE_STARTED,
                "a.timer",
                "200",
                "command-succeeds",
                "timeout",
                "300",
                "true"
            ])),
            Duration::from_secs(510)
        );
        assert_eq!(
            super::patience_of(&line(&[
                super::ONCE_STARTED,
                "a.timer",
                "a minute",
                "command-succeeds",
                "true"
            ])),
            PATIENCE
        );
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
