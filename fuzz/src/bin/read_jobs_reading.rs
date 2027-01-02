// SPDX-License-Identifier: Apache-2.0

//! What the upstream watch reads of the scheduled jobs' liveness (decision
//! 0412 point 3): a machine's reading of its jobs, which another machine
//! writes and the installation pulls beside the watch's state; a job's
//! record of its runs' ends, which the job's own `ExecStopPost=` writes,
//! and of its newest run's start, which its `ExecCondition=` writes; and
//! systemd's answer to `systemctl show`, which the reading is taken
//! from. They are written by the machines whose readings the installation
//! pulls, and anyone with their accounts; by the jobs' runs, whose last
//! line a record quotes; and by systemd. The input's first byte picks the
//! reader; whatever the rest is, it is refused, or what it reads, written,
//! reads back the same. Its seeds one of each: a reading of the router's VM, a record of a run the
//! machine's shutdown ended, a run's start, and systemd's answer of a
//! failed service beside a missing timer.
//!
//! Checksums: none.

use atomos_ci::liveness::{ends, reading};

/// One run: read the input as the text its first byte picks, and what
/// reads written read back.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match pick % 4 {
        0 => {
            if let Ok(read) = reading::read(&text) {
                assert_eq!(
                    reading::read(&reading::written(&read)).as_ref(),
                    Ok(&read),
                    "a reading written reads back the same"
                );
            }
        }
        1 => {
            if let Ok(read) = ends::read(&text) {
                assert_eq!(
                    ends::read(&ends::written(&read)).as_ref(),
                    Ok(&read),
                    "a record of ends written reads back the same"
                );
            }
        }
        2 => {
            if let Ok(began) = ends::began_read(&text) {
                assert_eq!(
                    ends::began_read(&ends::began_written(&began)).as_ref(),
                    Ok(&began),
                    "a record of a start written reads back the same"
                );
            }
        }
        _ => {
            if let Ok(units) = reading::shown(&text) {
                assert!(units.values().all(|unit| reading::is_word(&unit.load)));
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
