// SPDX-License-Identifier: Apache-2.0

//! Every claim of every module reads the journal by the test daemon
//! (`expectations::reading`): no command of one, and no command that breaks
//! or mends one, runs `journalctl` in a script to read it -- in every
//! configuration a module's page shows and in every example. A claim whose
//! command is `journalctl` itself is the daemon's to read whole, and is
//! not one.

mod common;

use atomos_config::expectations::{Breaker, derive, reading};
use atomos_test_world::claim::Check;

use common::configurations;

/// The scripts a check runs, a claim not built here among them: none where
/// its command is `journalctl`, which the daemon runs and reads whole.
fn scripts(check: &Check) -> Vec<String> {
    match check {
        Check::CommandSucceeds { argv }
        | Check::CommandOutputContains { argv, .. }
        | Check::CommandOutputExcludes { argv, .. }
        | Check::CommandRefused { argv, .. } => {
            let journalctl = argv
                .first()
                .is_some_and(|program| program.rsplit('/').next() == Some("journalctl"));
            if journalctl {
                Vec::new()
            } else {
                vec![argv.join(" ")]
            }
        }
        Check::Unbuilt { claim, .. } => scripts(claim),
        Check::OnceStarted { claim, .. } => scripts(claim),
        _ => Vec::new(),
    }
}

#[test]
fn no_claim_of_any_module_reads_the_journal_but_through_the_test_daemon() {
    let configurations = configurations();
    assert!(configurations.len() > 50, "{}", configurations.len());
    let (mut reading_by_the_daemon, mut found) = (0, std::collections::BTreeSet::new());
    for (name, config) in &configurations {
        for claim in derive(config) {
            let mut scripts = scripts(&claim.check);
            if let Breaker::Commands { breaks, mends, .. }
            | Breaker::Refusing { breaks, mends, .. } = &claim.breaker
            {
                scripts.extend([breaks.clone(), mends.clone()]);
            }
            for script in scripts {
                if script.contains(reading::TESTD) {
                    reading_by_the_daemon += 1;
                }
                if reading::reads_the_journal(&script) {
                    found.insert(format!("{} as {name} makes it: {script}", claim.id));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "{} claim(s) whose script runs journalctl to read the journal, which the test daemon \
         reads whole and waits for (`atomos_config::expectations::reading`):\n{}",
        found.len(),
        found.into_iter().collect::<Vec<_>>().join("\n")
    );
    // The walk reached the claims that read the journal by the daemon: the
    // DNS threat feeds', the backups', the journal's own, smartd's, the
    // state's, the updates' and the dynamic DNS's breaker among them.
    assert!(reading_by_the_daemon > 10, "{reading_by_the_daemon}");
}
