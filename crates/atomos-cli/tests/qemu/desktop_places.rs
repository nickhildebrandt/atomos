// SPDX-License-Identifier: Apache-2.0

//! The starts of a person's places unit that the shell's test fails on
//! purpose, told apart from a unit that failed to start: what a desktop
//! session's machine tests read of its console without them.

use crate::acceptance;

/// `said` without the starts of her places unit the shell's test failed on
/// purpose (`desktop_shell::her_unit_refuses_what_is_not_hers`), whose own
/// assertions read each -- exactly as many as it fails, so that any other
/// failure of that unit is one that failed to start --, and without the
/// panel's starts the shell's tests fail on purpose
/// (`desktop_bar_first::but_the_panel_failed_on_purpose`).
pub(crate) fn but_her_places_failed_on_purpose(said: &str) -> String {
    let failed = format!(
        "systemd[1]: Failed to start {} - ",
        atomos_config::schema::desktop::places_unit("ada")
    );
    let on_purpose = said.lines().filter(|line| line.contains(&failed)).count();
    assert_eq!(
        on_purpose,
        acceptance::desktop_shell::HER_UNIT_FAILED_ON_PURPOSE,
        "her places unit failed to start other than the shell's test failed it:\n{}",
        said.lines()
            .filter(|line| line.contains(&failed))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // Each as the journal says it, whole, and as the console's own line
    // says it, shortened in the middle.
    let whole: Vec<&str> = said
        .lines()
        .filter_map(|line| line.split_once(&failed[..failed.len() - " - ".len()]))
        .map(|(_, what)| what)
        .collect();
    let unit = atomos_config::schema::desktop::places_unit("ada");
    let shortened = |line: &str| {
        line.split_once("Failed to start ")
            .is_some_and(|(_, what)| {
                what.trim()
                    .split_once('\u{2026}')
                    .is_some_and(|(before, after)| {
                        unit.starts_with(before) && whole.iter().any(|rest| rest.ends_with(after))
                    })
            })
    };
    let said = said
        .lines()
        .filter(|line| !line.contains(&failed) && !shortened(line))
        .collect::<Vec<_>>()
        .join("\n");
    acceptance::desktop_bar_first::but_the_panel_failed_on_purpose(&said)
}
