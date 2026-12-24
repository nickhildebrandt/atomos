// SPDX-License-Identifier: GPL-3.0-or-later

//! The globals the compositor offers, as its porting record documents them
//! (`docs/desktop/ports/compositor.md`, "The globals offered"): the oracle
//! the tests hold what each connection is offered to, independently of the
//! access table that decides it.

use atomos_wayland_protocols::role::ShellRole;

use super::world::Told;

/// The porting record.
const RECORD: &str = include_str!("../../../../docs/desktop/ports/compositor.md");

/// The heading of the record's table of the globals offered.
const HEADING: &str = "### The globals offered";

/// The table's header row: the columns each row is read by.
const COLUMNS: &str = "| Global | Version | Offered to | Where |";

/// The table's alignment row, the version's column to the right.
const ALIGNMENT: &str = "|---|---:|---|---|";

/// What the record's "Offered to" says of a global seen by every connection.
const EVERY_CONNECTION: &str = "every connection";

/// What the record's "Where" says of a global offered in every session.
const ALWAYS: &str = "always";

/// One row of the record's table.
#[derive(Debug)]
struct Documented {
    /// The global's interface.
    interface: String,
    /// The version offered.
    version: u32,
    /// The roles whose components see it; `None` where every connection
    /// does.
    roles: Option<Vec<ShellRole>>,
    /// Whether it is offered in every session, a headless one among them,
    /// rather than only where a GPU imports buffers.
    always: bool,
}

/// A cell's text without the backticks that mark a name.
fn unquoted(cell: &str) -> &str {
    cell.trim().trim_matches('`')
}

/// Every row of the record's table, in its order.
fn documented() -> Vec<Documented> {
    let table = RECORD
        .split_once(HEADING)
        .map(|(_, after)| after)
        .expect("the record has the table of the globals offered");
    let mut rows = table
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'));
    // The columns, read by their place, are the ones named here.
    assert_eq!(
        rows.next(),
        Some(COLUMNS),
        "the table's columns are {COLUMNS}"
    );
    assert_eq!(rows.next(), Some(ALIGNMENT), "the table's alignment row");
    rows.map(|line| {
        let cells: Vec<&str> = line.trim_matches('|').split('|').collect();
        let [interface, version, offered_to, place] = cells[..] else {
            panic!("a row of four cells: {line}");
        };
        let offered_to = offered_to.trim();
        Documented {
            interface: unquoted(interface).to_owned(),
            version: version.trim().parse().expect("a version"),
            roles: (offered_to != EVERY_CONNECTION).then(|| {
                offered_to
                    .split(',')
                    .map(|word| {
                        ShellRole::from_word(unquoted(word))
                            .unwrap_or_else(|| panic!("a role's word: {word}"))
                    })
                    .collect()
            }),
            always: place.trim() == ALWAYS,
        }
    })
    .collect()
}

/// The globals a connection in `role` -- a public one where `None` -- is
/// offered in a headless session, by the record: each by its interface and
/// version, sorted.
pub(crate) fn offered_to(role: Option<ShellRole>) -> Vec<(String, u32)> {
    let mut offered: Vec<(String, u32)> = documented()
        .into_iter()
        .filter(|global| global.always)
        .filter(|global| {
            global
                .roles
                .as_ref()
                .is_none_or(|roles| role.is_some_and(|role| roles.contains(&role)))
        })
        .map(|global| (global.interface, global.version))
        .collect();
    offered.sort();
    offered
}

/// The globals `told` was shown, each by its interface and version, sorted.
pub(crate) fn offered(told: &Told) -> Vec<(String, u32)> {
    let mut offered: Vec<(String, u32)> = told
        .globals
        .iter()
        .map(|(_, interface, version)| (interface.clone(), *version))
        .collect();
    offered.sort();
    offered
}
