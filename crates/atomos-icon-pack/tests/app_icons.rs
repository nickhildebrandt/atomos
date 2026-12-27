// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! Every icon name the applications ask for today is found in the shipped
//! pack (`tests/fixtures/app-icons/names.tsv`): as itself, or as the one its row names,
//! by GTK's fallbacks -- at a symbolic icon's size, from left to right
//! (the interface's one direction), and at both scales a screen has today. A full-colour icon the pack does not
//! hold is said by its name, with who holds it.

use atomos_icon_pack::{DIRECTED, Found, Request, Role, UNSCALED, shipped};

/// The table: every name, with the crates and the place that ask it, and
/// the name found where it is another.
const TABLE: &str = include_str!("fixtures/app-icons/names.tsv");

/// A row of the table.
struct Row<'a> {
    /// The name asked for.
    name: &'a str,
    /// The name found: the name itself, or the one the row names.
    found: &'a str,
    /// Where the found name is a full-colour icon the pack does not hold:
    /// who holds it.
    colour: Option<&'a str>,
}

/// Who holds a full-colour icon the pack does not: an application's own
/// stays in its crate (decision 0393), the theme's wait for their block.
const HOLDERS: [&str; 2] = ["its application's", "02-uiiconpack2"];

/// The table's rows.
fn rows() -> Vec<Row<'static>> {
    TABLE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let columns: Vec<&str> = line.split('\t').collect();
            let found = columns
                .iter()
                .find_map(|column| column.strip_prefix("found: "))
                .unwrap_or(columns[0]);
            assert!(
                columns.len() >= 3,
                "a row of a name, its crates and a place: {line}"
            );
            Row {
                name: columns[0],
                found,
                colour: columns
                    .iter()
                    .find_map(|column| column.strip_prefix("colour: ")),
            }
        })
        .collect()
}

#[test]
fn every_icon_the_applications_ask_for_is_found_in_the_shipped_pack() {
    let pack = shipped().expect("the shipped pack");
    let rows = rows();
    assert!(rows.len() >= 231, "{} names", rows.len());
    let mut wrong = Vec::new();
    for row in rows.iter().filter(|row| row.colour.is_none()) {
        for scale in [UNSCALED, 2 * UNSCALED] {
            let request = Request {
                name: row.name,
                size: 16,
                scale,
            };
            let found = pack.lookup(&request).map(|found| found.name());
            // A directed variant the theme draws is GTK's first choice.
            let directed = format!("{}{DIRECTED}", row.found);
            if found != Some(row.found) && found != Some(directed.as_str()) {
                wrong.push(format!(
                    "{} found as {found:?}, not {}",
                    row.name, row.found
                ));
            }
        }
    }
    wrong.dedup();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_table_names_each_icon_once_in_order() {
    let rows = rows();
    assert!(
        rows.windows(2).all(|pair| pair[0].name < pair[1].name),
        "the table's names are sorted and each once"
    );
}

#[test]
fn each_full_colour_icon_the_pack_does_not_hold_is_said_by_its_name() {
    let pack = shipped().expect("the shipped pack");
    let mut said = Vec::new();
    for row in rows() {
        let Some(holder) = row.colour else {
            // A row not said to be full-colour names a symbolic icon.
            assert!(
                row.found.ends_with("-symbolic"),
                "{} is said to be found as {}, a full-colour icon with no `colour`",
                row.name,
                row.found
            );
            continue;
        };
        assert!(
            HOLDERS.contains(&holder),
            "{}: `colour: {holder}` names none of {HOLDERS:?}",
            row.name
        );
        assert!(
            !pack.names().any(|name| name == row.found),
            "{} is held by the pack now: take its `colour` out",
            row.found
        );
        said.push(format!("{} ({holder})", row.name));
    }
    // The 32 of the applications' own and the 17 of the theme's, by name.
    assert_eq!(said.len(), 49, "{}", said.join(", "));
}

// The Document Scanner's crop icon, four shapes filled `#2e3436` with no
// class, is drawn in the style's foreground in either style, the dark one
// too, as GTK recolours it, never in the grey its file names (clarity round
// 4, N4). Technique: one example, the shipped pack. Oracle: GTK's style
// sheet over a symbolic icon, which fills a shape of no role class in the
// foreground whatever its own fill says.
#[test]
fn the_document_scanner_s_crop_icon_is_drawn_in_the_style_s_foreground() {
    let pack = shipped().expect("the shipped pack");
    let request = Request {
        name: "de.ts13.atomos.DocumentScanner.crop-symbolic",
        size: 16,
        scale: UNSCALED,
    };
    let Some(Found::Symbolic { name, icon }) = pack.lookup(&request) else {
        panic!("the crop icon is a symbolic icon of the pack");
    };
    assert_eq!(name, request.name);
    // Its four shapes, each a layer in the foreground's role, opaque.
    let layers: Vec<(Role, u8)> = icon
        .layers()
        .map(|layer| (layer.role, layer.alpha))
        .collect();
    assert_eq!(layers, [(Role::Foreground, 255); 4]);
}
