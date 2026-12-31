// SPDX-License-Identifier: Apache-2.0

//! The project's layout (decision 0282, amended 2026-12-25; the owner's
//! word of 2026-12-22 20:23, D-20261222-2023): every key of the language
//! has exactly one home -- the project file's top, a site, a machine's
//! entry, or an image file -- and a key written in a home not its own is
//! refused at its line, naming its home (the rulebook's S-FILE-2; Q-518;
//! decision 0082).
//!
//! The oracle is the layout's table in the decision record (L2), read
//! here: the schema registry's walk (decision 0320) is held to it
//! home by home, and the refusals are derived from it, never from a list
//! of moved keys. The table's installation rows are the settings file's
//! keys, which `atomos-settings` reads and this crate does not: they are
//! held to the table's own rule for a word of several homes alone.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_config::error::Error;
use atomos_config::layout::Home;
use atomos_config::project;
use atomos_config::schema::registry::{File, registry};
use atomos_config::schema::removed::REMOVALS;

/// The decision record whose amendment holds the layout's table.
const RECORD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md"
);

/// A row of the layout's table: the key, its home -- one the reader reads,
/// or none for the installation's settings file -- why it is there, and
/// how a word of several homes names one noun in each.
#[derive(Debug, Clone)]
struct Row {
    key: String,
    home: Option<Home>,
    why: String,
    shared: String,
}

/// The home a row's second cell names: none for the installation, whose
/// settings file `atomos-settings` reads.
fn home_named(word: &str) -> Option<Home> {
    match word {
        "project" => Some(Home::Project),
        "site" => Some(Home::Site),
        "entry" => Some(Home::Entry),
        "image" => Some(Home::Image),
        "installation" => None,
        other => panic!("{other:?} is no home of the layout"),
    }
}

/// How a word of several homes may name one noun in each: the closed set
/// the table's last column takes (decision 0282, L2).
const SHARED_AS: [&str; 5] = [
    "identity",
    "of its file",
    "declared, attached, wired",
    "declared, wired",
    "bound once (Q-119)",
];

/// The rows of the table of section L2 of the layout, as the record
/// writes them.
fn table() -> Vec<Row> {
    let text = std::fs::read_to_string(RECORD).expect("the record");
    let (_, after) = text
        .split_once("### L2. The keys read today and their homes")
        .expect("the layout's table");
    let (section, _) = after.split_once("\n### ").expect("the section ends");
    section
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line
                .trim()
                .strip_prefix('|')
                .and_then(|line| line.strip_suffix('|'))
                .unwrap_or(line)
                .split('|')
                .map(str::trim)
                .collect();
            assert_eq!(cells.len(), 4, "{line}");
            Row {
                key: cells[0].trim_matches('`').to_owned(),
                home: home_named(cells[1]),
                why: cells[2].to_owned(),
                shared: cells[3].to_owned(),
            }
        })
        .collect()
}

/// The keys the schema registry's walk finds in `home`, but those that
/// left the language: the top of a file's paths, or the keys below a site
/// or an entry.
fn walked_keys(home: Home) -> BTreeSet<String> {
    let (file, under) = match home {
        Home::Project => (File::Project, None),
        Home::Site => (File::Project, Some("sites")),
        Home::Entry => (File::Project, Some("machines")),
        Home::Image => (File::Image, None),
    };
    registry()
        .paths(file)
        .into_iter()
        .map(|path| path.path)
        .filter(|path| {
            let keys: Vec<&str> = path.split('.').collect();
            match (under, keys.as_slice()) {
                (None, [_]) => true,
                (Some(block), [first, _]) => *first == block,
                _ => false,
            }
        })
        .filter(|path| {
            !REMOVALS
                .iter()
                .any(|removal| removal.paths.contains(&(file.word(), path.as_str())))
        })
        .map(|path| path.rsplit('.').next().unwrap_or_default().to_owned())
        .collect()
}

/// Every key the reader reads has a home in the layout's table, and the
/// table names no key the reader does not read.
///
/// Verifies: S-FILE-2. Technique: partition. Oracle: specification.
#[test]
fn each_home_s_keys_are_the_layout_s_rows_for_it() {
    let rows = table();
    for home in Home::ALL {
        let listed: BTreeSet<String> = rows
            .iter()
            .filter(|row| row.home == Some(home))
            .map(|row| row.key.clone())
            .collect();
        assert_eq!(walked_keys(home), listed, "{home:?}");
    }
}

/// The homes `atomos_config::layout` names a refused key's from are the
/// reader's types, which the schema's walk reads too: one source.
///
/// Verifies: S-FILE-2. Technique: differential. Oracle: reference.
#[test]
fn the_layout_reads_each_home_s_keys_from_the_type_the_walk_reads() {
    for home in Home::ALL {
        let live: BTreeSet<String> = home
            .keys()
            .iter()
            .filter(|key| !atomos_config::schema::removed::is_removed(key, home.keys()))
            .map(|key| (*key).to_owned())
            .collect();
        assert_eq!(live, walked_keys(home), "{home:?}");
    }
}

/// A word of several homes names one noun in each, said by one value of
/// the closed set for every row of it, so that no choice has two homes
/// (Q-518); a word of one home says none; a binding Q-119 lets the image
/// file write stands in the image file and the installation alone.
///
/// Verifies: S-WORD-6. Technique: decision-table. Oracle: specification.
#[test]
fn a_word_of_several_homes_names_one_noun_in_each() {
    let mut homes: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    for row in table() {
        homes.entry(row.key.clone()).or_default().push(row);
    }
    let mut shared = 0;
    for (key, rows) in &homes {
        let said: BTreeSet<&str> = rows.iter().map(|row| row.shared.as_str()).collect();
        assert_eq!(
            said.len(),
            1,
            "{key}: one value in every row of it: {rows:?}"
        );
        let value = said.first().copied().unwrap_or_default();
        if rows.len() == 1 {
            assert_eq!(value, "", "{key}, of one home, shares nothing: {rows:?}");
            continue;
        }
        shared += 1;
        assert!(
            SHARED_AS.contains(&value),
            "{key}: {value:?} is none of {SHARED_AS:?}"
        );
        // A binding Q-119 lets the image file write is the image file's or
        // the installation's, and no third home's.
        if value == "bound once (Q-119)" {
            let homes: Vec<Option<Home>> = rows.iter().map(|row| row.home).collect();
            assert_eq!(homes, [Some(Home::Image), None], "{key}");
        }
        if value == "identity" {
            assert!(
                rows.iter().all(|row| row.why.contains("S-SHAPE-2")),
                "{rows:?}"
            );
        }
    }
    // name, description, variables, acknowledge, tests, networks, pools,
    // bonds, boot.
    assert_eq!(shared, 9, "{homes:?}");
}

/// The refusal of `source`'s unknown field as the project's file, or as
/// an image file: the reader's words and their line -- among every
/// refusal one run says of the file.
fn refusal_read_in(home_read: Home, source: &str) -> (String, u64) {
    let read = match home_read {
        Home::Image => project::image("t.atomos.yaml", source).map(drop),
        _ => project::read(project::FILE, source).map(drop),
    };
    let refused = match read {
        Err(Error::Refusals(every)) => every,
        Err(one) => vec![one],
        Ok(()) => panic!("read, refused nowhere: {source}"),
    };
    refused
        .iter()
        .find_map(|refusal| match refusal {
            Error::Parse {
                message,
                location: Some(location),
                ..
            } if message.contains("unknown field") => Some((message.clone(), location.line)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("refused as it is read: {source}\n{refused:?}"))
}

/// `key` written alone in `home`, as the first key of the block, after a
/// line that comes before it.
fn written_in(home: Home, key: &str) -> String {
    match home {
        Home::Project => format!("# the project\n{key}: 0\n"),
        Home::Site => format!("name: p\nsites:\n  - {key}: 0\n"),
        Home::Entry => format!("name: p\nmachines:\n  - {key}: 0\n"),
        Home::Image => format!("# an image\n{key}: 0\n"),
    }
}

/// The line `written_in` puts the key at.
fn line_written_at(home: Home) -> u64 {
    match home {
        Home::Project | Home::Image => 2,
        Home::Site | Home::Entry => 3,
    }
}

/// A key written in a home not its own is refused at its line as a key
/// that block does not take, naming the home that takes it, and is not
/// read there (decision 0082): every row of the table, in every home that
/// does not take its key, at least one such home for each.
///
/// Verifies: S-FILE-2. Technique: combinatorial. Oracle: specification.
#[test]
fn every_key_written_in_another_home_is_refused_at_its_line_naming_its_home() {
    for row in table() {
        let Some(home) = row.home else {
            continue;
        };
        let mut refusals = 0;
        for other in Home::ALL {
            if other.keys().contains(&row.key.as_str()) {
                continue;
            }
            let source = written_in(other, &row.key);
            let (message, line) = refusal_read_in(other, &source);
            assert_eq!(line, line_written_at(other), "{source}");
            assert!(
                message.contains(&format!("unknown field `{}`", row.key))
                    && message.contains(home.place())
                    && message.contains("decision 0082"),
                "{} in its {home:?} home, written in the {other:?}: {message}",
                row.key,
            );
            refusals += 1;
        }
        assert!(refusals >= 1, "{} is written in no other home", row.key);
    }
}

/// A real project's file that writes a key of its images is refused at
/// that line, saying the key is written in an image file (the owner's
/// 20:23: build-specific in the image file): the office example with one
/// line added.
///
/// Verifies: S-FILE-2. Technique: scenario. Oracle: specification.
#[test]
fn the_office_s_project_writing_its_gateway_s_keyboard_is_refused_at_that_line() {
    let office = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let source = std::fs::read_to_string(office.join(project::FILE)).expect("the project");
    let written = format!("{source}keyboard: de\n");
    let (message, line) = refusal_read_in(Home::Project, &written);
    assert_eq!(
        line,
        u64::try_from(source.lines().count() + 1).expect("a line")
    );
    assert!(message.contains(Home::Image.place()), "{message}");
}

/// An image file that writes the project's domain is refused at that
/// line, saying the domain stands at the project's top (the owner's 20:23:
/// global once in the project): the office's gateway with one line added.
///
/// Verifies: S-FILE-2. Technique: scenario. Oracle: specification.
#[test]
fn the_office_s_gateway_writing_the_domain_is_refused_at_that_line() {
    let office = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let source = std::fs::read_to_string(office.join("gw01.atomos.yaml")).expect("the gateway");
    let written = format!("{source}domain: office.example.com\n");
    let (message, line) = refusal_read_in(Home::Image, &written);
    assert_eq!(
        line,
        u64::try_from(source.lines().count() + 1).expect("a line")
    );
    assert!(message.contains(Home::Project.place()), "{message}");
}

/// The allowances, moved out of an image file's `dns` block into the
/// project's top: written where they stood, refused at their line as a key
/// the resolver's block does not take, its keys named, and their home with
/// it -- derived from the homes' types, as at a home's top (decision 0282,
/// L4).
///
/// Verifies: S-FILE-2. Technique: state-transition. Oracle: specification.
#[test]
fn the_allowances_written_in_an_image_s_resolver_are_refused_at_their_line() {
    let source = "# the gateway\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  allowances:\n    \
                  - name: a.example.net\n      because: one\n";
    let (message, line) = refusal_read_in(Home::Image, source);
    assert_eq!(line, 4, "{message}");
    assert!(message.contains("unknown field `allowances`"), "{message}");
    assert!(message.contains("upstream"), "{message}");
    assert!(message.contains(Home::Project.place()), "{message}");
    assert!(message.contains("decision 0082"), "{message}");
}
