// SPDX-License-Identifier: Apache-2.0

//! The reader compared with GIO's answers, while GIO is on the build
//! machines (the UI library, decision 0393): the machine's definitions
//! compiled by [`atomos_mime::compiled`] into a directory of the test's
//! own, which GIO's program `gio` is pointed at through the environment --
//! so that GLib's reader reads the cache and the documents atomos writes --
//! and every guess of the crate's compared with the type and the icons
//! `gio info` says of a file for a name made for every glob, a content made
//! for every rule of magic, and the two together where a name's globs name
//! several types (CONTRIBUTING.md §7, a reference implementation as the
//! oracle). The crate keeps to the specification wherever it speaks, and
//! GIO does not in five places: each difference is listed by the name of
//! GIO's choice, with the sentence of the specification it departs from
//! ([`DEPARTURES`]), and a difference none of them names fails the test.
//! What the program does not say -- a type's ancestors, its description,
//! the types registered -- is held to update-mime-database's database
//! (tests/oracle.rs) and the specification (the unit tests).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_mime::Database;

/// The contents tried besides those made for the magic: text, binary,
/// text but for a form feed, a delete, an XML document, and text of 200
/// bytes but for a zero at its end. No empty one: GIO's program says
/// `application/x-zerosize` of every empty file before it asks the
/// database.
const SAMPLES: [&[u8]; 6] = [
    b"plain text\n",
    b"\x00\x01binary",
    b"form\x0cfeed",
    b"\x7fdel",
    b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    concat!(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "\0"
    )
    .as_bytes(),
];

/// Whether `magic` is a definition's `magic-deleteall`, which matches no
/// content.
fn deletes(magic: &atomos_mime::Magic) -> bool {
    magic
        .matchlets
        .iter()
        .all(|matchlet| matchlet.value == b"__NOMAGIC__")
}

/// The names made for the globs, each in its case and in capitals.
fn names(database: &Database) -> BTreeSet<String> {
    database
        .globs()
        .iter()
        .filter(|glob| glob.pattern != "__NOGLOBS__")
        .filter_map(common::named)
        .flat_map(|name| [name.to_ascii_uppercase(), name])
        .collect()
}

/// A guess compared: what was asked, what GIO said, the crate's answer
/// and GIO's.
struct Compared<'a> {
    database: &'a Database,
    asked: &'a Asked,
    said: &'a Said,
    ours: &'a str,
    theirs: &'a str,
}

impl Compared<'_> {
    /// The type the content alone gives, by the crate: its magic's, else
    /// text or binary data's.
    fn sniffed(&self) -> Option<&str> {
        self.asked
            .content
            .as_deref()
            .map(|content| self.database.guess(None, Some(content)))
    }

    /// Whether a glob matching the name gives `mime_type`.
    fn named_by_a_glob(&self, mime_type: &str) -> bool {
        self.database.globs().iter().any(|glob| {
            glob.mime_type == mime_type
                && common::named(glob).is_some_and(|own| own.eq_ignore_ascii_case(&self.asked.name))
        })
    }

    /// Whether the rules of magic of `mime_type` are all of priority at
    /// least `low` and at most `high`, there being any.
    fn ruled(&self, mime_type: &str, low: u32, high: u32) -> bool {
        let mut rules = self
            .database
            .magic()
            .iter()
            .filter(|magic| magic.mime_type == mime_type && !deletes(magic))
            .peekable();
        rules.peek().is_some() && rules.all(|magic| (low..=high).contains(&magic.priority))
    }
}

/// A choice GIO makes otherwise than the specification: its name, the
/// specification's sentence it departs from, and whether it makes a
/// difference what it is.
struct Departure {
    name: &'static str,
    sentence: &'static str,
    makes: fn(&Compared<'_>) -> bool,
}

/// GIO's choices against the specification (GLib's
/// `g_content_type_guess`, xdgmime's cache reader), each held by the
/// condition under which it gives a different answer.
const DEPARTURES: [Departure; 5] = [
    Departure {
        name: "GIO keeps the lighter globs, and the longest suffix before the heaviest glob",
        sentence: "Keep only globs with the biggest weight. If the patterns are different, \
                   keep only globs with the longest pattern, as previously discussed.",
        makes: |compared| {
            let heaviest = compared.database.named_types(&compared.asked.name);
            // Where the heaviest name the crate's answer alone, GIO -- whose
            // guess by the name alone is that one too -- finds the name
            // uncertain and lets the content choose; else GIO's answer is a
            // lighter glob's.
            (heaviest == [compared.ours] && compared.said.fast_content_type == compared.ours)
                || (heaviest.contains(&compared.ours)
                    && !heaviest.contains(&compared.theirs)
                    && compared.named_by_a_glob(compared.theirs))
        },
    },
    Departure {
        name: "GIO takes a rule of magic of priority 80 or more over the name's types",
        sentence: "Otherwise use the result of the glob match that has the highest weight.",
        makes: |compared| {
            compared.sniffed() == Some(compared.theirs)
                && compared.ruled(compared.theirs, 80, 100)
                && compared
                    .database
                    .named_types(&compared.asked.name)
                    .contains(&compared.ours)
        },
    },
    Departure {
        name: "GIO tells text from binary data by two tests of its own",
        sentence: "Note: Checking the first 128 bytes of the file for ASCII control characters \
                   is a good way to guess whether a file is binary or text, but note that files \
                   with high-bit-set characters should still be treated as text since these can \
                   appear in UTF-8 text, unlike control characters.",
        makes: |compared| {
            let Some(content) = compared.asked.content.as_deref() else {
                return false;
            };
            let sniffed = compared.sniffed();
            matches!(sniffed, Some("text/plain" | "application/octet-stream"))
                && gio_s_text(content) != (sniffed == Some("text/plain"))
        },
    },
    Departure {
        name: "GIO's reader of the cache takes no rule of priority 0",
        sentence: "The default priority value is 50, and the maximum is 100.",
        makes: |compared| {
            compared
                .sniffed()
                .is_some_and(|sniffed| compared.ruled(sniffed, 0, 0) && compared.theirs != sniffed)
        },
    },
    Departure {
        name: "GIO compares a host16 or host32 value big-endian",
        sentence: "Little-endian systems should reverse the order of groups of bytes in the \
                   value and mask if this is greater than one.",
        makes: |compared| {
            compared.asked.hosted.as_deref().is_some_and(|mime_type| {
                (compared.ours == mime_type) != (compared.theirs == mime_type)
            })
        },
    },
];

/// Whether GIO takes `content` for text: none of its first 128 bytes a
/// control character below the space but a tab, a line feed and a carriage
/// return (xdgmime's `_xdg_binary_or_text_fallback`), or none of its bytes
/// an ASCII control character but a backspace and the white space ones
/// from a tab to a carriage return (GIO's `looks_like_text`).
fn gio_s_text(content: &[u8]) -> bool {
    content
        .iter()
        .take(128)
        .all(|byte| *byte >= 0x20 || matches!(byte, b'\t' | b'\n' | b'\r'))
        || content
            .iter()
            .all(|byte| !byte.is_ascii_control() || (0x08..=0x0d).contains(byte))
}

/// Whether `chain`, a matchlet and its first children's, compares a value
/// in the machine's byte order that is not big-endian's.
fn hosted(chain: &atomos_mime::Matchlet) -> bool {
    cfg!(target_endian = "little")
        && (chain.word_size > 1 || chain.children.first().is_some_and(hosted))
}

/// A file GIO's program is asked about: its name, what it holds, and the
/// type of the rule of magic with a host value it was made from, if any.
struct Asked {
    name: String,
    content: Option<Vec<u8>>,
    hosted: Option<String>,
}

/// The files asked about: a name made for every glob alone, a content made
/// for every matchlet of every rule in either byte order after a name no
/// glob matches, the samples after it, and every name whose globs name
/// several types with each candidate's content and the samples.
fn asked(database: &Database) -> Vec<Asked> {
    const UNKNOWN: &str = "no glob matches this";
    // A name a file can have.
    let names: BTreeSet<String> = names(database)
        .into_iter()
        .filter(|name| {
            !name.is_empty()
                && name.len() < 200
                && !name.contains(['/', '\0'])
                && name != "."
                && name != ".."
        })
        .collect();
    let mut asked: Vec<Asked> = names
        .iter()
        .map(|name| Asked {
            name: name.clone(),
            content: None,
            hosted: None,
        })
        .collect();
    for magic in database.magic().iter().filter(|magic| !deletes(magic)) {
        for chain in &magic.matchlets {
            for host in [false, true] {
                asked.push(Asked {
                    name: UNKNOWN.to_owned(),
                    content: Some(common::content(std::slice::from_ref(chain), host)),
                    hosted: hosted(chain).then(|| magic.mime_type.clone()),
                });
            }
        }
    }
    for content in SAMPLES {
        asked.push(Asked {
            name: UNKNOWN.to_owned(),
            content: Some(content.to_vec()),
            hosted: None,
        });
    }
    for name in &names {
        let types: BTreeSet<&str> = database
            .globs()
            .iter()
            .filter(|glob| common::named(glob).is_some_and(|own| own.eq_ignore_ascii_case(name)))
            .map(|glob| glob.mime_type.as_str())
            .collect();
        if types.len() < 2 {
            continue;
        }
        let contents = database
            .magic()
            .iter()
            .filter(|magic| types.contains(magic.mime_type.as_str()))
            .map(|magic| common::content(&magic.matchlets, true))
            .chain(SAMPLES.iter().map(|sample| sample.to_vec()));
        for content in contents {
            asked.push(Asked {
                name: name.clone(),
                content: Some(content),
                hosted: None,
            });
        }
    }
    // An empty content is GIO's program's `application/x-zerosize` whatever
    // the database says.
    asked.retain(|asked| {
        asked
            .content
            .as_ref()
            .is_none_or(|content| !content.is_empty())
    });
    asked
}

/// What `gio info` says of a file: its type, its type by its name alone,
/// and its icons' names but their symbolic variants.
#[derive(Debug, Default)]
struct Said {
    content_type: String,
    fast_content_type: String,
    icons: Vec<String>,
}

/// What `gio info` says of each of `paths`, in their order, with GLib's
/// reader pointed at `data`'s `mime` alone.
fn said(paths: &[PathBuf], data: &Path) -> Vec<Said> {
    let mut said = Vec::with_capacity(paths.len());
    for chunk in paths.chunks(500) {
        let output = atomos_testkit::run::command("gio")
            .env("XDG_DATA_HOME", data)
            .env("XDG_DATA_DIRS", data)
            .args([
                "info",
                "--attributes",
                "standard::content-type,standard::fast-content-type,standard::icon",
            ])
            .args(chunk)
            .output()
            .unwrap_or_else(|error| panic!("gio: {}", atomos_error::said(&error)));
        assert!(
            output.status.success(),
            "gio info: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        let before = said.len();
        for line in text.lines() {
            if line.starts_with("uri:") {
                said.push(Said::default());
            } else if let (Some(last), Some((key, value))) =
                (said.last_mut(), line.trim_start().split_once(": "))
            {
                match key {
                    "standard::content-type" => value.clone_into(&mut last.content_type),
                    "standard::fast-content-type" => {
                        value.clone_into(&mut last.fast_content_type);
                    }
                    "standard::icon" => {
                        // GThemedIcon adds each name's symbolic variant
                        // after the names it is made of: none the
                        // database's.
                        last.icons = value
                            .split(", ")
                            .filter(|name| !name.ends_with("-symbolic"))
                            .map(str::to_owned)
                            .collect();
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            said.len() - before,
            chunk.len(),
            "gio info said of each file:\n{text}"
        );
    }
    said
}

/// Verifies: decision 0393, the reader guesses as GIO does, and names a
/// type's icons as GIO does, but for its named departures. Technique: a
/// corpus made from every glob and every rule of magic of the machine's
/// definitions, and samples of text and binary data. Oracle: GIO's program,
/// `gio info`, over the cache and documents atomos wrote.
#[test]
#[ignore = "an oracle: needs GIO's program and shared-mime-info's definitions, and the mechanism stage runs it"]
fn every_answer_is_gio_s_over_the_machine_s_definitions() {
    let packages = common::packages();
    let directory = common::directory("mime-gio-");
    let (database, _, _) = common::compiled(&packages, directory.path());
    let asked = asked(&database);
    let files = common::directory("mime-gio-files-");
    let paths: Vec<PathBuf> = asked
        .iter()
        .enumerate()
        .map(|(index, asked)| {
            let place = files.path().join(index.to_string());
            std::fs::create_dir(&place)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = place.join(&asked.name);
            // The name alone asked by a file holding a byte.
            std::fs::write(&path, asked.content.as_deref().unwrap_or(b"\x01"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            path
        })
        .collect();
    // GIO reads the cache and the documents atomos wrote, and nothing else.
    let said = said(&paths, directory.path());
    let mut unnamed: Vec<String> = Vec::new();
    let mut named: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (asked, said) in asked.iter().zip(&said) {
        let name = asked.name.as_str();
        let (ours, theirs) = match &asked.content {
            None => (database.guess(Some(name), None), &said.fast_content_type),
            Some(content) => (
                database.guess(Some(name), Some(content)),
                &said.content_type,
            ),
        };
        if ours != theirs.as_str() {
            let compared = Compared {
                database: &database,
                asked,
                said,
                ours,
                theirs,
            };
            let shown = asked
                .content
                .as_deref()
                .map(|content| &content[..content.len().min(24)]);
            let line = format!("{name:?} {shown:02x?}: ours {ours}, GIO's {theirs}");
            match DEPARTURES
                .iter()
                .position(|departure| (departure.makes)(&compared))
            {
                Some(index) => named.entry(index).or_default().push(line),
                None => unnamed.push(line),
            }
        }
        // The icons of the type GIO says, whatever the crate guessed.
        let icons = database.icon_names(&said.content_type);
        if icons != said.icons {
            unnamed.push(format!(
                "{}'s icons: ours {icons:?}, GIO's {:?}",
                said.content_type, said.icons
            ));
        }
    }
    // The differences GIO's choices make, each listed by its name and the
    // sentence of the specification it departs from.
    for (index, lines) in &named {
        let departure = &DEPARTURES[*index];
        println!(
            "{}: {} of {} files -- the specification: \"{}\"",
            departure.name,
            lines.len(),
            asked.len(),
            departure.sentence
        );
        for line in lines.iter().take(10) {
            println!("    {line}");
        }
    }
    let first: Vec<&str> = unnamed.iter().take(120).map(String::as_str).collect();
    assert!(
        unnamed.is_empty(),
        "{} answers differ from GIO's of {} files, by none of GIO's named choices:\n{}",
        unnamed.len(),
        asked.len(),
        first.join("\n")
    );
}

/// Verifies: decision 0393 and finding norms-r27-1, a name whose suffix
/// globs of the heaviest weight name two types or more -- a tie, which
/// nothing in the name decides -- is given the same type by GIO over
/// update-mime-database's cache as over atomos's, and the crate guesses it
/// so: the first type defined. Technique: every such suffix of the
/// machine's definitions, asked by name alone. Oracle: GIO's program over
/// update-mime-database's cache.
#[test]
#[ignore = "an oracle: needs GIO's program, update-mime-database and shared-mime-info's definitions, and the mechanism stage runs it"]
fn a_tie_is_broken_as_gio_breaks_it_over_update_mime_database_s_cache() {
    let packages = common::packages();
    let ours = common::directory("mime-ties-ours-");
    let (database, _, _) = common::compiled(&packages, ours.path());
    let theirs = common::directory("mime-ties-theirs-");
    let mime = theirs.path().join("mime");
    let definitions = mime.join("packages");
    std::fs::create_dir_all(&definitions)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, contents) in &packages {
        std::fs::write(definitions.join(name), contents)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let status = atomos_testkit::run::command("update-mime-database")
        .env("PKGSYSTEM_ENABLE_FSYNC", "0")
        .arg(&mime)
        .status()
        .unwrap_or_else(|error| panic!("update-mime-database: {}", atomos_error::said(&error)));
    assert!(
        status.success(),
        "update-mime-database compiled the definitions"
    );
    // Each suffix with the types of its heaviest globs.
    let mut heaviest: BTreeMap<&str, (u8, BTreeSet<&str>)> = BTreeMap::new();
    for glob in database.globs() {
        let Some(suffix) = glob.pattern.strip_prefix('*') else {
            continue;
        };
        if suffix.contains(['*', '?', '[', '\\']) {
            continue;
        }
        let held = heaviest
            .entry(suffix)
            .or_insert_with(|| (glob.weight, BTreeSet::new()));
        if glob.weight > held.0 {
            *held = (glob.weight, BTreeSet::new());
        }
        if glob.weight == held.0 {
            held.1.insert(glob.mime_type.as_str());
        }
    }
    let names: Vec<String> = heaviest
        .iter()
        .filter(|(_, (_, types))| types.len() > 1)
        .map(|(suffix, _)| format!("file{suffix}"))
        .collect();
    assert!(!names.is_empty(), "the machine's definitions hold ties");
    let files = common::directory("mime-ties-files-");
    let paths: Vec<PathBuf> = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let place = files.path().join(index.to_string());
            std::fs::create_dir(&place)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = place.join(name);
            // The name alone asked by a file holding a byte.
            std::fs::write(&path, b"\x01")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            path
        })
        .collect();
    let over_ours = said(&paths, ours.path());
    let over_theirs = said(&paths, theirs.path());
    let differing: Vec<String> = names
        .iter()
        .zip(over_ours.iter().zip(&over_theirs))
        .filter_map(|(name, (ours, theirs))| {
            let guessed = database.guess(Some(name), None);
            (ours.fast_content_type != theirs.fast_content_type
                || guessed != theirs.fast_content_type)
                .then(|| {
                    format!(
                        "{name}: GIO over update-mime-database's cache {}, over atomos's {}, the crate {guessed}",
                        theirs.fast_content_type, ours.fast_content_type
                    )
                })
        })
        .collect();
    assert_eq!(differing, Vec::<String>::new(), "of {} ties", names.len());
}
