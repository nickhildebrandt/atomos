// SPDX-License-Identifier: Apache-2.0

//! The reader of `multipart/form-data` held to the readers servers read
//! multipart bodies with, as they read the corpus recorded beside the
//! tests (`tests/fixtures/multipart/`): every part a server reads from a
//! body atomos reads is a part atomos read alike, and every body atomos
//! refuses is one a server refuses or two read differently.

use atomos_error::said;
use atomos_http::multipart::{Boundary, Found, Limits, Reader};

use Reference::{Parts, Refused};

/// The corpus of multipart bodies, as `tests/fixtures/multipart/corpus.tsv` holds it: a
/// row a case, its body in hexadecimal.
const CORPUS: &str = include_str!("fixtures/multipart/corpus.tsv");

/// What the readers servers read multipart bodies with read of the corpus, recorded
/// in a throwaway Debian 13 guest on 2026-12-28 by the programs
/// `tests/fixtures/multipart/README.md` names, with their versions: Werkzeug 3.1.3
/// (Flask), python-multipart 0.0.20 and Starlette 0.46.1 on it (`FastAPI`),
/// Go 1.24.4's net/http (Gin, Coraza), PHP 8.4.29 (Laravel), busboy 1.6.0
/// on Node 20.19.2 (Express).
const READINGS: &str = include_str!("fixtures/multipart/readings.tsv");

/// Where a reference reads a body atomos reads otherwise, and why the
/// inspection is not passed by it: each a case and a reader.
const BODY_DIFFERENCES: &[(&str, &str, &str)] = &[];

/// Where atomos refuses a body every reference reads alike, and why: a
/// rule of the reader's, not a difference between readers.
const BODY_RULES: &[(&str, &str)] = &[
    (
        "mp-epilogue",
        "a form has no epilogue (RFC 7578), and no browser writes one: bytes after the close that a reader reads on (WAFFLED) are parts the others do not read",
    ),
    (
        "mp-boundary-in-filename",
        "a reader that finds a delimiter without the line's end before it (a web firewall's, WAFFLED) ends the part in its head",
    ),
    (
        "mp-type-twice",
        "readers take the first or the last of two types: which one the application reads, the inspection does not know",
    ),
    (
        "mp-other-field",
        "RFC 7578 section 4.8: a part carries no other field, and one a reader does read (a length, an encoding) is how a part is read otherwise",
    ),
    (
        "mp-name-escaped-quote",
        "no browser writes an escape (the HTML Standard writes a quote as %22), and readers read escapes in quoted strings otherwise (WAFFLED)",
    ),
    (
        "mp-filename-trailing-dot",
        "Windows drops a file name's trailing dot: the file written is not the one the inspection read (a.php. becomes a.php)",
    ),
    (
        "mp-filename-stream",
        "NTFS reads ::$DATA as the file's stream: the file written is not the one the inspection read (a.asp::$DATA becomes a.asp)",
    ),
    (
        "mp-nested",
        "RFC 7578 section 4.3 no longer uses a nested multipart: the inspection would read its inner parts or its value, an application the other",
    ),
    (
        "mp-value-zero",
        "a NUL ends a value for every program behind the guard that reads C strings: what the inspection read is not what that program reads (the brief, coretech-r18 N1-12)",
    ),
    (
        "mp-boundary-space",
        "readers drop a boundary's trailing spaces or keep them (RFC 2046 section 5.1.1 allows them, not last): no space is the one reading",
    ),
    (
        "mp-body-charset",
        "readers ignore a body's charset, an inspection that decodes by it reads other text",
    ),
];

/// A part as a reader read it: its name, its file's name where it is a
/// file, and its value or content.
type Part = (Vec<u8>, Option<Vec<u8>>, Vec<u8>);

/// What a reference reader read of a body: its parts, sorted, or a refusal
/// (an error, also one beside a part of a reading).
#[derive(Debug)]
enum Reference {
    /// The parts it read.
    Parts(Vec<Part>),
    /// It refused the body.
    Refused,
}

/// A body of the corpus and what each reference reader read of it.
struct Recorded {
    /// The case's name in the corpus.
    id: String,
    /// The body's content type.
    content_type: String,
    /// The body.
    body: Vec<u8>,
    /// Each reference reader's name and reading.
    readings: Vec<(String, Reference)>,
}

/// The bytes `text` writes in hexadecimal.
fn hexadecimal(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII");
            u8::from_str_radix(pair, 16).expect("two hexadecimal digits")
        })
        .collect()
}

/// The part `text` writes: its name, its file's name or `-`, and its
/// content, each in hexadecimal, `:` between.
fn recorded_part(text: &str) -> Part {
    let pieces: Vec<&str> = text.split(':').collect();
    let [name, filename, content] = pieces[..] else {
        panic!("{text} is no part");
    };
    let filename = (filename != "-").then(|| hexadecimal(filename));
    (hexadecimal(name), filename, hexadecimal(content))
}

/// The corpus's cases, each with what the reference readers read of it,
/// from the tables the recording wrote.
fn recorded() -> Vec<Recorded> {
    let mut cases: Vec<Recorded> = CORPUS
        .lines()
        .skip(1)
        .map(|line| {
            let columns: Vec<&str> = line.split('\t').collect();
            let [id, _kind, content_type, body] = columns[..] else {
                panic!("{line} is no case");
            };
            Recorded {
                id: id.to_owned(),
                content_type: content_type.to_owned(),
                body: hexadecimal(body),
                readings: Vec::new(),
            }
        })
        .collect();
    for line in READINGS.lines().skip(1) {
        let mut columns = line.split('\t');
        let (Some(id), Some(reader), Some(kind)) = (columns.next(), columns.next(), columns.next())
        else {
            panic!("{line} is no reading");
        };
        assert!(matches!(kind, "read" | "refused"), "{line}");
        let reading = if kind == "read" {
            Parts(columns.map(recorded_part).collect())
        } else {
            Refused
        };
        cases
            .iter_mut()
            .find(|case| case.id == id)
            .expect("a reading of a case of the corpus")
            .readings
            .push((reader.to_owned(), reading));
    }
    cases
}

/// Whether every part `reference` read is a part `ours` read alike (the
/// inspection may read more than an application, never other parts):
/// where not, the first part it read that atomos did not.
fn uncovered(ours: &[Part], reference: &[Part]) -> Option<Part> {
    let mut left: Vec<&Part> = ours.iter().collect();
    for part in reference {
        match left.iter().position(|mine| *mine == part) {
            Some(at) => {
                left.remove(at);
            }
            None => return Some(part.clone()),
        }
    }
    None
}

/// Whether two readers read the body differently, or one refused it.
fn differ(readings: &[(String, Reference)]) -> bool {
    readings
        .iter()
        .any(|(_, reading)| matches!(reading, Refused))
        || readings
            .windows(2)
            .any(|pair| match (&pair[0].1, &pair[1].1) {
                (Parts(first), Parts(second)) => first != second,
                _ => true,
            })
}

/// The parts atomos reads from `recorded`'s body, sorted as the readings
/// are, or its refusal said with its causes.
fn read_by_atomos(recorded: &Recorded) -> Result<Vec<Part>, String> {
    let boundary = Boundary::read(&recorded.content_type).map_err(|refusal| said(&refusal))?;
    let limits = Limits {
        parts: 16,
        head: atomos_http::Limits::STANDARD,
        name: 256,
        value: 1 << 16,
        file: 1 << 16,
    };
    let mut reader = Reader::new(&boundary, limits);
    let mut parts: Vec<Part> = Vec::new();
    let mut at = 0;
    loop {
        let input = &recorded.body[at..];
        let step = reader.read(input).map_err(|refusal| said(&refusal))?;
        at += step.taken;
        match step.found {
            Found::Part(part) => parts.push((
                part.name().as_bytes().to_vec(),
                part.filename().map(|filename| filename.as_bytes().to_vec()),
                Vec::new(),
            )),
            Found::Content(range) => parts
                .last_mut()
                .expect("a part's head before its content")
                .2
                .extend_from_slice(&input[range]),
            Found::Closed => {}
            Found::Wanting => break,
        }
    }
    reader
        .end(&recorded.body[at..])
        .map_err(|refusal| said(&refusal))?;
    parts.sort();
    Ok(parts)
}

/// Verifies: REQ-FORMAT-274, REQ-FORMAT-275. Technique: differential, the
/// corpus's bodies. Oracle: reference, the readers of Flask, `FastAPI`, Gin,
/// Laravel and Express.
#[test]
fn every_part_a_server_reads_from_a_body_atomos_reads_is_one_atomos_read_alike() {
    let mut unlisted = Vec::new();
    for recorded in recorded() {
        let Ok(ours) = read_by_atomos(&recorded) else {
            continue;
        };
        for (reader, reading) in &recorded.readings {
            let Parts(theirs) = reading else {
                continue;
            };
            let known = BODY_DIFFERENCES
                .iter()
                .any(|(id, known, _)| *id == recorded.id && known == reader);
            if uncovered(&ours, theirs).is_none() == known {
                unlisted.push(format!(
                    "{}: {reader} read {theirs:?}, atomos {ours:?}",
                    recorded.id
                ));
            }
        }
    }
    assert!(unlisted.is_empty(), "{unlisted:#?}");
}

/// Verifies: REQ-FORMAT-275. Technique: differential, the corpus's bodies
/// atomos refuses. Oracle: reference, a reader in use refuses each, or two
/// read it differently.
#[test]
fn every_body_atomos_refuses_is_one_servers_read_differently() {
    let mut refused = Vec::new();
    let mut unlisted = Vec::new();
    for recorded in recorded() {
        let Err(why) = read_by_atomos(&recorded) else {
            continue;
        };
        let ruled = BODY_RULES.iter().any(|(id, _)| *id == recorded.id);
        if differ(&recorded.readings) == ruled {
            unlisted.push(format!(
                "{}: atomos refused it ({why}), the readers read {:?}",
                recorded.id, recorded.readings
            ));
        }
        refused.push(recorded.id);
    }
    assert!(unlisted.is_empty(), "{unlisted:#?}");
    assert_eq!(refused.len(), 38, "{refused:?}");
}
