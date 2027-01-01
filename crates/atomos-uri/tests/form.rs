// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader of the form encoding held to the readers servers read forms
//! with, and its speed measured.

use std::fmt::Write as _;
use std::time::Instant;

use atomos_uri::form::{self, Limits};

use Reference::{Parts, Refused};

/// Verifies: REQ-FORMAT-271. Technique: scenario, a form of 255 fields
/// of 64 KiB, the web guard's inspected bound. Oracle: none, a
/// measurement of bytes per second.
#[test]
#[ignore = "a measurement: run it with --ignored when this reader changes"]
fn the_reader_s_speed_is_measured_in_bytes_per_second() {
    const ROUNDS: u32 = 2_000;
    let mut body = String::new();
    for index in 0..255 {
        if index > 0 {
            body.push('&');
        }
        write!(body, "field%5B{index}%5D=").expect("a String takes what is written");
        while body.len() < (index + 1) * 256 {
            body.push_str("a+value+%C3%A9t%C3%A9+1%2B1%3D2+");
        }
    }
    let limits = Limits {
        fields: 255,
        name: 64,
        value: 1024,
    };
    let started = Instant::now();
    for _ in 0..ROUNDS {
        let fields = form::read(std::hint::black_box(body.as_bytes()), &limits)
            .expect("a form written to be read");
        assert_eq!(fields.len(), 255);
    }
    let taken = started.elapsed();
    println!(
        "form: {:.0} MiB/s over {} bytes a body",
        f64::from(u32::try_from(body.len()).expect("64 KiB")) * f64::from(ROUNDS)
            / taken.as_secs_f64()
            / f64::from(1_u32 << 20),
        body.len()
    );
}

/// The corpus of forms, as `tests/fixtures/forms/corpus.tsv` holds it: a
/// row a case, its body in hexadecimal.
const CORPUS: &str = include_str!("fixtures/forms/corpus.tsv");

/// What the readers servers read forms with read of the corpus, recorded
/// in a throwaway Debian 13 guest on 2026-12-28 by the programs
/// `crates/atomos-http/tests/fixtures/multipart/README.md` names, with their versions: Werkzeug 3.1.3
/// (Flask), python-multipart 0.0.20 and Starlette 0.46.1 on it (`FastAPI`),
/// Go 1.24.4's net/http (Gin, Coraza), PHP 8.4.29 (Laravel), busboy 1.6.0
/// on Node 20.19.2 (Express) and Node's `URLSearchParams` (the
/// WHATWG URL Standard's parser).
const READINGS: &str = include_str!("fixtures/forms/readings.tsv");

/// Where a reference reads a form atomos reads otherwise, and why the
/// inspection is not passed by it: each a case and a reader.
const FORM_DIFFERENCES: &[(&str, &str, &str)] = &[
    (
        "form-plus",
        "php",
        "PHP rewrites a name's `.`, space and `[`, its arrays' syntax: the same value under a name the inspection read with those bytes",
    ),
    (
        "form-php-brackets",
        "php",
        "PHP rewrites a name's `.`, space and `[`, its arrays' syntax: the same value under a name the inspection read with those bytes",
    ),
];

/// Where atomos refuses a form every reference reads alike, and why: a
/// rule of the reader's, not a difference between readers.
const FORM_RULES: &[(&str, &str)] = &[(
    "form-zero-escaped",
    "a NUL ends a value for every program behind the guard that reads C strings: what the inspection read is not what that program reads (the brief, coretech-r18 N1-12)",
)];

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

/// Verifies: REQ-FORMAT-271, REQ-FORMAT-272. Technique: differential, the
/// corpus's forms. Oracle: reference, the readers of Flask, `FastAPI`, Gin,
/// Laravel and Express and the URL Standard's.
#[test]
fn every_field_a_server_reads_from_a_form_atomos_reads_is_one_atomos_read_alike() {
    let limits = Limits {
        fields: 64,
        name: 256,
        value: 256,
    };
    let mut unlisted = Vec::new();
    for recorded in recorded() {
        assert_eq!(recorded.content_type, "application/x-www-form-urlencoded");
        let Ok(fields) = form::read(&recorded.body, &limits) else {
            continue;
        };
        let ours: Vec<Part> = fields
            .into_iter()
            .map(|field| (field.name.into_bytes(), None, field.value.into_bytes()))
            .collect();
        for (reader, reading) in &recorded.readings {
            let Parts(theirs) = reading else {
                continue;
            };
            let known = FORM_DIFFERENCES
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

/// Verifies: REQ-FORMAT-272. Technique: differential, the corpus's forms
/// atomos refuses. Oracle: reference, a reader in use refuses each, or two
/// read it differently.
#[test]
fn every_form_atomos_refuses_is_one_servers_read_differently() {
    let limits = Limits {
        fields: 64,
        name: 256,
        value: 256,
    };
    let mut refused = Vec::new();
    let mut unlisted = Vec::new();
    for recorded in recorded() {
        let Err(refused_as) = form::read(&recorded.body, &limits) else {
            continue;
        };
        let ruled = FORM_RULES.iter().any(|(id, _)| *id == recorded.id);
        if differ(&recorded.readings) == ruled {
            unlisted.push(format!(
                "{}: atomos refused it ({refused_as:?}), the readers read {:?}",
                recorded.id, recorded.readings
            ));
        }
        refused.push(recorded.id);
    }
    assert!(unlisted.is_empty(), "{unlisted:#?}");
    assert_eq!(refused.len(), 11, "{refused:?}");
}
