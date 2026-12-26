// SPDX-License-Identifier: Apache-2.0

//! The lists of compromised passwords every release ships, against what
//! they are made of (decision 0270, roadmap M6.28 and M6.30):
//! `data/sources.tsv` names each list they are built from -- where it was
//! downloaded, and its SHA-256 -- and each list built: its file, the fewest
//! characters it holds, its sources, its SHA-256 and its count.
//!
//! The first tests hold the shipped files to that record and their search
//! to the rate of false matches the record's counts give, on every run.
//! The last builds the lists again from the sources themselves, downloaded
//! into the directory `ATOMOS_PASSWORD_LISTS` names, each held to its
//! SHA-256 first: every password of a source a list can hold is found on
//! it, the real passwords of the record's held-out list that no source
//! holds are found at no more than that rate, and with `ATOMOS_BLESS=1` it
//! writes the files and the record. Stage 3's `mechanism` stage runs it,
//! never blessing, over a cache of the sources the CI's driver keeps and
//! holds to the record (`atomos_ci::password_lists`, REQ-CI-607).

use std::collections::HashSet;

use atomos_password_policy::blocklist::{Blocklist, FINGERPRINT_BITS, build};
use atomos_password_policy::normalisation::{length, normalised};
use atomos_password_policy::policy::LONGEST;

/// The data directory.
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data");

/// The record of what the lists are made of.
const SOURCES_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/sources.tsv");

/// The odds a bound on false matches is passed by chance: one in a
/// thousand million.
const SIGNIFICANCE: f64 = 1e-9;

/// A list built, as the record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Built {
    /// Its file in the data directory.
    file: String,
    /// The fewest characters of a password on it.
    shortest: u16,
    /// The names of the lists it is built from.
    sources: Vec<String>,
    /// Its SHA-256, in hex.
    digest: String,
    /// How many passwords it holds.
    count: usize,
}

/// A line of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Line {
    /// A list the lists are built from: its name, its SHA-256 and where it
    /// was downloaded.
    Source {
        name: String,
        digest: String,
        url: String,
    },
    /// Real passwords, those no source holds the measure of false matches:
    /// its name, SHA-256 and address.
    HeldOut {
        name: String,
        digest: String,
        url: String,
    },
    /// A list built.
    Built(Built),
}

/// The record's lines, its comments passed over.
fn record() -> Vec<Line> {
    let text = std::fs::read_to_string(SOURCES_PATH).expect("the record reads");
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["source", name, digest, url] => Line::Source {
                    name: (*name).to_owned(),
                    digest: (*digest).to_owned(),
                    url: (*url).to_owned(),
                },
                ["held-out", name, digest, url] => Line::HeldOut {
                    name: (*name).to_owned(),
                    digest: (*digest).to_owned(),
                    url: (*url).to_owned(),
                },
                ["built", file, shortest, sources, digest, count] => Line::Built(Built {
                    file: (*file).to_owned(),
                    shortest: shortest.parse().expect("a length"),
                    sources: sources.split(',').map(str::to_owned).collect(),
                    digest: (*digest).to_owned(),
                    count: count.parse().expect("a count"),
                }),
                _ => panic!("a line of the record of no known shape: {line:?}"),
            }
        })
        .collect()
}

/// The lists built, as the record names them.
fn built() -> Vec<Built> {
    record()
        .into_iter()
        .filter_map(|line| match line {
            Line::Built(built) => Some(built),
            Line::Source { .. } | Line::HeldOut { .. } => None,
        })
        .collect()
}

/// The shipped list of `file`, as the crate reads it.
fn shipped(file: &str) -> Blocklist<'static> {
    match file {
        "common" => Blocklist::common(),
        "extensive" => Blocklist::extensive(),
        "extensive-standard" => Blocklist::extensive_standard(),
        _ => panic!("no shipped list {file}"),
    }
    .expect("a shipped list reads")
}

/// The SHA-256 of `bytes`, in hex.
fn digest(bytes: &[u8]) -> String {
    hex::encode(atomos_cryptography::digest::sha256(bytes))
}

/// The most false matches `lookups` of passwords not on a list of `count`
/// make but with odds of [`SIGNIFICANCE`]: the Poisson tail of `count` over
/// 2^48 a lookup, its terms taken by their logarithms, which no expected
/// number makes too small for a float.
#[expect(
    clippy::cast_precision_loss,
    reason = "the counts are below 2^52, exact as a float"
)]
fn most_false_matches(lookups: usize, count: usize) -> usize {
    let expected = lookups as f64 * count as f64 / 2_f64.powi(48);
    let (mut sum, mut factorial, mut k) = (0.0, 0.0, 0_usize);
    loop {
        // ln P(X = k) = k ln(expected) - expected - ln(k!).
        let ln_term = if k == 0 {
            -expected
        } else {
            (k as f64).mul_add(expected.ln(), -expected) - factorial
        };
        sum += ln_term.exp();
        if 1.0 - sum < SIGNIFICANCE {
            return k;
        }
        k += 1;
        factorial += (k as f64).ln();
    }
}

/// `count` passwords nobody chose: 24 letters each from a fixed sequence
/// of numbers (`SplitMix64`), the same on every run.
fn random_passwords(count: usize) -> Vec<String> {
    let mut state = 0x6174_6f6d_6f73_u64;
    let mut letter = move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        char::from(b'a' + u8::try_from(mixed % 26).expect("below 26"))
    };
    (0..count)
        .map(|_| (0..24).map(|_| letter()).collect())
        .collect()
}

/// Verifies: REQ-LOGIN-8. Technique: scenario.
/// Oracle: approved (the SHA-256 and count `data/sources.tsv` records).
#[test]
fn the_shipped_lists_are_the_ones_recorded_and_read() {
    let lists = built();
    assert_eq!(
        lists
            .iter()
            .map(|list| list.file.as_str())
            .collect::<Vec<_>>(),
        ["common", "extensive", "extensive-standard"]
    );
    for list in &lists {
        let bytes = std::fs::read(format!("{DATA}/{}", list.file)).expect("the list reads");
        assert_eq!(digest(&bytes), list.digest, "{}", list.file);
        let read = shipped(&list.file);
        assert_eq!(
            (read.len(), read.shortest()),
            (list.count, list.shortest),
            "{}",
            list.file
        );
    }
    // Passwords of the lists they are built from: of eight characters and
    // more on the common and the extensive list, of fifteen on all three;
    // one nobody would have chosen on none.
    for password in ["password1234", "qwertyuiop", "1q2w3e4r5t"] {
        assert!(Blocklist::common().is_ok_and(|list| list.contains(password)));
        assert!(Blocklist::extensive().is_ok_and(|list| list.contains(password)));
    }
    for password in ["123456789012345", "qwertyuiopasdfghjkl"] {
        for list in &lists {
            assert!(
                shipped(&list.file).contains(password),
                "{password}, {}",
                list.file
            );
        }
    }
    for list in &lists {
        assert!(!shipped(&list.file).contains("tulips under a violet harbour at noon"));
    }
}

/// Verifies: REQ-LOGIN-8. Technique: boundary. Oracle: specification (the
/// Poisson tail of each list's count over 2^48 a lookup, at [`SIGNIFICANCE`]).
#[test]
fn passwords_nobody_chose_are_found_no_more_often_than_the_rate_says() {
    // A hundred thousand lookups a list: at the extensive list's rate of
    // about 1 in 40 million, a false match is expected in one run of four
    // hundred.
    let passwords = random_passwords(100_000);
    for list in built() {
        let read = shipped(&list.file);
        let matches = passwords
            .iter()
            .filter(|password| read.contains(password))
            .count();
        let most = most_false_matches(passwords.len(), read.len());
        assert!(
            matches <= most,
            "{}: {matches} of {} found, at most {most}",
            list.file,
            passwords.len()
        );
    }
    // The bound itself: nothing expected, nothing allowed; a thousand
    // expected, about a hundred more allowed.
    assert_eq!(most_false_matches(0, 1), 0);
    let thousand = most_false_matches(1000, 1 << FINGERPRINT_BITS);
    assert!((1050..1250).contains(&thousand), "{thousand}");
}

/// Verifies: REQ-LOGIN-8. Technique: scenario.
/// Oracle: approved (the shipped file, byte for byte; each source by its recorded SHA-256).
#[test]
#[ignore = "a measurement: run it with --ignored when the lists data/sources.tsv names are downloaded into the directory ATOMOS_PASSWORD_LISTS names"]
fn the_shipped_lists_are_built_from_their_sources() {
    let directory = std::env::var_os("ATOMOS_PASSWORD_LISTS")
        .map(std::path::PathBuf::from)
        .expect("ATOMOS_PASSWORD_LISTS names the directory of the lists");
    // Each list's lines in their normal form, once.
    let read = |name: &str, recorded: &str, url: &str| -> Vec<String> {
        let bytes = std::fs::read(directory.join(name)).expect("the list reads");
        assert_eq!(digest(&bytes), recorded, "{name}, downloaded from {url}");
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(|line| {
                normalised(line.trim_end_matches('\r'))
                    .expose_secret()
                    .to_owned()
            })
            .collect()
    };
    let mut normals = std::collections::BTreeMap::new();
    let mut held_out = HashSet::new();
    let mut lines = Vec::new();
    for line in record() {
        match line {
            Line::Source { name, digest, url } => {
                normals.insert(name.clone(), read(&name, &digest, &url));
                lines.push(format!("source\t{name}\t{digest}\t{url}"));
            }
            Line::HeldOut { name, digest, url } => {
                held_out.extend(read(&name, &digest, &url));
                lines.push(format!("held-out\t{name}\t{digest}\t{url}"));
            }
            Line::Built(_) => {}
        }
    }
    let bless = atomos_testkit::golden::Mode::asked().blesses();
    for list in built() {
        let holdable = |normal: &str| {
            (usize::from(list.shortest)..=LONGEST).contains(&length(normal))
                && !normal.chars().any(char::is_control)
        };
        let given: HashSet<&str> = list
            .sources
            .iter()
            .flat_map(|name| normals[name].iter().map(String::as_str))
            .collect();
        let made = build(given.iter().copied(), list.shortest).expect("a shortest a list holds");
        let read = Blocklist::read(&made).expect("the list made reads");
        // Every password of its sources it can hold, it holds: a listed
        // password is never let through.
        for normal in &given {
            assert!(
                !holdable(normal) || read.contains(normal),
                "{normal:?} not on {}",
                list.file
            );
        }
        // Real passwords no source holds: found no more often than the
        // rate says.
        let unlisted: Vec<&String> = held_out
            .iter()
            .filter(|normal| !given.contains(normal.as_str()) && holdable(normal))
            .collect();
        let matches = unlisted
            .iter()
            .filter(|normal| read.contains(normal))
            .count();
        let most = most_false_matches(unlisted.len(), read.len());
        eprintln!(
            "{}: {} passwords in {} bytes; {matches} of {} real passwords on no source found, \
             at most {most} allowed",
            list.file,
            read.len(),
            made.len(),
            unlisted.len()
        );
        assert!(matches <= most, "{}: {matches} false matches", list.file);
        let path = format!("{DATA}/{}", list.file);
        if bless {
            std::fs::write(&path, &made).expect("the list written");
        }
        lines.push(format!(
            "built\t{}\t{}\t{}\t{}\t{}",
            list.file,
            list.shortest,
            list.sources.join(","),
            digest(&made),
            read.len()
        ));
        let shipped = std::fs::read(&path).expect("the list reads");
        assert!(
            shipped == made,
            "data/{} is not what its sources make; ATOMOS_BLESS=1 writes it",
            list.file
        );
    }
    if bless {
        let text = std::fs::read_to_string(SOURCES_PATH).expect("the record reads");
        let mut written: Vec<String> = text
            .lines()
            .filter(|line| line.starts_with('#'))
            .map(str::to_owned)
            .collect();
        written.extend(lines);
        std::fs::write(SOURCES_PATH, written.join("\n") + "\n").expect("the record written");
    }
}
