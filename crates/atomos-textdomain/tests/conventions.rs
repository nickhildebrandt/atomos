// SPDX-License-Identifier: Apache-2.0

//! The locale's conventions as the binding reads them from the environment
//! a program starts in, held to glibc's own locale data, the oracle: each
//! locale's source under `/usr/share/i18n/locales` compiled by glibc's
//! `localedef` into a directory of the test's own, the test run again
//! there (`LOCPATH`, `LC_ALL`), and what the binding reads held to what the
//! source states -- `decimal_point` and `thousands_sep` of its
//! `LC_NUMERIC`, `week` and `first_weekday` of its `LC_TIME`, `outdigit` of
//! its `LC_CTYPE`, each followed through its `copy` lines (POSIX.1-2024
//! "Locale Definition"; glibc's `locales(5)`).

use std::path::Path;

use atomos_quantity_notation::{Measurement, Numbers};
use atomos_textdomain::{Conventions, Unread, Weekday, conventions, conventions_of};

/// Set in a test run again, to the conventions it must read there:
/// `<radix>\t<separator>\t<measurement>\t<weekday>\t<digits>`, the
/// separator empty for none.
const AGAIN: &str = "ATOMOS_TEXTDOMAIN_TEST_AGAIN";

/// Set in a test run again where it must find no locale by its name.
const UNKNOWN: &str = "unknown";

/// Where glibc's locale sources are.
const SOURCES: &str = "/usr/share/i18n/locales";

/// The conventions as [`AGAIN`] writes them.
fn written(conventions: &Conventions) -> String {
    format!(
        "{}\t{}\t{:?}\t{:?}\t{}",
        conventions.numbers.radix,
        conventions
            .numbers
            .group_separator
            .map_or_else(String::new, String::from),
        conventions.measurement,
        conventions.first_weekday,
        String::from_iter(conventions.digits)
    )
}

/// What the test run again in its environment holds: its conventions, or
/// that its locale is unknown, as [`AGAIN`] says; true where it is that run.
fn held_again() -> bool {
    let Some(expected) = std::env::var_os(AGAIN) else {
        return false;
    };
    let read = conventions();
    if expected == UNKNOWN {
        assert!(matches!(read, Err(Unread::Unknown(_))), "{read:?}");
    } else {
        let read = read.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(written(&read), expected.to_string_lossy());
    }
    true
}

/// Set in the oracle run again where two threads read two locales at once:
/// `<locale>\t<conventions>`, each as [`AGAIN`] writes them, a line each.
const TWO: &str = "ATOMOS_TEXTDOMAIN_TEST_TWO";

/// How many times each of the two threads reads its locale.
const READS: usize = 200;

/// What the oracle run again with [`TWO`] holds: two threads, started at
/// one moment, each reading its own locale [`READS`] times by its name with
/// an object of its own, every reading that locale's -- the owner's grant
/// of 2026-12-24 (D-20261224-0545-3): no thread's reading sees another's,
/// and none touches the process's locale. True where it is that run.
fn held_two() -> bool {
    let Some(pairs) = std::env::var_os(TWO) else {
        return false;
    };
    let pairs = pairs.to_string_lossy().into_owned();
    let read: Vec<(std::ffi::CString, String)> = pairs
        .lines()
        .map(|line| {
            let (name, expected) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("a locale and its conventions: {line}"));
            (
                std::ffi::CString::new(name)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                expected.to_owned(),
            )
        })
        .collect();
    assert_eq!(read.len(), 2, "two locales: {pairs}");
    let start = std::sync::Barrier::new(read.len());
    std::thread::scope(|scope| {
        for (name, expected) in &read {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for _ in 0..READS {
                    let conventions = conventions_of(name)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    assert_eq!(&written(&conventions), expected, "{name:?}");
                }
            });
        }
    });
    true
}

/// The test `name` run again with `set` in its environment, ignored tests
/// included, its end awaited within a minute: passed, and as the one test it
/// names -- a filter that matched nothing would pass too.
fn again(name: &str, set: &[(&str, &std::ffi::OsStr)]) {
    let mut run = atomos_testkit::run::Run::new(
        std::env::current_exe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
    .args(["--exact", name, "--include-ignored", "--test-threads=1"])
    .timeout(atomos_testkit::timeout::Timeout::Start);
    for (variable, value) in set {
        run = run.env(variable, value);
    }
    let ran = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stdout = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

#[test]
fn the_environment_names_the_locale_its_conventions_are_read_from() {
    // LC_ALL names the locale before every other variable (POSIX.1-2024
    // 8.2): the C library's own C locale, and one it does not have, which
    // leaves a program in C.
    if held_again() {
        return;
    }
    let name = "the_environment_names_the_locale_its_conventions_are_read_from";
    for (locale, expected) in [
        ("C", written(&Conventions::C)),
        ("C.UTF-8", written(&Conventions::C)),
        ("xx_NOWHERE.UTF-8", UNKNOWN.to_owned()),
    ] {
        again(
            name,
            &[(AGAIN, expected.as_ref()), ("LC_ALL", locale.as_ref())],
        );
    }
}

/// A value of a locale source's line: the text between its quotes, each
/// `<Uxxxx>` the character it names; none where the line is not
/// `keyword` with a value.
fn value(line: &str, keyword: &str) -> Option<String> {
    let rest = line.strip_prefix(keyword)?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let quoted = rest.trim().strip_prefix('"')?.strip_suffix('"')?;
    let mut text = String::new();
    let mut rest = quoted;
    while !rest.is_empty() {
        if let Some(named) = rest.strip_prefix("<U") {
            let (hex, after) = named.split_once('>')?;
            text.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
            rest = after;
        } else {
            let character = rest.chars().next()?;
            text.push(character);
            rest = &rest[character.len_utf8()..];
        }
    }
    Some(text)
}

/// The lines of `category` in the locale source `name`, its `copy` lines
/// followed.
fn category(name: &str, category: &str, depth: usize) -> Vec<String> {
    assert!(depth < 16, "{name}: a cycle of copy lines");
    let source = std::fs::read(Path::new(SOURCES).join(name))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    let source = String::from_utf8_lossy(&source);
    let mut lines = Vec::new();
    let mut inside = false;
    for line in source.lines().map(str::trim) {
        if line == category {
            inside = true;
        } else if line == format!("END {category}") {
            break;
        } else if inside {
            if let Some(copied) = line.strip_prefix("copy ") {
                lines.extend(self::category(
                    copied.trim().trim_matches('"'),
                    category,
                    depth + 1,
                ));
            } else {
                lines.push(line.to_owned());
            }
        }
    }
    lines
}

/// The digits a locale source's `outdigit` line names, nought first: a
/// range, `<U06F0>..<U06F9>`, or ten named characters apart by `;`; none
/// where the line is no `outdigit`.
fn outdigits(line: &str) -> Option<[char; 10]> {
    let rest = line.strip_prefix("outdigit")?.trim();
    let named = |text: &str| {
        text.trim()
            .strip_prefix("<U")
            .and_then(|hex| hex.strip_suffix('>'))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
    };
    let codes: Vec<u32> = match rest.split_once("..") {
        Some((first, last)) => (named(first)?..=named(last)?).collect(),
        None => rest.split(';').map(named).collect::<Option<_>>()?,
    };
    let characters: Vec<char> = codes
        .into_iter()
        .map(char::from_u32)
        .collect::<Option<_>>()?;
    characters.try_into().ok()
}

/// The conventions the locale source `name` states: glibc's defaults where
/// it states none -- a week of 1997-12-01, a Monday, from its first day
/// (`locales(5)`, `week` and `first_weekday`), and ASCII's digits
/// (`i18n_ctype`: "outdigit ... is by default 0 to 9").
fn stated(name: &str) -> Conventions {
    let numeric = category(name, "LC_NUMERIC", 0);
    let time = category(name, "LC_TIME", 0);
    let digits = category(name, "LC_CTYPE", 0)
        .iter()
        .find_map(|line| outdigits(line))
        .unwrap_or(Conventions::C.digits);
    let numeric_value = |keyword| numeric.iter().find_map(|line| value(line, keyword));
    let radix = numeric_value("decimal_point")
        .and_then(|text| text.chars().next())
        .unwrap_or_else(|| panic!("{name} states no decimal_point"));
    let group_separator = numeric_value("thousands_sep").and_then(|text| text.chars().next());
    let week = time
        .iter()
        .find_map(|line| line.strip_prefix("week").map(str::trim))
        .and_then(|week| {
            week.split(';')
                .nth(1)
                .and_then(|origin| origin.parse().ok())
        })
        .unwrap_or(19_971_201_u32);
    let first: i64 = time
        .iter()
        .find_map(|line| line.strip_prefix("first_weekday").map(str::trim))
        .and_then(|first| first.parse().ok())
        .unwrap_or(1);
    let origin = jiff::civil::Date::new(
        i16::try_from(week / 10_000).unwrap_or_default(),
        i8::try_from(week / 100 % 100).unwrap_or_default(),
        i8::try_from(week % 100).unwrap_or_default(),
    )
    .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    Conventions {
        numbers: Numbers {
            radix,
            group_separator,
        },
        measurement: Measurement::of_locale(name),
        first_weekday: origin.weekday().wrapping_add(first - 1),
        digits,
    }
}

#[test]
fn a_locale_source_s_digits_are_read_as_a_range_or_a_list() {
    let persian: [char; 10] = std::array::from_fn(|digit| {
        char::from_u32(0x6f0 + u32::try_from(digit).unwrap_or_default()).unwrap_or_default()
    });
    assert_eq!(outdigits("outdigit <U06F0>..<U06F9>"), Some(persian));
    let listed = (0x6f0..=0x6f9)
        .map(|code| format!("<U{code:04X}>"))
        .collect::<Vec<_>>()
        .join(";");
    assert_eq!(outdigits(&format!("outdigit {listed}")), Some(persian));
    assert_eq!(outdigits("outdigit <U0030>..<U0038>"), None, "nine digits");
    assert_eq!(outdigits("% outdigit /"), None, "a comment");
    assert_eq!(outdigits("outdigit 0;1"), None);
}

#[test]
fn a_locale_source_s_values_are_read_with_their_named_characters() {
    assert_eq!(
        value("decimal_point \"<U002C>\"", "decimal_point").as_deref(),
        Some(",")
    );
    assert_eq!(
        value("thousands_sep   \".\"", "thousands_sep").as_deref(),
        Some(".")
    );
    assert_eq!(
        value("thousands_sep \"\"", "thousands_sep").as_deref(),
        Some("")
    );
    assert_eq!(value("decimal_point_x \",\"", "decimal_point"), None);
    assert_eq!(value("decimal_point <U002C>", "decimal_point"), None);
    assert_eq!(value("decimal_point \"<U002C\"", "decimal_point"), None);
}

#[test]
#[ignore = "an oracle: needs localedef and glibc's locale sources, and the mechanism stage runs it"]
fn each_locale_s_conventions_are_those_its_glibc_source_states() {
    if held_again() || held_two() {
        return;
    }
    let directory = tempfile::Builder::new()
        .prefix("atomos-textdomain-locales-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // German and American English, the two the desktop's window tests are
    // held to; Egyptian Arabic, whose week begins on Saturday; French,
    // whose separator is a character beyond ASCII, U+202F NARROW NO-BREAK
    // SPACE; and Persian, whose digits are its own, U+06F0 on, which the
    // clock's `%O` writes (roadmap M22.352).
    let ascii = Conventions::C.digits;
    let persian: [char; 10] = std::array::from_fn(|digit| {
        char::from_u32(0x6f0 + u32::try_from(digit).unwrap_or_default()).unwrap_or_default()
    });
    let expected = [
        ("de_DE", (',', Some('.'), Weekday::Monday, ascii)),
        ("en_US", ('.', Some(','), Weekday::Sunday, ascii)),
        ("ar_EG", ('.', Some(','), Weekday::Saturday, ascii)),
        ("fr_FR", (',', Some('\u{202f}'), Weekday::Monday, ascii)),
        ("fa_IR", ('.', Some(','), Weekday::Saturday, persian)),
    ];
    for (source, (radix, group_separator, first_weekday, digits)) in expected {
        let stated = stated(source);
        assert_eq!(
            stated,
            Conventions {
                numbers: Numbers {
                    radix,
                    group_separator,
                },
                measurement: Measurement::of_locale(source),
                first_weekday,
                digits,
            },
            "{source}: glibc's source states what the test expects of it"
        );
        let name = format!("{source}.UTF-8");
        let compiled = atomos_testkit::run::Run::new("localedef")
            .args([
                "-i",
                source,
                "-f",
                "UTF-8",
                &directory.path().join(&name).to_string_lossy(),
            ])
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // localedef ends 1 for warnings of a source it compiled whole.
        assert!(
            compiled.status.code().is_some_and(|code| code <= 1)
                && directory.path().join(&name).join("LC_NUMERIC").exists(),
            "{name}: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        again(
            "each_locale_s_conventions_are_those_its_glibc_source_states",
            &[
                (AGAIN, written(&stated).as_ref()),
                ("LOCPATH", directory.path().as_os_str()),
                ("LC_ALL", name.as_ref()),
            ],
        );
    }
    // German and American English read by two threads at once, each by
    // its name, in a run whose environment names neither.
    let two = ["de_DE", "en_US"]
        .map(|source| format!("{source}.UTF-8\t{}", written(&stated(source))))
        .join("\n");
    again(
        "each_locale_s_conventions_are_those_its_glibc_source_states",
        &[
            (TWO, two.as_ref()),
            ("LOCPATH", directory.path().as_os_str()),
            ("LC_ALL", "C".as_ref()),
        ],
    );
}
