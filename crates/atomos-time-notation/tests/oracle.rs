// SPDX-License-Identifier: Apache-2.0

//! The time of day the desktop's one formatter writes, held to the C
//! library's own `strftime(3)`, the oracle: for each family of locales --
//! the period after the time (`en_US`), before it (`ko_KR`, `zh_CN`), the
//! 24-hour clock (`de_DE`) and the locale's own digits (`fa_IR`, whose
//! layouts write `%OH:%OM`) -- the layout the notation's catalogue holds for
//! the language, finished as gnome-desktop's wall clock finishes it in a
//! UTF-8 locale (a colon the ratio sign, the underscore an en space) with
//! the hour of the 12-hour clock unpadded (`%-l`, architecture review r31,
//! R31-10), written by `date(1)` in the locale glibc's `localedef` compiles
//! from its source into a directory of the test's own (`LOCPATH`,
//! `LC_ALL`), as `atomos-textdomain`'s oracle compiles its locales. GLib's
//! `g_date_time_format`, which gnome-desktop calls, takes its period words
//! from the same locale data (`nl_langinfo(AM_STR)`), and where the locale
//! has none -- `de_DE` -- its own catalogue's "AM" and "PM" of the context
//! `GDateTime` (`get_fallback_ampm`), which the notation's catalogue
//! carries; the oracle writes those where the C library writes no period.
//! GLib reads the process's locale, which only `setlocale(3)` sets, so the
//! oracle is the C library's own program. The notation's words come from
//! its own catalogue: the two agree, or the test says where they part. The
//! digits `%O` writes a number in are the locale's: GLib takes them from
//! `LC_CTYPE`'s `outdigit`, the desktop's kit too (`Words::with_digits`),
//! and `date(1)` from `LC_TIME`'s `alt_digits`, which `fa_IR` states in the
//! same digits; the oracle reads them as `date(1)` writes the seconds 0 to
//! 9 by `%OS`.

use std::path::Path;

use atomos_gettext::{English, Translation};
use atomos_time_notation::Words;
use atomos_time_notation::clock::{self, Format};
use jiff::civil::{DateTime, date};

/// The language of no catalogue: the notation's English.
const ENGLISH: &str = "en";

/// The moments each locale writes: the r31 case, 13:01; a one-digit hour of
/// the morning; and half past midnight, the 12-hour clock's twelve.
const MOMENTS: [(i8, i8); 3] = [(13, 1), (9, 5), (0, 30)];

/// The notation's catalogue of `language`; English for [`ENGLISH`].
fn translation(language: &str) -> Box<dyn Translation> {
    if language == ENGLISH {
        return Box::new(English);
    }
    let po = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("po")
        .join(format!("{language}.po"));
    Box::new(
        atomos_desktop_testkit::translations::read(&po)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// `layout` as gnome-desktop's wall clock hands it to the C library in a
/// UTF-8 locale, the hour of the 12-hour clock unpadded: `%R` its hours
/// and minutes, each colon the ratio sign, the underscore an en space.
fn finished_for_strftime(layout: &str) -> String {
    layout
        .replace("%R", "%H:%M")
        .replace("%l", "%-l")
        .replace(':', "\u{2236}")
        .replace('_', "\u{2002}")
}

/// What GLib writes of `at` in `layout` in the locale `name` compiled
/// under `locales`: the C library's `strftime`, and where the locale has
/// no period word, GLib's own of `words` in its place.
fn glib_written(layout: &str, at: DateTime, locales: &Path, name: &str, words: &Words) -> String {
    let layout = if strftime_written("%p", at, locales, name).is_empty() {
        layout.replace("%p", &words.period(at.hour()).replace('%', "%%"))
    } else {
        layout.to_owned()
    };
    strftime_written(&layout, at, locales, name)
}

/// The locale `name`'s digits, nought first, as `date(1)` writes them:
/// the last character of the seconds 0 to 9 by `%OS`.
fn locale_digits(locales: &Path, name: &str) -> [char; 10] {
    std::array::from_fn(|second| {
        let at = date(2024, 3, 5).at(0, 0, i8::try_from(second).unwrap_or_default(), 0);
        strftime_written("%OS", at, locales, name)
            .chars()
            .last()
            .unwrap_or_else(|| panic!("{name} wrote no second {second}"))
    })
}

/// What `date(1)` writes of `at`, a moment of UTC, in `layout`, in the
/// locale `name` compiled under `locales`.
fn strftime_written(layout: &str, at: DateTime, locales: &Path, name: &str) -> String {
    let second = at
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .timestamp()
        .as_second();
    let ran = atomos_testkit::run::Run::new("date")
        .args([
            "-u".to_owned(),
            "-d".to_owned(),
            format!("@{second}"),
            format!("+{}", finished_for_strftime(layout)),
        ])
        .env("LOCPATH", locales.as_os_str())
        .env("LC_ALL", name)
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "{name} {layout}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8_lossy(&ran.stdout)
        .trim_end_matches('\n')
        .to_owned()
}

#[test]
fn the_r31_case_one_minute_past_one_is_1_01_pm_on_the_12_hour_clock() {
    // R31-10: the Clocks' face and the top bar wrote "01:01 PM" and
    // "1:01 PM"; the one formatter writes the bar's, its hour unpadded.
    let at = date(2024, 3, 5).at(13, 1, 0, 0);
    let words = Words::of(&English);
    assert_eq!(
        clock::written(Format::time_of_day(true), at, &English, &words),
        "1\u{2236}01 PM"
    );
}

#[test]
#[ignore = "an oracle: needs localedef and glibc's locale sources, and the mechanism stage runs it"]
fn each_locale_family_writes_the_time_of_day_as_the_c_library_does() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-time-notation-locales-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The period after the time, before it twice, the 24-hour clock, and
    // the locale's own digits.
    let families = [
        ("en_US", ENGLISH),
        ("ko_KR", "ko"),
        ("zh_CN", "zh_CN"),
        ("de_DE", "de"),
        ("fa_IR", "fa"),
    ];
    for (source, language) in families {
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
                && directory.path().join(&name).join("LC_TIME").exists(),
            "{name}: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let translation = translation(language);
        let words =
            Words::of(translation.as_ref()).with_digits(locale_digits(directory.path(), &name));
        for (hour, minute) in MOMENTS {
            let at = date(2024, 3, 5).at(hour, minute, 0, 0);
            for twelve_hours in [true, false] {
                let format = Format::time_of_day(twelve_hours);
                let layout = translation.text(&format.message());
                assert_eq!(
                    clock::written(format, at, translation.as_ref(), &words),
                    glib_written(&layout, at, directory.path(), &name, &words),
                    "{name} {at}, the {} clock, the layout {layout:?}",
                    if twelve_hours { "12-hour" } else { "24-hour" }
                );
            }
        }
    }
}
