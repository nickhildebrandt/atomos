// SPDX-License-Identifier: Apache-2.0

//! The tests of the hardening claims' tables: the debts with their rows
//! and days, the researched units, the unit patterns, and the 32-bit
//! program the kernel is asked to refuse. Apart from the claims so that
//! each file stays within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use proptest::prelude::*;

use super::{A_32_BIT_PROGRAM, UNHELD, pattern_matches};

/// The day `date`, `YYYY-MM-DD`, counted from 1970-01-01 (the proleptic
/// Gregorian calendar, as `date` counts it); none for what is no date.
fn day(date: &str) -> Option<i64> {
    let mut parts = date.splitn(3, '-');
    let (year, month, day): (i64, i64, i64) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if date.len() != 10 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    Some(era * 146_097 + of_era_days - 719_468)
}

#[test]
fn a_day_is_counted_as_the_calendar_counts_it() {
    // Boundaries: the epoch, a leap day, the turn of a year.
    assert_eq!(day("1970-01-01"), Some(0));
    assert_eq!(day("2000-03-01"), Some(11_017));
    assert_eq!(day("2024-02-29"), Some(19_782));
    assert_eq!(day("2026-12-31").map(|last| last + 1), day("2027-01-01"));
    assert_eq!(day("2026-13-01"), None);
    assert_eq!(day("2026-1-1"), None);
    assert_eq!(day("soon"), None);
}

/// Verifies: REQ-SEC-1 (decision 0279 §5, proposed; CONTRIBUTING §7's
/// temporary exceptions). A debt row says why, what settles it, the row whose
/// work ends it, and its last day -- no more than 92 days ahead, and
/// not passed. Oracle: the roadmap itself, and the calendar.
#[test]
fn every_debt_row_is_whole_ends_within_92_days_and_names_a_row_not_built() {
    let today = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
            / 86_400,
    )
    .expect("a day in range");
    let roadmap = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/planning/roadmap.md"
    ))
    .expect("the roadmap is read");
    for row in UNHELD
        .iter()
        .chain(super::UNPROFILED)
        .chain([&super::UNPROFILED_SERVICES])
    {
        assert!(row.unit.ends_with(".service"), "{row:?}");
        for said in [row.reason, row.decision] {
            assert!(said.split(' ').count() > 3, "{row:?}");
        }
        let until = day(row.until).unwrap_or_else(|| panic!("no day: {row:?}"));
        assert!(
            until >= today,
            "{}: its last day {} has passed; give it its ceiling, or the owner \
             a new day",
            row.unit,
            row.until
        );
        assert!(until <= today + 92, "{}: more than 92 days ahead", row.unit);
        let line = roadmap
            .lines()
            .find(|line| line.starts_with(&format!("| {} |", row.row)))
            .unwrap_or_else(|| panic!("{}: no roadmap row {}", row.unit, row.row));
        let columns: Vec<&str> = line.split('|').map(str::trim).collect();
        let built: u32 = columns
            .get(columns.len().saturating_sub(3))
            .and_then(|built| built.parse().ok())
            .unwrap_or_else(|| panic!("{}: row {} says no share built", row.unit, row.row));
        assert!(
            built < 90,
            "{}: row {} is built ({built} %), and the debt row still stands",
            row.unit,
            row.row
        );
    }
}

/// Verifies: STD-SEC-34. Requirement: every packaged daemon's row cites
/// its research by the page's own **Checked:** date, and is due again half
/// a year on, a day that has not passed. Technique: every row. Oracle: the
/// module pages themselves (CONTRIBUTING §12e) and the calendar.
#[test]
fn every_packaged_row_cites_its_research_and_is_due_half_a_year_on() {
    let today = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
            / 86_400,
    )
    .expect("a day in range");
    for (pattern, _) in super::AS_SHIPPED {
        assert!(
            super::RESEARCHED.iter().any(|row| row.unit == *pattern),
            "{pattern} runs as shipped and cites no research"
        );
    }
    for row in super::RESEARCHED {
        // The module pages' directory named, so a change to one tests this
        // (ci/affected.py, roadmap M0.27).
        let name = row
            .page
            .strip_prefix("docs/modules/")
            .unwrap_or_else(|| panic!("{}: {} is no module page", row.unit, row.page));
        let page = std::fs::read_to_string(format!(
            "{}/../../docs/modules/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|why| panic!("{}: {}: {why}", row.unit, row.page));
        let section: String = page
            .lines()
            .skip_while(|line| *line != "## Cut to atomos")
            .skip(1)
            .take_while(|line| !line.starts_with("## "))
            .collect::<Vec<_>>()
            .join("\n");
        let said = section
            .match_indices("**Checked:** ")
            .filter_map(|(at, marker)| section.get(at + marker.len()..at + marker.len() + 10))
            .last();
        assert_eq!(said, Some(row.checked), "{}: {}", row.unit, row.page);
        let checked = day(row.checked).unwrap_or_else(|| panic!("no day: {row:?}"));
        assert_eq!(day(row.until), Some(checked + 183), "{row:?}");
        assert!(
            checked + 183 >= today,
            "{}: its research of {} is due again since {}: read {}'s sources again",
            row.unit,
            row.checked,
            row.until,
            row.page
        );
    }
}

/// Verifies: STD-SEC-77 (the confinement half, roadmap M4.9). Requirement:
/// every unit that runs unconfined is one debt of the same reason, ended
/// by the same row on the same day -- no row of its own extended alone.
/// Technique: every row. Oracle: the roadmap's row M4.9, which builds the
/// profiles.
#[test]
fn every_unprofiled_unit_is_ended_by_the_profiles_of_one_row_on_one_day() {
    let roadmap = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/planning/roadmap.md"
    ))
    .expect("the roadmap is read");
    let row = roadmap
        .lines()
        .find(|line| line.starts_with(&format!("| {} |", super::PROFILES_ROW)))
        .expect("the profiles' row");
    assert!(row.contains("AppArmor"), "{row}");
    for debt in super::UNPROFILED
        .iter()
        .chain([&super::UNPROFILED_SERVICES])
    {
        assert_eq!(*debt, super::unprofiled(debt.unit));
    }
}

/// Verifies: REQ-SEC-2: the claims' patterns read as `sh` reads them. Technique:
/// partition of the patterns -- none, one and two `*`, matched and
/// not at each piece. Oracle: POSIX's pattern matching notation.
#[test]
fn a_pattern_matches_a_unit_by_each_of_its_pieces_in_order() {
    for (pattern, unit, expected) in [
        ("dbus.service", "dbus.service", true),
        ("dbus.service", "dbus.services", false),
        ("ssh.service", "lighttpd.service", false),
        ("getty@*.service", "getty@tty1.service", true),
        ("getty@*.service", "getty@.socket", false),
        (
            "atomos-*-*.service",
            "atomos-pool-create-data.service",
            true,
        ),
        ("atomos-*-*.service", "atomos-sensors.service", false),
        ("a*b*c", "abc", true),
        ("a*b*c", "ac", false),
        ("a*a", "a", false),
    ] {
        assert_eq!(
            pattern_matches(pattern, unit),
            expected,
            "{pattern} against {unit}"
        );
    }
}

proptest! {
    // Each case starts `sh`, the oracle: sixty-four cover the patterns'
    // shapes as the tier's count would, at a fraction of its processes.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-SEC-2: the claims' patterns read as the running machine reads
    /// them. Technique: a property over generated patterns and names;
    /// oracle: `sh`'s own `case`, which the machine's script uses.
    #[test]
    fn a_pattern_matches_a_unit_as_sh_s_case_does(
        pattern in "[ab@*]{0,6}",
        unit in "[ab@]{0,6}",
    ) {
        let by_sh = atomos_testkit::run::command("sh")
            .args(["-c", "case \"$1\" in $2) exit 0 ;; esac; exit 1", "sh", &unit, &pattern])
            .status()
            .expect("sh runs")
            .success();
        prop_assert_eq!(pattern_matches(&pattern, &unit), by_sh, "{} against {}", pattern, unit);
    }
}

#[test]
fn the_32_bit_program_is_an_i386_executable_that_only_exits() {
    // As `printf` reads the octal escapes.
    let mut bytes = Vec::new();
    let mut rest = A_32_BIT_PROGRAM;
    while let Some(escaped) = rest.strip_prefix('\\') {
        let (digits, after) = escaped.split_at(3);
        bytes.push(u8::from_str_radix(digits, 8).expect("an octal byte"));
        rest = after;
    }
    assert!(rest.is_empty(), "{rest}");
    assert_eq!(bytes.len(), 93);
    assert_eq!(&bytes[..4], b"\x7fELF");
    // 32-bit, little-endian, an executable for the i386.
    assert_eq!((bytes[4], bytes[5], bytes[16], bytes[18]), (1, 1, 2, 3));
    // mov eax, 1; xor ebx, ebx; int 0x80: exit(0).
    assert_eq!(&bytes[84..], &[0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80]);
}
