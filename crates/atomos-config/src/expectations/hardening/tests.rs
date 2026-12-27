// SPDX-License-Identifier: Apache-2.0

//! The hardening expectations' own tests: the debts with their rows and
//! days, the researched units, the unit patterns, the 32-bit program the
//! kernel is asked to refuse, the confinement read back and the scanner's
//! unit.

#![cfg(test)]

use proptest::prelude::*;

use super::{
    A_32_BIT_PROGRAM, Breaker, Check, GREETER_EXPOSURE, GREETER_SESSION_EXPOSURE,
    GREETER_SESSION_UNIT, GREETER_UNIT, KernelSetting, Origin, PRINT_EXPOSURE, SCAN_EXPOSURE,
    UNHELD, claimed, confinement_of, pattern_matches, print_service, scan_service,
};
use crate::expectations::kernel_settings::kernel_settings;

/// Verifies: REQ-SEC-234. Technique: exhaustive. Oracle: specification.
#[test]
fn each_kernel_setting_is_written_as_systemd_sysctl_reads_it_and_claimed_under_its_own_name() {
    // Requirement (archreview-r5 R5-6; sysctl.d(5)): the one table is
    // written as lines `key = value` systemd-sysctl reads, a `*` standing
    // for every interface, and each row is claimed under ids no other
    // row's claims take -- so that the claims of two rows never stand
    // for one another. Technique: exhaustive over the table of both
    // roles. Oracle: sysctl.d(5)'s line form and the row's own fields.
    let origin = Origin::defaulted("hardening");
    let mut ids = std::collections::BTreeSet::new();
    for forwards in [false, true] {
        for setting in kernel_settings(forwards) {
            let line = setting.written();
            let (key, value) = line.split_once(" = ").expect("a key and its value");
            match setting {
                KernelSetting::Held {
                    key: held,
                    value: holds,
                    ..
                } => {
                    assert_eq!((key, value), (held, holds));
                    assert!(!key.contains('*'), "{key} names one setting");
                }
                KernelSetting::OffEverywhere { switch, .. } => {
                    assert!(!switch.contains('.'), "{switch} is one part of a name");
                    assert_eq!((key, value), (&*format!("net.ipv4.conf.*.{switch}"), "0"));
                }
            }
            assert!(
                key.split('.').all(|part| !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'*')),
                "{key} is a sysctl name"
            );
            // The rows of one role, each claimed under ids of its own:
            // the other role's are the same rows.
            if !forwards {
                for claim in claimed(setting, &origin) {
                    assert!(ids.insert(claim.id.clone()), "{} twice", claim.id);
                }
            }
        }
    }
}

/// The day `date`, `YYYY-MM-DD`, counted from 1970-01-01 as jiff's
/// calendar counts it (decision 0107); none for what is no date.
fn day(date: &str) -> Option<i64> {
    let mut parts = date.splitn(3, '-');
    let (year, month, day) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if date.len() != 10 {
        return None;
    }
    let date = jiff::civil::Date::new(year, month, day).ok()?;
    // A span of days alone, which jiff counts without rounding.
    Some(i64::from((date - jiff::civil::date(1970, 1, 1)).get_days()))
}

/// Verifies: REQ-SEC-1. Technique: boundary, partition. Oracle: the
/// days GNU `date -u` counts to each date. The epoch and the day before
/// it, the leap days the rules of 4, 100 and 400 make or refuse, the
/// turn of a year, a day its month lacks, and what is no date.
#[test]
fn a_day_is_counted_as_the_calendar_counts_it() {
    assert_eq!(day("1970-01-01"), Some(0));
    assert_eq!(day("1969-12-31"), Some(-1));
    assert_eq!(day("2000-02-29"), Some(11_016));
    assert_eq!(day("2000-03-01"), Some(11_017));
    assert_eq!(day("2024-02-29"), Some(19_782));
    assert_eq!(day("2026-12-31").map(|last| last + 1), day("2027-01-01"));
    assert_eq!(day("1900-02-29"), None);
    assert_eq!(day("2100-02-29"), None);
    assert_eq!(day("2026-02-31"), None);
    assert_eq!(day("2026-13-01"), None);
    assert_eq!(day("2026-1-1"), None);
    assert_eq!(day("soon"), None);
}

/// Verifies: REQ-SEC-1. Technique: exhaustive. Oracle: specification (the roadmap
/// itself, and the calendar).
///
/// Decision 0279 section 5, proposed; CONTRIBUTING section 7's temporary exceptions. A
/// debt row says why, what settles it, the row whose work ends it, and its
/// last day -- no more than 92 days ahead, and not passed.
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

/// Verifies: STD-SEC-34. Technique: exhaustive. Oracle: specification (the module
/// pages themselves, CONTRIBUTING section 12e, and the calendar).
///
/// Every packaged daemon's row cites its research by the page's own
/// **Checked:** date, and is due again half a year on, a day that has not
/// passed.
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

/// Verifies: STD-SEC-77. Technique: exhaustive. Oracle: invariant (every debt row the
/// one `unprofiled` makes, and the roadmap's row M4.9, which builds the profiles).
///
/// The confinement half, roadmap M4.9: every unit that runs unconfined is
/// one debt of the same reason, ended by the same row on the same day -- no
/// row of its own extended alone.
#[test]
fn every_unprofiled_unit_is_ended_by_the_profiles_of_one_row_on_one_day() {
    let roadmap = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/planning/roadmap.md"
    ))
    .expect("the roadmap is read");
    let row = roadmap
        .lines()
        .find(|line| line.starts_with(&format!("| {} |", super::apparmor::PROFILES_ROW)))
        .expect("the profiles' row");
    assert!(row.contains("AppArmor"), "{row}");
    for debt in super::UNPROFILED
        .iter()
        .chain([&super::UNPROFILED_SERVICES])
    {
        assert_eq!(*debt, super::apparmor::unprofiled(debt.unit));
    }
}

/// Verifies: REQ-SEC-2. Technique: partition. Oracle: specification (POSIX's pattern
/// matching notation).
///
/// The claims' patterns read as `sh` reads them: patterns of none, one and
/// two `*`, matched and not at each piece.
#[test]
fn a_pattern_matches_a_unit_by_each_of_its_pieces_in_order() {
    for (pattern, unit, expected) in [
        ("dbus.service", "dbus.service", true),
        ("dbus.service", "dbus.services", false),
        ("ssh.service", "lighttpd.service", false),
        ("user@*.service", "user@1000.service", true),
        ("user@*.service", "user@.socket", false),
        (
            "atomos-*-*.service",
            "atomos-pool-create-data.service",
            true,
        ),
        ("atomos-*-*.service", "atomos-keyring.service", false),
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
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Each case starts `sh`: sixty-four cover the patterns' shapes as the tier's count \
         would, at a fraction of its processes."
    ))]

    /// Verifies: REQ-SEC-2. Technique: property, differential. Oracle: reference
    /// (`sh`'s own `case`, which the machine's script uses).
    ///
    /// The claims' patterns read as the running machine reads them, over
    /// generated patterns and names.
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

/// Requirement: the login screen's units are each held under their
/// ceiling, and claimed nothing more: laid, they run only once the boot
/// to the login screen starts them (roadmap M22.366, M22.16). Technique:
/// equivalence partitioning -- the two units, each its own ceiling.
/// Oracle: `systemd-analyze security --threshold`'s exit, as the scan
/// service's claim asks it.
#[test]
fn the_login_screen_s_units_are_claimed_under_their_ceilings_alone() {
    let claims = confinement_of(
        vec![
            (GREETER_SESSION_UNIT.to_owned(), GREETER_SESSION_EXPOSURE),
            (GREETER_UNIT.to_owned(), GREETER_EXPOSURE),
        ],
        &[],
    );
    let checks: Vec<(&str, &Check)> = claims
        .iter()
        .map(|claim| (claim.id.as_str(), &claim.check))
        .collect();
    let under = |ceiling: u32, unit: &str| Check::CommandSucceeds {
        argv: [
            "systemd-analyze".to_owned(),
            "security".to_owned(),
            format!("--threshold={ceiling}"),
            unit.to_owned(),
        ]
        .to_vec(),
    };
    assert_eq!(
        checks,
        [
            (
                "hardening:confined/atomos-greeter-session.service",
                &under(GREETER_SESSION_EXPOSURE, GREETER_SESSION_UNIT)
            ),
            (
                "hardening:confined/atomos-greeter.service",
                &under(GREETER_EXPOSURE, GREETER_UNIT)
            ),
        ]
    );
}

/// Requirement: where the machine runs it, each service its socket
/// starts -- the scan service and the print service -- is measured under
/// its ceiling, the scan service's within SC-18's 2.0, and, started by
/// its socket, never at boot, claimed by its socket listening at its
/// path as a stream, never by running; where it does not, nothing of it
/// is claimed (decisions 0224 and 0249, roadmap M22.96 and M12.72).
/// Technique: equivalence partitioning, a machine that runs it and one
/// that does not, for each service; the two properties of its socket,
/// each its own claim. Oracle: systemd-analyze(1)'s `security
/// --threshold=` in tenths, and the `Listen=` and `ActiveState=`
/// systemd shows of a socket unit (systemd 257: `<path> (Stream)`, and
/// `active` while it listens or the unit it started runs).
#[test]
fn each_socket_started_service_is_measured_and_its_socket_claimed_listening_where_it_runs() {
    for (of, name, ceiling, path) in [
        (
            scan_service as fn(bool) -> Option<(String, u32)>,
            "atomos-scand",
            SCAN_EXPOSURE,
            "/run/atomos-scand/de.ts13.atomos.Scanner",
        ),
        (
            print_service,
            "atomos-printd",
            PRINT_EXPOSURE,
            "/run/atomos-printd/ipp",
        ),
    ] {
        socket_started_service_claimed(of, name, ceiling, path);
    }
}

/// The claims of the service `name` that `of` says, at its ceiling
/// `ceiling`, its socket listening at `path`: as
/// [`each_socket_started_service_is_measured_and_its_socket_claimed_listening_where_it_runs`]
/// asks.
fn socket_started_service_claimed(
    of: fn(bool) -> Option<(String, u32)>,
    name: &str,
    ceiling: u32,
    path: &str,
) {
    assert_eq!(of(false), None);
    let claims = confinement_of(of(true).into_iter().collect(), &[]);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} claimed"))
    };
    assert_eq!(
        claim(&format!("hardening:confined/{name}.service")).check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!("--threshold={ceiling}"),
                &format!("{name}.service"),
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == format!("hardening:running/{name}.service")),
        "started by its socket, and not at boot"
    );
    let socket = format!("{name}.socket");
    let listening = claim(&format!("hardening:listening/{socket}"));
    assert_eq!(listening.check, Check::unit_active(&socket));
    assert_eq!(
        listening.breaker,
        Breaker::Stopped(crate::expectations::Stopped::units([socket.as_str()]))
    );
    let at = claim(&format!("hardening:listening_at/{socket}"));
    assert_eq!(
        at.check,
        Check::CommandOutputContains {
            argv: ["systemctl", "show", "--property=Listen", &socket]
                .map(str::to_owned)
                .to_vec(),
            needle: format!("Listen={path} (Stream)"),
        }
    );
    let Breaker::Commands { breaks, mends } = &at.breaker else {
        panic!("{:?}", at.breaker);
    };
    assert!(
        breaks.contains(&format!(
            "[Socket]\nListenStream=\nListenStream={path}.elsewhere\n"
        )) && breaks.ends_with("systemctl daemon-reload"),
        "{breaks}"
    );
    assert!(mends.ends_with("systemctl daemon-reload"), "{mends}");
    // Neither claim of the socket is a shell's.
    for claim in [listening, at] {
        assert!(
            matches!(&claim.check, Check::CommandOutputContains { argv, .. } if argv[0] == "systemctl"),
            "{}",
            claim.id
        );
    }
}

/// Requirement: each part of the desktop shell, a unit of its own named for
/// the program and the part, is held by a debt row of [`UNHELD`] under
/// whatever name the program has (roadmap M22.262: the repository's move
/// renames it, and its units with it), and the row holds no unit of
/// another program. Technique: every part's unit, made from the program's
/// name as the image's unit builder makes it, and units beside them.
/// Oracle: the parts' list (`atomos_programs::SHELL_PARTS`) and `sh`'s
/// `case` patterns, `*` any text.
#[test]
fn every_part_of_the_desktop_shell_is_held_by_its_debt_row() {
    let shell = atomos_programs::SHELL.name;
    for part in atomos_programs::SHELL_PARTS {
        let unit = format!("{shell}-{part}.service");
        assert!(
            UNHELD.iter().any(|row| pattern_matches(row.unit, &unit)),
            "{unit} is held by no debt row"
        );
    }
    let row = UNHELD
        .iter()
        .find(|row| row.unit == atomos_programs::SHELL_UNITS)
        .unwrap_or_else(|| panic!("no debt row of the desktop shell's parts"));
    for other in ["atomos-session-manager.service", "atomos-desktop.service"] {
        assert!(!pattern_matches(row.unit, other), "{other}");
    }
}

/// Requirement: each unit of the sound stack cites its research by the row
/// that names its template (decision 0220; the review of 01-sessionunits,
/// round 2, beside its finding 4): the rows are patterns written by hand,
/// so a rename of a session service that left its row behind would leave
/// its person's instance with none. Technique: every sound service, at the
/// smallest and the largest user ID. Oracle: the media module's names,
/// `crate::media::SOUND_UNITS`, and `media.md`, the page each row cites.
#[test]
fn every_unit_of_the_sound_stack_cites_its_research_by_its_template_s_row() {
    for service in crate::media::SOUND_UNITS {
        for uid in [0, u32::MAX] {
            let unit = service.instance(uid);
            let row =
                super::researched(&unit).unwrap_or_else(|| panic!("{unit} cites no research"));
            assert_eq!(
                (row.unit, row.page),
                (
                    format!("{}@*.service", service.word().trim_end_matches(".service")).as_str(),
                    "docs/modules/media.md"
                ),
                "{unit}"
            );
        }
    }
}
