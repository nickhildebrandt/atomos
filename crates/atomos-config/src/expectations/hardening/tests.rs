// SPDX-License-Identifier: Apache-2.0

//! The hardening expectations' own tests: the debts with their rows and
//! days, the researched units, the unit patterns, the 32-bit program the
//! kernel is asked to refuse, the confinement read back and the scanner's
//! unit.

#![cfg(test)]

use proptest::prelude::*;

use super::{
    A_32_BIT_PROGRAM, Breaker, Check, GREETER_SESSION_UNIT, GREETER_UNIT, KernelSetting, Origin,
    Outcome, UNPROFILED, confined_daemons, confinement_of, enforced_among, enforced_on,
    pattern_matches, scan_service, setting_claimed, under_its_ceiling,
};
use crate::expectations::kernel_settings::{PtraceScope, kernel_settings};

/// Verifies: REQ-SEC-234. Technique: exhaustive. Oracle: specification.
#[test]
fn each_kernel_setting_is_written_as_systemd_sysctl_reads_it_and_claimed_under_its_own_name() {
    // Requirement (archreview-r5 R5-6; sysctl.d(5)): the one table is
    // written as kernel parameters systemd-sysctl reads, a `*` standing
    // for every interface, and each row is claimed under ids no other
    // row's claims take -- so that the claims of two rows never stand
    // for one another. Technique: exhaustive over the table of both
    // roles and both ptrace scopes. Oracle: sysctl.d(5)'s line form and
    // the row's own fields.
    let origin = Origin::defaulted("hardening");
    let mut ids = std::collections::BTreeSet::new();
    for (forwards, ptrace) in [
        (false, PtraceScope::Administrators),
        (true, PtraceScope::Administrators),
        (false, PtraceScope::Descendants),
        (true, PtraceScope::Descendants),
    ] {
        for setting in kernel_settings(forwards, ptrace) {
            let (key, value) = setting.parameter();
            let key = key.as_str();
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
            // The rows of one role and one scope, each claimed under ids
            // of its own: the others' are the same rows.
            if !forwards && ptrace == PtraceScope::Administrators {
                for claim in setting_claimed(setting, &origin) {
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
    for row in UNPROFILED.iter().chain([&super::UNPROFILED_SERVICES]) {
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
/// a year on. Technique: every row. Oracle: the module pages themselves
/// (CONTRIBUTING §12e). The day due passing is no test's verdict: the
/// upstream watch opens the page's date item before it (C-DOCS-7).
#[test]
fn every_packaged_row_cites_its_research_and_is_due_half_a_year_on() {
    for (pattern, _) in super::AS_SHIPPED {
        assert!(
            super::RESEARCHED.iter().any(|row| row.unit == *pattern),
            "{pattern} runs as shipped and cites no research"
        );
    }
    for row in super::RESEARCHED {
        // The module pages' directory named, so a change to one tests this
        // (atomos_ci::affected, roadmap M0.27).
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

/// Requirement: the login screen's units are each held under the ceiling
/// each says, and claimed nothing more: laid, they run only once the boot
/// to the login screen starts them (roadmap M22.366, M22.16). Technique:
/// equivalence partitioning -- the two units, each under its own.
/// Oracle: the one check of a unit's written ceiling ([`under_its_ceiling`]).
#[test]
fn the_login_screen_s_units_are_claimed_under_their_ceilings_alone() {
    let claims = confinement_of(
        vec![GREETER_SESSION_UNIT.to_owned(), GREETER_UNIT.to_owned()],
        &[],
    );
    let checks: Vec<(&str, &Check)> = claims
        .iter()
        .map(|claim| (claim.id.as_str(), &claim.check))
        .collect();
    assert_eq!(
        checks,
        [
            (
                "hardening:confined/atomos-greeter-session.service",
                &under_its_ceiling(GREETER_SESSION_UNIT)
            ),
            (
                "hardening:confined/atomos-greeter.service",
                &under_its_ceiling(GREETER_UNIT)
            ),
        ]
    );
}

/// Requirement: where the machine runs it, the scan service is measured
/// under the ceiling its unit says, and -- started by its socket,
/// never at boot -- claimed by its socket listening at its path as a
/// stream, never by running; where it does not, nothing of it is
/// claimed (decision 0224, roadmap M22.96). Technique: equivalence
/// partitioning, a machine that runs it and one that does not; the two
/// properties of its socket, each its own claim. Oracle: the one check of a
/// unit's written ceiling ([`under_its_ceiling`]), the `Listen=` systemd
/// shows of a socket unit (systemd 257: `<path> (Stream)`), and the one
/// check of a unit its manager says `active` -- a socket unit while it
/// listens or the unit it started runs.
#[test]
fn the_scan_service_is_measured_and_its_socket_claimed_listening_where_it_runs() {
    assert_eq!(scan_service(false), None);
    let claims = confinement_of(scan_service(true).into_iter().collect(), &[]);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} claimed"))
    };
    assert_eq!(
        claim("hardening:confined/atomos-scand.service").check,
        under_its_ceiling("atomos-scand.service")
    );
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == "hardening:running/atomos-scand.service"),
        "started by its socket, and not at boot"
    );
    let listening = claim("hardening:listening/atomos-scand.socket");
    assert_eq!(listening.check, Check::unit_active("atomos-scand.socket"));
    assert_eq!(
        listening.breaker,
        Breaker::Stopped(crate::expectations::Stopped::units(
            ["atomos-scand.socket"],
            Outcome::Otherwise
        ))
    );
    let at = claim("hardening:listening_at/atomos-scand.socket");
    assert_eq!(
        at.check,
        Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=Listen",
                "atomos-scand.socket"
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Listen=/run/atomos-scand/de.ts13.atomos.Scanner (Stream)".to_owned(),
        }
    );
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &at.breaker
    else {
        panic!("{:?}", at.breaker);
    };
    // A socket that listens elsewhere is another answer of systemd's.
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains(
            "[Socket]\nListenStream=\nListenStream=/run/atomos-scand/de.ts13.atomos.Scanner.elsewhere\n"
        ) && breaks.ends_with("systemctl daemon-reload"),
        "{breaks}"
    );
    assert!(mends.ends_with("systemctl daemon-reload"), "{mends}");
    // Neither claim of the socket is a shell's: its state read of its
    // manager (above), where it listens of `systemctl`.
    assert!(
        matches!(&at.check, Check::CommandOutputContains { argv, .. } if argv[0] == "systemctl"),
        "{}",
        at.id
    );
}

/// Requirement: the enforced units a machine runs are those of the daemons
/// atomos confines on it ([`enforced_on`] reads the parts of that list an
/// enforced unit comes from and not the whole, roadmap M4.9). Technique:
/// equivalence partitioning -- no pool, a pool, an encrypted pool whose
/// key the vault keeps, and a machine an administrator signs versions for
/// (the observer of overlaps in atomos-modules' tests, which build its
/// router). Oracle:
/// the enforced units among the whole list of confined daemons.
#[test]
fn the_enforced_units_are_those_among_the_confined_daemons() {
    let pooled = indoc::indoc! {"
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "};
    let kept = format!(
        "vault:\n  unlock: passphrase\n{}",
        pooled.replace("disks: 2\n", "disks: 2\n    encrypted: true\n")
    );
    for (source, count) in [("", 0), (pooled, 1), (kept.as_str(), 4)] {
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", source)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
        let enforced = enforced_on(&config);
        assert_eq!(
            enforced,
            enforced_among(&confined_daemons(&config)),
            "{source}"
        );
        assert_eq!(enforced.len(), count, "{source}");
    }
    // A machine an administrator signs versions for: the restart's wait
    // (M9.63).
    let mut signed = crate::recommended::alone("gw.atomos.yaml", "gw", "")
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    signed.published = Some(crate::schema::update::Published {
        project: "office".to_owned(),
        at: crate::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let enforced = enforced_on(&signed);
    assert_eq!(enforced, [crate::schema::update::RESTARTER]);
    assert_eq!(enforced, enforced_among(&confined_daemons(&signed)));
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

/// Verifies: REQ-ARG-17. Technique: partition -- each layer, asked alone
/// and under the walls of a program whose helpers confine themselves.
/// Oracle: specification (the words the claims write; atomos-testd's own
/// tests read the golden by its tree; the ends the seccomp question makes
/// of its child, `atomos-testd`'s `SECCOMP_QUESTIONS`, declared).
#[test]
fn each_confinement_a_claim_asks_is_started_as_held_for_the_daemon_s_tree() {
    use crate::expectations::reading::tests::{daemon_words, daemon_words_in, held_by_the_daemon};
    let mut starts = Vec::new();
    let layers = super::helpers::helper_layers();
    let confined = super::helpers::confined_helpers();
    for (expectation, layer) in layers
        .iter()
        .chain(&confined)
        .zip(["landlock", "seccomp"].into_iter().cycle())
    {
        let mut check = &expectation.check;
        let mut declared = Vec::new();
        while let Check::Provoking { provoked, claim } = check {
            declared.push(provoked.fields().map(str::to_owned));
            check = &**claim;
        }
        let ended: &[&str] = if layer == "seccomp" {
            &["mmap", "gettid"]
        } else {
            &[]
        };
        assert_eq!(
            declared,
            ended
                .iter()
                .map(|&call| ["seccomp", "kill_process", call].map(str::to_owned))
                .collect::<Vec<_>>(),
            "{}: the ends its question provokes, declared",
            expectation.id
        );
        let Check::CommandSucceeds { argv } = check else {
            panic!("{}: a command's check", expectation.id);
        };
        let read = if argv[0] == "sh" {
            daemon_words_in(&argv[2], &[])
        } else {
            vec![daemon_words(argv)]
        };
        assert_eq!(read, [["confinement", layer]], "{}", expectation.id);
        starts.extend(read);
    }
    held_by_the_daemon("confinement", &starts);
}
