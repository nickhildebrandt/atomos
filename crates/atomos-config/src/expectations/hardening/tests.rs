// SPDX-License-Identifier: Apache-2.0

//! The hardening expectations' own tests: the debts with their rows and
//! days, the list of the unprofiled units in `ci/`, the researched units,
//! the unit patterns, the 32-bit program the kernel is asked to refuse,
//! the confinement read back and the scanner's unit.

#![cfg(test)]

use proptest::prelude::*;

use super::{
    A_32_BIT_PROGRAM, AUTHORITY_UNIT, Argv, Breaker, Check, GREETER_SESSION_UNIT, GREETER_UNIT,
    KernelSetting, Origin, Outcome, UNPROFILED, claimed_under_its_ceiling, confined_daemons,
    confinement_of, console, enforced_among, enforced_on, holder_of, pattern_matches, scan_service,
    setting_claimed,
};
use crate::expectations::Scripted;
use crate::expectations::kernel_settings::{PtraceScope, kernel_settings};

/// The one check that `unit` is held under the ceiling it says, as the
/// confined families' claims carry it.
fn ceiling(unit: &str) -> Check {
    claimed_under_its_ceiling(Scripted::HardeningConfined, unit, unit).1
}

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

/// Today, by the system's clock, as the days since 1970-01-01 [`day`]
/// counts: the date jiff's calendar says it is in UTC (decision 0107).
fn today() -> i64 {
    let date = jiff::tz::Offset::UTC
        .to_datetime(jiff::Timestamp::now())
        .date();
    i64::from((date - jiff::civil::date(1970, 1, 1)).get_days())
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
    let today = today();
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
        // A unit the owner admitted later cites his grant beside the same
        // debt.
        assert_eq!(
            super::Debt {
                granted: None,
                ..*debt
            },
            super::unprofiled(debt.unit)
        );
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

/// Verifies: M22.17, M22.366. Technique: equivalence partitioning -- the
/// two units, each under its own. Oracle: the one check of a unit's written
/// ceiling ([`claimed_under_its_ceiling`]) and of a unit running
/// ([`Check::unit_active`]). The login screen's units, where a machine
/// starts them, are each held under the ceiling each says, and claimed
/// running.
#[test]
fn the_login_screen_s_units_are_claimed_under_their_ceilings_and_running() {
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
                &ceiling(GREETER_SESSION_UNIT)
            ),
            (
                "hardening:running/atomos-greeter-session.service",
                &Check::unit_active(GREETER_SESSION_UNIT)
            ),
            (
                "hardening:confined/atomos-greeter.service",
                &ceiling(GREETER_UNIT)
            ),
            (
                "hardening:running/atomos-greeter.service",
                &Check::unit_active(GREETER_UNIT)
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
/// unit's written ceiling ([`claimed_under_its_ceiling`]), the `Listen=` systemd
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
        ceiling("atomos-scand.service")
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
            argv: Argv::new([
                "systemctl",
                "show",
                "--property=Listen",
                "atomos-scand.socket"
            ]),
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
/// equivalence partitioning -- a machine that never sleeps, one that may
/// and holds its way to sleep (decision 0400), no pool, a pool, an
/// encrypted pool whose key the vault keeps, and a machine an administrator
/// signs versions for, each beside the waiter that reaches the target of
/// the clock synchronised, which every machine runs (the observer of
/// overlaps in atomos-modules' tests, which build its router). Oracle:
/// the enforced units among the whole list of confined daemons and the
/// pools' units of their upkeep.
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
    // The waiter of the clock synchronised and the status agent every
    // machine runs are enforced (D-20261230-0038-3, decision 0302), and
    // atomos's own authority on each. A pool's five units of its upkeep
    // beside: the reserve and its four; where the vault is kept, its two
    // units and the barrier before its pools.
    for (source, count) in [
        ("sleep: never\n", 3),
        ("", 4),
        (pooled, 11),
        (kept.as_str(), 14),
    ] {
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", source)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
        let enforced = enforced_on(&config);
        assert_eq!(
            enforced,
            enforced_among(&[confined_daemons(&config), super::pool_upkeep(&config)].concat()),
            "{source}"
        );
        assert_eq!(enforced.len(), count, "{source}");
        assert_eq!(
            enforced.first().map(String::as_str),
            Some(crate::schema::time::SYNCHRONISED_WAITER_UNIT),
            "{source}"
        );
    }
    // A machine an administrator signs versions for, which never sleeps:
    // the restart's wait (M9.63), after the time service's waiter and the
    // status agent, which every machine runs.
    let mut signed = crate::recommended::alone("gw.atomos.yaml", "gw", "sleep: never\n")
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    signed.published = Some(crate::schema::update::Published {
        project: "office".to_owned(),
        at: crate::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let enforced = enforced_on(&signed);
    assert_eq!(
        enforced,
        [
            crate::schema::time::SYNCHRONISED_WAITER_UNIT,
            AUTHORITY_UNIT,
            crate::schema::telemetry::STATUS_UNIT,
            crate::schema::update::RESTARTER
        ]
    );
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

/// Verifies: REQ-PERM-293, its claims shown able to fail (Q-230).
/// Technique: partition -- each layer of a helper's confinement, asked
/// alone and under the walls of a program whose helpers confine
/// themselves. Oracle: the kernel's calls of each layer, landlock(7)'s
/// three and seccomp(2): each layer's breaker refuses calls of its own
/// layer alone and declares the first of them, so that the refusal it
/// declares is the one the helper meets whatever layer it lays before
/// (9aaeba15847 lays Landlock before the filter). Escape: ESC-92.
#[test]
fn each_layer_s_breaker_refuses_the_calls_of_its_own_layer_alone() {
    use crate::expectations::Breaker;
    let own = |layer: &str| -> &[&str] {
        if layer == "landlock" {
            &[
                "landlock_create_ruleset",
                "landlock_add_rule",
                "landlock_restrict_self",
            ]
        } else {
            &["seccomp"]
        }
    };
    let layers = super::helpers::helper_layers();
    let confined = super::helpers::confined_helpers();
    for (expectation, layer) in layers
        .iter()
        .chain(&confined)
        .zip(["landlock", "seccomp"].into_iter().cycle())
    {
        let Breaker::Refusing {
            breaks, provoked, ..
        } = &expectation.breaker
        else {
            panic!("{}: a breaker that declares its refusal", expectation.id);
        };
        let refused: Vec<&str> = breaks
            .split("SystemCallFilter=~")
            .skip(1)
            .flat_map(|after| {
                after
                    .split(['\n', '\''])
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
            })
            .collect();
        assert!(
            !refused.is_empty() && refused.iter().all(|call| own(layer).contains(call)),
            "{}: refuses {refused:?}, not calls of {layer} alone",
            expectation.id
        );
        assert_eq!(
            Some(provoked.object.as_str()),
            own(layer).first().copied(),
            "{}: declares another call than its layer's first",
            expectation.id
        );
    }
}

/// Verifies: M4.332. Technique: example. Oracle: specification.
#[test]
fn the_memory_overwrite_request_is_claimed_set_and_shown_able_to_fail_elsewhere() {
    let claim = super::memory_overwrite::memory_overwrite_requested();
    assert_eq!(claim.id, "hardening:memory_overwrite_requested");
    assert_eq!(claim.check, Check::MemoryOverwriteRequested);
    assert!(
        matches!(
            claim.breaker,
            Breaker::Unbreakable(super::super::Why::Elsewhere, why)
                if why.contains("the test daemon's tests")
        ),
        "{:?}",
        claim.breaker
    );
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

/// Verifies: M22.17 (each person's session an instance of one template,
/// its console's holder an instance of the holders' template).
/// Technique: partition (a console by its own name, a template's name, an
/// instance of it, an instance of another type, an instance of a unit
/// that is no template, a unit that is no console). Oracle: systemd.unit(5)'s
/// instance names and the list's rows.
#[test]
fn a_console_is_found_by_its_name_or_as_an_instance_of_its_template() {
    let unit = |name: &str| console(name).map(|console| console.unit);
    let template = "atomos-desktop-console@.service";
    assert_eq!(unit("emergency.service"), Some("emergency.service"));
    assert_eq!(unit(template), Some(template));
    assert_eq!(unit("atomos-desktop-console@ada.service"), Some(template));
    let held = format!("{}.service", holder_of("atomos-desktop@ada"));
    assert_eq!(unit(&held), Some(template));
    assert_eq!(unit("atomos-desktop-console@ada.socket"), None);
    assert_eq!(unit("emergency@ada.service"), None);
    assert_eq!(unit("sshd.service"), None);
}

/// Where [`UNPROFILED`]'s list lies: `ci/hardening-unprofiled.tsv`.
const UNPROFILED_LIST: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/hardening-unprofiled.tsv"
);

/// The list's header, above its rows.
const UNPROFILED_HEADER: &str = "\
# @generated by atomos-config's test
# expectations::hardening::tests::the_unprofiled_units_are_the_list_the_base_holds_them_by
# (`cargo xtask build golden --package atomos-config --test lib --only`
# and that test's name) from
# crates/atomos-config/src/expectations/hardening/mod.rs: never edited by hand.
# The units a server image runs whose processes no AppArmor profile confines
# yet, a row for one unit, for one unit of each name the machine's
# configuration gives the named hole it holds (`<pool>`, `<machine>`,
# `<person>`; never `*`) or for a template's instances (`@*`), each with
# its last day and the roadmap row whose profiles end it (decision 0279,
# section 5):
# `atomos_config::expectations::UNPROFILED`. Its rows are the owner's
# (D-20270101-0213), and they only go: what the list gains against the
# change's base is the lists' rule C-LISTS-2's (CONTRIBUTING, section 10),
# which never pairs a row of it as renamed (`UNRENAMED`) -- a unit added, or
# one exchanged for another, stands only by the owner's grant, which the
# register's row cites (`granted: Q-<n>`). A new unit without a profile of
# its own enters it only by a settled question that cites
# D-20261231-1857-3, with its SELinux carrier. The
# configuration's own services
# (`UNPROFILED_SERVICES`), one pattern over every service and no unit, stand
# outside it.
#
# Exceptions: each row admits the units it names, whose processes run outside
# an enforcing AppArmor profile, a breach of STD-SEC-38 until its debt ends.
# kind: exceptions
# columns:\tunit\twhy
";

/// A debt's columns as every list of debts writes them, a tab between two:
/// `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>`, and `granted: Q-<n>`
/// where it cites a grant (CONTRIBUTING §10). A copy of the debts' one
/// writer, `atomos_roadmap::debt::Debt::columns`, until that writer is on
/// this tree: 02-exceptiontable2, after tsvkinded1, writes this list
/// through it and takes this copy away (roadmap M0.764).
fn debt_columns(debt: &super::Debt) -> String {
    let granted = debt
        .granted
        .map_or_else(String::new, |grant| format!("\tgranted: {grant}"));
    format!("until: {}\trow: {}{granted}", debt.until, debt.row)
}

/// The list of `rows` as [`UNPROFILED_LIST`] holds them: the header, then
/// a row for each unit, in the register's order -- the unit, its debt's
/// columns, and why: its reason.
fn unprofiled_list(rows: &[super::Debt]) -> String {
    use std::fmt::Write as _;
    let mut list = UNPROFILED_HEADER.to_owned();
    for debt in rows {
        writeln!(
            list,
            "{}\t{}\t{}",
            debt.unit,
            debt_columns(debt),
            debt.reason
        )
        .expect("a String takes every write");
    }
    list
}

/// The units of `rows` that `list`, a list as [`unprofiled_list`] writes
/// one, has no row of, in the register's order: each a unit the register
/// gained against its list.
fn units_unlisted<'a>(rows: &'a [super::Debt], list: &str) -> Vec<&'a str> {
    let listed: std::collections::BTreeSet<&str> = list
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split('\t').next())
        .collect();
    rows.iter()
        .map(|debt| debt.unit)
        .filter(|unit| !listed.contains(unit))
        .collect()
}

/// How `made`, the list as [`unprofiled_list`] writes `rows`, differs from
/// `golden`, the list as it lies, where the register names a unit the list
/// has not: each such unit named, with the remedy -- a profile of the
/// unit's own -- before what differs. Any other difference is said as text
/// differs (none).
fn judged(
    rows: &[super::Debt],
    made: &str,
    golden: &[u8],
) -> Option<atomos_testkit::golden::Judged> {
    let golden = String::from_utf8_lossy(golden);
    let unlisted = units_unlisted(rows, &golden);
    (!unlisted.is_empty()).then(|| {
        atomos_testkit::golden::Judged::Differs(format!(
            "UNPROFILED names {} without a row of ci/hardening-unprofiled.tsv: a new unit \
             without a profile of its own enters the list only by a settled question that \
             cites D-20261231-1857-3, with its SELinux carrier (D-20270101-0213); a row the \
             list gains stands only by the owner's grant (granted: Q-<n>, C-LISTS-2)\n{}",
            unlisted.join(", "),
            atomos_testkit::golden::difference(
                std::path::Path::new(UNPROFILED_LIST),
                golden.as_bytes(),
                made.as_bytes()
            )
        ))
    })
}

/// Verifies: REQ-CI-788, STD-SEC-38. Technique: differential. Oracle:
/// approved. Golden copy (STD-UNI-05: one source, its copies generated):
/// the list in `ci/` is what [`UNPROFILED`] says, written again under
/// `ATOMOS_BLESS=1` (`cargo xtask build golden` of this test),
/// and a unit the register names that the list has not is named with its
/// remedy ([`judged`]); the lists' rules judge what the list gains against
/// the change's base.
#[test]
fn the_unprofiled_units_are_the_list_the_base_holds_them_by() {
    let list = unprofiled_list(UNPROFILED);
    atomos_testkit::golden::held_by(UNPROFILED_LIST, &list, |golden| {
        judged(UNPROFILED, &list, golden)
    });
}

/// Verifies: REQ-CI-788. Technique: partition. Oracle: specification.
/// A row of the list is its unit, its debt's columns in their order (CONTRIBUTING
/// §10) -- the grant last, where the row cites one -- and its reason; a unit
/// the register gains against the list is named with its remedy -- a
/// settled question citing D-20261231-1857-3 -- beside what differs, and
/// a list that differs
/// in anything else is said as text differs. Partitions: a row without a
/// grant and one with; a list that holds every unit, one that lacks one,
/// and one that holds every unit and differs.
#[test]
fn a_row_of_the_list_is_its_unit_its_debt_and_why_and_a_unit_unlisted_is_named() {
    let held = super::unprofiled("a.service");
    let granted = super::Debt {
        granted: Some("Q-1"),
        ..super::unprofiled("b.service")
    };
    let both = [held, granted];
    let list = unprofiled_list(&both);
    let rows: Vec<&str> = list.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        rows,
        [
            format!("a.service\tuntil: 2027-03-22\trow: M4.9\t{}", held.reason),
            format!(
                "b.service\tuntil: 2027-03-22\trow: M4.9\tgranted: Q-1\t{}",
                granted.reason
            ),
        ]
    );
    assert!(list.starts_with(UNPROFILED_HEADER), "{list}");
    assert_eq!(units_unlisted(&both, &list), Vec::<&str>::new());
    let older = unprofiled_list(&[held]);
    assert_eq!(units_unlisted(&both, &older), ["b.service"]);
    let Some(atomos_testkit::golden::Judged::Differs(said)) =
        judged(&both, &list, older.as_bytes())
    else {
        panic!("a unit the list has not is judged as differing");
    };
    assert!(
        said.starts_with(
            "UNPROFILED names b.service without a row of ci/hardening-unprofiled.tsv: a new unit \
             without a profile of its own enters the list only by a settled question that \
             cites D-20261231-1857-3, with its SELinux carrier (D-20270101-0213);"
        ) && said.contains("granted: Q-<n>")
            && said.contains("+b.service\tuntil: 2027-03-22\trow: M4.9\tgranted: Q-1\t"),
        "{said}"
    );
    let reworded = list.replace("# kind: exceptions", "# kind: exceptions, reworded");
    assert_eq!(judged(&both, &list, reworded.as_bytes()), None);
}

/// The configuration of a machine with one pool, `data`.
const POOLED: &str = "\
pools:
  - name: data
    disks: 2
    datasets:
      - name: srv
        path: /srv
";

/// Whether `unit`, a row of [`UNPROFILED`], names one unit, one unit for
/// each name the machine's configuration gives the one named hole it holds
/// (`super::HOLES`), a template's instances (`@*`, which holds none), or
/// one instance of a template named whole (`systemd-journald@atomos-record`,
/// which holds none either): a `.service` whose name and instance are
/// otherwise letters, digits, `-`, `_` and `.` alone -- never a `case`
/// pattern of its own, under which a new unit would enter without a row.
fn names_one_unit_per_name_or_one_template(unit: &str) -> bool {
    let Some(name) = unit.strip_suffix(".service") else {
        return false;
    };
    let (name, template) = name
        .strip_suffix("@*")
        .map_or((name, false), |name| (name, true));
    let holes: usize = super::HOLES
        .iter()
        .map(|hole| name.matches(hole).count())
        .sum();
    let bare = super::HOLES
        .iter()
        .fold(name.to_owned(), |left, hole| left.replace(hole, ""));
    let named = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    holes <= usize::from(!template)
        && match bare.split_once('@') {
            // One instance of a template, named whole, holding no hole.
            Some((name, instance)) => !template && holes == 0 && named(name) && named(instance),
            None => named(&bare),
        }
}

/// Verifies: REQ-CI-788, STD-SEC-38. Technique: every row, and error
/// guessing for the breakers -- a prefix row put back, as eleven stood
/// until roadmap M0.779, a pattern of another form, a hole in a template's
/// row, two holes in one row, a hole no configuration fills, and a row of
/// a hole alone. Oracle: specification (the coordinator's ruling of
/// 2026-12-31 on M0.779: a row names one unit, one unit per configured
/// name, or one template).
#[test]
fn every_unprofiled_row_names_one_unit_one_per_configured_name_or_one_template() {
    for debt in UNPROFILED {
        assert!(
            names_one_unit_per_name_or_one_template(debt.unit),
            "{}: a row of UNPROFILED names one unit, one unit per configured name, or a \
             template's instances",
            debt.unit
        );
    }
    for (unit, names) in [
        ("dbus.service", true),
        ("atomos-pool-create-<pool>.service", true),
        ("atomos-backup-pull-<machine>.service", true),
        ("atomos-session-places-<person>.service", true),
        ("atomos-kea@*.service", true),
        ("systemd-journald@atomos-record.service", true),
        ("systemd-journald@.service", false),
        ("systemd-journald@a@b.service", false),
        ("atomos-kea@<pool>.service", false),
        ("atomos-pool-*.service", false),
        ("atomos-setup*.service", false),
        ("atomos-pool-?.service", false),
        ("atomos-kea-<pool>@*.service", false),
        ("atomos-<pool>-<pool>.service", false),
        ("atomos-<name>.service", false),
        ("<pool>.service", false),
        ("atomos-pool-create-<pool>.socket", false),
    ] {
        assert_eq!(
            names_one_unit_per_name_or_one_template(unit),
            names,
            "{unit}"
        );
    }
}

/// Verifies: STD-SEC-38. Technique: partition -- a machine without a
/// pool, and one with the pool `data`. Oracle: specification (the
/// coordinator's ruling of 2026-12-31 on M0.779: a named hole is filled
/// from the machine's configuration, never `*`, never a golden case's own
/// pool name).
///
/// No unit a machine lets run unprofiled holds a hole; a pool's import is
/// one unit for each pool the machine has, and none of a pool it has not.
#[test]
fn a_named_hole_is_filled_with_each_name_the_machine_gives_it() {
    for source in ["", POOLED] {
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", source)
            .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
        let debt: Vec<String> = super::unprofiled_on(&config)
            .into_iter()
            .map(|(unit, _)| unit)
            .collect();
        for unit in &debt {
            assert!(
                super::HOLES.iter().all(|hole| !unit.contains(hole)),
                "{unit} holds a hole the machine did not fill"
            );
        }
        let imported: Vec<&str> = debt
            .iter()
            .map(String::as_str)
            .filter(|unit| unit.starts_with("atomos-pool-import-"))
            .collect();
        let pools: Vec<String> = config
            .pools
            .iter()
            .map(|pool| format!("atomos-pool-import-{}.service", pool.name.value))
            .collect();
        assert_eq!(imported, pools, "{source}");
        assert_eq!(
            pools.contains(&"atomos-pool-import-data.service".to_owned()),
            source == POOLED,
            "{source}"
        );
        assert!(
            debt.iter()
                .all(|unit| !pattern_matches(unit, "atomos-pool-import-elsewhere.service")),
            "{source}"
        );
    }
}

/// Verifies: STD-SEC-38. Technique: every unit this crate names by a
/// configured name, and every template of the updates' it names. Oracle:
/// the crate's own namers of those units (`crate::schema`'s), given the
/// hole for the name, and each template's instances.
#[test]
fn each_unit_named_by_a_configured_name_is_a_row_with_its_hole() {
    use crate::schema::{backup, desktop, storage, update};
    let [pool, machine, person] = super::HOLES;
    let named = [
        storage::create_unit(pool),
        storage::import_unit(pool),
        storage::key_unit(pool),
        storage::lost_unit(pool),
        backup::mark_unit(pool),
        backup::snapshot_unit(pool),
        backup::pull_unit(machine),
        backup::fetch_unit(pool),
        backup::check_unit(pool),
        backup::release_unit(pool),
        backup::order_fetch_unit(pool),
        backup::order_check_unit(pool),
        backup::order_restart_unit(pool),
        backup::restore_unit(pool),
        desktop::places_unit(person),
    ];
    let templates = update::SLOTS
        .map(update::writer)
        .into_iter()
        .chain([update::RECEIVER.to_owned(), update::REPORTER.to_owned()])
        .map(|template| template.replace("@.service", "@*.service"));
    for unit in named.into_iter().chain(templates) {
        assert!(
            UNPROFILED.iter().any(|row| row.unit == unit),
            "{unit} is no row of UNPROFILED"
        );
    }
}

/// Verifies: REQ-CI-788, STD-SEC-38. Technique: error guessing -- a new
/// unit under a former prefix row, as 04-poolhealth's pool unit came under
/// `atomos-pool-*` (roadmap M0.779). Oracle: specification (the
/// coordinator's ruling of 2026-12-31: a new unit is a new row, which the
/// lists' rule C-LISTS-2 refuses without the owner's grant).
///
/// `atomos-pool-newthing-data.service` and `atomos-pool-health@x.service`
/// are debt of no row on a machine with the pool `data`, so that the
/// running machine names each; and the first's row,
/// `atomos-pool-newthing-<pool>.service`, a row of the right form, is a
/// unit the register gained against the list, named with its remedy.
#[test]
fn a_new_unit_under_a_former_prefix_is_a_new_row() {
    let config = crate::recommended::alone("gw.atomos.yaml", "gw", POOLED)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    // A unit of a new kind under the former `atomos-pool-*`: a pool's, and
    // a template's instance (04-poolhealth's, the case the prefix let in).
    for unit in [
        "atomos-pool-newthing-data.service",
        "atomos-pool-health@x.service",
    ] {
        assert!(
            super::unprofiled_on(&config)
                .iter()
                .all(|(pattern, _)| !pattern_matches(pattern, unit)),
            "{unit} is let run unprofiled by no row of its own"
        );
    }
    let added = super::unprofiled("atomos-pool-newthing-<pool>.service");
    assert!(names_one_unit_per_name_or_one_template(added.unit));
    let grown: Vec<super::Debt> = UNPROFILED.iter().copied().chain([added]).collect();
    let list = unprofiled_list(UNPROFILED);
    assert_eq!(units_unlisted(&grown, &list), [added.unit]);
    let Some(atomos_testkit::golden::Judged::Differs(said)) =
        judged(&grown, &unprofiled_list(&grown), list.as_bytes())
    else {
        panic!("a new unit under a former prefix is judged as differing");
    };
    assert!(
        said.starts_with(
            "UNPROFILED names atomos-pool-newthing-<pool>.service without a row of \
             ci/hardening-unprofiled.tsv"
        ),
        "{said}"
    );
}
