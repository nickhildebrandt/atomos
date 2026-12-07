// SPDX-License-Identifier: Apache-2.0

//! The journal block (Q-136): what it accepts, what it refuses, and what a
//! machine built from it is asked.

use atomos_config::expectations::{Check, Expectation, Level, derive};
use atomos_config::{ConfigError, parse};

/// A machine with one pool, the first, called `data`: a virtual machine's,
/// which the build makes on its disk -- an installation's is the
/// installer's, and its claims say they are not built.
const WITH_A_POOL: &str = "name: gw\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 8GiB\nstorage:\n  pools:\n    \
                           - name: data\n      disks: 1\n      enforce_integrity: false\n      \
                           subvolumes:\n        - name: srv\n          mount: /srv\n";

fn claims(source: &str) -> Vec<Expectation> {
    derive(&parse("gw.yaml", source).unwrap_or_else(|error| panic!("{error}")))
}

fn claim<'a>(claims: &'a [Expectation], id: &str) -> &'a Expectation {
    claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| {
            panic!(
                "no {id} among {:?}",
                claims.iter().map(|c| &c.id).collect::<Vec<_>>()
            )
        })
}

/// What a claim on journald's configuration asks of the value in effect --
/// the last assigned, as systemd reads every file -- for `key`: the test it
/// is held to.
fn in_effect<'a>(claim: &'a Expectation, key: &str) -> &'a str {
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{} asks no script: {:?}", claim.id, claim.check);
    };
    let script = &argv[2];
    assert!(
        script.starts_with("value=$(systemd-analyze cat-config systemd/journald.conf")
            && script.contains(&format!("s/^{key}=//p' | tail -n 1")),
        "{script}"
    );
    script.rsplit_once(" && ").map_or("", |(_, held)| held)
}

fn needle(claim: &Expectation) -> &str {
    match &claim.check {
        Check::CommandOutputContains { needle, .. }
        | Check::CommandOutputExcludes { needle, .. } => needle,
        other => panic!("{} asks no command: {other:?}", claim.id),
    }
}

#[test]
fn every_machine_is_asked_that_nothing_keeps_a_log_beside_the_journal() {
    // The owner's rule, asked of the running machine whatever the
    // configuration: under /var/log nothing but the journal, and the login
    // records Q-145 is about.
    for source in ["name: gw\n", WITH_A_POOL] {
        let claims = claims(source);
        let walk = claim(&claims, "journal:no_log_files");
        assert_eq!(walk.level, Level::Three);
        let Check::NoLogFiles { root, excused } = &walk.check else {
            panic!("{walk:?}");
        };
        assert_eq!(root, "/var/log");
        assert_eq!(excused[0], "/var/log/journal");
        assert!(
            excused.iter().all(|path| path.starts_with("/var/log/")),
            "{excused:?}"
        );
        assert_eq!(
            in_effect(claim(&claims, "journal:not_forwarded"), "ForwardToSyslog"),
            "test \"$value\" != yes"
        );
        assert_eq!(
            in_effect(claim(&claims, "journal:in_memory_at_most"), "RuntimeMaxUse"),
            "test \"$value\" = '64M'"
        );
        assert_eq!(
            in_effect(claim(&claims, "journal:compressed"), "Compress"),
            "test \"$value\" = 'yes'"
        );
        let read = claim(&claims, "journal:read_whole");
        assert!(
            matches!(read.check, Check::CommandOutputExcludes { .. }),
            "{read:?}"
        );
        assert_eq!(needle(read), "journald.conf.d/");
    }
}

#[test]
fn a_machine_without_a_pool_keeps_its_journal_nowhere_but_in_memory() {
    let claims = claims("name: gw\n");
    let kept = claim(&claims, "journal:kept");
    assert!(
        matches!(kept.check, Check::CommandOutputExcludes { .. }),
        "{kept:?}"
    );
    assert_eq!(needle(kept), "System Journal (");
    for absent in ["journal:subvol", "journal:noexec", "journal:size"] {
        assert!(claims.iter().all(|claim| claim.id != absent), "{absent}");
    }
    // Ninety days, as nobody wrote otherwise, and said to be a default.
    let keep = claim(&claims, "journal:keep");
    assert_eq!(
        in_effect(keep, "MaxRetentionSec"),
        "test \"$value\" = '90d'"
    );
    assert_eq!(keep.origin.line, None);
}

#[test]
fn the_journal_is_readable_by_adm_wherever_it_is_kept() {
    // tmpfiles sets the ACL on the journal in memory and on the pool alike;
    // each machine is asked about the one it has (Q-305).
    for (config, path) in [
        ("name: gw\n", "/run/log/journal"),
        (WITH_A_POOL, "/var/log/journal"),
    ] {
        let claims = claims(config);
        let readable = claim(&claims, "journal:readable_by_adm");
        assert_eq!(
            readable.check,
            Check::FileAcl {
                path: path.to_owned(),
                entry: "group:adm:r-x".to_owned(),
            }
        );
        assert_eq!(
            claims
                .iter()
                .filter(|claim| claim.id == "journal:readable_by_adm")
                .count(),
            1
        );
    }
}

#[test]
fn a_machine_with_a_pool_keeps_it_there_in_its_own_subvolume() {
    let claims = claims(WITH_A_POOL);
    let kept = claim(&claims, "journal:kept");
    assert!(
        matches!(kept.check, Check::CommandOutputContains { .. }),
        "{kept:?}"
    );
    assert_eq!(needle(kept), "System Journal (/var/log/journal/");
    assert_eq!(kept.origin.field, "storage.pools.name");
    for (facet, option) in [
        ("journal:subvol", "subvol=/atomos-journal"),
        ("journal:noexec", "noexec"),
    ] {
        let Check::CommandSucceeds { argv } = &claim(&claims, facet).check else {
            panic!("{facet}");
        };
        assert!(
            argv[2].contains(&format!("grep -qx '{option}'")),
            "{argv:?}"
        );
        assert!(argv[2].contains("'/var/log/journal'"), "{argv:?}");
    }
}

#[test]
fn what_is_written_is_what_is_asked_and_where_it_was_written() {
    let source = format!("{WITH_A_POOL}journal:\n  keep: 30d\n  size: 1536MiB\n");
    let claims = claims(&source);
    let keep = claim(&claims, "journal:keep");
    assert_eq!(
        in_effect(keep, "MaxRetentionSec"),
        "test \"$value\" = '30d'"
    );
    assert_eq!(keep.origin.field, "journal.keep");
    assert_eq!(keep.origin.line, Some(16));
    let size = claim(&claims, "journal:size");
    assert_eq!(in_effect(size, "SystemMaxUse"), "test \"$value\" = '1536M'");
    assert_eq!(size.origin.line, Some(17));
}

#[test]
fn a_size_is_written_for_journald_in_the_largest_unit_it_is_whole_in() {
    use atomos_config::schema::journal::for_journald;
    assert_eq!(for_journald(64 << 20), "64M");
    assert_eq!(for_journald(2 << 30), "2G");
    assert_eq!(for_journald(1536 << 20), "1536M");
    assert_eq!(for_journald(3 << 40), "3T");
    assert_eq!(for_journald((64 << 20) + 1), "67108865");
}

/// What the reader says of a value that is not of its kind at all.
fn unreadable(body: &str) -> String {
    match parse("gw.yaml", body) {
        Err(ConfigError::Parse { message, .. }) => message,
        Err(other) => panic!("refused for something else: {other}"),
        Ok(_) => panic!("accepted:\n{body}"),
    }
}

fn refused(body: &str) -> String {
    match parse("gw.yaml", body) {
        Err(error @ (ConfigError::Invalid(_) | ConfigError::Contradiction(_))) => error.to_string(),
        Err(other) => panic!("refused for something else: {other}"),
        Ok(_) => panic!("accepted:\n{body}"),
    }
}

#[test]
fn a_keep_that_is_not_days_is_refused_saying_how_to_write_it() {
    for keep in ["90", "3m", "0d", "d", "-1d", "1.5d", "90 d"] {
        let said = unreadable(&format!("name: gw\njournal:\n  keep: \"{keep}\"\n"));
        assert!(said.contains("a duration"), "{keep}: {said}");
    }
    for keep in ["3651d", "36h", "1h", "90min"] {
        let said = refused(&format!("name: gw\njournal:\n  keep: \"{keep}\"\n"));
        assert!(said.contains("journal.keep"), "{keep}: {said}");
        assert!(said.contains("a week is 7d"), "{keep}: {said}");
    }
    for keep in ["1d", "90d", "3650d", "48h"] {
        parse("gw.yaml", &format!("name: gw\njournal:\n  keep: {keep}\n"))
            .unwrap_or_else(|error| panic!("{keep}: {error}"));
    }
}

#[test]
fn a_size_below_what_memory_holds_or_without_a_unit_is_refused() {
    for size in ["2G", "2GB", "2048"] {
        let said = unreadable(&format!("{WITH_A_POOL}journal:\n  size: \"{size}\"\n"));
        assert!(said.contains("a size"), "{size}: {said}");
    }
    for size in ["32MiB", "63MiB"] {
        let said = refused(&format!("{WITH_A_POOL}journal:\n  size: \"{size}\"\n"));
        assert!(said.contains("journal.size"), "{size}: {said}");
    }
    parse(
        "gw.yaml",
        &format!("{WITH_A_POOL}journal:\n  size: 64MiB\n"),
    )
    .expect("the floor");
}

#[test]
fn a_size_on_a_machine_without_a_pool_is_refused_and_a_keep_is_not() {
    let said = refused("name: gw\njournal:\n  size: 2GiB\n");
    assert!(said.contains("no pool"), "{said}");
    assert!(said.contains("64 MiB"), "{said}");
    // How long is a question for memory too: a machine up for a year keeps
    // no more of what it was told than anybody decided.
    parse("gw.yaml", "name: gw\njournal:\n  keep: 7d\n").expect("keep without a pool");
}

#[test]
fn nobody_mounts_anything_over_the_journal() {
    let over = WITH_A_POOL.replace("mount: /srv", "mount: /var/log/journal");
    let said = refused(&over);
    assert!(said.contains("/var/log/journal"), "{said}");
}

#[test]
fn an_unknown_field_in_the_block_is_refused() {
    let said = match parse("gw.yaml", "name: gw\njournal:\n  forward: syslog\n") {
        Err(error) => error.to_string(),
        Ok(_) => panic!("accepted an unknown field"),
    };
    assert!(said.contains("forward"), "{said}");
}

#[test]
fn the_retention_is_broken_to_a_day_or_to_two_where_a_day_is_kept() {
    use atomos_config::expectations::Breaker;
    // Broken to another value than the one in effect, or breaking it would
    // change nothing.
    for (written, broken) in [
        ("", "MaxRetentionSec=1d"),
        ("journal:\n  keep: 1d\n", "MaxRetentionSec=2d"),
    ] {
        let claims = claims(&format!("name: gw\n{written}"));
        let keep = claim(&claims, "journal:keep");
        let Breaker::Commands { breaks, .. } = &keep.breaker else {
            panic!("broken by commands: {:?}", keep.breaker);
        };
        assert!(breaks.contains(broken), "{broken} in {breaks}");
    }
}
