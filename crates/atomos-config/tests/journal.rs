// SPDX-License-Identifier: Apache-2.0

//! The journal block (Q-136): what it accepts, what it refuses, and what a
//! machine built from it is asked.

mod common;

use atomos_config::error::Error;
use atomos_config::expectations::{Check, Expectation, Level};
use atomos_config::read;

use common::claims::claim;

/// What a machine built from `source` is asked: each claim on its pool as
/// it is, which says it is not built while nothing creates the pool (Q-370,
/// M19.5).
fn claims(source: &str) -> Vec<Expectation> {
    common::claims::claims(source)
        .into_iter()
        .map(|mut claim| {
            if let Check::Unbuilt { why, claim: asked } = claim.check {
                assert!(why.contains("(M19.5)"), "{}: {why}", claim.id);
                claim.check = *asked;
            }
            claim
        })
        .collect()
}

/// A machine with one pool, the first, called `data`: a virtual machine's.
const WITH_A_POOL: &str = "name: gw\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 8GiB\nstorage:\n  pools:\n    \
                           - name: data\n      disks: 1\n      mirrored: false\n      \
                           subvolumes:\n        - name: srv\n          path: /srv\n";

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
    for absent in ["journal:dataset", "journal:noexec", "journal:size"] {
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
fn a_machine_with_a_pool_keeps_it_there_in_its_own_dataset() {
    let claims = claims(WITH_A_POOL);
    let kept = claim(&claims, "journal:kept");
    assert!(
        matches!(kept.check, Check::CommandOutputContains { .. }),
        "{kept:?}"
    );
    assert_eq!(needle(kept), "System Journal (/var/log/journal/");
    assert_eq!(kept.origin.field, "storage.pools.name");
    // The pool's dataset, whole, and nothing on it that runs.
    let Check::CommandSucceeds { argv } = &claim(&claims, "journal:dataset").check else {
        panic!("journal:dataset");
    };
    assert_eq!(
        argv[2],
        "test \"$(findmnt -n -o SOURCE '/var/log/journal'; echo .)\" = 'data/atomos-journal\n.'"
    );
    let Check::CommandSucceeds { argv } = &claim(&claims, "journal:noexec").check else {
        panic!("journal:noexec");
    };
    assert!(argv[2].contains("grep -qx noexec"), "{argv:?}");
    assert!(argv[2].contains("'/var/log/journal'"), "{argv:?}");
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
    match read("gw.yaml", body) {
        Err(Error::Parse { message, .. }) => message,
        Err(other) => panic!("refused for something else: {other}"),
        Ok(_) => panic!("accepted:\n{body}"),
    }
}

fn why_refused(body: &str) -> String {
    match read("gw.yaml", body) {
        Err(error @ (Error::Invalid(_) | Error::Contradiction(_))) => error.to_string(),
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
        let said = why_refused(&format!("name: gw\njournal:\n  keep: \"{keep}\"\n"));
        assert!(said.contains("journal.keep"), "{keep}: {said}");
        assert!(said.contains("a week is 7d"), "{keep}: {said}");
    }
    for keep in ["1d", "90d", "3650d", "48h"] {
        read("gw.yaml", &format!("name: gw\njournal:\n  keep: {keep}\n"))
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
        let said = why_refused(&format!("{WITH_A_POOL}journal:\n  size: \"{size}\"\n"));
        assert!(said.contains("journal.size"), "{size}: {said}");
    }
    read(
        "gw.yaml",
        &format!("{WITH_A_POOL}journal:\n  size: 64MiB\n"),
    )
    .expect("the floor");
}

#[test]
fn a_size_on_a_machine_without_a_pool_is_refused_and_a_keep_is_not() {
    let said = why_refused("name: gw\njournal:\n  size: 2GiB\n");
    assert!(said.contains("no pool"), "{said}");
    assert!(said.contains("64 MiB"), "{said}");
    // How long is a question for memory too: a machine up for a year keeps
    // no more of what it was told than anybody decided.
    read("gw.yaml", "name: gw\njournal:\n  keep: 7d\n").expect("keep without a pool");
}

#[test]
fn nobody_mounts_anything_over_the_journal() {
    let over = WITH_A_POOL.replace("path: /srv", "path: /var/log/journal");
    let said = why_refused(&over);
    assert!(said.contains("/var/log/journal"), "{said}");
}

#[test]
fn an_unknown_field_in_the_block_is_refused() {
    let said = match read("gw.yaml", "name: gw\njournal:\n  forward: syslog\n") {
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

#[test]
fn what_journald_writes_now_is_claimed_found_in_the_kept_journal() {
    // Q-287: a line of this boot's, said and synced, read back from the
    // journal on the pool -- not from the one in memory journald falls back
    // to when the pool has no room. Broken by telling journald to write to
    // memory, mended by moving it back.
    use atomos_config::expectations::Breaker;
    let pooled = claims(WITH_A_POOL);
    let kept = claim(&pooled, "journal:boot_kept");
    assert_eq!(kept.level, Level::Three);
    let Breaker::Commands { breaks, mends } = &kept.breaker else {
        panic!("{:?}", kept.breaker);
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        ("journalctl --relinquish-var", "journalctl --flush")
    );
    let Check::CommandSucceeds { argv } = &kept.check else {
        panic!("{:?}", kept.check);
    };
    let holds = |kept_on_the_pool: bool| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-boot-kept-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let at = temporary.path();
        for (tool, script) in [
            ("systemd-cat", "cat >> \"$SAID\""),
            (
                "journalctl",
                "case \"$*\" in --sync) ;; \
                 '--directory=/var/log/journal --boot --quiet --output=cat \
                 --identifier=atomos-claim') [ -n \"$KEPT\" ] && cat \"$SAID\" ;; \
                 *) exit 2 ;; esac",
            ),
        ] {
            let path = at.join(tool);
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("written");
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .expect("executable");
        }
        std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
            .env("SAID", at.join("said"))
            .env("KEPT", if kept_on_the_pool { "1" } else { "" })
            .status()
            .expect("sh runs")
            .success()
    };
    assert!(holds(true));
    assert!(!holds(false));
    // A machine without a pool keeps nothing to claim it of.
    assert!(
        claims("name: gw\n")
            .iter()
            .all(|claim| claim.id != "journal:boot_kept")
    );
}
