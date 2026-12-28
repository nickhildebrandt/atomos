// SPDX-License-Identifier: Apache-2.0

//! The journal (Q-136): where it is kept, for the security evidence's period
//! of the project's `retention` (decision 0160), what that block accepts and
//! refuses, and what a machine built from it is asked.

mod common;

use atomos_config::error::Error;
use atomos_config::expectations::{Check, Expectation, Level};

use common::claims::{claim, claims_on};
use common::places::written;
use common::projects::{alone, on, project_of};

/// A project that keeps its security evidence for `days`.
fn evidence(days: &str) -> String {
    format!("retention:\n  security_evidence: {days}\n")
}

/// What a machine built from `source` is asked: each claim on its pool as
/// it is, built since the machine creates the pool at its first start
/// (Q-370).
fn journal_claims(source: &str) -> Vec<Expectation> {
    let claims = common::claims::claims(source);
    for claim in &claims {
        assert!(
            !matches!(claim.check, Check::Unbuilt { .. }) || !claim.id.starts_with("journal:"),
            "{} is said to be not built",
            claim.id
        );
    }
    claims
}

/// A machine with one pool, the first, called `data`: a virtual machine's.
const WITH_A_POOL: &str = "target: vm\npools:\n  - name: data\n    disks: 1\n    \
                           capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n";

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

/// What `journal:keep` holds the value in effect of `MaxRetentionSec` and
/// the retention's unit to: the script after the value is read.
fn kept_for(claim: &Expectation) -> &str {
    // Asked once the timer's start, which waits for the clock, is over.
    let Check::OnceStarted {
        unit,
        within,
        claim: inside,
    } = &claim.check
    else {
        panic!("{} is asked at once: {:?}", claim.id, claim.check);
    };
    assert_eq!(
        (unit.as_str(), *within),
        (
            "atomos-time-retain-journal.timer",
            atomos_config::schema::time::WAITER_AT_MOST
        )
    );
    let Check::CommandSucceeds { argv } = &**inside else {
        panic!("{} asks no script: {:?}", claim.id, inside);
    };
    assert!(
        argv[2].contains("s/^MaxRetentionSec=//p' | tail -n 1) && "),
        "{}",
        argv[2]
    );
    argv[2]
        .split_once(" | tail -n 1) && ")
        .map_or("", |(_, held)| held)
}

/// What decision 0295 has `journal:keep` hold for `days`: journald removes
/// nothing by age itself, `atomos-time-retain-journal` is told the days,
/// its timer runs, and a run of it the claim starts says its own verdict
/// that the journal is kept for them (review 2's second finding: a unit
/// that fails every hour, or holds what its days would remove, is no
/// journal kept for its days) -- read from the run's own lines by the test
/// daemon, never from its `Result=`, which systemd 257 records a success
/// for a run it counted done early and killed (the study 00-earlydone,
/// row S4). The days are the first operand, after the options before the
/// operands (`--optional` where the journal is on a pool).
fn kept_for_days(days: u32) -> String {
    format!(
        "test \"$value\" = 0 && systemctl show -P ExecStart atomos-time-retain-journal.service \
         | grep -qE 'argv\\[\\]=/usr/lib/atomos/atomos-time retain-journal (-[^ ]+ )*{days} ' && systemctl \
         is-active --quiet atomos-time-retain-journal.timer && \
         cursor=$(/usr/lib/atomos/atomos-testd journal-cursor) && systemctl start \
         atomos-time-retain-journal.service && /usr/lib/atomos/atomos-testd journal-says \
         --within 30 --line '[journal-kept] the journal is kept for {days} days: every archived \
         file past them is removed, and none is held' -- --quiet --output=cat \
         _SYSTEMD_UNIT=atomos-time-retain-journal.service --after-cursor=\"$cursor\""
    )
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
    for source in ["", WITH_A_POOL] {
        let claims = journal_claims(source);
        let walk = claim(&claims, "journal:no_log_files");
        assert_eq!(walk.level, Level::Three);
        let Check::NoLogFiles { root, excused } = &walk.check else {
            panic!("{walk:?}");
        };
        assert_eq!(root, "/var/log");
        assert_eq!(excused[0], "/var/log/journal");
        assert!(
            !excused.iter().any(|path| path == "/var/log/atomos-record"),
            "{excused:?}"
        );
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
        // The files the journal's room on a full pool is proven for
        // (decision 0094 as amended 2026-12-25).
        assert_eq!(
            in_effect(claim(&claims, "journal:files_at_most"), "SystemMaxFileSize"),
            "test \"$value\" = '16M'"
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
    let claims = claims_on(&evidence("90d"), "");
    let kept = claim(&claims, "journal:kept");
    assert!(
        matches!(kept.check, Check::CommandOutputExcludes { .. }),
        "{kept:?}"
    );
    assert_eq!(needle(kept), "System Journal (");
    for absent in ["journal:dataset", "journal:noexec", "journal:size"] {
        assert!(claims.iter().all(|claim| claim.id != absent), "{absent}");
    }
    // Ninety days, as the project writes them: a choice, of its line there.
    let keep = claim(&claims, "journal:keep");
    assert_eq!(kept_for(keep), kept_for_days(90));
    assert_eq!(
        (keep.origin.place(), keep.origin.in_project()),
        (
            Some(written(
                &project_of(&evidence("90d")),
                "security_evidence:",
                "90d"
            )),
            true
        )
    );
}

#[test]
fn the_journal_is_readable_by_adm_wherever_it_is_kept() {
    // tmpfiles sets the ACL on the journal in memory and on the pool alike;
    // each machine is asked about the one it has (Q-305).
    for (config, path) in [("", "/run/log/journal"), (WITH_A_POOL, "/var/log/journal")] {
        let claims = journal_claims(config);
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
    let claims = journal_claims(WITH_A_POOL);
    let kept = claim(&claims, "journal:kept");
    assert!(
        matches!(kept.check, Check::CommandOutputContains { .. }),
        "{kept:?}"
    );
    assert_eq!(needle(kept), "System Journal (/var/log/journal/");
    assert_eq!(kept.origin.field(), "pools.name");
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
    // Decision 0160: the journal is security evidence, kept for the period
    // the project's `retention` writes, and asked of where that is written.
    let claims = claims_on(&evidence("30d"), WITH_A_POOL);
    let keep = claim(&claims, "journal:keep");
    assert_eq!(kept_for(keep), kept_for_days(30));
    assert_eq!(keep.level, Level::Three);
    assert_eq!(keep.origin.field(), "retention.security_evidence");
    // At its value, never its key's or the block's.
    assert_eq!(
        (keep.origin.place(), keep.origin.in_project()),
        (
            Some(written(
                &project_of(&evidence("30d")),
                "security_evidence:",
                "30d"
            )),
            true
        )
    );
    // How much it keeps is no field: nothing claimed of a size.
    assert!(!claims.iter().any(|claim| claim.id == "journal:size"));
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

fn why_refused(body: &str) -> String {
    match alone(body) {
        Err(error @ (Error::Invalid(_) | Error::Contradiction(_))) => error.to_string(),
        Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
        Ok(_) => panic!("accepted:\n{body}"),
    }
}

/// What the reader says of a project whose `retention` writes `period` for
/// the security evidence, where it is not of its kind at all.
fn unreadable_period(period: &str) -> String {
    match on(&evidence(&format!("\"{period}\"")), "") {
        Err(Error::Parse { message, .. }) => message,
        Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
        Ok(_) => panic!("accepted: {period}"),
    }
}

#[test]
fn a_period_that_is_not_days_is_refused_saying_how_to_write_it() {
    // Partitions of the security evidence's period: no duration, a duration
    // that is no whole number of days or past ten years, and whole days from
    // one to ten years -- its bounds among them.
    for period in ["90", "3m", "0d", "d", "-1d", "1.5d", "90 d"] {
        let said = unreadable_period(period);
        assert!(said.contains("a duration"), "{period}: {said}");
    }
    for period in ["3651d", "36h", "1h", "90min"] {
        let Err(error @ Error::Invalid(_)) = on(&evidence(period), "") else {
            panic!("{period} taken");
        };
        let said = error.to_string();
        assert!(
            said.contains("retention.security_evidence"),
            "{period}: {said}"
        );
        assert!(said.contains("a week is 7d"), "{period}: {said}");
    }
    for period in ["1d", "90d", "3650d", "48h"] {
        on(&evidence(period), "")
            .unwrap_or_else(|error| panic!("{period}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_period_on_a_machine_without_a_pool_is_not_refused() {
    // How long is a question for memory too: a machine up for a year keeps
    // no more of what it was told than anybody decided.
    on(&evidence("7d"), "").expect("a period without a pool");
}

#[test]
fn a_machine_s_journal_block_is_refused_naming_where_its_days_are_written() {
    // Decision 0160: the journal's days are the security evidence's, written
    // once in the project; a machine's `journal`, with what it held, is
    // refused at its line, naming the project's `retention`.
    for written in ["journal:\n  keep: 90d\n", "journal: { size: 1GiB }\n"] {
        let said = match alone(written) {
            Err(Error::Parse { message, .. }) => message,
            Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
            Ok(_) => panic!("taken: {written}"),
        };
        assert!(said.contains("decision 0160"), "{said}");
        assert!(said.contains("security_evidence"), "{said}");
    }
}

#[test]
fn nobody_mounts_anything_over_the_journal() {
    let over = WITH_A_POOL.replace("path: /srv", "path: /var/log/journal");
    let said = why_refused(&over);
    assert!(said.contains("/var/log/journal"), "{said}");
}

#[test]
fn an_unknown_field_in_the_block_is_refused() {
    let said = match on(
        "retention:\n  security_evidence: 90d\n  forward: syslog\n",
        "",
    ) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("accepted an unknown field"),
    };
    assert!(said.contains("forward"), "{said}");
}

#[test]
fn the_retention_is_broken_by_journald_told_to_keep_the_days_itself() {
    use atomos_config::expectations::Breaker;
    use atomos_test_world::answer::Outcome;
    // Decision 0295: journald's own limit by age judges an entry by the
    // clock as it read when the entry came; told the days again, the claim
    // that it removes nothing by age fails.
    for (written, broken) in [
        (evidence("90d"), "MaxRetentionSec=90d"),
        (evidence("1d"), "MaxRetentionSec=1d"),
    ] {
        let claims = claims_on(&written, "");
        let keep = claim(&claims, "journal:keep");
        let Breaker::Commands {
            breaks, outcome, ..
        } = &keep.breaker
        else {
            panic!("broken by commands: {:?}", keep.breaker);
        };
        assert!(breaks.contains(broken), "{broken} in {breaks}");
        assert_eq!(*outcome, Outcome::Otherwise);
    }
}

/// Verifies: REQ-TEST-879. Technique: partition. Oracle: journalctl(1)'s
/// `--directory`, which reads that directory's journal alone, and its
/// default, every journal root may read.
#[test]
fn what_journald_writes_now_is_claimed_found_in_the_kept_journal() {
    // Q-287: a line of this boot's, said and synced, read back from the
    // journal on the pool -- not from the one in memory journald falls back
    // to when the pool has no room. Broken by telling journald to write to
    // memory, mended by moving it back. The line is waited for in whichever
    // journal journald writes, and then read once in the kept one, so that a
    // line gone to memory fails at once rather than after the whole wait
    // (29.4 s in the flagship's breaking run of 2026-12-26). Partitions: kept
    // on the pool; written to memory. The claim's own script with journald's
    // sync and the daemon's reads stood in for, each read recorded.
    use atomos_config::expectations::Breaker;
    use atomos_test_world::answer::Outcome;
    let pooled = journal_claims(WITH_A_POOL);
    let kept = claim(&pooled, "journal:boot_kept");
    assert_eq!(kept.level, Level::Three);
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &kept.breaker
    else {
        panic!("{:?}", kept.breaker);
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str(), *outcome),
        (
            "journalctl --relinquish-var",
            "journalctl --flush",
            Outcome::Otherwise
        )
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
        // journald's sync, the daemon's wait for the line in any journal
        // -- where it is once said -- and its one read of the journal on
        // the pool: there where it is kept there.
        for (tool, script) in [
            ("systemd-cat", "cat >> \"$SAID\""),
            ("journalctl", "[ \"$*\" = --sync ]"),
            (
                "atomos-testd",
                "case \"$1 $2 $3 $4\" in 'journal-says --within 30 --line') where=anywhere ;; \
                 'journal-says --within 0 --line') where=kept ;; *) exit 2 ;; esac; line=$5; \
                 shift 5; echo \"$where\" >> \"$ASKED\"; case \"$where $*\" in \
                 'anywhere -- --boot --quiet --output=cat --identifier=atomos-claim') ;; \
                 'kept -- --directory=/var/log/journal --boot --quiet --output=cat \
                 --identifier=atomos-claim') [ -n \"$KEPT\" ] || exit 1 ;; *) exit 2 ;; esac; \
                 grep -qxF \"$line\" \"$SAID\"",
            ),
        ] {
            atomos_testkit::executable::write(
                at.join(tool),
                format!("#!/bin/sh\n{script}\n"),
                0o755,
            );
        }
        let testd = at.join("atomos-testd").display().to_string();
        let held = atomos_testkit::run::command(&argv[0])
            .args(
                argv[1..]
                    .iter()
                    .map(|word| word.replace(atomos_config::expectations::reading::TESTD, &testd)),
            )
            .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
            .env("SAID", at.join("said"))
            .env("KEPT", if kept_on_the_pool { "1" } else { "" })
            .env("ASKED", at.join("asked"))
            .status()
            .expect("sh runs")
            .success();
        let asked = std::fs::read_to_string(at.join("asked")).expect("what was asked");
        (held, asked)
    };
    let asked = "anywhere\nkept\n".to_owned();
    assert_eq!(holds(true), (true, asked.clone()));
    assert_eq!(holds(false), (false, asked));
    // A machine without a pool keeps nothing to claim it of.
    assert!(
        journal_claims("")
            .iter()
            .all(|claim| claim.id != "journal:boot_kept")
    );
}

/// Whether the script of `journal:synchronised_at_stop` holds where systemd
/// says it runs `stop`, a command each, to stop journald's flush, and the
/// package ships `shipped` as its unit: `systemctl` stood in for, answering
/// as systemd answers `show -P ExecStop`, and the package's unit a file of
/// the test's own.
fn synchronised_at_stop_holds(script: &str, stop: &[&str], shipped: &str) -> bool {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-synchronised-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let said = stop
        .iter()
        .map(|command| {
            format!(
                "{{ path=/usr/bin/journalctl ; argv[]={command} ; ignore_errors=no ; \
                 start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(at.join("said"), said).expect("what systemd says");
    std::fs::write(at.join("shipped"), shipped).expect("the package's unit");
    atomos_testkit::executable::write(
        at.join("systemctl"),
        "#!/bin/sh\n[ \"$*\" = 'show -P ExecStop systemd-journal-flush.service' ] || exit 2\n\
         cat \"$SAID\"\n",
        0o755,
    );
    let shipped = at.join("shipped").display().to_string();
    atomos_testkit::run::command("sh")
        .arg("-c")
        .arg(script.replace(
            "/usr/lib/systemd/system/systemd-journal-flush.service",
            &shipped,
        ))
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .env("SAID", at.join("said"))
        .status()
        .expect("sh runs")
        .success()
}

/// Verifies: REQ-OBSERVE-391. Technique: decision-table, fault-injection. Oracle: specification.
///
/// The claim's script run against a stand-in for `systemctl` answering as
/// systemd answers `show -P ExecStop` (systemctl(1)), each row a stop the
/// machine could run or a package's unit it could ship; the breaker the
/// fault a machine is given, the package's stop put back alone.
#[test]
fn journald_is_claimed_synchronised_before_it_leaves_the_pool_over_the_package_s_stop() {
    // REQ-OBSERVE-391: what systemd runs to stop journald's flush is the
    // synchronisation, then the package's own stop -- and the package
    // still stops with that one command, which the drop-in restates.
    // Broken by the package's stop put back alone, mended by taking that
    // away.
    use atomos_config::expectations::Breaker;
    let claims = journal_claims(WITH_A_POOL);
    let synchronised = claim(&claims, "journal:synchronised_at_stop");
    assert_eq!(synchronised.level, Level::Two);
    assert_eq!(synchronised.origin.field(), "pools.name");
    let Check::CommandSucceeds { argv } = &synchronised.check else {
        panic!("{:?}", synchronised.check);
    };
    let script = &argv[2];
    let (sync, relinquish) = (
        "/usr/bin/journalctl --sync",
        "/usr/bin/journalctl --smart-relinquish-var",
    );
    let shipped = "[Unit]\nDescription=Flush Journal to Persistent Storage\n\n[Service]\n\
                   ExecStart=journalctl --flush\nExecStop=journalctl --smart-relinquish-var\n";
    assert!(
        synchronised_at_stop_holds(script, &[sync, relinquish], shipped),
        "{script}"
    );
    for (stop, why) in [
        (
            &["journalctl --smart-relinquish-var"][..],
            "the package's stop alone",
        ),
        (&[relinquish, sync][..], "synchronised after it left"),
        (&[sync][..], "never asked to leave"),
        (&[sync, relinquish, sync][..], "a command more"),
    ] {
        assert!(!synchronised_at_stop_holds(script, stop, shipped), "{why}");
    }
    for (shipped, why) in [
        (
            "[Service]\nExecStop=journalctl --smart-relinquish-var\nExecStop=journalctl --rotate\n",
            "a package that stops with more",
        ),
        (
            "[Service]\nExecStop=journalctl --relinquish-var\n",
            "a package that stops otherwise",
        ),
        ("[Service]\n", "a package without a stop"),
    ] {
        assert!(
            !synchronised_at_stop_holds(script, &[sync, relinquish], shipped),
            "{why}"
        );
    }
    let Breaker::Commands { breaks, mends, .. } = &synchronised.breaker else {
        panic!("{:?}", synchronised.breaker);
    };
    assert_eq!(
        breaks,
        "mkdir -p '/run/systemd/system/systemd-journal-flush.service.d' && printf %s \
         '[Service]\nExecStop=\nExecStop=journalctl --smart-relinquish-var\n' > \
         '/run/systemd/system/systemd-journal-flush.service.d/atomos-broken.conf' && systemctl \
         daemon-reload"
    );
    assert_eq!(
        mends,
        "rm '/run/systemd/system/systemd-journal-flush.service.d/atomos-broken.conf' && \
         systemctl daemon-reload"
    );
    // In memory journald never leaves a pool: nothing to claim.
    assert!(
        journal_claims("")
            .iter()
            .all(|claim| claim.id != "journal:synchronised_at_stop")
    );
}

/// Whether the script of `journal:read_by_whom` holds on a machine whose
/// journald keeps each person's entries apart where `split`, and where
/// `leaks` lets every person read everything: `setpriv`, `systemd-cat`,
/// `journalctl` and the test daemon stood in for, each line kept with the
/// id that wrote it, and read by whoever may read it -- root, and a member
/// of `adm`, everything; a person, with the split, their own lines.
fn read_by_whom_holds(script: &str, split: bool, leaks: bool) -> bool {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-read-by-whom-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let seen = "seen() { while IFS='\t' read -r who line; do if [ -z \"$WHO\" ] || [ -n \"$ADM\" ] \
                || [ -n \"$LEAKS\" ] || { [ -n \"$SPLIT\" ] && [ \"$who\" = \"$WHO\" ]; }; then \
                printf '%s\\n' \"$line\"; fi; done < \"$SAID\"; }";
    for (tool, body) in [
        (
            "setpriv",
            "case \"$1 $2\" in --reuid=*' '--regid=*) WHO=${1#--reuid=};; *) exit 2;; esac; \
             case \"$3\" in --clear-groups) ADM=;; --groups=adm) ADM=1;; *) exit 2;; esac; \
             shift 3; export WHO ADM; exec \"$@\""
                .to_owned(),
        ),
        (
            "systemd-cat",
            "[ \"$*\" = '-t atomos-claim' ] || exit 2; read -r line; \
             printf '%s\\t%s\\n' \"${WHO:-0}\" \"$line\" >> \"$SAID\""
                .to_owned(),
        ),
        ("journalctl", "[ \"$*\" = --sync ]".to_owned()),
        (
            "atomos-testd",
            format!(
                "{seen}; arguments=\"-- --directory=/var/log/journal --quiet --output=cat \
                 --identifier=atomos-claim\"; case \"$1\" in journal-says) [ \"$2 $3 $4\" = \
                 '--within 30 --line' ] || exit 2; line=$5; shift 5; [ \"$*\" = \"$arguments\" ] \
                 || exit 2; seen | grep -qxF \"$line\";; read-journal) shift; [ \"$*\" = \
                 \"$arguments\" ] || exit 2; seen;; *) exit 2;; esac"
            ),
        ),
    ] {
        atomos_testkit::executable::write(at.join(tool), format!("#!/bin/sh\n{body}\n"), 0o755);
    }
    std::fs::write(at.join("said"), "").expect("an empty journal");
    let testd = at.join("atomos-testd").display().to_string();
    atomos_testkit::run::command("sh")
        .arg("-c")
        .arg(script.replace(atomos_config::expectations::reading::TESTD, &testd))
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .env("SAID", at.join("said"))
        .env("SPLIT", if split { "1" } else { "" })
        .env("LEAKS", if leaks { "1" } else { "" })
        .env_remove("WHO")
        .env_remove("ADM")
        .status()
        .expect("sh runs")
        .success()
}

#[test]
fn each_person_reads_their_own_entries_and_an_administrator_all_where_the_pool_keeps_them() {
    // Q-557, the owner, 2026-12-22: systemd's standard, SplitMode=uid. Two
    // persons and the system each write a line; an administrator of `adm`
    // reads all three, a person their own and neither other. Broken by one
    // file for everybody, mended by the split restored.
    use atomos_config::expectations::Breaker;
    use atomos_test_world::answer::Outcome;
    let claims = journal_claims(WITH_A_POOL);
    let whom = claim(&claims, "journal:read_by_whom");
    assert_eq!(whom.level, Level::Three);
    assert_eq!(whom.origin.field(), "pools.name");
    let Check::CommandSucceeds { argv } = &whom.check else {
        panic!("{:?}", whom.check);
    };
    let script = &argv[2];
    // As ids no account has: just below systemd's users of the moment.
    for reader in [
        "setpriv --reuid=61183 --regid=61183 --clear-groups systemd-cat",
        "setpriv --reuid=61182 --regid=61182 --clear-groups systemd-cat",
        "setpriv --reuid=61181 --regid=61181 --groups=adm",
    ] {
        assert!(script.contains(reader), "{reader} in:\n{script}");
    }
    assert!(read_by_whom_holds(script, true, false), "{script}");
    assert!(
        !read_by_whom_holds(script, false, false),
        "one file for everybody"
    );
    assert!(
        !read_by_whom_holds(script, true, true),
        "a person who reads all"
    );
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &whom.breaker
    else {
        panic!("{:?}", whom.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "mkdir -p /run/systemd/journald.conf.d && printf %s '[Journal]\nSplitMode=none\n' > \
         /run/systemd/journald.conf.d/zz-atomos-broken.conf && systemctl restart \
         systemd-journald"
    );
    assert_eq!(
        mends,
        "rm /run/systemd/journald.conf.d/zz-atomos-broken.conf && systemctl restart \
         systemd-journald"
    );
    // In memory journald keeps one file, which no person reads: nothing to
    // claim.
    assert!(
        journal_claims("")
            .iter()
            .all(|claim| claim.id != "journal:read_by_whom")
    );
}

#[test]
fn a_journal_kept_on_a_pool_is_said_not_tamper_evident_and_the_receiver_s_copy_too() {
    // Q-439 as amended 2026-12-22: journald seals nothing until atomos's
    // own sealer (M4.123), and every command says so of a machine that
    // keeps its journal -- said, never held: there is nothing to decide.
    use atomos_catalogue::Kind;
    let said = |config: &atomos_config::schema::Config| -> Vec<String> {
        atomos_config::unbuilt::derive(config)
            .into_iter()
            .filter(|unbuilt| unbuilt.part.entry.id == "unbuilt-journal-sealing")
            .map(|unbuilt| {
                assert_eq!(unbuilt.part.entry.kind, Kind::Operational);
                assert_eq!(unbuilt.about, "the journal's seal");
                unbuilt.warning().text
            })
            .collect()
    };
    let kept = alone(WITH_A_POOL).expect("accepted");
    let [warned] = said(&kept).try_into().expect("one warning");
    for part in [
        "the journal's seal is not built yet: journald seals nothing, and atomos's own sealer \
         is not built (M4.123)",
        "whoever becomes root on the machine can change or remove an entry without a trace",
        atomos_config::schema::journal::NOT_TAMPER_EVIDENT,
        "no copy of it is kept anywhere else",
    ] {
        assert!(warned.contains(part), "{part}: {warned}");
    }
    assert_eq!(
        atomos_config::schema::journal::NOT_TAMPER_EVIDENT,
        "journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a \
         journal kept on a pool is not tamper-evident: whoever becomes root on the machine can \
         change or remove an entry without a trace"
    );
    // In memory nothing outlasts a boot, and nothing is said of a seal.
    assert_eq!(said(&alone("").expect("accepted")), Vec::<String>::new());
}

/// Verifies: decision 0352 (the review's finding 2). Technique:
/// equivalence-partitioning: detail raised, not raised. Oracle:
/// specification.
///
/// Where the image raises detail, the diagnostic record's dataset is
/// journald's, beside the journal by its link: the walk for log files of
/// their own passes over it as over the journal, and over nothing more.
#[test]
fn the_record_s_dataset_is_the_journal_s_to_the_walk_for_log_files() {
    let raised = format!(
        "{WITH_A_POOL}diagnostics:\n  debug: [everything]\n  expires: {}\n",
        atomos_vault::administrator::Day::of(std::time::SystemTime::now()).days_later(30)
    );
    let claims = journal_claims(&raised);
    let Check::NoLogFiles { excused, .. } = &claim(&claims, "journal:no_log_files").check else {
        panic!("no walk");
    };
    assert_eq!(
        excused,
        &[
            "/var/log/journal",
            "/var/log/wtmp.db",
            "/var/log/atomos-record"
        ]
    );
}
