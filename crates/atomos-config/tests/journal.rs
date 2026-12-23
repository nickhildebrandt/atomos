// SPDX-License-Identifier: Apache-2.0

//! The journal (Q-136): where it is kept, for the security evidence's period
//! of the project's `retention` (decision 0160), what that block accepts and
//! refuses, and what a machine built from it is asked.

mod common;

use atomos_config::error::Error;
use atomos_config::expectations::{Check, Expectation, Level};

use common::claims::{claim, claims_on};
use common::projects::{alone, on};

/// A project that keeps its security evidence for `days`.
fn evidence(days: &str) -> String {
    format!("retention:\n  security_evidence: {days}\n")
}

/// What a machine built from `source` is asked: each claim on its pool as
/// it is, built since the machine creates the pool at its first start
/// (Q-370) -- but its sealing, which needs a keyring and somebody to escrow
/// to ([`sealed_claims`]).
fn journal_claims(source: &str) -> Vec<Expectation> {
    let claims = common::claims::claims(source);
    for claim in &claims {
        assert!(
            !matches!(claim.check, Check::Unbuilt { .. })
                || !claim.id.starts_with("journal:")
                || ["journal:sealed", "journal:sealing_key_never_snapshotted"]
                    .contains(&claim.id.as_str()),
            "{} is said to be not built",
            claim.id
        );
    }
    claims
}

/// The project's blocks [`SEALABLE`] is a machine of.
const SEALABLE_PROJECT: &str = "networks:\n  - name: lan\n    internet: none\n";

/// A virtual machine with a pool and SSH, whose host key the vault keeps --
/// a vault opened at boot, and so a keyring in the image.
const SEALABLE: &str = "networks:\n  - network: lan\nusers:\n  - name: ada\n    service: false\nssh:\n  \
                        reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - \
                        ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n\
                        vault:\n  unlock: hypervisor\n";

/// The machine of `source` in a project of [`SEALABLE_PROJECT`], once
/// `recipients` are whom its project escrows to.
fn sealable(
    source: &str,
    recipients: Vec<atomos_vault::administrator::PublicKey>,
) -> atomos_config::schema::Config {
    let mut config = common::projects::on(SEALABLE_PROJECT, source)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    config.recipients = recipients;
    config
}

/// What [`sealable`]'s machine is asked.
fn sealed_claims(
    source: &str,
    recipients: Vec<atomos_vault::administrator::PublicKey>,
) -> Vec<Expectation> {
    atomos_config::expectations::derive(&sealable(source, recipients))
}

/// A key to escrow to.
fn recipient() -> atomos_vault::administrator::PublicKey {
    atomos_vault::administrator::PrivateKey::generate()
        .and_then(|key| key.public())
        .expect("a key")
}

/// A machine with one pool, the first, called `data`: a virtual machine's.
const WITH_A_POOL: &str = "target: vm\npools:\n  - name: data\n    disks: 1\n    \
                           mirrored: false\n    capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n";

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
    assert_eq!(
        in_effect(keep, "MaxRetentionSec"),
        "test \"$value\" = '90d'"
    );
    assert_eq!((keep.origin.line, keep.origin.in_project), (Some(2), true));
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
    assert_eq!(kept.origin.field, "pools.name");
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
    assert_eq!(
        in_effect(keep, "MaxRetentionSec"),
        "test \"$value\" = '30d'"
    );
    assert_eq!(keep.origin.field, "retention.security_evidence");
    assert_eq!((keep.origin.line, keep.origin.in_project), (Some(2), true));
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
fn the_retention_is_broken_to_a_day_or_to_two_where_a_day_is_kept() {
    use atomos_config::expectations::Breaker;
    // Broken to another value than the one in effect, or breaking it would
    // change nothing.
    for (written, broken) in [
        (evidence("90d"), "MaxRetentionSec=1d"),
        (evidence("1d"), "MaxRetentionSec=2d"),
    ] {
        let claims = claims_on(&written, "");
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
    let pooled = journal_claims(WITH_A_POOL);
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
        // journald's sync, and the daemon's wait for the line in the
        // journal on the pool: there where it is kept there.
        for (tool, script) in [
            ("systemd-cat", "cat >> \"$SAID\""),
            ("journalctl", "[ \"$*\" = --sync ]"),
            (
                "atomos-testd",
                "[ \"$1 $2 $3 $4\" = 'journal-says --within 30 --line' ] || exit 2; line=$5; \
                 shift 5; [ \"$*\" = '-- --directory=/var/log/journal --boot --quiet \
                 --output=cat --identifier=atomos-claim' ] || exit 2; \
                 [ -n \"$KEPT\" ] && grep -qxF \"$line\" \"$SAID\"",
            ),
        ] {
            atomos_testkit::executable::write(
                at.join(tool),
                format!("#!/bin/sh\n{script}\n"),
                0o755,
            );
        }
        let testd = at.join("atomos-testd").display().to_string();
        std::process::Command::new(&argv[0])
            .args(
                argv[1..]
                    .iter()
                    .map(|word| word.replace(atomos_config::expectations::reading::TESTD, &testd)),
            )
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
        journal_claims("")
            .iter()
            .all(|claim| claim.id != "journal:boot_kept")
    );
}

#[test]
fn a_journal_kept_where_the_keyring_escrows_its_key_is_asked_to_be_sealed() {
    // Q-439: the sealing key root's alone, the escrow beside it a project's
    // vault, and every file of the machine's journal sealed. Broken by
    // journald told not to seal and a file begun without it; mended by
    // sealing again and the file that is not taken away.
    use atomos_config::expectations::Breaker;
    let claims = sealed_claims(&format!("{WITH_A_POOL}{SEALABLE}"), vec![recipient()]);
    let sealed = claim(&claims, "journal:sealed");
    assert_eq!(sealed.level, Level::Three);
    let Check::CommandSucceeds { argv } = &sealed.check else {
        panic!("{:?}", sealed.check);
    };
    let script = &argv[2];
    for part in [
        "test \"$(readlink /var/log/journal/$(cat /etc/machine-id)/fss)\" = \
         '/var/lib/atomos-journal-sealing/fss'",
        "test \"$(stat -c %a:%U '/var/lib/atomos-journal-sealing/fss')\" = 600:root",
        "head -n 1 /var/log/journal/$(cat /etc/machine-id)/verification-key.vault \
         | grep -qx 'atomos project vault'",
        // Sealed continuously, the flag ePrint 2023/867's correction needs.
        "grep -Eq '^Compatible flags:.* SEALED_CONTINUOUS( |$)' || exit 1",
    ] {
        assert!(script.contains(part), "{part:?} in:\n{script}");
    }
    // That nothing copies the key is a claim of its own, with its breaker.
    assert!(!script.contains("zfs list"), "{script}");
    let Breaker::Commands { breaks, mends } = &sealed.breaker else {
        panic!("{:?}", sealed.breaker);
    };
    assert!(
        breaks.contains("Seal=no")
            && breaks.ends_with("systemctl restart systemd-journald && journalctl --rotate"),
        "{breaks}"
    );
    assert!(
        mends.starts_with("rm /run/systemd/journald.conf.d/zz-atomos-broken.conf && ")
            && mends.contains("|| rm \"$file\""),
        "{mends}"
    );
}

#[test]
fn the_sealing_key_is_kept_in_a_dataset_of_its_own_that_nothing_snapshots_or_backs_up() {
    // Q-439, Q-454: a snapshot or a backup of the sealing key would keep an
    // older epoch's key for an intruder to seal again with. Its dataset is
    // made, mounted root's alone with the early key's datasets and room of
    // its own -- and left out of every backup, and named as the dataset
    // every snapshot atomos takes leaves out.
    let config = sealable(&format!("{WITH_A_POOL}{SEALABLE}"), vec![recipient()]);
    assert!(config.seals_its_journal());
    let datasets = config.datasets();
    let kept = datasets
        .iter()
        .find(|one| one.name == "atomos-journal-sealing")
        .expect("its dataset");
    assert_eq!(kept.path, "/var/lib/atomos-journal-sealing");
    assert_eq!((kept.owner.user, kept.owner.mode), ("root", 0o700));
    assert!(kept.noexec);
    assert!(
        kept.because.contains("nothing snapshots or backs up"),
        "{}",
        kept.because
    );
    assert_eq!(config.never_snapshotted(), ["data/atomos-journal-sealing"]);
    assert!(
        config
            .backed_up("data")
            .iter()
            .all(|(name, _)| *name != "atomos-journal-sealing"),
        "{:?}",
        config.backed_up("data")
    );
    assert!(
        config
            .backed_up("data")
            .contains(&("atomos-journal", "/var/log/journal"))
    );
    assert!(
        config
            .reserved()
            .contains(&("data/atomos-journal-sealing".to_owned(), Some(16 << 20)))
    );
    // Nothing mounts over it.
    let refused = alone(&format!(
        "{WITH_A_POOL}      - name: keys\n        path: /var/lib/atomos-journal-sealing/x\n"
    ))
    .expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("/var/lib/atomos-journal-sealing"),
        "{}",
        atomos_error::said(&refused)
    );

    // A journal that is not sealed has no such dataset, and nothing to
    // leave out.
    let unsealed = sealable(&format!("{WITH_A_POOL}{SEALABLE}"), Vec::new());
    assert!(
        unsealed
            .datasets()
            .iter()
            .all(|one| one.name != "atomos-journal-sealing")
    );
    assert_eq!(unsealed.never_snapshotted(), Vec::<String>::new());
}

/// The script `claim` runs, and what its breaker breaks and mends with.
fn script_and_breaker(claim: &Expectation) -> (&str, &str, &str) {
    use atomos_config::expectations::Breaker;
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    (&argv[2], breaks, mends)
}

#[test]
fn no_snapshot_of_the_sealing_key_and_no_power_over_it_is_claimed_and_broken_by_one() {
    // Q-439, Q-454: a snapshot of the sealing key's dataset would keep an
    // older epoch's key; a power of ZFS's delegated over it -- on it or on
    // its pool -- would let an account of the backup's take one. Broken by
    // the snapshot it holds there is none of, mended by destroying it.
    let claims = sealed_claims(&format!("{WITH_A_POOL}{SEALABLE}"), vec![recipient()]);
    let never = claim(&claims, "journal:sealing_key_never_snapshotted");
    assert_eq!(never.level, Level::Three);
    let (script, breaks, mends) = script_and_breaker(never);
    assert_eq!(
        script,
        "snapshots=$(zfs list -H -t snapshot -o name -d 1 'data/atomos-journal-sealing') && \
         granted=$(zfs allow 'data/atomos-journal-sealing') && { [ -z \"$snapshots\" ] || { echo \
         \"data/atomos-journal-sealing is snapshotted: $snapshots\" >&2; exit 1; }; } && { [ -z \
         \"$granted\" ] || { echo \"data/atomos-journal-sealing delegates: $granted\" >&2; exit 1; \
         }; }"
    );
    assert_eq!(
        breaks,
        "zfs snapshot 'data/atomos-journal-sealing@taken-by-a-breaker'"
    );
    assert_eq!(
        mends,
        "zfs destroy 'data/atomos-journal-sealing@taken-by-a-breaker'"
    );
    // Not backed up: no list of the backup's to hold it to.
    assert!(!script.contains("/etc/atomos/backup"), "{script}");
}

#[test]
fn a_journal_kept_with_no_keyring_or_nobody_to_escrow_to_is_said_to_be_unsealed() {
    // The keyring escrows the key, and an image carries it with a vault
    // opened at boot; and the key is escrowed to the project's
    // administrators. Either missing, the claim is said to be not built,
    // and why -- and every command says so.
    for (source, recipients, why) in [
        (WITH_A_POOL.to_owned(), vec![recipient()], "the keyring"),
        (
            format!("{WITH_A_POOL}{SEALABLE}"),
            Vec::new(),
            "no administrator",
        ),
    ] {
        let claims = sealed_claims(&source, recipients.clone());
        for id in ["journal:sealed", "journal:sealing_key_never_snapshotted"] {
            let Check::Unbuilt {
                why: said,
                claim: sealed,
            } = &claim(&claims, id).check
            else {
                panic!("{id} where it cannot be");
            };
            assert!(said.contains(why), "{said}");
            assert!(matches!(**sealed, Check::CommandSucceeds { .. }));
        }
        // Of the dataset the key would be kept in.
        let Check::Unbuilt { claim: never, .. } =
            &claim(&claims, "journal:sealing_key_never_snapshotted").check
        else {
            panic!("built");
        };
        let Check::CommandSucceeds { argv } = &**never else {
            panic!("{never:?}");
        };
        assert!(
            argv[2].contains("zfs allow 'data/atomos-journal-sealing'"),
            "{argv:?}"
        );

        let config = sealable(&source, recipients);
        assert!(!config.seals_its_journal());
        let warned: Vec<_> = atomos_config::unbuilt::derive(&config)
            .into_iter()
            .filter(|part| part.about == "journal: sealing")
            .collect();
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert_eq!(warned[0].entry.id, "unbuilt-journal-sealing");
        assert!(warned[0].instead.contains(why), "{:?}", warned[0]);
    }
    // In memory, nothing is sealed, and nothing is said of it: journald
    // seals a journal it keeps alone.
    let claims = sealed_claims("", vec![recipient()]);
    assert!(
        claims
            .iter()
            .all(|claim| !claim.id.starts_with("journal:seal"))
    );
    let config = sealable("", Vec::new());
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .all(|part| part.about != "journal: sealing")
    );
}

#[test]
fn the_administrators_a_project_admits_are_whom_its_machines_escrow_to() {
    // Whom the project's vault is encrypted to: an administrator admitted,
    // and not one who only asked to be.
    use atomos_vault::administrator::{Administrator, PrivateKey};
    let admitted = PrivateKey::generate().expect("a key");
    let asking = PrivateKey::generate().expect("a key");
    let entry = |name: &str, key: &PrivateKey, admit: bool| {
        let record = Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        };
        let mut entry = format!(
            "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: \
             2026-12-12\n    expires: 2027-12-12\n",
            record.key
        );
        if admit {
            let owner =
                atomos_vault::administrator::Appointment::owner(&format!("{name}@example.org"));
            let signature = record.admitted_by(key, &owner).expect("signed").to_string();
            entry += "    rights:\n      - right: full\n    admitted:\n      by: ";
            entry += name;
            entry += "\n      signature: |\n";
            for line in signature.lines() {
                entry += "        ";
                entry += line;
                entry += "\n";
            }
        }
        entry
    };
    let config = common::projects::on(
        &format!(
            "administrators:\n{}{}",
            entry("ada", &admitted, true),
            entry("bert", &asking, false)
        ),
        "",
    )
    .unwrap_or_else(|error| panic!("assembled:\n{}", atomos_error::said(&error)));
    assert_eq!(config.recipients, [admitted.public().expect("public")]);
    assert_eq!(alone("").expect("accepted").recipients, []);
}
