// SPDX-License-Identifier: Apache-2.0

//! The tests of the one result record of `atomos test`: its claims and
//! their places, the breaking run's lines and what it kept, and the
//! reports written from it.

use std::collections::BTreeMap;
use std::path::Path;

use super::Subject;
use crate::testing::report::{self, Answer, Claim};

/// A machine's claims file, as the build writes it: one of each whose,
/// of each form of origin, and of what each daemon answers.
const CLAIMS: &str = "\
    tests:forwarding-off\t4\ttests.forwarding-off:14:7\tkernel-setting\tnet.ipv4.ip_forward\t0\n\
    tests:portal\t4\ttests.portal:20:7\tport-open\tprivate\ttcp/443\tprivate\n\
    system:hostname/live\t4\thostname:4\tcommand-contains\tgw\thostname\n\
    dns:reaches/9.9.9.9\t4\tdns.upstream:12\tdns-resolves\ta.root-servers.net\n\
    ssh:reachable/uplink\t4\tssh.reachable_from:20\tport-closed\tuplink\ttcp/22\tuplink\n\
    vault:sealed\t4\tvault.unlock:-\tunbuilt\twhy\tunit-active\tx\n\
    time:servers/0\t4\tatomos.project.yaml: time.servers:3:5\tanswered-afar\tntp\n\
    output:built/uki\t1\ttarget:2\tartefact\tuki\n\
    tests:left\t4\ttests.left:30:7\tpath-is\t/x\tfile\n\
    wires:crossed/lan\t4\tnetworks.lan:9\tframes-crossed\tlan\n";

/// What the machine's daemon said of them on its line, as
/// `docs/boot/testd.md` writes its lines.
const IMAGE: &str = "TESTD failed tests:forwarding-off [tests.forwarding-off:14:7]\t/proc/sys/net/ipv4/ip_forward holds \"1\"\ttook=3\texpected=0\tfound=1\n\
    TESTD ok system:hostname/live [hostname:4]\t\ttook=1\n\
    TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing answered\ttook=2004\texpected=an address\n\
    TESTD elsewhere tests:portal [tests.portal:20:7]\ta port is answered from a network, not from here\n\
    TESTD elsewhere ssh:reachable/uplink [ssh.reachable_from:20]\ta port is answered from a network, not from here\n\
    TESTD unbuilt vault:sealed [vault.unlock:-]\tthe TPM's seal waits for the installer\ttook=0\n\
    TESTD ok time:servers/0 [atomos.project.yaml: time.servers:3:5]\t\ttook=8\n\
    TESTD elsewhere output:built/uki [target:2]\twhat the build produced is beside the build\n\
    TESTD elsewhere wires:crossed/lan [networks.lan:9]\twhat crosses the wires is the run's\n\
    TESTD summary 3 answered, 2 failed, 4 elsewhere, 1 unbuilt\n";

/// What the prober said, from the network it asked on.
const PROBER: &str = "TESTD probed ok tests:portal [tests.portal:20:7]\t\tfrom=private\ttook=12\n\
    TESTD probed summary 1 answered\n";

/// The machine `gw` of a project, tested from its file -- a name a shell
/// would split -- its run in `run`.
pub(super) fn subject(run: &Path) -> Subject {
    let file = Path::new("/srv/gw config.yaml");
    Subject::new(
        "gw",
        (
            file,
            Some(file),
            Some(Path::new("/srv/atomos.project.yaml")),
        ),
        run,
    )
}

/// Every claim of [`CLAIMS`] answered by the lines of both daemons, one
/// left out and one the run answered itself.
pub(super) fn answered() -> Vec<Claim> {
    let left = BTreeMap::from([(
        "tests:left".to_owned(),
        "left out by --leave-out tests:left".to_owned(),
    )]);
    let here = BTreeMap::from([(
        "wires:crossed/lan".to_owned(),
        Answer::Failed("no frame crossed lan".to_owned()),
    )]);
    report::answers(CLAIMS, (IMAGE, PROBER), (&left, &here))
}

/// A run's directory, with what a failed run keeps: both daemons' lines
/// and consoles and two cards' frames, and the breaking run's beside
/// them -- the breaking prober's daemon's line not kept.
pub(super) fn kept_run() -> tempfile::TempDir {
    let run = tempfile::Builder::new()
        .prefix("atomos-record-")
        .tempdir()
        .expect("a directory of the test's own");
    std::fs::create_dir(run.path().join("broken")).expect("made");
    for kept in [
        "image.testd.log",
        "image.serial.log",
        "prober.testd.log",
        "prober.serial.log",
        "card0.pcap",
        "card1.pcap",
        "provider0.log",
        "broken/image.testd.log",
        "broken/image.serial.log",
        "broken/prober.serial.log",
    ] {
        std::fs::write(run.path().join(kept), kept).expect("written");
    }
    run
}

mod outcomes {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use super::super::{Asker, Entry, Kept, Outcome, Phase, Whose, kinds};
    use super::{CLAIMS, answered, kept_run, subject};
    use crate::testing::report::{self, Broken, BrokenClaim};

    /// How long a break the tests' lines tell took: none.
    const NO_TIME: Duration = Duration::ZERO;

    /// The claim `id` from `origin`, come out as `broken` in
    /// [`NO_TIME`], its answers not said.
    fn unasked(id: &str, origin: &str, broken: &Broken) -> BrokenClaim {
        BrokenClaim {
            id: id.to_owned(),
            origin: origin.to_owned(),
            broken: broken.clone(),
            asked: None,
            mended: None,
            took: Some(NO_TIME),
        }
    }

    /// The outcome, who asked, the reason and the values of the entry
    /// `id` among `entries`.
    fn of<'a>(entries: &'a [Entry], id: &str) -> &'a Entry {
        entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap_or_else(|| panic!("{id} is not recorded: {entries:#?}"))
    }

    /// What each claim of the first round came out as: its id, its
    /// outcome, who asked it, from where, how long it took, why, and
    /// the values expected and found.
    type Row = (
        &'static str,
        Outcome,
        Option<Asker>,
        Option<&'static str>,
        Option<u64>,
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
    );

    /// Every claim of [`super::CLAIMS`] as the first round answers it,
    /// in its order.
    const FIRST_ROUND: [Row; 10] = [
        (
            "tests:forwarding-off",
            Outcome::Failed,
            Some(Asker::Machine),
            None,
            Some(3),
            "/proc/sys/net/ipv4/ip_forward holds \"1\"",
            Some("0"),
            Some("1"),
        ),
        (
            "tests:portal",
            Outcome::Held,
            Some(Asker::Prober),
            Some("private"),
            Some(12),
            "",
            None,
            None,
        ),
        (
            "system:hostname/live",
            Outcome::Held,
            Some(Asker::Machine),
            None,
            Some(1),
            "",
            None,
            None,
        ),
        (
            "dns:reaches/9.9.9.9",
            Outcome::Failed,
            Some(Asker::Machine),
            None,
            Some(2004),
            "nothing answered",
            Some("an address"),
            None,
        ),
        (
            "ssh:reachable/uplink",
            Outcome::NotAsked,
            None,
            None,
            None,
            "a port is answered from a network, not from here, and the prober did not \
         ask it",
            None,
            None,
        ),
        (
            "vault:sealed",
            Outcome::NotBuilt,
            Some(Asker::Machine),
            None,
            Some(0),
            "the TPM's seal waits for the installer",
            None,
            None,
        ),
        (
            "time:servers/0",
            Outcome::Held,
            Some(Asker::Machine),
            None,
            Some(8),
            "",
            None,
            None,
        ),
        (
            "output:built/uki",
            Outcome::Held,
            Some(Asker::Run),
            None,
            None,
            "",
            None,
            None,
        ),
        (
            "tests:left",
            Outcome::NotAsked,
            None,
            None,
            None,
            "left out by --leave-out tests:left",
            None,
            None,
        ),
        (
            "wires:crossed/lan",
            Outcome::Failed,
            Some(Asker::Run),
            None,
            None,
            "no frame crossed lan",
            None,
            None,
        ),
    ];

    #[test]
    fn a_claim_s_kind_is_its_own_or_the_one_inside_what_is_not_built() {
        // Technique: partition -- a kind, an unbuilt claim's, a line too
        // short to name one. Oracle: the claims file's columns
        // (`docs/boot/testd.md`).
        let kinds = kinds(
            "a:b\t4\tx:1\tfile-equals\t/x\t1\n\
                           c:d\t4\tx:2\tunbuilt\twhy\tunit-active\tx\n\
                           e:f\t4\tx:3\n",
        );
        assert_eq!(
            kinds.into_iter().collect::<Vec<_>>(),
            [
                ("a:b".to_owned(), "file-equals".to_owned()),
                ("c:d".to_owned(), "unit-active".to_owned())
            ]
        );
    }

    #[test]
    fn every_outcome_of_the_first_round_comes_from_the_daemons_lines() {
        let run = kept_run();
        let subject = subject(run.path());
        let entries = subject.first(&answered());
        let ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "tests:forwarding-off",
                "tests:portal",
                "system:hostname/live",
                "dns:reaches/9.9.9.9",
                "ssh:reachable/uplink",
                "vault:sealed",
                "time:servers/0",
                "output:built/uki",
                "tests:left",
                "wires:crossed/lan",
            ],
            "each claim once, in the claims file's order"
        );
        for (id, outcome, asked_by, from, took, reason, expected, found) in FIRST_ROUND {
            let entry = of(&entries, id);
            assert_eq!(
                (
                    entry.outcome,
                    entry.asked_by,
                    entry.from.as_deref(),
                    entry.duration_ms,
                    entry.reason.as_str(),
                    entry.expected.as_deref(),
                    entry.found.as_deref(),
                ),
                (outcome, asked_by, from, took, reason, expected, found),
                "{id}"
            );
            assert_eq!(entry.phase, Phase::First, "{id}");
            assert_eq!(entry.machine, "gw", "{id}");
            assert_eq!(
                entry.whose,
                if id.starts_with("tests:") {
                    Whose::Project
                } else {
                    Whose::Atomos
                },
                "{id}"
            );
            assert_eq!(entry.rerun, "atomos test '/srv/gw config.yaml'", "{id}");
            assert!(entry.verifies.is_empty(), "{id}: nothing names one yet");
        }
        // Every outcome a first round has, reached.
        let reached: BTreeSet<Outcome> = entries.iter().map(|entry| entry.outcome).collect();
        assert_eq!(
            reached,
            BTreeSet::from([
                Outcome::Held,
                Outcome::Failed,
                Outcome::NotAsked,
                Outcome::NotBuilt
            ])
        );
        // The kinds the claims file says, the one inside a claim about
        // what is not built among them.
        assert_eq!(
            of(&entries, "vault:sealed").kind.as_deref(),
            Some("unit-active")
        );
        assert_eq!(
            of(&entries, "tests:portal").kind.as_deref(),
            Some("port-open")
        );
        assert_eq!(kinds(CLAIMS).len(), 10);
    }

    #[test]
    fn the_evidence_of_what_failed_is_what_its_asker_kept() {
        let run = kept_run();
        let entries = subject(run.path()).first(&answered());
        // The evidence of what failed, by who answered it: the machine's
        // console, the frames and the providers' logs of what crossed
        // the wires, and nothing for what nobody asked, what is not
        // built, or what held.
        let evidence = |id: &str| -> Vec<(Kept, String)> {
            of(&entries, id)
                .evidence
                .iter()
                .map(|kept| {
                    let path = kept
                        .path
                        .strip_prefix(run.path())
                        .expect("in the run's directory");
                    (kept.what, path.display().to_string())
                })
                .collect()
        };
        assert_eq!(
            evidence("tests:forwarding-off"),
            [
                (Kept::DaemonLog, "image.testd.log".to_owned()),
                (Kept::SerialLog, "image.serial.log".to_owned())
            ]
        );
        assert_eq!(
            evidence("wires:crossed/lan"),
            [
                (Kept::Capture, "card0.pcap".to_owned()),
                (Kept::Capture, "card1.pcap".to_owned()),
                (Kept::ProviderLog, "provider0.log".to_owned())
            ]
        );
        for nothing in [
            "tests:portal",
            "ssh:reachable/uplink",
            "tests:left",
            "vault:sealed",
        ] {
            assert_eq!(evidence(nothing), [], "{nothing}");
        }
    }

    #[test]
    fn every_outcome_of_the_breaking_run_comes_from_its_lines() {
        let forwarding = "/proc/sys/net/ipv4/ip_forward holds \"1\"";
        let run = kept_run();
        let subject = subject(run.path());
        let came = [
            (
                "tests:forwarding-off",
                "tests.forwarding-off:14:7",
                Broken::Failed(forwarding.to_owned()),
            ),
            (
                "system:hostname/live",
                "hostname:4",
                Broken::Held("the name was given back at once".to_owned()),
            ),
            (
                "dns:reaches/9.9.9.9",
                "dns.upstream:12",
                Broken::Unmended("it did not hold again".to_owned()),
            ),
            (
                "time:servers/0",
                "atomos.project.yaml: time.servers:3:5",
                Broken::None("nothing breaks a server afar".to_owned()),
            ),
        ];
        // As the breaking daemon says them, each read back as the run
        // reads its line.
        let said: String = came
            .iter()
            .map(|(id, origin, came)| report::broken_line(&unasked(id, origin, came)) + "\n")
            .collect();
        let broken: Vec<BrokenClaim> = report::every_broken(&said);
        let unbroken = BTreeMap::from([(
            "tests:portal".to_owned(),
            "it is the prober's to ask".to_owned(),
        )]);
        let entries = subject.broken(&broken, &unbroken, CLAIMS);
        let outcomes: BTreeMap<&str, (Outcome, &str)> = entries
            .iter()
            .map(|entry| (entry.id.as_str(), (entry.outcome, entry.reason.as_str())))
            .collect();
        assert_eq!(
            outcomes,
            BTreeMap::from([
                ("tests:forwarding-off", (Outcome::Held, forwarding)),
                (
                    "system:hostname/live",
                    (Outcome::HeldWhileBroken, "the name was given back at once")
                ),
                (
                    "dns:reaches/9.9.9.9",
                    (Outcome::Failed, "it did not hold again")
                ),
                (
                    "time:servers/0",
                    (Outcome::NotBreakable, "nothing breaks a server afar")
                ),
                (
                    "tests:portal",
                    (Outcome::NotAsked, "it is the prober's to ask")
                ),
            ])
        );
        for entry in &entries {
            assert_eq!(entry.phase, Phase::Breaking, "{}", entry.id);
            assert_eq!(
                entry.test_id(),
                format!("gw/{}@breaking", entry.id),
                "{}",
                entry.id
            );
            // The breaking run's own consoles, for what failed; nothing
            // for what came out as it should, could not be broken, or
            // nobody broke.
            let kept: Vec<_> = entry.evidence.iter().map(|kept| &kept.path).collect();
            match entry.outcome {
                Outcome::HeldWhileBroken | Outcome::Failed => assert_eq!(
                    kept,
                    [
                        &run.path().join("broken/image.testd.log"),
                        &run.path().join("broken/image.serial.log"),
                        &run.path().join("broken/prober.serial.log")
                    ],
                    "{}",
                    entry.id
                ),
                _ => assert!(kept.is_empty(), "{kept:?}"),
            }
        }
        // A claim's place from the claims file where the breaking run
        // said none, its kind by its id.
        let portal = of(&entries, "tests:portal");
        assert_eq!(
            (
                portal.place.line,
                portal.place.column,
                portal.kind.as_deref()
            ),
            (Some(20), Some(7), Some("port-open"))
        );
        // Every outcome of the record's reached between both runs.
        let first = subject.first(&answered());
        let reached: BTreeSet<Outcome> = first
            .iter()
            .chain(&entries)
            .map(|entry| entry.outcome)
            .collect();
        assert_eq!(reached, BTreeSet::from(Outcome::ALL));
    }

    #[test]
    fn a_claim_left_unbroken_that_the_claims_file_lacks_has_no_place() {
        let run = kept_run();
        let unknown = subject(run.path()).broken(
            &[],
            &BTreeMap::from([("gone:claim".to_owned(), "why".to_owned())]),
            CLAIMS,
        );
        assert_eq!(
            (
                unknown[0].place.field.as_str(),
                unknown[0].place.line,
                unknown[0].outcome,
                unknown[0].kind.as_deref()
            ),
            ("-", None, Outcome::NotAsked, None)
        );
    }

    /// What an entry of a round after a disturbance came out as: its id,
    /// its outcome, why, how long it took and the value found.
    type Again<'a> = (&'a str, Outcome, &'a str, Option<u64>, Option<&'a str>);

    #[test]
    fn the_round_after_a_disturbance_records_what_held_again_and_what_did_not() {
        let run = kept_run();
        let subject = subject(run.path());
        let first = subject.first(&answered());
        // After the reset: the name held again, the project's time
        // server did not, and the portal's line went missing.
        let said = "TESTD ok system:hostname/live [hostname:4]\t\ttook=2\n\
            TESTD failed time:servers/0 [atomos.project.yaml: time.servers:3:5]\tno answer from ntp\ttook=5000\texpected=an answer\tfound=none\n\
            TESTD elsewhere tests:portal [tests.portal:20:7]\ta port is answered from a network, not from here\n";
        let lost = BTreeSet::from(["time:servers/0".to_owned(), "tests:portal".to_owned()]);
        let after = subject.after("reset", &first, (&lost, said));
        let outcomes: Vec<Again<'_>> = after
            .iter()
            .map(|entry| {
                (
                    entry.id.as_str(),
                    entry.outcome,
                    entry.reason.as_str(),
                    entry.duration_ms,
                    entry.found.as_deref(),
                )
            })
            .collect();
        // Only what held in the first round, and was a daemon's to ask.
        assert_eq!(
            outcomes,
            [
                (
                    "tests:portal",
                    Outcome::Failed,
                    "it did not hold again",
                    Some(12),
                    None
                ),
                ("system:hostname/live", Outcome::Held, "", Some(2), None),
                (
                    "time:servers/0",
                    Outcome::Failed,
                    "no answer from ntp",
                    Some(5000),
                    Some("none")
                ),
            ]
        );
        for entry in &after {
            assert_eq!(entry.phase, Phase::After("reset"));
            assert_eq!(entry.test_id(), format!("gw/{}@after:reset", entry.id));
            assert_eq!(entry.name(), format!("{} (after:reset)", entry.id));
        }
        let lost_time = of(&after, "time:servers/0");
        assert_eq!(lost_time.expected.as_deref(), Some("an answer"));
        assert_eq!(
            lost_time
                .evidence
                .iter()
                .map(|kept| kept.what)
                .collect::<Vec<_>>(),
            [Kept::DaemonLog, Kept::SerialLog]
        );
        // The prober's line of the first round is kept as it was, and
        // its evidence is the prober's.
        assert_eq!(
            of(&after, "tests:portal")
                .evidence
                .iter()
                .map(|kept| kept.what)
                .collect::<Vec<_>>(),
            [
                Kept::DaemonLog,
                Kept::SerialLog,
                Kept::Capture,
                Kept::Capture,
                Kept::ProviderLog
            ]
        );
    }

    #[test]
    fn a_claim_that_failed_while_a_degraded_link_held_is_failed_after_it_too() {
        // Technique: partition of a two-round phase -- failed meanwhile
        // and held after, held in both, failed only after. Oracle:
        // decision 0277 §6 (one entry a claim and phase) and the
        // disturbing run's rule: what held has to hold meanwhile and
        // again.
        let run = kept_run();
        let subject = subject(run.path());
        let first = subject.first(&answered());
        let said = "TESTD failed system:hostname/live [hostname:4]\tit timed out\ttook=90\n\
            TESTD ok time:servers/0 [atomos.project.yaml: time.servers:3:5]\t\ttook=5\n\
            TESTD ok system:hostname/live [hostname:4]\t\ttook=2\n\
            TESTD failed time:servers/0 [atomos.project.yaml: time.servers:3:5]\tno answer from ntp\ttook=5000\n";
        let lost = BTreeSet::from([
            "system:hostname/live".to_owned(),
            "time:servers/0".to_owned(),
        ]);
        let after = subject.after("delay", &first, (&lost, said));
        let hostname = of(&after, "system:hostname/live");
        assert_eq!(
            (
                hostname.outcome,
                hostname.reason.as_str(),
                hostname.duration_ms
            ),
            (Outcome::Failed, "it timed out", Some(90))
        );
        let time = of(&after, "time:servers/0");
        assert_eq!(
            (time.outcome, time.reason.as_str()),
            (Outcome::Failed, "no answer from ntp")
        );
        assert!(
            after
                .iter()
                .all(|entry| entry.phase == Phase::After("delay"))
        );
    }

    #[test]
    fn a_line_heard_as_it_arrives_is_the_entry_the_round_records() {
        let run = kept_run();
        let subject = subject(run.path());
        let kinds = kinds(super::CLAIMS);
        let first = subject.first(&answered());
        // Each answer line of either daemon's, heard alone, makes the
        // entry the whole round makes of it.
        let mut heard = 0;
        for line in super::IMAGE.lines().chain(super::PROBER.lines()) {
            let Some(entry) = subject.heard(Phase::First, line, &kinds) else {
                continue;
            };
            heard += 1;
            assert_eq!(&entry, of(&first, &entry.id), "{line}");
        }
        assert_eq!(heard, 6, "every answer but those asked elsewhere");
        // Nothing for what is no answer, or is asked elsewhere.
        for line in [
            "TESTD summary 1 answered",
            "TESTD elsewhere tests:portal [tests.portal:20:7]\tfrom a network",
            "TESTD broken failed tests:portal [tests.portal:20:7]",
            "[ 3.1] Welcome",
        ] {
            assert_eq!(subject.heard(Phase::First, line, &kinds), None, "{line}");
        }
        // Not judged is recorded as what did not hold, and why, heard as it
        // arrives and from the round alike (decision 0152).
        let unjudged = subject
            .heard(
                Phase::First,
                "TESTD unjudged tests:left [tests.left:30:7]\tnot made",
                &kinds,
            )
            .expect("an entry");
        assert_eq!(
            (unjudged.outcome, unjudged.reason.as_str()),
            (Outcome::Failed, "not judged: not made")
        );
        let recorded = subject.first(&[report::Claim::new(
            "tests:left",
            "tests.left:30:7",
            report::Answer::Unjudged("not made".to_owned()),
        )]);
        assert_eq!(
            recorded
                .iter()
                .map(|entry| (entry.outcome, entry.reason.as_str()))
                .collect::<Vec<_>>(),
            [(Outcome::Failed, "not judged: not made")]
        );
        // The breaking run's lines, heard as it says them.
        let line = report::broken_line(&BrokenClaim {
            took: Some(Duration::from_secs(30)),
            ..unasked(
                "system:hostname/live",
                "hostname:4",
                &Broken::Held("given back".to_owned()),
            )
        });
        let entry = subject
            .heard(Phase::Breaking, &line, &kinds)
            .expect("a breaking line");
        assert_eq!(
            (entry.outcome, entry.kind.as_deref(), entry.phase),
            (
                Outcome::HeldWhileBroken,
                Some("command-contains"),
                Phase::Breaking
            )
        );
        assert_eq!(
            subject.heard(
                Phase::Breaking,
                "TESTD ok system:hostname/live [hostname:4]",
                &kinds
            ),
            None
        );
    }

    /// A case of a person's suite is heard as it arrives as the entry of
    /// its suite's kind each of its verdicts says (decision 0277 §5).
    #[test]
    fn a_case_of_a_person_s_suite_heard_as_it_arrives_is_of_its_suite_s_kind() {
        let run = kept_run();
        let subject = subject(run.path());
        let suite = BTreeMap::from([("tests:suite".to_owned(), report::SUITE.to_owned())]);
        for (line, outcome, reason) in [
            (
                "TESTD ok tests:suite/a [tests.report:9:7]\t\ttook=12",
                Outcome::Held,
                "",
            ),
            (
                "TESTD failed tests:suite/b [tests.report:9:7]\texpected 200\ttook=93",
                Outcome::Failed,
                "expected 200",
            ),
            (
                "TESTD skipped tests:suite/c [tests.report:9:7]\tnightly only",
                Outcome::NotAsked,
                "the suite skipped it: nightly only",
            ),
            (
                "TESTD skipped tests:suite [tests.report:9:7]\tthe report holds no case",
                Outcome::NotAsked,
                "the report holds no case",
            ),
        ] {
            let entry = subject
                .heard(Phase::First, line, &suite)
                .expect("a case's line");
            assert_eq!(
                (entry.outcome, entry.reason.as_str(), entry.kind.as_deref()),
                (outcome, reason, Some(report::SUITE)),
                "{line}"
            );
        }
    }

    #[test]
    fn each_outcome_has_its_word_and_every_format_s_status_named_explicitly() {
        // Decision 0277 §6, word for word.
        let table = [
            (Outcome::Held, "held", "passed"),
            (Outcome::Failed, "failed", "failed"),
            (Outcome::NotAsked, "not_asked", "skipped"),
            (Outcome::NotBuilt, "not_built", "skipped"),
            (Outcome::HeldWhileBroken, "held_while_broken", "failed"),
            (Outcome::NotBreakable, "not_breakable", "other"),
        ];
        assert_eq!(table.map(|(outcome, ..)| outcome), Outcome::ALL);
        for (outcome, word, status) in table {
            assert_eq!(outcome.word(), word);
            assert_eq!(outcome.status(), status, "{word}");
            assert_eq!(
                atomos_json::to_value(outcome).expect("serialised"),
                atomos_json::Value::from(word)
            );
        }
        for (phase, word) in [
            (Phase::First, "first"),
            (Phase::After("cables"), "after:cables"),
            (Phase::Breaking, "breaking"),
        ] {
            assert_eq!(phase.word(), word);
            assert_eq!(
                atomos_json::to_value(phase).expect("serialised"),
                atomos_json::Value::from(word)
            );
        }
    }
}

/// The record's places: where each form of a claim's origin points -- its
/// file, field, line and column -- what a machine tested as an image
/// names, and a moment as a run's clock says it.
mod places {

    use std::path::Path;

    use super::super::{Place, Subject, milliseconds};
    use super::subject;

    #[test]
    fn every_form_of_an_origin_is_a_place_with_its_file() {
        let subject = subject(Path::new("/run/x"));
        let place = |file: Option<&str>, field: &str, line, column| Place {
            file: file.map(str::to_owned),
            field: field.to_owned(),
            line,
            column,
        };
        let machine = Some("/srv/gw config.yaml");
        let project = Some("/srv/atomos.project.yaml");
        for (origin, expected) in [
            // The project's own tests: line and column.
            (
                "tests.portal:20:7",
                place(machine, "tests.portal", Some(20), Some(7)),
            ),
            // A derived claim's field: its line.
            ("hostname:4", place(machine, "hostname", Some(4), None)),
            // A default nobody wrote.
            ("vault.unlock:-", place(machine, "vault.unlock", None, None)),
            // What a machine takes from its project's file.
            (
                "atomos.project.yaml: time.servers:3:5",
                place(project, "time.servers", Some(3), Some(5)),
            ),
            (
                "atomos.project.yaml: networks.lan:9",
                place(project, "networks.lan", Some(9), None),
            ),
            // A field with colons of its own, and what has no line.
            (
                "networks.lan.hosts.a:b:12",
                place(machine, "networks.lan.hosts.a:b", Some(12), None),
            ),
            ("odd:x", place(machine, "odd:x", None, None)),
            ("-", place(machine, "-", None, None)),
            ("a::", place(machine, "a::", None, None)),
        ] {
            assert_eq!(subject.place(origin), expected, "{origin}");
        }
        // A machine tested as an image has no file of its own to name.
        let image = Subject::new("gw", (Path::new("gw.qcow2"), None, None), Path::new("run"));
        assert_eq!(image.place("hostname:4").file, None);
        assert_eq!(image.rerun, "atomos test 'gw.qcow2'");
        assert!(image.run.is_absolute(), "{}", image.run.display());
        // Moments before the epoch, which no clock of a run's says.
        assert_eq!(
            milliseconds(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1)),
            0
        );
        assert_eq!(
            milliseconds(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1500)),
            1500
        );
    }
}

mod recording {
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    use atomos_json::Value;
    use atomos_syscall_process::replacement::STAGING_PREFIX;

    use super::super::{
        Listening, Outcome, Phase, Recording, entry_of, kinds, report_written, run_id,
    };
    use super::{CLAIMS, IMAGE, answered, kept_run, subject};
    use crate::command_line::arguments::{Report, ReportFormat};
    use crate::testing::report::{self, Broken, BrokenClaim};

    /// Verifies: REQ-FILE-1, REQ-FILE-3 for a report. Technique:
    /// equivalence partitioning -- a report made, replaced by a shorter
    /// one, and one whose name a directory holds. Oracle: specification
    /// -- each read back whole, readable by all as every report; the
    /// refusal names the report and leaves the directory as it was.
    #[test]
    fn a_report_is_written_whole_or_said_with_its_name() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::Builder::new()
            .prefix("atomos-reported-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("junit.xml");
        for junit in ["<testsuites>two claims</testsuites>", "<testsuites/>"] {
            report_written(&file, ReportFormat::Junit, junit).expect("reported");
            assert_eq!(std::fs::read_to_string(&file).expect("read"), junit);
            let mode = std::fs::metadata(&file)
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o644);
        }
        let taken = directory.path().join("taken.xml");
        std::fs::create_dir_all(taken.join("inside")).expect("a directory in its place");
        let said = format!(
            "{:#}",
            report_written(&taken, ReportFormat::Junit, "<testsuites/>").expect_err("refused")
        );
        assert!(
            said.starts_with(&format!("writing the junit report to {}", taken.display())),
            "{said}"
        );
        assert!(taken.join("inside").is_dir());
    }

    /// Every report, in `directory`, by its format.
    fn every_report(directory: &Path) -> Vec<Report> {
        ReportFormat::ALL
            .into_iter()
            .map(|format| Report {
                format,
                file: directory.join(format!("report.{}", format.word())),
            })
            .collect()
    }

    /// The file of `format` among `reports`.
    fn file(reports: &[Report], format: ReportFormat) -> PathBuf {
        reports
            .iter()
            .find(|report| report.format == format)
            .map(|report| report.file.clone())
            .expect("asked for")
    }

    /// The event stream's records, each line one.
    fn events(reports: &[Report]) -> Vec<Value> {
        std::fs::read_to_string(file(reports, ReportFormat::Events))
            .expect("written")
            .lines()
            .map(|line| atomos_json::from_str(line).expect("a record a line"))
            .collect()
    }

    /// The CTRF document's tests' ids and statuses.
    fn ctrf(reports: &[Report]) -> Value {
        let text = std::fs::read_to_string(file(reports, ReportFormat::Ctrf)).expect("written");
        atomos_json::from_str(&text).expect("JSON")
    }

    #[test]
    fn a_recording_writes_every_report_from_one_record_as_it_grows() {
        let run = kept_run();
        let subject = subject(run.path());
        let reports = every_report(run.path());
        let recording = Recording::new(&reports, SystemTime::now()).expect("begun");
        // The stream is opened at once; the others wait for an entry.
        let opened = events(&reports);
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0]["event"], "stream.started");
        assert!(!file(&reports, ReportFormat::Ctrf).exists());
        // A line heard as the machine says it: in the stream at once.
        let kinds = kinds(CLAIMS);
        let listening = Listening {
            recording: &recording,
            subject: &subject,
            phase: Phase::First,
            kinds: &kinds,
        };
        for line in IMAGE.lines().take(2) {
            listening.heard(line);
        }
        let streamed = |events: &[Value], said: &str| -> Vec<String> {
            events
                .iter()
                .filter(|event| event["event"] == said)
                .map(|event| event["testId"].as_str().expect("a test's id").to_owned())
                .collect()
        };
        assert_eq!(
            streamed(&events(&reports), "attempt.finished"),
            ["gw/tests:forwarding-off", "gw/system:hostname/live"]
        );
        assert_eq!(
            streamed(&events(&reports), "execution.finished"),
            Vec::<String>::new()
        );
        // The round recorded: each entry's execution ended by the stream
        // once, the others written whole.
        let first = subject.first(&answered());
        recording.add(first.clone()).expect("written");
        let said = streamed(&events(&reports), "execution.finished");
        assert_eq!(said.len(), first.len(), "{said:?}");
        let document = ctrf(&reports);
        assert_eq!(
            document["results"]["tests"].as_array().map(Vec::len),
            Some(first.len())
        );
        assert_eq!(document["runId"], events(&reports)[0]["runId"]);
        for format in [ReportFormat::Junit, ReportFormat::Tap] {
            assert!(file(&reports, format).is_file(), "{}", format.word());
        }
        // A failed claim of gw's says why its test failed; a machine
        // with none recorded is a fault's to explain.
        assert!(recording.failed("gw"));
        assert!(!recording.failed("dmz"));
        // A machine that never answered: an error of the run's.
        recording
            .fault("dmz", "it did not start: no console")
            .expect("written");
        let document = ctrf(&reports);
        assert_eq!(
            document["results"]["errors"][0]["message"],
            "dmz: it did not start: no console"
        );
        // The breaking run's entries grow it again.
        let broken = subject.broken(
            &crate::testing::report::every_broken(
                "TESTD broken held system:hostname/live [hostname:4]\tgiven back\n",
            ),
            &std::collections::BTreeMap::new(),
            CLAIMS,
        );
        recording.add(broken).expect("written");
        assert_eq!(
            recording.record().entries.last().map(|entry| entry.outcome),
            Some(Outcome::HeldWhileBroken)
        );
        recording.finished().expect("closed");
        let every = events(&reports);
        assert_eq!(every.last().expect("records")["event"], "stream.finished");
        assert_eq!(
            every
                .iter()
                .filter(|event| event["event"] == "run.error")
                .count(),
            1
        );
        let record = recording.record();
        assert_eq!(
            ctrf(&reports)["results"]["tests"].as_array().map(Vec::len),
            Some(record.entries.len())
        );
        assert!(record.stopped_ms >= record.started_ms);
        // No file of the replacement's own left beside any.
        let left: Vec<String> = std::fs::read_dir(run.path())
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(STAGING_PREFIX))
            .collect();
        assert_eq!(left, Vec::<String>::new());
    }

    #[test]
    fn a_recorder_records_where_a_report_is_asked_and_a_fault_where_no_claim_says_why() {
        // Technique: partition -- no report asked, a test stopped with no
        // claim failed, one whose failed claim says why, one passed.
        // Oracle: decision 0277 §6, one record a run, a fault only where
        // nothing else explains the failure.
        use super::super::Recorder;
        let run = kept_run();
        let unasked = Recorder::new(None, subject(run.path()), CLAIMS);
        assert!(unasked.listening(Phase::First).is_none());
        let first = unasked.first(&answered()).expect("nothing to write");
        assert_eq!(first, subject(run.path()).first(&answered()));
        // What each breaker did kept, its answers and its time with it.
        let failed = BrokenClaim {
            id: "system:hostname/live".to_owned(),
            origin: "hostname:4".to_owned(),
            broken: Broken::Failed("nothing in /etc/hostname matched \"gw\"".to_owned()),
            asked: Some(
                "TESTD failed system:hostname/live [hostname:4]\tnothing matched".to_owned(),
            ),
            mended: Some("TESTD ok system:hostname/live [hostname:4]".to_owned()),
            took: Some(std::time::Duration::from_millis(212)),
        };
        unasked
            .broken(
                std::slice::from_ref(&failed),
                &std::collections::BTreeMap::new(),
                CLAIMS,
            )
            .expect("nothing to write");
        assert_eq!(
            std::fs::read_to_string(run.path().join("broken").join("breakers.log")).expect("kept"),
            format!("{}\n", report::broken_line(&failed))
        );
        assert!(
            // A run's directory below the file just written.
            Recorder::new(
                None,
                subject(&run.path().join("broken").join("breakers.log")),
                CLAIMS,
            )
            .broken(&[], &std::collections::BTreeMap::new(), CLAIMS)
            .is_err(),
            "a breaking run's directory that cannot be made"
        );
        let said =
            |ended: anyhow::Result<()>| ended.map_err(|error| atomos_error::said(error.as_ref()));
        assert_eq!(
            said(unasked.ended(Err(anyhow::anyhow!("it did not start")))),
            Err("it did not start".to_owned())
        );
        let reports = every_report(run.path());
        let recording = Recording::new(&reports, SystemTime::now()).expect("begun");
        let asked = Recorder::new(Some(&recording), subject(run.path()), CLAIMS);
        assert!(
            asked
                .listening(Phase::Breaking)
                .is_some_and(|listening| listening.phase == Phase::Breaking)
        );
        assert_eq!(
            said(asked.ended(Err(anyhow::anyhow!("it did not start")))),
            Err("it did not start".to_owned())
        );
        assert_eq!(recording.record().faults.len(), 1);
        asked.first(&answered()).expect("written");
        assert!(
            asked
                .ended(Err(anyhow::anyhow!("2 claims failed")))
                .is_err()
        );
        assert_eq!(
            recording.record().faults.len(),
            1,
            "a failed claim says why"
        );
        assert_eq!(said(asked.ended(Ok(()))), Ok(()));
    }

    #[test]
    fn two_reports_of_one_file_are_refused_before_either_is_written() {
        let run = kept_run();
        let file = run.path().join("report");
        let twice = [ReportFormat::Ctrf, ReportFormat::Events].map(|format| Report {
            format,
            file: file.clone(),
        });
        let refused = Recording::new(&twice, SystemTime::now())
            .err()
            .expect("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "two reports are asked for in {}: each would write over the other",
                file.display()
            )
        );
        assert!(!file.exists());
    }

    #[test]
    fn two_reports_of_one_file_are_refused_however_its_path_is_written() {
        // Technique: equivalence partitions of a file's spellings --
        // `.`, `..`, a directory reached by a link -- each one file the
        // kernel resolves alike; a CTRF report written over an event
        // stream's file would leave the stream writing into a file
        // nobody can open. Oracle: the kernel's resolution, by
        // canonicalize.
        let run = kept_run();
        let directory = run.path().join("reports");
        std::fs::create_dir_all(directory.join("sub")).expect("made");
        std::os::unix::fs::symlink(&directory, run.path().join("linked")).expect("linked");
        let file = directory.join("out.json");
        for other in [
            directory.join(".").join("out.json"),
            directory.join("sub").join("..").join("out.json"),
            run.path().join("linked").join("out.json"),
        ] {
            let reports = [
                Report {
                    format: ReportFormat::Ctrf,
                    file: file.clone(),
                },
                Report {
                    format: ReportFormat::Events,
                    file: other.clone(),
                },
            ];
            let refused = Recording::new(&reports, SystemTime::now())
                .err()
                .expect("refused");
            assert_eq!(
                refused.to_string(),
                format!(
                    "two reports are asked for in {}: each would write over the other",
                    other.display()
                )
            );
            assert!(!file.exists() && !other.exists(), "{}", other.display());
        }
        // Two files of one directory are two, and so are a file in a
        // directory that is not there and one that is not a name.
        assert_ne!(entry_of(&file), entry_of(&directory.join("out.jsonl")));
        let nowhere = run.path().join("nowhere").join("out.json");
        assert_eq!(entry_of(&nowhere), nowhere);
        assert_eq!(entry_of(Path::new("")), Path::new(""));
    }

    #[test]
    fn a_run_s_id_is_its_own_though_two_begin_in_one_millisecond() {
        // A fast machine begins two recordings within one millisecond:
        // the process's count tells them apart.
        let once = run_id(1, 7);
        let again = run_id(1, 7);
        assert_ne!(once, again);
        assert!(once.starts_with("atomos-test-1-7-"), "{once}");
    }

    #[test]
    fn two_runs_of_one_image_give_the_same_ids_and_runs_of_their_own() {
        let run = kept_run();
        let subject = subject(run.path());
        // Both begun in one millisecond, as a fast machine may begin them.
        let now = SystemTime::now();
        let ids = |answer: &str| {
            let directory = tempfile::Builder::new()
                .prefix("atomos-record-run-")
                .tempdir()
                .expect("a directory of the test's own");
            let reports = every_report(directory.path());
            let recording = Recording::new(&reports, now).expect("begun");
            // The same claims, answered otherwise from one run to the
            // next.
            let image = IMAGE.replace("TESTD ok system", answer);
            let claims = crate::testing::report::answers(
                CLAIMS,
                (&image, ""),
                (
                    &std::collections::BTreeMap::new(),
                    &std::collections::BTreeMap::new(),
                ),
            );
            recording.add(subject.first(&claims)).expect("written");
            recording.finished().expect("closed");
            let document = ctrf(&reports);
            let ids: std::collections::BTreeSet<String> = document["results"]["tests"]
                .as_array()
                .expect("tests")
                .iter()
                .map(|test| test["testId"].as_str().expect("an id").to_owned())
                .collect();
            (ids, document["runId"].clone())
        };
        let (once, run_once) = ids("TESTD ok system");
        let (again, run_again) = ids("TESTD failed system");
        assert_eq!(once, again);
        assert_eq!(once.len(), 10);
        assert_ne!(run_once, run_again, "a run's id is its own");
    }

    #[test]
    fn a_report_that_cannot_be_written_is_said_with_its_file() {
        let run = kept_run();
        let nowhere = run.path().join("missing").join("events.jsonl");
        let refused = Recording::new(
            &[Report {
                format: ReportFormat::Events,
                file: nowhere.clone(),
            }],
            SystemTime::now(),
        )
        .err()
        .expect("refused");
        assert_eq!(
            format!("{refused:#}").split(':').next(),
            Some(format!("making the event stream {}", nowhere.display()).as_str())
        );
        // A directory where the CTRF document goes.
        let directory = run.path().join("broken");
        let recording = Recording::new(
            &[Report {
                format: ReportFormat::Ctrf,
                file: directory.clone(),
            }],
            SystemTime::now(),
        )
        .expect("begun: nothing written yet");
        let refused = recording.add(Vec::new()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("writing the ctrf report to {}", directory.display())
        );
        assert!(recording.fault("gw", "x").is_err());
        assert!(recording.finished().is_err());
    }
}

/// `record` said by an event stream in `directory`, as a run says it:
/// opened, each entry and each fault, closed -- the stream's text.
pub(super) fn streamed(record: &super::Record, directory: &Path) -> String {
    let path = directory.join("events.jsonl");
    let now = std::time::SystemTime::now();
    let mut stream = super::stream::Stream::begun(&path, &record.run, now).expect("begun");
    for entry in &record.entries {
        stream.attempt(entry, 1, now).expect("said");
        stream.ended(entry, 1, now).expect("said");
    }
    for fault in &record.faults {
        stream.fault(fault, now).expect("said");
    }
    stream.closed(record, now).expect("closed");
    std::fs::read_to_string(&path).expect("written")
}

/// An entry of any shape: any outcome in any phase, a place with and
/// without a line, a column and a file, values and reasons of any text
/// -- every character a format must escape among them -- and evidence.
/// Its id and file are printable, as a claims file's are.
fn entries() -> impl proptest::strategy::Strategy<Value = super::Entry> {
    use std::path::PathBuf;

    use proptest::prelude::{Just, Strategy, prop_oneof};
    use proptest::{collection, option, sample};

    use super::{Asker, Entry, Evidence, Kept, Outcome, Phase, Place, Whose};

    let place = (
        option::of("/[!-~\u{e9}]{1,12}"),
        "[a-z][a-z.]{0,8}",
        option::of((1..100_000_u64, option::of(1..400_u64))),
    )
        .prop_map(|(file, field, at)| Place {
            file,
            field,
            line: at.map(|(line, _)| line),
            column: at.and_then(|(_, column)| column),
        });
    let phase = prop_oneof![
        Just(Phase::First),
        Just(Phase::Breaking),
        sample::select(vec!["cables", "reset", "dns"]).prop_map(Phase::After),
    ];
    let text = "(?s).{0,16}";
    (
        (
            "[a-z]{1,5}:[!-~\u{e9}\u{4e2d}]{0,10}",
            "[a-z][a-z0-9-]{0,6}",
            option::of("[a-z-]{1,10}"),
            place,
            phase,
            sample::select(Outcome::ALL.to_vec()),
        ),
        (
            text,
            option::of(text),
            option::of(text),
            option::of(sample::select(vec![
                Asker::Machine,
                Asker::Prober,
                Asker::Run,
            ])),
            option::of("[a-z]{1,8}"),
            option::of(0..10_000_000_u64),
        ),
        collection::vec(
            (
                sample::select(vec![
                    Kept::DaemonLog,
                    Kept::SerialLog,
                    Kept::Capture,
                    Kept::ProviderLog,
                ]),
                "/run/[a-z]{1,6}/[a-z0-9.]{1,10}",
            ),
            0..3,
        ),
    )
        .prop_map(
            |(
                (id, machine, kind, place, phase, outcome),
                (reason, expected, found, asked_by, from, duration_ms),
                evidence,
            )| Entry {
                whose: if id.starts_with("tests:") {
                    Whose::Project
                } else {
                    Whose::Atomos
                },
                rerun: format!("atomos test '{machine}.yaml'"),
                id,
                machine,
                kind,
                place,
                phase,
                outcome,
                reason,
                expected,
                found,
                asked_by,
                from,
                duration_ms,
                evidence: evidence
                    .into_iter()
                    .map(|(what, path)| Evidence {
                        what,
                        path: PathBuf::from(path),
                    })
                    .collect(),
                verifies: Vec::new(),
            },
        )
}

/// Records of every shape a run can make, for every format's property:
/// any outcome in any phase, places with and without a line, a column
/// and a file, values and reasons of any text -- every character a
/// format must escape among them -- evidence and faults. Ids and files
/// are printable, as a claims file's are.
pub(super) fn records() -> impl proptest::strategy::Strategy<Value = super::Record> {
    use proptest::collection;
    use proptest::prelude::Strategy;

    use super::{Fault, Record};

    let text = "(?s).{0,16}";
    (
        collection::vec(entries(), 0..8),
        collection::vec(("[a-z]{1,6}", text), 0..2),
        0..4_000_000_000_000_u64,
        0..100_000_000_u64,
    )
        .prop_map(|(entries, faults, started, took)| {
            // Each test once, as a run records it.
            let mut seen = std::collections::BTreeSet::new();
            let entries = entries
                .into_iter()
                .filter(|entry| seen.insert(entry.test_id()))
                .collect();
            Record {
                run: format!("atomos-test-{started}-1"),
                started_ms: started,
                stopped_ms: started + took,
                entries,
                faults: faults
                    .into_iter()
                    .map(|(machine, message)| Fault { machine, message })
                    .collect(),
            }
        })
}

/// A record of the boundary values the property reaches only by
/// chance: an entry with no file or line, a skipped one with no reason,
/// a failed one with a value found and none expected -- and a fault
/// whose message begins with a space. Made in `run`, a kept run's
/// directory.
pub(super) fn least(run: &Path) -> super::Record {
    use super::{Entry, Fault, Outcome, Place, Record};

    let first = subject(run).first(&answered());
    let held = first
        .iter()
        .find(|entry| entry.outcome == Outcome::Held)
        .cloned()
        .expect("one held");
    let bare = Entry {
        id: "base:bare".to_owned(),
        place: Place {
            file: None,
            field: "base".to_owned(),
            line: None,
            column: None,
        },
        ..held.clone()
    };
    let skipped = Entry {
        id: "base:skipped".to_owned(),
        outcome: Outcome::NotBuilt,
        reason: String::new(),
        ..held.clone()
    };
    let found = Entry {
        id: "base:found".to_owned(),
        outcome: Outcome::Failed,
        reason: String::new(),
        expected: None,
        found: Some("1".to_owned()),
        ..held
    };
    Record {
        run: "atomos-test-1-1-0".to_owned(),
        started_ms: 1,
        stopped_ms: 2,
        entries: vec![bare, skipped, found],
        faults: vec![Fault {
            machine: "dmz".to_owned(),
            message: " it did not start".to_owned(),
        }],
    }
}

mod formats {
    use std::collections::BTreeMap;

    use atomos_json::Value;
    use atomos_suite_report::Outcome as Imported;
    use proptest::prelude::proptest;
    use proptest::test_runner::TestCaseError;

    use super::super::{Record, ctrf, junit, tap};
    use super::{records, streamed};

    /// What a format says of one test: its id, its outcome, its place,
    /// and -- where the format carries them -- its column, its reason,
    /// its values and its evidence.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
    struct Said {
        test_id: String,
        outcome: String,
        file: Option<String>,
        line: Option<u64>,
        column: Option<u64>,
        reason: Option<String>,
        expected: Option<String>,
        found: Option<String>,
        evidence: Vec<String>,
    }

    /// The record's own, each test by its id.
    fn recorded(record: &Record) -> BTreeMap<String, Said> {
        record
            .entries
            .iter()
            .map(|entry| {
                let said = Said {
                    test_id: entry.test_id(),
                    outcome: entry.outcome.word().to_owned(),
                    file: entry.place.file.clone(),
                    line: entry.place.line,
                    column: entry.place.column,
                    reason: Some(entry.reason.clone()).filter(|reason| !reason.is_empty()),
                    expected: entry.expected.clone(),
                    found: entry.found.clone(),
                    evidence: entry
                        .evidence
                        .iter()
                        .map(|kept| kept.path.display().to_string())
                        .collect(),
                };
                (said.test_id.clone(), said)
            })
            .collect()
    }

    /// A JSON string field of `value`.
    fn text(value: &Value, key: &str) -> Option<String> {
        value.get(key).and_then(Value::as_str).map(str::to_owned)
    }

    /// What the CTRF document says, read as JSON.
    fn from_ctrf(document: &str) -> BTreeMap<String, Said> {
        let document: Value = atomos_json::from_str(document).expect("JSON");
        document["results"]["tests"]
            .as_array()
            .expect("tests")
            .iter()
            .map(|test| {
                let own = &test["extra"]["de.ts13.atomos.test"];
                let said = Said {
                    test_id: text(test, "testId").expect("an id"),
                    outcome: text(test, "rawStatus").expect("the outcome"),
                    file: text(test, "filePath"),
                    line: test.get("line").and_then(Value::as_u64),
                    column: own["place"].get("column").and_then(Value::as_u64),
                    reason: text(test, "message"),
                    expected: text(own, "expected"),
                    found: text(own, "found"),
                    evidence: test
                        .get("attachments")
                        .and_then(Value::as_array)
                        .map_or_else(Vec::new, |kept| {
                            kept.iter().filter_map(|one| text(one, "path")).collect()
                        }),
                };
                (said.test_id.clone(), said)
            })
            .collect()
    }

    /// What the event stream says: each execution's place, its attempt's
    /// outcome and its attachments.
    fn from_events(stream: &str) -> BTreeMap<String, Said> {
        let mut said: BTreeMap<String, Said> = BTreeMap::new();
        for line in stream.lines() {
            let event: Value = atomos_json::from_str(line).expect("a record a line");
            let Some(test_id) = text(&event, "testId") else {
                continue;
            };
            let entry = said.entry(test_id.clone()).or_insert_with(|| Said {
                test_id,
                ..Said::default()
            });
            match event["event"].as_str() {
                Some("attempt.finished") => {
                    entry.outcome = text(&event, "rawStatus").expect("the outcome");
                    entry.reason = text(&event, "message");
                }
                Some("attempt.attachment") => entry.evidence.extend(
                    event["attachments"]
                        .as_array()
                        .expect("attachments")
                        .iter()
                        .filter_map(|one| text(one, "path")),
                ),
                Some("execution.finished") => {
                    let own = &event["extra"]["de.ts13.atomos.test"];
                    entry.file = text(&event, "filePath");
                    entry.line = event.get("line").and_then(Value::as_u64);
                    entry.column = own["place"].get("column").and_then(Value::as_u64);
                    entry.expected = text(own, "expected");
                    entry.found = text(own, "found");
                }
                other => panic!("{other:?} carries a test's id"),
            }
        }
        said
    }

    /// What the TAP document says, read by TAP 14's grammar: each test
    /// point's description, and its YAML block.
    fn from_tap(document: &str) -> Result<BTreeMap<String, Said>, TestCaseError> {
        let read = atomos_report_oracles::tap::read(document)
            .map_err(|why| TestCaseError::fail(format!("{why}\n{document}")))?;
        Ok(read
            .points
            .into_iter()
            .map(|point| {
                let block = point.block.unwrap_or_default();
                let said = Said {
                    test_id: point.description,
                    outcome: text(&block, "outcome").unwrap_or_default(),
                    file: text(&block, "file"),
                    line: block.get("line").and_then(Value::as_u64),
                    column: block.get("column").and_then(Value::as_u64),
                    reason: text(&block, "reason"),
                    expected: text(&block, "expected"),
                    found: text(&block, "found"),
                    evidence: Vec::new(),
                };
                (said.test_id.clone(), said)
            })
            .collect())
    }

    /// CTRF, TAP and the event stream of `record` read back, each by its
    /// specification's means -- JSON and CTRF's schema, TAP 14's grammar,
    /// CTRF Stream's lifecycle -- saying what the record holds of each
    /// entry, as much as the format carries. JUnit's is read by xmllint,
    /// the reader a CI's tools are built on, in the mechanism stage's
    /// oracle (`junit.rs`): no reader of atomos's own stands in for it.
    fn agreed(record: &Record) -> Result<(), TestCaseError> {
        let recorded = recorded(record);
        let document = ctrf::document(record);
        let read: Value = atomos_json::from_str(&document).expect("JSON");
        proptest::prop_assert_eq!(atomos_report_oracles::ctrf::report(&read), Ok(()));
        proptest::prop_assert_eq!(&from_ctrf(&document), &recorded);
        // TAP's block names no evidence: a file is the CI's to keep.
        let without_evidence: BTreeMap<String, Said> = recorded
            .iter()
            .map(|(id, said)| {
                (
                    id.clone(),
                    Said {
                        evidence: Vec::new(),
                        ..said.clone()
                    },
                )
            })
            .collect();
        proptest::prop_assert_eq!(&from_tap(&tap::document(record))?, &without_evidence);
        let directory = tempfile::Builder::new()
            .prefix("atomos-record-formats-")
            .tempdir()
            .expect("a directory of the test's own");
        let events = streamed(record, directory.path());
        proptest::prop_assert_eq!(
            atomos_report_oracles::stream::read(&events),
            Ok(atomos_report_oracles::stream::Ended::Complete)
        );
        proptest::prop_assert_eq!(&from_events(&events), &recorded);
        Ok(())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_format_says_the_same_ids_outcomes_and_places(record in records()) {
            agreed(&record)?;
        }
    }

    /// What a person's suite's report says of each case once atomos's
    /// own readers read it back (`atomos-suite-report`, decision 0277
    /// §5): its name and outcome, in the order the document holds them,
    /// and whether it says the run was incomplete.
    fn imported(document: &str) -> (Vec<(String, Imported)>, bool) {
        let read = atomos_suite_report::read(document.as_bytes())
            .unwrap_or_else(|refusal| panic!("{}\n{document}", atomos_error::said(&refusal)));
        (
            read.cases
                .into_iter()
                .map(|case| (case.name, case.outcome))
                .collect(),
            read.incomplete.is_some(),
        )
    }

    /// An outcome as a format's status says it, imported: passed, failed,
    /// or -- skipped, or neither (CTRF's `other`) -- skipped.
    fn as_imported(outcome: crate::testing::record::Outcome) -> Imported {
        match outcome.status() {
            "passed" => Imported::Passed,
            "failed" => Imported::Failed,
            _ => Imported::Skipped,
        }
    }

    /// The record written in each format a suite's report may be and
    /// read back by the readers a suite's report is imported with.
    fn round_tripped(record: &Record) -> Result<(), TestCaseError> {
        // CTRF: one test an entry, in the record's order, by its name.
        let (cases, incomplete) = imported(&ctrf::document(record));
        let expected: Vec<(String, Imported)> = record
            .entries
            .iter()
            .map(|entry| (entry.name(), as_imported(entry.outcome)))
            .collect();
        proptest::prop_assert_eq!(&cases, &expected);
        proptest::prop_assert!(!incomplete);
        // TAP: a point an entry, by its test's id; a fault bails out,
        // which leaves the run incomplete.
        let (cases, incomplete) = imported(&tap::document(record));
        let expected: Vec<(String, Imported)> = record
            .entries
            .iter()
            .map(|entry| (entry.test_id(), as_imported(entry.outcome)))
            .collect();
        proptest::prop_assert_eq!(&cases, &expected);
        proptest::prop_assert_eq!(incomplete, !record.faults.is_empty());
        // JUnit: a case an entry, by its class and name, a suite a
        // machine in the machines' order -- and an error case a fault.
        let (mut cases, incomplete) = imported(&junit::document(record));
        let mut expected: Vec<(String, Imported)> = record
            .entries
            .iter()
            .map(|entry| {
                (
                    format!("{}.{}.{}", entry.machine, entry.family(), entry.name()),
                    as_imported(entry.outcome),
                )
            })
            .chain(
                record
                    .faults
                    .iter()
                    .map(|fault| (format!("{0}.{0}", fault.machine), Imported::Failed)),
            )
            .collect();
        cases.sort_by(|one, other| one.0.cmp(&other.0));
        expected.sort_by(|one, other| one.0.cmp(&other.0));
        proptest::prop_assert_eq!(&cases, &expected);
        proptest::prop_assert!(!incomplete);
        Ok(())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: decision 0277 §5 and §6 -- a suite's report in
        /// JUnit's XML, CTRF or TAP is read by atomos's own readers, and
        /// atomos's record writes the same three. Technique: property
        /// over generated records, a round trip. Oracle: the invariant
        /// that each format's own words for an outcome (CTRF's status,
        /// JUnit's `failure`/`skipped`, TAP's `not ok`/`# SKIP`) are what
        /// is read back, for every entry and fault.
        #[test]
        fn every_report_atomos_writes_reads_back_as_a_suite_s_report(record in records()) {
            round_tripped(&record)?;
        }
    }

    #[test]
    fn every_format_says_the_same_of_entries_with_least_in_them() {
        // Technique: boundary values (`least`), which the
        // property reaches by chance and the coverage run, which skips
        // it, never. Oracle: each format's reading, as the property's.
        let run = super::kept_run();
        let record = super::least(run.path());
        let found = &record.entries[2];
        agreed(&record).expect("agreed");
        // CTRF's assertion failure of a value found alone: its actual
        // value, nothing expected and no message.
        assert_eq!(
            ctrf::assertion_failure(found),
            Some(atomos_json::json!({ "actual": "1" }))
        );
        assert!(tap::document(&record).contains("ok 2 - gw/base:skipped # SKIP not built\n"));
        // JUnit's case of a claim with no place has neither file nor
        // line, and a skip with no reason says only the outcome; how
        // the whole reads is xmllint's to say (`junit.rs`).
        let junit = junit::document(&record);
        let bare = junit
            .lines()
            .find(|line| line.contains("name=\"base:bare\""))
            .expect("a case of its own");
        assert!(
            !bare.contains(" file=") && !bare.contains(" line="),
            "{bare}"
        );
        assert!(
            junit.contains("<skipped message=\"not built\"/>"),
            "{junit}"
        );
    }
}
