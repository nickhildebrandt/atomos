// SPDX-License-Identifier: Apache-2.0

//! The tests of the program's modes ([`super`]): what each mode says, writes
//! and answers, held here beside the program, which with them would be over
//! the length a file may have (CONTRIBUTING.md §5d rule 10).

use atomos_brake::approval::Approvers;
use atomos_brake::class::Class;
use atomos_brake::decision::{Act, Authority, Consent, Count, Judgement, Stage};
use atomos_brake::ledger::{Cause, Outcome};
use atomos_brake::limits::{Scope, Window};
use atomos_journal::message::update;
use atomos_journal::{Priority, Recording};

use super::{
    EXHAUSTED, MODES, Mode, NOT_RAISED, REFUSED, RESTARTED, Starter, Unbraked, Unsaid, at_its_room,
    blocked_by_the_brake, decided, floor_clocked_judged, installed::restriction_said,
    ledger_kept_said, marked_good_judged, not_held, outstanding_judged, passed_late,
    passed_the_brake, patience, refusal, restart_by_word, said_held, standing, started_by,
    stayed_said, unconnected, unmarked_said, unwritten,
};
use crate::braked::{Blocked, Kept, Passed};
use crate::machine::Restart;
use crate::push::Verdict;
use crate::standing::Keeping;

#[test]
fn the_administrator_s_word_on_the_quorum_risks_it_only_where_it_says_so() {
    // Requirement: roadmap M5.244 -- a restart is admitted by the quorum
    // unless the administrator risks it by its named option. Technique:
    // equivalence partitioning over the word as it was had: risked,
    // kept, another word, none, and not had. Oracle: the reason left.
    for (word, reason) in [
        (Ok(b"risked\n".to_vec()), Restart::Risked),
        (Ok(b"kept\n".to_vec()), Restart::Written),
        (Ok(b"maybe\n".to_vec()), Restart::Written),
        (Ok(Vec::new()), Restart::Written),
        (
            Err(std::io::ErrorKind::ConnectionReset.into()),
            Restart::Written,
        ),
    ] {
        assert_eq!(restart_by_word(word), reason);
    }
}

/// Verifies: REQ-UPDATE-227. Technique: partition. Oracle: specification.
///
/// Each class of what the reading gives -- a peak, no unit's own group,
/// a file that does not read -- said as the requirement says it: the
/// catalogue's entry with the bytes as its field, a warning that it
/// runs in no group of its unit's own, a warning naming the file.
#[test]
fn a_part_says_what_its_unit_held_at_most_or_why_it_could_not_read_it() {
    let peak = atomos_peer::peak::Peak {
        unit: "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service".to_owned(),
        bytes: 2_621_440,
    };
    let mut told = Recording::default();
    said_held(Ok(Some(peak)), &mut told);
    assert_eq!(told.said(), [update::UNIT_MEMORY_PEAK.id]);
    let held = &told.entries[0];
    assert_eq!(held.priority, Priority::Info);
    assert_eq!(
        held.text,
        "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service held at most 2621440 \
             bytes"
    );
    assert_eq!(
        held.fields,
        [("ATOMOS_MEMORY_PEAK".to_owned(), "2621440".to_owned())]
    );
    // In no unit's own group: a warning, never a reading left out.
    let mut told = Recording::default();
    said_held(Ok(None), &mut told);
    assert_eq!(told.said(), [update::UNIT_MEMORY_PEAK_UNREAD.id]);
    assert_eq!(told.entries[0].priority, Priority::Warning);
    assert!(
        told.entries[0]
            .text
            .contains("it runs in no group of its unit's own"),
        "{told:?}"
    );
    assert_eq!(told.entries[0].fields, Vec::<(String, String)>::new());
    let unread = atomos_peer::peak::Error::Peak(atomos_syscall_process::control_group::Error::Io {
        path: "/sys/fs/cgroup/base.slice/x.service/memory.peak".into(),
        what: "read",
        source: std::io::Error::from_raw_os_error(2),
    });
    let mut told = Recording::default();
    said_held(Err(unread), &mut told);
    assert_eq!(told.said(), [update::UNIT_MEMORY_PEAK_UNREAD.id]);
    assert_eq!(told.entries[0].priority, Priority::Warning);
    assert!(
        told.entries[0]
            .text
            .contains("/sys/fs/cgroup/base.slice/x.service/memory.peak"),
        "{told:?}"
    );
    assert_eq!(told.entries[0].fields, Vec::<(String, String)>::new());
}

/// Verifies: REQ-UPDATE-227. Technique: decision-table. Oracle:
/// specification.
///
/// Every rule of who starts a mode: a unit's says what its unit held
/// at most as it ends, but the brake's metrics, which a reader asks for
/// every minute, and the trial, which says it itself before its last
/// act (roadmap M9.103; the program's test of the trial counts it);
/// udev's and a person's say none.
#[test]
fn every_mode_a_unit_starts_but_the_brake_s_metrics_says_what_its_unit_held() {
    for mode in MODES {
        let metrics = mode.words() == ["brake", "metrics"];
        let trial = mode.words() == ["trial"];
        assert_eq!(
            mode.says_held,
            mode.starter() == Starter::Unit && !metrics && !trial,
            "{:?}",
            mode.words()
        );
    }
    assert!(
        MODES
            .iter()
            .any(|mode| mode.words() == ["brake", "metrics"])
    );
}

#[test]
fn a_boot_clock_that_did_not_read_is_said_with_the_kernel_s_answer() {
    assert_eq!(
        atomos_error::said(&Unbraked::Unclocked(atomos_syscall_process::Errno::INVAL)),
        format!(
            "reading the boot's clock (CLOCK_BOOTTIME), which the velocity brake counts by: {}",
            atomos_syscall_process::Errno::INVAL
        )
    );
}

/// Two grants by nick, judged at `stage` with `with` of a limit of 5.
fn judgement(stage: Stage, with: u64) -> Judgement {
    let count = |scope, window| Count {
        scope,
        window,
        before: with - 2,
        with,
        limit: 5,
    };
    Judgement {
        act: Act {
            class: Class::AdministratorGrants,
            actor: "nick".to_owned(),
            authority: Authority::Full,
            weight: 2,
            objects: vec!["anna".to_owned(), "ben".to_owned()],
            consent: Consent::Counted,
        },
        counts: [
            count(Scope::Actor, Window::Hour),
            count(Scope::Actor, Window::Day),
            count(Scope::Project, Window::Hour),
            count(Scope::Project, Window::Day),
        ],
        unsound: None,
        held: false,
        stage,
    }
}

/// What `said` -- what a writer told its journal -- holds: each entry's
/// message and priority, in order.
fn identities(said: &Recording) -> Vec<(&'static str, Priority)> {
    said.entries
        .iter()
        .map(|entry| {
            (
                entry.message.map_or("-", |message| message.id),
                entry.priority,
            )
        })
        .collect()
}

/// Requirement: decision 0097 -- a pass says nothing below half a limit;
/// at half a limit a warning naming the version, beside what the pass
/// kept of the ledger and the clocks; an approval a warning naming its
/// approvers, and the recovery key's at the highest priority as well
/// (Q-384). Technique: equivalence partitioning over the stages and
/// the approvals. Oracle: the messages and priorities decision 0256
/// gives each.
#[test]
fn a_pass_below_half_a_limit_says_nothing_and_one_at_half_says_so() {
    let quiet = Passed {
        judgements: vec![judgement(Stage::Passed, 2)],
        ..Passed::default()
    };
    let mut said = Recording::default();
    passed_the_brake("20261216t0100z", &quiet, &mut said);
    assert_eq!(said.said(), Vec::<&str>::new());
    let alerted = Passed {
        judgements: vec![judgement(Stage::Passed, 2), judgement(Stage::Alerted, 3)],
        kept: Kept {
            unsensed: Some("no clock".to_owned()),
            unanchored: Some("no anchor".to_owned()),
            ..Kept::default()
        },
        ..Passed::default()
    };
    let mut said = Recording::default();
    passed_the_brake("20261216t0100z", &alerted, &mut said);
    assert_eq!(
        identities(&said),
        [
            (update::BRAKE_UNSENSED.id, Priority::Warning),
            (update::BRAKE_UNANCHORED.id, Priority::Warning),
            (update::BRAKE_HALF_LIMIT.id, Priority::Warning),
        ]
    );
    assert!(said.entries[0].text.contains("no clock"), "{said:?}");
    assert!(said.entries[1].text.contains("no anchor"), "{said:?}");
    assert!(said.entries[2].text.contains("20261216t0100z"), "{said:?}");
    // Approved by the recovery key: said at the highest priority.
    let recovered = Passed {
        approvers: Some(Approvers {
            names: Vec::new(),
            recovery: true,
            passed_over: Vec::new(),
        }),
        ..Passed::default()
    };
    let mut said = Recording::default();
    passed_the_brake("20261216t0100z", &recovered, &mut said);
    assert_eq!(
        identities(&said),
        [
            (update::BRAKE_APPROVED.id, Priority::Warning),
            (update::RECOVERY_KEY_APPROVED.id, Priority::Critical),
        ]
    );
    assert!(
        said.entries
            .iter()
            .all(|entry| entry.text.contains("20261216t0100z")),
        "{said:?}"
    );
    // By four eyes: one entry, naming both, no use of the recovery key
    // to say.
    let approved = Passed {
        approvers: Some(Approvers {
            names: vec!["nick".to_owned(), "anna".to_owned()],
            recovery: false,
            passed_over: Vec::new(),
        }),
        ..Passed::default()
    };
    let mut said = Recording::default();
    passed_the_brake("20261216t0100z", &approved, &mut said);
    assert_eq!(said.said(), [update::BRAKE_APPROVED.id]);
    let text = &said.entries[0].text;
    assert!(text.contains("nick") && text.contains("anna"), "{said:?}");
}

/// Requirement: D-20261224-1452 and decision 0418 item 3 -- a version
/// written past a limit, its signer an owner whom no count blocks, is said
/// at the highest priority with the rule it exceeded and the counts, and
/// with the way out where the acts were not meant. Technique: equivalence
/// partitioning over the stages. Oracle: the messages and priorities
/// decision 0256 gives each.
#[test]
fn a_version_written_past_a_limit_is_said_at_the_highest_priority_with_its_rule() {
    let exceeded = Passed {
        judgements: vec![judgement(Stage::Alerted, 3), judgement(Stage::Exceeded, 6)],
        ..Passed::default()
    };
    let mut said = Recording::default();
    passed_the_brake("20261216t0100z", &exceeded, &mut said);
    assert_eq!(
        identities(&said),
        [
            (update::BRAKE_HALF_LIMIT.id, Priority::Warning),
            (update::BRAKE_EXCEEDED.id, Priority::Critical),
        ]
    );
    let text = &said.entries[1].text;
    assert!(
        text.starts_with(
            "20261216t0100z is written past the actor's limit of 5 in the last hour, at 6 -- 2 \
             administrator grants by nick (anna, ben): "
        ) && text.contains("its signer holds `full`, whom no count blocks")
            && text.ends_with("revoke the signer's key"),
        "{text}"
    );
    assert!(
        said.entries[0]
            .text
            .ends_with("the next past the limit is written too, recorded as exceeded and said at the highest priority"),
        "{said:?}"
    );
    assert!(text.contains("recorded as exceeded"), "{text}");
    // Its statement approved for a consent: recorded as the ledger
    // records it -- planned, signed before a block, or released, after --
    // and said so, never as exceeded nor by a word the ledger never writes.
    for (released, outcome) in [
        (false, Outcome::Planned { by: Vec::new() }),
        (true, Outcome::Released { by: Vec::new() }),
    ] {
        let approved = Passed {
            approvers: Some(Approvers {
                names: vec!["anna".to_owned()],
                recovery: false,
                passed_over: Vec::new(),
            }),
            released,
            ..exceeded.clone()
        };
        assert_eq!(approved.approved_as(), outcome.word());
        let mut said = Recording::default();
        passed_the_brake("20261216t0100z", &approved, &mut said);
        let recorded = format!("recorded as {}", outcome.word());
        assert!(
            identities(&said)[2] == (update::BRAKE_EXCEEDED.id, Priority::Critical)
                && said.entries[0].text.contains(&recorded)
                && said.entries[2].text.contains(&recorded),
            "{said:?}"
        );
    }
}

/// Requirement: decision 0097 -- a block says at the highest priority
/// the version, its signer and the statement an approval names; a
/// block at an earlier pass is said as one still blocked; what the
/// pass kept of the ledger comes first, and an approval that does not
/// release it last, a warning. Technique: equivalence partitioning over
/// a first block and one again with everything else to say. Oracle:
/// the messages and priorities decision 0256 gives each.
#[test]
fn a_block_says_how_it_is_released_and_only_what_else_there_is() {
    let blocked = Blocked {
        statement: [0xab; 32],
        judgements: vec![judgement(Stage::Blocked, 6)],
        wants: Consent::FourEyes,
        before: false,
        unapproved: None,
        kept: Kept::default(),
    };
    let mut said = Recording::default();
    blocked_by_the_brake("20261216t0100z", "nick", &blocked, &mut said);
    assert_eq!(
        identities(&said),
        [(update::BRAKE_BLOCKED.id, Priority::Critical)]
    );
    let text = &said.entries[0].text;
    for data in ["20261216t0100z", "nick", &"ab".repeat(32)] {
        assert!(text.contains(data), "{data}: {said:?}");
    }
    let again = Blocked {
        before: true,
        wants: Consent::Recovery,
        unapproved: Some("signed by a stranger".to_owned()),
        kept: Kept {
            unread: Some("not a ledger".to_owned()),
            epochs: vec![Cause::Anchor],
            ..Kept::default()
        },
        ..blocked
    };
    let mut said = Recording::default();
    blocked_by_the_brake("20261216t0100z", "nick", &again, &mut said);
    assert_eq!(
        identities(&said),
        [
            (update::BRAKE_LEDGER_PUT_ASIDE.id, Priority::Critical),
            (update::BRAKE_EPOCH.id, Priority::Critical),
            (update::BRAKE_STILL_BLOCKED.id, Priority::Critical),
            (update::APPROVAL_NOT_RELEASING.id, Priority::Warning),
        ]
    );
    assert!(said.entries[0].text.contains("not a ledger"), "{said:?}");
    assert!(
        said.entries[1].text.contains(Cause::Anchor.said()),
        "{said:?}"
    );
    assert!(
        said.entries[3].text.contains("20261216t0100z")
            && said.entries[3].text.contains("signed by a stranger"),
        "{said:?}"
    );
}

/// Verifies: REQ-UPDATE-280. Requirement: decision 0097 -- what a pass
/// kept of the ledger and the clocks is said whatever it decided, a
/// version refused as it follows another publication than the one the
/// machine took last among them: the ledger put aside first, then the
/// refusal, a notice and the status of a refusal -- nothing is wrong with
/// the machine; a failure of the machine's an error and 1. Technique:
/// equivalence partitioning over a superseded pass that kept nothing to
/// say, one that put the ledger aside, and a failure. Oracle: the messages
/// and priorities decision 0256 gives each.
#[test]
fn a_push_ended_unwritten_is_said_after_what_the_pass_kept() {
    use crate::published::Superseded;
    use crate::written::Error;
    let superseded = |kept: Kept| Error::Superseded {
        superseded: Superseded {
            machine: "gw".to_owned(),
            version: "20261216t0100z".to_owned(),
            follows: Some([1; 32]),
            last: None,
        },
        kept: Box::new(kept),
    };
    let mut said = Recording::default();
    let (verdict, status) = unwritten(&superseded(Kept::default()), &mut said);
    assert_eq!(
        identities(&said),
        [(update::UPDATE_SUPERSEDED.id, Priority::Notice)]
    );
    assert!(
        matches!(&verdict, Verdict::Refused { said } if said.starts_with("20261216t0100z was signed following")),
        "{verdict:?}"
    );
    assert_eq!(status, REFUSED);
    let kept = Kept {
        unread: Some("not a ledger".to_owned()),
        ..Kept::default()
    };
    let mut said = Recording::default();
    unwritten(&superseded(kept), &mut said);
    assert_eq!(
        identities(&said),
        [
            (update::BRAKE_LEDGER_PUT_ASIDE.id, Priority::Critical),
            (update::UPDATE_SUPERSEDED.id, Priority::Notice),
        ]
    );
    let mut said = Recording::default();
    let unplaced = Error::Unplaced {
        version: "20261216t0100z".to_owned(),
    };
    let (verdict, status) = unwritten(&unplaced, &mut said);
    assert_eq!(
        identities(&said),
        [(update::UPDATE_NOT_WRITTEN.id, Priority::Error)]
    );
    assert!(matches!(verdict, Verdict::Failed { .. }), "{verdict:?}");
    assert_eq!(status, 1);
}

/// Verifies: REQ-UPDATE-103 as amended 2026-12-31. Technique: boundary --
/// the velocity brake's ledger at its one bound, the ESP's room. Oracle:
/// the coordinator's word of 2026-12-31 -- where the keeper takes nothing
/// away for a clock not believed, no disk fills unsaid: the ESP full for
/// the ledger is said at an alert, by the writer's pass that could not
/// record its act and by the keeper's round, and any other failure of the
/// ledger at an error.
#[test]
fn the_ledger_at_its_room_is_said_at_an_alert() {
    use crate::written::Error;
    let room = || crate::ledger::Error::Room {
        path: "/efi/EFI/ATOMOS/brake".into(),
    };
    assert_eq!(at_its_room(&room()), Priority::Alert);
    let other = crate::ledger::Error::Io {
        what: "keeping the velocity brake's ledger in",
        path: "/efi/EFI/ATOMOS/brake".into(),
        source: std::io::Error::other("a device that failed"),
    };
    assert_eq!(at_its_room(&other), Priority::Error);
    let mut said = Recording::default();
    let (verdict, status) = unwritten(
        &Error::Braked(crate::braked::Error::Ledger(room())),
        &mut said,
    );
    assert_eq!(
        identities(&said),
        [(update::UPDATE_NOT_WRITTEN.id, Priority::Alert)]
    );
    assert!(
        matches!(&verdict, Verdict::Failed { said } if said.contains("no act passes until room is made")),
        "{verdict:?}"
    );
    assert_eq!(status, 1);
}

/// Requirement: decision 0067 -- the program is started in a mode by
/// its words alone, each mode by words no other takes, each word its
/// starter gives handed to it. Technique: each mode's words, those it
/// names given as a starter gives them, and each one short. Oracle: the
/// list itself, which no two modes may share an argument list of.
#[test]
fn each_mode_is_started_by_its_own_words_and_hands_on_what_is_given() {
    for mode in MODES {
        let arguments: Vec<&str> = mode
            .words()
            .iter()
            .map(|word| if word.starts_with('<') { "given" } else { word })
            .collect();
        let taking: Vec<&[&str]> = MODES
            .iter()
            .filter(|other| other.given(&arguments).is_some())
            .map(Mode::words)
            .collect();
        assert_eq!(taking, [mode.words()], "{arguments:?}");
        let named = mode
            .words()
            .iter()
            .filter(|word| word.starts_with('<'))
            .count();
        assert_eq!(
            mode.given(&arguments),
            Some(vec!["given"; named]),
            "{arguments:?}"
        );
        assert_eq!(mode.given(&arguments[1..]), None, "{arguments:?}");
    }
    let udev: Vec<&[&str]> = MODES
        .iter()
        .filter(|mode| mode.starter() == Starter::Udev)
        .map(Mode::words)
        .collect();
    assert_eq!(udev, [["slot-of", "<device>"]]);
    assert_eq!(started_by(Starter::Udev), "`slot-of <device>`");
    assert_eq!(started_by(Starter::Person), "`brake`");
}

/// Requirement: decision 0078, D-20261224-1329-4 -- the raise judges a
/// version's day only by a clock the time service says is set: it runs
/// where it says so, skips -- said -- where it says nothing can set the
/// clock or the time ran out, and fails at an alert's priority where it
/// would not say, as a minimum never raised and nobody told would be no
/// minimum. Technique: equivalence partitioning over the service's three
/// answers. Oracle: systemd.service(5) (`ExecCondition=`: 1 to 254 skip,
/// 255 fails) and sd-daemon(3) (`<1>`, `SD_ALERT`).
#[test]
fn the_raise_runs_by_a_clock_set_skips_without_one_and_fails_unanswered() {
    use crate::floor::Clock;
    let today = "2026-12-25".parse().expect("a day");
    let within = patience(true, atomos_image::floor::RAISE_CLOCK_PATIENCE);
    let (status, priority, _) = floor_clocked_judged(Ok(Clock::Synchronised(today)), within);
    assert_eq!((status, priority), (0, Priority::Info));
    let (status, priority, said) = floor_clocked_judged(Ok(Clock::Unsynchronised), within);
    assert_eq!((status, priority), (1, Priority::Notice));
    assert!(
        said.starts_with("the clock is not synchronised within 300 s")
            && said.ends_with(
                "and the minimum is not raised on this pass: the raise judges a version's \
                 day by it"
            ),
        "{said}"
    );
    // Asked once, as on a machine nothing can set the clock of.
    let (status, _, said) =
        floor_clocked_judged(Ok(Clock::Unsynchronised), std::time::Duration::ZERO);
    assert_eq!(status, 1);
    assert!(
        said.starts_with("the clock is not synchronised, as the time service first answered"),
        "{said}"
    );
    let unanswered = crate::clock::Error {
        at: "/run/x".into(),
        source: atomos_time_interface::client::Error::Unanswered {
            within: atomos_time_interface::client::ANSWERED_WITHIN,
        },
    };
    assert_eq!(
        floor_clocked_judged(Err(unanswered), within),
        (
            255,
            Priority::Alert,
            "the time service at /run/x would not say how the clock stands: the time service \
             gave no answer within 10 s: whether the clock is set is not known, so the minimum \
             is not raised"
                .to_owned()
        )
    );
}

/// Requirement: decision 0078 -- the judgements of the minimum follow the
/// time service as long as the decision lets them wait where something can
/// set the clock, and for its first answer alone where nothing can.
/// Technique: equivalence partitioning over the two words. Oracle: the
/// decision's two and five minutes.
#[test]
fn a_clock_nothing_can_set_is_asked_once_and_one_that_can_waited_for() {
    use atomos_image::floor::{CLOCK_PATIENCE, RAISE_CLOCK_PATIENCE};
    for seconds in [CLOCK_PATIENCE, RAISE_CLOCK_PATIENCE] {
        assert_eq!(patience(true, seconds).as_secs(), u64::from(seconds));
        assert!(patience(false, seconds).is_zero());
    }
}

/// Requirement: decision 0078 -- where whether the version that runs
/// is marked good cannot be said, the raise's unit fails, said at an
/// alert's priority, and the minimum is not raised; marked good or not
/// counted, it is; on trial -- a try left or none -- or marked bad, it
/// skips, unsaid. Technique: equivalence partitioning over every state
/// of the boot on trial and its two faults. Oracle: systemd.service(5)
/// (`ExecCondition=`: 1 to 254 skip, 255 fails) and sd-daemon(3)
/// (`<1>`, `SD_ALERT`).
#[test]
fn a_boot_s_assessment_unknown_fails_the_raise_at_an_alert_s_priority() {
    use atomos_init::esp::trial::Trial;
    let counted = atomos_init::slot::CountedFile {
        directory: "/loader/entries".to_owned(),
        name: "atomos_2+2-1.conf".to_owned(),
    };
    for (trial, status) in [
        (Trial::Good, 0),
        (Trial::Uncounted, 0),
        (Trial::Restarted, 1),
        (Trial::Exhausted, 1),
        (Trial::Bad, 1),
    ] {
        assert_eq!(
            marked_good_judged(Ok((trial, Some(counted.clone())))),
            (status, None)
        );
    }
    let unknown = " whether the version that runs is marked good is not known, so the \
                       minimum is not raised";
    assert_eq!(
        marked_good_judged(Ok((Trial::Renamed, Some(counted)))),
        (
            255,
            Some((
                Priority::Alert,
                format!(
                    "the boot loader counted this boot's try in \
                         /loader/entries/atomos_2+2-1.conf, which the ESP holds under none of \
                         the names its assessment gives it:{unknown}"
                )
            ))
        )
    );
    assert_eq!(
        marked_good_judged(Err("reading the variable".to_owned())),
        (
            255,
            Some((Priority::Alert, format!("reading the variable:{unknown}")))
        )
    );
}

/// Requirement: roadmap M9.100 -- each step of the raise that writes the
/// TPM goes on only where the boot's assessment it read itself says the
/// version that runs is marked good -- never on trial, never marked bad,
/// never where that cannot be said -- whatever the raise's condition was
/// taken to say: systemd 257 may count the condition as passed while it
/// still runs. Technique: equivalence partitioning over every state of
/// the boot on trial and its two faults, the assessment read as the
/// condition reads it. Oracle: decision 0078 -- the minimum is raised to
/// the version marked good alone; and the condition's own verdict,
/// `marked_good_judged`'s status.
#[test]
fn a_step_of_the_raise_writes_nothing_where_its_own_read_finds_no_version_marked_good() {
    use atomos_init::esp::trial::Trial;
    let counted = atomos_init::slot::CountedFile {
        directory: "/loader/entries".to_owned(),
        name: "atomos_2+2-1.conf".to_owned(),
    };
    let unwritten = "the record is not written";
    for trial in [
        Trial::Good,
        Trial::Uncounted,
        Trial::Restarted,
        Trial::Exhausted,
        Trial::Bad,
        Trial::Renamed,
    ] {
        let read = marked_good_judged(Ok((trial, Some(counted.clone()))));
        let said = unmarked_said(read.clone(), unwritten);
        // It goes on exactly where the condition would.
        assert_eq!(said.is_none(), read.0 == 0, "{trial:?}");
        let Some((priority, message, line)) = said else {
            assert!(matches!(trial, Trial::Good | Trial::Uncounted), "{trial:?}");
            continue;
        };
        if matches!(trial, Trial::Renamed) {
            // The condition's own alert, naming what this step did not
            // write.
            let (condition, said) = read.1.clone().expect("the condition's alert");
            assert_eq!(priority, condition);
            assert_eq!(message.id, update::MARKED_GOOD_UNKNOWN.id);
            assert_eq!(line, said.replace(NOT_RAISED, unwritten));
        } else {
            assert_eq!(priority, Priority::Error, "{trial:?}");
            assert_eq!(message.id, update::RAISE_UNMARKED.id);
            assert_eq!(
                line,
                "the version that runs is on trial or marked bad, as the boot's \
                 assessment says it, so the record is not written: the raise's \
                 condition, which skips it then, was taken as passed before it ended"
            );
        }
    }
    // The assessment not read: its own alert said, naming what this
    // step did not write, nothing written.
    let unread = marked_good_judged(Err("reading the variable".to_owned()));
    let line = |said: Option<(Priority, &atomos_catalogue::Entry, String)>| {
        said.map(|(priority, message, line)| (priority, message.id, line))
    };
    assert_eq!(
        line(unmarked_said(unread.clone(), unwritten)),
        Some((
            Priority::Alert,
            update::MARKED_GOOD_UNKNOWN.id,
            "reading the variable: whether the version that runs is marked good is not \
             known, so the record is not written"
                .to_owned()
        )),
        "unread"
    );
    assert_eq!(
        line(unmarked_said(unread.clone(), NOT_RAISED)).map(|(priority, _, line)| (priority, line)),
        unread.1.clone(),
        "unread, the raise's"
    );
    assert_eq!(
        unread.1.map(|(priority, _)| priority),
        Some(Priority::Alert)
    );
}

/// Requirement: roadmap M9.101 -- a boot on trial that did not complete
/// starts the machine again while a version keeps a try, and where none
/// does stays, saying the critical line; the early done's line comes
/// first wherever the check's pass is there, and nothing of it where it
/// is not. Technique: decision table over every state and the pass.
/// Oracle: decision 0067 and the coordinator's ruling of 2026-12-28 on
/// the brief's Watch line.
#[test]
fn each_state_of_a_trial_is_said_and_decided_as_its_row() {
    use atomos_init::esp::trial::Trial;
    let named = |(lines, decision): super::Decided| {
        (
            lines
                .into_iter()
                .map(|(priority, message, line)| (priority, message.id, line))
                .collect::<Vec<_>>(),
            decision,
        )
    };
    let late = passed_late(true).expect("said").to_owned();
    for passed in [false, true] {
        let first = passed.then(|| (Priority::Warning, update::TRIAL_EARLY_DONE.id, late.clone()));
        let restarted: Vec<_> = first
            .iter()
            .cloned()
            .chain([(
                Priority::Warning,
                update::TRIAL_FALL_BACK.id,
                RESTARTED.to_owned(),
            )])
            .collect();
        assert_eq!(
            named(decided(Ok(Trial::Restarted), passed)),
            (restarted, Ok(Some(RESTARTED)))
        );
        let exhausted: Vec<_> = first
            .iter()
            .cloned()
            .chain([(
                Priority::Critical,
                update::TRIAL_NO_TRY_LEFT.id,
                EXHAUSTED.to_owned(),
            )])
            .collect();
        assert_eq!(
            named(decided(Ok(Trial::Exhausted), passed)),
            (exhausted, Err(1))
        );
        for quiet in [Trial::Uncounted, Trial::Good, Trial::Bad, Trial::Renamed] {
            assert_eq!(named(decided(Ok(quiet), passed)), (Vec::new(), Ok(None)));
        }
        assert_eq!(
            named(decided(Err("unread".to_owned()), passed)),
            (
                vec![(
                    Priority::Error,
                    update::TRIAL_UNDECIDED.id,
                    "unread, so the machine is not started again".to_owned()
                )],
                Err(1)
            )
        );
    }
}

#[test]
fn a_start_the_early_done_struck_is_said_by_its_name() {
    let said = passed_late(true).expect("said");
    assert!(said.contains("systemd 257's early done"), "{said}");
    assert!(said.contains("tried again"), "{said}");
    assert_eq!(passed_late(false), None);
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: roadmap M9.100 -- whatever a step of the raise is
    /// handed as its own read of the boot's assessment, it goes on only
    /// for the status 0 the assessment gives a version marked good, and
    /// says a line wherever it stops. Technique: property over every
    /// status and line. Oracle: systemd.service(5) -- the status 0 the
    /// condition passes on, and no other.
    #[test]
    fn a_step_of_the_raise_goes_on_for_a_version_marked_good_alone(
        status in proptest::num::u8::ANY,
        line in proptest::option::of("[a-z ]{0,20}"),
    ) {
        let said = line.map(|line| (Priority::Alert, line));
        let stopped = unmarked_said((status, said.clone()), "the minimum is not raised")
            .map(|(priority, _, line)| (priority, line));
        proptest::prop_assert_eq!(stopped.is_none(), status == 0);
        if status != 0 {
            if let Some(said) = said {
                proptest::prop_assert_eq!(stopped, Some(said));
            } else {
                let refused = stopped
                    .is_some_and(|(_, line)| line.contains("so the minimum is not raised"));
                proptest::prop_assert!(refused);
            }
        }
    }
}

/// Requirement: decisions 0078 and 0098 -- a push refused is said by
/// the message of its cause: its signature, its manifest, the minimum,
/// an older version, one signed from a read another publication taken
/// since superseded, a version that does not suit the machine, or a
/// push not taken; a fault of the machine's is no refusal. Technique:
/// equivalence partitioning, a cause of each message. Oracle: the
/// messages' explanations, which name each cause.
#[test]
fn a_refusal_is_said_by_the_message_of_its_cause() {
    use crate::judged::Refusal;
    use crate::written::Error;
    let version = || "20261216t0100z".to_owned();
    for (error, message) in [
        (
            Error::Refused(Refusal::Schemes {
                signed: "a".to_owned(),
                required: "b".to_owned(),
            }),
            Some(&update::UPDATE_SIGNATURE_REFUSED),
        ),
        (
            Error::Refused(Refusal::Elsewhere {
                project: "a".to_owned(),
                machine: "b".to_owned(),
                own_project: "c".to_owned(),
                own_machine: "d".to_owned(),
            }),
            Some(&update::UPDATE_MANIFEST_REFUSED),
        ),
        (
            Error::Refused(Refusal::Overlong {
                expires: "2099-12-31".parse().expect("a day"),
                latest: "2027-01-16".parse().expect("a day"),
            }),
            Some(&update::UPDATE_MANIFEST_REFUSED),
        ),
        (
            Error::Refused(Refusal::Floor {
                version: version(),
                floor: "2026-12-17".parse().expect("a day"),
            }),
            Some(&update::UPDATE_BELOW_MINIMUM),
        ),
        (
            Error::Refused(Refusal::Older {
                version: version(),
                running: version(),
            }),
            Some(&update::UPDATE_OLDER),
        ),
        (
            Error::Superseded {
                superseded: crate::published::Superseded {
                    machine: "gw".to_owned(),
                    version: version(),
                    follows: None,
                    last: None,
                },
                kept: Box::default(),
            },
            Some(&update::UPDATE_SUPERSEDED),
        ),
        (
            Error::Refused(Refusal::Hardware {
                version: version(),
                shortfalls: "memory".to_owned(),
            }),
            Some(&update::UPDATE_UNSUITED),
        ),
        (
            Error::RankedBehind {
                version: version(),
                before: "atomos_20261215t0100z.efi".to_owned(),
                key: "qa-hp650g10".to_owned(),
                before_key: "laptop".to_owned(),
            },
            Some(&update::UPDATE_RANKED_BEHIND),
        ),
        (
            Error::Unentered { version: version() },
            Some(&update::UPDATE_RANKED_BEHIND),
        ),
        (
            Error::Refused(Refusal::Twin { version: version() }),
            Some(&update::UPDATE_NOT_TAKEN),
        ),
        (
            Error::Nothing {
                why: "the same".to_owned(),
            },
            Some(&update::UPDATE_NOT_TAKEN),
        ),
        (
            Error::Braked(crate::braked::Error::SignerLocked {
                fingerprint: "SHA256:a".to_owned(),
                act: "ac".repeat(32),
            }),
            Some(&update::SIGNER_LOCKED),
        ),
        (Error::Clock(atomos_syscall_process::Errno::INVAL), None),
    ] {
        assert_eq!(refusal(&error), message, "{}", atomos_error::said(&error));
    }
}

/// A table of standing of `moment` standing the keys `[byte; 32]` of
/// `rows` and locking those of `locked`.
fn standing_of(moment: u64, rows: &[u8], locked: &[u8]) -> atomos_revocation::standing::Table {
    use atomos_revocation::standing::{Kind, Locked, Public, Role, Row, Table};
    let rows: Vec<Row> = rows
        .iter()
        .map(|byte| Row {
            subject: [*byte; 32],
            kind: Kind::Device,
            role: Role::Endpoint,
            public: Public::Unnamed,
        })
        .collect();
    let locked: Vec<Locked> = locked
        .iter()
        .map(|byte| Locked {
            digest: [*byte; 32],
            act: [*byte; 32],
        })
        .collect();
    Table::new(
        atomos_cryptography::tls::revocation::Moment(moment),
        &rows,
        &locked,
    )
    .expect("a table")
}

/// Verifies: REQ-REVOCATION-35. Technique: state-transition. Oracle:
/// specification (0415 item 6 as amended 2026-12-31, and the review of fix
/// round 3, findings 1 and 2: a start whose table a later one on the ESP
/// restricted says so by a message of its own, with both moments and the
/// ESP's place; a table installed is never said to be not installed).
///
/// On a machine without a pool, each start says the table installed, and:
/// after a fallback, the ESP keeping a later table, the restriction as a
/// warning of its own; over a table planted on the ESP, the same with the
/// planted moment and where it lies; where the ESP cannot keep the table,
/// that as a warning of its own. None of them says the table was not
/// installed. A start that dropped the restriction's warning would leave a
/// table cut down with nobody told.
#[test]
fn a_start_whose_table_the_esp_s_restricts_says_so_by_its_own_message() {
    use atomos_revocation::standing::PATH;
    let root = tempfile::tempdir().expect("a directory");
    let machine = crate::machine::Machine::under(root.path());
    let context = super::Context {
        root: root.path().to_path_buf(),
        today: "2026-12-13".parse().expect("a day"),
        idle: atomos_testkit::timeout::Timeout::Answer.duration(),
        credentials: None,
        clocks: |_| {
            Ok(crate::braked::Clocks {
                wall: 30,
                boottime: 0,
                synchronised: true,
            })
        },
        boottime: || Ok(0),
        peak: || Ok(None),
        clock: |_, _| panic!("the time service is not asked"),
        kernel: || panic!("the kernel's flag is not read"),
        tpm: atomos_cryptography::tpm::Device::Emulator { port: 1 },
        trigger: None,
        floor_read: |_| -> crate::kept::Read { panic!("no minimum is read") },
        manager: atomos_journal::notify::Systemd::default(),
        boot: None,
    };
    let place = |path: &str| machine.path(path.trim_start_matches('/'));
    let write = |path: &std::path::Path, bytes: &[u8]| {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, bytes).expect("written");
    };
    let esp = machine.path(crate::machine::ESP).join(crate::esp::STANDING);
    let started = |lost: bool| {
        if lost {
            std::fs::remove_file(place(PATH)).expect("the state lost");
        }
        let mut told = Recording::default();
        assert_eq!(standing(&machine, &context, Keeping::Esp, &mut told), 0);
        told
    };
    std::fs::create_dir_all(place(PATH).parent().expect("a directory")).expect("made");
    write(
        &place(crate::standing::CARRIED),
        &standing_of(20, &[1], &[7]).write(),
    );
    assert_eq!(started(false).said(), [update::STANDING_INSTALLED.id]);
    // A fallback: the state lost, the image an older version's.
    write(
        &place(crate::standing::CARRIED),
        &standing_of(10, &[1, 2], &[5]).write(),
    );
    let restricted = [
        update::STANDING_INSTALLED.id,
        update::STANDING_RESTRICTED.id,
    ];
    let told = started(true);
    assert_eq!(told.said(), restricted);
    let said = told.of(&update::STANDING_RESTRICTED)[0];
    assert_eq!(said.priority, Priority::Warning);
    assert!(
        said.text.contains("of 20 ms since the epoch")
            && said.text.contains("of 10 ms")
            && said.text.contains("1 of the image's rows withheld"),
        "{}",
        said.text
    );
    // A table planted on the ESP, later than any.
    write(&esp, &standing_of(u64::MAX, &[9], &[]).write());
    let told = started(true);
    assert_eq!(told.said(), restricted);
    let said = told.of(&update::STANDING_RESTRICTED)[0].text.clone();
    assert!(
        said.contains("of 18446744073709551615 ms since the epoch")
            && said.contains(crate::esp::STANDING),
        "{said}"
    );
    // An ESP that cannot keep the table: installed all the same.
    let atomos = esp.parent().expect("its directory");
    std::fs::remove_dir_all(atomos).expect("taken away");
    std::fs::write(atomos, b"no directory").expect("a file in its place");
    let told = started(true);
    assert_eq!(
        told.said(),
        [update::STANDING_INSTALLED.id, update::STANDING_UNKEPT.id]
    );
    assert_eq!(told.entries[1].priority, Priority::Warning);
}

/// Verifies: REQ-REVOCATION-35. Technique: equivalence. Oracle:
/// specification (0415 item 6 as amended 2026-12-31: a later table on the
/// ESP that restricts the image's is said, with both moments, and the
/// image's own locks are held first where the two lock more keys than a
/// table holds).
///
/// A restriction that held every lock says both moments, the rows withheld
/// and the ESP's place, and no lock left out; one that left locks out says
/// how many. Breaker: a sentence without the count leaves locks out unsaid.
#[test]
fn a_restriction_by_the_esp_s_table_is_said_with_both_moments_and_what_it_left_out() {
    let how = crate::standing::Restriction {
        kept: atomos_cryptography::tls::revocation::Moment(9_000),
        image: atomos_cryptography::tls::revocation::Moment(5_000),
        withheld: 2,
        unheld: 0,
    };
    let said = restriction_said(&how);
    assert!(
        said.contains("of 9000 ms since the epoch")
            && said.contains("of 5000 ms")
            && said.contains("2 of the image's rows withheld")
            && said.contains(crate::esp::STANDING)
            && !said.contains("left out"),
        "{said}"
    );
    let said = restriction_said(&crate::standing::Restriction { unheld: 3, ..how });
    assert!(
        said.contains("its locks held, 3 of its locks left out"),
        "{said}"
    );
}

/// Requirement: decision 0078 -- the version that runs is said by the
/// message of why it is not held to the minimum: of no day, below it,
/// below the last version marked good, or the minimum ahead.
/// Technique: equivalence partitioning, a cause of each message.
#[test]
fn a_version_not_held_is_said_by_the_message_of_its_cause() {
    use crate::floor::{Ahead, Error};
    let day = |day: &str| -> atomos_vault::administrator::Day { day.parse().expect("a day") };
    let version = || "20261216t0100z".to_owned();
    for (error, message) in [
        (
            Error::Unversioned { version: version() },
            &update::VERSION_UNDATED,
        ),
        (
            Error::Below {
                version: version(),
                floor: day("2026-12-17"),
            },
            &update::VERSION_BELOW_MINIMUM,
        ),
        (
            Error::BelowProven {
                version: version(),
                proven: day("2026-12-17"),
            },
            &update::VERSION_BELOW_MARKED_GOOD,
        ),
        (
            Error::Ahead(Ahead {
                day: day("2126-12-17"),
                tomorrow: day("2026-12-17"),
            }),
            &update::MINIMUM_AHEAD,
        ),
    ] {
        assert_eq!(not_held(&error), message, "{}", atomos_error::said(&error));
    }
}

/// Requirement: the brief raiseunsaid -- a raise of the minimum the
/// clock holds back is said after the raise's pass, and only while it
/// is outstanding: never with the clock set, never on trial, never once
/// the minimum is of the version's day, and never where the minimum or
/// the version was not read. Technique: decision table over the clock,
/// the boot's assessment and the minimum's day against the version's.
/// Oracle: decision 0078 -- the minimum raised to the day of the version
/// marked good, by a clock its keeper set.
#[test]
fn a_raise_held_back_by_the_clock_is_said_while_it_is_outstanding_and_only_then() {
    use crate::floor::{Clock, Outstanding};
    let today: atomos_vault::administrator::Day = "2026-12-26".parse().expect("a day");
    let first = atomos_image::floor::Floor { count: 1 };
    let raised = atomos_image::floor::Floor {
        count: atomos_image::floor::count(today.number()),
    };
    let running = "20261226t0800z";
    let held = |floor| move || Some((floor, running.to_owned()));
    let floor: atomos_vault::administrator::Day = "2026-01-01".parse().expect("a day");
    // No clock, marked good, the minimum below the version: said --
    // the clock's to raise where something can set it, a time source's
    // in the configuration where nothing can.
    assert_eq!(
        outstanding_judged(Clock::Unsynchronised, true, || true, held(first)),
        Some(Outstanding::Unsynchronised {
            version: running.to_owned(),
            floor,
            built: today,
        })
    );
    assert_eq!(
        outstanding_judged(Clock::Unsynchronised, false, || true, held(first)),
        Some(Outstanding::Unsettable {
            version: running.to_owned(),
            floor,
            built: today,
        })
    );
    // The clock set: the raise runs, nothing outstanding to say -- and
    // nothing more is read.
    assert_eq!(
        outstanding_judged(
            Clock::Synchronised(today),
            true,
            || unreachable!("the clock decides first"),
            || unreachable!("the clock decides first"),
        ),
        None
    );
    // On trial: no raise is due, whatever the clock.
    assert_eq!(
        outstanding_judged(
            Clock::Unsynchronised,
            true,
            || false,
            || { unreachable!("on trial decides first") }
        ),
        None
    );
    // Raised already, on an earlier start of the version: nothing.
    assert_eq!(
        outstanding_judged(Clock::Unsynchronised, true, || true, held(raised)),
        None
    );
    // The minimum or the version not read: the raise's own steps said so.
    assert_eq!(
        outstanding_judged(Clock::Unsynchronised, false, || true, || None),
        None
    );
}

#[test]
fn a_push_whose_stream_cannot_be_held_ends_one() {
    // A process with too many files open: what dup(2) says of the
    // descriptor it cannot copy.
    assert_eq!(unconnected(std::io::Error::from_raw_os_error(24)), 1);
}

/// Requirement: CONTRIBUTING §6, a peer's fault never fails the
/// instance of its connection. Technique: the kernel's own failures of
/// a write -- to a connection whose reader hung up, and to a
/// descriptor opened only to read. Oracle: the report's end decided by
/// `per_connection`: the reader's doing at debug with success, the
/// reporter's own at error with failure.
#[test]
fn a_report_its_reader_hung_up_on_ends_well_and_one_it_cannot_write_fails() {
    use std::io::Write as _;

    let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    drop(theirs);
    let hung_up = ours.write_all(b"atomos-report\n").expect_err("no reader");
    assert!(matches!(
        atomos_journal::per_connection::ended(&Unsaid(hung_up)),
        (Priority::Debug(_), 0)
    ));
    let mut read_only = std::fs::File::open("/dev/null").expect("opened");
    let unwritable = read_only
        .write_all(b"atomos-report\n")
        .expect_err("read only");
    assert_eq!(
        atomos_journal::per_connection::ended(&Unsaid(unwritable)),
        (Priority::Error, 1)
    );
}

/// Verifies: REQ-UPDATE-241. Technique: partition. Oracle: specification.
#[test]
fn a_failed_uncounted_boot_beside_a_version_out_of_tries_is_said_at_the_highest_priority() {
    // Decision 0067, amended 2026-12-27: the versions named, and what a
    // person can do; nothing where no version's UKI is out of tries.
    let spent = ["20261227t0800z".to_owned(), "20261228t0800z".to_owned()];
    let (priority, said) = stayed_said(Some("20261226t0800z"), &spent).expect("said");
    assert_eq!(priority, Priority::Critical);
    assert_eq!(
        said,
        "20261226t0800z runs, its boot counted by nothing, and a check of the boot failed, \
             while 20261227t0800z, 20261228t0800z ran out of its tries here: no version on the \
             ESP completes a boot on this machine -- as a fault of the machine's own, a TPM that \
             does not answer or a link down, fails every version -- so it stays where it is, \
             nothing repaired. A person decides: `systemctl --failed` names the check and \
             `journalctl -b -u <check>` says why it failed, and with that mended a version newer \
             than 20261228t0800z, which is not tried again, is pushed"
    );
    assert_eq!(stayed_said(Some("20261226t0800z"), &[]), None);
    // An image that says no version: said all the same.
    let (_, unversioned) = stayed_said(None, &spent).expect("said");
    assert!(
        unversioned
            .starts_with("the version, whose image says none, runs, its boot counted by nothing"),
        "{unversioned}"
    );
}

/// Verifies: REQ-UPDATE-281. Technique: decision table over what the round
/// changed. Oracle: specification.
#[test]
fn a_keeper_s_round_that_changed_nothing_says_nothing_and_one_that_did_says_what() {
    // Brief poolrest, review 2: a writer of the journal at rest that has
    // nothing to say writes nothing -- the hourly round said "0 leaves
    // before, 0 now" in every rest (measurement 0577).
    let round = |before, after, minimum_before, minimum| crate::ledger::Kept {
        before,
        after,
        minimum,
        minimum_before,
        unauthenticated: 0,
    };
    assert_eq!(ledger_kept_said(90, &round(0, 0, 0, 0)), None);
    assert_eq!(ledger_kept_said(90, &round(7, 7, 4, 4)), None);
    assert_eq!(
        ledger_kept_said(90, &round(7, 9, 4, 4)).as_deref(),
        Some(
            "the velocity brake's ledger is kept for 90 days: 7 leaves before, 9 now, every \
             entry below 4 taken away"
        )
    );
    assert_eq!(
        ledger_kept_said(90, &round(9, 9, 4, 8)).as_deref(),
        Some(
            "the velocity brake's ledger is kept for 90 days: 9 leaves before, 9 now, every \
             entry below 8 taken away"
        )
    );
}

/// `restart` and what it reads (M9.63).
mod restarted {
    use super::super::{pending, restart, restarting};
    use crate::machine::{Machine, Restart, Waiting};

    /// A machine in `root`, with the settings' `lines` and the reasons
    /// to start it again `reasons` left -- a version written's,
    /// [`Restart::Written`] or [`Restart::Risked`], carrying
    /// `20261213t1200z` and the deadline `deadline`.
    fn machine(
        root: &std::path::Path,
        lines: &str,
        reasons: &[Restart],
        deadline: Option<crate::deadline::Deadline>,
    ) -> Machine {
        let at = |relative: &str| {
            let path = root.join(relative.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            path
        };
        std::fs::write(
            at(crate::settings::FILE),
            format!("project office\nmachine gw\n{lines}"),
        )
        .expect("written");
        std::fs::create_dir_all(root.join(crate::machine::RESTART)).expect("made");
        let machine = Machine::under(root);
        for reason in reasons {
            if *reason == Restart::Trial {
                machine.restart_for(*reason, "left").expect("left");
            } else {
                machine
                    .restart_into(*reason, &waiting(deadline))
                    .expect("left");
            }
        }
        machine
    }

    /// The version written of the tests, `20261213t1200z`, by `deadline`.
    fn waiting(deadline: Option<crate::deadline::Deadline>) -> Waiting {
        Waiting {
            version: "20261213t1200z".to_owned(),
            deadline,
        }
    }

    /// A security-critical version's deadline, in 2027.
    fn critical() -> crate::deadline::Deadline {
        crate::deadline::Deadline {
            at: jiff::Timestamp::constant(1_798_761_600, 0),
        }
    }

    #[test]
    fn a_version_on_trial_starts_the_machine_again_at_once() {
        // Technique: equivalence partitioning over the reasons left --
        // a version on trial, beside a version written or alone; oracle:
        // decision 0067 (a boot that did not complete falls back at
        // once) and the coordinator's ruling of 2026-12-26 (with the
        // trial's reason the program ends at once). No bus is there:
        // nothing is read of logind, and nothing asked.
        for reasons in [&[Restart::Trial][..], &[Restart::Written, Restart::Trial]] {
            let root = tempfile::tempdir().expect("a directory");
            let machine = machine(root.path(), "", reasons, None);
            assert_eq!(restart(&machine, "unix:path=/nonexistent/bus"), 0);
        }
    }

    #[test]
    fn reasons_that_do_not_read_end_in_a_failure_that_starts_nothing() {
        // Technique: equivalence partitioning over the reasons -- a
        // directory that is not there; a version written's reason whose
        // lines are no version and deadline -- each a failure, said,
        // which systemd counts no success, so the machine is not started
        // again; oracle: systemd.unit(5) (`OnSuccess=` on a success
        // alone). An empty one is waited on
        // (`a_reason_taken_away_while_the_run_waits_...`).
        let root = tempfile::tempdir().expect("a directory");
        let none = Machine::under(root.path());
        assert!(none.restarts().is_err(), "no directory to list");
        assert_eq!(restart(&none, "unix:path=/nonexistent/bus"), 1);
        let root = tempfile::tempdir().expect("a directory");
        let garbled = machine(root.path(), "restart unattended\n", &[], None);
        std::fs::write(
            root.path()
                .join(crate::machine::RESTART)
                .join(Restart::Written.file()),
            "20261213t1200z is written\n",
        )
        .expect("left");
        assert_eq!(restart(&garbled, "unix:path=/nonexistent/bus"), 1);
    }

    #[test]
    fn a_logind_out_of_reach_ends_the_run_in_a_failure_for_systemd_to_start_it_again() {
        // Technique: error guessing -- a version written, and no bus at
        // the address: the run fails, restarting nothing, and its unit's
        // `Restart=on-failure` starts it again. Oracle: the review of
        // 2026-12-26 (the program keeps no pause of its own).
        let root = tempfile::tempdir().expect("a directory");
        let written = machine(
            root.path(),
            "restart unattended\n",
            &[Restart::Written],
            None,
        );
        assert_eq!(restart(&written, "unix:path=/nonexistent/bus"), 1);
    }

    #[test]
    fn what_a_restart_is_decided_by_is_read_from_the_settings_and_the_version_written() {
        // Technique: equivalence partitioning over what is there to read,
        // each missing piece refused with why; oracle: M9.63 (the device
        // restarts by the deadline its signed manifest says, which the
        // writer left with the version's reason) and D-20261229-2152-4 (a
        // deadline for a security-critical version alone).
        let read = |lines: &str, reasons: &[Restart], deadline| {
            let root = tempfile::tempdir().expect("a directory");
            restarting(&machine(root.path(), lines, reasons, deadline))
        };
        for (lines, policy) in [
            ("restart session\n", crate::restart::Policy::Session),
            ("restart unattended\n", crate::restart::Policy::Unattended),
        ] {
            for reason in [Restart::Written, Restart::Risked] {
                for deadline in [Some(critical()), None] {
                    assert_eq!(
                        read(lines, &[reason], deadline).expect("read"),
                        crate::restart::logind::Restarting { policy, deadline }
                    );
                }
            }
        }
        for (lines, reasons, why) in [
            ("", &[Restart::Written][..], "say no `restart`"),
            (
                "restart unattended\n",
                &[],
                "no reason of a version written is left",
            ),
            (
                "colour blue\n",
                &[Restart::Written],
                "the update's settings do not read",
            ),
            (
                "restart daily 02:00-04:00\n",
                &[Restart::Written],
                "the update's settings do not read",
            ),
        ] {
            let refused = atomos_error::said(&read(lines, reasons, None).expect_err("refused"));
            assert!(refused.contains(why), "{refused}");
        }
        // Where what it restarts by does not read, it says so and fails
        // its unit, which starts the machine again for no failure.
        let root = tempfile::tempdir().expect("a directory");
        let unread = machine(root.path(), "", &[Restart::Written], Some(critical()));
        assert_eq!(restart(&unread, "unix:path=/nonexistent/bus"), 1);
    }

    #[test]
    fn a_version_written_whose_reason_says_no_version_and_deadline_is_no_deadline() {
        // Technique: error guessing -- the written version's reason in
        // another form: free text, a version of no form, a deadline of
        // no form, the urgency it once carried. Oracle: M9.63 (the device
        // restarts by the deadline its signed manifest says, as its writer
        // left it, and by nothing else).
        for (left, why) in [
            (
                "20261213t1200z is written\n",
                "does not say a version written",
            ),
            (
                "version 20261213T1200Z\ndeadline 20270101t0000z\n",
                "line 1 of",
            ),
            (
                "version 20261213t1200z\ndeadline soon\n",
                "says no deadline",
            ),
            (
                "version 20261213t1200z\ndeadline 20270101t0000z ordinary\n",
                "says no deadline",
            ),
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let machine = machine(root.path(), "restart unattended\n", &[], None);
            std::fs::write(
                root.path()
                    .join(crate::machine::RESTART)
                    .join(Restart::Written.file()),
                left,
            )
            .expect("left");
            let refused = atomos_error::said(&restarting(&machine).expect_err("refused"));
            assert!(refused.contains(why), "{left:?}: {refused}");
        }
    }

    #[test]
    fn the_report_says_the_version_written_and_not_yet_run() {
        // Requirement: M9.63 reading 5 -- the pending version and its
        // deadline in the machine's report. Technique: equivalence
        // partitioning over the reasons -- none; a version written's, of a
        // deadline and of none; the trial's alone. Oracle: the reason the
        // writer left.
        let root = tempfile::tempdir().expect("a directory");
        let nothing = machine(root.path(), "", &[], None);
        assert_eq!(pending(&nothing).expect("read"), None);
        let root = tempfile::tempdir().expect("a directory");
        let trial = machine(root.path(), "", &[Restart::Trial], None);
        assert_eq!(pending(&trial).expect("read"), None);
        for deadline in [Some(critical()), None] {
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(root.path(), "", &[Restart::Written], deadline);
            let mark = root.path().join(crate::machine::WAITING);
            std::fs::create_dir_all(mark.parent().expect("its directory")).expect("made");
            written.wait_marked().expect("marked");
            assert_eq!(
                pending(&written).expect("read"),
                Some(crate::report::Pending {
                    version: "20261213t1200z".to_owned(),
                    deadline,
                    waited: crate::report::Waited::For,
                })
            );
        }
        // Requirement: the coordinator's choice A of 2027-01-01 -- a
        // version written whose wait did not mark that it waits is said
        // not waited for, with what the machine's journal holds of the
        // wait: here nothing, in a journal of another unit's lines; and,
        // where the journal's directory is not named, why no words are
        // said.
        let root = tempfile::tempdir().expect("a directory");
        let unwaited = machine(root.path(), "", &[Restart::Written], None);
        let read = |machine: &Machine| match pending(machine).expect("read") {
            Some(crate::report::Pending {
                waited: crate::report::Waited::Not(said),
                ..
            }) => said,
            other => panic!("not said unwaited: {other:?}"),
        };
        let unnamed = read(&unwaited);
        assert!(
            unnamed.starts_with("its words were not read: ")
                && unnamed.contains("etc/machine-id does not read"),
            "{unnamed}"
        );
        std::fs::create_dir_all(root.path().join("etc")).expect("made");
        std::fs::write(
            root.path().join("etc/machine-id"),
            "0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5\n",
        )
        .expect("named");
        let journal = root
            .path()
            .join("var/log/journal/0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5");
        std::fs::create_dir_all(&journal).expect("made");
        std::fs::write(journal.join("system.journal"), atomos_testkit::stepped::SET).expect("laid");
        assert_eq!(
            read(&unwaited),
            "the machine's journal holds nothing of it since the version was written"
        );
        // A reason that does not read: said, as the report fails.
        let root = tempfile::tempdir().expect("a directory");
        let unread = machine(root.path(), "", &[], None);
        std::fs::write(
            root.path()
                .join(crate::machine::RESTART)
                .join(Restart::Written.file()),
            "20261213t1200z is written\n",
        )
        .expect("left");
        let refused = atomos_error::said(&pending(&unread).expect_err("refused"));
        assert!(
            refused.contains("does not say a version written"),
            "{refused}"
        );
    }

    /// A logind of the test's own on a system bus of the test's own,
    /// on a thread: nobody's session, and an inhibitor held where
    /// `held` says until it is first read, then let go -- `meanwhile`
    /// done first -- with a change announced where `announced` says.
    /// Every method asked of it is what the thread ends with, once
    /// nothing is asked any more; it answers each but `ListSessions` as a
    /// `Get` of `BlockInhibited`.
    fn logind(
        bus: &atomos_testkit::bus::Bus,
        (held, announced): (bool, bool),
        meanwhile: impl FnOnce() + Send + 'static,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use atomos_dbus::connection::Connection;
        use atomos_dbus::message::{Kind, Message};
        use atomos_dbus::signature::Type;
        use atomos_dbus::specified::PROPERTIES;
        use atomos_dbus::value::{Array, Value};
        use atomos_testkit::timeout::Timeout;

        use crate::restart::logind::{LOGIND, MANAGER, MANAGER_PATH};

        let mut logind =
            Connection::open(bus.address(), Timeout::Answer.duration()).expect("connected");
        logind
            .request_name(
                const {
                    atomos_namespace::ReverseDomainName::standard(
                        atomos_namespace::Standard::FreeDesktop,
                        LOGIND,
                    )
                },
                0,
                Timeout::Answer.duration(),
            )
            .expect("logind's name");
        std::thread::spawn(move || {
            let mut asked = Vec::new();
            let mut held = held;
            let mut meanwhile: Box<dyn FnOnce() + Send> = Box::new(meanwhile);
            while let Ok(Some(call)) = logind.receive(Timeout::Answer.duration()) {
                if call.kind() != Kind::MethodCall {
                    continue;
                }
                let member = call
                    .member()
                    .map_or_else(String::new, |member| member.as_ref().to_owned());
                asked.push(member.clone());
                let body = match member.as_str() {
                    "ListSessions" => vec![Value::Array(
                        Array::new(
                            Type::Struct(vec![
                                Type::String,
                                Type::Uint32,
                                Type::String,
                                Type::String,
                                Type::ObjectPath,
                            ]),
                            Vec::new(),
                        )
                        .expect("an array"),
                    )],
                    "Get" if held => {
                        held = false;
                        std::mem::replace(&mut meanwhile, Box::new(|| ()))();
                        let changed =
                            Message::signal(MANAGER_PATH, PROPERTIES, "PropertiesChanged")
                                .and_then(|signal| {
                                    signal.with_body(vec![
                                        MANAGER.word().into(),
                                        Value::Array(
                                            Array::new(
                                                Type::DictEntry(
                                                    Box::new(Type::String),
                                                    Box::new(Type::Variant),
                                                ),
                                                Vec::new(),
                                            )
                                            .expect("an array"),
                                        ),
                                        Value::Array(
                                            Array::new(Type::String, vec!["BlockInhibited".into()])
                                                .expect("an array"),
                                        ),
                                    ])
                                })
                                .expect("a signal");
                        if announced {
                            logind
                                .send(&changed, Timeout::Answer.duration())
                                .expect("sent");
                        }
                        vec![Value::Variant(Box::new("shutdown".into()))]
                    }
                    _ => vec![Value::Variant(Box::new("".into()))],
                };
                let answer = Message::method_return(&call)
                    .and_then(|answer| answer.with_body(body))
                    .expect("an answer");
                logind
                    .send(&answer, Timeout::Answer.duration())
                    .expect("answered");
            }
            asked
        })
    }

    /// The system bus of a test, logind's name its own.
    fn system_bus(name: &str) -> atomos_testkit::bus::Bus {
        atomos_testkit::bus::Bus::configured(
            name,
            atomos_testkit::bus::Configuration::system().owning(crate::restart::logind::LOGIND),
        )
    }

    #[test]
    fn a_version_written_ends_the_run_in_success_at_its_moment_asking_nothing() {
        // Technique: the program's one success for a version written,
        // against a logind of the test's own that keeps nobody's session
        // and no inhibitor. Oracle: M9.63 (nobody there: the
        // restart at once) and the coordinator's ruling of
        // 2026-12-26 (it ends 0, and systemd restarts the machine as its
        // unit succeeds; it never asks logind or systemd's manager).
        let bus = system_bus("update-restart-ends");
        let answering = logind(&bus, (false, false), || {});
        let root = tempfile::tempdir().expect("a directory");
        let written = machine(
            root.path(),
            "restart unattended\n",
            &[Restart::Written],
            None,
        );
        assert_eq!(restart(&written, bus.address()), 0);
        drop(bus);
        assert_eq!(
            answering.join().expect("logind answered"),
            ["ListSessions", "Get"]
        );
    }

    /// A version written whose restart an inhibitor holds, run against
    /// the test's logind on a bus named `name`, which announces the
    /// inhibitor let go where `announced` says: while the run waits a
    /// later push's writer takes the reason away as it begins to
    /// overwrite the version, the run reads the reasons anew and finds
    /// none, and only then the writer leaves the reason of the version
    /// it wrote -- what the run ends with, and every method it asked of
    /// logind.
    fn taken_away_and_left_again(name: &str, announced: bool) -> (u8, Vec<String>) {
        use atomos_event_loop::{EventLoop, FileChange, FileWatch};
        use atomos_testkit::timeout::Timeout;

        let bus = system_bus(name);
        let root = tempfile::tempdir().expect("a directory");
        let written = machine(
            root.path(),
            "restart unattended\n",
            &[Restart::Written],
            None,
        );
        let directory = root.path().join(crate::machine::RESTART);
        let taker = Machine::under(root.path());
        let (cleared, handed) = std::sync::mpsc::channel();
        let (listed, both) = std::sync::mpsc::channel();
        let answering = logind(&bus, (true, announced), move || {
            // Each listing of the directory ended from here on, on a loop
            // of its own: the writer's own as it takes the reasons away,
            // then the run's. The run waits for this answer meanwhile.
            std::thread::spawn(move || {
                // The listings told, and whether a dispatch told anything.
                let mut events = EventLoop::<(usize, bool)>::new().expect("a loop");
                events
                    .handle()
                    .insert_source(
                        FileWatch::directory_with_reads(&directory).expect("watched"),
                        |change, (listings, told): &mut (usize, bool)| {
                            *told = true;
                            if change == FileChange::Listed {
                                *listings += 1;
                            }
                        },
                    )
                    .expect("watched");
                taker.restart_cleared().expect("taken away");
                cleared.send(()).expect("the answer waits");
                // Until both are told, or for three answers' time without
                // a change -- the main thread's own bound -- however
                // slowly a loaded machine lets the run list anew.
                let mut state = (0, false);
                let mut silent = 0;
                while state.0 < 2 && silent < 3 {
                    state.1 = false;
                    events
                        .dispatch(Some(Timeout::Answer.duration()), &mut state)
                        .expect("waited");
                    if !state.1 {
                        silent += 1;
                    }
                }
                let _ = listed.send(state.0);
            });
            handed
                .recv_timeout(Timeout::Answer.duration())
                .expect("taken away while the run waits");
        });
        let address = bus.address().to_owned();
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(restart(&written, &address));
        });
        assert_eq!(
            both.recv_timeout(Timeout::Answer.duration() * 3)
                .expect("the listings waited for"),
            2,
            "the run lists the reasons anew within an answer's time"
        );
        Machine::under(root.path())
            .restart_into(Restart::Written, &waiting(None))
            .expect("left");
        let status = ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("the run ended");
        drop(bus);
        (status, answering.join().expect("logind answered"))
    }

    #[test]
    fn a_reason_taken_away_while_the_run_waits_is_waited_for_and_the_version_then_written_decided()
    {
        // Technique: state transition -- an inhibitor holds the restart,
        // and while the run waits a second push's writer takes the
        // reason away as it begins to overwrite the version, and the
        // inhibitor is let go, a change logind announces: the change of
        // the reasons comes first, the run reads them anew, finds none,
        // and waits -- neither failing nor asking logind -- until the
        // writer leaves the reason of the version it wrote, which it
        // decides then: nobody there, nothing held, at once. Oracle:
        // decision 0067 as amended 2026-12-29 (the deadline and the
        // warning kept over a version written later), and
        // systemd.unit(5).
        assert_eq!(
            taken_away_and_left_again("update-restart-taken-away", true),
            (
                0,
                ["ListSessions", "Get", "ListSessions", "Get"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
    }

    #[test]
    fn a_change_of_the_reasons_while_the_run_waits_wakes_it_to_decide_anew() {
        // Technique: state transition -- an inhibitor holds the restart,
        // nothing of logind's changes, and while the run waits a later
        // push's writer takes the reason away as it begins to write:
        // the change of the reasons' directory alone wakes the run,
        // which would otherwise wait for the inhibitor's release, and it
        // decides anew once the writer left its version's reason.
        // Oracle: inotify(7) (a listing ended, as the event loop's
        // `FileWatch` tells it) and the review of 2026-12-26.
        assert_eq!(
            taken_away_and_left_again("update-restart-reasons-changed", false),
            (
                0,
                ["ListSessions", "Get", "ListSessions", "Get"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
    }
}
