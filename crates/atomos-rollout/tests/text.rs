// SPDX-License-Identifier: Apache-2.0

//! A plan's text: its one way of being written, read back the same, and
//! every line that is not its own refused by its number.

mod common;

use atomos_rollout::fleet::{Member, Presence};
use atomos_rollout::plan::{WavePlan, plan};
use atomos_rollout::profile::Profile;
use atomos_rollout::text::{Error, FIRST_LINE, read};
use proptest::prelude::*;

use common::{
    NEWER, TARGET, clustered, fleet, fleets, machine, patch, present, versions, with_roles,
};

/// A plan of every kind of wave and line: a canary, a site's wave, the
/// plane's, a machine on the version and machines left for each reason.
fn of_every_kind() -> WavePlan {
    let database = |name: &str, presence| {
        clustered(
            present(machine(name, "databases", "HP-800-G9", "berlin"), presence),
            "postgres",
        )
    };
    let members = vec![
        database("db-1", Presence::InUse),
        database("db-2", Presence::Absent),
        present(
            machine("laptop-2", "laptops", "20XW0001GE", "berlin"),
            Presence::Idle,
        ),
        with_roles(
            clustered(
                machine("gw-a", "gateways", "HP-800-G9", "berlin"),
                "gateway",
            ),
            &["router", "files"],
        ),
        clustered(
            present(
                machine("gw-b", "gateways", "HP-800-G9", "berlin"),
                Presence::Idle,
            ),
            "gateway",
        ),
        Member {
            runs: TARGET.to_owned(),
            ..machine("desk-1", "desks", "21HM0042GE", "berlin")
        },
        present(
            machine("laptop-1", "laptops", "20XW0001GE", "berlin"),
            Presence::Absent,
        ),
        Member {
            plane: true,
            ..machine("plane", "plane", "HP-800-G9", "berlin")
        },
        Member {
            runs: NEWER.to_owned(),
            ..machine("desk-0", "desks", "21HM0042GE", "berlin")
        },
    ];
    plan(&patch(), &fleet(&["berlin"], members), Profile::Emergency).expect("a plan")
}

/// The text of [`of_every_kind`], line by line.
const TEXT: &str = "atomos wave plan
version 20261225T0600Z
change patch
profile emergency
deadline restart_within_exploited
arrival 3600
halts fell-back claim-fails unseen missed-arrival late-restart unplanned-version
wave 1 canary window 3600
machine gw-a runs 20261201T0000Z image gateways site berlin cluster gateway roles files,router presence in-use plane no
vendor LENOVO
product HP-800-G9
wave 2 site berlin window 3600
machine gw-b runs 20261201T0000Z image gateways site berlin cluster gateway roles - presence idle plane no
vendor LENOVO
product HP-800-G9
wave 3 plane window 3600
machine plane runs 20261201T0000Z image plane site berlin cluster - roles - presence in-use plane yes
vendor LENOVO
product HP-800-G9
already
machine desk-1 runs 20261225T0600Z image desks site berlin cluster - roles - presence in-use plane no
vendor LENOVO
product 21HM0042GE
left newer
machine desk-0 runs 20261226T0000Z image desks site berlin cluster - roles - presence in-use plane no
vendor LENOVO
product 21HM0042GE
left absent
machine db-2 runs 20261201T0000Z image databases site berlin cluster postgres roles - presence absent plane no
vendor LENOVO
product HP-800-G9
machine laptop-1 runs 20261201T0000Z image laptops site berlin cluster - roles - presence absent plane no
vendor LENOVO
product 20XW0001GE
left uncovered
machine laptop-2 runs 20261201T0000Z image laptops site berlin cluster - roles - presence idle plane no
vendor LENOVO
product 20XW0001GE
left quorum
machine db-1 runs 20261201T0000Z image databases site berlin cluster postgres roles - presence in-use plane no
vendor LENOVO
product HP-800-G9
";

/// Verifies: REQ-UPDATE-217. Technique: scenario. Oracle: specification.
#[test]
fn a_plan_is_written_in_its_one_way_and_read_back_as_itself() {
    let planned = of_every_kind();
    assert_eq!(planned.text(), TEXT);
    assert_eq!(read(TEXT.as_bytes()), Ok(planned));
}

/// Verifies: REQ-UPDATE-217. Technique: boundary. Oracle: specification.
#[test]
fn a_plan_with_no_machine_on_the_version_or_left_writes_neither_heading() {
    let planned = plan(
        &patch(),
        &fleet(
            &["berlin"],
            vec![machine("desk-1", "desks", "21HM0042GE", "berlin")],
        ),
        Profile::Normal,
    )
    .expect("a plan");
    let text = "atomos wave plan\nversion 20261225T0600Z\nchange patch\nprofile normal\n\
                deadline restart_within\narrival 3600\n\
                halts fell-back claim-fails unseen missed-arrival late-restart \
                unplanned-version\n\
                wave 1 canary window 86400\n\
                machine desk-1 runs 20261201T0000Z image desks site berlin cluster - roles - \
                presence in-use plane no\nvendor LENOVO\nproduct 21HM0042GE\n";
    assert_eq!(planned.text(), text);
    assert_eq!(read(text.as_bytes()), Ok(planned));
}

/// Verifies: REQ-UPDATE-217. Technique: scenario. Oracle: approved.
#[test]
fn a_plan_is_named_by_the_sha_256_of_its_text() {
    // Computed apart from atomos, over the text above.
    let digest = atomos_update::manifest::sha256(
        "959d939abcf9d5ae0af1de9f8655a28c019bc03b81228c0c7fb8b76d56d36868",
    );
    assert_eq!(Some(of_every_kind().digest()), digest);
}

/// `TEXT` with its line `number` (from one) replaced by `line`, or taken
/// away where `line` is `None`.
fn changed(number: usize, line: Option<&str>) -> String {
    let mut lines: Vec<&str> = TEXT.lines().collect();
    match line {
        Some(line) => lines[number - 1] = line,
        None => {
            lines.remove(number - 1);
        }
    }
    lines.join("\n") + "\n"
}

/// `TEXT` with its waves taken away: its headings, then what is already
/// on the version and what is left.
fn without_waves() -> String {
    let lines: Vec<&str> = TEXT.lines().collect();
    lines[..7].join("\n") + "\n" + &lines[19..].join("\n") + "\n"
}

/// The number of the line `text` is refused at.
fn refused_at(text: &str) -> usize {
    match read(text.as_bytes()) {
        Err(Error::Line { line, .. }) => line,
        other => panic!("{text}\nread as {other:?}"),
    }
}

/// Verifies: REQ-UPDATE-217. Technique: syntax. Oracle: specification.
#[test]
fn a_heading_line_that_is_not_its_own_is_refused_by_its_number() {
    let cases = [
        (changed(1, Some("atomos wave plan 2")), 1),
        (changed(2, Some("version tomorrow")), 2),
        (changed(2, Some("version")), 2),
        (changed(3, Some("change minor")), 3),
        (changed(4, Some("profile urgent")), 4),
        (changed(5, Some("deadline restart_within")), 5),
        (changed(6, Some("arrival 03600")), 6),
        (changed(6, Some("arrival -1")), 6),
        // Another arrival than the one, a window not the profile's.
        (changed(6, Some("arrival 7200")), 6),
        (changed(6, Some("arrival 0")), 6),
        (changed(8, Some("wave 1 canary window 86400")), 8),
        (changed(12, Some("wave 2 site berlin window 0")), 12),
        (changed(7, Some("halts fell-back")), 7),
        (changed(8, Some("wave 2 canary window 3600")), 8),
        (changed(8, Some("wave 1 canary window 1h")), 8),
        (changed(8, Some("wave 1 everyone window 3600")), 8),
        (changed(8, Some("wave 1 site Berlin window 3600")), 8),
        // A wave without a machine.
        (changed(9, Some("wave 2 site berlin window 3600")), 9),
        // A machine named twice.
        (changed(13, Some(TEXT.lines().nth(8).expect("line 9"))), 13),
        // A heading that is none, headings out of their order, and one
        // after the end.
        (changed(24, Some("left")), 24),
        (changed(20, Some("left absent")), 24),
        (changed(24, Some("left quorum")), 28),
        (changed(28, Some("left newer")), 28),
        (TEXT.to_owned() + "already\n", 43),
        // No wave at all.
        (without_waves(), 8),
    ];
    for (text, line) in cases {
        assert_eq!(refused_at(&text), line, "{text}");
    }
}

/// Verifies: REQ-UPDATE-217. Technique: syntax. Oracle: specification.
#[test]
fn a_machine_s_line_that_is_not_its_own_is_refused_by_its_number() {
    let first = TEXT.lines().nth(8).expect("line 9");
    // Line 9 with `from` in place of `to`.
    let machine = |from: &str, to: &str| changed(9, Some(&first.replace(from, to)));
    let cases = [
        (changed(9, Some("machine gw-a")), 9),
        (machine("gw-a", "GW-A"), 9),
        (machine("runs 20261201T0000Z", "runs then"), 9),
        (machine("image gateways", "image -"), 9),
        (machine("site berlin", "site -"), 9),
        (machine("cluster gateway", "cluster Gateway"), 9),
        (machine("files,router", "router,files"), 9),
        (machine("files,router", "files,files"), 9),
        (machine("files,router", "files,Router"), 9),
        (machine("presence in-use", "presence away"), 9),
        (machine("plane no", "plane maybe"), 9),
        (changed(10, Some("vendor ")), 10),
        (changed(10, Some("vendor  LENOVO")), 10),
        (changed(11, Some("product HP-800-G9 ")), 11),
        (changed(11, Some("model HP-800-G9")), 11),
    ];
    for (text, line) in cases {
        assert_eq!(refused_at(&text), line, "{text}");
    }
}

/// Verifies: REQ-UPDATE-217. Technique: syntax. Oracle: specification.
#[test]
fn what_is_not_text_or_ends_within_a_line_is_refused() {
    assert_eq!(read(&[0xff, 0xfe]), Err(Error::Text));
    assert_eq!(Error::Text.to_string(), "the plan is not text");
    assert_eq!(refused_at(TEXT.trim_end_matches('\n')), 42);
    assert_eq!(refused_at(""), 1);
    let said = read(b"atomos plan\n").expect_err("refused").to_string();
    assert_eq!(
        said,
        format!("line 1 of the plan is not the format's name, `{FIRST_LINE}`")
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-UPDATE-217. Technique: property. Oracle: relation.
    #[test]
    fn every_generated_plan_reads_back_as_itself_and_is_written_again_byte_for_byte(
        fleet in fleets(16),
        version in versions(),
        emergency in any::<bool>(),
    ) {
        let profile = if emergency { Profile::Emergency } else { Profile::Normal };
        if let Ok(planned) = plan(&version, &fleet, profile) {
            let text = planned.text();
            let read = read(text.as_bytes());
            prop_assert_eq!(read.as_ref(), Ok(&planned));
            prop_assert_eq!(read.map(|again| again.text()), Ok(text));
        }
    }

    /// Verifies: REQ-UPDATE-217. Technique: property. Oracle: invariant.
    #[test]
    fn a_plan_s_text_changed_in_one_byte_is_refused_or_read_as_its_one_text(
        fleet in fleets(12),
        version in versions(),
        at in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
    ) {
        if let Ok(planned) = plan(&version, &fleet, Profile::Normal) {
            let mut bytes = planned.text().into_bytes();
            let at = at.index(bytes.len());
            bytes[at] = byte;
            if let Ok(again) = read(&bytes) {
                let text = again.text();
                prop_assert_eq!(text.as_bytes(), bytes.as_slice());
            }
        }
    }

    /// Verifies: REQ-UPDATE-217. Technique: property. Oracle: invariant.
    #[test]
    fn any_bytes_read_as_a_plan_are_its_one_text(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(planned) = read(&bytes) {
            let text = planned.text();
            prop_assert_eq!(text.as_bytes(), bytes.as_slice());
        }
    }
}
