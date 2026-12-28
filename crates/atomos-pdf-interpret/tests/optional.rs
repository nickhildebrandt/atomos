// SPDX-License-Identifier: Apache-2.0

//! Optional content by its membership dictionaries: the policies over
//! their groups, the visibility expressions and their bound on depth, the
//! default configuration's base state, and a membership the file lacks.

mod common;

use atomos_paint::list::Kind;
use atomos_pdf_interpret::Purpose;
use atomos_pdf_syntax::diagnostic::Code;

use common::{Pdf, interpreted, interpreted_with, walk};

/// The number of the optional content group that is on.
const ON: u32 = 5;

/// The number of the optional content group that is off.
const OFF: u32 = 6;

/// A page whose first square is marked as optional content of the object
/// `membership` (a membership dictionary, object 7), groups 5 on and 6
/// off by the default configuration `configuration`, the second square
/// always drawn.
fn grouped_page(membership: &str, configuration: &str) -> Pdf {
    let mut pdf = Pdf::page(
        b"/OC /m BDC 0 0 1 1 re f EMC 0 0 2 2 re f",
        "/Resources << /Properties << /m 7 0 R >> >>",
    );
    pdf.catalogue = format!("/OCProperties << /OCGs [5 0 R 6 0 R] /D << {configuration} >> >>");
    pdf.object(b"<< /Type /OCG /Name (on) >>");
    pdf.object(b"<< /Type /OCG /Name (off) >>");
    pdf.object(membership.as_bytes());
    pdf
}

/// Whether `pdf`'s optional square is drawn, for the screen; its findings
/// must be none.
fn shown(pdf: &Pdf) -> bool {
    let interpretation = interpreted(pdf);
    assert_eq!(
        interpretation
            .findings
            .kept()
            .iter()
            .map(|finding| finding.code)
            .collect::<Vec<Code>>(),
        []
    );
    let fills = walk(&interpretation.list.items)
        .iter()
        .filter(|(_, item)| matches!(item.kind, Kind::Fill { .. }))
        .count();
    match fills {
        2 => true,
        1 => false,
        other => panic!("the optional square and the other, not {other} fills"),
    }
}

/// A membership dictionary of `groups` under the policy `policy`.
fn policy(groups: &str, policy: &str) -> String {
    format!("<< /Type /OCMD /OCGs {groups} {policy} >>")
}

/// Verifies: REQ-PDF-244. Technique: decision table (the policy `AnyOn`,
/// `AllOn`, `AnyOff`, `AllOff` or none, by the groups' states: one on and
/// one off, both on, both off). Oracle: specification (ISO 32000-2
/// section 8.11.2.2, Table 97: `/P`, default `AnyOn`).
#[test]
fn a_membership_is_visible_by_its_policy_over_its_groups() {
    let mixed = format!("[{ON} 0 R {OFF} 0 R]");
    let both_on = format!("[{ON} 0 R {ON} 0 R]");
    let both_off = format!("[{OFF} 0 R {OFF} 0 R]");
    for (groups, rule, visible) in [
        (&mixed, "", true),
        (&both_off, "", false),
        (&mixed, "/P /AnyOn", true),
        (&both_off, "/P /AnyOn", false),
        (&mixed, "/P /AllOn", false),
        (&both_on, "/P /AllOn", true),
        (&mixed, "/P /AnyOff", true),
        (&both_on, "/P /AnyOff", false),
        (&mixed, "/P /AllOff", false),
        (&both_off, "/P /AllOff", true),
        (&both_off, "/P /Unknown", false),
    ] {
        let pdf = grouped_page(&policy(groups, rule), &format!("/OFF [{OFF} 0 R]"));
        assert_eq!(shown(&pdf), visible, "{groups} {rule}");
    }
}

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (`/OCGs` a
/// single group rather than an array; no groups; an empty array). Oracle:
/// specification (section 8.11.2.2, Table 97: `/OCGs` a dictionary or an
/// array; a membership of no groups has no effect on visibility).
#[test]
fn a_membership_of_one_group_or_none() {
    for (groups, rule, visible) in [
        (format!("{OFF} 0 R"), "/P /AllOn", false),
        (format!("{ON} 0 R"), "/P /AllOn", true),
        ("[]".to_owned(), "/P /AllOn", true),
        (String::new(), "/P /AllOff", true),
    ] {
        let membership = if groups.is_empty() {
            format!("<< /Type /OCMD {rule} >>")
        } else {
            policy(&groups, rule)
        };
        let pdf = grouped_page(&membership, &format!("/OFF [{OFF} 0 R]"));
        assert_eq!(shown(&pdf), visible, "{membership}");
    }
}

/// Verifies: REQ-PDF-244. Technique: decision table (`And`, `Or`, `Not`
/// over groups on and off, nested) and equivalence partitioning (an
/// expression over the policy). Oracle: specification (section 8.11.2.2,
/// Table 97: `/VE` an array of a logical operator and its operands, groups
/// or expressions; where present it is used instead of `/OCGs` and `/P`).
#[test]
fn a_visibility_expression_decides_by_its_logic() {
    let (on, off) = (format!("{ON} 0 R"), format!("{OFF} 0 R"));
    for (expression, visible) in [
        (format!("[/And {on} {off}]"), false),
        (format!("[/And {on} {on}]"), true),
        (format!("[/Or {on} {off}]"), true),
        (format!("[/Or {off} {off}]"), false),
        (format!("[/Not {off}]"), true),
        (format!("[/Not {on}]"), false),
        (format!("[/And {on} [/Not {off}]]"), true),
        (format!("[/Or {off} [/Not {on}]]"), false),
        (format!("[/Or {off} [/And {on} [/Not {off}]]]"), true),
    ] {
        let membership = format!("<< /Type /OCMD /VE {expression} /OCGs [{on}] /P /AllOn >>");
        let pdf = grouped_page(&membership, &format!("/OFF [{off}]"));
        assert_eq!(shown(&pdf), visible, "{expression}");
    }
}

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (an unknown
/// operator; an operand neither a group nor an expression; no operator;
/// `Not` without an operand; an unknown operator nested). Oracle:
/// specification (section 8.11.2.2: an expression that cannot be read
/// makes no content invisible, the crate's rule that a membership that
/// cannot be read is visible, as section 8.11.2.1 has unknown groups
/// visible).
#[test]
fn a_visibility_expression_that_cannot_be_read_is_visible() {
    let off = format!("{OFF} 0 R");
    for expression in [
        format!("[/Xor {off}]"),
        format!("[/And {off} 1]"),
        format!("[/And {off} /Name]"),
        "[]".to_owned(),
        format!("[{off}]"),
        "[/Not]".to_owned(),
        format!("[/And [/Xor {off}] {off}]"),
    ] {
        let membership = format!("<< /Type /OCMD /VE {expression} >>");
        let pdf = grouped_page(&membership, &format!("/OFF [{off}]"));
        assert!(shown(&pdf), "{expression}");
    }
}

/// An expression of `levels` arrays, each `/And` over the next, the
/// innermost over group 6 (off).
fn nested(levels: usize) -> String {
    let mut expression = format!("[/And {OFF} 0 R]");
    for _ in 1..levels {
        expression = format!("[/And {expression}]");
    }
    expression
}

/// Verifies: REQ-PDF-244. Technique: boundary value analysis (an
/// expression 32 levels deep, `EXPRESSION_DEPTH`, and one deeper).
/// Oracle: specification (the crate's bound: an expression is read 32
/// levels deep; one deeper cannot be read, and is visible).
#[test]
fn a_visibility_expression_past_its_depth_is_visible() {
    for (levels, visible) in [(32, false), (33, true)] {
        let membership = format!("<< /Type /OCMD /VE {} >>", nested(levels));
        let pdf = grouped_page(&membership, &format!("/OFF [{OFF} 0 R]"));
        assert_eq!(shown(&pdf), visible, "{levels} levels");
    }
}

/// Verifies: REQ-PDF-244. Technique: decision table (`/BaseState` `OFF`,
/// `ON`, `Unchanged` or none, by `/ON` naming the group or not). Oracle:
/// specification (section 8.11.4.3, Table 99: `/BaseState` sets every
/// group's state first, `/ON` and `/OFF` then; `Unchanged` in the default
/// configuration is `ON`).
#[test]
fn the_base_state_sets_every_group_before_on_and_off() {
    for (base, on, visible) in [
        ("/BaseState /OFF", "", false),
        ("/BaseState /OFF", "/ON [6 0 R]", true),
        ("/BaseState /ON", "", true),
        ("/BaseState /Unchanged", "", true),
        ("", "/ON [6 0 R]", true),
    ] {
        let pdf = grouped_page(
            &policy(&format!("[{OFF} 0 R]"), "/P /AllOn"),
            &format!("{base} {on}"),
        );
        assert_eq!(shown(&pdf), visible, "{base} {on}");
    }
}

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (a group of
/// the event whose usage dictionary lists another category; a membership
/// of a group a usage application turned on). Oracle: specification
/// (section 8.11.4.4: a usage application dictionary applies to the
/// groups of its `/OCGs` where its `/Event` is the purpose's and its
/// `/Category` names the usage; its result is what memberships see).
#[test]
fn a_usage_application_applies_only_by_its_event_and_category() {
    for (category, purpose, visible) in [
        ("[/View]", Purpose::Display, true),
        ("[/Zoom]", Purpose::Display, false),
        ("[/View]", Purpose::Print, false),
    ] {
        let mut pdf = grouped_page(
            &policy(&format!("[{OFF} 0 R]"), "/P /AllOn"),
            &format!(
                "/OFF [{OFF} 0 R] /AS [<< /Event /View /Category {category} /OCGs [{OFF} 0 R] >>]"
            ),
        );
        pdf.objects[1] =
            b"<< /Type /OCG /Name (off) /Usage << /View << /ViewState /ON >> >> >>".to_vec();
        let interpretation = interpreted_with(&pdf, purpose, common::context());
        let fills = walk(&interpretation.list.items)
            .iter()
            .filter(|(_, item)| matches!(item.kind, Kind::Fill { .. }))
            .count();
        assert_eq!(fills == 2, visible, "{category} {purpose:?}");
    }
}

/// Verifies: REQ-PDF-244. Technique: equivalence partitioning (a
/// membership that is an object the file lacks). Oracle: specification
/// (section 8.11.2.1: content whose optional content cannot be found is
/// visible, as content of an unknown group is).
#[test]
fn optional_content_of_an_object_the_file_lacks_is_visible() {
    let mut pdf = grouped_page("<< >>", "");
    pdf.page = "/Resources << /Properties << /m 99 0 R >> >>".to_owned();
    assert!(shown(&pdf));
}

/// Verifies: REQ-PDF-244. Technique: decision table (a group marked
/// directly, on or off by the default configuration, by its usage for the
/// event `OFF`, or a usage that names no state). Oracle: specification
/// (section 8.11.2.1: content of a group is visible where the group is on;
/// section 8.11.4.4: a usage application turns its groups on or off by
/// their usage's state, and leaves a group whose usage names none).
#[test]
fn a_group_marked_directly_is_visible_by_its_state() {
    for (group, usage, visible) in [
        (ON, "", true),
        (OFF, "", false),
        (ON, "/ViewState /OFF", false),
        (ON, "/Other /OFF", true),
    ] {
        let mut pdf = grouped_page(
            "<< >>",
            &format!(
                "/OFF [{OFF} 0 R] /AS [<< /Event /View /Category [/View] /OCGs [{ON} 0 R] >>]"
            ),
        );
        pdf.page = format!("/Resources << /Properties << /m {group} 0 R >> >>");
        pdf.objects[0] =
            format!("<< /Type /OCG /Name (on) /Usage << /View << {usage} >> >> >>").into_bytes();
        assert_eq!(shown(&pdf), visible, "{group} {usage}");
    }
}
