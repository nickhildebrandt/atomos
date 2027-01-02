// SPDX-License-Identifier: Apache-2.0

//! The one call: a verified chain asked of the part its anchor names,
//! every way of the decision answered with its source and moment, or with
//! why it is not known.

mod common;

use atomos_cryptography::tls::revocation::{Certificate, Moment, Reason, Source, Verdict};
use atomos_revocation_reader::list::{self, Contents, List};
use atomos_revocation_reader::standing::{Standing, Table};
use atomos_revocation_reader::{Anchor, Chain, judge};

use common::{Draws, Item, Set, build, items};

/// The log the leaf was logged in.
const LOG: [u8; 32] = [0x4c; 32];

/// A certificate whose hashes are each `byte` repeated.
fn chained(byte: u8) -> Certificate {
    Certificate {
        subject_key: [byte; 32],
        issuer_serial: [byte; 32],
        subject_and_key: [byte.wrapping_add(100); 32],
    }
}

/// A list at moments 30 and 40: OneCRL listing issuer-and-serial 7 and
/// subject-and-key 108; the filter revoking `revoked` and clearing `good`
/// of issuer 1, covering [`LOG`] from 0 to 10.
fn listed(revoked: &Item, good: &Item, filters: bool) -> List<Vec<u8>> {
    let set = Set {
        issuer: [1; 32],
        revoked: vec![revoked.clone()],
        good: vec![good.clone()],
        rank: 1,
        inverted: false,
    };
    let filter = build(vec![(LOG, 0, 10)], &[set], &mut Draws::new(5)).encoding_3();
    let written = list::write(&Contents {
        crlite_moment: Moment(30),
        onecrl_moment: Moment(40),
        issuer_serial: vec![[7; 32]],
        subject_and_key: vec![[108; 32]],
        filters: if filters {
            vec![filter.as_slice()]
        } else {
            Vec::new()
        },
    })
    .unwrap();
    List::read(written).unwrap()
}

/// Verifies: REQ-REVOCATION-11, REQ-REVOCATION-14. Technique: decision-table.
/// Oracle: specification (decision 0415 items 5 and 7, and the study's
/// table of states: listed, revoked by its source and moment; not listed
/// and covered, not revoked as of the list; not covered, no timestamp, not
/// enrolled and no list, not known with the reason).
/// A chain of the public web is revoked by OneCRL for any certificate or by
/// CRLite for its leaf, else not revoked as of the filters, else not known
/// and why.
#[test]
fn a_public_chain_is_judged_by_onecrl_then_by_crlite_or_said_unknown() {
    /// A row: the leaf, its timestamps, the chain, the list, the verdict.
    type Row<'a> = (
        &'a Item,
        &'a [([u8; 32], u64)],
        &'a [Certificate],
        &'a List<Vec<u8>>,
        Verdict,
    );
    let keys = items([1; 32], 3, &mut Draws::new(6));
    let (revoked, good, unknown) = (&keys[0], &keys[1], &keys[2]);
    let list = listed(revoked, good, true);
    let bare = listed(revoked, good, false);
    let stranger = &items([2; 32], 1, &mut Draws::new(7))[0];
    let covered: &[([u8; 32], u64)] = &[(LOG, 5)];
    let outside: &[([u8; 32], u64)] = &[(LOG, 11)];
    let clean = [chained(1)];
    let by_issuer = [chained(1), chained(7)];
    let by_subject = [chained(8)];
    let onecrl = Verdict::Revoked {
        source: Source::OneCrl,
        as_of: Moment(40),
    };
    let rows: [Row<'_>; 10] = [
        (good, covered, &by_issuer, &list, onecrl),
        (good, covered, &by_subject, &list, onecrl),
        (revoked, &[], &by_subject, &list, onecrl),
        (
            revoked,
            covered,
            &clean,
            &list,
            Verdict::Revoked {
                source: Source::Crlite,
                as_of: Moment(30),
            },
        ),
        (
            good,
            covered,
            &clean,
            &list,
            Verdict::NotRevoked {
                source: Source::Crlite,
                as_of: Moment(30),
            },
        ),
        (
            revoked,
            &[],
            &clean,
            &list,
            Verdict::Unknown {
                reason: Reason::NoTimestamp,
            },
        ),
        (
            revoked,
            outside,
            &clean,
            &list,
            Verdict::Unknown {
                reason: Reason::NotCovered,
            },
        ),
        (
            stranger,
            covered,
            &clean,
            &list,
            Verdict::Unknown {
                reason: Reason::NotEnrolled,
            },
        ),
        (
            revoked,
            covered,
            &clean,
            &bare,
            Verdict::Unknown {
                reason: Reason::NoList,
            },
        ),
        (unknown, covered, &by_issuer, &bare, onecrl),
    ];
    for (row, (leaf, timestamps, certificates, list, verdict)) in rows.into_iter().enumerate() {
        let chain = Chain {
            anchor: Anchor::Public,
            leaf: leaf.leaf(timestamps),
            certificates,
        };
        assert_eq!(judge(Some(list), None, &chain), verdict, "row {row}");
    }
}

/// Verifies: REQ-REVOCATION-13. Technique: decision-table. Oracle:
/// specification (decision 0415 item 6: a chain to the project's root
/// holding a key the table of standing does not hold is refused; no table,
/// not known; an organisation's root without its lists, not known).
/// A chain to the project's root stands where every certificate's key
/// stands, and an organisation's chain is not known.
#[test]
fn a_project_chain_stands_where_every_key_stands() {
    let standing = Standing::new(Table::new(Moment(50), &[[1; 32], [2; 32]]).unwrap());
    let leaf = &items([1; 32], 1, &mut Draws::new(8))[0];
    let rows: [(Anchor, Option<&Standing>, Vec<Certificate>, Verdict); 6] = [
        (
            Anchor::Project,
            Some(&standing),
            vec![chained(1), chained(2)],
            Verdict::NotRevoked {
                source: Source::Register,
                as_of: Moment(50),
            },
        ),
        (
            Anchor::Project,
            Some(&standing),
            vec![chained(1), chained(3)],
            Verdict::Revoked {
                source: Source::Register,
                as_of: Moment(50),
            },
        ),
        (
            Anchor::Project,
            Some(&standing),
            Vec::new(),
            Verdict::Revoked {
                source: Source::Register,
                as_of: Moment(50),
            },
        ),
        (
            Anchor::Project,
            None,
            vec![chained(1)],
            Verdict::Unknown {
                reason: Reason::NoList,
            },
        ),
        (
            Anchor::Organisation,
            Some(&standing),
            vec![chained(1)],
            Verdict::Unknown {
                reason: Reason::PrivateAnchor,
            },
        ),
        (
            Anchor::Public,
            Some(&standing),
            vec![chained(1)],
            Verdict::Unknown {
                reason: Reason::NoList,
            },
        ),
    ];
    for (row, (anchor, standing, certificates, verdict)) in rows.into_iter().enumerate() {
        let chain = Chain {
            anchor,
            leaf: leaf.leaf(&[]),
            certificates: &certificates,
        };
        assert_eq!(
            judge::<Vec<u8>>(None, standing, &chain),
            verdict,
            "row {row}"
        );
    }
}
