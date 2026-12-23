// SPDX-License-Identifier: Apache-2.0

//! The claim that every image's documentation can be read: `man nft`
//! formats the firewall's page on the running machine.

use atomos_config::expectations::{Breaker, derive};
use atomos_test_answer::Outcome;
use atomos_test_world::claim::Check;

use super::built;

/// Verifies: REQ-IMAGE-352. Technique: partition. Oracle: man(1) of
/// man-db, read on trixie: with a pager that copies, `man` prints the page
/// as groff set it, each heading on a line of its own, where the page's
/// source says `.SH "SYNOPSIS"` and a page not found prints none.
#[test]
fn every_image_claims_man_nft_formats_its_page_and_a_breaker_moves_the_page_aside() {
    let claims = derive(&built(""));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "manuals:readable")
        .expect("every image claims its manual pages readable");
    match &claim.check {
        Check::CommandOutputContains { argv, needle } => {
            assert_eq!(
                argv[..],
                ["man", "--pager=cat", "nft"],
                "the page formatted"
            );
            assert_eq!(needle, "\nSYNOPSIS\n", "a heading as groff sets it");
        }
        other => panic!("manuals:readable checks {other:?}"),
    }
    match &claim.breaker {
        Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        } => {
            assert_eq!(
                breaks,
                "mv /usr/share/man/man8/nft.8.gz /run/atomos-broken-nft.8.gz"
            );
            assert_eq!(
                mends,
                "mv /run/atomos-broken-nft.8.gz /usr/share/man/man8/nft.8.gz"
            );
        }
        other => panic!("manuals:readable is broken by {other:?}"),
    }
}
