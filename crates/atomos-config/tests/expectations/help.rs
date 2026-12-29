// SPDX-License-Identifier: Apache-2.0

//! The claims of every image's help: no manual and no `man`, `--help`
//! answering, and a package's licence kept.

use atomos_config::expectations::{Breaker, Check, Expectation, Why, derive};
use atomos_test_world::answer::Outcome;

use super::built;

/// The claim of every image by its `id`.
fn every_image_s(id: &str) -> Expectation {
    derive(&built(""))
        .into_iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("every image claims {id}"))
}

/// Verifies: REQ-IMAGE-366. Technique: partition. Oracle: find(1) of
/// findutils, read on trixie: `-path`'s pattern is fnmatch(3)'s with no
/// flags, `( ... -o ... )` any of them, `! -type d` all but directories,
/// each match printed, and `-exec ... {} +` making find's own status
/// non-zero once the command it runs on what it names fails.
#[test]
fn every_image_claims_no_manual_and_no_man_and_a_laid_page_breaks_it() {
    let claim = every_image_s("help:no_manual");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("help:no_manual checks {:?}", claim.check);
    };
    assert_eq!(
        argv,
        &[
            "find",
            "/usr",
            "(",
            "-path",
            "/usr/share/man/*",
            "-o",
            "-path",
            "/usr/share/info/*",
            "-o",
            "-path",
            "/usr/bin/man",
            "-o",
            "-path",
            "/usr/sbin/man",
            "-o",
            "-path",
            "/usr/local/bin/man",
            "-o",
            "-path",
            "/usr/local/sbin/man",
            ")",
            "!",
            "-type",
            "d",
            "-print",
            "-exec",
            "false",
            "{}",
            "+"
        ],
        "every manual and every man on the search path, but a directory, printed, \
         and find failing once it names one"
    );
    // One page laid where the claim looks, and taken away again with the
    // directory the breaker made.
    let Breaker::Commands {
        breaks,
        mends,
        outcome: Outcome::Otherwise,
    } = &claim.breaker
    else {
        panic!("help:no_manual is broken by {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "mkdir -p /usr/share/man/man1 && printf '.TH ATOMOS-BROKEN 1\\n' > \
         /usr/share/man/man1/atomos-broken.1"
    );
    assert_eq!(
        mends,
        "rm /usr/share/man/man1/atomos-broken.1 && rmdir /usr/share/man/man1"
    );
}

/// Verifies: REQ-IMAGE-366. Technique: partition, a program by how its
/// claim is broken. Oracle: the help of systemd 257.13's `systemctl` and
/// `journalctl` and of nftables 1.1.3's `nft`, run on trixie: each prints
/// it on its output and exits 0, its first line as the claim's needle.
#[test]
fn every_image_claims_its_programs_answer_help_each_broken_where_nothing_stands_on_it() {
    for (program, first) in [
        ("systemctl", "systemctl [OPTIONS...] COMMAND ..."),
        ("journalctl", "journalctl [OPTIONS...] [MATCHES...]"),
        ("nft", "[ options ] [ cmds... ]"),
    ] {
        let claim = every_image_s(&format!("help:answered/{program}"));
        assert_eq!(
            claim.check,
            Check::CommandOutputContains {
                argv: vec![program.to_owned(), "--help".to_owned()],
                needle: first.to_owned(),
            },
            "{program}"
        );
    }
    for program in ["systemctl", "journalctl"] {
        let claim = every_image_s(&format!("help:answered/{program}"));
        assert!(
            matches!(claim.breaker, Breaker::Unbreakable(Why::StoodOn, _)),
            "{program}: {:?}",
            claim.breaker
        );
    }
    let nft = every_image_s("help:answered/nft");
    assert_eq!(
        nft.breaker,
        Breaker::Commands {
            breaks: "mv /usr/sbin/nft /run/atomos-broken-nft".to_owned(),
            mends: "mv /run/atomos-broken-nft /usr/sbin/nft".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
}

/// Verifies: REQ-IMAGE-366. Technique: partition. Oracle: Debian Policy
/// 12.5, every package's copyright file at
/// `/usr/share/doc/<package>/copyright`; test(1) of coreutils, `-s` true of
/// a file that exists and is not empty.
#[test]
fn every_image_claims_the_firewall_s_licence_kept_and_breaks_it_by_moving_it_aside() {
    let claim = every_image_s("help:licence_kept/nftables");
    assert_eq!(
        claim.check,
        Check::CommandSucceeds {
            argv: ["test", "-s", "/usr/share/doc/nftables/copyright"]
                .map(str::to_owned)
                .to_vec(),
        }
    );
    assert_eq!(
        claim.breaker,
        Breaker::Commands {
            breaks: "mv /usr/share/doc/nftables/copyright /run/atomos-broken-copyright".to_owned(),
            mends: "mv /run/atomos-broken-copyright /usr/share/doc/nftables/copyright".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
}
