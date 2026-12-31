// SPDX-License-Identifier: Apache-2.0

//! The reader held to the cases of the W3C's XML Conformance Test Suite
//! the repository keeps: the University of Edinburgh's, whose terms let
//! them be redistributed -- the test every gate runs. Every case meets its
//! verdict as `xmlconf` judges it; the whole release, whose other
//! contributors' terms grant no redistribution, is read by `w3c_suite`
//! from the store the stage lays (decision 0442).
//!
//! The kept cases are the release of 2013-09-23's
//! (`xmlts20130923.tar.gz`, pinned in atomos-suites' table as `w3c-xml`),
//! each file's bytes as published with the notices of their directories,
//! in `tests/fixtures/xmlconf/eduni.tar.gz`, made from the release's
//! `xmlconf/` by
//! `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0
//! --format=ustar -cf - xmlconf/eduni/errata-2e xmlconf/eduni/errata-3e
//! xmlconf/eduni/errata-4e xmlconf/eduni/namespaces/xmlconf.xml
//! xmlconf/eduni/namespaces/1.0 xmlconf/eduni/namespaces/errata-1e | gzip
//! -n -9` (GNU tar 1.35, gzip 1.13), and held to that archive's SHA-256.
//!
//! Technique: specification conformance over the suite's corpus, each case
//! an example. Oracle: each case's `TYPE` in its catalogue.

mod xmlconf;

use std::path::Path;

use atomos_xml::{Malformed, Refused, Unread};

use xmlconf::{Ending, Totals, meets, unpacked, verdicts};

/// The Edinburgh cases of the suite, as the repository keeps them.
const KEPT: &str = "tests/fixtures/xmlconf/eduni.tar.gz";

/// The SHA-256 of the archive of the Edinburgh cases.
const KEPT_DIGEST: [u8; 32] = [
    0x65, 0x1e, 0xb2, 0x7d, 0x24, 0x2e, 0xcd, 0x83, 0x26, 0xdc, 0x66, 0x01, 0xe5, 0xc8, 0x96, 0xa3,
    0x39, 0x06, 0x21, 0x3d, 0x04, 0x81, 0x76, 0x41, 0xe1, 0x9c, 0xe3, 0xab, 0x02, 0xbe, 0x46, 0x28,
];

/// The catalogues of the Edinburgh cases kept.
const KEPT_CATALOGUES: [&str; 5] = [
    "eduni/errata-2e/errata2e.xml",
    "eduni/namespaces/1.0/rmt-ns10.xml",
    "eduni/errata-3e/errata3e.xml",
    "eduni/namespaces/errata-1e/errata1e.xml",
    "eduni/errata-4e/errata4e.xml",
];

/// How the Edinburgh cases end, by the suite's type: read, refused by
/// design, refused for another reason. The four valid cases refused are
/// the fourth edition's names with a colon where Namespaces in XML allows
/// none (errata-4e's ibm04v01, ibm05v01 to ibm05v03): XML 1.0 reads them,
/// a reader of namespaces refuses them.
const KEPT_ENDINGS: [(&str, Ending); 4] = [
    (
        "error",
        Ending {
            read: 4,
            designed: 5,
            refused: 0,
        },
    ),
    (
        "invalid",
        Ending {
            read: 39,
            designed: 16,
            refused: 0,
        },
    ),
    (
        "not-wf",
        Ending {
            read: 0,
            designed: 15,
            refused: 74,
        },
    ),
    (
        "valid",
        Ending {
            read: 23,
            designed: 309,
            refused: 4,
        },
    ),
];

/// How many of the Edinburgh cases judge another processor than an XML 1.0
/// one of the fifth edition.
const KEPT_OTHER: usize = 2;

/// Verifies: REQ-FORMAT-285. Technique: specification conformance. Oracle: each
/// case's `TYPE` in its catalogue.
#[test]
fn every_edinburgh_case_meets_its_verdict() {
    let kept = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(KEPT))
        .expect("the Edinburgh cases");
    let files = unpacked(&kept, KEPT_DIGEST);
    assert_eq!(
        verdicts(&files, &KEPT_CATALOGUES),
        Totals {
            endings: KEPT_ENDINGS.to_vec(),
            other: KEPT_OTHER,
        }
    );
}

/// Verifies: REQ-FORMAT-285. Technique: decision table over a case's type,
/// its marks and how its reading ended. Oracle: the suite's `TYPE` and
/// `NAMESPACE`, held to XML 1.0 and Namespaces in XML 1.0 -- a case the
/// suite marks as no namespace's may be refused for what Namespaces in XML
/// forbids, and for nothing else the reader does not refuse by design.
#[test]
fn a_case_of_no_namespace_is_refused_only_for_what_namespaces_forbid() {
    let unbound = Refused::Malformed(Malformed::Unbound("a".to_owned()));
    let colon = Refused::Malformed(Malformed::Target("a:b".to_owned()));
    let target = Refused::Malformed(Malformed::Target("XmL".to_owned()));
    let declared = Refused::Unread(Unread::DocumentType);
    let comment = Refused::Malformed(Malformed::DoubleHyphen);
    for kind in ["valid", "invalid"] {
        assert!(meets(kind, (false, false), Err(&unbound)), "{kind}");
        assert!(meets(kind, (false, false), Err(&colon)), "{kind}");
        assert!(meets(kind, (false, false), Err(&declared)), "{kind}");
        assert!(!meets(kind, (false, false), Err(&comment)), "{kind}");
        assert!(!meets(kind, (false, false), Err(&target)), "{kind}");
        assert!(!meets(kind, (true, false), Err(&unbound)), "{kind}");
        assert!(meets(kind, (false, false), Ok(())), "{kind}");
    }
    assert!(meets("not-wf", (true, false), Err(&comment)));
    assert!(!meets("not-wf", (true, false), Ok(())));
    assert!(meets("not-wf", (true, true), Ok(())));
    assert!(meets("error", (false, false), Err(&comment)));
}
