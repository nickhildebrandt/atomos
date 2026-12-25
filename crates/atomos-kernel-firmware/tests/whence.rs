// SPDX-License-Identifier: Apache-2.0

//! The reader of `WHENCE`: the release's own file read whole, each refusal
//! of `check_whence.py` and of a path laid into an image, and any text
//! read without a panic.
//!
//! `tests/fixtures/whence/WHENCE-20261124` is linux-firmware's `WHENCE` at
//! the tag 20261124, as `linux-firmware-20261124.tar.xz` holds it
//! (`linux-firmware-20261124/WHENCE`; the tarball's SHA-256 `2cabe102...`,
//! as kernel.org's signed `sha256sums.asc` names it, and its `.tar.sign`
//! by the key `4CDE8575E547BF835FE15807A31B6BD72486CFD6` holds over it
//! decompressed), unchanged.

use atomos_kernel_firmware::whence::{self, Expression, Kind, Malformed};
use proptest::prelude::*;

/// The release's `WHENCE`.
const RELEASED: &str = include_str!("fixtures/whence/WHENCE-20261124");

/// Requirement: M24.15, the one reader of `WHENCE` reads the release's own
/// file whole. Technique: a real input. Oracle: `grep -c` over the same
/// file (`^File:` 4715 and `^RawFile:` 113, both files to atomos, which
/// lays every file uncompressed; `^Link:` 2863) and its stanzas as a person
/// reads them.
#[test]
fn the_released_whence_is_read_whole_with_every_entry_licensed() {
    let catalogue = whence::read(RELEASED).expect("the release's WHENCE");
    let (mut files, mut links) = (0, 0);
    for (path, entry) in catalogue.entries() {
        match entry.kind() {
            Kind::File => files += 1,
            Kind::Link { .. } => links += 1,
        }
        assert!(catalogue.licence(entry).is_some(), "{path} has no licence");
    }
    assert_eq!((files, links), (4715 + 113, 2863));

    let licence = |path: &str| {
        catalogue
            .licence(catalogue.entry(path).expect(path))
            .expect("licensed")
    };
    // Intel's Wi-Fi: the vendor's own terms, and its text.
    let iwlwifi = licence("intel/iwlwifi/iwlwifi-so-a0-gf-a0-83.ucode");
    assert_eq!(
        iwlwifi.texts,
        ["LICENSES/LICENCE.iwlwifi_firmware".to_owned()]
    );
    assert!(iwlwifi.free().is_err_and(|why| why.known()));
    // Compiled from its source, under the GPL: free.
    let pda = licence("keyspan_pda/keyspan_pda.fw");
    assert_eq!(pda.free(), Ok(()));
    assert_eq!(pda.texts, ["LICENSES/GPL-2.0".to_owned()]);
    // One stanza, two licences, each its own files (ath9k_htc).
    assert_eq!(
        licence("htc_9271.fw").said,
        "Redistributable. See LICENCE.atheros_firmware for details"
    );
    assert_eq!(
        licence("ath9k_htc/htc_9271-1.4.0.fw").said,
        "Free software. See LICENCE.open-ath9k-htc-firmware for details"
    );
    // A quoted name with spaces in it.
    assert!(
        catalogue
            .entry("brcm/brcmfmac43241b4-sdio.Intel Corp.-VALLEYVIEW C0 PLATFORM.txt")
            .is_some()
    );
    // A link into another directory, and one to a directory.
    assert_eq!(
        catalogue
            .entry("brcm/brcmfmac43012-sdio.clm_blob")
            .map(whence::Entry::kind),
        Some(&Kind::Link {
            written: "../cypress/cyfmac43012-sdio.clm_blob".to_owned(),
            target: "cypress/cyfmac43012-sdio.clm_blob".to_owned(),
        })
    );
    assert_eq!(
        catalogue.entry("nvidia/ad103").map(whence::Entry::kind),
        Some(&Kind::Link {
            written: "ad102".to_owned(),
            target: "nvidia/ad102".to_owned(),
        })
    );
    // What the link reaches: the directory's paths, relative to it, files
    // and links alike (`grep -c '^File: nvidia/ad102/'` 7 and
    // `'^Link: nvidia/ad102/'` 2 at 20261124).
    assert!(catalogue.is_directory("nvidia/ad102"));
    assert!(!catalogue.is_directory("nvidia/ad103"));
    assert!(!catalogue.is_directory("nvidia/nothing"));
    let below: Vec<&str> = catalogue.below("nvidia/ad102").collect();
    assert!(below.iter().all(|path| !path.starts_with('/')), "{below:?}");
    assert_eq!(below.len(), 7 + 2, "{below:?}");
    // Two identifiers for one file: both apply, and the vendor's terms
    // make it proprietary (ib_qib's).
    let qib = licence("qlogic/sd7220.fw");
    assert_eq!(
        qib.expression.as_ref().map(ToString::to_string).as_deref(),
        Some(
            "LicenseRef-LICENSE.ib_qib AND GPL-2.0-only OR LicenseRef-LICENSE.ib_qib AND Linux-OpenIB"
        )
    );
    assert!(qib.free().is_err_and(|why| why.known()));
    // A licence with no SPDX identifier is its vendor's text alone
    // (aw88399's): its own terms, withheld.
    let awinic = licence("awinic/aw88399_acf_17aa3906.bin");
    assert!(awinic.expression.is_none());
    assert_eq!(awinic.free(), Err(whence::NotFree::Unlicensed));
    assert!(whence::NotFree::Unlicensed.known());
}

/// Requirement: M24.15, the reader takes what `WHENCE` writes beside its
/// usual stanzas as `check_whence.py` does: a link that climbs with `..`, a
/// licence said only by its SPDX identifier, a licence line or an
/// identifier where no file waits for one. Technique: boundary values of
/// a stanza's form. Oracle: `check_whence.py` at 20261124 and the release's
/// own stanzas (`Link: ... -> ../`).
#[test]
fn what_a_stanza_writes_beside_its_files_is_read_as_check_whence_reads_it() {
    let catalogue = whence::read(
        "Licence: words for a person before any file\n\
         SPDX-License-Identifier: GPL-2.0-only\n\n\
         File: a/b/x.bin\n\
         SPDX-License-Identifier: GPL-2.0-only\n\n\
         ----------\n\n\
         File: a/c/y.bin\n\
         Link: a/c/z.bin -> ../b/x.bin\n\
         Licence: Redistributable. See LICENCE.c for details.\n",
    )
    .expect("a WHENCE");
    match catalogue.entry("a/c/z.bin").map(whence::Entry::kind) {
        Some(Kind::Link { target, .. }) => assert_eq!(target, "a/b/x.bin"),
        other => panic!("a link: {other:?}"),
    }
    let free = catalogue
        .entry("a/b/x.bin")
        .and_then(|entry| catalogue.licence(entry))
        .expect("its licence");
    assert!(free.free().is_ok() && free.texts.is_empty(), "{free:?}");
    assert_eq!(whence::resolved("a/l", "../../x"), None);
    assert_eq!(whence::resolved("a/l", "./b//x").as_deref(), Some("a/b/x"));
}

/// Requirement: CONTRIBUTING §5d rule 17, the reader refuses what
/// `check_whence.py` refuses of a `WHENCE` alone. Technique: one case per
/// refusal of the reference tool. Oracle: the tool's messages at 20261124
/// ("listed in WHENCE as File, but is directory", "listed in WHENCE twice",
/// "target ... of link ... is also a link").
#[test]
fn what_check_whence_refuses_is_refused() {
    let licensed = "\nLicence: Redistributable. See LICENCE.a for details.\n";
    for (text, wanted) in [
        (
            format!("File: a/{licensed}"),
            Malformed::Directory("a/".to_owned()),
        ),
        (
            format!("File: a\nFile: a\n{licensed}"),
            Malformed::Twice("a".to_owned()),
        ),
        (
            format!("File: a\nLink: b -> a\nLink: b -> a\n{licensed}"),
            Malformed::Twice("b".to_owned()),
        ),
        (
            format!("File: a\nLink: b -> a\nLink: c -> b\n{licensed}"),
            Malformed::Chained {
                link: "c".to_owned(),
                target: "b".to_owned(),
            },
        ),
    ] {
        let refused = whence::read(&text).expect_err(&text);
        assert_eq!(refused.problem, wanted, "{text}");
    }
}

/// Requirement: M24.15, nothing is laid that is no path of the tree, under
/// no licence, or named by a link that names nothing. Technique:
/// equivalence partitioning of a path's forms and a stanza's shapes.
/// Oracle: the reader's documented refusals, each at its line.
#[test]
fn a_path_no_image_may_hold_or_a_file_under_no_licence_is_refused_at_its_line() {
    let licensed = "\nLicence: Redistributable. See LICENCE.a for details.\n";
    for (text, line, wanted) in [
        (
            format!("File: /etc/passwd{licensed}"),
            1,
            Malformed::Path("/etc/passwd".to_owned()),
        ),
        (
            format!("File: a/../b{licensed}"),
            1,
            Malformed::Path("a/../b".to_owned()),
        ),
        (
            format!("File: a//b{licensed}"),
            1,
            Malformed::Path("a//b".to_owned()),
        ),
        (
            format!("File: \"\"{licensed}"),
            1,
            Malformed::Path(String::new()),
        ),
        (
            format!("File: a\nLink: b/c -> ../../d{licensed}"),
            2,
            Malformed::Escapes {
                link: "b/c".to_owned(),
                written: "../../d".to_owned(),
            },
        ),
        (
            format!("File: a\nLink: b -> /a{licensed}"),
            2,
            Malformed::Path("b -> /a".to_owned()),
        ),
        (
            format!("File: a\nLink: b a{licensed}"),
            2,
            Malformed::Arrowless("b a".to_owned()),
        ),
        (
            format!("File: a\nLink: b -> c{licensed}"),
            2,
            Malformed::Dangling {
                link: "b".to_owned(),
                target: "c".to_owned(),
            },
        ),
        (
            "File: a\n\n--------------------------------------------------------------------------\n"
                .to_owned(),
            3,
            Malformed::Unlicensed("a".to_owned()),
        ),
        ("File: a\n".to_owned(), 1, Malformed::Unlicensed("a".to_owned())),
        (
            "File: a\nLicence: one\nLicence: two\n".to_owned(),
            3,
            Malformed::Relicensed("two after one".to_owned()),
        ),
        (
            "File: a\nSPDX-License-Identifier: (MIT OR ISC)\n".to_owned(),
            2,
            Malformed::Expression("(MIT OR ISC)".to_owned()),
        ),
        ("Driver: none - nothing listed\n".to_owned(), 1, Malformed::Empty),
    ] {
        let refused = whence::read(&text).expect_err(&text);
        assert_eq!((refused.line, &refused.problem), (line, &wanted), "{text}");
        assert!(
            atomos_error::said(&refused).starts_with(&format!("WHENCE, line {line}: ")),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: decision 0118 as amended, a file of firmware is proprietary
/// by its licence; free only where an alternative is made of the free
/// licences atomos knows alone, known not to be where every alternative
/// holds a vendor's own terms, and else not known to be -- `NOASSERTION`,
/// `NONE`, an identifier not known -- which is never taken for free (the
/// coordinator's ruling (c) on kernelfirmware2's fold). Technique:
/// equivalence partitioning of the expressions (one identifier, `OR`,
/// `AND`, a vendor's own terms in any case, the unknown). Oracle: SPDX's
/// reading -- an `OR` is free where one side is, an `AND` where both are
/// -- over the list [`whence::FREE`].
#[test]
fn a_licence_is_free_where_one_alternative_names_free_licences_alone() {
    use whence::NotFree::{Proprietary, Unknown};

    // What a text is: free, known not to be, or not known to be -- each
    // not free by the identifiers it names.
    enum Verdict {
        Free,
        Proprietary(&'static [&'static str]),
        Unknown(&'static [&'static str]),
    }
    let cases = [
        ("GPL-2.0-or-later", Verdict::Free),
        ("GPL-2.0-only OR MPL-1.1", Verdict::Free),
        ("GPL-2.0-only OR LicenseRef-LICENCE.x", Verdict::Free),
        ("GPL-2.0-only OR Linux-OpenIB", Verdict::Free),
        ("MIT AND ISC OR LicenseRef-LICENCE.x", Verdict::Free),
        (
            "LicenseRef-LICENCE.x",
            Verdict::Proprietary(&["LicenseRef-LICENCE.x"]),
        ),
        (
            "MIT AND licenseref-x",
            Verdict::Proprietary(&["licenseref-x"]),
        ),
        ("NOASSERTION", Verdict::Unknown(&["NOASSERTION"])),
        ("NONE", Verdict::Unknown(&["NONE"])),
        ("Linux-OpenIB", Verdict::Unknown(&["Linux-OpenIB"])),
        ("mit", Verdict::Unknown(&["mit"])),
        (
            "LicenseRef-a OR Unheard-1.0",
            Verdict::Unknown(&["Unheard-1.0"]),
        ),
    ];
    for (text, verdict) in cases {
        let expression = Expression::read(text).expect(text);
        let named = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect();
        let wanted = match verdict {
            Verdict::Free => Ok(()),
            Verdict::Proprietary(ids) => Err(Proprietary {
                expression: text.to_owned(),
                identifiers: named(ids),
            }),
            Verdict::Unknown(ids) => Err(Unknown {
                expression: text.to_owned(),
                identifiers: named(ids),
            }),
        };
        assert_eq!(expression.free(), wanted, "{text}");
        assert_eq!(expression.to_string(), text);
    }
    let said = |text: &str| {
        let why = Expression::read(text).expect(text).free().expect_err(text);
        (why.known(), why.to_string())
    };
    assert_eq!(
        said("NOASSERTION"),
        (
            false,
            "NOASSERTION is not known to be free: NOASSERTION is none of the free licences atomos \
             knows"
                .to_owned()
        )
    );
    assert_eq!(
        said("LicenseRef-a"),
        (
            true,
            "LicenseRef-a is no free licence: LicenseRef-a its vendor's own terms".to_owned()
        )
    );
    assert!(
        !whence::NotFree::Unreadable {
            expression: "(MIT)".to_owned()
        }
        .known()
    );
    let both = Expression::read("MIT OR LicenseRef-a")
        .expect("one")
        .and(&Expression::read("ISC").expect("another"));
    assert_eq!(both.to_string(), "MIT AND ISC OR LicenseRef-a AND ISC");
    assert_eq!(both.free(), Ok(()));
    for unread in ["", "MIT OR", "AND MIT", "MIT WITH x OR", "MIT, ISC"] {
        assert_eq!(
            Expression::read(unread),
            Err(Malformed::Expression(unread.to_owned())),
            "{unread}"
        );
    }
}

/// Requirement: `check_whence.py`'s reading of a licence's texts. Technique:
/// equivalence partitioning of the `Licence:` line's forms. Oracle: its
/// regular expression at 20261124, `Licen[cs]e: (?:.*\bSee (.*) for
/// details\.?|(\S*))\n`, each name under `LICENSES/`.
#[test]
fn a_licence_names_its_texts_as_check_whence_reads_them() {
    for (said, texts) in [
        (
            "Redistributable. See LICENCE.a for details.",
            vec!["LICENCE.a"],
        ),
        (
            "Redistributable. See LICENSE.dell and NOTICE.qcom for details",
            vec!["LICENSE.dell", "NOTICE.qcom"],
        ),
        (
            "See LICENCE.a, LICENCE.b and LICENCE.c for details.",
            vec!["LICENCE.a", "LICENCE.b", "LICENCE.c"],
        ),
        ("MIT", vec!["MIT"]),
        ("Redistributable.", vec![]),
        ("Unknown", vec![]),
        (
            "Redistributable. LICENCE.ti-tspa for details. Marked:",
            vec![],
        ),
        ("Dual GPLv2/MPL", vec![]),
        ("OverSee LICENCE.a for details", vec![]),
    ] {
        let catalogue = whence::read(&format!("File: a\nLicence: {said}\n")).expect(said);
        let licence = catalogue
            .licence(catalogue.entry("a").expect("listed"))
            .expect("licensed");
        let wanted: Vec<String> = texts
            .iter()
            .map(|text| format!("LICENSES/{text}"))
            .collect();
        assert_eq!(licence.texts, wanted, "{said}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: §7, a reader never panics. Technique: fuzzing by
    /// property over lines of `WHENCE`'s keys and arbitrary text. Oracle:
    /// it answers, a catalogue or a refusal.
    #[test]
    fn any_text_is_read_or_refused(
        lines in prop::collection::vec(
            prop_oneof![
                "(File|RawFile|Link|Licence|License|SPDX-License-Identifier|Driver): [ -~]{0,24}",
                "-{0,80}",
                "[ -~]{0,40}",
            ],
            0..24,
        )
    ) {
        let _ = whence::read(&lines.join("\n"));
    }
}
