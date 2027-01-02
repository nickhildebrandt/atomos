// SPDX-License-Identifier: Apache-2.0

//! The engines table: each engine pinned by its release, a reading of
//! another version or of an engine not pinned refused, each kind of wrong
//! row refused at its line.

mod common;

use atomos_picture_lab::engines::{Engines, Kind, Refused, Why};
use atomos_tsv::Misfit;

use common::{ENGINES, engines};

/// Verifies: REQ-FORMAT-265. Technique: partition. Oracle: specification.
/// The kinds partitioned; the table's definition (the module's
/// documentation) gives each engine as its row says, by name.
#[test]
fn every_engine_reads_as_its_row_says() {
    let engines = engines();
    let turbo = engines.engine("libjpeg-turbo").expect("libjpeg-turbo");
    assert_eq!(turbo.kind, Kind::Reference);
    assert_eq!(turbo.version, "3.2.0");
    assert_eq!(turbo.release, "https://e.org/libjpeg-turbo-3.2.0.tar.gz");
    assert_eq!(turbo.digest.to_string(), "1".repeat(64));
    assert_eq!(turbo.size, 100);
    assert_eq!(turbo.licence, "BSD-3-Clause");
    assert_eq!(turbo.build, "cmake -DCMAKE_BUILD_TYPE=Release");
    assert_eq!(
        engines.engine("zune-jpeg").expect("zune").kind,
        Kind::Atomos
    );
    assert_eq!(
        engines
            .engines()
            .map(|engine| engine.name.as_str())
            .collect::<Vec<_>>(),
        ["jpegli", "libjpeg-turbo", "zune-jpeg"]
    );
    for kind in [Kind::Reference, Kind::Atomos] {
        assert_eq!(Kind::named(kind.word()), Some(kind));
    }
    assert_eq!(Kind::named("other"), None);
}

/// Verifies: REQ-FORMAT-265. Technique: decision-table. Oracle: specification.
/// The rules over the engine's name and the version it reported: a
/// reference build whose version differs from the pinned one is refused,
/// naming both; an engine not pinned is refused; the pinned engine at its
/// version is admitted.
#[test]
fn another_version_than_the_pinned_one_is_refused() {
    let engines = engines();
    assert_eq!(
        engines
            .admits("libjpeg-turbo", "3.2.0")
            .map(|engine| engine.name.as_str()),
        Ok("libjpeg-turbo")
    );
    assert_eq!(
        engines.admits("libjpeg-turbo", "3.1.2"),
        Err(Refused::Version {
            engine: "libjpeg-turbo".to_owned(),
            reported: "3.1.2".to_owned(),
            pinned: "3.2.0".to_owned(),
        })
    );
    assert_eq!(
        engines.admits("libjpeg-turbo", "3.2.0.1").map(drop),
        Err(Refused::Version {
            engine: "libjpeg-turbo".to_owned(),
            reported: "3.2.0.1".to_owned(),
            pinned: "3.2.0".to_owned(),
        })
    );
    assert_eq!(
        engines.admits("mozjpeg", "4.1.5"),
        Err(Refused::Unknown("mozjpeg".to_owned()))
    );
    let said = engines
        .admits("jpegli", "0.11.1")
        .expect_err("another version")
        .to_string();
    assert_eq!(
        said,
        "jpegli reported version 0.11.1, where engines.tsv pins 0.12.0"
    );
}

/// Verifies: REQ-FORMAT-265. Technique: fault-injection. Oracle: specification.
/// A wrong row of each kind; the table's definition refuses the first at
/// its line, with why.
#[test]
fn a_wrong_row_is_refused_at_its_line() {
    let digest = "a".repeat(64);
    let cases = [
        (
            format!(
                "{ENGINES}libjpeg-turbo\treference\t3.2.0\thttps://e.org/a\t{digest}\t1\tx\tx\n"
            ),
            4,
            Why::Twice("libjpeg-turbo".to_owned()),
        ),
        (
            format!("Turbo\treference\t3\thttps://e.org/a\t{digest}\t1\tx\tx\n"),
            1,
            Why::Name("Turbo".to_owned()),
        ),
        (
            format!("turbo\tbest\t3\thttps://e.org/a\t{digest}\t1\tx\tx\n"),
            1,
            Why::Kind("best".to_owned()),
        ),
        (
            format!("turbo\treference\t3\thttp://e.org/a\t{digest}\t1\tx\tx\n"),
            1,
            Why::Url("http://e.org/a".to_owned()),
        ),
        (
            "turbo\treference\t3\thttps://e.org/a\tabc\t1\tx\tx\n".to_owned(),
            1,
            Why::Digest("abc".to_owned()),
        ),
        (
            format!("turbo\treference\t3\thttps://e.org/a\t{digest}\t-1\tx\tx\n"),
            1,
            Why::Size("-1".to_owned()),
        ),
        (
            "turbo\treference\n".to_owned(),
            1,
            Why::Form(Misfit::Missing("version")),
        ),
    ];
    for (text, line, why) in cases {
        let refused = Engines::read(&text).expect_err(&text);
        assert_eq!((refused.line, &refused.why), (line, &why), "{text:?}");
    }
}

/// Verifies: REQ-FORMAT-265. Technique: partition. Oracle: specification.
/// The columns the reader reads are the ones the carried table's header
/// declares, and a header that declares others is refused.
#[test]
fn the_carried_table_declares_the_columns_read() {
    use atomos_picture_lab::engines::{ENGINES, FORM};

    FORM.declared(ENGINES)
        .expect("engines.tsv declares its form");
    let other = "# kind: data\n# columns:\tengine\tkind\n";
    assert!(FORM.declared(other).is_err(), "{other:?}");
}
