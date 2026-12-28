// SPDX-License-Identifier: Apache-2.0

//! The picture corpus's manifest: four tables read and held to each other,
//! each kind of wrong row refused at its table and line, and a row written
//! by the one writer read back.

mod common;

use std::collections::BTreeSet;

use atomos_pdf_lab::manifest::Digest;
use atomos_pdf_lab::store::Pinned as _;
use atomos_picture_lab::manifest::{Entry, Listing, Manifest, Purpose, Table, Why, words};
use atomos_tsv::Misfit;

use common::{FILES, PHOTO, SOURCES, TERMS, corpus, manifest};

/// Verifies: REQ-FORMAT-262. Technique: partition. Oracle: specification.
/// The listings and the purposes partitioned; the manifest's definition
/// (the module's documentation) gives every
/// source with its terms, listing and purposes, every named file under its
/// source, every corpus file with its digest, size, origin and purposes,
/// each as its row says.
#[test]
fn the_four_tables_read_as_their_rows_say() {
    let manifest = manifest();
    let suite = manifest.source("suite").expect("the suite");
    assert_eq!(suite.listing, Listing::Tree("png".to_owned()));
    assert_eq!(suite.purposes, BTreeSet::from([Purpose::Conformance]));
    let photos = manifest.source("photos").expect("the photos");
    assert_eq!(photos.listing, Listing::Files);
    assert_eq!(
        photos.purposes,
        BTreeSet::from([Purpose::Speed, Purpose::Colour])
    );
    assert_eq!(
        manifest
            .sources()
            .map(|source| source.name.as_str())
            .collect::<Vec<_>>(),
        ["suite", "photos"]
    );
    let named: Vec<_> = manifest.named("photos").collect();
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].origin, "https://e.org/big.jpg");
    assert_eq!(manifest.named("suite").count(), 0);
    let photo = manifest.entry("photos/big.jpg").expect("the photo");
    assert_eq!(photo.source(), "photos");
    assert_eq!(photo.digest(), Digest::of(PHOTO));
    assert_eq!(photo.size(), 7);
    assert_eq!(photo.origin(), "https://e.org/big.jpg");
    assert_eq!(photo.member(), None);
    assert_eq!(photo.path(), "photos/big.jpg");
    assert!(!manifest.terms_of(photo).expect("its terms").redistributed);
    assert_eq!(
        manifest
            .used_for(Purpose::Speed)
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>(),
        ["photos/big.jpg"]
    );
    assert_eq!(manifest.used_for(Purpose::Conformance).count(), 1);
    assert_eq!(manifest.entries().len(), 2);
    assert!(manifest.entry("photos/none.jpg").is_none());
    // Without its corpus, the sources alone.
    let sources = Manifest::read_sources(TERMS, SOURCES, FILES).expect("the sources");
    assert_eq!(sources.entries(), []);
}

/// Verifies: REQ-FORMAT-262. Technique: partition. Oracle: specification.
/// The listings' words partitioned by the listing's definition: `files`,
/// `tree <path>` with a plain
/// path or `.`, `archive <url>` of a ZIP or a tar packed with gzip, with a
/// plain path beneath which its members are taken or none; any other word
/// none.
#[test]
fn a_listing_is_one_of_three() {
    assert_eq!(Listing::read("files"), Some(Listing::Files));
    assert_eq!(Listing::read("tree ."), Some(Listing::Tree(".".to_owned())));
    assert_eq!(
        Listing::read("tree a/b"),
        Some(Listing::Tree("a/b".to_owned()))
    );
    assert_eq!(
        Listing::read("archive https://e.org/a.zip"),
        Some(Listing::Archive {
            url: "https://e.org/a.zip".to_owned(),
            beneath: None
        })
    );
    assert_eq!(
        Listing::read("archive https://e.org/a.tar.gz pics/depth"),
        Some(Listing::Archive {
            url: "https://e.org/a.tar.gz".to_owned(),
            beneath: Some("pics/depth".to_owned())
        })
    );
    assert_eq!(
        Listing::read("archive http://e.org/a.tar.gz"),
        Some(Listing::Archive {
            url: "http://e.org/a.tar.gz".to_owned(),
            beneath: None
        })
    );
    for wrong in [
        "",
        "tree",
        "tree ../a",
        "tree a//b",
        "archive https://e.org/a.rar",
        "archive ftp://e.org/a.zip",
        "archive https://e.org/a.zip ../b",
        "archive https://e.org/a.zip ",
        "links a",
        "files x",
    ] {
        assert_eq!(Listing::read(wrong), None, "{wrong:?}");
    }
}

/// Verifies: REQ-FORMAT-262. Technique: partition. Oracle: specification.
/// The purposes' words, each named once and written back in order.
#[test]
fn purposes_are_written_in_order() {
    for purpose in Purpose::ALL {
        assert_eq!(Purpose::named(purpose.word()), Some(purpose));
    }
    assert_eq!(Purpose::named("speedy"), None);
    assert_eq!(
        words(&BTreeSet::from([Purpose::Colour, Purpose::Conformance])),
        "conformance,colour"
    );
}

/// The manifest of the small lab with one table's text in place of its
/// own: `terms`, `sources`, `files` or `corpus`.
fn with(table: Table, text: &str) -> Result<Manifest, atomos_picture_lab::manifest::Error> {
    let corpus = corpus();
    match table {
        Table::Terms => Manifest::read(text, SOURCES, FILES, &corpus),
        Table::Sources => Manifest::read(TERMS, text, FILES, &corpus),
        Table::Files => Manifest::read(TERMS, SOURCES, text, &corpus),
        Table::Corpus => Manifest::read(TERMS, SOURCES, FILES, text),
    }
}

/// Wrong rows of the terms and the sources: where each is refused, why.
fn wrong_terms_and_sources() -> Vec<(Table, String, usize, Why)> {
    vec![
        (
            Table::Terms,
            format!("{TERMS}cc0\tyes\t-\tagain\n"),
            3,
            Why::Twice("cc0".to_owned()),
        ),
        (
            Table::Terms,
            "Cc0\tyes\t-\tx\n".to_owned(),
            1,
            Why::Name("Cc0".to_owned()),
        ),
        (
            Table::Terms,
            "cc0\tperhaps\t-\tx\n".to_owned(),
            1,
            Why::YesNo("perhaps".to_owned()),
        ),
        (
            Table::Terms,
            "cc0\tyes\thttp://e.org/cc0\tx\n".to_owned(),
            1,
            Why::Url("http://e.org/cc0".to_owned()),
        ),
        (
            Table::Sources,
            format!("{SOURCES}suite\tcc0\tv1\thttps://e.org\tfiles\tspeed\tx\n"),
            3,
            Why::Twice("suite".to_owned()),
        ),
        (
            Table::Sources,
            "Suite\tcc0\tv1\thttps://e.org\tfiles\tspeed\tx\n".to_owned(),
            1,
            Why::Name("Suite".to_owned()),
        ),
        (
            Table::Sources,
            "suite\tother\tv1\thttps://e.org\tfiles\tspeed\tx\n".to_owned(),
            1,
            Why::UnknownTerms("other".to_owned()),
        ),
        (
            Table::Sources,
            "suite\tcc0\tv1\thttp://e.org\tfiles\tspeed\tx\n".to_owned(),
            1,
            Why::Url("http://e.org".to_owned()),
        ),
        (
            Table::Sources,
            "suite\tcc0\tv1\thttps://e.org\tlinks x\tspeed\tx\n".to_owned(),
            1,
            Why::Listing("links x".to_owned()),
        ),
        (
            Table::Sources,
            "suite\tcc0\tv1\thttps://e.org\tfiles\tspeed,speed\tx\n".to_owned(),
            1,
            Why::Purposes("speed,speed".to_owned()),
        ),
        (
            Table::Sources,
            "suite\tcc0\tv1\thttps://e.org\tfiles\tfast\tx\n".to_owned(),
            1,
            Why::Purposes("fast".to_owned()),
        ),
        (
            Table::Sources,
            "suite\tcc0\tv1\thttps://e.org\tfiles\t\tx\n".to_owned(),
            1,
            Why::Form(Misfit::Empty("purposes")),
        ),
        (
            Table::Sources,
            "suite\tcc0\tv1\n".to_owned(),
            1,
            Why::Form(Misfit::Missing("home")),
        ),
    ]
}

/// Wrong rows of the named files: where each is refused, and why.
fn wrong_files() -> Vec<(Table, String, usize, Why)> {
    vec![
        (
            Table::Files,
            "nobody\ta.jpg\thttps://e.org/a.jpg\n".to_owned(),
            1,
            Why::UnknownSource("nobody".to_owned()),
        ),
        (
            Table::Files,
            "suite\ta.jpg\thttps://e.org/a.jpg\n".to_owned(),
            1,
            Why::NotListedByFiles("suite".to_owned()),
        ),
        (
            Table::Files,
            "photos\t../a.jpg\thttps://e.org/a.jpg\n".to_owned(),
            1,
            Why::Path("../a.jpg".to_owned()),
        ),
        (
            Table::Files,
            "photos\ta.jpg\tftp://e.org/a.jpg\n".to_owned(),
            1,
            Why::Url("ftp://e.org/a.jpg".to_owned()),
        ),
        (
            Table::Files,
            format!("{FILES}{FILES}"),
            2,
            Why::Twice("photos/big.jpg".to_owned()),
        ),
    ]
}

/// Wrong rows of the corpus: where each is refused, and why.
fn wrong_corpus() -> Vec<(Table, String, usize, Why)> {
    let digest = Digest::of(PHOTO);
    let suite = format!(
        "suite/basn0g01.png\t{}\t10\thttps://raw.e.org/a.png\t-\tconformance\n",
        Digest::of(common::SUITE)
    );
    vec![
        (
            Table::Corpus,
            format!("{suite}{suite}"),
            2,
            Why::Twice("suite/basn0g01.png".to_owned()),
        ),
        (
            Table::Corpus,
            format!("nobody/a.png\t{digest}\t7\thttps://e.org/a\t-\tspeed\n"),
            1,
            Why::UnknownSource("nobody/a.png".to_owned()),
        ),
        (
            Table::Corpus,
            format!("photos\t{digest}\t7\thttps://e.org/a\t-\tspeed\n"),
            1,
            Why::Path("photos".to_owned()),
        ),
        (
            Table::Corpus,
            format!("photos/other.jpg\t{digest}\t7\thttps://e.org/big.jpg\t-\tspeed\n"),
            1,
            Why::NotNamed("photos/other.jpg".to_owned()),
        ),
        (
            Table::Corpus,
            format!("photos/big.jpg\t{digest}\t7\thttps://e.org/other.jpg\t-\tspeed\n"),
            1,
            Why::NotNamed("photos/big.jpg".to_owned()),
        ),
        (
            Table::Corpus,
            "suite/a.png\tABC\t7\thttps://e.org/a\t-\tspeed\n".to_owned(),
            1,
            Why::Digest("ABC".to_owned()),
        ),
        (
            Table::Corpus,
            format!("suite/a.png\t{digest}\t0\thttps://e.org/a\t-\tspeed\n"),
            1,
            Why::Size("0".to_owned()),
        ),
        (
            Table::Corpus,
            format!("suite/a.png\t{digest}\t7\tfile:///a\t-\tspeed\n"),
            1,
            Why::Url("file:///a".to_owned()),
        ),
        (
            Table::Corpus,
            format!("suite/a.png\t{digest}\t7\thttps://e.org/a.zip\t../a\tspeed\n"),
            1,
            Why::Path("../a".to_owned()),
        ),
        (
            Table::Corpus,
            format!("suite/a.png\t{digest}\t7\thttps://e.org/a.rar\tin/a.jpg\tspeed\n"),
            1,
            Why::Packing("https://e.org/a.rar".to_owned()),
        ),
        (
            Table::Corpus,
            format!("suite/a.png\t{digest}\t7\thttps://e.org/a\t-\tspeed,\n"),
            1,
            Why::Purposes("speed,".to_owned()),
        ),
        (
            Table::Corpus,
            suite.clone(),
            2,
            Why::Unused("photos".to_owned()),
        ),
    ]
}

/// Verifies: REQ-FORMAT-262. Technique: fault-injection. Oracle: specification.
/// A wrong row of each kind into each table; the manifest's definition
/// refuses the first that does not read or does not hold, with its table,
/// its line and why.
#[test]
fn a_wrong_row_is_refused_at_its_table_and_line() {
    let cases = [wrong_terms_and_sources(), wrong_files(), wrong_corpus()].concat();
    for (table, text, line, why) in cases {
        let refused = with(table, &text).expect_err(&format!("{table}: {text:?}"));
        assert_eq!(
            (refused.table, refused.line, &refused.why),
            (table, line, &why),
            "{text:?}"
        );
        assert!(
            refused
                .to_string()
                .starts_with(&format!("{table}, line {line}: "))
        );
    }
    // Terms no source names: said at the line after the sources' last.
    let unused =
        with(Table::Terms, &format!("{TERMS}unused\tyes\t-\tnobody's\n")).expect_err("unused");
    assert_eq!(
        (unused.table, unused.line, unused.why),
        (Table::Sources, 3, Why::Unused("unused".to_owned()))
    );
}

/// Verifies: REQ-FORMAT-262. Technique: partition. Oracle: relation.
/// A round trip through the one writer of a row: every entry the manifest
/// admits reads back from its row as itself; one it cannot hold is
/// refused with why, and one with a tab in a column is not written.
#[test]
fn a_row_written_reads_back() {
    let manifest = manifest();
    let member = Entry {
        path: "suite/in/a.png".to_owned(),
        digest: Digest::of(b"a"),
        size: 1,
        origin: "http://e.org/set.tar.gz".to_owned(),
        member: Some("in/a.png".to_owned()),
        purposes: BTreeSet::from([Purpose::Conformance, Purpose::Colour]),
    };
    assert_eq!(manifest.admits(&member), Ok(()));
    let row = member.row().expect("written");
    assert_eq!(
        row,
        format!(
            "suite/in/a.png\t{}\t1\thttp://e.org/set.tar.gz\tin/a.png\tconformance,colour\n",
            Digest::of(b"a")
        )
    );
    let again = Manifest::read(TERMS, SOURCES, FILES, &format!("{}{row}", corpus()))
        .expect("the corpus with the row");
    assert_eq!(again.entry("suite/in/a.png"), Some(&member));
    let backslash = Entry {
        path: "suite/a\\b.png".to_owned(),
        ..member.clone()
    };
    assert_eq!(
        manifest.admits(&backslash),
        Err(Why::Path("suite/a\\b.png".to_owned()))
    );
    let tabbed = Entry {
        origin: "https://e.org/a\tb".to_owned(),
        ..member.clone()
    };
    assert_eq!(
        tabbed.row(),
        Err(atomos_tsv::Unwritable::Separator("origin"))
    );
    assert_eq!(
        manifest.admits(&tabbed),
        Err(Why::Unwritable(atomos_tsv::Unwritable::Separator("origin")))
    );
    let empty = Entry { size: 0, ..member };
    assert_eq!(manifest.admits(&empty), Err(Why::Size("0".to_owned())));
}

/// Verifies: REQ-FORMAT-262. Technique: partition. Oracle: specification.
/// The columns each reader reads are the ones the carried table's header
/// declares.
#[test]
fn the_carried_tables_declare_the_columns_read() {
    use atomos_picture_lab::manifest::{
        CORPUS, CORPUS_FORM, FILES as CARRIED_FILES, FILES_FORM, SOURCES as CARRIED_SOURCES,
        SOURCES_FORM, TERMS as CARRIED_TERMS, TERMS_FORM,
    };

    TERMS_FORM.declared(CARRIED_TERMS).expect("terms.tsv");
    SOURCES_FORM.declared(CARRIED_SOURCES).expect("sources.tsv");
    FILES_FORM.declared(CARRIED_FILES).expect("files.tsv");
    CORPUS_FORM.declared(CORPUS).expect("corpus.tsv");
}
