// SPDX-License-Identifier: Apache-2.0

//! The corpus manifest read: the tables the crate carries, and the reader
//! by the partitions of its input -- a valid manifest, and each way a line
//! fails, refused at its line -- and a gate's sample by its seed, and the
//! files the parse-level gate reads in each tier.

use std::collections::BTreeSet;

use atomos_pdf_lab::manifest::{
    Digest, Entry, Error, Gate, Listing, Manifest, PARSE_SAMPLE, Packing, Reach, SEED_CORPUS,
    SEED_PREFIX, Table, Why,
};

/// A terms table of one redistributed and one other set of terms.
const TERMS: &str = "# a comment\n\
    open\tyes\thttps://example.org/licence\tfree to share\n\
    \n\
    closed\tno\t-\tterms the source does not state\n";

/// A sources table of a source under each.
const SOURCES: &str = "one\topen\tv1\thttps://example.org/one\ttree test/pdfs\tparse\tthe first\n\
    two\tclosed\t2026-12-24\thttps://example.org/two\tarchive https://example.org/two.zip\tparse,render\tthe second\n";

/// A sources row of `listing` and `gates`, its other columns valid.
fn source(listing: &str, gates: &str) -> String {
    format!("one\topen\tv1\thttps://e.org\t{listing}\t{gates}\tx\n")
}

/// A digest written out.
const DIGEST: &str = "0f44da5152adf8cafcd7b0057d840310d78e17d033ee5414da0881b6dcd130ab";

/// A corpus row of `path` with `gates`, its other columns valid.
fn row(path: &str, gates: &str) -> String {
    format!("{path}\t{DIGEST}\t12\thttps://example.org/{path}\t-\t{gates}\n")
}

/// A corpus table with a row for each source.
fn corpus() -> String {
    row("one/a.pdf", "parse,seed") + &row("two/sub/b.pdf", "parse,render")
}

/// The error `corpus` gives with the valid terms and sources.
fn corpus_error(corpus: &str) -> Error {
    Manifest::read(TERMS, SOURCES, corpus).expect_err("refused")
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the manifest's definition (the module's documentation): each
/// file's path, digest, size, origin, member and gates, its source and its
/// terms.
#[test]
fn a_valid_manifest_reads_every_file_with_its_source_and_terms() {
    let corpus = row("one/a.pdf", "parse,seed")
        + &format!(
            "two/sub/b.pdf\t{DIGEST}\t3\thttps://example.org/two.zip\tin/b.pdf\trender,parse\n"
        );
    let manifest = Manifest::read(TERMS, SOURCES, &corpus).expect("a manifest");
    let entries = manifest.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "one/a.pdf");
    assert_eq!(entries[0].source(), "one");
    assert_eq!(entries[0].digest.to_string(), DIGEST);
    assert_eq!(entries[0].size, 12);
    assert_eq!(entries[0].member, None);
    assert_eq!(entries[0].gates, BTreeSet::from([Gate::Parse, Gate::Seed]));
    assert_eq!(entries[1].member.as_deref(), Some("in/b.pdf"));
    assert_eq!(entries[1].origin, "https://example.org/two.zip");
    let terms = manifest.terms_of(&entries[1]).expect("its terms");
    assert_eq!(terms.name, "closed");
    assert!(!terms.redistributed);
    assert_eq!(terms.stated, None);
    let terms = manifest.terms_of(&entries[0]).expect("its terms");
    assert_eq!(terms.stated.as_deref(), Some("https://example.org/licence"));
    let source = manifest.source("two").expect("a source");
    assert_eq!(
        (source.version.as_str(), source.about.as_str()),
        ("2026-12-24", "the second")
    );
    assert_eq!(manifest.sources().count(), 2);
    assert_eq!(
        source.listing,
        Listing::Archive("https://example.org/two.zip".to_owned())
    );
    assert_eq!(source.gates, BTreeSet::from([Gate::Parse, Gate::Render]));
    let terms = manifest.terms(source).expect("its terms");
    assert_eq!(terms.name, "closed");
    assert_eq!(manifest.used_by(Gate::Render).count(), 1);
    assert_eq!(manifest.used_by(Gate::Signature).count(), 0);
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the manifest's definition -- each malformed column refused at
/// its table and line, with what is wrong.
#[test]
fn a_malformed_corpus_row_is_refused_at_its_line() {
    let cases: [(String, Why); 12] = [
        (
            "one/a.pdf\tx\n".to_owned(),
            Why::Columns {
                expected: 6,
                found: 2,
            },
        ),
        (
            "one/a.pdf\t\t12\thttps://e.org/a\t-\tparse\n".to_owned(),
            Why::Empty("sha256"),
        ),
        (row("one", "parse"), Why::Path("one".to_owned())),
        (
            row("one/../a.pdf", "parse"),
            Why::Path("one/../a.pdf".to_owned()),
        ),
        (
            row("three/a.pdf", "parse"),
            Why::UnknownSource("three/a.pdf".to_owned()),
        ),
        (
            format!(
                "one/a.pdf\t{}\t12\thttps://e.org/a\t-\tparse\n",
                DIGEST.to_uppercase()
            ),
            Why::Digest(DIGEST.to_uppercase()),
        ),
        (
            format!("one/a.pdf\t{DIGEST}\t0\thttps://e.org/a\t-\tparse\n"),
            Why::Size("0".to_owned()),
        ),
        (
            format!("one/a.pdf\t{DIGEST}\t+3\thttps://e.org/a\t-\tparse\n"),
            Why::Size("+3".to_owned()),
        ),
        (
            format!("one/a.pdf\t{DIGEST}\t3\tftp://e.org/a\t-\tparse\n"),
            Why::Url("ftp://e.org/a".to_owned()),
        ),
        (
            format!("one/a.pdf\t{DIGEST}\t3\thttps://e.org/a.zip\t../a\tparse\n"),
            Why::Path("../a".to_owned()),
        ),
        (
            row("one/a.pdf", "parse,parse"),
            Why::Gates("parse,parse".to_owned()),
        ),
        (
            format!("one/a.pdf\t{DIGEST}\t3\thttps://e.org/a.pdf\tin/a.pdf\tparse\n"),
            Why::Packing("https://e.org/a.pdf".to_owned()),
        ),
    ];
    for (corpus, why) in cases {
        let refused = corpus_error(&(corpus + &row("two/b.pdf", "parse")));
        assert_eq!(
            refused,
            Error {
                table: Table::Corpus,
                line: 1,
                why
            }
        );
    }
}

/// Verifies: REQ-PDF-49. Technique: equivalence partitioning. Oracle: the
/// reader's definition -- a former table's rows read one by one with the
/// sources, as a survey takes them over: a row that reads is had, though
/// a source names no row; a row of a source no longer named and a row
/// that does not read are counted, not had.
#[test]
fn a_former_table_s_rows_are_read_one_by_one_with_the_sources() {
    let sources = Manifest::read_sources(TERMS, SOURCES).expect("the sources");
    let former = row("one/a.pdf", "parse") + &row("gone/c.pdf", "parse") + "not a row\n";
    let (read, unread) = sources.rows_reading(&former);
    let paths: Vec<&str> = read.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!((paths, unread), (vec!["one/a.pdf"], 2));
}

/// Verifies: REQ-PDF-26, REQ-PDF-28. Technique: equivalence partitioning.
/// Oracle: the manifest's definition -- a gate it does not know, a path
/// twice, a seed of terms that are not redistributed, a source with no
/// file.
#[test]
fn the_rows_are_held_to_each_other() {
    assert_eq!(
        corpus_error(&(corpus() + &row("one/c.pdf", "parse,draw"))).why,
        Why::Gates("parse,draw".to_owned())
    );
    let twice = corpus_error(&(corpus() + &row("one/a.pdf", "parse")));
    assert_eq!(
        twice,
        Error {
            table: Table::Corpus,
            line: 3,
            why: Why::Twice("one/a.pdf".to_owned())
        }
    );
    assert!(
        twice.to_string().starts_with("corpus.tsv, line 3: "),
        "{}",
        atomos_error::said(&twice)
    );
    assert_eq!(
        corpus_error(&(corpus() + &row("two/c.pdf", "seed"))).why,
        Why::SeedNotRedistributed("two/c.pdf".to_owned())
    );
    assert_eq!(
        corpus_error(&row("one/a.pdf", "parse")),
        Error {
            table: Table::Corpus,
            line: 1,
            why: Why::Unused("two".to_owned())
        }
    );
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the manifest's definition -- the terms and sources tables'
/// columns, names and references.
#[test]
fn malformed_terms_and_sources_are_refused_at_their_line() {
    let terms_cases = [
        (
            "open\tyes\t-\n",
            Why::Columns {
                expected: 4,
                found: 3,
            },
        ),
        ("Open\tyes\t-\tx\n", Why::Name("Open".to_owned())),
        ("open\tmaybe\t-\tx\n", Why::YesNo("maybe".to_owned())),
        ("open\tyes\tftp://x\tx\n", Why::Url("ftp://x".to_owned())),
        (
            "open\tyes\t-\tx\nopen\tno\t-\ty\n",
            Why::Twice("open".to_owned()),
        ),
        (
            "open\tyes\thttps:///x\tx\n",
            Why::Url("https:///x".to_owned()),
        ),
    ];
    for (terms, why) in terms_cases {
        let refused = Manifest::read(terms, SOURCES, &corpus()).expect_err("refused");
        assert_eq!(refused.table, Table::Terms);
        assert_eq!(refused.why, why);
    }
    // Said with its table's file and line, as a reader looks for it.
    let refused = Manifest::read("Open\tyes\t-\tx\n", SOURCES, &corpus()).expect_err("refused");
    assert!(
        refused.to_string().starts_with("terms.tsv, line 1: "),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the manifest's definition -- the sources table's columns,
/// names, terms, home, listing and gates.
#[test]
fn malformed_sources_are_refused_at_their_line() {
    let sources_cases = [
        (
            "one\topen\tv1\thttps://e.org\ttree .\tparse\n".to_owned(),
            Why::Columns {
                expected: 7,
                found: 6,
            },
        ),
        (
            "one two\topen\tv1\thttps://e.org\ttree .\tparse\tx\n".to_owned(),
            Why::Name("one two".to_owned()),
        ),
        (
            ".one\topen\tv1\thttps://e.org\ttree .\tparse\tx\n".to_owned(),
            Why::Name(".one".to_owned()),
        ),
        (
            "one\tother\tv1\thttps://e.org\ttree .\tparse\tx\n".to_owned(),
            Why::UnknownTerms("other".to_owned()),
        ),
        (
            "one\topen\tv1\thttp://e.org\ttree .\tparse\tx\n".to_owned(),
            Why::Url("http://e.org".to_owned()),
        ),
        // RFC 3986 read strictly: a malformed escape, an IPv6 literal left
        // open.
        (
            "one\topen\tv1\thttps://e.org/%zz\ttree .\tparse\tx\n".to_owned(),
            Why::Url("https://e.org/%zz".to_owned()),
        ),
        (
            "one\topen\tv1\thttps://[2001:db8::1/\ttree .\tparse\tx\n".to_owned(),
            Why::Url("https://[2001:db8::1/".to_owned()),
        ),
        (
            source("tree .", "parse") + &source("tree .", "parse"),
            Why::Twice("one".to_owned()),
        ),
        (source("tree", "parse"), Why::Listing("tree".to_owned())),
        (
            source("tree ../x", "parse"),
            Why::Listing("tree ../x".to_owned()),
        ),
        (
            source("links a//b", "parse"),
            Why::Listing("links a//b".to_owned()),
        ),
        (
            source("archive ftp://e.org/a.zip", "parse"),
            Why::Listing("archive ftp://e.org/a.zip".to_owned()),
        ),
        (
            source("archive https://e.org/a.rar", "parse"),
            Why::Listing("archive https://e.org/a.rar".to_owned()),
        ),
        (
            source("hayro Corpus", "parse"),
            Why::Listing("hayro Corpus".to_owned()),
        ),
        (
            source("files https://e.org/a.zip", "parse"),
            Why::Listing("files https://e.org/a.zip".to_owned()),
        ),
        (
            source("crawl https://e.org", "parse"),
            Why::Listing("crawl https://e.org".to_owned()),
        ),
        (
            source("tree .", "parse,seed"),
            Why::Gates("parse,seed".to_owned()),
        ),
        (source("tree .", "draw"), Why::Gates("draw".to_owned())),
    ];
    for (sources, why) in sources_cases {
        let refused = Manifest::read(TERMS, &sources, &corpus()).expect_err("refused");
        assert_eq!(refused.table, Table::Sources);
        assert_eq!(refused.why, why);
    }
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the manifest's definition -- terms no source names are
/// refused at the sources table's last line.
#[test]
fn terms_no_source_names_are_refused() {
    let unused = Manifest::read(
        &(TERMS.to_owned() + "spare\tyes\t-\tnamed by nothing\n"),
        SOURCES,
        &corpus(),
    )
    .expect_err("refused");
    assert_eq!(
        unused,
        Error {
            table: Table::Sources,
            line: 2,
            why: Why::Unused("spare".to_owned())
        }
    );
    assert_eq!(
        unused.to_string(),
        "sources.tsv, line 2: \"spare\" is named by nothing"
    );
}

/// Verifies: REQ-PDF-26, REQ-PDF-28. Technique: inspection by test.
/// Oracle: the manifest's definition -- the tables the crate carries
/// read, every source names its terms, every seed is redistributed.
#[test]
fn the_pinned_manifest_reads() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    assert_ne!(manifest.entries().len(), 0);
    for entry in manifest.used_by(Gate::Seed) {
        assert!(
            manifest
                .terms_of(entry)
                .is_some_and(|terms| terms.redistributed)
        );
    }
    for entry in manifest.entries() {
        assert!(manifest.source(entry.source()).is_some(), "{}", entry.path);
    }
}

/// Verifies: REQ-PDF-28. Technique: inspection by test.
/// Oracle: the pinned corpus table -- the seeds committed to the fuzz
/// target's corpus are exactly its seed rows' files: every file there of
/// a seed's name is the bytes of the seed row of that name, and every
/// seed row's file is there.
#[test]
fn the_committed_seeds_are_the_seed_rows_files() {
    let manifest = Manifest::pinned().expect("the pinned manifest reads");
    let rows: std::collections::BTreeMap<String, &Entry> = manifest
        .used_by(Gate::Seed)
        .map(|entry| (entry.seed_name(), entry))
        .collect();
    // Named as the path it is beneath the workspace, so that a change to
    // a seed tests this (M0.27): the corpus the seeds task writes.
    let directory = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/corpus/read_pdf_cross_reference"
    ));
    assert!(directory.ends_with(SEED_CORPUS));
    let mut committed = BTreeSet::new();
    for listed in std::fs::read_dir(directory).expect("the fuzz target's corpus") {
        let path = listed.expect("listed").path();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        if !name.starts_with(SEED_PREFIX) {
            continue;
        }
        let row = rows
            .get(&name)
            .unwrap_or_else(|| panic!("{name} is no seed row's: `cargo xtask pdf-lab seeds`"));
        let bytes = std::fs::read(&path).expect("the seed");
        assert_eq!(Digest::of(&bytes), row.digest, "{name} is not {}", row.path);
        committed.insert(name);
    }
    let named: BTreeSet<String> = rows.keys().cloned().collect();
    assert_eq!(committed, named, "the seed rows' files committed");
    assert_ne!(named.len(), 0);
}

/// Verifies: REQ-PDF-28. Technique: equivalence partitioning.
/// Oracle: the seed's name as defined -- its corpus path after the
/// prefix, every character but a letter, a digit, `.` and `_` a `-`.
#[test]
fn a_seed_is_named_by_its_corpus_path() {
    let entry = Entry {
        path: "verapdf/PDF_A-1b/6.1 File/\u{e9}.pdf".to_owned(),
        digest: Digest::of(b"x"),
        size: 1,
        origin: "https://example.org/a.pdf".to_owned(),
        member: None,
        gates: [Gate::Seed].into(),
    };
    assert_eq!(entry.seed_name(), "corpus-verapdf-PDF_A-1b-6.1-File--.pdf");
    assert!(entry.seed_name().starts_with(SEED_PREFIX));
}

/// Verifies: REQ-PDF-34. Technique: property-based testing over seeds.
/// Oracle: the sample's definition -- the same files for the same seed,
/// the first `count` of one order, all of them at most once, and every
/// file where `count` is as many or more.
#[test]
fn a_sample_is_reproducible_from_its_seed() {
    let corpus: String = (0..40)
        .map(|i| row(&format!("one/{i}.pdf"), "parse"))
        .collect::<String>()
        + &row("two/x.pdf", "render");
    let manifest = Manifest::read(TERMS, SOURCES, &corpus).expect("a manifest");
    let paths = |seed, count| -> Vec<String> {
        manifest
            .sample(Gate::Parse, seed, count)
            .into_iter()
            .map(|entry| entry.path.clone())
            .collect()
    };
    let first = paths(7, 10);
    assert_eq!(first, paths(7, 10));
    assert_eq!(first.len(), 10);
    assert_eq!(first.iter().collect::<BTreeSet<_>>().len(), 10);
    assert_eq!(paths(7, 20)[..10], first[..]);
    assert_ne!(first, paths(8, 10));
    let all = paths(7, 1000);
    assert_eq!(all.len(), 40);
    assert!(all.iter().all(|path| path.starts_with("one/")));
}

/// Verifies: REQ-PDF-34, REQ-PDF-247. Technique: equivalence
/// partitioning. Oracle: the gate's definition -- in the release tier
/// every file the gate uses; in every other tier, and where none is named,
/// the sample of its size, drawn from the files of a repository's tree
/// alone; a file a `.link` names said to lie on a third party's server.
#[test]
fn the_parse_gate_reads_every_file_in_the_release_tier_and_a_tree_sample_else() {
    let sources = format!(
        "{SOURCES}three\topen\tv1\thttps://example.org/three\tlinks test/pdfs\tparse\tthe third\n"
    );
    let corpus: String = (0..PARSE_SAMPLE + 20)
        .map(|i| row(&format!("one/{i:04}.pdf"), "parse"))
        .collect::<String>()
        + &row("three/l.pdf", "parse")
        + &row("two/r.pdf", "render")
        + &row("two/x.pdf", "parse");
    let manifest = Manifest::read(TERMS, &sources, &corpus).expect("a manifest");
    let whole = manifest.parse_gate(Reach::Whole);
    assert_eq!(whole.len(), PARSE_SAMPLE + 22);
    assert!(whole.iter().all(|entry| entry.gates.contains(&Gate::Parse)));
    let sample = manifest.parse_gate(Reach::Sample);
    assert_eq!(sample.len(), PARSE_SAMPLE);
    assert!(sample.iter().all(|entry| entry.path.starts_with("one/")));
    let linked: Vec<&str> = whole
        .iter()
        .filter(|entry| manifest.linked(entry))
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(linked, ["three/l.pdf"]);
    for (tier, reach) in [
        (Some("release"), Reach::Whole),
        (Some("feature"), Reach::Sample),
        (Some("commit"), Reach::Sample),
        (None, Reach::Sample),
    ] {
        assert_eq!(Reach::of_tier(tier.map(std::ffi::OsStr::new)), reach);
    }
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: SHA-256 written in 64 lower-case hexadecimal digits.
#[test]
fn a_digest_is_sixty_four_lower_case_digits() {
    assert_eq!(
        Digest::read(DIGEST).map(|d| d.to_string()),
        Some(DIGEST.to_owned())
    );
    assert_eq!(Digest::read(&DIGEST[1..]), None);
    assert_eq!(Digest::read(&DIGEST.replace('f', "g")), None);
    assert_eq!(
        Digest::of(b"").to_string(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(Gate::named("render"), Some(Gate::Render));
    assert_eq!(Gate::named("draw"), None);
    assert_eq!(Gate::Signature.word(), "signature");
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the listing's definition ([`Listing`]): each kind with its
/// argument, `.` for a whole repository; files at their URLs, each a PDF
/// file's by its last segment and no name twice; an HTTP origin read for
/// a file, since the file is held to its digest, its host an IPv6 address
/// among them (RFC 3986 section 3.2.2); the sources without the corpus.
#[test]
fn each_listing_and_an_http_origin_read() {
    assert_eq!(Listing::read("tree ."), Some(Listing::Tree(".".to_owned())));
    assert_eq!(
        Listing::read("links test/pdfs"),
        Some(Listing::Links("test/pdfs".to_owned()))
    );
    assert_eq!(
        Listing::read("hayro corpus"),
        Some(Listing::Hayro("corpus".to_owned()))
    );
    assert_eq!(
        Listing::read("archive https://e.org/a.tar.gz"),
        Some(Listing::Archive("https://e.org/a.tar.gz".to_owned()))
    );
    assert_eq!(
        Listing::read("files https://e.org/x/a.pdf http://f.org/b.PDF"),
        Some(Listing::Files(vec![
            ("a.pdf".to_owned(), "https://e.org/x/a.pdf".to_owned()),
            ("b.PDF".to_owned(), "http://f.org/b.PDF".to_owned())
        ]))
    );
    // The name is the path's last segment, read by the one reader of URI
    // references: a query after it is no part of it.
    assert_eq!(
        Listing::read("files https://e.org/c.pdf?download=1"),
        Some(Listing::Files(vec![(
            "c.pdf".to_owned(),
            "https://e.org/c.pdf?download=1".to_owned()
        )]))
    );
    for refused in [
        "files https://e.org/a.zip",
        "files https://e.org/",
        "files https://e.org",
        "files e.org/a.pdf",
        "files https://e.org/a.pdf https://f.org/y/a.pdf",
        "files https://e.org/a.pdf  https://e.org/b.pdf",
    ] {
        assert_eq!(Listing::read(refused), None, "{refused}");
    }
    // A host that is an IPv6 address, in its brackets, over either scheme.
    assert_eq!(
        Listing::read("archive http://[2001:db8::1]:8080/a.zip"),
        Some(Listing::Archive(
            "http://[2001:db8::1]:8080/a.zip".to_owned()
        ))
    );
    assert_eq!(Listing::read("tree"), None);
    let corpus =
        format!("one/a.pdf\t{DIGEST}\t3\thttp://e.org/a\t-\tparse\n") + &row("two/b.pdf", "parse");
    let manifest = Manifest::read(TERMS, SOURCES, &corpus).expect("a manifest");
    assert_eq!(manifest.entries()[0].origin, "http://e.org/a");
    let sources = Manifest::read_sources(TERMS, SOURCES).expect("the sources");
    assert_eq!(sources.entries().len(), 0);
    assert_eq!(
        sources
            .sources()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert!(Manifest::pinned_sources().is_ok());
}

/// Verifies: REQ-PDF-26. Technique: equivalence partitioning.
/// Oracle: the packings the lab reads, by a URL's end, in any case; a
/// row written by its one writer read back as the same file, and the
/// reader's reason for a file the table cannot hold.
#[test]
fn an_archive_s_packing_and_a_row_read_back() {
    assert_eq!(Packing::of("https://e.org/a.ZIP"), Some(Packing::Zip));
    assert_eq!(Packing::of("https://e.org/a.tar.gz"), Some(Packing::TarGz));
    assert_eq!(Packing::of("https://e.org/a.tgz"), Some(Packing::TarGz));
    assert_eq!(Packing::of("https://e.org/a.gz"), None);
    assert_eq!(Packing::of("https://e.org/a"), None);
    let manifest = Manifest::read(TERMS, SOURCES, &corpus()).expect("a manifest");
    for entry in manifest.entries() {
        assert_eq!(manifest.admits(entry), Ok(()));
    }
    let rows: String = manifest.entries().iter().map(Entry::row).collect();
    let again = Manifest::read(TERMS, SOURCES, &rows).expect("the rows read");
    assert_eq!(again.entries(), manifest.entries());
    let empty = Entry {
        size: 0,
        ..manifest.entries()[0].clone()
    };
    assert_eq!(manifest.admits(&empty), Err(Why::Size("0".to_owned())));
}
