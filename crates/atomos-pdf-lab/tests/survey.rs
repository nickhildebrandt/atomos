// SPDX-License-Identifier: Apache-2.0

//! The survey over sources hosted on the loopback in place of GitHub and
//! hayro's asset host: each kind of listing, a file two sources give held
//! once, a file that cannot be had said, the seeds chosen, and the table
//! written read back as the manifest's.

mod common;

use std::collections::BTreeSet;

use atomos_corpora::store::{Pinned, Store};
use atomos_pdf_lab::manifest::{Digest, Entry, Gate, Manifest};
use atomos_pdf_lab::survey::{Error, Hosts, Kept, SEED_MOST_BYTES, SEEDS, survey, written};
use atomos_testkit::hosted::{Fault, Hosted};

use common::{corrupted_zip, gzip, scheduler, tar, zip};

/// The terms of the tests' sources: one redistributed, one not.
const TERMS: &str = "open\tyes\t-\tfree to share\nclosed\tno\t-\tnot stated\n";

/// What each of `left_out` -- a path or a URL, and why -- names.
fn said(left_out: &[(String, String)]) -> Vec<&str> {
    left_out.iter().map(|(name, _)| name.as_str()).collect()
}

/// The hosts of the survey on `host`.
fn hosts(host: &Hosted) -> Hosts {
    Hosts {
        codeload: host.url("/codeload"),
        raw: host.url("/raw"),
        hayro: host.url("/assets"),
    }
}

/// `members` as a tar archive packed with gzip, as GitHub serves a tree.
fn tar_gz(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer =
        atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Ustar);
    writer
        .put(
            &atomos_archive::tar::Header::directory(b"repo-v1/"),
            &mut &b""[..],
        )
        .expect("a directory");
    for (name, bytes) in members {
        writer
            .put(
                &atomos_archive::tar::Header::file(
                    name.as_bytes(),
                    u64::try_from(bytes.len()).expect("a size"),
                ),
                &mut &bytes[..],
            )
            .expect("a member");
    }
    gzip(&writer.finish().expect("an archive"))
}

/// The sources table of a source of each listing, the archive's on `host`.
fn sources(host: &Hosted) -> String {
    format!(
        "tree\topen\tv1\thttps://github.com/o/repo\ttree test/pdfs\tparse,render\tx\n\
         linked\topen\tv1\thttps://github.com/o/repo\tlinks test/pdfs\tparse\tx\n\
         hayro\topen\tv2\thttps://github.com/o/hayro\thayro custom\tparse\tx\n\
         big\tclosed\t2026-12-24\thttps://example.org/big\tarchive {}\tparse,signature\tx\n\
         pages\tclosed\t2026-12-28\thttps://example.org/pages\tfiles {} {}\tparse\tx\n",
        host.url("/big.zip"),
        host.url("/pages/x/p.pdf"),
        host.url("/pages/q.pdf"),
    )
}

/// On `host`, a source of each listing: a tree with a file of each kind
/// and two links, one to a file that is not there; hayro's custom
/// manifest of each kind of item, one the tree's file again; an archive
/// with the tree's file again and an empty file; a publisher's page of
/// two files, one of them not there.
fn host_every_listing(host: &Hosted) {
    let large = vec![b'%'; usize::try_from(SEED_MOST_BYTES).expect("a size") + 1];
    host.host(
        "/codeload/o/repo/tar.gz/v1",
        tar_gz(&[
            ("repo-v1/test/pdfs/a.pdf", b"%PDF-a"),
            // Letters beyond ASCII: behind a NUL byte, in bytes that are no
            // UTF-8, and in a UTF-8 text, which the repository could not
            // hold as it is.
            ("repo-v1/test/pdfs/binary.pdf", b"%PDF-\x00\xd0\xb2"),
            ("repo-v1/test/pdfs/latin1.pdf", b"%PDF-\xe2\xe3\xcf\xd3"),
            (
                "repo-v1/test/pdfs/text.pdf",
                "%PDF-\u{432}\u{433}".as_bytes(),
            ),
            ("repo-v1/test/pdfs/sub/A large \u{e9}.PDF", &large),
            ("repo-v1/test/pdfs/notes.txt", b"not a PDF file"),
            ("repo-v1/other/c.pdf", b"%PDF-elsewhere"),
            (
                "repo-v1/test/pdfs/b.pdf.link",
                format!("{}\n", host.url("/linked/b.pdf")).as_bytes(),
            ),
            (
                "repo-v1/test/pdfs/gone.pdf.link",
                host.url("/gone.pdf").as_bytes(),
            ),
        ]),
        Fault::default(),
    );
    host.host("/linked/b.pdf", b"%PDF-b".to_vec(), Fault::default());
    host.host(
        "/raw/o/hayro/v2/tests/manifest_custom.json",
        br#"["h1", {"id": "h2", "link": true, "last_page": 0},
            {"id": "h3", "file": "pdfs/other/h3.pdf"}, "same"]"#
            .to_vec(),
        Fault::default(),
    );
    host.host(
        "/raw/o/hayro/v2/tests/pdfs/custom/h1.pdf",
        b"%PDF-h1".to_vec(),
        Fault::default(),
    );
    host.host(
        "/assets/custom/h2.pdf",
        b"%PDF-h2".to_vec(),
        Fault::default(),
    );
    host.host(
        "/raw/o/hayro/v2/tests/pdfs/other/h3.pdf",
        b"%PDF-h3".to_vec(),
        Fault::default(),
    );
    host.host(
        "/raw/o/hayro/v2/tests/pdfs/custom/same.pdf",
        b"%PDF-a".to_vec(),
        Fault::default(),
    );
    host.host(
        "/big.zip",
        zip(&[
            ("in/z.pdf", b"%PDF-z"),
            ("readme", b"words"),
            ("in/again.pdf", b"%PDF-a"),
            ("in/empty.pdf", b""),
        ]),
        Fault::default(),
    );
    host.host("/pages/x/p.pdf", b"%PDF-p".to_vec(), Fault::default());
}

/// Verifies: REQ-PDF-49. Technique: equivalence partitioning over the
/// listings. Oracle: the survey's definition (the module's documentation):
/// a tree's PDF files beneath its path with their raw origins, escaped
/// as a URL's path holds them, a link's
/// file from its URL, hayro's items from the asset host or the
/// repository, an archive's PDF members, a page's files from their URLs
/// by their last segments; a file given twice held once
/// under its first path with the gates of both; a file that cannot be had,
/// and one the table cannot hold, left out and said; the seeds the small
/// files of redistributed terms the repository can hold as they are (a
/// UTF-8 text with letters beyond ASCII none); the table written read back
/// as the same files.
#[test]
fn every_listing_is_surveyed_and_its_table_reads_back() {
    let host = Hosted::start();
    host_every_listing(&host);
    let tables = Manifest::read_sources(TERMS, &sources(&host)).expect("the sources");
    let surveyed = survey(&tables, &scheduler(), &hosts(&host), &Kept::none()).expect("surveyed");

    let found: Vec<(&str, &str, Option<&str>)> = surveyed
        .entries
        .iter()
        .map(|entry| {
            (
                entry.path.as_str(),
                entry.origin.as_str(),
                entry.member.as_deref(),
            )
        })
        .collect();
    let raw = host.url("/raw/o/repo/v1/test/pdfs");
    let hayro = host.url("/raw/o/hayro/v2/tests/pdfs");
    assert_eq!(
        found,
        [
            ("tree/a.pdf", format!("{raw}/a.pdf").as_str(), None),
            (
                "tree/binary.pdf",
                format!("{raw}/binary.pdf").as_str(),
                None
            ),
            (
                "tree/latin1.pdf",
                format!("{raw}/latin1.pdf").as_str(),
                None
            ),
            (
                "tree/sub/A large \u{e9}.PDF",
                format!("{raw}/sub/A%20large%20%C3%A9.PDF").as_str(),
                None
            ),
            ("tree/text.pdf", format!("{raw}/text.pdf").as_str(), None),
            ("linked/b.pdf", host.url("/linked/b.pdf").as_str(), None),
            (
                "hayro/h1.pdf",
                format!("{hayro}/custom/h1.pdf").as_str(),
                None
            ),
            (
                "hayro/h2.pdf",
                host.url("/assets/custom/h2.pdf").as_str(),
                None
            ),
            (
                "hayro/h3.pdf",
                format!("{hayro}/other/h3.pdf").as_str(),
                None
            ),
            (
                "big/in/z.pdf",
                host.url("/big.zip").as_str(),
                Some("in/z.pdf")
            ),
            ("pages/p.pdf", host.url("/pages/x/p.pdf").as_str(), None),
        ]
    );
    let a = &surveyed.entries[0];
    assert_eq!((a.digest, a.size), (Digest::of(b"%PDF-a"), 6));
    assert_eq!(surveyed.repeated.get("hayro"), Some(&1));
    assert_eq!(surveyed.repeated.get("big"), Some(&1));
    assert_eq!(said(&surveyed.refused), ["big/in/empty.pdf"]);
    assert_eq!(
        said(&surveyed.unfetched),
        [host.url("/gone.pdf"), host.url("/pages/q.pdf")]
    );
    let seeds: Vec<&str> = surveyed
        .entries
        .iter()
        .filter(|entry| entry.gates.contains(&Gate::Seed))
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        seeds,
        [
            "tree/a.pdf",
            "tree/binary.pdf",
            "tree/latin1.pdf",
            "linked/b.pdf",
            "hayro/h1.pdf",
            "hayro/h2.pdf",
            "hayro/h3.pdf"
        ]
    );
    assert_eq!(
        surveyed.entries[0].gates,
        BTreeSet::from([Gate::Parse, Gate::Render, Gate::Signature, Gate::Seed])
    );

    let table = written(&surveyed.entries);
    let read = Manifest::read(TERMS, &sources(&host), &table).expect("the table reads");
    assert_eq!(read.entries(), &surveyed.entries[..]);
}

/// Verifies: REQ-PDF-49. Technique: property of the choice, over a tree
/// of more small files than seeds, listed from its root (`tree .`). Oracle: the survey's definition -- at
/// most [`SEEDS`] seeds, the same ones on every survey.
#[test]
fn the_seeds_are_as_many_as_chosen_and_the_same_every_time() {
    let host = Hosted::start();
    let names: Vec<String> = (0..SEEDS + 8)
        .map(|i| format!("repo-v1/test/pdfs/{i}.pdf"))
        .collect();
    let bodies: Vec<Vec<u8>> = (0..SEEDS + 8)
        .map(|i| format!("%PDF-{i}").into_bytes())
        .collect();
    let members: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&bodies)
        .map(|(name, body)| (name.as_str(), body.as_slice()))
        .collect();
    host.host(
        "/codeload/o/repo/tar.gz/v1",
        tar_gz(&members),
        Fault::default(),
    );
    let tables = Manifest::read_sources(
        TERMS,
        "tree\topen\tv1\thttps://github.com/o/repo\ttree .\tparse\tx\n\
         spare\tclosed\tv1\thttps://github.com/o/repo\ttree nothing/here\tparse\tx\n",
    )
    .expect("the sources");
    let seeds = || -> Vec<String> {
        survey(&tables, &scheduler(), &hosts(&host), &Kept::none())
            .expect("surveyed")
            .entries
            .into_iter()
            .filter(|entry| entry.gates.contains(&Gate::Seed))
            .map(|entry| entry.path)
            .collect()
    };
    let first = seeds();
    assert_eq!(first.len(), SEEDS);
    assert_eq!(first, seeds());
}

/// Verifies: REQ-PDF-49. Technique: state transition. Oracle: the
/// survey's definition (the module's documentation) -- a file a link or
/// hayro's manifest names that the former table pinned under its path and
/// origin, and whose bytes the store holds at its SHA-256 and size, is
/// taken over as it stands and its server not asked, though the file
/// changed there; one whose laid file is not the table's is said and asked
/// for again; a publisher's page is asked for again though laid; the table
/// is the former's.
#[test]
fn a_survey_takes_over_the_rows_whose_files_the_store_holds() {
    let host = Hosted::start();
    host_every_listing(&host);
    let tables = Manifest::read_sources(TERMS, &sources(&host)).expect("the sources");
    let former = survey(&tables, &scheduler(), &hosts(&host), &Kept::none()).expect("surveyed");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let store = Store::at(directory.path());
    // The files fetched by themselves laid, and the archive's member: a
    // tree's come in its archive.
    let laid: Vec<Pinned> = former
        .entries
        .iter()
        .filter(|entry| !entry.path.starts_with("tree/"))
        .map(Entry::pinned)
        .collect();
    let filled = store.fill(&laid, &scheduler(), &|_| ());
    assert_eq!((filled.fetched, filled.failed.len()), (6, 0));
    // The link's file changed at its server, and one of hayro's damaged
    // where it lies, at its size.
    host.host(
        "/linked/b.pdf",
        b"%PDF-b changed".to_vec(),
        Fault::default(),
    );
    let h3 = former
        .entries
        .iter()
        .find(|entry| entry.path == "hayro/h3.pdf")
        .expect("hayro's file");
    std::fs::write(store.place(&h3.digest.0), b"%PDF-H3").expect("damaged");
    let before = host.heard().len();
    let again = survey(
        &tables,
        &scheduler(),
        &hosts(&host),
        &Kept::of(&former.entries, &store),
    )
    .expect("surveyed again");
    let asked: Vec<String> = host.heard()[before..]
        .iter()
        .map(|request| request.path.clone())
        .collect();
    for (path, asked_again) in [
        ("/linked/b.pdf", false),
        ("/assets/custom/h2.pdf", false),
        ("/raw/o/hayro/v2/tests/pdfs/other/h3.pdf", true),
        ("/pages/x/p.pdf", true),
    ] {
        assert_eq!(
            asked.iter().any(|one| one == path),
            asked_again,
            "{path}: {asked:?}"
        );
    }
    // The link's file and two of hayro's taken over.
    assert_eq!(again.kept, 3);
    assert_eq!(said(&again.damaged), ["hayro/h3.pdf"]);
    assert_eq!(written(&again.entries), written(&former.entries));
}

/// Verifies: REQ-PDF-49. Technique: error guessing. Oracle: the survey's
/// definition -- a source that cannot be listed at all is an error that
/// names it: a tree whose home is not on GitHub, a tree or links that are
/// not hosted, a test manifest that is not hayro's list, an archive that
/// does not read or whose PDF member does not.
#[test]
fn a_source_that_cannot_be_listed_is_said() {
    let host = Hosted::start();
    host.host(
        "/raw/o/hayro/v2/tests/manifest_corpus.json",
        br#"{"id": "not a list"}"#.to_vec(),
        Fault::default(),
    );
    host.host(
        "/raw/o/hayro/v2/tests/manifest_pdfjs.json",
        br#"[{"first_page": 0}]"#.to_vec(),
        Fault::default(),
    );
    host.host(
        "/raw/o/hayro/v2/tests/manifest_pdfbox.json",
        b"[3]".to_vec(),
        Fault::default(),
    );
    host.host("/plain.tar.gz", b"not gzip".to_vec(), Fault::default());
    host.host(
        "/plain.zip",
        b"not a ZIP archive".to_vec(),
        Fault::default(),
    );
    // Archives that read, with a PDF member whose data does not: cut
    // inside it, and changed where it lies.
    let whole = tar(&[("cut.pdf", &[b'%'; 600])]);
    host.host("/cut.tar.gz", gzip(&whole[..700]), Fault::default());
    host.host(
        "/corrupted.zip",
        corrupted_zip("c.pdf", b"%PDF-c"),
        Fault::default(),
    );
    let refused = |row: String| {
        let tables =
            Manifest::read_sources("open\tyes\t-\tfree to share\n", &row).expect("the sources");
        survey(&tables, &scheduler(), &hosts(&host), &Kept::none()).expect_err("refused")
    };
    let elsewhere = refused("s\topen\tv1\thttps://example.org/s\ttree .\tparse\tx\n".to_owned());
    assert!(
        matches!(&elsewhere, Error::NotGitHub { source_name, .. } if source_name == "s"),
        "{elsewhere}"
    );
    let unhosted = refused("s\topen\tv1\thttps://github.com/o/repo\ttree .\tparse\tx\n".to_owned());
    assert!(
        matches!(&unhosted, Error::Fetched { url, .. } if url.ends_with("/codeload/o/repo/tar.gz/v1")),
        "{unhosted}"
    );
    let unlinked =
        refused("s\topen\tv1\thttps://github.com/o/repo\tlinks .\tparse\tx\n".to_owned());
    assert!(
        matches!(&unlinked, Error::Fetched { url, .. } if url.ends_with("/codeload/o/repo/tar.gz/v1")),
        "{unlinked}"
    );
    for kind in ["corpus", "pdfjs", "pdfbox"] {
        let unread = refused(format!(
            "s\topen\tv2\thttps://github.com/o/hayro\thayro {kind}\tparse\tx\n"
        ));
        assert!(matches!(unread, Error::Unread { .. }), "{unread}");
    }
    for archive in [
        "/plain.tar.gz",
        "/plain.zip",
        "/cut.tar.gz",
        "/corrupted.zip",
    ] {
        let unread = refused(format!(
            "s\topen\tv1\thttps://e.org/s\tarchive {}\tparse\tx\n",
            host.url(archive)
        ));
        assert!(
            matches!(&unread, Error::Unread { url, .. } if url.ends_with(archive)),
            "{unread}"
        );
    }
    let elsewhere =
        refused("s\topen\tv2\thttps://github.com/o/\thayro custom\tparse\tx\n".to_owned());
    assert!(matches!(elsewhere, Error::NotGitHub { .. }), "{elsewhere}");
}

/// Verifies: REQ-PDF-49. Technique: equivalence partitioning. Oracle: the
/// published hosts -- GitHub's archives and raw files and hayro's asset
/// host, each over HTTPS.
#[test]
fn the_published_hosts_are_https() {
    let published = Hosts::published();
    for url in [&published.codeload, &published.raw, &published.hayro] {
        assert!(url.starts_with("https://"), "{url}");
    }
}
