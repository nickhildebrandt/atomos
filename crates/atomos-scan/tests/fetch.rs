// SPDX-License-Identifier: Apache-2.0

//! The feeds fetched, kept and taken again: from a publisher the test
//! stands up on the loopback, over TLS, as each feed's publisher publishes
//! it ([`common::published`]) -- asked again only whether each changed,
//! taken by the digests an earlier report names, NVD's held to its
//! `.meta` -- and every way it can go wrong said.

mod common;

use std::collections::BTreeSet;
use std::time::SystemTime;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;
use atomos_cache::Store;
use atomos_scan::feeds::{Addresses, Feed, Kept};
use atomos_scan::fetch::{Error, Feeds, Keeper, Taking, reduced, stored};
use atomos_testkit::published::{Document, Heard, Published, YEARS};

use common::{
    addresses, client, crates, fed, fixture, gzipped, keeper, modules, packages, published, reader,
    sha256, tagged, unchecked, usage,
};

/// What was heard of `path`.
fn of(heard: &[Heard], path: &str) -> Vec<(bool, u16)> {
    heard
        .iter()
        .filter(|heard| heard.path == path)
        .map(|heard| (heard.conditional, heard.status))
        .collect()
}

/// Every year of the fixtures.
fn years() -> BTreeSet<u16> {
    YEARS.into_iter().collect()
}

/// The CVEs NVD's fixtures assess, and one they do not.
fn wanted() -> BTreeSet<String> {
    [
        "CVE-2008-3844",
        "CVE-2024-6387",
        "CVE-2026-2",
        "CVE-2026-3",
        "CVE-2026-9",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Where `published` publishes FIRST's scores of the day it was published
/// on: where its current scores send a request.
fn scores_of_the_day(published: &Published) -> String {
    published
        .document("/epss/current.csv.gz")
        .and_then(|redirect| redirect.location)
        .expect("a redirect")
}

/// That each feed of `feeds` is dated by what its content says, published
/// since `before`: the tracker by its Last-Modified, OSV's archive by its
/// newest record of Debian 13, the catalogue by its release, the scores by
/// their day.
fn dated_since(feeds: &Feeds, before: SystemTime) {
    for taken in &feeds.taken {
        assert!(
            taken.dated.is_some_and(|at| at >= before),
            "{} dated {:?}",
            taken.kept.feed,
            taken.kept.dated
        );
        assert_eq!(
            taken.kept.dated,
            taken.dated.map(atomos_engine::moment::recorded),
            "named as it is known"
        );
    }
}

/// Every feed of `feeds` as it was taken: what a report names.
fn kept(feeds: &Feeds) -> Vec<Kept> {
    feeds.taken.iter().map(|taken| taken.kept.clone()).collect()
}

fn every_feed_is_fetched_kept_and_then_asked_only_whether_it_changed() {
    // Before the publisher starts, and a second before that: its moments
    // are the second it starts, truncated.
    let before = SystemTime::now() - std::time::Duration::from_secs(1);
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let feeds = fed(&keeper, &Taking::Live).expect("the feeds");
    let names: Vec<&str> = feeds
        .taken
        .iter()
        .map(|taken| taken.kept.feed.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "debian-security-tracker",
            "osv-debian-13",
            "osv-crates.io",
            "osv-go",
            "cisa-kev",
            "first-epss"
        ]
    );

    assert!(
        feeds
            .taken
            .iter()
            .all(|taken| !taken.current && taken.confirmed.is_some_and(|at| at >= before)),
        "each fetched, and confirmed current now"
    );
    dated_since(&feeds, before);
    as_published(&feeds, &published);
    assert_eq!(
        feeds.tracker.packages.keys().collect::<Vec<_>>(),
        ["golang-1.24", "linux", "openssh", "openssl", "zlib"],
        "the packages wanted that the tracker knows"
    );
    let records: Vec<&str> = feeds
        .records
        .iter()
        .map(|record| record.id.as_str())
        .collect();
    assert_eq!(
        records,
        [
            "CVE-2024-6387",
            "CVE-2026-4",
            "DEBIAN-CVE-2024-6387",
            "DEBIAN-CVE-2026-8",
            "DSA-5724-1"
        ],
        "Debian 13's records of the packages wanted alone, of OSV's archive of every \
         release's: not Debian 12's advisory, nor the record OSV made last, of a package not \
         wanted"
    );
    assert_eq!(feeds.catalogue.version, "2026.12.11");
    assert_eq!(feeds.scores.scores.len(), 3);
    for feed in [
        Feed::Tracker,
        Feed::Osv("Debian:13".to_owned()),
        Feed::Osv("Go".to_owned()),
        Feed::Kev,
        Feed::Epss,
    ] {
        assert!(keeper.latest(&feed).is_some(), "{feed} remembered");
    }

    let again = fed(&keeper, &Taking::Live).expect("the feeds again");
    assert!(
        again.taken.iter().all(|taken| taken.current),
        "each unchanged"
    );
    assert_eq!(again.tracker, feeds.tracker);
    assert_eq!(again.records, feeds.records);
    let heard = published.heard();
    for path in ["/tracker/data/json", "/osv/Debian/all.zip", "/kev.json"] {
        assert_eq!(of(&heard, path), [(false, 200), (true, 304)], "{path}");
    }
    assert_eq!(
        of(&heard, "/epss/current.csv.gz"),
        [(false, 302), (true, 302)]
    );
    assert_eq!(
        of(&heard, &scores_of_the_day(&published)),
        [(false, 200), (true, 304)]
    );
    assert!(
        again.taken[0].kept.fetched >= feeds.taken[0].kept.fetched,
        "an unchanged feed is fetched anew"
    );
    // Found unchanged, a feed is of the moment its content is of still.
    for (first, second) in feeds.taken.iter().zip(&again.taken) {
        assert_eq!(second.dated, first.dated, "{}", first.kept.feed);
    }
}

/// What `feeds` names of each feed it fetched from `published`: the
/// document's own digest and size, its tags, where it came from.
fn as_published(feeds: &Feeds, published: &Published) {
    // The tracker's export, sent gzip-packed: kept under the scan's own
    // digest of what its publisher sent, never what a reader says it
    // unpacks to.
    let tracker = &feeds.taken[0].kept;
    assert_eq!(
        tracker.sha256,
        sha256(&fixture("tracker.json.gz")),
        "the document as it was sent"
    );
    assert_eq!(tracker.size, fixture("tracker.json.gz").len() as u64);
    assert_eq!(tracker.entity_tag.as_deref(), Some("\"tracker-1\""));
    assert_eq!(tracker.url, published.url("/tracker/data/json"));
    assert!(tracker.fetched.ends_with('Z'), "{}", tracker.fetched);
    assert_eq!(
        tracker.modified,
        published
            .document("/tracker/data/json")
            .and_then(|document| document.modified)
    );
    // OSV's archive of the crates, as it came: kept under its own digest.
    let registry = &feeds.taken[2].kept;
    let archive = published
        .document("/osv/crates.io/all.zip")
        .expect("the crates' archive");
    assert_eq!(
        (
            registry.url.as_str(),
            registry.sha256.as_str(),
            registry.entity_tag.as_deref()
        ),
        (
            published.url("/osv/crates.io/all.zip").as_str(),
            sha256(&archive.body).as_str(),
            Some("\"osv-crates-1\"")
        )
    );
    // OSV's archive of Go's modules, alike.
    let go = &feeds.taken[3].kept;
    let archive = published.document(common::GO).expect("Go's archive");
    assert_eq!(
        (
            go.url.as_str(),
            go.sha256.as_str(),
            go.entity_tag.as_deref()
        ),
        (
            published.url(common::GO).as_str(),
            sha256(&archive.body).as_str(),
            Some("\"osv-go-1\"")
        )
    );
    let kev = &feeds.taken[4].kept;
    assert!(
        kev.modified
            .as_deref()
            .is_some_and(|modified| modified.ends_with(" GMT")),
        "{kev:?}"
    );
    assert_eq!(kev.entity_tag, None);
    let scores = published
        .document(&scores_of_the_day(published))
        .expect("the day's scores");
    assert_eq!(
        feeds.taken[5].kept.sha256,
        sha256(&scores.body),
        "the redirect followed"
    );
}

fn osv_s_records_of_the_crates_wanted_alone_are_read_and_none_of_none() {
    // Requirement: the scan reads of OSV's archive of crates.io the
    // records of the crates its bills hold (M4.117). Technique: the
    // fixtures' archive, read for the crates of the fixtures' image and for
    // none. Oracle: the fixtures' records, by the crates they name.
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let read = |crates: &BTreeSet<String>| -> Vec<String> {
        keeper
            .feeds("Debian:13", &packages(), crates, &modules(), &Taking::Live)
            .expect("the feeds")
            .crates
            .into_iter()
            .map(|record| record.id)
            .collect()
    };
    assert_eq!(
        read(&crates()),
        [
            "GHSA-43w2-9j62-hq99",
            "GHSA-rm66-9gh4-4gp8",
            "RUSTSEC-2020-0144",
            "RUSTSEC-2021-0003",
            "RUSTSEC-2024-0393"
        ],
        "in the archive's order"
    );
    assert_eq!(read(&BTreeSet::new()), Vec::<String>::new());
}

fn osv_s_records_of_the_go_modules_wanted_alone_are_read_and_none_of_none() {
    // Requirement: the scan reads of OSV's archive of Go the records of the
    // modules its bills hold, by their paths -- Go's standard library among
    // them -- through the one reader of OSV's archives (roadmap M4.82).
    // Technique: the fixtures' archive, read for modules it names records
    // of, for one it names none of, and for none. Oracle: the fixtures'
    // records, by the modules they name.
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let read = |modules: &BTreeSet<String>| -> Vec<String> {
        keeper
            .feeds("Debian:13", &packages(), &crates(), modules, &Taking::Live)
            .expect("the feeds")
            .modules
            .into_iter()
            .map(|record| record.id)
            .collect()
    };
    assert_eq!(
        read(&modules()),
        ["GO-2026-9001", "GO-2026-9002", "GO-2026-9003"]
    );
    assert_eq!(
        read(&BTreeSet::from(["stdlib".to_owned()])),
        ["GO-2026-9003"]
    );
    assert_eq!(
        read(&BTreeSet::from([
            "github.com/k3s-io/containerd/v2".to_owned()
        ])),
        Vec::<String>::new(),
        "a fork's own path, which no record names"
    );
    assert_eq!(read(&BTreeSet::new()), Vec::<String>::new());
}

fn fewer_packages_wanted_are_less_read() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let one = keeper
        .feeds(
            "Debian:13",
            &BTreeSet::from(["dbus".to_owned()]),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &Taking::Live,
        )
        .expect("the feeds");
    assert!(one.tracker.packages.is_empty());
    assert_eq!(one.records.len(), 1);
}

fn a_feed_that_changed_is_fetched_whole_and_one_moved_is_not_asked_by_the_old_tags() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let first = keeper(directory.path(), &published)
        .take(&Feed::Kev, &Taking::Live)
        .expect("the catalogue");
    let changed = b"{\"catalogVersion\": \"2026.12.12\", \
        \"dateReleased\": \"2026-12-12T20:00:00Z\", \"vulnerabilities\": []}"
        .to_vec();
    published.publish(
        "/kev.json",
        Document {
            body: changed.clone(),
            modified: Some("Sat, 12 Dec 2026 20:00:00 GMT".to_owned()),
            ..Document::default()
        },
    );
    let second = keeper(directory.path(), &published)
        .take(&Feed::Kev, &Taking::Live)
        .expect("the catalogue again");
    assert!(!second.current);
    assert_eq!(
        (second.kept.sha256.as_str(), second.kept.size),
        (sha256(&changed).as_str(), changed.len() as u64)
    );
    assert_ne!(second.kept.sha256, first.kept.sha256);

    published.publish(
        "/moved.json",
        Document {
            body: changed.clone(),
            ..Document::default()
        },
    );
    let moved = Keeper::open(
        directory.path(),
        &usage(),
        client(&published),
        Addresses {
            kev: published.url("/moved.json"),
            ..addresses(&published)
        },
        reader(),
    )
    .expect("a keeper")
    .take(&Feed::Kev, &Taking::Live)
    .expect("the catalogue, moved");
    assert_eq!(moved.kept.sha256, sha256(&changed));
    assert_eq!(
        of(&published.heard(), "/moved.json"),
        [(false, 200)],
        "asked unconditionally"
    );
}

fn a_feed_found_unchanged_and_not_as_it_was_kept_is_fetched_again_whole() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let first = fed(&keeper, &Taking::Live).expect("the feeds");
    // The tracker's document, damaged where it is kept.
    let store = Store::open(directory.path()).expect("the store");
    store
        .put(&first.taken[0].kept.sha256, &gzipped(b"{}"))
        .expect("replaced");
    let again = fed(&keeper, &Taking::Live).expect("the feeds, fetched again");
    assert_eq!(again.tracker, first.tracker);
    assert!(!again.taken[0].current);
    assert_eq!(
        of(&published.heard(), "/tracker/data/json"),
        [(false, 200), (true, 304), (false, 200)]
    );
}

/// Verifies: M4.361. Technique: state-transition. Oracle: specification.
///
/// A JSON feed kept with no record of how the scan kept it -- as every
/// JSON entry was before the scan kept one -- is not read: a live scan that
/// finds it unchanged at its publisher fetches it again whole,
/// unconditionally, reads it and keeps its record anew.
fn a_json_feed_kept_without_the_scan_s_record_is_fetched_anew_and_read() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let first = fed(&keeper, &Taking::Live).expect("the feeds");
    let kev = &first.taken[4].kept;
    assert_eq!(kev.feed, "cisa-kev");
    // The record's file where the store lays its key: its first two
    // characters a folder, the rest its name (atomos-cache's `Store`).
    let key = stored(&kev.sha256);
    let record = directory.path().join(&key[..2]).join(&key[2..]);
    std::fs::remove_file(&record).expect("the record taken away");
    let again = fed(&keeper, &Taking::Live).expect("the feeds again");
    assert_eq!(again.catalogue, first.catalogue);
    assert!(!again.taken[4].current, "fetched anew");
    assert_eq!(
        of(&published.heard(), "/kev.json"),
        [(false, 200), (true, 304), (false, 200)],
        "found unchanged, then fetched unconditionally"
    );
    assert!(record.exists(), "its record kept anew");
}

fn an_archive_not_as_it_was_kept_is_not_read() {
    // OSV's archive is read where it is kept, after it is held to its
    // digest.
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let first = fed(&keeper, &Taking::Live).expect("the feeds");
    let store = Store::open(directory.path()).expect("the store");
    store
        .put(&first.taken[1].kept.sha256, b"not the archive")
        .expect("replaced");
    let damaged = fed(&keeper, &Taking::Pinned(kept(&first))).expect_err("not as kept");
    assert!(
        matches!(damaged, Error::Unkept { ref feed, .. } if feed == "osv-debian-13"),
        "{damaged:?}"
    );
}

fn a_pinned_scan_takes_exactly_the_feeds_named_and_knows_how_old_each_is() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let first = fed(&keeper, &Taking::Live).expect("the feeds");
    published.publish(
        "/kev.json",
        tagged(
            b"{\"catalogVersion\": \"2\", \"dateReleased\": \"2026-12-12T20:00:00Z\", \
                \"vulnerabilities\": []}"
                .to_vec(),
            "kev-2",
        ),
    );
    let latest = fed(&keeper, &Taking::Live).expect("the feeds, the catalogue changed");
    assert_eq!(latest.catalogue.version, "2");
    let asked = published.heard().len();

    let pinned = fed(&keeper, &Taking::Pinned(kept(&first))).expect("the feeds, pinned");
    assert_eq!(published.heard().len(), asked, "nothing asked");
    assert_eq!(
        pinned.catalogue.version, "2026.12.11",
        "the one named, not the latest"
    );
    assert_eq!(pinned.tracker, first.tracker);
    assert_eq!(pinned.records, first.records);
    assert_eq!(
        kept(&pinned),
        kept(&first),
        "named as the report names them"
    );
    assert!(pinned.taken.iter().all(|taken| taken.current));
    // When each was confirmed current is this machine's word: the tracker,
    // found unchanged by the second fetch, since then. And so is the moment
    // each is of, whatever a report says of it.
    assert_eq!(pinned.taken[0].confirmed, latest.taken[0].confirmed);
    assert_eq!(pinned.taken[4].confirmed, first.taken[4].confirmed);
    for (pinned, first) in pinned.taken.iter().zip(&first.taken) {
        assert_eq!(pinned.dated, first.dated, "{}", first.kept.feed);
    }
    let mut said = kept(&first);
    for kept in &mut said {
        kept.dated = Some("2099-01-01T00:00:00Z".to_owned());
    }
    let unsaid = fed(&keeper, &Taking::Pinned(said)).expect("the feeds, a report's dates aside");
    assert_eq!(kept(&unsaid), kept(&first), "this machine's dates");

    let unpinned = keeper.take(
        &Feed::Epss,
        &Taking::Pinned(vec![first.taken[4].kept.clone()]),
    );
    assert!(matches!(unpinned, Err(Error::Unpinned { ref feed }) if feed == "first-epss"));
    let refused = |kev: Kept| {
        let mut named = kept(&first);
        named[4] = kev;
        fed(&keeper, &Taking::Pinned(named)).expect_err("not kept")
    };
    for digest in ["0".repeat(64), "../x".to_owned(), "AB".repeat(32)] {
        let mut unknown = first.taken[4].kept.clone();
        unknown.sha256 = digest;
        let unkept = refused(unknown);
        assert!(matches!(unkept, Error::Unkept { .. }), "{unkept:?}");
        assert!(
            unkept.to_string().contains("only a scan that fetches anew"),
            "{unkept}"
        );
    }

    // A document that is not what its digest says is not taken.
    let store = Store::open(directory.path()).expect("the store");
    let kev = first.taken[4].kept.clone();
    store.put(&kev.sha256, &gzipped(b"{}")).expect("replaced");
    assert!(matches!(refused(kev.clone()), Error::Unkept { .. }));
    store.put(&kev.sha256, b"not gzip").expect("replaced");
    assert!(matches!(refused(kev.clone()), Error::Unkept { .. }));

    // A document kept here that no fetch here took: how current it is,
    // nobody here can say.
    let elsewhere = b"{\"catalogVersion\": \"0\", \"dateReleased\": \"2026-12-12T20:00:00Z\", \
        \"vulnerabilities\": []}";
    store
        .put(&sha256(elsewhere), &gzipped(elsewhere))
        .expect("kept");
    let mut foreign = kev;
    foreign.sha256 = sha256(elsewhere);
    foreign.size = elsewhere.len() as u64;
    let taken = keeper
        .take(&Feed::Kev, &Taking::Pinned(vec![foreign]))
        .expect("named");
    assert_eq!((taken.confirmed, taken.dated), (None, None));
}

fn each_release_of_one_archive_is_known_of_its_own_moment() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let bookworm = keeper
        .feeds(
            "Debian:12",
            &packages(),
            &crates(),
            &modules(),
            &Taking::Live,
        )
        .expect("Debian 12's feeds");
    let trixie = fed(&keeper, &Taking::Live).expect("Debian 13's feeds");
    let (old, new) = (&bookworm.taken[1], &trixie.taken[1]);
    assert_eq!(
        (old.kept.feed.as_str(), new.kept.feed.as_str()),
        ("osv-debian-12", "osv-debian-13")
    );
    assert_eq!(old.kept.sha256, new.kept.sha256, "one archive");
    // Debian 12's newest record, DLA-4000-1, and Debian 13's, modified as
    // the archive was published.
    assert_eq!(old.kept.dated.as_deref(), Some("2026-12-12T10:00:00Z"));
    assert!(new.dated > old.dated, "{:?} {:?}", new.dated, old.dated);
    // Each taken again of its own moment, one document though it is.
    for (feeds, ecosystem) in [(&bookworm, "Debian:12"), (&trixie, "Debian:13")] {
        let again = keeper
            .take(
                &Feed::Osv(ecosystem.to_owned()),
                &Taking::Pinned(kept(feeds)),
            )
            .expect("pinned");
        assert_eq!(again.dated, feeds.taken[1].dated, "{ecosystem}");
    }
}

fn a_feed_that_says_it_is_of_a_moment_yet_to_come_dates_nothing() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    published.publish(
        "/kev.json",
        tagged(
            b"{\"catalogVersion\": \"3\", \"dateReleased\": \"2099-01-01T00:00:00Z\", \
                \"vulnerabilities\": []}"
                .to_vec(),
            "kev-3",
        ),
    );
    let feeds = keeper(directory.path(), &published)
        .feeds(
            "Debian:13",
            &packages(),
            &crates(),
            &modules(),
            &Taking::Live,
        )
        .expect("the feeds");
    let kev = &feeds.taken[4];
    assert_eq!(kev.kept.feed, "cisa-kev");
    assert!(kev.confirmed.is_some(), "confirmed current, all the same");
    assert_eq!((kev.dated, kev.kept.dated.as_deref()), (None, None));
}

fn nvd_feeds_are_held_to_their_meta_and_what_they_assess_is_kept_reduced() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let (assessed, taken) = keeper
        .assessments(&wanted(), &years(), &Taking::Live)
        .expect("the assessments");
    let names: Vec<&str> = taken.iter().map(|taken| taken.kept.feed.as_str()).collect();
    assert_eq!(names, ["nvd-2008", "nvd-2024", "nvd-2026"]);
    // Each of NVD's newest publication, which its feed of recent changes
    // says, asked once -- not of its year's own, years old.
    let published_at = taken[0].dated.expect("dated");
    assert!(
        taken.iter().all(|taken| taken.dated == Some(published_at)),
        "{taken:?}"
    );
    assert!(published_at > SystemTime::now() - std::time::Duration::from_mins(1));
    assert_eq!(
        of(&published.heard(), "/nvd/nvdcve-2.0-modified.meta"),
        [(false, 200)]
    );
    assert_eq!(
        assessed.keys().map(String::as_str).collect::<Vec<_>>(),
        ["CVE-2008-3844", "CVE-2024-6387", "CVE-2026-2", "CVE-2026-3"],
        "what is wanted and assessed"
    );
    assert_eq!(assessed["CVE-2026-2"][0].score, 98);
    assert_eq!(assessed["CVE-2026-3"][0].version, "4.0");
    assert_eq!(
        taken[1].kept.sha256,
        sha256(&fixture("nvdcve-2.0-2024.json.gz"))
    );

    // A reduction this version cannot read is made again from the feed.
    let store = Store::open(directory.path()).expect("the store");
    store
        .put(&reduced(&taken[2].kept.sha256), b"[{\"unknown\": 1}]")
        .expect("replaced");
    let pinned: Vec<Kept> = taken.iter().map(|taken| taken.kept.clone()).collect();
    let (again, taken_again) = keeper
        .assessments(&wanted(), &years(), &Taking::Pinned(pinned))
        .expect("the assessments, kept");
    assert_eq!(again, assessed);
    assert!(taken_again.iter().all(|taken| taken.current));
    assert!(
        taken_again
            .iter()
            .all(|taken| taken.dated == Some(published_at)),
        "of the publication this machine knew"
    );
    assert_eq!(
        of(&published.heard(), "/nvd/nvdcve-2.0-modified.meta").len(),
        1,
        "a scan taken again asks nothing"
    );
    // A reduction kept under its seal whose bytes changed in the store --
    // a score altered, the JSON as good a reduction as before -- is no
    // reduction: it is made again from the feed and kept under its seal
    // anew (forgottenjoin J0413 B2-F05).
    let key = reduced(&taken[2].kept.sha256);
    let sealed = store.get(&key).expect("read").expect("kept");
    // The seal's 32 bytes in front, then the record's JSON.
    let (seal, record) = sealed.split_at(32);
    let text = std::str::from_utf8(record).expect("the record's JSON");
    assert!(text.contains("\"score\":98"), "{text}");
    let altered = [
        seal,
        text.replacen("\"score\":98", "\"score\":18", 1).as_bytes(),
    ]
    .concat();
    store.put(&key, &altered).expect("altered");
    let pinned: Vec<Kept> = taken.iter().map(|taken| taken.kept.clone()).collect();
    let (remade, _) = keeper
        .assessments(&wanted(), &years(), &Taking::Pinned(pinned))
        .expect("the assessments, made again");
    assert_eq!(remade, assessed);
    assert_eq!(remade["CVE-2026-2"][0].score, 98);
    assert_eq!(
        store.get(&key).expect("read").expect("kept again"),
        sealed,
        "kept under its seal anew"
    );

    // A scan of no year asks NVD nothing.
    let (none, nothing) = keeper
        .assessments(&wanted(), &BTreeSet::new(), &Taking::Live)
        .expect("no assessments");
    assert!(none.is_empty() && nothing.is_empty());
    assert_eq!(
        of(&published.heard(), "/nvd/nvdcve-2.0-modified.meta").len(),
        1
    );

    // A feed kept under its digest that is no gzip is not read as one.
    store.put(&sha256(b"not gzip"), b"not gzip").expect("kept");
    let mut unpacked = taken[2].kept.clone();
    unpacked.sha256 = sha256(b"not gzip");
    unpacked.size = 8;
    let refused = keeper
        .assessments(
            &wanted(),
            &BTreeSet::from([2026]),
            &Taking::Pinned(vec![unpacked]),
        )
        .expect_err("no gzip");
    assert_eq!(
        refused.to_string(),
        "nvd-2026 does not read: it does not unpack"
    );
}

fn an_nvd_feed_unlike_its_meta_or_without_one_is_not_taken() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let year = BTreeSet::from([2026]);
    let meta = |text: &str| Document {
        body: text.as_bytes().to_vec(),
        ..Document::default()
    };
    let document = fixture("nvdcve-2.0-2026.json.gz");
    let bounds = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: PRESET_MEMORY,
    };
    let unpacked_size = decode(Gzip::default(), &document, bounds)
        .expect("unpacked")
        .len();
    for (said, expected) in [
        (
            format!(
                "lastModifiedDate:2026-12-10T03:04:12-05:00\r\n\
                 size:{unpacked_size}\r\nsha256:{}\r\n",
                "A".repeat(64)
            ),
            "unpacked, it is not the",
        ),
        (
            format!(
                "lastModifiedDate:2026-12-10T03:04:12-05:00\r\nsize:1\r\nsha256:{}\r\n",
                "A".repeat(64)
            ),
            "unpacked, it is not the 1 bytes",
        ),
        (
            "sha256:nothing\r\n".to_owned(),
            "is not what its publisher says it is",
        ),
    ] {
        published.publish("/nvd/nvdcve-2.0-2026.meta", meta(&said));
        let asked = of(&published.heard(), "/nvd/nvdcve-2.0-2026.json.gz").len();
        let refused = keeper
            .assessments(&wanted(), &year, &Taking::Live)
            .expect_err("unlike its meta");
        assert!(matches!(refused, Error::Unlike { .. }), "{refused:?}");
        assert!(
            refused.to_string().contains(expected),
            "{}",
            atomos_error::said(&refused)
        );
        let feed = of(&published.heard(), "/nvd/nvdcve-2.0-2026.json.gz").len() - asked;
        assert!(feed >= 1, "asked");
    }
    // A feed and its .meta that disagree are asked for once more: NVD may
    // have changed both between the two requests.
    published.publish(
        "/nvd/nvdcve-2.0-2026.meta",
        meta(&format!(
            "lastModifiedDate:2026-12-10T03:04:12-05:00\r\nsize:{unpacked_size}\r\nsha256:{}\r\n",
            "A".repeat(64)
        )),
    );
    let asked = of(&published.heard(), "/nvd/nvdcve-2.0-2026.meta").len();
    keeper
        .assessments(&wanted(), &year, &Taking::Live)
        .expect_err("unlike its meta");
    assert_eq!(
        of(&published.heard(), "/nvd/nvdcve-2.0-2026.meta").len() - asked,
        2,
        "the .meta asked twice"
    );
    published.publish(
        "/nvd/nvdcve-2.0-2026.meta",
        Document {
            status: Some(404),
            ..Document::default()
        },
    );
    let refused = keeper
        .assessments(&wanted(), &year, &Taking::Live)
        .expect_err("no meta");
    assert!(
        matches!(refused, Error::Status { status: 404, .. }),
        "{refused:?}"
    );
    assert!(
        keeper.latest(&Feed::Nvd(2026)).is_none(),
        "nothing taken is remembered"
    );
}

fn an_nvd_meta_that_does_not_read_is_a_failed_fetch() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let year = BTreeSet::from([2026]);
    published.publish(
        "/nvd/nvdcve-2.0-2026.meta",
        Document {
            body: vec![0xff, 0xfe],
            ..Document::default()
        },
    );
    let refused = keeper
        .assessments(&wanted(), &year, &Taking::Live)
        .expect_err("no text");
    assert!(
        matches!(refused, Error::Fetch { ref url, .. } if url.ends_with("nvdcve-2.0-2026.meta")),
        "{refused:?}"
    );
}

/// Boundary of the bound a `.meta` is read within, 64 KiB: a year's
/// `.meta` padded with empty lines to the bound is read, and its year
/// taken; one a byte longer is refused by the one bounded read, said with
/// the bound and under the `.meta`'s address. Each length asked by a keeper
/// of its own, so that nothing kept answers for the year. The oracle is the
/// bound (`atomos_testkit::bound::holds`).
fn an_nvd_meta_as_long_as_its_bound_is_read_and_a_byte_more_refused() {
    let published = published();
    let year = BTreeSet::from([2026]);
    atomos_testkit::bound::holds(
        1 << 16,
        |length| {
            let mut body = fixture("nvdcve-2.0-2026.meta");
            body.resize(usize::try_from(length).expect("a small length"), b'\n');
            published.publish(
                "/nvd/nvdcve-2.0-2026.meta",
                Document {
                    body,
                    ..Document::default()
                },
            );
            let directory = tempfile::tempdir().expect("a directory");
            keeper(directory.path(), &published).assessments(&wanted(), &year, &Taking::Live)
        },
        |refused| {
            matches!(refused, Error::Fetch { url, .. } if url.ends_with("nvdcve-2.0-2026.meta"))
                && atomos_error::said(refused).contains("longer than the 65536 bytes")
        },
    );
}

fn nvd_that_cannot_say_when_it_last_published_is_not_taken() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let year = BTreeSet::from([2026]);
    for (witness, refused_as) in [
        (
            Document {
                status: Some(503),
                ..Document::default()
            },
            "nvd-modified: ",
        ),
        (
            Document {
                body: format!(
                    "lastModifiedDate:never\r\nsize:1\r\nsha256:{}\r\n",
                    "a".repeat(64)
                )
                .into_bytes(),
                ..Document::default()
            },
            "nvd-modified is not what its publisher says it is: NVD's .meta file does not say \
             lastModifiedDate",
        ),
    ] {
        published.publish("/nvd/nvdcve-2.0-modified.meta", witness);
        let refused = keeper
            .assessments(&wanted(), &year, &Taking::Live)
            .expect_err("no publication said");
        assert!(
            refused.to_string().starts_with(refused_as),
            "{}",
            atomos_error::said(&refused)
        );
    }
    assert!(
        keeper.latest(&Feed::Nvd(2026)).is_none(),
        "no year asked before NVD said when it last published"
    );
}

fn a_feed_that_does_not_read_is_said_to_by_its_name() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let unread = |path: &str, document: Document, feed: &str| {
        published.publish(path, document);
        let refused = fed(&keeper, &Taking::Live).expect_err("unread");
        assert!(
            matches!(refused, Error::Unread { feed: ref named, .. } if named == feed),
            "{refused:?}"
        );
        refused.to_string()
    };
    let said = unread(
        "/tracker/data/json",
        tagged(b"[1]".to_vec(), "tracker-2"),
        "debian-security-tracker",
    );
    assert!(
        said.starts_with("debian-security-tracker does not read"),
        "{said}"
    );
    published.publish(
        "/tracker/data/json",
        tagged(fixture("tracker.json"), "tracker-3"),
    );
    let archive = published
        .document("/osv/Debian/all.zip")
        .expect("OSV's archive")
        .body;
    unread(
        "/osv/Debian/all.zip",
        tagged(b"no archive".to_vec(), "osv-2"),
        "osv-debian-13",
    );
    // An archive whose first record, deflated, is not what it says: a byte
    // of its data changed, where its directory says its data starts.
    let mut altered = archive.clone();
    let first = atomos_archive_read::zip::read(
        &mut std::io::Cursor::new(&archive),
        &atomos_scan::feeds::osv::bounds(),
    )
    .expect("the archive")
    .entries[0]
        .at;
    altered[usize::try_from(first).expect("small") + 3] ^= 0xff;
    unread(
        "/osv/Debian/all.zip",
        tagged(altered, "osv-4"),
        "osv-debian-13",
    );
    // An archive whose record is no record.
    let broken = atomos_testkit::published::archive(&[(
        "broken.json".to_owned(),
        b"{\"affected\": []}".to_vec(),
    )]);
    let said = unread(
        "/osv/Debian/all.zip",
        tagged(broken, "osv-5"),
        "osv-debian-13",
    );
    assert!(
        said.contains("OSV's archive's entry broken.json is no record"),
        "{said}"
    );
    published.publish("/osv/Debian/all.zip", tagged(archive, "osv-3"));
    unread("/kev.json", tagged(b"{}".to_vec(), "kev-2"), "cisa-kev");
    published.publish("/kev.json", tagged(fixture("kev.json"), "kev-3"));
    let day = scores_of_the_day(&published);
    let said = unread(&day, tagged(b"not gzip".to_vec(), "epss-2"), "first-epss");
    assert!(said.ends_with("it does not unpack"), "{said}");
    unread(&day, tagged(gzipped(b"cve,epss\n"), "epss-3"), "first-epss");

    let year = BTreeSet::from([2026]);
    let bad_json = gzipped(b"[1]");
    let meta = format!(
        "lastModifiedDate:2026-12-10T03:04:12-05:00\r\nsize:3\r\nsha256:{}\r\n",
        sha256(b"[1]").to_uppercase()
    );
    published.publish("/nvd/nvdcve-2.0-2026.json.gz", tagged(bad_json, "nvd-2"));
    published.publish(
        "/nvd/nvdcve-2.0-2026.meta",
        Document {
            body: meta.into_bytes(),
            ..Document::default()
        },
    );
    let refused = keeper
        .assessments(&wanted(), &year, &Taking::Live)
        .expect_err("unread");
    assert!(
        matches!(refused, Error::Unread { ref feed, .. } if feed == "nvd-2026"),
        "{refused:?}"
    );
}

fn a_publisher_that_fails_or_cannot_be_reached_is_said_by_its_feed_and_address() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    published.publish(
        "/kev.json",
        Document {
            status: Some(503),
            ..Document::default()
        },
    );
    let refused = keeper
        .take(&Feed::Kev, &Taking::Live)
        .expect_err("unavailable");
    assert_eq!(
        refused.to_string(),
        format!("cisa-kev: {} answered 503", published.url("/kev.json"))
    );
    published.publish(
        "/kev.json",
        Document {
            cut: true,
            ..tagged(fixture("kev.json"), "kev-1")
        },
    );
    let refused = keeper
        .take(&Feed::Kev, &Taking::Live)
        .expect_err("cut short");
    assert!(matches!(refused, Error::Fetch { .. }), "{refused:?}");
    assert!(
        keeper.latest(&Feed::Kev).is_none(),
        "nothing cut short is kept"
    );
    // A .meta that sends the request away from HTTPS is not followed.
    published.publish(
        "/nvd/nvdcve-2.0-2026.meta",
        Document {
            status: Some(302),
            location: Some("http://localhost:1/nvdcve-2.0-2026.meta".to_owned()),
            ..Document::default()
        },
    );
    let refused = keeper
        .assessments(&wanted(), &BTreeSet::from([2026]), &Taking::Live)
        .expect_err("not over HTTPS");
    assert!(
        matches!(refused, Error::Fetch { ref url, .. } if url.ends_with("nvdcve-2.0-2026.meta")),
        "{refused:?}"
    );
    published.publish(
        "/kev.json",
        Document {
            gzip: Some(b"not gzip".to_vec()),
            ..tagged(fixture("kev.json"), "kev-1")
        },
    );
    let refused = keeper
        .take(&Feed::Kev, &Taking::Live)
        .expect_err("not gzip");
    assert!(
        refused.to_string().contains("its gzip does not unpack"),
        "{}",
        atomos_error::said(&refused)
    );
    // A JSON feed packed as it was not asked for: refused by the one
    // client's table, and nothing kept.
    published.publish(
        "/kev.json",
        Document {
            headers: vec![("Content-Encoding".to_owned(), "zstd".to_owned())],
            ..tagged(fixture("kev.json"), "kev-1")
        },
    );
    let refused = keeper
        .take(&Feed::Kev, &Taking::Live)
        .expect_err("packed as not asked for");
    assert_eq!(
        refused.to_string(),
        format!(
            "cisa-kev could not be fetched from {}: the answer is coded as it was not asked \
             for: the body is coded in zstd, which was not accepted",
            published.url("/kev.json")
        )
    );
    // A publisher that says unchanged where it was not asked whether.
    published.publish(
        "/kev.json",
        Document {
            status: Some(304),
            ..Document::default()
        },
    );
    let refused = keeper.take(&Feed::Kev, &Taking::Live).expect_err("unasked");
    assert!(
        matches!(refused, Error::Status { status: 304, .. }),
        "{refused:?}"
    );
}

/// Verifies: §5d rule 39 and M4.341, as the coordinator ruled on decision
/// 2 of the review (2027-01-01 15:40): a publisher slower than the scan's
/// deadline, the store empty. Technique: fault injection (a publisher that
/// sends its catalogue a byte a second, longer than the register's
/// deadline of the scan's policy, a quarter of an hour, by the scan's own
/// client, whose bound of a body's time ends it). Oracle: specification
/// (the fetch fails by the scan's own error, said by the feed and its
/// address, no sooner than the deadline, and nothing of the feed is kept).
/// A measurement, run by hand: it waits out the whole deadline.
fn a_publisher_slower_than_the_deadline_is_said_by_its_feed_and_address() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    // A minute's bytes more than the deadline's seconds, at a byte a
    // second.
    let deadline = atomos_http_agent::policy::SCAN.deadline().as_secs() + 60;
    let padding = vec![b' '; usize::try_from(deadline).expect("a length")];
    published.publish(
        "/kev.json",
        Document {
            pace: Some(1),
            ..tagged([fixture("kev.json"), padding].concat(), "kev-1")
        },
    );
    let began = std::time::Instant::now();
    let refused = keeper
        .take(&Feed::Kev, &Taking::Live)
        .expect_err("past the deadline");
    // The scan's deadline ended it, no sooner: not the publisher closing
    // its connection, nor anything else that ends a fetch early.
    let took = began.elapsed();
    assert!(
        took >= atomos_http_agent::policy::SCAN.deadline(),
        "ended after {took:?}, before the scan's deadline: {}",
        atomos_error::said(&refused)
    );
    let url = published.url("/kev.json");
    assert!(
        matches!(&refused, Error::Fetch { feed, url: asked, .. } if feed == "cisa-kev" && *asked == url),
        "{refused:?}"
    );
    assert!(
        refused
            .to_string()
            .starts_with(&format!("cisa-kev could not be fetched from {url}: ")),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        keeper.latest(&Feed::Kev).is_none(),
        "nothing of a feed past its deadline is kept"
    );
}

fn a_publisher_nobody_answers_for_or_not_over_https_is_never_fetched_from() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let gone = common::addresses(&published);
    let trusting = client(&published);
    drop(published);
    let unreachable = Keeper::open(directory.path(), &usage(), trusting, gone, reader())
        .expect("a keeper")
        .take(&Feed::Kev, &Taking::Live)
        .expect_err("nobody there");
    assert!(
        matches!(unreachable, Error::Fetch { .. }),
        "{unreachable:?}"
    );
    assert!(
        unreachable
            .to_string()
            .starts_with("cisa-kev could not be fetched from https://localhost:")
    );
    // A plain address, its host handed in: refused before anything is sent.
    let plain = "http://localhost:1/kev.json";
    let plain = Keeper::open(
        directory.path(),
        &usage(),
        atomos_https::Client::new(atomos_http_agent::policy::SCAN, unchecked()).reaching(plain),
        Addresses {
            kev: plain.to_owned(),
            ..Addresses::default()
        },
        reader(),
    )
    .expect("a keeper")
    .take(&Feed::Kev, &Taking::Live)
    .expect_err("HTTPS alone");
    assert!(matches!(plain, Error::Fetch { .. }), "{plain:?}");
    assert!(
        atomos_error::said(&plain).contains("over HTTPS alone"),
        "{}",
        atomos_error::said(&plain)
    );
    // A host the scan's policy does not name, and nobody handed its
    // client: refused before anything is sent.
    let unnamed = Keeper::open(
        directory.path(),
        &usage(),
        atomos_https::Client::new(atomos_http_agent::policy::SCAN, unchecked()),
        Addresses {
            kev: "https://localhost:1/kev.json".to_owned(),
            ..Addresses::default()
        },
        reader(),
    )
    .expect("a keeper")
    .take(&Feed::Kev, &Taking::Live)
    .expect_err("not reached");
    assert!(matches!(unnamed, Error::Fetch { .. }), "{unnamed:?}");
    assert!(
        atomos_error::said(&unnamed).contains("does not reach"),
        "{}",
        atomos_error::said(&unnamed)
    );
}

fn a_directory_that_cannot_be_a_store_is_said_to() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("a-file");
    std::fs::write(&file, b"").expect("written");
    let refused = Keeper::open(
        &file,
        &usage(),
        atomos_https::Client::new(atomos_http_agent::policy::SCAN, unchecked()),
        Addresses::default(),
        reader(),
    )
    .expect_err("no store");
    assert!(matches!(refused, Error::Store(_)), "{refused:?}");
    assert_eq!(refused.to_string(), "the store of the feeds");
}

fn main() -> std::process::ExitCode {
    common::main(|| {
        vec![
            common::trial(
                "every_feed_is_fetched_kept_and_then_asked_only_whether_it_changed",
                every_feed_is_fetched_kept_and_then_asked_only_whether_it_changed,
            ),
            common::trial(
                "osv_s_records_of_the_crates_wanted_alone_are_read_and_none_of_none",
                osv_s_records_of_the_crates_wanted_alone_are_read_and_none_of_none,
            ),
            common::trial(
                "osv_s_records_of_the_go_modules_wanted_alone_are_read_and_none_of_none",
                osv_s_records_of_the_go_modules_wanted_alone_are_read_and_none_of_none,
            ),
            common::trial(
                "a_json_feed_kept_without_the_scan_s_record_is_fetched_anew_and_read",
                a_json_feed_kept_without_the_scan_s_record_is_fetched_anew_and_read,
            ),
            common::trial(
                "fewer_packages_wanted_are_less_read",
                fewer_packages_wanted_are_less_read,
            ),
            common::trial(
                "a_feed_that_changed_is_fetched_whole_and_one_moved_is_not_asked_by_the_old_tags",
                a_feed_that_changed_is_fetched_whole_and_one_moved_is_not_asked_by_the_old_tags,
            ),
            common::trial(
                "a_feed_found_unchanged_and_not_as_it_was_kept_is_fetched_again_whole",
                a_feed_found_unchanged_and_not_as_it_was_kept_is_fetched_again_whole,
            ),
            common::trial(
                "an_archive_not_as_it_was_kept_is_not_read",
                an_archive_not_as_it_was_kept_is_not_read,
            ),
            common::trial(
                "a_pinned_scan_takes_exactly_the_feeds_named_and_knows_how_old_each_is",
                a_pinned_scan_takes_exactly_the_feeds_named_and_knows_how_old_each_is,
            ),
            common::trial(
                "each_release_of_one_archive_is_known_of_its_own_moment",
                each_release_of_one_archive_is_known_of_its_own_moment,
            ),
            common::trial(
                "a_feed_that_says_it_is_of_a_moment_yet_to_come_dates_nothing",
                a_feed_that_says_it_is_of_a_moment_yet_to_come_dates_nothing,
            ),
            common::trial(
                "nvd_feeds_are_held_to_their_meta_and_what_they_assess_is_kept_reduced",
                nvd_feeds_are_held_to_their_meta_and_what_they_assess_is_kept_reduced,
            ),
            common::trial(
                "an_nvd_feed_unlike_its_meta_or_without_one_is_not_taken",
                an_nvd_feed_unlike_its_meta_or_without_one_is_not_taken,
            ),
            common::trial(
                "an_nvd_meta_that_does_not_read_is_a_failed_fetch",
                an_nvd_meta_that_does_not_read_is_a_failed_fetch,
            ),
            common::trial(
                "an_nvd_meta_as_long_as_its_bound_is_read_and_a_byte_more_refused",
                an_nvd_meta_as_long_as_its_bound_is_read_and_a_byte_more_refused,
            ),
            common::trial(
                "nvd_that_cannot_say_when_it_last_published_is_not_taken",
                nvd_that_cannot_say_when_it_last_published_is_not_taken,
            ),
            common::trial(
                "a_feed_that_does_not_read_is_said_to_by_its_name",
                a_feed_that_does_not_read_is_said_to_by_its_name,
            ),
            common::trial(
                "a_publisher_that_fails_or_cannot_be_reached_is_said_by_its_feed_and_address",
                a_publisher_that_fails_or_cannot_be_reached_is_said_by_its_feed_and_address,
            ),
            // A measurement, run by hand: "a measurement: run it with
            // --ignored when the scan's fetch or its policy's deadline
            // changes".
            common::trial(
                "a_publisher_slower_than_the_deadline_is_said_by_its_feed_and_address",
                a_publisher_slower_than_the_deadline_is_said_by_its_feed_and_address,
            )
            .with_ignored_flag(true),
            common::trial(
                "a_publisher_nobody_answers_for_or_not_over_https_is_never_fetched_from",
                a_publisher_nobody_answers_for_or_not_over_https_is_never_fetched_from,
            ),
            common::trial(
                "a_directory_that_cannot_be_a_store_is_said_to",
                a_directory_that_cannot_be_a_store_is_said_to,
            ),
        ]
    })
}
