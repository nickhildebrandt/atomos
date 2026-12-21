// SPDX-License-Identifier: Apache-2.0

//! A build from an earlier build's record (Q-328, M2.7): what it takes of the
//! archive, and where it refuses.
//!
//! The archive is Debian's, as the verifier's fixtures hold it: trixie's own
//! release file and trixie-security's, signed by Debian. A first build asks
//! the archive; the build from its record asks snapshot.debian.org alone --
//! a fixture of it here, and nothing that reaches the network -- and every
//! address of the archive as it is now is a failed test.

mod common;

use std::time::Duration;

use atomos_engine::manifest::{Archive, Package};
use atomos_engine::mirror::Mirrors;
use atomos_engine::recorded::{self, Origin, Recorded, Refusal};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{self, Asked, ReleaseFile};

use common::archive::{SECURITY, TRIXIE, answered, import, not_found, snapshot, with_debian};

/// The record of a build that heard `asked`, installing `packages`.
fn record_of(asked: &Asked, packages: Vec<Package>) -> Recorded {
    Recorded {
        atomos: env!("CARGO_PKG_VERSION").to_owned(),
        commit: None,
        configuration: "gw".to_owned(),
        archive: Archive::of(asked),
        variables: Vec::new(),
        steps: Vec::new(),
        packages,
        initramfs: Vec::new(),
    }
}

/// What a build from `recorded` hears, installing packages: long after the
/// release files stopped being valid, which a file taken as it was is
/// verified as of the moment it was taken.
fn heard(recorded: &Recorded, trixie: &'static str) -> Result<(upstream::Heard, Origin), Refusal> {
    recorded::heard(
        Some(recorded),
        (&with_debian(), &Cache::none()),
        true,
        (&snapshot(trixie), &Mirrors::network()),
        common::moment(1_900_000_000),
        &common::patience(Duration::ZERO),
    )
}

#[test]
fn a_build_from_a_record_takes_the_archive_as_it_was_from_snapshot_debian_org() {
    let asked = answered("trixie.InRelease");
    let recorded = record_of(&asked, Vec::new());
    let (heard, origin) = heard(&recorded, "trixie.InRelease").expect("as recorded");
    let Asked::Recorded {
        source,
        state,
        releases,
    } = &heard.asked
    else {
        panic!("{:?}", heard.asked);
    };
    assert_eq!(source, "Debian's archive");
    assert_eq!(Some(*state), asked.state(), "the recorded state");
    assert_eq!(
        heard.asked.epoch(),
        Some(1_789_199_741),
        "trixie's own date"
    );
    assert_eq!(heard.asked.warning(), None, "nothing to be told");
    // Each from the first import after it was signed.
    let taken: Vec<_> = releases
        .iter()
        .map(|release| release.snapshot.clone())
        .collect();
    assert_eq!(
        taken,
        [
            Some(format!(
                "{}/dists/trixie/InRelease",
                import("debian", "20260912T093000Z")
            )),
            Some(format!(
                "{}/dists/trixie-security/InRelease",
                import("debian-security", "20261007T090000Z")
            )),
        ]
    );
    assert_eq!(heard.indexes.len(), 2, "{:?}", heard.indexes);
    let hurd = &releases[0].indexes[1];
    assert_eq!((hurd.sha256.as_deref(), hurd.size), (None, None), "absent");
    assert_eq!(
        heard.unkept, None,
        "nothing kept for a build that cannot ask"
    );
    // Its record says where it was taken from, and is the same state.
    let written = Archive::of(&heard.asked).expect("recorded");
    assert_eq!(written.state, recorded.archive.as_ref().expect("one").state);
    assert!(written.answered);

    // Every other file of the archive from the imports too.
    assert_eq!(
        origin
            .fetch(
                "debian/pool/main/v/vim/vim.deb",
                &snapshot("trixie.InRelease")
            )
            .ok(),
        Some(b"vim".to_vec())
    );
    assert!(matches!(origin, Origin::Snapshot(_)));
}

#[test]
fn a_record_a_snapshot_says_otherwise_of_is_refused_naming_the_line() {
    // Recorded from trixie before its point release: the import the
    // record's date leads to holds the index after it under that name.
    let recorded = record_of(&answered("trixie-2026-07-11.InRelease"), Vec::new());
    let refused = heard(&recorded, "trixie.InRelease")
        .expect_err("another state")
        .0;
    assert_eq!(
        refused,
        format!(
            "{TRIXIE}, as snapshot.debian.org keeps it at {}/dists/trixie/InRelease, says `{TRIXIE} \
             main/binary-amd64/Packages \
             4f2c68d67001d595fbd343f6dbad44468953a51c4d9dec3a4803249f6e295940 56620099` where the \
             record says `{TRIXIE} main/binary-amd64/Packages \
             be70297f6ea499e8ef0bd93906719298c795bc3dc4ce72560f13e6c9836bfedb 56561288`: that is \
             not the state it names",
            import("debian", "20260912T093000Z")
        )
    );
}

/// The release files of a record of the archive as the fixtures hold it.
fn recorded_releases() -> Vec<ReleaseFile> {
    record_of(&answered("trixie.InRelease"), Vec::new())
        .archive
        .expect("an archive")
        .releases
}

fn recall(state: &[u8; 32], releases: &[ReleaseFile]) -> String {
    upstream::recall(
        &with_debian(),
        (state, releases),
        &snapshot("trixie.InRelease"),
        &common::patience(Duration::ZERO),
    )
    .expect_err("refused")
    .to_string()
}

#[test]
fn a_state_its_release_files_do_not_make_is_refused_with_both() {
    let refused = recall(&[0; 32], &recorded_releases());
    assert!(
        refused.starts_with("the release files snapshot.debian.org keeps say the state "),
        "{refused}"
    );
    assert!(
        refused.ends_with(&format!("and the record names {}", "0".repeat(64))),
        "{refused}"
    );
}

#[test]
fn a_release_file_asked_for_and_not_recorded_or_recorded_and_not_asked_for_is_refused() {
    let releases = recorded_releases();
    assert_eq!(
        recall(&[0; 32], &releases[..1]),
        format!(
            "this build asks for {SECURITY}, which the record does not name: the modules are not \
             those it was built with"
        )
    );
    let mut more = releases.clone();
    more.push(ReleaseFile {
        path: "debian/dists/trixie-updates/InRelease".to_owned(),
        ..releases[0].clone()
    });
    assert_eq!(
        recall(&[0; 32], &more),
        "the record names debian/dists/trixie-updates/InRelease, which \
         this build does not ask for: the modules are not those it was built with"
    );
}

#[test]
fn a_snapshot_that_does_not_verify_or_cannot_be_asked_is_refused() {
    let recorded = record_of(&answered("trixie.InRelease"), Vec::new());
    let refused = heard(&recorded, "trixie-updates.Release")
        .expect_err("not signed")
        .0;
    assert!(refused.starts_with(&format!("{TRIXIE}: ")), "{refused}");
    let offline = recorded::heard(
        Some(&recorded),
        (&with_debian(), &Cache::none()),
        true,
        (
            &|url: &str| {
                Err(atomos_oci::fetch::Error::Unfetched {
                    url: url.to_owned(),
                    why: "offline".to_owned(),
                }
                .into())
            },
            &Mirrors::network(),
        ),
        common::then(),
        &common::patience(Duration::ZERO),
    )
    .expect_err("not asked");
    assert!(
        offline.0.ends_with(": offline"),
        "{}",
        atomos_journal::said(&offline)
    );
}

#[test]
fn a_record_and_a_build_that_disagree_on_installing_anything_are_refused() {
    let nothing = record_of(&Asked::Nothing, Vec::new());
    let around = (&with_debian(), &Cache::none());
    let unasked = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("{url} asked") };
    let refused = |recorded: &Recorded, installs: bool| {
        recorded::heard(
            Some(recorded),
            around,
            installs,
            (&unasked, &Mirrors::network()),
            common::then(),
            &common::patience(Duration::ZERO),
        )
        .expect_err("refused")
        .0
    };
    assert_eq!(
        refused(&nothing, true),
        "this build installs packages, and the record names no state of the archive: its build \
         installed none"
    );
    let installed = record_of(&answered("trixie.InRelease"), Vec::new());
    assert_eq!(
        refused(&installed, false),
        "the record names a state of the archive, and this build installs no packages"
    );
    // Neither installs: nothing is asked of anybody, and there is no moment.
    assert_eq!(Asked::Nothing.epoch(), None);
    let (heard, origin) = recorded::heard(
        Some(&nothing),
        around,
        false,
        (&unasked, &Mirrors::network()),
        common::then(),
        &common::patience(Duration::ZERO),
    )
    .expect("nothing");
    assert_eq!(
        (heard.asked, origin),
        (Asked::Nothing, Origin::Archive(Mirrors::network()))
    );
    // A build from no record asks the archive as it is now.
    let (heard, origin) = recorded::heard(
        None,
        around,
        false,
        (&unasked, &Mirrors::network()),
        common::then(),
        &common::patience(Duration::ZERO),
    )
    .expect("asked");
    assert_eq!(
        (heard.asked, origin),
        (Asked::Nothing, Origin::Archive(Mirrors::network()))
    );
}

#[test]
fn a_build_from_no_record_asks_the_archive_now_where_the_builder_s_mirror_is() {
    let mirrors = Mirrors::network().only("debian", "http://mirror.example/debian");
    let asked = std::sync::Mutex::new(Vec::new());
    let fetch = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        asked.lock().expect("unpoisoned").push(url.to_owned());
        match url {
            "http://mirror.example/debian/dists/trixie/InRelease" => {
                Ok(common::fixture("openpgp", "trixie.InRelease"))
            }
            "http://deb.debian.org/debian-security/dists/trixie-security/InRelease" => {
                Ok(common::fixture("openpgp", "trixie-security.InRelease"))
            }
            other => Err(not_found(other)),
        }
    };
    let (heard, origin) = recorded::heard(
        None,
        (&with_debian(), &Cache::none()),
        true,
        (&fetch, &mirrors),
        common::then(),
        &common::patience(Duration::ZERO),
    )
    .expect("asked");
    assert_eq!(heard.asked, answered("trixie.InRelease"));
    assert_eq!(origin, Origin::Archive(mirrors));
    let mut asked = asked.into_inner().expect("unpoisoned");
    asked.sort();
    assert_eq!(
        asked,
        [
            "http://deb.debian.org/debian-security/dists/trixie-security/InRelease",
            "http://mirror.example/debian/dists/trixie/InRelease",
        ]
    );
}

#[test]
fn a_package_missing_from_every_import_is_refused_naming_each() {
    let recorded = record_of(
        &answered("trixie.InRelease"),
        vec![Package {
            name: "emacs".to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some("e".repeat(64)),
            path: Some("debian/pool/main/e/emacs/emacs.deb".to_owned()),
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }],
    );
    let (_, origin) = heard(&recorded, "trixie.InRelease").expect("as recorded");
    let download = |url: &str, _: u64| snapshot("trixie.InRelease")(url);
    let given = recorded::Taken::new(Some(&recorded), &origin, &download);
    let directory = common::directory("nowhere");
    let wanted = atomos_oci::fetch::Wanted {
        sources: vec!["debian/pool/main/e/emacs/emacs.deb".to_owned()],
        sha256: "e".repeat(64),
        size: 9,
        into: directory.path().join(format!("{}.deb", "e".repeat(64))),
        need: 0,
    };
    let refused = atomos_journal::said(
        &atomos_engine::pool::Fetcher::have(&given, &wanted).expect_err("in no import"),
    );
    // The import the record's state is in, named with its answer.
    assert_eq!(
        refused,
        format!(
            "{}/pool/main/e/emacs/emacs.deb answered 404",
            import("debian", "20260912T093000Z")
        )
    );
}

#[test]
fn a_release_file_no_import_answers_with_is_refused_naming_each() {
    let recorded = record_of(&answered("trixie.InRelease"), Vec::new());
    let served = snapshot("trixie.InRelease");
    let refused = recorded::heard(
        Some(&recorded),
        (&with_debian(), &Cache::none()),
        true,
        (
            &|url: &str| {
                if url.ends_with("/InRelease") {
                    Err(not_found(url))
                } else {
                    served(url)
                }
            },
            &Mirrors::network(),
        ),
        common::moment(1_900_000_000),
        &common::patience(Duration::ZERO),
    )
    .expect_err("not had")
    .0;
    assert!(
        refused
            .contains("is in no import of snapshot.debian.org the record's archive state is in: "),
        "{refused}"
    );
    assert!(refused.contains("InRelease answered 404"), "{refused}");
}

#[test]
fn a_prepared_build_is_the_record_s_only_with_the_same_plan() {
    let config = common::config("");
    let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
    let prepared = || {
        atomos_engine::build::prepare(
            &config,
            &with_debian(),
            &sources,
            atomos_engine::material::Material::default(),
        )
        .expect("prepared")
    };
    let mut recorded = record_of(&Asked::Nothing, Vec::new());
    assert!(prepared().from_record(recorded.clone(), "gw", &[]).is_ok());
    recorded.steps.push(recorded::Step {
        module: "debian".to_owned(),
        summary: "a step it no longer has".to_owned(),
        key: "00".to_owned(),
    });
    let refused = prepared()
        .from_record(recorded, "gw", &[])
        .expect_err("another plan");
    assert!(
        refused
            .0
            .starts_with("the plan has 0 steps, and the record's 1: "),
        "{}",
        atomos_journal::said(&refused)
    );
}
