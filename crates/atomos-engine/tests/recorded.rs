// SPDX-License-Identifier: Apache-2.0

//! A build from an earlier build's record (Q-328, M2.7): what it takes of the
//! archive, and where it refuses.
//!
//! The archive is Debian's, as the verifier's fixtures hold it: trixie's own
//! release file and trixie-security's, signed by Debian. A first build asks
//! the archive; the build from its record asks snapshot.debian.org alone --
//! a fixture of it here, and nothing that reaches the network -- and every
//! address of the archive as it is now is a failed test.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_engine::manifest::{Archive, Package};
use atomos_engine::recorded::{self, Origin, Recorded, Refusal};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{self, Asked, ReleaseFile};
use atomos_modulekit::upstream::Release;
use atomos_modulekit::{Build, Module, Registry, Rootfs, Step, Upstream};

/// Where the fixtures' release files are, in Debian's archives.
const TRIXIE: &str = "http://deb.debian.org/debian/dists/trixie/InRelease";
const SECURITY: &str = "http://deb.debian.org/debian-security/dists/trixie-security/InRelease";

/// A module that installs from Debian's archive, as the apt module does: its
/// own release and the security suite, one index of each.
struct Debian;

impl Module for Debian {
    fn id(&self) -> &'static str {
        "debian"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        true
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        Ok(())
    }
    fn upstream(&self, _: &Rootfs) -> Option<Upstream> {
        let release = |url: &str| Release {
            url: url.to_owned(),
            indexes: vec![
                "main/binary-amd64/Packages".to_owned(),
                // Named by no release file: said to be absent, and in the state as such.
                "main/binary-hurd-amd64/Packages".to_owned(),
            ],
        };
        Some(Upstream {
            source: "Debian's archive".to_owned(),
            asking: Ok(atomos_modulekit::upstream::Archive {
                keyring: fixture("debian-archive-keyring.pgp"),
                releases: vec![release(TRIXIE), release(SECURITY)],
            }),
        })
    }
}

/// One of the verifier's fixtures.
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/openpgp")
            .join(name),
    )
    .expect("a fixture")
}

fn registry() -> Registry {
    let mut registry = Registry::new();
    registry.add(Box::new(Debian)).expect("registers");
    registry
}

fn moment(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A moment the fixtures were current at: 2026-10-08.
fn then() -> SystemTime {
    moment(1_791_450_000)
}

/// What the archive as it is now said: trixie's release file served as
/// `trixie`, and the security suite's.
fn answered(trixie: &'static str) -> Asked {
    let fetch = move |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        match url {
            TRIXIE => Ok(fixture(trixie)),
            SECURITY => Ok(fixture("trixie-security.InRelease")),
            other => Err(not_found(other)),
        }
    };
    upstream::ask(
        &registry(),
        &Rootfs::new(),
        &Cache::none(),
        true,
        &fetch,
        then(),
    )
    .asked
}

/// The record of a build that heard `asked`, installing `packages`.
fn record_of(asked: &Asked, packages: Vec<Package>) -> Recorded {
    Recorded {
        atomos: env!("CARGO_PKG_VERSION").to_owned(),
        configuration: "gw".to_owned(),
        base: recorded::Base {
            digest: format!("sha256:{}", "c".repeat(64)),
        },
        archive: Archive::of(asked),
        variables: Vec::new(),
        steps: Vec::new(),
        packages,
        initramfs: Vec::new(),
    }
}

/// Where snapshot.debian.org keeps an archive's import.
fn import(archive: &str, stamp: &str) -> String {
    format!("https://snapshot.debian.org/archive/{archive}/{stamp}")
}

/// snapshot.debian.org, as far as these tests ask it: its lists of imports,
/// trixie's release file as `trixie` names the fixture in each import of
/// `debian`, the security suite's in its one, an index and a package -- and
/// a failed test for any address of the archive as it is now.
fn snapshot(trixie: &'static str) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> {
    move |url: &str| {
        assert!(
            !url.contains("deb.debian.org"),
            "the archive as it is now: {url}"
        );
        if url.starts_with("https://snapshot.debian.org/mr/timestamp/?archive=debian-security&") {
            return Ok(br#"{"result":{"debian-security":["20261007T090000Z"]}}"#.to_vec());
        }
        if url.starts_with("https://snapshot.debian.org/mr/timestamp/?archive=debian&") {
            return Ok(
                br#"{"result":{"debian":["20260912T093000Z","20261007T090000Z"]}}"#.to_vec(),
            );
        }
        let debian = |stamp| import("debian", stamp);
        if url == format!("{}/dists/trixie/InRelease", debian("20260912T093000Z"))
            || url == format!("{}/dists/trixie/InRelease", debian("20261007T090000Z"))
        {
            return Ok(fixture(trixie));
        }
        if url
            == format!(
                "{}/dists/trixie-security/InRelease",
                import("debian-security", "20261007T090000Z")
            )
        {
            return Ok(fixture("trixie-security.InRelease"));
        }
        if url == format!("{}/pool/main/v/vim/vim.deb", debian("20260912T093000Z")) {
            return Ok(b"vim".to_vec());
        }
        Err(not_found(url))
    }
}

/// What a build from `recorded` hears, installing packages: long after the
/// release files stopped being valid, which a file taken as it was is
/// verified as of the moment it was taken.
fn heard(recorded: &Recorded, trixie: &'static str) -> Result<(upstream::Heard, Origin), Refusal> {
    recorded::heard(
        Some(recorded),
        (&registry(), &Rootfs::new(), &Cache::none()),
        true,
        &snapshot(trixie),
        moment(1_900_000_000),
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
    assert!(heard.established.is_some(), "what apt reads is held to it");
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
                "http://deb.debian.org/debian/pool/main/v/vim/vim.deb",
                &snapshot("trixie.InRelease")
            )
            .ok(),
        Some(b"vim".to_vec())
    );
    assert!(matches!(origin, Origin::Snapshot(_)));
}

#[test]
fn a_record_a_snapshot_says_otherwise_of_is_refused_naming_the_line() {
    // Recorded from a trixie whose index changed since: the import the
    // record's date leads to holds another index under that name.
    let recorded = record_of(&answered("trixie-updates.InRelease"), Vec::new());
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
             a855cb0d5a041e97b7e449de8de7c233ef6207f10c7ba62df6a77a887a461f13 15274`: that is not \
             the state it names",
            import("debian", "20261007T090000Z")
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
        &registry(),
        &Rootfs::new(),
        (state, releases),
        &snapshot("trixie.InRelease"),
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
            "this build asks for {SECURITY}, which the record does not name: the modules or the \
             base image are not those it was built with"
        )
    );
    let mut more = releases.clone();
    more.push(ReleaseFile {
        url: "http://deb.debian.org/debian/dists/trixie-updates/InRelease".to_owned(),
        ..releases[0].clone()
    });
    assert_eq!(
        recall(&[0; 32], &more),
        "the record names http://deb.debian.org/debian/dists/trixie-updates/InRelease, which \
         this build does not ask for: the modules or the base image are not those it was built \
         with"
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
        (&registry(), &Rootfs::new(), &Cache::none()),
        true,
        &|url: &str| {
            Err(atomos_oci::archive::Error::Unfetched {
                url: url.to_owned(),
                why: "offline".to_owned(),
            }
            .into())
        },
        then(),
    )
    .expect_err("not asked");
    assert!(offline.0.ends_with(": offline"), "{offline}");
}

#[test]
fn a_record_and_a_build_that_disagree_on_installing_anything_are_refused() {
    let nothing = record_of(&Asked::Nothing, Vec::new());
    let around = (&registry(), &Rootfs::new(), &Cache::none());
    let unasked = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("{url} asked") };
    let refused = |recorded: &Recorded, installs: bool| {
        recorded::heard(Some(recorded), around, installs, &unasked, then())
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
    let (heard, origin) =
        recorded::heard(Some(&nothing), around, false, &unasked, then()).expect("nothing");
    assert_eq!((heard.asked, origin), (Asked::Nothing, Origin::Archive));
    // A build from no record asks the archive as it is now.
    let (heard, origin) = recorded::heard(None, around, false, &unasked, then()).expect("asked");
    assert_eq!((heard.asked, origin), (Asked::Nothing, Origin::Archive));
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
            url: Some("http://deb.debian.org/debian/pool/main/e/emacs/emacs.deb".to_owned()),
        }],
    );
    let (_, origin) = heard(&recorded, "trixie.InRelease").expect("as recorded");
    let download = |url: &str, _: u64| snapshot("trixie.InRelease")(url);
    let given = recorded::packages(Some(&recorded), &origin, &download);
    let refused = given(
        "http://deb.debian.org/debian/pool/main/e/emacs/emacs.deb",
        9,
    )
    .expect_err("in no import")
    .to_string();
    assert!(
        refused.starts_with(
            "http://deb.debian.org/debian/pool/main/e/emacs/emacs.deb is in no import of \
             snapshot.debian.org the record's archive state is in: "
        ),
        "{refused}"
    );
    assert!(refused.ends_with("20260912T093000Z/pool/main/e/emacs/emacs.deb answered 404"));
}

#[test]
fn a_release_file_no_import_answers_with_is_refused_naming_each() {
    let recorded = record_of(&answered("trixie.InRelease"), Vec::new());
    let served = snapshot("trixie.InRelease");
    let refused = recorded::heard(
        Some(&recorded),
        (&registry(), &Rootfs::new(), &Cache::none()),
        true,
        &|url: &str| {
            if url.ends_with("/InRelease") {
                Err(not_found(url))
            } else {
                served(url)
            }
        },
        moment(1_900_000_000),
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

/// What a server says that has no file at `url`.
fn not_found(url: &str) -> upstream::Unfetched {
    atomos_oci::archive::Error::Refused {
        url: url.to_owned(),
        status: 404,
    }
    .into()
}

#[test]
fn a_prepared_build_is_the_record_s_only_with_the_same_plan() {
    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let sources = atomos_modulekit::Sources::new("/nonexistent");
    let prepared = || {
        atomos_engine::build::prepare(
            &config,
            &registry(),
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
        "{refused}"
    );
}
