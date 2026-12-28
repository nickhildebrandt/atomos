// SPDX-License-Identifier: Apache-2.0

//! The project's lock list (stage 2 of the packages): read only as atomos
//! writes it, and written back byte for byte; raised, and what changed said;
//! and what a build takes of the archive by it -- the archive as it is now
//! where that is its state, snapshot.debian.org where it has moved on, and
//! the image held to it.
//!
//! The archive is Debian's, as the verifier's fixtures hold it
//! ([`common::archive`]): nothing here reaches the network.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use atomos_engine::index::Catalogue;
use atomos_engine::lock::{self, Error, Kind, Lock, Locking, Malformed, Mode, Pinned};
use atomos_engine::manifest::{Archive, Package};
use atomos_engine::mirror::Mirrors;
use atomos_engine::recorded::{self, Origin, Recorded};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{self, Asked, Named, ReleaseFile};
use atomos_journal::message::build::SNAPSHOT_IMPORT_AWAITED;
use atomos_modulekit::download::Pin;
use atomos_modulekit::rootfs::Rootfs;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::archive::{
    SECURITY, TRIXIE, answered, import, mirror_and_snapshot, not_found, record_of, with_debian,
};

/// Trixie's release file as a lock list was written of it, in July -- and as
/// the archive published it anew since, in September.
const LOCKED: &str = "trixie-2026-07-11.InRelease";
const MOVED_ON: &str = "trixie.InRelease";

/// A release file of the archive, signed at `date`, naming one index.
fn release(path: &str, date: u64, hash: &str) -> ReleaseFile {
    ReleaseFile {
        path: path.to_owned(),
        date,
        indexes: vec![
            Named {
                path: "main/binary-amd64/Packages".to_owned(),
                sha256: Some(hash.repeat(64)),
                size: Some(56_620_099),
            },
            Named {
                path: "main/binary-hurd-amd64/Packages".to_owned(),
                sha256: None,
                size: None,
            },
        ],
        snapshot: None,
    }
}

/// A package of the archive at `root`, pinned for `images`.
fn pinned(name: &str, version: &str, root: &str, images: &[&str]) -> Pinned {
    Pinned {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: "amd64".to_owned(),
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(
            format!("{name} {version}").as_bytes(),
        )),
        size: 1000 + name.len() as u64,
        path: format!("{root}/pool/main/{name}_{version}_amd64.deb"),
        images: images.iter().map(|image| (*image).to_owned()).collect(),
    }
}

const DEBIAN: &str = "debian";
const DEBIAN_SECURITY: &str = "debian-security";

/// A lock list of two machines: trixie and its security suite, a package
/// each installs and one both do.
fn office() -> Lock {
    Lock::of(
        vec![
            release(TRIXIE, 1_789_199_741, "a"),
            release(SECURITY, 1_791_300_000, "b"),
        ],
        vec![
            pinned("libssl3t64", "3.5.1-1", DEBIAN, &["gw", "nas"]),
            pinned("vim", "2:9.1.1230-2", DEBIAN, &["gw"]),
            pinned("zfsutils-linux", "2.3.2-2", DEBIAN, &["nas"]),
        ],
    )
}

#[test]
fn a_lock_list_is_written_a_line_a_fact_in_one_order_and_read_back_as_it_was() {
    let lock = office();
    let text = lock.text();
    let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        lines[0],
        format!(
            "archive {}",
            atomos_hexadecimal::encode(lock.state().expect("a state"))
        )
    );
    assert_eq!(lines[1], format!("release {TRIXIE} 1789199741 1789199741"));
    assert_eq!(
        lines[2],
        format!(
            "index main/binary-amd64/Packages {} 56620099",
            "a".repeat(64)
        )
    );
    assert_eq!(lines[3], "index main/binary-hurd-amd64/Packages absent");
    assert_eq!(
        lines[4],
        format!("release {SECURITY} 1791300000 1791300000")
    );
    let libssl = &lock.packages()[0];
    assert_eq!(
        lines[7],
        format!(
            "package libssl3t64 3.5.1-1 amd64 {} 1010 {DEBIAN}/pool/main/libssl3t64_3.5.1-1_amd64.deb \
             gw nas",
            libssl.sha256
        )
    );
    assert_eq!(lines.len(), 10, "{text}");
    assert!(text.starts_with("# atomos.project.lock: "), "{text}");
    assert_eq!(lock::read(&text), Ok(lock.clone()));
    // What it holds, as a build asks it.
    assert_eq!(lock.releases().len(), 2);
    assert_eq!(
        lock.state(),
        Some(upstream::state_of(lock.releases())),
        "the state a build of the same release files has"
    );
    let gw: Vec<&str> = lock.pinned_for("gw").map(|one| one.name.as_str()).collect();
    assert_eq!(gw, ["libssl3t64", "vim"]);
    // Nothing pinned, nothing asked: a lock list of a project never built.
    let empty = Lock::default();
    assert_eq!(empty.state(), None);
    assert_eq!(lock::read(&empty.text()), Ok(empty));
}

/// `text` with its line `number`, counting from one, replaced by `with` --
/// or taken out, where `with` is none.
fn changed(text: &str, number: usize, with: Option<&str>) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    match with {
        Some(with) => lines[number - 1] = with,
        None => {
            lines.remove(number - 1);
        }
    }
    let mut changed = lines.join("\n");
    changed.push('\n');
    changed
}

#[test]
fn a_line_a_lock_list_does_not_have_is_refused_naming_it() {
    let text = office().text();
    // Five lines of header: the archive's state is line 6, the packages 13
    // to 15.
    let malformed = |number: usize, with: &str| lock::read(&changed(&text, number, Some(with)));
    let at = |line, why| Err(Error::Malformed { line, why });
    let hash = "d".repeat(64);
    assert_eq!(
        malformed(6, &format!("archiv {hash}")),
        at(6, Malformed::Unknown)
    );
    assert_eq!(
        malformed(6, &format!("archive  {hash}")),
        at(6, Malformed::Field)
    );
    assert_eq!(
        malformed(6, &format!("archive\t{hash}")),
        at(6, Malformed::Field)
    );
    assert_eq!(malformed(6, "archive ABC"), at(6, Malformed::Digest));
    assert_eq!(
        malformed(7, &format!("archive {hash}")),
        at(7, Malformed::Twice)
    );
    assert_eq!(
        malformed(7, &format!("release {TRIXIE} soon 1789199741")),
        at(7, Malformed::Number)
    );
    assert_eq!(
        malformed(7, &format!("release {TRIXIE} 1789199741 soon")),
        at(7, Malformed::Number)
    );
    assert_eq!(
        malformed(7, &format!("release {TRIXIE} 1789199741 253402300800")),
        at(7, Malformed::Moment)
    );
    // A release file as an earlier atomos wrote it, without its moment:
    // refused at its line, never read as one of its date (decision 0082).
    assert_eq!(
        malformed(7, &format!("release {TRIXIE} 1789199741")),
        at(7, Malformed::Unknown)
    );
    assert_eq!(
        malformed(8, "index main/binary-amd64/Packages"),
        at(8, Malformed::Unknown)
    );
    assert_eq!(
        malformed(8, "index main/binary-amd64/Packages ab 56"),
        at(8, Malformed::Digest)
    );
    assert_eq!(
        malformed(8, &format!("index main/binary-amd64/Packages {hash} big")),
        at(8, Malformed::Number)
    );
    let package = |hash: &str, size: &str| {
        format!("package vim 2:9.1.1230-2 amd64 {hash} {size} {DEBIAN}/pool/main/v/vim.deb gw")
    };
    assert_eq!(
        malformed(14, &package("ab", "7")),
        at(14, Malformed::Digest)
    );
    assert_eq!(
        malformed(14, &package(&hash, "-7")),
        at(14, Malformed::Number)
    );
    assert_eq!(
        malformed(
            14,
            &format!("package vim 2:9.1.1230-2 amd64 {hash} 7 {DEBIAN}/pool/main/v/vim.deb")
        ),
        at(14, Malformed::Unknown),
        "a package no image installs"
    );
    // An index before its release file: the first line one.
    let orphan = format!(
        "{}index main/binary-amd64/Packages absent\n",
        Lock::default().text()
    );
    assert_eq!(lock::read(&orphan), at(6, Malformed::Orphan));
    // Each said as a person reads it.
    assert_eq!(
        Error::Malformed {
            line: 8,
            why: Malformed::Orphan
        }
        .to_string(),
        "line 8: an index before the release file that names it"
    );
}

#[test]
fn a_state_its_release_files_do_not_make_or_none_where_they_do_is_refused() {
    let text = office().text();
    let other = "e".repeat(64);
    let error =
        lock::read(&changed(&text, 6, Some(&format!("archive {other}")))).expect_err("refused");
    assert_eq!(
        error,
        Error::State {
            named: other.clone(),
            made: atomos_hexadecimal::encode(office().state().expect("a state")),
        }
    );
    assert!(
        error.to_string().contains("it was changed by hand"),
        "{}",
        atomos_error::said(&error)
    );
    // A release file's index changed under the state it names.
    let changed_index = changed(
        &text,
        8,
        Some(&format!(
            "index main/binary-amd64/Packages {other} 56620099"
        )),
    );
    assert!(matches!(
        lock::read(&changed_index),
        Err(Error::State { .. })
    ));
    // Release files with no state, or a state with no release file.
    let unstated = changed(&text, 6, None);
    assert_eq!(
        lock::read(&unstated),
        Err(Error::Malformed {
            line: unstated.lines().count(),
            why: Malformed::Unstated
        })
    );
    let bare = format!("{}archive {other}\n", Lock::default().text());
    assert!(matches!(
        lock::read(&bare),
        Err(Error::Malformed {
            why: Malformed::Unstated,
            ..
        })
    ));
}

/// The archive line `ci/oracles/packages.lock` named before its release
/// files were named by their paths below the archives' root, not by a
/// mirror's address: the state of the same archive under the earlier form.
const BEFORE_THE_PATHS: &str = "1c6eeb8f45a7821a398969913f56c66da6f2cffad85c0f1bc41bfcea59c51e54";

/// Verifies: the repository's own lock list, `ci/oracles/packages.lock`,
/// reads as atomos writes one -- its form and the archive's state its
/// release files make (decision 0077's pins). Technique: the file itself,
/// and a breaker: the same file with the state it named before its release
/// files were named by their paths. Oracle: [`lock::read`], the one reader.
#[test]
fn the_repository_s_lock_list_reads_and_its_former_state_is_refused() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/oracles/packages.lock");
    let text = std::fs::read_to_string(&path).expect("the repository's lock list");
    let read = lock::read(&text).unwrap_or_else(|error| {
        panic!(
            "{} does not read: {}",
            path.display(),
            atomos_error::said(&error)
        )
    });
    assert!(!read.packages().is_empty(), "it pins the oracles' packages");
    let named = text
        .lines()
        .find_map(|line| line.strip_prefix("archive "))
        .expect("its archive line");
    assert_ne!(
        named, BEFORE_THE_PATHS,
        "the state is the one its paths make"
    );
    let former = text.replacen(named, BEFORE_THE_PATHS, 1);
    assert_eq!(
        lock::read(&former),
        Err(Error::State {
            named: BEFORE_THE_PATHS.to_owned(),
            made: named.to_owned(),
        })
    );
}

/// Verifies: REQ-PERM-185. Technique: partition. Oracle: specification.
#[test]
fn the_id_each_declared_account_was_given_is_kept_by_image_and_read_back_as_it_was() {
    // A line an account, after every package, by image and name: what a
    // later build of the image holds the ids it gives to.
    let mut lock = office();
    lock.keep_ids(
        "gw",
        BTreeMap::from([("nick".to_owned(), 47_091), ("ada".to_owned(), 36_398)]),
    );
    lock.keep_ids("nas", BTreeMap::from([("backup".to_owned(), 512)]));
    let text = lock.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[lines.len() - 3..],
        [
            "account gw ada 36398",
            "account gw nick 47091",
            "account nas backup 512"
        ],
        "{text}"
    );
    assert_eq!(lock::read(&text), Ok(lock.clone()));
    assert_eq!(lock.ids_of("gw").get("ada"), Some(&36_398));
    assert!(lock.ids_of("router").is_empty());
    // Kept again, an image keeps what it gives now: an account no longer
    // declared goes, and an image of none has no line.
    lock.keep_ids("gw", BTreeMap::from([("ada".to_owned(), 36_398)]));
    lock.keep_ids("nas", BTreeMap::new());
    let kept = lock.text();
    assert!(kept.ends_with(" nas\naccount gw ada 36398\n"), "{kept}");
    // Out of its order, twice, before a package, or no number: refused.
    let count = lines.len();
    let swapped = changed(
        &changed(&text, count - 2, Some(lines[count - 2])),
        count - 1,
        Some(lines[count - 3]),
    );
    assert_eq!(
        lock::read(&swapped),
        Err(Error::Unordered { line: count - 2 })
    );
    let twice = changed(&text, count - 1, Some(lines[count - 3]));
    assert!(matches!(lock::read(&twice), Err(Error::Unordered { .. })));
    let unnumbered = changed(&text, count, Some("account nas backup five"));
    assert_eq!(
        lock::read(&unnumbered),
        Err(Error::Malformed {
            line: count,
            why: Malformed::Number
        })
    );
}

#[test]
fn a_line_out_of_its_order_or_not_written_as_atomos_writes_it_is_refused() {
    let text = office().text();
    let lines: Vec<&str> = text.lines().collect();
    // Two packages swapped.
    let swapped = changed(&changed(&text, 13, Some(lines[13])), 14, Some(lines[12]));
    let error = lock::read(&swapped).expect_err("out of order");
    assert_eq!(error, Error::Unordered { line: 14 });
    assert!(
        error
            .to_string()
            .starts_with("line 14 is not as atomos writes it: a lock list is written in one order"),
        "{}",
        atomos_error::said(&error)
    );
    // One package twice.
    let twice = changed(&text, 14, Some(lines[12]));
    assert_eq!(lock::read(&twice), Err(Error::Unordered { line: 14 }));
    // Its images out of their order.
    let images = changed(&text, 13, Some(&lines[12].replace("gw nas", "nas gw")));
    assert_eq!(lock::read(&images), Err(Error::Unordered { line: 13 }));
    // A release file before the archive's state; a size with a leading
    // nought; a header of somebody's own.
    let late = changed(&changed(&text, 6, Some(lines[6])), 7, Some(lines[5]));
    assert_eq!(lock::read(&late), Err(Error::Unordered { line: 6 }));
    let padded = changed(&text, 8, Some(&lines[7].replace(" 56620099", " 056620099")));
    assert_eq!(lock::read(&padded), Err(Error::Unordered { line: 8 }));
    let header = changed(&text, 1, Some("# mine"));
    assert_eq!(lock::read(&header), Err(Error::Unordered { line: 1 }));
}

#[test]
fn an_image_pinned_again_is_on_what_it_installs_now_and_nothing_else() {
    let mut lock = office();
    // gw now installs a newer vim and no libssl; nas as before.
    lock.pin(
        "gw",
        vec![pinned("vim", "2:9.1.1230-3", DEBIAN, &["whatever it said"])],
    );
    let names: Vec<(&str, &str, Vec<&String>)> = lock
        .packages()
        .iter()
        .map(|one| {
            (
                one.name.as_str(),
                one.version.as_str(),
                one.images.iter().collect(),
            )
        })
        .collect();
    let (gw, nas) = ("gw".to_owned(), "nas".to_owned());
    assert_eq!(
        names,
        [
            ("libssl3t64", "3.5.1-1", vec![&nas]),
            ("vim", "2:9.1.1230-3", vec![&gw]),
            ("zfsutils-linux", "2.3.2-2", vec![&nas]),
        ]
    );
    // A package another image pins already is one, installed by both.
    lock.pin("gw", vec![pinned("zfsutils-linux", "2.3.2-2", DEBIAN, &[])]);
    assert_eq!(
        lock.packages()
            .iter()
            .find(|one| one.name == "zfsutils-linux")
            .map(|one| one.images.clone()),
        Some(BTreeSet::from([gw, nas]))
    );
    assert_eq!(lock::read(&lock.text()), Ok(lock));
}

#[test]
fn what_changed_between_two_lock_lists_is_said_package_by_package() {
    let before = office();
    let mut releases = before.releases().to_vec();
    releases[1] = release(SECURITY, 1_791_400_000, "f");
    let after = Lock::of(
        releases,
        vec![
            // From the security archive now.
            pinned(
                "libssl3t64",
                "3.5.1-1+deb13u1",
                DEBIAN_SECURITY,
                &["gw", "nas"],
            ),
            // For another image.
            pinned("vim", "2:9.1.1230-2", DEBIAN, &["gw", "nas"]),
            // New.
            pinned("curl", "8.14.1-2", DEBIAN, &["gw"]),
        ],
    );
    let changes = before.changes(&after);
    assert_eq!(changes.moved, [SECURITY]);
    assert_eq!(changes.upgraded.len(), 1);
    let upgrade = &changes.upgraded[0];
    assert_eq!(
        (
            upgrade.name.as_str(),
            upgrade.from.as_str(),
            upgrade.to.as_str(),
            upgrade.from_security
        ),
        ("libssl3t64", "3.5.1-1", "3.5.1-1+deb13u1", true)
    );
    assert_eq!(changes.added.len(), 1);
    assert_eq!(changes.added[0].name, "curl");
    assert_eq!(changes.removed.len(), 1);
    assert_eq!(changes.removed[0].name, "zfsutils-linux");
    assert_eq!(changes.moved_between_images.len(), 1);
    assert_eq!(changes.moved_between_images[0].name, "vim");
    assert!(changes.security, "a change from the security archive");
    assert!(!changes.is_empty());
    // A package added from the security archive is one from it too.
    let added = Lock::of(
        after.releases().to_vec(),
        vec![pinned(
            "openssl",
            "3.5.1-1+deb13u1",
            DEBIAN_SECURITY,
            &["gw"],
        )],
    );
    assert!(Lock::default().changes(&added).security);
    // The same file at the same version under another hash is one changed.
    let mut rebuilt = office();
    rebuilt.pin(
        "gw",
        vec![
            pinned("libssl3t64", "3.5.1-1", DEBIAN, &[]),
            Pinned {
                size: 1,
                ..pinned("vim", "2:9.1.1230-2", DEBIAN, &[])
            },
        ],
    );
    let changes = office().changes(&rebuilt);
    assert_eq!(changes.upgraded.len(), 1, "{changes:?}");
    assert!(!changes.security);
    assert_eq!(changes.moved, Vec::<String>::new());
    // And nothing between one and itself.
    assert!(office().changes(&office()).is_empty());
    // A release file one of them alone names has moved too.
    let fewer = Lock::of(office().releases()[..1].to_vec(), Vec::new());
    assert_eq!(fewer.changes(&office()).moved, [SECURITY]);
    assert_eq!(office().changes(&fewer).moved, [SECURITY]);
}

/// The office's lock list as a build of `gw` and `nas` leaves it: each
/// configuration and the atomos that built them, locked after the archive's
/// release files.
fn office_configured() -> Lock {
    office()
        .with(Kind::Configuration, "gw", &"c".repeat(64), 1_791_400_000)
        .with(Kind::Configuration, "nas", &"d".repeat(64), 1_791_300_060)
        .built_by(&"e".repeat(40), 1_791_244_800)
}

/// The version the image `image` of `lock` is.
fn version_of(lock: &Lock, image: &str) -> String {
    lock::version(&lock.inputs(image)).expect("a version")
}

/// Verifies: REQ-UPDATE-193. Technique: partition (a suite
/// signed again naming the same indexes; the release's own suite signed
/// again). Oracle: specification (Debian signs the updates and security
/// suites again to stay valid, the owner's ruling of 2026-12-09; Q-325 as
/// amended 2026-12-27).
#[test]
fn a_release_file_signed_again_and_naming_the_same_is_kept_as_it_was() {
    let before = office_configured();
    let mut releases = before.releases().to_vec();
    // The security suite signed again, naming every index as before: no
    // change, and its new date no line of the file -- the version as it was.
    releases[1].date += 86_400;
    let raised = Lock::of(releases.clone(), before.packages().to_vec())
        .with(Kind::Configuration, "gw", &"c".repeat(64), 1_796_000_000)
        .with(Kind::Configuration, "nas", &"d".repeat(64), 1_796_000_000)
        .built_by(&"e".repeat(40), 1_791_244_800);
    assert!(before.changes(&raised).is_empty());
    assert_ne!(raised.text(), before.text());
    let advanced = raised.clone().advanced(&before);
    assert_eq!(advanced.text(), before.text());
    assert_eq!(version_of(&advanced, "gw"), version_of(&before, "gw"));
    // Trixie's own, whose date is the build's moment and part of its state,
    // is another state when it is signed again: its moment moves, after
    // the newest the lock list held.
    releases[0].date += 1;
    let moved = Lock::of(releases, before.packages().to_vec()).advanced(&before);
    assert_eq!(moved.releases()[0].date, before.releases()[0].date + 1);
    assert_eq!(moved.releases()[1].date, before.releases()[1].date);
    assert_eq!(before.changes(&moved).moved, [TRIXIE]);
    let moments: Vec<u64> = moved.release_moments().map(|(_, moment)| moment).collect();
    // 1_791_400_000 is gw's configuration, the newest moment held: the
    // minute after it.
    assert_eq!(moments, [1_791_400_020, 1_791_300_000]);
    // Taken again from the same lock list, as it was.
    assert_eq!(moved.clone().advanced(&before), moved);
}

/// Verifies: REQ-UPDATE-193. Technique: state-transition -- gw's
/// configuration changed alone, raised by `atomos lock update` on two days
/// (machine by machine from no lock list, on the archive as it is that day,
/// the security suite signed again in between naming every index as
/// before) and built on the lock list before. Oracle: packages.md (an
/// input with no moment of its own is given the minute after the newest
/// held, never a day's signature: D-20261223-0641-3) and the independent
/// review of 2026-12-27, finding 1 -- the three are one lock list, byte for
/// byte.
#[test]
fn a_change_raised_on_any_day_is_given_the_moment_a_build_on_the_lock_list_gives_it() {
    let before = office_configured();
    let raised_on = |signed: u64| {
        let mut releases = before.releases().to_vec();
        releases[1].date = signed;
        // As a raise hands each input in: at the newest moment the archive
        // of that day says.
        Lock::of(releases, before.packages().to_vec())
            .with(Kind::Configuration, "gw", &"f".repeat(64), signed)
            .with(Kind::Configuration, "nas", &"d".repeat(64), signed)
            .built_by(&"e".repeat(40), 1_791_244_800)
            .advanced(&before)
    };
    let monday = raised_on(1_796_000_000);
    let tuesday = raised_on(1_796_086_400);
    assert_eq!(monday.text(), tuesday.text());
    let built = before
        .clone()
        .with(Kind::Configuration, "gw", &"f".repeat(64), 0)
        .advanced(&before);
    assert_eq!(monday.text(), built.text());
    // 1_791_400_000 is gw's configuration before, the newest moment held:
    // the minute after it, and nas's as it was.
    assert_eq!(
        monday
            .own(Kind::Configuration, "gw")
            .map(|configured| configured.moment),
        Some(1_791_400_020)
    );
    assert_eq!(
        monday
            .own(Kind::Configuration, "nas")
            .map(|configured| configured.moment),
        Some(1_791_300_060)
    );
    assert_eq!(version_of(&monday, "gw"), "20261007t1907z");
    assert_eq!(version_of(&monday, "nas"), version_of(&before, "nas"));
}

/// Verifies: REQ-UPDATE-183, REQ-UPDATE-193. Technique: partition (a
/// security suite's index changed, older than the
/// configuration and younger). Oracle: specification (the version moves
/// with every input that changed and never back; Q-325 as amended
/// 2026-12-27).
#[test]
fn a_security_suite_s_index_changed_moves_the_version_however_old_its_date() {
    let before = office_configured();
    assert_eq!(version_of(&before, "gw"), "20261007t1906z");
    // Debian signed a security update at 1_791_350_000, before gw's
    // configuration was locked; the lock list takes it after.
    let mut releases = before.releases().to_vec();
    releases[1] = release(SECURITY, 1_791_350_000, "f");
    let raised = Lock::of(releases.clone(), before.packages().to_vec())
        .with(Kind::Configuration, "gw", &"c".repeat(64), 1_796_000_000)
        .with(Kind::Configuration, "nas", &"d".repeat(64), 1_796_000_000)
        .built_by(&"e".repeat(40), 1_791_244_800)
        .advanced(&before);
    assert_eq!(before.changes(&raised).moved, [SECURITY]);
    // Its moment is the minute after the newest the lock list held, not
    // its own older date; every image's version moves on.
    let security: Vec<u64> = raised
        .release_moments()
        .filter(|(release, _)| release.path == SECURITY)
        .map(|(_, moment)| moment)
        .collect();
    assert_eq!(security, [1_791_400_020]);
    assert_eq!(version_of(&raised, "gw"), "20261007t1907z");
    assert_eq!(version_of(&raised, "nas"), "20261007t1907z");
    // One signed after it keeps its own date as its moment.
    releases[1] = release(SECURITY, 1_791_500_000, "f");
    let later = Lock::of(releases, before.packages().to_vec()).advanced(&before);
    assert_eq!(
        later
            .release_moments()
            .map(|(_, moment)| moment)
            .collect::<Vec<_>>(),
        [1_789_199_741, 1_791_500_000]
    );
}

/// Verifies: REQ-UPDATE-183, REQ-UPDATE-193, REQ-UPDATE-194. Technique:
/// partition (the configuration of one image changed alone;
/// atomos's commit changed alone; neither). Oracle: specification (roadmap
/// M9.78: a configuration changed alone gives a newer version, and atomos's
/// commit is a locked input, D-20261224-1426).
#[test]
fn a_configuration_or_an_atomos_changed_alone_gives_a_newer_version() {
    let before = office_configured();
    // gw's configuration changed alone, handed in at a moment older than
    // the newest held: gw's version moves to the minute after it; nas's,
    // whose configuration is as it was, does not.
    let gw = before
        .clone()
        .with(Kind::Configuration, "gw", &"f".repeat(64), 1_700_000_000)
        .advanced(&before);
    assert_eq!(
        before.changes(&gw).own,
        [(Kind::Configuration, "gw".to_owned())]
    );
    assert_eq!(before.changes(&gw).atomos, None);
    assert!(version_of(&gw, "gw") > version_of(&before, "gw"));
    assert_eq!(version_of(&gw, "nas"), version_of(&before, "nas"));
    // Handed in at a moment after the newest -- the day a build ran: a
    // configuration says no moment of its own, so the same minute after the
    // newest held, never the day it was locked (D-20261223-0641-3).
    let later = before
        .clone()
        .with(Kind::Configuration, "gw", &"f".repeat(64), 1_792_000_000)
        .advanced(&before);
    assert_eq!(version_of(&later, "gw"), "20261007t1907z");
    assert_eq!(later.text(), gw.text());
    // atomos of another commit, made on a day before the newest moment:
    // every image's version moves on.
    let atomos = before
        .clone()
        .built_by(&"a".repeat(40), 1_791_158_400)
        .advanced(&before);
    assert_eq!(
        before.changes(&atomos).atomos,
        Some(lock::Rebuilt::By("a".repeat(40)))
    );
    assert!(version_of(&atomos, "gw") > version_of(&before, "gw"));
    assert!(version_of(&atomos, "nas") > version_of(&before, "nas"));
    // Nothing changed: nothing moves.
    assert_eq!(before.clone().advanced(&before), before);
    // A lock list that holds no atomos after one that did: said as none
    // held, never as an atomos of no commit.
    let unheld = Lock::default().with(Kind::Configuration, "gw", &"c".repeat(64), 1);
    assert_eq!(before.changes(&unheld).atomos, Some(lock::Rebuilt::Unheld));
    // An image new to a lock list that holds nothing else: the newest
    // moment of what says one, none here, so the epoch -- a lock list of no
    // archive's state and no atomos's commit, which only a test's is.
    let fresh = Lock::default()
        .with(Kind::Configuration, "gw", &"f".repeat(64), 1_700_000_000)
        .advanced(&Lock::default());
    assert_eq!(version_of(&fresh, "gw"), "19700101t0000z");
    // With the archive's state, its newest release file's date.
    let first = office()
        .with(Kind::Configuration, "gw", &"f".repeat(64), 1_700_000_000)
        .advanced(&Lock::default());
    assert_eq!(
        first.own(Kind::Configuration, "gw").map(|own| own.moment),
        Some(1_791_300_000)
    );
    assert_eq!(lock::version(&Lock::default().inputs("gw")), None);
}

/// Verifies: REQ-UPDATE-193, REQ-UPDATE-194. Technique: partition (a
/// secret of the vault rotated; another db key; a vault carried no more;
/// neither changed). Oracle: specification (the coordinator's ruling on the
/// review of 2026-12-24: the vault and the keys' public halves are inputs
/// of their own, and a rotated secret moves the version).
#[test]
fn a_rotated_secret_or_another_signing_key_gives_a_newer_version() {
    let before = office_configured()
        .with(Kind::Keys, "gw", &"1".repeat(64), 1_791_400_000)
        .with(Kind::Keys, "nas", &"2".repeat(64), 1_791_300_060)
        .with(Kind::Vault, "gw", &"3".repeat(64), 1_791_400_000);
    // A secret rotated: the vault is sealed again, its encrypted file is
    // another, and gw's version moves on -- nas's, which carries none, not.
    let rotated = before
        .clone()
        .with(Kind::Vault, "gw", &"4".repeat(64), 1_700_000_000)
        .advanced(&before);
    assert_eq!(
        before.changes(&rotated).own,
        [(Kind::Vault, "gw".to_owned())]
    );
    assert!(version_of(&rotated, "gw") > version_of(&before, "gw"));
    assert_eq!(version_of(&rotated, "nas"), version_of(&before, "nas"));
    // Another db key: its public half is another.
    let rekeyed = before
        .clone()
        .with(Kind::Keys, "nas", &"5".repeat(64), 1_700_000_000)
        .advanced(&before);
    assert!(version_of(&rekeyed, "nas") > version_of(&before, "nas"));
    assert_eq!(version_of(&rekeyed, "gw"), version_of(&before, "gw"));
    // A vault carried no more: the input is gone, and said.
    let unvaulted = before.clone().without(Kind::Vault, "gw");
    assert_eq!(unvaulted.own(Kind::Vault, "gw"), None);
    assert_eq!(
        before.changes(&unvaulted).own,
        [(Kind::Vault, "gw".to_owned())]
    );
    // Nothing changed: the same version.
    assert_eq!(before.clone().advanced(&before), before);
    // Each a line of its own, read back as written.
    assert_eq!(lock::read(&before.text()), Ok(before.clone()));
    let named: Vec<String> = before
        .inputs("gw")
        .into_iter()
        .map(|input| input.name)
        .take(4)
        .collect();
    assert_eq!(named, ["configuration", "keys", "vault", "atomos"]);
}

/// Verifies: REQ-UPDATE-194. Technique: syntax (each
/// line of a configuration and of atomos, and each way one is not as
/// atomos writes it). Oracle: specification (a lock list is read only as
/// atomos writes it; decision 0082).
#[test]
fn a_lock_list_holds_each_image_s_configuration_and_atomos_with_their_moments() {
    let lock = office_configured();
    let text = lock.text();
    let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        lines[..4],
        [
            format!("configuration gw {} 1791400000", "c".repeat(64)),
            format!("configuration nas {} 1791300060", "d".repeat(64)),
            format!("atomos {} 1791244800", "e".repeat(40)),
            format!(
                "archive {}",
                atomos_hexadecimal::encode(lock.state().expect("a state"))
            ),
        ]
    );
    assert_eq!(lock::read(&text), Ok(lock.clone()));
    assert_eq!(
        lock.own(Kind::Configuration, "gw")
            .map(|configured| configured.moment),
        Some(1_791_400_000)
    );
    assert_eq!(lock.own(Kind::Configuration, "ha"), None);
    assert_eq!(lock.owned().len(), 2);
    assert_eq!(
        lock.atomos().map(|atomos| atomos.commit.as_str()),
        Some("e".repeat(40).as_str())
    );
    // Each input of an image, as its record names it.
    let inputs = lock.inputs("gw");
    let named: Vec<&str> = inputs.iter().map(|input| input.name.as_str()).collect();
    assert_eq!(named, ["configuration", "atomos", TRIXIE, SECURITY]);
    assert_eq!(inputs[0].identity, "c".repeat(64));
    assert_eq!(inputs[1].identity, "e".repeat(40));
    assert_eq!(inputs[2].identity.len(), 64);
    // Five lines of header: the configurations are lines 6 and 7, atomos 8.
    let malformed = |number: usize, with: &str| lock::read(&changed(&text, number, Some(with)));
    let at = |line, why| Err(Error::Malformed { line, why });
    let hash = "c".repeat(64);
    // A kind no lock list has, and the kinds out of their order.
    assert_eq!(
        malformed(6, &format!("secrets gw {hash} 1791400000")),
        at(6, Malformed::Unknown)
    );
    let keys_first = changed(&text, 6, Some(&format!("keys gw {hash} 1791400000")));
    assert_eq!(lock::read(&keys_first), Err(Error::Unordered { line: 7 }));
    assert_eq!(
        malformed(6, &format!("configuration gw {hash}")),
        at(6, Malformed::Unknown)
    );
    assert_eq!(
        malformed(6, "configuration gw ab 1791400000"),
        at(6, Malformed::Digest)
    );
    assert_eq!(
        malformed(6, &format!("configuration gw {hash} soon")),
        at(6, Malformed::Number)
    );
    assert_eq!(
        malformed(8, "atomos unknown soon"),
        at(8, Malformed::Number)
    );
    assert_eq!(malformed(8, "atomos unknown"), at(8, Malformed::Unknown));
    // A moment is at most the last a version names, the end of the year
    // 9999 (boundary): one second later is refused, never a panic.
    assert_eq!(
        malformed(6, &format!("configuration gw {hash} 253402300800")),
        at(6, Malformed::Moment)
    );
    assert_eq!(
        malformed(8, "atomos unknown 18446744073709551615"),
        at(8, Malformed::Moment)
    );
    let last = malformed(6, &format!("configuration gw {hash} 253402300799")).expect("read");
    assert_eq!(
        lock::version(&last.inputs("gw")).as_deref(),
        Some("99991231t2359z")
    );
    // Twice, or out of their order.
    let atomos_twice = changed(
        &text,
        8,
        Some(&format!(
            "{}
{}",
            lines[2], lines[2]
        )),
    );
    assert_eq!(lock::read(&atomos_twice), at(9, Malformed::Twice));
    let swapped = changed(&changed(&text, 6, Some(lines[1])), 7, Some(lines[0]));
    assert_eq!(lock::read(&swapped), Err(Error::Unordered { line: 7 }));
    let late = changed(&changed(&text, 8, Some(lines[3])), 9, Some(lines[2]));
    assert_eq!(lock::read(&late), Err(Error::Unordered { line: 8 }));
    assert!(
        Malformed::Unknown
            .to_string()
            .contains("`configuration`, `keys`, `vault`, `atomos`"),
        "{}",
        Malformed::Unknown
    );
}

/// Verifies: REQ-UPDATE-194. Technique: decision-table (held or kept; the
/// configuration as locked, another, or none of the image; atomos as
/// locked or another). Oracle: specification (a build held to the lock
/// list builds only the inputs it holds; roadmap M9.78).
#[test]
fn a_build_held_to_the_lock_list_takes_only_the_configuration_and_atomos_it_holds() {
    let current = |configuration: u8, atomos: Option<&str>| {
        lock::Current::of(
            &[(Kind::Configuration, [configuration; 32])],
            (atomos, Some("2026-10-01T00:00:00Z")),
        )
    };
    let locking = |mode, current| Locking {
        at: None,
        lock: Lock::default()
            .with(
                Kind::Configuration,
                "gw",
                &atomos_hexadecimal::encode([1; 32]),
                1_791_400_000,
            )
            .built_by(&"e".repeat(40), 1_791_244_800),
        image: "gw".to_owned(),
        mode,
        current: Some(current),
    };
    let commit = "e".repeat(40);
    let taken = |mode, current| lock::taken_as_locked(Some(&locking(mode, current)));
    assert_eq!(taken(Mode::Held, current(1, Some(&commit))), Ok(()));
    let remedy = "`atomos lock update` locks it, and so does a build without --locked";
    assert_eq!(
        taken(Mode::Held, current(2, Some(&commit))).map_err(|refused| refused.to_string()),
        Err(format!(
            "not as locked: the configuration of gw is not what the lock list holds -- its \
             SHA-256 is {}, and the lock list's {}: {remedy}",
            atomos_hexadecimal::encode([2; 32]),
            atomos_hexadecimal::encode([1; 32])
        ))
    );
    assert_eq!(
        taken(Mode::Held, current(1, None)).map_err(|refused| refused.to_string()),
        Err(format!(
            "not as locked: this atomos, unknown, is not the one the lock list holds, {commit}: \
             {remedy}"
        ))
    );
    // Both another: atomos is named, as what changed.
    assert_eq!(
        taken(Mode::Held, current(2, None)).map_err(|refused| refused.to_string()),
        Err(format!(
            "not as locked: this atomos, unknown, is not the one the lock list holds, {commit}: \
             {remedy}"
        ))
    );
    // A build that keeps it locks what it takes; one with no lock list, or
    // building no image of a configuration, takes none.
    assert_eq!(taken(Mode::Kept, current(2, None)), Ok(()));
    assert_eq!(lock::taken_as_locked(None), Ok(()));
    let unconfigured = Locking {
        image: "nas".to_owned(),
        ..locking(Mode::Held, current(1, Some(&commit)))
    };
    assert_eq!(
        lock::taken_as_locked(Some(&unconfigured)).map_err(|refused| refused.to_string()),
        Err(format!(
            "not as locked: the lock list holds no configuration of nas: {remedy}"
        ))
    );
    let no_atomos = Locking {
        lock: Lock::default().with(
            Kind::Configuration,
            "gw",
            &atomos_hexadecimal::encode([1; 32]),
            1,
        ),
        ..locking(Mode::Held, current(1, Some(&commit)))
    };
    assert_eq!(
        lock::taken_as_locked(Some(&no_atomos)).map_err(|refused| refused.to_string()),
        Err(format!(
            "not as locked: this atomos, {commit}, is not the one the lock list holds, none: {remedy}"
        ))
    );
    // The inputs a build takes, and the version they make: the lock list's
    // for one held to it; none for a build of no image of a configuration.
    let taken = lock::taken(
        Some(&locking(Mode::Held, current(1, Some(&commit)))),
        None,
        None,
    );
    assert_eq!(taken.inputs.len(), 2);
    assert_eq!(taken.version.as_deref(), Some("20261007t1906z"));
    let environment = Locking {
        current: None,
        ..locking(Mode::Held, current(1, Some(&commit)))
    };
    assert_eq!(
        lock::taken(Some(&environment), None, None),
        lock::Taken::default()
    );
    assert_eq!(lock::taken(None, None, None), lock::Taken::default());
}

/// Verifies: REQ-UPDATE-193. Technique: partition (a commit's time, a day
/// alone, none, a time that is none). Oracle: D-20261224-1426 -- atomos's
/// moment is its commit's time, to the second (decision 0068 as amended
/// 2026-12-27); an atomos that knows none has no moment of its own.
#[test]
fn atomos_is_locked_at_its_commit_s_time_to_the_second() {
    let commit = "e".repeat(40);
    let current = |configuration: u8, atomos: Option<&str>| {
        lock::Current::of(
            &[(Kind::Configuration, [configuration; 32])],
            (atomos, Some("2026-10-01T00:00:00Z")),
        )
    };
    assert_eq!(current(1, Some(&commit)).committed, Some(1_790_812_800));
    assert_eq!(
        lock::Current::of(&[], (Some(&commit), Some("2026-10-01T13:45:07Z"))).committed,
        Some(1_790_862_307)
    );
    assert_eq!(
        lock::Current::of(&[], (Some(&commit), Some("2026-10-01"))).committed,
        None
    );
    assert_eq!(current(1, None).atomos, lock::UNKNOWN);
    assert_eq!(current(1, None).committed, None);
    assert_eq!(
        lock::Current::of(
            &[(Kind::Configuration, [1; 32])],
            (Some(&commit), Some("2026-13-01T00:00:00Z"))
        )
        .committed,
        None
    );
}

/// Verifies: REQ-UPDATE-193. Technique: state-transition (a download pinned
/// for one image, kept as it is, pinned again at another file; a build from
/// a record). Oracle: specification -- a download is an input of the images
/// that take it alone, it keeps its moment while its file is the same, and
/// one repinned takes the later moment; a build from a record takes the
/// record's inputs and version (Q-328).
#[test]
fn a_download_is_an_input_of_its_images_alone_and_a_record_s_inputs_are_its_own() {
    let earlier = Lock::default().downloading(vec![dbip_countries("2026-11", &["gw"])]);
    let gw = earlier.inputs("gw");
    assert_eq!(
        gw.iter()
            .map(|input| (input.name.as_str(), input.moment))
            .collect::<Vec<_>>(),
        [("download dbip-country-lite", DOWNLOADED)]
    );
    assert_eq!(gw[0].identity, common::sha256(b"2026-11"));
    assert!(earlier.inputs("nas").is_empty(), "no download of nas");
    // As it was: its moment kept, however late it was pinned again.
    let kept = Lock::default()
        .downloading(vec![lock::Download {
            moment: DOWNLOADED + 86_400,
            ..dbip_countries("2026-11", &["gw"])
        }])
        .advanced(&earlier);
    assert_eq!(kept.inputs("gw")[0].moment, DOWNLOADED);
    // Pinned again at the same file for another image: one download, of
    // both images, at its moment.
    let shared = earlier
        .clone()
        .downloading(vec![dbip_countries("2026-11", &["nas"])]);
    assert_eq!(shared.inputs("nas"), shared.inputs("gw"));
    assert_eq!(shared.inputs("nas")[0].moment, DOWNLOADED);
    // Pinned at another file: the later moment, which `downloading` takes.
    let repinned = earlier.clone().downloading(vec![lock::Download {
        moment: DOWNLOADED + 86_400,
        ..dbip_countries("2026-12", &["gw"])
    }]);
    assert_eq!(repinned.inputs("gw")[0].moment, DOWNLOADED + 86_400);
    assert_eq!(
        repinned.inputs("gw")[0].identity,
        common::sha256(b"2026-12")
    );
    // A build from a record takes the record's inputs and version, whatever
    // the lock list holds.
    let record = Recorded {
        atomos: env!("CARGO_PKG_VERSION").to_owned(),
        commit: None,
        toolchain: None,
        configuration: "gw".to_owned(),
        built: "2026-12-09T00:00:00Z".to_owned(),
        version: "20261209t0000z".to_owned(),
        inputs: gw.clone(),
        archive: None,
        epochs: Vec::new(),
        variables: Vec::new(),
        steps: Vec::new(),
        packages: Vec::new(),
        containers: Vec::new(),
        expected: atomos_engine::actions::Expectations::default(),
    };
    assert_eq!(
        lock::taken(None, Some(&repinned), Some(&record)),
        lock::Taken {
            inputs: gw,
            version: Some("20261209t0000z".to_owned()),
        }
    );
}

/// Verifies: REQ-UPDATE-194. Technique: decision-table (the keys and the
/// vault each held and taken alike, another, none held, or held and none
/// taken). Oracle: the coordinator's ruling on the review of 2026-12-24,
/// finding 1 -- each held as the configuration is, named by its own word.
#[test]
fn a_build_held_to_the_lock_list_takes_only_the_keys_and_vault_it_holds() {
    let commit = "e".repeat(40);
    let remedy = "`atomos lock update` locks it, and so does a build without --locked";
    let lock = Lock::default()
        .with(
            Kind::Configuration,
            "gw",
            &atomos_hexadecimal::encode([1; 32]),
            1_791_400_000,
        )
        .built_by(&commit, 1_791_244_800);
    let held = |lock: Lock, current| Locking {
        at: None,
        lock,
        image: "gw".to_owned(),
        mode: Mode::Held,
        current: Some(current),
    };
    // The keys and the vault, each as the configuration is: held and taken
    // alike, another, none held, or held and none taken.
    let signed = |keys: u8, vault: Option<u8>| {
        let mut own = vec![(Kind::Configuration, [1; 32]), (Kind::Keys, [keys; 32])];
        own.extend(vault.map(|vault| (Kind::Vault, [vault; 32])));
        lock::Current::of(&own, (Some(&commit), Some("2026-10-01T00:00:00Z")))
    };
    let keyed = |current| {
        held(
            lock.clone()
                .with(
                    Kind::Keys,
                    "gw",
                    &atomos_hexadecimal::encode([3; 32]),
                    1_791_400_000,
                )
                .with(
                    Kind::Vault,
                    "gw",
                    &atomos_hexadecimal::encode([5; 32]),
                    1_791_400_000,
                ),
            current,
        )
    };
    let refused = |current| {
        lock::taken_as_locked(Some(&keyed(current))).map_err(|refused| atomos_error::said(&refused))
    };
    assert_eq!(refused(signed(3, Some(5))), Ok(()));
    assert_eq!(
        refused(signed(4, Some(5))),
        Err(format!(
            "not as locked: the keys of gw are not what the lock list holds -- their SHA-256 is \
             {}, and the lock list's {}: {remedy}",
            atomos_hexadecimal::encode([4; 32]),
            atomos_hexadecimal::encode([3; 32])
        ))
    );
    assert_eq!(
        refused(signed(3, Some(6))),
        Err(format!(
            "not as locked: the vault of gw is not what the lock list holds -- its SHA-256 is {}, \
             and the lock list's {}: {remedy}",
            atomos_hexadecimal::encode([6; 32]),
            atomos_hexadecimal::encode([5; 32])
        ))
    );
    assert_eq!(
        refused(signed(3, None)),
        Err(format!(
            "not as locked: the lock list holds the vault of gw, and this build takes none: \
             {remedy}"
        ))
    );
    assert_eq!(
        lock::taken_as_locked(Some(&held(lock, signed(3, None))))
            .map_err(|refused| atomos_error::said(&refused)),
        Err(format!(
            "not as locked: the lock list holds no keys of gw: {remedy}"
        ))
    );
}

/// Verifies: REQ-UPDATE-193, REQ-UPDATE-194. Technique: state-transition
/// (a lock list taken, built again by a build that keeps it). Oracle:
/// specification (docs/build/packages.md: an input with no moment of its
/// own is locked at the newest of those that have one -- the archive's
/// release files, atomos's commit -- and no moment is read from a clock,
/// D-20261223-0641-3; one as it was keeps its moment).
#[test]
fn a_build_that_keeps_the_lock_list_locks_the_configuration_and_atomos_it_took() {
    let commit = "e".repeat(40);
    let locking = Locking {
        at: None,
        lock: Lock::default(),
        image: "gw".to_owned(),
        mode: Mode::Kept,
        current: Some(lock::Current::of(
            &[(Kind::Configuration, [1; 32])],
            (Some(&commit), Some("2026-10-01T00:00:00Z")),
        )),
    };
    let asked = answered("trixie.InRelease");
    let left = lock::held(
        Some(&locking),
        (&tree(&[("vim", "2:9.1.1230-3")]), &[]),
        &catalogue(),
        (&asked, &BTreeMap::new()),
    )
    .expect("kept")
    .expect("a lock list");
    // The newest of the release files' dates and the commit's time: the
    // fixture's suites are signed after the commit.
    let dated = left
        .release_moments()
        .map(|(_, moment)| moment)
        .max()
        .expect("the archive's state")
        .max(1_790_812_800);
    assert!(
        dated > 1_790_812_800,
        "the fixture's suites are signed later"
    );
    assert_eq!(left.dated(), dated);
    assert_eq!(
        left.own(Kind::Configuration, "gw")
            .map(|configured| (configured.sha256.clone(), configured.moment)),
        Some((atomos_hexadecimal::encode([1; 32]), dated))
    );
    assert_eq!(
        left.atomos()
            .map(|atomos| (atomos.commit.clone(), atomos.moment)),
        Some((commit.clone(), 1_790_812_800))
    );
    // Built again on what it left, of the same configuration: as it was,
    // byte for byte.
    let again = lock::held(
        Some(&Locking {
            lock: left.clone(),
            ..locking.clone()
        }),
        (&tree(&[("vim", "2:9.1.1230-3")]), &[]),
        &catalogue(),
        (&asked, &BTreeMap::new()),
    )
    .expect("kept")
    .expect("a lock list");
    assert_eq!(again.text(), left.text());
    let version = lock::taken(Some(&locking), Some(&again), None).version;
    assert_eq!(version, lock::version(&left.inputs("gw")));
}

/// Verifies: REQ-UPDATE-193, REQ-UPDATE-194. Technique: decision-table --
/// against the lock list a first build left, each input of the image
/// changed alone: its configuration, its keys, its vault, atomos's commit,
/// a download's file; and none, built again. Oracle: specification
/// (docs/build/packages.md, the table of what a change does to a moment;
/// D-20261223-0641-3: the version is the moment of the inputs, never the
/// build's clock) -- each change gives the version the minute after the
/// one before and names that input alone as changed; none changed is the
/// same lock list, byte for byte, and the same version.
#[test]
fn each_input_changed_alone_moves_the_version_and_the_same_inputs_are_the_same_bytes() {
    let commit = "e".repeat(40);
    let asked = answered("trixie.InRelease");
    let current = |configuration: u8, keys: u8, vault: u8, atomos: &str| {
        lock::Current::of(
            &[
                (Kind::Configuration, [configuration; 32]),
                (Kind::Keys, [keys; 32]),
                (Kind::Vault, [vault; 32]),
            ],
            (Some(atomos), Some("2026-10-01T00:00:00Z")),
        )
    };
    let built = |lock: Lock, current: lock::Current, month: &str| {
        let pins = BTreeMap::from([(
            "dbip-country-lite".to_owned(),
            dbip_countries(month, &["gw"]).pin,
        )]);
        lock::held(
            Some(&Locking {
                at: None,
                lock,
                image: "gw".to_owned(),
                mode: Mode::Kept,
                current: Some(current),
            }),
            (&tree(&[("vim", "2:9.1.1230-3")]), &[]),
            &catalogue(),
            (&asked, &pins),
        )
        .expect("kept")
        .expect("a lock list")
    };
    let first = built(Lock::default(), current(1, 3, 5, &commit), "2026-11");
    let before = version_of(&first, "gw");
    let next = lock::version(&[lock::Input {
        name: "the minute after".to_owned(),
        identity: String::new(),
        moment: (first.newest().expect("moments") / 60 + 1) * 60,
    }])
    .expect("a version");
    let other = "f".repeat(40);
    for (changed, current, month) in [
        ("configuration", current(2, 3, 5, &commit), "2026-11"),
        ("keys", current(1, 4, 5, &commit), "2026-11"),
        ("vault", current(1, 3, 6, &commit), "2026-11"),
        ("atomos", current(1, 3, 5, &other), "2026-11"),
        (
            "download dbip-country-lite",
            current(1, 3, 5, &commit),
            "2026-12",
        ),
    ] {
        let later = built(first.clone(), current, month);
        assert_eq!(version_of(&later, "gw"), next, "{changed}");
        assert!(version_of(&later, "gw") > before, "{changed}");
        let moved: Vec<String> = later
            .inputs("gw")
            .into_iter()
            .filter(|input| !first.inputs("gw").contains(input))
            .map(|input| input.name)
            .collect();
        assert_eq!(moved, [changed], "{changed}");
    }
    let again = built(first.clone(), current(1, 3, 5, &commit), "2026-11");
    assert_eq!(again.text(), first.text());
    assert_eq!(version_of(&again, "gw"), before);
}

/// A lock list of `gw` held to the archive as the fixture `trixie` names its
/// own suite, and the security suite.
fn locked(trixie: &'static str, mode: Mode) -> Locking {
    let asked = answered(trixie);
    let Asked::Answered { releases, .. } = asked else {
        panic!("{asked:?}");
    };
    Locking {
        at: None,
        lock: Lock::of(releases, Vec::new()),
        image: "gw".to_owned(),
        mode,
        current: None,
    }
}

/// What a build of `locking` hears, installing packages.
fn heard_by_lock(
    locking: &Locking,
    fetch: &(dyn Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync),
) -> Result<Heard, String> {
    heard_waiting(locking, fetch, Duration::ZERO)
}

/// What a build hears of the archive, where it is held to a lock list.
type Heard = (
    upstream::Heard,
    Origin,
    Option<atomos_config::warnings::Warning>,
);

/// What a build of `locking` hears, installing packages, waiting for
/// snapshot.debian.org `most` in all.
fn heard_waiting(
    locking: &Locking,
    fetch: &(dyn Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync),
    most: Duration,
) -> Result<Heard, String> {
    lock::heard(
        (None, Some(locking)),
        (&with_debian(), &Cache::none()),
        (true, &Mirrors::network()),
        fetch,
        common::then(),
        &under_way(most),
    )
    .map_err(|error| atomos_error::said(&error))
}

/// A patience of `most` in all, asked within the hour after the import of
/// 2026-10-07 09:00 began: an import under way, not one long done.
fn under_way(most: Duration) -> atomos_engine::snapshot::Patience {
    common::patience(most).telling_time_by(|| common::moment(1_791_363_600 + 3_600))
}

/// What a build from `recorded` hears, installing packages, waiting for
/// snapshot.debian.org `most` in all: the archive's state taken as a lock
/// list's is ([`lock::in_state`]).
fn heard_by_record(
    recorded: &Recorded,
    fetch: &(dyn Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync),
    most: Duration,
) -> Result<(upstream::Heard, Origin), String> {
    atomos_engine::recorded::heard(
        Some(recorded),
        (&with_debian(), &Cache::none()),
        (true, &Mirrors::network()),
        fetch,
        common::then(),
        &under_way(most),
    )
    .map_err(|error| atomos_error::said(&error))
}

/// How long a build that is refused after the wait waits: long enough for a
/// few questions, and no longer.
fn briefly() -> Duration {
    Duration::from_millis(30)
}

/// The archive moved on from the lock list's state, a moment after it was
/// published -- and snapshot.debian.org, which lists the import of that
/// state, answering 404 for its security suite's release file `unserved`
/// times before it serves it: what a build of the office met on
/// 2026-12-17 (measurement 0101).
fn mid_import(
    unserved: u32,
    asked: &AtomicU32,
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync + '_ {
    let fetch = mirror_and_snapshot(MOVED_ON, LOCKED);
    move |url: &str| {
        // Ordering: Relaxed -- a count whose own value is all that is read; no other data is
        // published through it.
        if url.starts_with("https://snapshot.debian.org/archive/debian-security/")
            && url.ends_with("/dists/trixie-security/InRelease")
            && asked.fetch_add(1, Ordering::Relaxed) < unserved
        {
            return Err(not_found(url));
        }
        fetch(url)
    }
}

#[test]
fn a_lock_list_s_state_snapshot_debian_org_serves_after_a_while_is_waited_for() {
    let locking = locked(LOCKED, Mode::Kept);
    let asked = AtomicU32::new(0);
    let (heard, origin, _) =
        heard_waiting(&locking, &mid_import(3, &asked), Timeout::Start.duration())
            .expect("served after three waits");
    // Ordering: Relaxed -- the count is read once the calls that made it have returned; no
    // other data is published through it.
    assert_eq!(
        asked.load(Ordering::Relaxed),
        4,
        "three 404s, then the file"
    );
    assert_eq!(heard.asked.state(), locking.lock.state(), "the lock list's");
    assert!(matches!(origin, Origin::Pinned(..)), "{origin:?}");
}

#[test]
fn a_lock_list_s_state_snapshot_debian_org_never_serves_is_refused_after_the_wait() {
    let locking = locked(LOCKED, Mode::Kept);
    let asked = AtomicU32::new(0);
    let why = heard_waiting(&locking, &mid_import(u32::MAX, &asked), briefly())
        .expect_err("never served");
    // 1, 2, 4, 8 ms and the 15 left of the 30: six questions at most -- a
    // busy machine sleeps longer than asked, and asks fewer.
    // Ordering: Relaxed -- the count is read once the calls that made it have returned; no other
    // data is published through it.
    assert!(
        (2..=6).contains(&asked.load(Ordering::Relaxed)),
        "{asked:?}"
    );
    assert!(
        why.starts_with(
            "not as locked: the archive's state the lock list names: snapshot.debian.org did \
             not catch up with Debian's archive in "
        ),
        "{why}"
    );
    assert!(
        why.ends_with(&format!(
            " of waiting: {SECURITY} is in no import of snapshot.debian.org the record's archive \
             state is in: {}/dists/trixie-security/InRelease answered 404",
            import("debian-security", "20261007T090000Z")
        )),
        "{why}"
    );
}

#[test]
fn a_lock_list_of_the_archive_as_it_is_takes_it_from_the_archive() {
    let locking = locked("trixie.InRelease", Mode::Held);
    let (heard, origin, behind) = heard_by_lock(
        &locking,
        &mirror_and_snapshot("trixie.InRelease", "trixie.InRelease"),
    )
    .expect("heard");
    assert!(
        matches!(heard.asked, Asked::Answered { .. }),
        "{:?}",
        heard.asked
    );
    assert_eq!(heard.asked.state(), locking.lock.state());
    assert_eq!(origin, Origin::Archive(Mirrors::network()));
    assert_eq!(behind, None, "nothing to say");
}

#[test]
fn a_suite_signed_again_since_the_lock_list_is_recorded_as_the_lock_list_names_it() {
    // Resolved the day before: the security suite's release file then was
    // signed a day earlier than the archive's now, naming every index as it
    // does -- one state, which stage 3 saw Debian sign again between two
    // builds a minute apart.
    let mut locking = locked("trixie.InRelease", Mode::Kept);
    let mut releases = locking.lock.releases().to_vec();
    assert!(releases[1].path.ends_with("/trixie-security/InRelease"));
    releases[1].date -= 86_400;
    locking.lock = Lock::of(releases, Vec::new());
    let (heard, origin, behind) = heard_by_lock(
        &locking,
        &mirror_and_snapshot("trixie.InRelease", "trixie.InRelease"),
    )
    .expect("heard");
    assert_eq!(
        (origin, behind),
        (Origin::Archive(Mirrors::network()), None),
        "the same state"
    );
    let Asked::Answered { releases, .. } = &heard.asked else {
        panic!("{:?}", heard.asked);
    };
    assert_eq!(
        releases,
        locking.lock.releases(),
        "as the lock list names them"
    );
    let recorded = Archive::of(&heard.asked).expect("an archive");
    assert_eq!(recorded.releases, locking.lock.releases());
    assert_eq!(heard.asked.state(), locking.lock.state());
}

#[test]
fn a_lock_list_the_archive_moved_on_from_is_taken_from_snapshot_debian_org_and_said() {
    let log = atomos_testkit::heard::listen();
    // Locked as trixie was; the archive's trixie is another now.
    let locking = locked(LOCKED, Mode::Kept);
    let fetch = mirror_and_snapshot(MOVED_ON, LOCKED);
    let (heard, origin, behind) = heard_by_lock(&locking, &fetch).expect("heard");
    assert!(
        matches!(heard.asked, Asked::Recorded { .. }),
        "{:?}",
        heard.asked
    );
    assert_eq!(heard.asked.state(), locking.lock.state(), "the lock list's");
    assert!(matches!(origin, Origin::Pinned(..)), "{origin:?}");
    // One state, recorded as taken from elsewhere: a build of the lock
    // list's state from the archive, a minute earlier, records it apart --
    // what tells two builds Debian published between from two builds of
    // one world (the reproducibility test).
    let recorded = Archive::of(&heard.asked).expect("an archive");
    let (earlier, ..) =
        heard_by_lock(&locking, &mirror_and_snapshot(LOCKED, LOCKED)).expect("heard");
    let earlier = Archive::of(&earlier.asked).expect("an archive");
    assert_eq!(recorded.state, earlier.state);
    assert_ne!(recorded, earlier);
    assert!(
        recorded
            .releases
            .iter()
            .all(|release| release.snapshot.is_some()),
        "{recorded:?}"
    );
    let behind = behind.expect("said");
    assert_eq!(behind.id(), "lock-behind-archive");
    assert!(
        behind
            .text
            .starts_with("the lock list is behind Debian's archive: `trixie` moved"),
        "{}",
        behind.text
    );
    assert!(
        behind.text.contains("what was published there since"),
        "{}",
        behind.text
    );
    // A file the archive still has from it, and one only
    // snapshot.debian.org has.
    assert_eq!(
        origin
            .fetch("debian/pool/main/v/vim/vim-on-the-mirror.deb", &fetch, None)
            .ok()
            .map(|(bytes, _)| bytes),
        Some(b"vim, from the mirror".to_vec())
    );
    assert_eq!(
        origin
            .fetch("debian/pool/main/v/vim/vim.deb", &fetch, None)
            .ok()
            .map(|(bytes, _)| bytes),
        Some(b"vim".to_vec()),
        "from {}",
        import("debian", "20260912T093000Z")
    );
    // Why the archive did not give it is said, every cause under it.
    let missing = fetch("http://deb.debian.org/debian/pool/main/v/vim/vim.deb")
        .expect_err("not on the mirror");
    let said = [
        (
            recorded::PATH.word().to_owned(),
            "debian/pool/main/v/vim/vim.deb".to_owned(),
        ),
        (
            recorded::WHY.word().to_owned(),
            atomos_error::said(&missing),
        ),
    ];
    let heard = log.debug(recorded::SNAPSHOT_ASKED);
    assert!(
        heard.iter().any(|fields| fields[..] == said[..]),
        "{said:?}: {heard:?}"
    );
    let neither = origin
        .fetch("debian/pool/main/e/emacs.deb", &fetch, None)
        .expect_err("nowhere")
        .to_string();
    assert!(
        neither.contains("is in no import of snapshot.debian.org"),
        "{neither}"
    );
}

#[test]
fn a_kept_lock_list_keeps_every_step_past_the_packages_where_it_was_once_the_archive_moved_on() {
    // Technique: state transition of the archive -- as the lock list was
    // written, then published anew -- with the lock list unchanged, and its
    // contrast, a build of no lock list. Oracle: Q-079 and the owner's rule
    // of 2026-12-09 (a build is reproducible from a lock list): a step from
    // the first that installs packages is kept under the archive's state
    // the build took, which for a lock list is the lock list's -- the
    // prober's, built from its own (`Mode::Kept`, roadmap M15.89), takes
    // every step from the cache after Debian publishes.
    let locking = locked(LOCKED, Mode::Kept);
    let (as_it_was, ..) =
        heard_by_lock(&locking, &mirror_and_snapshot(LOCKED, LOCKED)).expect("heard");
    let (moved_on, ..) =
        heard_by_lock(&locking, &mirror_and_snapshot(MOVED_ON, LOCKED)).expect("heard");
    let step = atomos_engine::keys::Key::root();
    let kept = |asked: &Asked| asked.keying(&Cache::none()).stored_under(&step, true);
    assert!(kept(&as_it_was.asked).is_some(), "kept, its state known");
    assert_eq!(
        kept(&moved_on.asked),
        kept(&as_it_was.asked),
        "the same step, under the lock list's state"
    );
    // Before the packages, no state at all; and a build that asked nothing
    // keeps every step as it is.
    assert_eq!(
        moved_on
            .asked
            .keying(&Cache::none())
            .stored_under(&step, false),
        Some(step)
    );
    assert_eq!(
        Asked::Nothing
            .keying(&Cache::none())
            .stored_under(&step, true),
        Some(step)
    );
    // Without a lock list, the archive as it is now: its steps past the
    // packages are another build's.
    assert_ne!(kept(&answered(MOVED_ON)), kept(&as_it_was.asked));
}

#[test]
fn a_lock_list_s_state_that_cannot_be_had_is_refused() {
    let locking = locked("trixie.InRelease", Mode::Kept);
    let offline = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> { Err(not_found(url)) };
    let why = heard_by_lock(&locking, &offline).expect_err("refused");
    assert!(
        why.starts_with("not as locked: the archive's state the lock list names: "),
        "{why}"
    );
}

// The archive in a named state, by both ways that name one (`lock::in_state`):
// technique, equivalence partitioning over where the state is -- the archive
// as it is now, snapshot.debian.org, an import not yet served, nowhere --
// each through a lock list and a record alike. Oracle: the coordinator's
// ruling on the desktop built twice (2026-12-27) -- one decision of the
// origin for both, the archive where it is still in the state, and
// snapshot.debian.org where it has moved on, every file held to the named
// state either way.

#[test]
fn a_state_the_archive_is_still_in_is_taken_from_it_by_a_record_as_by_a_lock_list() {
    // As a build from a record writes it -- each release file from its
    // import -- and the security suite signed again since, naming every
    // index as before: the same state, which a build of the record the
    // evening Debian published it took from the archive.
    let mut recorded = record_of(&answered("trixie.InRelease"), Vec::new());
    let archive = recorded.archive.as_mut().expect("an archive");
    archive.releases[1].date -= 86_400;
    for release in &mut archive.releases {
        release.snapshot = Some(import("debian", "20261007T090000Z"));
    }
    let named = archive.releases.clone();
    let mirror = mirror_and_snapshot("trixie.InRelease", "trixie.InRelease");
    let fetch = |url: &str| {
        assert!(!url.contains("snapshot.debian.org"), "asked of {url}");
        mirror(url)
    };
    let (heard, origin) = heard_by_record(&recorded, &fetch, Duration::ZERO).expect("heard");
    assert_eq!(origin, Origin::Archive(Mirrors::network()));
    let Asked::Answered { releases, .. } = &heard.asked else {
        panic!("{:?}", heard.asked);
    };
    assert_eq!(
        *releases,
        named
            .iter()
            .map(|release| ReleaseFile {
                snapshot: None,
                ..release.clone()
            })
            .collect::<Vec<_>>(),
        "as the record names them, from no import"
    );
    let written = Archive::of(&heard.asked).expect("an archive");
    assert_eq!(
        written.state,
        recorded.archive.as_ref().expect("an archive").state,
        "one state, one record"
    );
    assert_eq!(heard.asked.warning(), None, "nothing to be told");
    assert_eq!(
        origin
            .fetch("debian/pool/main/v/vim/vim-on-the-mirror.deb", &fetch, None)
            .ok()
            .map(|(bytes, _)| bytes),
        Some(b"vim, from the mirror".to_vec())
    );
    // A lock list of that state, alike.
    let locking = locked("trixie.InRelease", Mode::Held);
    let (by_lock, lock_origin, behind) = heard_by_lock(&locking, &fetch).expect("heard");
    assert_eq!(
        (lock_origin, behind),
        (Origin::Archive(Mirrors::network()), None)
    );
    assert_eq!(by_lock.asked.state(), heard.asked.state());
}

#[test]
fn a_moved_on_state_is_taken_from_snapshot_debian_org_by_a_record_as_by_a_lock_list() {
    let locking = locked(LOCKED, Mode::Kept);
    let recorded = record_of(&answered(LOCKED), Vec::new());
    let fetch = mirror_and_snapshot(MOVED_ON, LOCKED);
    let (by_lock, lock_origin, behind) = heard_by_lock(&locking, &fetch).expect("heard");
    let (by_record, origin) =
        heard_by_record(&recorded, &fetch, Duration::ZERO).expect("as recorded");
    assert_eq!(by_record.asked, by_lock.asked, "one state, taken alike");
    assert_eq!(origin, lock_origin);
    assert!(matches!(origin, Origin::Pinned(..)), "{origin:?}");
    // The lock list's build says it is behind; the record's says nothing,
    // its state named to be had again, not raised.
    assert_eq!(
        behind.map(|said| said.id().to_owned()),
        Some("lock-behind-archive".to_owned())
    );
    assert_eq!(by_record.asked.warning(), None);
    // Each file from the archive first, where it still has it.
    assert_eq!(
        origin
            .fetch("debian/pool/main/v/vim/vim-on-the-mirror.deb", &fetch, None)
            .ok()
            .map(|(bytes, _)| bytes),
        Some(b"vim, from the mirror".to_vec())
    );
}

// Which mirror answers never changes what a build of a record builds (the
// coordinator, 2026-12-28): technique, fault injection -- the build
// machine's mirror serves Debian's suite as it was before the record's
// state, then no place has the state at all. Oracle: the record's state,
// and the dates it names.
#[test]
fn a_record_s_build_passes_over_a_mirror_behind_its_state_and_is_refused_where_none_holds_it() {
    let recorded = record_of(&answered("trixie.InRelease"), Vec::new());
    let mirrors = Mirrors::network().raced("debian", "http://mirror.test/debian");
    let behind = "http://mirror.test/debian/dists/trixie/InRelease";
    let network = mirror_and_snapshot("trixie.InRelease", "trixie.InRelease");
    let fetch = |url: &str| {
        if url == behind {
            return Ok(common::fixture("openpgp", LOCKED));
        }
        assert!(!url.contains("snapshot.debian.org"), "asked of {url}");
        network(url)
    };
    let heard_with = |fetch: &(dyn Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync),
                      most| {
        atomos_engine::recorded::heard(
            Some(&recorded),
            (&with_debian(), &Cache::none()),
            (true, &mirrors),
            fetch,
            common::then(),
            &under_way(most),
        )
        .map_err(|error| atomos_error::said(&error))
    };
    let (heard, origin) = heard_with(&fetch, Duration::ZERO).expect("from Debian's network");
    assert_eq!(
        Archive::of(&heard.asked).map(|written| written.state),
        recorded.archive.as_ref().map(|named| named.state.clone()),
        "the record's state"
    );
    assert_eq!(origin, Origin::Archive(mirrors.clone()));
    let [passed] = heard.passed_over.as_slice() else {
        panic!("the mirror, and only it: {:?}", heard.passed_over);
    };
    assert_eq!(passed.place, behind);
    assert!(
        passed
            .why
            .contains(" the record names: a mirror that froze or withholds"),
        "{}",
        passed.why
    );
    // No place holds it: the mirror behind it, Debian's network unreachable,
    // and no import of snapshot.debian.org -- refused, nothing built.
    let nowhere = |url: &str| {
        if url == behind {
            return Ok(common::fixture("openpgp", LOCKED));
        }
        Err(not_found(url))
    };
    let why = heard_with(&nowhere, briefly()).expect_err("no place holds the state");
    assert!(why.contains("snapshot.debian.org"), "{why}");
}

#[test]
fn a_record_s_state_snapshot_debian_org_has_not_served_yet_is_waited_for_as_a_lock_list_s_is() {
    let recorded = record_of(&answered(LOCKED), Vec::new());
    let asked = AtomicU32::new(0);
    let (heard, origin) =
        heard_by_record(&recorded, &mid_import(3, &asked), Timeout::Start.duration())
            .expect("served after three waits");
    // Ordering: Relaxed -- a count of the asks, read once the wait that
    // made them has returned on this thread.
    assert_eq!(
        asked.load(Ordering::Relaxed),
        4,
        "three 404s, then the file"
    );
    assert_eq!(
        Archive::of(&heard.asked).map(|written| written.state),
        recorded.archive.as_ref().map(|named| named.state.clone()),
        "the record's"
    );
    assert!(matches!(origin, Origin::Pinned(..)), "{origin:?}");
    // Never served: refused once the patience is spent, saying how long it
    // waited and what it was still answered -- each wait said as it began.
    let log = atomos_testkit::heard::listen();
    let asked = AtomicU32::new(0);
    let why = heard_by_record(&recorded, &mid_import(u32::MAX, &asked), briefly())
        .expect_err("never served");
    // Ordering: Relaxed -- a count of the asks, read once the wait that
    // made them has returned on this thread.
    assert!(asked.load(Ordering::Relaxed) > 1, "asked again: {asked:?}");
    assert!(
        why.starts_with(
            "not as recorded: snapshot.debian.org did not catch up with Debian's archive in "
        ),
        "{why}"
    );
    let unserved = import("debian-security", "20261007T090000Z");
    assert!(
        why.ends_with(&format!(
            " of waiting: {SECURITY} is in no import of snapshot.debian.org the record's archive \
             state is in: {unserved}/dists/trixie-security/InRelease answered 404"
        )),
        "{why}"
    );
    let waits: Vec<String> = log
        .of(&SNAPSHOT_IMPORT_AWAITED)
        .into_iter()
        .filter(|line| line.starts_with(&format!("{unserved} does not serve {SECURITY} yet: ")))
        .collect();
    assert!(!waits.is_empty(), "{log}");
    // Each says what it waits for, and when the wait ends at the latest:
    // asked within the hour after the import began, and waiting no longer
    // than the patience lets it.
    assert!(
        waits
            .iter()
            .all(|wait| wait.ends_with(" -- the wait ends by 2026-10-07T10:00:00Z at the latest")),
        "{waits:?}"
    );
}

#[test]
fn a_build_waits_for_snapshot_debian_org_only_where_it_names_a_state_and_installs() {
    // Technique: decision table over what the build takes -- a record that
    // names a state or none, a lock list that names one or none, neither --
    // and whether it installs packages. Oracle: `lock::heard`, which asks
    // snapshot.debian.org only for the record's state, or else the lock
    // list's, and only for a build that installs.
    let named = record_of(&answered("trixie.InRelease"), Vec::new());
    let unnamed = record_of(&Asked::Nothing, Vec::new());
    let locking = locked("trixie.InRelease", Mode::Kept);
    let empty = Locking {
        lock: Lock::default(),
        ..locking.clone()
    };
    for (taken, waits) in [
        ((Some(&named), None), true),
        ((Some(&named), Some(&empty)), true),
        ((Some(&unnamed), Some(&locking)), false),
        ((None, Some(&locking)), true),
        ((None, Some(&empty)), false),
        ((None, None), false),
    ] {
        assert_eq!(lock::waits(taken, true), waits, "{taken:?}");
        assert!(!lock::waits(taken, false), "{taken:?}: installs nothing");
    }
}

#[test]
fn a_state_served_otherwise_under_its_names_is_refused_by_a_record_as_by_a_lock_list() {
    // Both name trixie as it was once published; the archive and the import
    // of snapshot.debian.org its date leads to serve another trixie under
    // the same name. Neither is taken for it.
    let locking = locked(LOCKED, Mode::Kept);
    let recorded = record_of(&answered(LOCKED), Vec::new());
    let fetch = mirror_and_snapshot(MOVED_ON, MOVED_ON);
    let differs = format!(
        "{TRIXIE}, as snapshot.debian.org keeps it at {}/dists/trixie/InRelease, says `{TRIXIE} \
         main/binary-amd64/Packages \
         4f2c68d67001d595fbd343f6dbad44468953a51c4d9dec3a4803249f6e295940 56620099` where the \
         record says `{TRIXIE} main/binary-amd64/Packages \
         be70297f6ea499e8ef0bd93906719298c795bc3dc4ce72560f13e6c9836bfedb 56561288`: that is not \
         the state it names",
        import("debian", "20260912T093000Z")
    );
    assert_eq!(
        heard_by_lock(&locking, &fetch).map(|_| ()),
        Err(format!(
            "not as locked: the archive's state the lock list names: {differs}"
        ))
    );
    assert_eq!(
        heard_by_record(&recorded, &fetch, Duration::ZERO).map(|_| ()),
        Err(format!("not as recorded: {differs}"))
    );
}

#[test]
fn an_archive_one_release_further_on_is_never_taken_for_the_named_state() {
    // Technique: equivalence partitioning, the archive's state one
    // publication later than the named one, through both ways. Oracle: Q-328
    // as read on 2026-12-27 -- "never the archive as it is now" holds for the
    // state: its release files and indexes are the named state's, recalled
    // from the import it is in, and nothing of the newer one is taken.
    let named = Archive::of(&answered(LOCKED)).expect("an archive").releases;
    let newer = Archive::of(&answered(MOVED_ON))
        .expect("an archive")
        .releases;
    assert_ne!(named[0].indexes, newer[0].indexes, "another state");
    let fetch = mirror_and_snapshot(MOVED_ON, LOCKED);
    let locking = locked(LOCKED, Mode::Kept);
    let (by_lock, by_lock_origin, _) = heard_by_lock(&locking, &fetch).expect("recalled");
    let (by_record, by_record_origin) = heard_by_record(
        &record_of(&answered(LOCKED), Vec::new()),
        &fetch,
        Duration::ZERO,
    )
    .expect("recalled");
    for (heard, origin) in [(by_lock, by_lock_origin), (by_record, by_record_origin)] {
        let Asked::Recorded { releases, .. } = &heard.asked else {
            panic!("{:?}", heard.asked);
        };
        // The named release files, each from the import of its own date.
        let lines =
            |releases: &[ReleaseFile]| releases.iter().map(ReleaseFile::lines).collect::<Vec<_>>();
        assert_eq!(lines(releases.as_slice()), lines(named.as_slice()));
        assert_ne!(lines(releases.as_slice()), lines(newer.as_slice()));
        assert_eq!(
            releases
                .iter()
                .map(|release| release.snapshot.clone())
                .collect::<Vec<_>>(),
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
        // The named index, by its own hash and size, from the archive while
        // it keeps it under that hash and else from the named import.
        let index = heard
            .indexes
            .iter()
            .find(|index| index.dists.ends_with("/dists/trixie"))
            .expect("trixie's index");
        let wanted = &named[0].indexes[0];
        assert_eq!(
            (Some(&index.sha256), Some(index.size)),
            (wanted.sha256.as_ref(), wanted.size)
        );
        let by_hash = format!(
            "{}/main/binary-amd64/by-hash/SHA256/{}",
            index.dists, index.xz_sha256
        );
        assert_eq!(
            origin.addresses(&by_hash),
            [
                atomos_engine::mirror::address(&by_hash),
                format!(
                    "{}/dists/trixie/main/binary-amd64/by-hash/SHA256/{}",
                    import("debian", "20260912T093000Z"),
                    index.xz_sha256
                )
            ]
        );
    }
}

#[test]
fn an_archive_in_the_named_state_that_serves_another_index_or_package_is_refused_at_that_file() {
    // Technique: fault injection -- the archive serves the named release
    // files, and another index or another package under its name -- through
    // both ways. Oracle: what is taken is held to the named state's digests
    // whichever place serves it (`lock::in_state`): refused at the file, and
    // nothing asked anywhere else for it.
    let asked = std::sync::Mutex::new(Vec::<String>::new());
    let mirror = mirror_and_snapshot("trixie.InRelease", "trixie.InRelease");
    let fetch = |url: &str| {
        asked.lock().expect("held by nobody").push(url.to_owned());
        if url.contains("/by-hash/SHA256/") {
            return Ok(b"another index".to_vec());
        }
        mirror(url)
    };
    let vim = "debian/pool/main/v/vim/vim-on-the-mirror.deb";
    let at = "http://deb.debian.org/debian/pool/main/v/vim/vim-on-the-mirror.deb";
    let package = Package {
        name: "vim".to_owned(),
        version: "1".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: Some(common::sha256(b"vim")),
        path: Some(vim.to_owned()),
        built_from: None,
        source: None,
        built_using: Vec::new(),
        static_built_using: Vec::new(),
    };
    let recorded = record_of(&answered("trixie.InRelease"), vec![package]);
    let locking = locked("trixie.InRelease", Mode::Kept);
    let (by_lock, by_lock_origin, _) = heard_by_lock(&locking, &fetch).expect("heard");
    let (by_record, by_record_origin) =
        heard_by_record(&recorded, &fetch, Duration::ZERO).expect("heard");
    let directory = common::directory("another-package");
    for ((heard, origin), record) in [
        ((by_lock, by_lock_origin), None),
        ((by_record, by_record_origin), Some(&recorded)),
    ] {
        assert_eq!(
            origin,
            Origin::Archive(Mirrors::network()),
            "the named state"
        );
        let index = atomos_engine::index::read(&heard.indexes, &Cache::none(), &|path: &str| {
            origin.fetch(path, &fetch, None).map(|(bytes, _)| bytes)
        })
        .map(|_| ())
        .expect_err("another index");
        let said = atomos_error::said(&index);
        assert!(
            said.starts_with("debian")
                && said.contains("/by-hash/SHA256/")
                && said.ends_with(" is not the file its release file names"),
            "{said}"
        );
        let download = |url: &str, _: u64| fetch(url);
        let given = atomos_engine::recorded::Taken::new(record, &origin, &download);
        let wanted = atomos_oci::fetch::Wanted {
            sources: vec![vim.to_owned()],
            sha256: common::sha256(b"vim"),
            size: 3,
            into: directory
                .path()
                .join(format!("{}.deb", common::sha256(b"vim"))),
            need: 0,
        };
        let package = atomos_error::said(
            &atomos_engine::pool::Fetcher::have(&given, &wanted).expect_err("another package"),
        );
        assert_eq!(
            package,
            format!(
                "{at} is not the file asked for: its SHA-256 is {}, not {}",
                common::sha256(b"vim, from the mirror"),
                common::sha256(b"vim")
            )
        );
    }
    let asked = asked.lock().expect("held by nobody");
    assert!(
        !asked.iter().any(|url| url.contains("snapshot.debian.org")),
        "no other place asked: {asked:?}"
    );
}

#[test]
fn a_lock_list_with_no_state_is_raised_by_a_build_that_keeps_it_and_refused_by_one_held_to_it() {
    let empty = |mode| Locking {
        at: None,
        lock: Lock::default(),
        image: "gw".to_owned(),
        mode,
        current: None,
    };
    let fetch = mirror_and_snapshot("trixie.InRelease", "trixie.InRelease");
    let (kept, origin, behind) = heard_by_lock(&empty(Mode::Kept), &fetch).expect("asked");
    assert!(matches!(kept.asked, Asked::Answered { .. }));
    assert_eq!(
        (origin, behind),
        (Origin::Archive(Mirrors::network()), None)
    );
    assert_eq!(
        heard_by_lock(&empty(Mode::Held), &fetch).map(|_| ()),
        Err(
            "not as locked: this image installs packages, and the lock list names no state of \
             the archive to install them from"
                .to_owned()
        )
    );
}

#[test]
fn a_build_that_installs_nothing_or_from_a_record_takes_no_lock_list_s_state() {
    let locking = locked("trixie.InRelease", Mode::Held);
    let unasked = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("{url} asked") };
    let around = (&with_debian(), &Cache::none());
    let (heard, origin, behind) = lock::heard(
        (None, Some(&locking)),
        around,
        (false, &Mirrors::network()),
        &unasked,
        common::then(),
        &common::patience(Duration::ZERO),
    )
    .expect("nothing asked");
    assert_eq!(
        (heard.asked, origin, behind),
        (Asked::Nothing, Origin::Archive(Mirrors::network()), None)
    );
    // A record's inputs are the record's: one that installed nothing, for a
    // build that installs nothing.
    let record = Recorded {
        atomos: env!("CARGO_PKG_VERSION").to_owned(),
        commit: None,
        toolchain: None,
        configuration: "gw".to_owned(),
        built: "2026-12-09T00:00:00Z".to_owned(),
        version: "20261209t0000z".to_owned(),
        inputs: Vec::new(),
        archive: None,
        variables: Vec::new(),
        steps: Vec::new(),
        epochs: Vec::new(),
        packages: Vec::new(),
        expected: atomos_engine::actions::Expectations::default(),
        containers: Vec::new(),
    };
    let (heard, ..) = lock::heard(
        (Some(&record), Some(&locking)),
        around,
        (false, &Mirrors::network()),
        &unasked,
        common::then(),
        &common::patience(Duration::ZERO),
    )
    .expect("the record's");
    assert_eq!(heard.asked, Asked::Nothing);
}

#[test]
fn what_a_build_held_to_a_lock_list_admits_is_what_it_pins_for_the_image() {
    let locking = Locking {
        at: None,
        lock: office(),
        image: "gw".to_owned(),
        mode: Mode::Held,
        current: None,
    };
    let admitted = lock::admitted(Some(&locking)).expect("held");
    assert_eq!(admitted.image, "gw");
    let gw: BTreeSet<String> = office()
        .pinned_for("gw")
        .map(|one| one.sha256.clone())
        .collect();
    assert_eq!(admitted.sha256, gw);
    assert_eq!(
        lock::admitted(Some(&Locking {
            at: None,
            mode: Mode::Kept,
            ..locking
        })),
        None,
        "a build that keeps it is given what the indexes name"
    );
    assert_eq!(lock::admitted(None), None);
}

/// The tree of an image whose `dpkg` says these are installed.
fn tree(installed: &[(&str, &str)]) -> Rootfs {
    let status: String = installed
        .iter()
        .map(|(name, version)| {
            format!(
                "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: \
                 {version}\n\n"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let mut tree = Rootfs::new();
    tree.write("/var/lib/dpkg/status", status.as_bytes(), 0o644)
        .expect("written");
    tree
}

/// What the indexes a build verified say of the office's packages, and of
/// a newer vim.
fn catalogue() -> Catalogue {
    let lines: String = office()
        .packages()
        .iter()
        .chain([&pinned("vim", "2:9.1.1230-3", DEBIAN, &[])])
        .map(|one| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t0\t\t\t\tno\t\t\t\t\n",
                one.name,
                one.version,
                one.architecture,
                one.sha256,
                one.path.trim_start_matches(&format!("{DEBIAN}/")),
                one.size
            )
        })
        .collect::<Vec<_>>()
        .concat();
    Catalogue::of(&lines, DEBIAN, Some(atomos_engine::index::Component::Main)).expect("a catalogue")
}

#[test]
fn an_image_held_to_its_lock_list_holds_exactly_what_it_pins() {
    let locking = Locking {
        at: None,
        lock: office(),
        image: "gw".to_owned(),
        mode: Mode::Held,
        current: None,
    };
    let held = |installed: &[(&str, &str)]| {
        lock::held(
            Some(&locking),
            (&tree(installed), &[]),
            &catalogue(),
            (&Asked::Nothing, &BTreeMap::new()),
        )
    };
    // A package the indexes do not name -- one atomos built -- is pinned by
    // what it was built from, and not here.
    assert_eq!(
        held(&[
            ("libssl3t64", "3.5.1-1"),
            ("vim", "2:9.1.1230-2"),
            ("base-files", "13.8")
        ]),
        Ok(None)
    );
    let more = held(&[
        ("libssl3t64", "3.5.1-1"),
        ("vim", "2:9.1.1230-2"),
        ("zfsutils-linux", "2.3.2-2"),
    ])
    .expect_err("more");
    assert!(
        more.0
            .starts_with("the image holds zfsutils-linux 2.3.2-2 (amd64), its .deb ")
            && more
                .0
                .ends_with(", which the lock list does not pin for gw"),
        "{}",
        atomos_error::said(&more)
    );
    assert!(
        more.to_string().starts_with("not as locked: "),
        "{}",
        atomos_error::said(&more)
    );
    // A dpkg database that does not read: refused, never read as an image
    // that holds nothing.
    let mut unreadable = Rootfs::new();
    unreadable
        .write("/var/lib/dpkg/status", b"Package: vim\n", 0o644)
        .expect("written");
    let refused = lock::held(
        Some(&locking),
        (&unreadable, &[]),
        &catalogue(),
        (&Asked::Nothing, &BTreeMap::new()),
    )
    .expect_err("a database that does not read");
    assert!(
        refused.0.contains("has no Status"),
        "{}",
        atomos_error::said(&refused)
    );
    let less = held(&[("libssl3t64", "3.5.1-1")]).expect_err("less");
    assert!(
        less.0
            .starts_with("the lock list pins vim 2:9.1.1230-2 (amd64)")
            && less.0.ends_with("for gw, which the image does not hold"),
        "{}",
        atomos_error::said(&less)
    );
    // A build of no lock list is held to none.
    assert_eq!(
        lock::held(
            None,
            (&tree(&[]), &[]),
            &catalogue(),
            (&Asked::Nothing, &BTreeMap::new()),
        ),
        Ok(None)
    );
}

#[test]
fn a_build_that_keeps_its_lock_list_leaves_it_with_what_the_image_holds() {
    // The lock list of a project nothing was built of yet: the archive's
    // state comes from the build.
    let locking = Locking {
        at: None,
        lock: Lock::default(),
        image: "gw".to_owned(),
        mode: Mode::Kept,
        current: None,
    };
    let asked = answered("trixie.InRelease");
    let left = lock::held(
        Some(&locking),
        (
            &tree(&[
                ("vim", "2:9.1.1230-3"),
                ("base-files", "13.8"),
                ("zfsutils-linux", "2.3.2-2"),
            ]),
            &[],
        ),
        &catalogue(),
        (&asked, &BTreeMap::new()),
    )
    .expect("kept")
    .expect("a lock list");
    assert_eq!(left.state(), asked.state());
    assert_eq!(
        left.releases(),
        Archive::of(&asked).expect("asked").releases.as_slice()
    );
    let names: Vec<(&str, &str, u64)> = left
        .packages()
        .iter()
        .map(|one| (one.name.as_str(), one.version.as_str(), one.size))
        .collect();
    assert_eq!(
        names,
        [
            ("vim", "2:9.1.1230-3", 1003),
            ("zfsutils-linux", "2.3.2-2", 1014)
        ],
        "what the indexes name, each with its size"
    );
    // A lock list that names them already keeps its own.
    let again = lock::held(
        Some(&Locking {
            at: None,
            lock: office(),
            ..locking
        }),
        (&tree(&[("vim", "2:9.1.1230-3")]), &[]),
        &catalogue(),
        (&asked, &BTreeMap::new()),
    )
    .expect("kept")
    .expect("a lock list");
    assert_eq!(again.releases(), office().releases());
    let gw: Vec<&str> = again
        .pinned_for("gw")
        .map(|one| one.version.as_str())
        .collect();
    assert_eq!(gw, ["2:9.1.1230-3"]);
}

#[test]
fn a_lock_list_behind_the_archive_says_the_security_suite_loudest() {
    let lock = office();
    let mut releases = lock.releases().to_vec();
    releases[1] = release(SECURITY, 1_791_400_000, "f");
    let moved = Asked::Answered {
        source: "Debian's archive".to_owned(),
        state: upstream::state_of(&releases),
        releases,
    };
    let said = lock::behind(&lock, &moved).expect("said");
    assert!(
        said.text
            .contains("`trixie-security` moved since it was resolved")
            && said
                .text
                .contains("security updates published since are not in this image")
            && said
                .text
                .ends_with("`atomos lock update` raises it to the archive as it is now"),
        "{}",
        said.text
    );
    // An archive that did not answer: whether it moved is not known.
    assert_eq!(lock::behind(&lock, &Asked::Nothing), None);
}

#[test]
fn a_prepared_build_takes_its_lock_list_and_keeps_its_plan() {
    let config = common::config("");
    let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
    let prepared = common::prepared(
        &config,
        &with_debian(),
        &sources,
        atomos_engine::material::Material::default(),
    );
    let steps = prepared.plan().len();
    let locked = prepared.locked(Some(locked("trixie.InRelease", Mode::Held)));
    assert_eq!(locked.plan().len(), steps, "the same plan");
    assert_eq!(locked.locked(None).plan().len(), steps);
}

/// When the downloads of these tests were pinned, in seconds since the
/// epoch.
const DOWNLOADED: u64 = 1_796_000_000;

/// A download pinned under `name` at `url`, of `body`, for `images`, at
/// [`DOWNLOADED`].
fn downloaded(name: &str, url: &str, body: &[u8], images: &[&str]) -> lock::Download {
    lock::Download {
        name: name.to_owned(),
        pin: Pin {
            url: url.to_owned(),
            sha256: common::sha256(body),
            size: body.len() as u64,
        },
        moment: DOWNLOADED,
        images: images.iter().map(|image| (*image).to_owned()).collect(),
    }
}

/// DB-IP's countries of `month`, as a lock list pins them for `images`.
fn dbip_countries(month: &str, images: &[&str]) -> lock::Download {
    downloaded(
        "dbip-country-lite",
        &format!("https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz"),
        month.as_bytes(),
        images,
    )
}

/// The office's lock list, with DB-IP's countries for both machines and
/// the autonomous systems for the gateway.
fn office_downloading() -> Lock {
    office().downloading(vec![
        dbip_countries("2026-12", &["nas", "gw"]),
        downloaded(
            "asn-lite",
            "https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz",
            b"asn",
            &["gw"],
        ),
    ])
}

#[test]
fn a_download_is_a_line_of_its_own_between_the_release_files_and_the_packages() {
    let lock = office_downloading();
    let text = lock.text();
    let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(lines.len(), 12, "{text}");
    assert_eq!(
        lines[7],
        format!(
            "download asn-lite https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz {} 3 \
             1796000000 gw",
            common::sha256(b"asn")
        )
    );
    assert_eq!(
        lines[8],
        format!(
            "download dbip-country-lite \
             https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz {} 7 1796000000 gw \
             nas",
            common::sha256(b"2026-12")
        )
    );
    assert!(lines[9].starts_with("package libssl3t64 "), "{text}");
    assert_eq!(lock::read(&text), Ok(lock.clone()));
    let names: Vec<&str> = lock
        .downloads()
        .iter()
        .map(|one| one.name.as_str())
        .collect();
    assert_eq!(names, ["asn-lite", "dbip-country-lite"]);
    assert_eq!(
        lock.download("dbip-country-lite").map(|one| one.pin.size),
        Some(7)
    );
    assert_eq!(lock.download("dbip-city-lite"), None);
    // A name pinned twice is one: the later's file, for the images of both.
    let twice = Lock::default().downloading(vec![
        dbip_countries("2026-11", &["gw"]),
        dbip_countries("2026-12", &["nas"]),
    ]);
    assert_eq!(
        twice.downloads(),
        [dbip_countries("2026-12", &["gw", "nas"])]
    );
}

#[test]
fn a_download_line_a_lock_list_does_not_have_is_refused_naming_it() {
    let text = office_downloading().text();
    // Five lines of header: the downloads are lines 13 and 14, the
    // packages 15 to 17.
    let lines: Vec<&str> = text.lines().collect();
    let malformed = |number: usize, with: &str| lock::read(&changed(&text, number, Some(with)));
    let at = |line, why| Err(Error::Malformed { line, why });
    let hash = common::sha256(b"asn");
    let line = |name: &str, url: &str, hash: &str, size: &str, images: &str| {
        format!("download {name} {url} {hash} {size} 1796000000{images}")
    };
    let url = "https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz";
    assert_eq!(
        malformed(13, &line("ASN", url, &hash, "3", " gw")),
        at(13, Malformed::Name)
    );
    assert_eq!(
        malformed(
            13,
            &line("asn-lite", "http://example.org/asn", &hash, "3", " gw")
        ),
        at(13, Malformed::Address)
    );
    assert_eq!(
        malformed(13, &line("asn-lite", url, "ab", "3", " gw")),
        at(13, Malformed::Digest)
    );
    assert_eq!(
        malformed(13, &line("asn-lite", url, &hash, "three", " gw")),
        at(13, Malformed::Number)
    );
    assert_eq!(
        malformed(13, &line("asn-lite", url, &hash, "3", "")),
        at(13, Malformed::Unknown),
        "a download no image takes"
    );
    assert_eq!(
        malformed(13, &format!("download asn-lite {url} {hash} 3 soon gw")),
        at(13, Malformed::Number)
    );
    assert_eq!(
        Error::Malformed {
            line: 13,
            why: Malformed::Address
        }
        .to_string(),
        "line 13: a download's address that is not https://"
    );
    assert!(
        Malformed::Unknown.to_string().contains("`download`"),
        "{}",
        Malformed::Unknown
    );
    // Out of their order: two swapped, one twice, images unsorted, and one
    // after the packages.
    let swapped = changed(&changed(&text, 13, Some(lines[13])), 14, Some(lines[12]));
    assert_eq!(lock::read(&swapped), Err(Error::Unordered { line: 14 }));
    let twice = changed(&text, 14, Some(lines[12]));
    assert_eq!(lock::read(&twice), Err(Error::Unordered { line: 14 }));
    let unsorted = changed(&text, 14, Some(&lines[13].replace("gw nas", "nas gw")));
    assert_eq!(lock::read(&unsorted), Err(Error::Unordered { line: 14 }));
    let late = format!("{}{}\n", changed(&text, 14, None), lines[13]);
    assert_eq!(lock::read(&late), Err(Error::Unordered { line: 17 }));
}

#[test]
fn an_image_pinned_again_downloads_what_its_steps_download_now_and_nothing_else() {
    let mut lock = Lock::default().downloading(vec![dbip_countries("2026-11", &["gw", "nas"])]);
    // gw is built again, on December's file: one name is one file for the
    // project, the newer word for both.
    let december = dbip_countries("2026-12", &[]).pin;
    lock.pin_downloads(
        "gw",
        &BTreeMap::from([("dbip-country-lite".to_owned(), december.clone())]),
        DOWNLOADED,
    );
    assert_eq!(
        lock.downloads(),
        [dbip_countries("2026-12", &["gw", "nas"])]
    );
    // gw downloads nothing any more: taken off, nas keeps it; then nas too,
    // and it goes.
    lock.pin_downloads("gw", &BTreeMap::new(), DOWNLOADED);
    assert_eq!(lock.downloads(), [dbip_countries("2026-12", &["nas"])]);
    lock.pin_downloads("nas", &BTreeMap::new(), DOWNLOADED);
    assert_eq!(lock.downloads(), []);
    assert_eq!(lock::read(&lock.text()), Ok(lock));
}

#[test]
fn what_changed_of_the_downloads_is_said_download_by_download() {
    let before = office().downloading(vec![
        dbip_countries("2026-11", &["gw"]),
        downloaded("asn-lite", "https://example.org/asn.csv", b"asn", &["gw"]),
        downloaded(
            "dbip-city-lite",
            "https://example.org/city.csv",
            b"city",
            &["nas"],
        ),
    ]);
    let after = office().downloading(vec![
        dbip_countries("2026-12", &["gw"]),
        downloaded(
            "asn-lite",
            "https://example.org/asn.csv",
            b"asn",
            &["gw", "nas"],
        ),
        downloaded("tor-exits", "https://example.org/tor.txt", b"tor", &["gw"]),
    ]);
    let changes = before.changes(&after);
    assert_eq!(
        changes.downloads,
        lock::DownloadChanges {
            repinned: vec![lock::Repinned {
                name: "dbip-country-lite".to_owned(),
                from: dbip_countries("2026-11", &[]).pin,
                to: dbip_countries("2026-12", &[]).pin,
            }],
            added: vec![downloaded(
                "tor-exits",
                "https://example.org/tor.txt",
                b"tor",
                &["gw"]
            )],
            removed: vec![downloaded(
                "dbip-city-lite",
                "https://example.org/city.csv",
                b"city",
                &["nas"]
            )],
            moved_between_images: vec![downloaded(
                "asn-lite",
                "https://example.org/asn.csv",
                b"asn",
                &["gw", "nas"]
            )],
        }
    );
    assert!(!changes.is_empty(), "the packages are as they were");
    assert!(before.changes(&before).is_empty());
    assert!(lock::DownloadChanges::default().is_empty());
}

/// A word of a lock list: what its fields are made of.
fn word() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9.+:~-]{0,12}"
}

/// A SHA-256, as a lock list writes one.
fn hash() -> impl Strategy<Value = String> {
    "[0-9a-f]{64}"
}

/// Any lock list.
fn any_lock() -> impl Strategy<Value = Lock> {
    let named =
        (word(), proptest::option::of((hash(), any::<u64>()))).prop_map(|(path, named)| Named {
            path,
            sha256: named.as_ref().map(|(hash, _)| hash.clone()),
            size: named.map(|(_, size)| size),
        });
    let release = (word(), any::<u64>(), proptest::collection::vec(named, 0..3)).prop_map(
        |(suite, date, indexes)| ReleaseFile {
            path: format!("debian/dists/{suite}/InRelease"),
            date,
            indexes,
            snapshot: None,
        },
    );
    let package = (
        (word(), word(), word()),
        (hash(), any::<u64>(), word()),
        proptest::collection::btree_set(word(), 1..4),
    )
        .prop_map(
            |((name, version, architecture), (sha256, size, file), images)| Pinned {
                name,
                version,
                architecture,
                sha256,
                size,
                path: format!("debian/pool/{file}.deb"),
                images,
            },
        );
    let download = (
        "[a-z0-9][a-z0-9-]{0,12}",
        (word(), hash(), any::<u64>(), locked_moment()),
        proptest::collection::btree_set(word(), 1..4),
    )
        .prop_map(
            |(name, (file, sha256, size, moment), images)| lock::Download {
                name,
                pin: Pin {
                    url: format!("https://example.org/{file}"),
                    sha256,
                    size,
                },
                moment,
                images,
            },
        );
    let configured = proptest::collection::btree_map(word(), (hash(), locked_moment()), 0..3);
    let atomos = proptest::option::of(("[0-9a-f]{40}(-dirty)?|unknown", locked_moment()));
    (
        proptest::collection::vec(release, 0..3),
        proptest::collection::vec(download, 0..3),
        proptest::collection::vec(package, 0..6),
        (configured, atomos),
    )
        .prop_map(|(releases, downloads, packages, (configured, atomos))| {
            let lock = configured.into_iter().fold(
                Lock::of(releases, packages).downloading(downloads),
                |lock, (image, (sha256, moment))| {
                    lock.with(Kind::Configuration, &image, &sha256, moment)
                },
            );
            match atomos {
                Some((commit, moment)) => lock.built_by(&commit, moment),
                None => lock,
            }
        })
}

/// A moment of an input, as a version writes it: before the year 10000.
fn locked_moment() -> impl Strategy<Value = u64> {
    0..=lock::LATEST
}

/// The lock list of `gw` and `nas` with every input at the moment
/// `moments` gives: each image's configuration, atomos, a release file and
/// a download each takes.
fn as_built([gw, nas, atomos, trixie, gw_download, nas_download]: [u64; 6]) -> Lock {
    let release = ReleaseFile {
        date: trixie,
        ..release(TRIXIE, 0, "a")
    };
    Lock::of(vec![release], Vec::new())
        .with(Kind::Configuration, "gw", &"c".repeat(64), gw)
        .with(Kind::Configuration, "nas", &"d".repeat(64), nas)
        .built_by(&"e".repeat(40), atomos)
        .downloading(vec![
            lock::Download {
                moment: gw_download,
                ..downloaded("asn-lite", "https://example.org/asn.csv", b"asn", &["gw"])
            },
            lock::Download {
                moment: nas_download,
                ..downloaded(
                    "city-lite",
                    "https://example.org/city.csv",
                    b"city",
                    &["nas"],
                )
            },
        ])
}

/// One input of `gw`'s that a change can be made to.
#[derive(Debug, Clone, Copy)]
enum Input {
    Configuration,
    Atomos,
    Archive,
    Download,
}

/// `lock` with `input` changed -- its content, at the moment `own` -- and
/// every other input as it is there.
fn with_changed(lock: &Lock, input: Input, own: u64) -> Lock {
    match input {
        Input::Configuration => lock
            .clone()
            .with(Kind::Configuration, "gw", &"f".repeat(64), own),
        Input::Atomos => lock.clone().built_by(&"a".repeat(40), own),
        Input::Archive => {
            let release = ReleaseFile {
                date: own,
                ..release(TRIXIE, 0, "b")
            };
            let mut changed =
                Lock::of(vec![release], Vec::new()).downloading(lock.downloads().to_vec());
            for owned in lock.owned() {
                changed = changed.with(owned.kind, &owned.image, &owned.sha256, owned.moment);
            }
            let atomos = lock.atomos().expect("an atomos");
            changed.built_by(&atomos.commit, atomos.moment)
        }
        Input::Download => lock.clone().downloading(vec![lock::Download {
            moment: own,
            ..downloaded("asn-lite", "https://example.org/asn.csv", b"other", &["gw"])
        }]),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_lock_list_reads_back_as_the_one_written(lock in any_lock()) {
        prop_assert_eq!(lock::read(&lock.text()), Ok(lock.clone()));
        prop_assert!(lock.changes(&lock).is_empty());
    }

    /// Verifies: REQ-UPDATE-183. Technique: property over any lock
    /// list and any image. Oracle: specification (the version is
    /// a function of the lock list alone, Q-325 as amended 2026-12-27).
    #[test]
    fn the_version_is_a_function_of_the_lock_list_alone(
        lock in any_lock(),
        image in word(),
    ) {
        let read = lock::read(&lock.text()).expect("it reads");
        prop_assert_eq!(read.inputs(&image), lock.inputs(&image));
        let inputs = lock.inputs(&image);
        let version = lock::version(&inputs);
        prop_assert_eq!(lock::version(&read.inputs(&image)), version.clone());
        // The version is a moment no input of the image is a minute after,
        // and the minute of one of them; none where the image has none.
        match version {
            None => prop_assert!(inputs.is_empty()),
            Some(version) => {
                let named = atomos_engine::moment::of_version(&version)
                    .expect("a version")
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("after the epoch")
                    .as_secs();
                prop_assert!(inputs.iter().all(|input| input.moment < named + 60));
                prop_assert!(inputs.iter().any(|input| input.moment / 60 * 60 == named));
            }
        }
        // Taken again from itself, every moment is as it was.
        prop_assert_eq!(lock.clone().advanced(&lock), lock);
    }

    /// Verifies: REQ-UPDATE-183, REQ-UPDATE-193. Technique: property over
    /// every input of an image, changed at any moment of its
    /// own -- older or newer than every other. Oracle: specification (any
    /// input changed moves the version forward, nothing changed keeps it;
    /// roadmap M9.78).
    #[test]
    fn any_input_of_an_image_changed_moves_its_version_forward(
        moments in proptest::array::uniform6(locked_moment()),
        own in locked_moment(),
        input in prop_oneof![
            Just(Input::Configuration),
            Just(Input::Atomos),
            Just(Input::Archive),
            Just(Input::Download),
        ],
    ) {
        let before = as_built(moments);
        let after = with_changed(&before, input, own).advanced(&before);
        let version = |lock: &Lock, image: &str| lock::version(&lock.inputs(image));
        prop_assert!(
            version(&after, "gw") > version(&before, "gw"),
            "{:?}: {:?} after {:?}",
            input,
            version(&after, "gw"),
            version(&before, "gw")
        );
        // An image that does not take what changed keeps its version where
        // the change was its own, the configuration or a download of gw's.
        if matches!(input, Input::Configuration | Input::Download) {
            prop_assert_eq!(version(&after, "nas"), version(&before, "nas"));
        }
        // The same lock list taken again from the same earlier one: the
        // same moments, the same version.
        prop_assert_eq!(after.clone().advanced(&before), after);
    }

    #[test]
    fn what_reads_as_a_lock_list_is_written_back_byte_for_byte(
        lock in any_lock(),
        at in any::<proptest::sample::Index>(),
        noise in "[ -~\n\t]{0,8}",
    ) {
        // A written lock list with a few characters put somewhere in it:
        // refused, or the same text again.
        let mut text = lock.text();
        let place = text.floor_char_boundary(at.index(text.len() + 1));
        text.insert_str(place, &noise);
        if let Ok(read) = lock::read(&text) {
            prop_assert_eq!(read.text(), text);
        }
    }
}
