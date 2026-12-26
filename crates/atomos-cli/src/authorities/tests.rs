// SPDX-License-Identifier: Apache-2.0

//! The tests of the organisation's authorities a build keeps ([`super`]),
//! held apart from the module so that the fence on private keys is lifted
//! for them alone (D-20261231-1857-2).

use atomos_config::schema::Config;
use atomos_cryptography::certificate::Issuer;
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_pki::profile::{self, DAY, Profile};

use super::{DIRECTORY, file, for_the_run, kept, made_first, now, told};

/// The machine `gw` of a project under `office.example.com` that names
/// one organisation's authority, freshly made.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn trusting() -> Config {
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let root = profile::issue(
        &Profile::WorldAuthority {
            name: "Example Office Root",
        },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        now() - DAY,
        now() + 365 * DAY,
    )
    .and_then(|root| Ok(root.pem()?))
    .expect("a root");
    let indented = root.trim_end().replace('\n', "\n    ");
    atomos_config::recommended::on(
        &format!("domain: office.example.com\nauthorities:\n  - |\n    {indented}\n"),
        "",
    )
    .expect("it assembles")
}

/// Verifies: the first build makes the pair and keeps it, a second
/// binds the same one and makes nothing, and what it binds is the pair
/// kept. Technique: state-based, two builds in turn. Oracle: the file
/// kept, byte for byte.
#[test]
fn the_first_build_makes_the_pair_and_every_later_one_binds_it() {
    let keys = tempfile::tempdir().expect("a directory");
    let mut first = trusting();
    let made = kept(&mut first, keys.path()).expect("made");
    let path = file(keys.path(), &first.authorities[0]);
    assert_eq!(made, std::slice::from_ref(&path));
    assert!(path.starts_with(keys.path().join(DIRECTORY)));
    let text = std::fs::read_to_string(&path).expect("kept");
    assert_eq!(
        first.authorities[0].constrained.as_deref(),
        Some(text.as_str())
    );
    // The same configuration read again, the pair not bound yet.
    first.authorities[0].constrained = None;
    assert_eq!(
        kept(&mut first, keys.path()).expect("bound"),
        Vec::<std::path::PathBuf>::new()
    );
    assert_eq!(
        first.authorities[0].constrained.as_deref(),
        Some(text.as_str())
    );
    // Nothing but the pair is left in the directory.
    let names: Vec<_> = std::fs::read_dir(keys.path().join(DIRECTORY))
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(names, [path.file_name().expect("a name").to_owned()]);
}

/// Verifies: a kept file that is not the authority's pair is refused,
/// naming the file and how it is made anew. Technique: error guessing
/// -- another authority's pair at its name. Oracle: the refusal.
#[test]
fn a_kept_file_of_another_pair_is_refused_naming_it() {
    let keys = tempfile::tempdir().expect("a directory");
    let mut one = trusting();
    let mut other = trusting();
    kept(&mut other, keys.path()).expect("made");
    let theirs = file(keys.path(), &other.authorities[0]);
    let ours = file(keys.path(), &one.authorities[0]);
    std::fs::copy(&theirs, &ours).expect("copied");
    let refused = atomos_error::said(kept(&mut one, keys.path()).expect_err("refused").as_ref());
    assert!(
        refused.starts_with(&format!(
            "{} is not the pair that holds Example Office Root to office.example.com",
            ours.display()
        )),
        "{refused}"
    );
    assert!(
        refused.contains("the next build makes it anew"),
        "{refused}"
    );
}

/// Verifies: what keeps a pair from being made or bound is refused,
/// saying which -- an authority or domain that no longer reads as the
/// configuration read it, a kept file that cannot be read, a directory
/// that cannot be made. Technique: error guessing. Oracle: the refusal.
#[test]
fn what_keeps_a_pair_from_being_made_or_bound_is_refused_saying_which() {
    let keys = tempfile::tempdir().expect("a directory");
    let said = |config: &mut Config, keys: &std::path::Path| {
        atomos_error::said(kept(config, keys).expect_err("refused").as_ref())
    };
    let mut unread = trusting();
    unread.authorities[0].certificate = "no certificate".to_owned();
    let refused = said(&mut unread, keys.path());
    assert!(
        refused.starts_with("reading the authority Example Office Root"),
        "{refused}"
    );
    let mut elsewhere = trusting();
    elsewhere.authorities[0].domain = "not a domain".to_owned();
    let refused = said(&mut elsewhere, keys.path());
    assert!(
        refused.starts_with("reading the project's domain not a domain"),
        "{refused}"
    );
    // A directory where the pair's file is.
    let mut config = trusting();
    let path = file(keys.path(), &config.authorities[0]);
    std::fs::create_dir_all(&path).expect("made");
    let refused = said(&mut config, keys.path());
    assert!(
        refused.starts_with(&format!("reading {}", path.display())),
        "{refused}"
    );
    // A file where the directory of the pairs is.
    let plain = tempfile::tempdir().expect("a directory");
    std::fs::write(plain.path().join(DIRECTORY), "a file").expect("written");
    let mut config = trusting();
    let refused = said(&mut config, plain.path());
    assert!(
        refused.starts_with(&format!(
            "making {}",
            plain.path().join(DIRECTORY).display()
        )),
        "{refused}"
    );
}

/// Verifies: a pair is kept where no file is, stands aside where
/// another build's is there first -- whose bytes stay -- and is refused
/// where the place it is kept at is gone. Technique: state-based, each
/// state of the place it is kept at. Oracle: the files left.
#[test]
fn a_pair_is_kept_once_and_another_s_first_file_stands() {
    let keys = tempfile::tempdir().expect("a directory");
    let mut config = trusting();
    let (read, domain) = super::read(&config.authorities[0]).expect("read");
    let pair = read.constrained(&domain, now()).expect("a pair");
    let directory = keys.path().join(DIRECTORY);
    let path = file(keys.path(), &config.authorities[0]);
    assert!(made_first(&directory, &path, &pair).expect("made"));
    let first = std::fs::read_to_string(&path).expect("kept");
    assert_eq!(first, pair.pem().expect("its text"));
    let other = read.constrained(&domain, now()).expect("another pair");
    assert!(!made_first(&directory, &path, &other).expect("stood aside"));
    assert_eq!(std::fs::read_to_string(&path).expect("kept"), first);
    assert_eq!(
        std::fs::read_dir(&directory).expect("listed").count(),
        1,
        "nothing is left beside the pair"
    );
    let gone = keys.path().join("gone").join("pair.pem");
    let refused = made_first(&directory, &gone, &pair).expect_err("refused");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with(&format!("keeping {}", gone.display())),
        "{said}"
    );
    assert_eq!(
        kept(&mut config, keys.path()).expect("bound"),
        Vec::<std::path::PathBuf>::new()
    );
}

/// Verifies: the build's summary says each pair it made, a row each
/// naming the file, in the section of what the build made -- begun here
/// where no key began it -- and nothing where it made none. Technique:
/// equivalence classes. Oracle: the summary's rows.
#[test]
fn each_pair_a_build_made_is_a_row_of_its_summary_and_none_is_nothing() {
    let mut summary = atomos_output::Summary::new("Build complete");
    told(&[], false, &mut summary);
    assert!(!format!("{summary:?}").contains("Made by this build"));
    let made = [std::path::PathBuf::from(
        "keys/authorities/a.office.example.com.pem",
    )];
    told(&made, true, &mut summary);
    let said = format!("{summary:?}");
    assert!(!said.contains("Made by this build"), "{said}");
    assert!(
        said.contains("kept in keys/authorities/a.office.example.com.pem"),
        "{said}"
    );
    told(&made, false, &mut summary);
    assert!(format!("{summary:?}").contains("Made by this build"));
}

/// Verifies: a build of the recipes alone binds a pair made for the run
/// and keeps nothing. Technique: state-based. Oracle: the pair's two
/// certificates, and the directory left empty.
#[test]
fn a_build_of_the_recipes_binds_a_pair_for_the_run_alone() {
    let mut config = trusting();
    for_the_run(&mut config, crate::recipes::NothingShipped::for_a_test()).expect("bound");
    let pair = config.authorities[0].constrained.as_deref().expect("bound");
    assert_eq!(pair.matches("-----BEGIN CERTIFICATE-----").count(), 2);
}
