// SPDX-License-Identifier: Apache-2.0

//! The anchor and the cross-certificate that hold each organisation's
//! authority a project names to the project's domain
//! (D-20261224-1413-11; [`atomos_pki::organisation::Constrained`]): made
//! once by the first build that needs them and kept beside the project's
//! other keys, in [`DIRECTORY`], a file for each authority and domain --
//! as the internal CA's root's certificate is kept there -- so that every
//! later build of every machine binds the same two certificates and its
//! image is the same, byte for byte. The anchor's key is dropped once it
//! has signed: what is kept is public, and nothing can sign under the
//! anchor again. Another domain, or another authority, is another file.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_config::project::authorities::Authority;
use atomos_config::project::authorities::now;
use atomos_config::schema::Config;
use atomos_pki::domain::ProjectDomain;
use atomos_pki::organisation::{self, Constrained};

/// The directory, beside the project's keys, the pairs are kept in.
pub(crate) const DIRECTORY: &str = "authorities";

/// The file `authority`'s pair for its domain is kept in, under
/// [`DIRECTORY`]: its fingerprint and the domain.
fn file(keys: &Path, authority: &Authority) -> PathBuf {
    keys.join(DIRECTORY).join(format!(
        "{}.{}.pem",
        authority.file_stem(),
        authority.domain
    ))
}

/// The organisation's authority and the domain of `authority`, read again
/// as the configuration read them.
fn read(authority: &Authority) -> Result<(organisation::Authority, ProjectDomain), Error> {
    let at = now();
    let read = organisation::Authority::read(&authority.certificate, at)
        .with_context(|| format!("reading the authority {}", authority.name))?;
    let domain = ProjectDomain::read(&authority.domain)
        .with_context(|| format!("reading the project's domain {}", authority.domain))?;
    Ok((read, domain))
}

/// Each authority of `config` bound to the pair kept for it, from the
/// first of `keys` that holds its file -- the places the binding looks
/// the project's CA root up in ([`crate::reading::trusting`]) -- so that
/// every command that derives claims binds what a build binds, and refuses
/// what a build refuses ([`crate::claiming::bound`]). Nothing is made:
/// the authorities none is kept for yet, by name, which the next build
/// makes ([`made`]).
///
/// # Errors
///
/// A kept file that is not the pair of its authority and domain -- which
/// is taken away by hand, and made anew by the next build -- or one that
/// cannot be read; an authority or domain that does not read again.
pub(crate) fn bound(config: &mut Config, keys: &[&Path]) -> Result<Vec<String>, Error> {
    let mut unmade = Vec::new();
    for authority in &mut config.authorities {
        let (read, domain) = read(authority)?;
        let Some(path) = keys
            .iter()
            .map(|keys| file(keys, authority))
            .find(|path| path.exists())
        else {
            unmade.push(authority.name.clone());
            continue;
        };
        held(authority, &path, (&read, &domain))?;
    }
    Ok(unmade)
}

/// Each authority of `config` [`bound`] found no pair kept for, its pair
/// made and kept in `keys` -- the first build's file stays where two make
/// one at once, and both bind it -- and bound. The files made, for the
/// build's summary.
///
/// # Errors
///
/// What [`organisation::Authority::constrained`] refuses, and a pair that
/// cannot be written or read back.
pub(crate) fn made(config: &mut Config, keys: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut made = Vec::new();
    for authority in config
        .authorities
        .iter_mut()
        .filter(|authority| authority.constrained.is_none())
    {
        let path = file(keys, authority);
        let (read, domain) = read(authority)?;
        let holding = format!("holding {} to {domain}", authority.name);
        let pair = read.constrained(&domain, now()).context(holding)?;
        made.extend(made_first(&keys.join(DIRECTORY), &path, &pair)?.then(|| path.clone()));
        held(authority, &path, (&read, &domain))?;
    }
    Ok(made)
}

/// `authority` bound to the pair kept at `path`, once it is held to be the
/// pair of `read` and `domain`.
///
/// # Errors
///
/// A file that cannot be read, or is not that pair: refused naming it and
/// how it is made anew.
fn held(
    authority: &mut Authority,
    path: &Path,
    (read, domain): (&organisation::Authority, &ProjectDomain),
) -> Result<(), Error> {
    let reading = format!("reading {}", path.display());
    let text = std::fs::read_to_string(path).context(reading)?;
    Constrained::read(&text, read, domain, now()).map_err(|why| {
        anyhow!(
            "{} is not the pair that holds {} to {domain}: {why}; take it away, and the next \
             build makes it anew",
            path.display(),
            authority.name
        )
    })?;
    authority.constrained = Some(text);
    Ok(())
}

/// Each authority of `config` no pair is kept for a pair made for the run
/// and dropped with it: a build of the recipes alone, which ships nothing
/// ([`crate::recipes::NothingShipped`]), binds the pairs kept ([`bound`])
/// and makes none to keep.
///
/// # Errors
///
/// What [`organisation::Authority::constrained`] refuses.
pub(crate) fn for_the_run(
    config: &mut Config,
    _: crate::recipes::NothingShipped,
) -> Result<(), Error> {
    for authority in config
        .authorities
        .iter_mut()
        .filter(|authority| authority.constrained.is_none())
    {
        let (read, domain) = read(authority)?;
        let pair = read.constrained(&domain, now())?;
        authority.constrained = Some(pair.pem()?);
    }
    Ok(())
}

/// `pair` written at `path`, in `directory`, unless a file is there by
/// then: written beside it first, under a name of this process's own, and
/// linked in, which fails where another build's is there; the name beside
/// taken away either way. Whether this one's stands.
fn made_first(directory: &Path, path: &Path, pair: &Constrained) -> Result<bool, Error> {
    let making = format!("making {}", directory.display());
    std::fs::create_dir_all(directory).context(making)?;
    let beside = path.with_extension(format!("pem.{}", std::process::id()));
    let writing = format!("writing {}", beside.display());
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&beside);
    let mut file = opened.context(writing)?;
    let linked = linked(&mut file, pair, &beside, path);
    let taking = format!("taking {} away", beside.display());
    std::fs::remove_file(&beside).context(taking)?;
    linked
}

/// `pair` written to `file`, at `beside`, and linked in at `path`: whether
/// it stands there, or another's file was there first.
fn linked(
    file: &mut std::fs::File,
    pair: &Constrained,
    beside: &Path,
    path: &Path,
) -> Result<bool, Error> {
    let pem = pair.pem()?;
    let writing = format!("writing {}", beside.display());
    file.write_all(pem.as_bytes())
        .and_then(|()| file.sync_all())
        .context(writing)?;
    let keeping = format!("keeping {}", path.display());
    match std::fs::hard_link(beside, path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error).context(keeping),
    }
}

/// What a build's summary says of the anchors it made: a row each, naming
/// the file -- nothing appears unsaid -- in the section of what the build
/// made, begun here where `begun` says no key the project derives began it
/// ([`crate::derived::told`]). Nothing where it made none.
pub(crate) fn told(held: &[PathBuf], begun: bool, summary: &mut atomos_output::Summary) {
    if held.is_empty() {
        return;
    }
    if !begun {
        summary.section("Made by this build");
    }
    for file in held {
        summary.row([
            "authority anchor".to_owned(),
            format!(
                "an anchor holding an organisation's authority to the project's domain and its \
                 cross-certificate, made now and kept in {}",
                file.display()
            ),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_config::schema::Config;
    use atomos_cryptography::certificate::Issuer;
    use atomos_cryptography::key::{Kind, PrivateKey};
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_pki::profile::{self, DAY, Profile};

    use super::{DIRECTORY, bound, file, for_the_run, linked, made, made_first, now, told};

    /// What a build does of `config`'s authorities: the pairs kept in
    /// `keys` bound, as every command binds them, and those missing made
    /// and kept there. The files made.
    fn kept(config: &mut Config, keys: &Path) -> Result<Vec<PathBuf>, anyhow::Error> {
        bound(config, &[keys])?;
        made(config, keys)
    }

    /// The machine `gw` of a project under `office.example.com` that names
    /// one organisation's authority, freshly made.
    fn trusting() -> Config {
        let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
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
        atomos_testkit::mode::copied(&theirs, &ours).expect("copied");
        let refused =
            atomos_error::said(kept(&mut one, keys.path()).expect_err("refused").as_ref());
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

    /// Verifies: a pair is linked in where no file is, stands aside where
    /// another build's is there first, and is refused where the place it is
    /// linked at is gone, or where its name beside is taken. Technique:
    /// state-based, each state of the place it is linked at. Oracle: the
    /// files left.
    #[test]
    fn a_pair_is_linked_in_once_and_another_s_first_file_stands() {
        let keys = tempfile::tempdir().expect("a directory");
        let mut config = trusting();
        let (read, domain) = super::read(&config.authorities[0]).expect("read");
        let pair = read.constrained(&domain, now()).expect("a pair");
        let directory = keys.path().join(DIRECTORY);
        let path = file(keys.path(), &config.authorities[0]);
        assert!(made_first(&directory, &path, &pair).expect("made"));
        assert!(!made_first(&directory, &path, &pair).expect("stood aside"));
        let beside = directory.join("beside.pem");
        let mut opened = std::fs::File::create(&beside).expect("made");
        let gone = keys.path().join("gone").join("pair.pem");
        let refused = linked(&mut opened, &pair, &beside, &gone).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(&format!("keeping {}", gone.display())),
            "{said}"
        );
        // The name beside taken already: refused, the pair left alone.
        let taken = path.with_extension(format!("pem.{}", std::process::id()));
        std::fs::write(&taken, "another's").expect("written");
        let refused = made_first(&directory, &path, &pair).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(&format!("writing {}", taken.display())),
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

    /// Verifies: the binding every command makes binds the pair kept in
    /// the first place that holds it, and makes none where none is kept:
    /// it names the authority instead, and leaves nothing on the disk.
    /// Technique: state-based, a pair missing then kept in the second
    /// place. Oracle: the authorities named, the pair bound byte for byte,
    /// and the directory never made.
    #[test]
    fn the_binding_binds_a_kept_pair_and_names_a_missing_one_making_nothing() {
        let (first, second) = (
            tempfile::tempdir().expect("a directory"),
            tempfile::tempdir().expect("a directory"),
        );
        let places = [first.path(), second.path()];
        let mut config = trusting();
        assert_eq!(
            bound(&mut config, &places).expect("bound"),
            ["Example Office Root"]
        );
        assert_eq!(config.authorities[0].constrained, None);
        assert!(!first.path().join(DIRECTORY).exists());
        assert!(!second.path().join(DIRECTORY).exists());
        // A build makes it, in the second place; read again, unbound.
        let made = made(&mut config, second.path()).expect("made");
        let text = std::fs::read_to_string(&made[0]).expect("kept");
        config.authorities[0].constrained = None;
        assert_eq!(
            bound(&mut config, &places).expect("bound"),
            Vec::<String>::new()
        );
        assert_eq!(
            config.authorities[0].constrained.as_deref(),
            Some(text.as_str())
        );
        assert!(!first.path().join(DIRECTORY).exists());
    }

    /// Verifies: a build of the recipes alone binds a pair made for the run
    /// where none is bound, and keeps nothing. Technique: state-based.
    /// Oracle: the pair's two certificates, and the directory left empty.
    #[test]
    fn a_build_of_the_recipes_binds_a_pair_for_the_run_alone() {
        let mut config = trusting();
        for_the_run(&mut config, crate::recipes::NothingShipped::for_a_test()).expect("bound");
        let pair = config.authorities[0].constrained.clone().expect("bound");
        assert_eq!(pair.matches("-----BEGIN CERTIFICATE-----").count(), 2);
        // A pair bound already, as one kept is: left as it is.
        for_the_run(&mut config, crate::recipes::NothingShipped::for_a_test()).expect("bound");
        assert_eq!(config.authorities[0].constrained, Some(pair));
    }
}
