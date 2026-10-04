// SPDX-License-Identifier: Apache-2.0

//! The other half of what a build delivers, on the operator's disk.
//!
//! A build produces an image **and** the cryptographic material its operator
//! has to keep ([§13](../../../CONTRIBUTING.md)). The engine makes that
//! material and never touches a file; this is the part with a filesystem in it:
//! what was already there is read and handed in, what came back is written out.
//!
//! ## One directory, beside the configuration
//!
//! `office-gateway.atomos.yaml` keeps its material in
//! `office-gateway.atomos.keys/`, the way it keeps its secrets in
//! `office-gateway.atomos.vault`. The material belongs to the machine the
//! configuration describes, so it lives beside the configuration rather than
//! beside whichever image happened to be written last — otherwise a build with
//! `--output` somewhere else would silently start a new identity.
//!
//! ## Nothing here is ever overwritten
//!
//! A private key that gets replaced is a machine nobody can log into any more,
//! and the operator is the only one with a copy. So a file that exists is read
//! and used again, and a file that is not a key stops the build instead of
//! being replaced ([`atomos_engine::material::Error::NotAKey`]).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_engine::material::{Given, Material, Want};
use zeroize::Zeroizing;

/// Where a configuration's material is kept when nobody says otherwise.
#[must_use]
pub(crate) fn beside(configuration: &Path) -> PathBuf {
    let mut path = configuration.to_path_buf();
    // office-gateway.atomos.yaml -> office-gateway.atomos.keys
    path.set_extension("keys");
    path
}

/// The private halves already in the directory, for the names this build wants.
///
/// A name with no file is simply absent — that is a first build, or a machine
/// that has just been given a new account — and the engine makes a fresh pair
/// for it. Nothing else in the directory is read: a file this build does not
/// want is the operator's business.
///
/// # Errors
///
/// If a file is there and cannot be read. Not being there is not an error.
pub(crate) fn given(directory: &Path, wanted: &[Want]) -> Result<Given> {
    let mut found = Given::new();
    for want in wanted {
        let path = directory.join(&want.name);
        match std::fs::read_to_string(&path) {
            Ok(contents) => {
                found.insert(want.name.clone(), Zeroizing::new(contents));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading the key at {}", path.display()));
            }
        }
    }
    Ok(found)
}

/// Write everything the build produced that is not already there.
///
/// Answers the paths written, in order, so that the one moment the operator has
/// a private key in their hands is a moment the build tells them about (§6a).
///
/// # Errors
///
/// If the directory or a file cannot be made. A file that is already there is
/// left exactly as it is — it is the key that was read and used again.
pub(crate) fn keep(directory: &Path, material: &Material) -> Result<Vec<PathBuf>> {
    if material.is_empty() {
        return Ok(Vec::new());
    }
    make(directory)?;

    let mut written = Vec::new();
    for (name, pair) in material.pairs() {
        // The private half at 0600, and the public one beside it: a public key
        // is what gets pasted into somebody else's `authorized_keys`, and
        // having to open a private key file to read it out is how private keys
        // end up in places.
        for (path, contents, mode) in [
            (directory.join(name), pair.private(), 0o600),
            (
                directory.join(format!("{name}.pub")),
                &*format!("{}\n", pair.public()),
                0o644,
            ),
        ] {
            if write(&path, contents.as_bytes(), mode)? {
                written.push(path);
            }
        }
    }
    Ok(written)
}

/// Make sure the material can be kept, before anything is built.
///
/// A key this build generates exists only in memory until it is written, and it
/// is written once the image is built, before the image is put in place: a
/// directory that turned out not to be writable then would cost the whole
/// build. So the directory is made and written to first — and a build that
/// cannot keep its material stops before it does anything else (§13: both
/// paths).
///
/// # Errors
///
/// If the directory cannot be made or written to.
pub(crate) fn ready(directory: &Path, wanted: &[Want]) -> Result<()> {
    if wanted.is_empty() {
        return Ok(());
    }
    make(directory)?;
    let probe = directory.join(format!(".atomos-probe-{}", std::process::id()));
    std::fs::write(&probe, b"")
        .with_context(|| format!("{} cannot be written to", directory.display()))?;
    std::fs::remove_file(&probe).with_context(|| format!("removing {}", probe.display()))
}

/// The directory, at 0700, made if it is not there.
fn make(directory: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    if directory.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .with_context(|| format!("making {}", directory.display()))
}

/// One file, at the mode it must have, and only if it is not there.
///
/// `create_new` rather than a check and a write: two builds at once would
/// otherwise both see nothing and the second would overwrite the first's key.
/// Answers whether it was written.
fn write(path: &Path, contents: &[u8], mode: u32) -> Result<bool> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("writing {}", path.display()));
        }
    };
    // On the disk, not only handed to it: the image that trusts this key is
    // put in place right after, and a crash between the two must not leave
    // the image and lose the key.
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    //! The directory, and the one thing that must never happen to it.

    use super::{beside, given, keep, ready};
    use atomos_engine::material::{Material, Want};

    /// A directory of its own per test, gone again afterwards.
    struct Directory(std::path::PathBuf);

    impl Directory {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "atomos-keys-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn wanted() -> Vec<Want> {
        vec![Want {
            name: "ssh-nick".to_owned(),
            comment: "nick@gw".to_owned(),
        }]
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .expect("it is there")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn a_directory_that_cannot_keep_a_key_stops_the_build_before_it_starts() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = Directory::new("unwritable");
        std::fs::create_dir_all(&directory.0).expect("made");
        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let refused = ready(&directory.0, &wanted());
        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700))
            .expect("writable again, so it can be removed");
        let said = format!("{:#}", refused.expect_err("refused"));
        assert!(said.contains("cannot be written to"), "{said}");
    }

    #[test]
    fn a_directory_is_made_ready_only_for_material_and_left_as_it_was() {
        let none = Directory::new("not-needed");
        ready(&none.0, &[]).expect("nothing wanted");
        assert!(!none.0.exists(), "no material, no directory");

        let some = Directory::new("needed");
        ready(&some.0, &wanted()).expect("ready");
        assert_eq!(mode(&some.0), 0o700);
        assert_eq!(
            std::fs::read_dir(&some.0).expect("readable").count(),
            0,
            "and nothing left in it by the check"
        );
    }

    #[test]
    fn the_material_of_a_configuration_sits_beside_it() {
        // The same reasoning as the vault: it belongs to the machine the
        // configuration describes, not to wherever the last image was written.
        assert_eq!(
            beside(std::path::Path::new("/srv/office-gateway.atomos.yaml")),
            std::path::Path::new("/srv/office-gateway.atomos.keys")
        );
    }

    #[test]
    fn a_first_build_finds_nothing_and_says_so_without_complaining() {
        let directory = Directory::new("first");
        assert!(
            given(&directory.0, &wanted())
                .expect("an absent directory is not an error")
                .is_empty()
        );
    }

    #[test]
    fn what_was_written_is_what_comes_back() {
        let directory = Directory::new("roundtrip");
        let material = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        let written = keep(&directory.0, &material).expect("it is written");
        assert_eq!(written.len(), 2, "the private half and the public one");

        let read_back = given(&directory.0, &wanted()).expect("it is read");
        let (name, pair) = material.pairs().next().expect("one pair");
        assert_eq!(read_back[name].as_str(), pair.private());
    }

    #[test]
    fn a_private_key_is_readable_by_its_owner_and_nobody_else() {
        let directory = Directory::new("modes");
        let material = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        keep(&directory.0, &material).expect("it is written");

        assert_eq!(mode(&directory.0), 0o700, "and so is the directory");
        assert_eq!(mode(&directory.0.join("ssh-nick")), 0o600);
        assert_eq!(
            mode(&directory.0.join("ssh-nick.pub")),
            0o644,
            "the public half is public: it gets pasted into other machines"
        );
    }

    #[test]
    fn a_key_that_is_already_there_is_left_exactly_as_it_is() {
        // The property everything else here exists for. The operator has the
        // only copy; a build that replaced it would end the machine's life as
        // something anybody can log into.
        let directory = Directory::new("never-overwritten");
        let first = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        keep(&directory.0, &first).expect("it is written");
        let on_disk = std::fs::read(directory.0.join("ssh-nick")).expect("it is there");

        // A second build that made a new key anyway -- which is what would
        // happen if somebody moved the directory and put it back.
        let second = Material::produced(&wanted(), &super::Given::new()).expect("another key");
        let written = keep(&directory.0, &second).expect("it is not written");

        assert!(written.is_empty(), "nothing was written: {written:?}");
        assert_eq!(
            std::fs::read(directory.0.join("ssh-nick")).expect("still there"),
            on_disk
        );
    }

    #[test]
    fn a_configuration_that_needs_no_material_leaves_no_directory() {
        // Most machines. An empty directory beside every configuration would be
        // a thing to explain, and there is nothing to keep in it.
        let directory = Directory::new("none");
        let nothing = Material::produced(&[], &super::Given::new()).expect("nothing to make");
        assert_eq!(
            keep(&directory.0, &nothing).expect("nothing to write"),
            Vec::<std::path::PathBuf>::new()
        );
        assert!(!directory.0.exists());
    }
}
