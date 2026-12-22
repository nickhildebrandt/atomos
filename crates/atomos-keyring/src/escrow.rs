// SPDX-License-Identifier: Apache-2.0

//! The journal's verification key escrowed to the project's administrators
//! (Q-439, decision 0083): `atomos-keyring escrow <recipients> <journal>
//! <sealing>`, the other end of the pipe `journalctl --setup-keys` prints
//! the key into, at the machine's first start ([`atomos_vault::sealing`]).
//!
//! It reads the one line from its standard input, and first moves the
//! sealing key `journalctl` wrote into the machine's journal directory
//! `<journal>` -- a dataset every snapshot and backup takes -- into
//! `<sealing>`, the dataset of its own that nothing snapshots or backs up,
//! root's alone and made `0600`, leaving a link where journald reads it: a
//! sealing key a snapshot kept would let a root intruder seal again, from
//! its epoch on, whatever was written since. Then it encrypts the line to
//! every key the file `<recipients>` lists -- every administrator the
//! project admits, and its recovery key -- and writes the escrow beside the
//! journal, last: whole or not at all, to a file beside it first, onto the
//! disk, then in its place. Its SHA-256 is what the caller says on the
//! machine's console, from where it is recorded off the machine. The key
//! itself is never written anywhere, and its buffers are wiped when they
//! go.
//!
//! A key that could not be escrowed is one nobody could ever verify with,
//! and whatever failed, the caller takes away all this run made
//! ([`withdraw`]): the sealing key, its link and the escrow -- so that the
//! journal is not sealed with it, and the next start makes a new pair.

use std::io::{Read, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_vault::sealing::{self, ESCROW, SEALING_KEY, VerificationKey};
use zeroize::Zeroizing;

/// The most the verification key's line may be: far past the 44 bytes
/// `journalctl` prints.
const LONGEST: u64 = 256;

/// What the sealing key is made: root's alone.
const ROOT_ALONE: u32 = 0o600;

/// What the directory the sealing key is kept in is made: root's alone to
/// enter, as the claim `storage:owned` holds its dataset's root to.
const DIRECTORY_MODE: u32 = 0o700;

/// What the escrow is made: its ciphertext is nobody's to read but an
/// administrator's, and the group that reads the journal may read it.
const ESCROW_MODE: u32 = 0o640;

/// The ending of a file written beside the one it takes the place of.
const BESIDE: &str = "new";

/// The escrow written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escrowed {
    /// Where.
    pub path: PathBuf,
    /// Its SHA-256 ([`sealing::digest`]).
    pub digest: String,
    /// How many keys it is encrypted to.
    pub recipients: usize,
    /// How long one epoch of the sealing key lasts.
    pub interval: Duration,
    /// Where the sealing key is kept.
    pub sealing_key: PathBuf,
    /// Where journald finds it while the journal is sealed: the link the
    /// journal's directory holds points here.
    pub presented: PathBuf,
}

/// Why the key was not escrowed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Standard input could not be read.
    #[error("the verification key could not be read from standard input")]
    Input(#[source] std::io::Error),
    /// What was read is no verification key: `journalctl` made none. Only
    /// what about it is kept, never the text itself.
    #[error("this is not a verification key as journalctl --setup-keys prints one: {0}")]
    Malformed(&'static str),
    /// The sealing key could not be moved where nothing snapshots it.
    #[error(
        "the sealing key at {} could not be moved into {}, where nothing snapshots or backs it up",
        from.display(),
        to.display()
    )]
    Moved {
        /// Where `journalctl` wrote it.
        from: PathBuf,
        /// Where it is kept.
        to: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The recipients' file could not be read.
    #[error("the keys to escrow to, at {}, cannot be read", path.display())]
    Unlisted {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// Nor read as a list of keys.
    #[error("the keys to escrow to, at {}, are not a list of keys", path.display())]
    Recipients {
        /// The file.
        path: PathBuf,
        /// What about it.
        #[source]
        source: atomos_vault::administrator::Error,
    },
    /// The escrow could not be made: no key to make it for, or no
    /// randomness.
    #[error("the escrow could not be made")]
    Vault(#[from] atomos_vault::Error),
    /// Nor written.
    #[error("the escrow at {} could not be written", path.display())]
    Written {
        /// The escrow's file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// Escrows the verification key read from `input` to the keys `recipients`
/// lists, into the journal's directory `journal`, where `journalctl` wrote
/// the sealing key -- which is moved into `sealing` first, root's alone,
/// and linked from where it was to its name in `presented`, where it is
/// there for journald only while the journal is sealed.
///
/// # Errors
///
/// [`Error`], saying which step failed; whichever it is, [`withdraw`]
/// takes away what was made.
pub fn escrow(
    input: &mut impl Read,
    recipients: &Path,
    journal: &Path,
    sealing: &Path,
    presented: &Path,
) -> Result<Escrowed, Error> {
    let mut read = Zeroizing::new(Vec::new());
    input
        .take(LONGEST)
        .read_to_end(&mut read)
        .map_err(Error::Input)?;
    let key = std::str::from_utf8(&read)
        .map_err(|_| Error::Malformed("it is not text"))
        .and_then(|text| {
            VerificationKey::read(text).map_err(|malformed| Error::Malformed(malformed.why))
        })?;

    let (from, to) = (journal.join(SEALING_KEY), sealing.join(SEALING_KEY));
    moved(journal, sealing, presented).map_err(|source| Error::Moved {
        from: from.clone(),
        to: to.clone(),
        source,
    })?;

    let listed = std::fs::read_to_string(recipients).map_err(|source| Error::Unlisted {
        path: recipients.to_owned(),
        source,
    })?;
    let keys = sealing::recipients(&listed).map_err(|source| Error::Recipients {
        path: recipients.to_owned(),
        source,
    })?;
    let escrow = sealing::escrowed(&keys, &key)?;

    let path = journal.join(ESCROW);
    written_whole(journal, &path, escrow.as_bytes(), ESCROW_MODE).map_err(|source| {
        Error::Written {
            path: path.clone(),
            source,
        }
    })?;
    Ok(Escrowed {
        path,
        digest: sealing::digest(&escrow),
        recipients: keys.len(),
        interval: key.interval(),
        sealing_key: to,
        presented: presented.join(SEALING_KEY),
    })
}

/// The sealing key in `journal` moved into `sealing`: the directory made
/// root's alone first -- ZFS makes a dataset's root `0755` -- then the key
/// written there whole, root's alone, onto the disk, and a link to its name
/// in `presented` put in its place, which takes the file in `journal` away
/// in one step.
fn moved(journal: &Path, sealing: &Path, presented: &Path) -> std::io::Result<()> {
    let (from, to) = (journal.join(SEALING_KEY), sealing.join(SEALING_KEY));
    std::fs::set_permissions(sealing, std::fs::Permissions::from_mode(DIRECTORY_MODE))?;
    let bytes = Zeroizing::new(std::fs::read(&from)?);
    written_whole(sealing, &to, &bytes, ROOT_ALONE)?;
    let link = from.with_extension(BESIDE);
    std::os::unix::fs::symlink(presented.join(SEALING_KEY), &link)?;
    std::fs::rename(&link, &from)?;
    std::fs::File::open(journal)?.sync_all()
}

/// `bytes` at `path`, in `directory`, made `mode`, whole or not at all: a
/// file beside it first, onto the disk, then in its place, and the
/// directory onto the disk.
fn written_whole(directory: &Path, path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let beside = path.with_extension(BESIDE);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&beside)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&beside, path)?;
    std::fs::File::open(directory)?.sync_all()
}

/// Takes away all an escrow that failed made, in the journal's directory
/// `journal` and the sealing key's `sealing`: the sealing key and its link,
/// the escrow, and any file written beside one. journald then seals nothing
/// with a key nobody holds, and the next start makes a new pair. What is
/// not there is gone already.
///
/// # Errors
///
/// What the system said of the first that could not be taken away; the
/// rest are still tried.
pub fn withdraw(journal: &Path, sealing: &Path) -> std::io::Result<()> {
    let escrow = journal.join(ESCROW);
    let made = [
        journal.join(SEALING_KEY),
        journal.join(SEALING_KEY).with_extension(BESIDE),
        sealing.join(SEALING_KEY),
        sealing.join(SEALING_KEY).with_extension(BESIDE),
        escrow.with_extension(BESIDE),
        escrow,
    ];
    let mut first = Ok(());
    for path in &made {
        let removed = match std::fs::remove_file(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        };
        if first.is_ok() {
            first = removed;
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::sealing::{self, ESCROW, SEALING_KEY};

    use super::{Error, escrow, withdraw};

    /// A key as Debian 13's journalctl prints it.
    const PRINTED: &str = "3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900\n";

    /// What `journalctl` wrote as the sealing key.
    const WRITTEN: &[u8] = b"KSHHRHLP";

    /// A machine as the unit finds it: a journal's directory with a
    /// sealing key in it, as `journalctl` left it, the sealing key's empty
    /// directory, and a file of `keys` to escrow to.
    struct Machine {
        temporary: tempfile::TempDir,
    }

    impl Machine {
        fn new(keys: &[&PrivateKey]) -> Self {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-escrow-")
                .tempdir()
                .expect("a directory of the test's own");
            let machine = Self { temporary };
            std::fs::create_dir(machine.journal()).expect("the journal's");
            std::fs::create_dir(machine.sealing()).expect("the sealing key's");
            let key = machine.journal().join(SEALING_KEY);
            std::fs::write(&key, WRITTEN).expect("a sealing key");
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640))
                .expect("its mode");
            let public: Vec<_> = keys
                .iter()
                .map(|key| key.public().expect("public"))
                .collect();
            std::fs::write(machine.recipients(), sealing::recipients_written(&public))
                .expect("the recipients");
            machine
        }

        fn journal(&self) -> PathBuf {
            self.temporary.path().join("journal")
        }

        fn sealing(&self) -> PathBuf {
            self.temporary.path().join("sealing")
        }

        fn recipients(&self) -> PathBuf {
            self.temporary.path().join("recipients")
        }

        fn presented(&self) -> PathBuf {
            self.temporary.path().join("presented")
        }

        fn escrowed(&self, input: &[u8]) -> Result<super::Escrowed, Error> {
            escrow(
                &mut &input[..],
                &self.recipients(),
                &self.journal(),
                &self.sealing(),
                &self.presented(),
            )
        }

        /// Every file left in either directory.
        fn left(&self) -> Vec<String> {
            let mut left: Vec<String> = [self.journal(), self.sealing()]
                .iter()
                .flat_map(|directory| std::fs::read_dir(directory).expect("there"))
                .map(|entry| {
                    let path = entry.expect("an entry").path();
                    path.strip_prefix(self.temporary.path())
                        .expect("inside")
                        .display()
                        .to_string()
                })
                .collect();
            left.sort();
            left
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o7777
    }

    #[test]
    fn the_key_is_escrowed_to_every_recipient_and_the_sealing_key_kept_apart_root_s_alone() {
        let administrator = PrivateKey::generate().expect("a key");
        let recovery = PrivateKey::generate().expect("a key");
        let machine = Machine::new(&[&administrator, &recovery]);
        let escrowed = machine.escrowed(PRINTED.as_bytes()).expect("escrowed");
        assert_eq!(escrowed.path, machine.journal().join(ESCROW));
        assert_eq!(escrowed.recipients, 2);
        assert_eq!(escrowed.interval, Duration::from_mins(15));
        let written = std::fs::read_to_string(&escrowed.path).expect("written");
        assert_eq!(escrowed.digest, sealing::digest(&written));
        assert!(
            !written.contains("3c5e16"),
            "the key in the clear:\n{written}"
        );
        for holder in [&administrator, &recovery] {
            assert_eq!(
                sealing::opened(&written, &escrowed.digest, holder)
                    .expect("opened")
                    .written()
                    .expose_secret(),
                PRINTED.trim_end()
            );
        }
        // The sealing key where nothing snapshots it, root's alone; a link
        // to it where journald reads it, and no copy in the journal's.
        let kept = machine.sealing().join(SEALING_KEY);
        assert_eq!(escrowed.sealing_key, kept);
        assert_eq!(std::fs::read(&kept).expect("kept"), WRITTEN);
        assert_eq!(mode(&kept), 0o600);
        assert_eq!(
            mode(&machine.sealing()),
            0o700,
            "the directory root's alone"
        );
        // The link where journald reads it leads through the directory
        // that holds the key only while the journal is sealed -- which
        // nothing here makes, so journald would begin a file unsealed.
        let link = machine.journal().join(SEALING_KEY);
        assert!(link.symlink_metadata().expect("there").is_symlink());
        let presented = machine.presented().join(SEALING_KEY);
        assert_eq!(std::fs::read_link(&link).expect("a link"), presented);
        assert_eq!(escrowed.presented, presented);
        assert!(
            std::fs::metadata(&link).is_err(),
            "the link leads nowhere yet"
        );
        assert_eq!(mode(&escrowed.path), 0o640);
        assert_eq!(
            machine.left(),
            [
                "journal/fss",
                "journal/verification-key.vault",
                "sealing/fss"
            ],
            "nothing beside them"
        );
    }

    #[test]
    fn what_is_no_key_is_refused_before_anything_is_moved() {
        let administrator = PrivateKey::generate().expect("a key");
        let machine = Machine::new(&[&administrator]);
        for input in [&b""[..], b"not a key\n", &[0xff, 0xfe][..]] {
            let refused = machine.escrowed(input).expect_err("no key, no escrow");
            assert!(matches!(refused, Error::Malformed(_)), "{refused:?}");
        }
        // A line far longer than a key is read no further than its start.
        let long = format!("{}{}", PRINTED.trim_end(), "0".repeat(4096));
        assert!(matches!(
            machine.escrowed(long.as_bytes()),
            Err(Error::Malformed(_))
        ));
        assert_eq!(machine.left(), ["journal/fss"]);
    }

    #[test]
    fn standard_input_that_cannot_be_read_is_said_as_such() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the pipe broke"))
            }
        }
        let machine = Machine::new(&[]);
        let refused = escrow(
            &mut Broken,
            &machine.recipients(),
            &machine.journal(),
            &machine.sealing(),
            &machine.presented(),
        )
        .expect_err("nothing read");
        assert!(matches!(refused, Error::Input(_)), "{refused:?}");
    }

    #[test]
    fn every_later_failure_names_its_step() {
        let administrator = PrivateKey::generate().expect("a key");
        // No sealing key to move, and nowhere to move it to.
        let machine = Machine::new(&[&administrator]);
        std::fs::remove_file(machine.journal().join(SEALING_KEY)).expect("removed");
        let refused = machine.escrowed(PRINTED.as_bytes()).expect_err("no key");
        assert!(matches!(refused, Error::Moved { .. }), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(said.contains("nothing snapshots"), "{said}");
        let machine = Machine::new(&[&administrator]);
        std::fs::remove_dir(machine.sealing()).expect("removed");
        assert!(matches!(
            machine.escrowed(PRINTED.as_bytes()),
            Err(Error::Moved { .. })
        ));
        // A link that cannot be put in its place.
        let machine = Machine::new(&[&administrator]);
        std::fs::write(machine.journal().join("fss.new"), b"x").expect("in the way");
        assert!(matches!(
            machine.escrowed(PRINTED.as_bytes()),
            Err(Error::Moved { .. })
        ));

        // No list of keys, a list that is none, and a list of nobody.
        for (listed, kind) in [
            (None, "unlisted"),
            (Some("ssh-rsa AAAA\n"), "recipients"),
            (Some(""), "vault"),
        ] {
            let machine = Machine::new(&[&administrator]);
            match listed {
                Some(text) => std::fs::write(machine.recipients(), text).expect("written"),
                None => std::fs::remove_file(machine.recipients()).expect("removed"),
            }
            let refused = machine
                .escrowed(PRINTED.as_bytes())
                .expect_err("not escrowed");
            assert!(
                match kind {
                    "unlisted" => matches!(refused, Error::Unlisted { .. }),
                    "recipients" => matches!(refused, Error::Recipients { .. }),
                    _ => matches!(refused, Error::Vault(_)),
                },
                "{kind}: {refused:?}"
            );
        }

        // An escrow that cannot be written: a directory in its place.
        let machine = Machine::new(&[&administrator]);
        std::fs::create_dir(machine.journal().join(ESCROW)).expect("in the way");
        std::fs::write(machine.journal().join(ESCROW).join("x"), b"x").expect("not empty");
        let refused = machine
            .escrowed(PRINTED.as_bytes())
            .expect_err("not written");
        assert!(matches!(refused, Error::Written { .. }), "{refused:?}");
    }

    #[test]
    fn a_withdrawal_takes_away_all_a_run_made_and_what_is_gone_already_is_no_failure() {
        let administrator = PrivateKey::generate().expect("a key");
        let machine = Machine::new(&[&administrator]);
        machine.escrowed(PRINTED.as_bytes()).expect("escrowed");
        for beside in [
            machine.journal().join("fss.new"),
            machine.sealing().join("fss.new"),
            machine.journal().join("verification-key.new"),
        ] {
            std::fs::write(beside, b"x").expect("left by a run cut short");
        }
        withdraw(&machine.journal(), &machine.sealing()).expect("taken away");
        assert!(machine.left().is_empty(), "{:?}", machine.left());
        withdraw(&machine.journal(), &machine.sealing()).expect("gone already");
        // One that cannot be taken away says why, and the rest still go.
        std::fs::create_dir(machine.journal().join(SEALING_KEY)).expect("in the way");
        std::fs::write(machine.journal().join(SEALING_KEY).join("x"), b"x").expect("full");
        std::fs::write(machine.sealing().join(SEALING_KEY), WRITTEN).expect("a key");
        assert!(withdraw(&machine.journal(), &machine.sealing()).is_err());
        assert!(!machine.sealing().join(SEALING_KEY).exists());
    }
}
