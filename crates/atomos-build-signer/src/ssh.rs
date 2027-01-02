// SPDX-License-Identifier: Apache-2.0

//! A machine's SSH key pairs its configuration has a build make
//! (`keys: [generate]`, Q-250): made here, by the signer beside the build,
//! and kept here for the operator -- the build asks for a pair by its name
//! and its comment and is answered the public half alone
//! (`machine-key.pair-ssh`), so that no private half enters the build's
//! process (roadmap M15.155; the brief's item 1).
//!
//! Three rules decide a pair, as they decided it in the build before.
//!
//! **Fresh randomness, every time.** A key two builds agree on was derived
//! from something both builds had, and anything both builds had is in the
//! repository or the YAML -- which makes it not a secret.
//!
//! **Unless the operator already has it.** A second image of a machine is an
//! update, and an update that rotates the machine's identity is an update
//! that breaks every client that trusted it. So a pair kept is answered
//! again, unchanged, and only a pair not kept is made.
//!
//! **Where it is kept is its starter's.** The signer keeps a pair through
//! the [`Keeper`] it was started with: on an administrator's computer the
//! machine's keys directory, which `atomos build` names
//! (`atomos_cli::material`'s rules: a file of the operator's own, readable
//! by nobody else, never written over); for a test run, its memory, gone
//! with the run ([`InMemory`]).

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::collections::BTreeMap;

use atomos_cryptography::key::{self, PrivateKey};
use atomos_cryptography::policy::keys::{Algorithm, KeyKind};
use atomos_cryptography::random;
use atomos_cryptography::ssh::key_file;
use atomos_secret::SecretString;

/// A key pair: the public half, which the build is answered, and the private
/// half, which stays with the signer and its keeper.
pub struct Pair {
    /// The `authorized_keys` line, without a newline.
    public: String,
    /// The OpenSSH private key file, exactly as it is kept.
    private: SecretString,
}

impl std::fmt::Debug for Pair {
    /// Without the private half.
    ///
    /// Not politeness: a `Debug` that printed it would put a private key in a
    /// log the first time somebody added a `dbg!` to the signer.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Pair {
    /// The `authorized_keys` line.
    #[must_use]
    pub fn public(&self) -> &str {
        &self.public
    }

    /// The private key file's contents: for its keeper, and for a key the
    /// project derives into its vault (`atomos_cli::derived`).
    #[must_use]
    pub fn private(&self) -> &str {
        self.private.expose_secret()
    }
}

atomos_error::error! {
    /// Why a pair was not answered.
    #[derive(Debug)]
    pub enum Error {
        /// Something kept where the pair would be is not a private key.
        ///
        /// Never replaced and never worked around: it is the operator's file, it
        /// is where the key for this name would be, and a signer that quietly
        /// made a second one would leave them with a machine their key does not
        /// open.
        #[error(
            "{name:?} is where this build would keep a key and is not one: {why}. \
         Move it aside and build again to have a new pair made, or put the right \
         key back -- nothing here will overwrite it"
        )]
        NotAKey {
            /// The name, which is also the file.
            name: String,
            /// What the parser said.
            why: String,
        },
        /// The machine could not do something a pair cannot be made without.
        #[error("{what} failed: {errno}")]
        Unusable {
            /// What was being done.
            what: &'static str,
            /// What the system or the library said.
            errno: String,
        },
        /// A name no pair of an account's is kept as: `ssh-` and an account's
        /// name, one name of a directory's and no path.
        #[error(
            "{0:?} is not the name of an account's SSH key pair: `ssh-` and the account's name, of \
         letters, digits, `_`, `-` and `.`, not beginning with `.` or `-`"
        )]
        Name(String),
        /// Its keeper could not read or keep it, saying why.
        #[error("{why}")]
        Keeping {
            /// What the keeper said.
            why: String,
        },
        /// A key of a kind the register makes of another algorithm than an
        /// OpenSSH Ed25519 key.
        #[error("{kind} is not made as {asked}: the register makes its keys of another algorithm")]
        Unkinded {
            /// The kind.
            kind: KeyKind,
            /// What was asked for.
            asked: &'static str,
        },
    }
}

/// Where the signer keeps the private halves of the pairs it makes: what it
/// was started with.
pub trait Keeper: Send + std::fmt::Debug {
    /// The private half kept as `name`, where one is.
    ///
    /// # Errors
    ///
    /// [`Error::Keeping`], saying why what is kept as `name` cannot be
    /// read or trusted.
    fn kept(&self, name: &str) -> Result<Option<SecretString>, Error>;

    /// `pair` kept as `name`, never over one that is there.
    ///
    /// # Errors
    ///
    /// [`Error::Keeping`], saying why it could not be kept, or that one
    /// appeared there since [`Keeper::kept`] found none.
    fn keep(&self, name: &str, pair: &Pair) -> Result<(), Error>;
}

/// A keeper in memory, gone with the signer: a test run's, whose machines
/// nobody keeps a key of.
#[derive(Debug, Default)]
pub struct InMemory(std::sync::Mutex<BTreeMap<String, SecretString>>);

impl Keeper for InMemory {
    fn kept(&self, name: &str) -> Result<Option<SecretString>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .cloned())
    }

    fn keep(&self, name: &str, pair: &Pair) -> Result<(), Error> {
        let mut kept = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if kept.contains_key(name) {
            return Err(Error::Keeping {
                why: format!("{name} was kept while its pair was made"),
            });
        }
        kept.insert(name.to_owned(), pair.private.clone());
        Ok(())
    }
}

/// The public half of the pair `keeper` keeps as `name`, and whether it was
/// made now: the one kept, read again; or, where none is, one made with
/// `comment` and kept.
///
/// # Errors
///
/// [`Error::Name`] for a name no account's pair has, [`Error::NotAKey`]
/// for something kept that is no Ed25519 key of OpenSSH's,
/// [`Error::Keeping`] for what its keeper said, and [`Error::Unusable`]
/// where no key could be made.
pub fn pair(keeper: &dyn Keeper, name: &str, comment: &str) -> Result<(String, bool), Error> {
    if !is_an_account_s(name) {
        return Err(Error::Name(name.to_owned()));
    }
    if let Some(private) = keeper.kept(name)? {
        return Ok((public_half(name, private.expose_secret())?, false));
    }
    let made = made(KeyKind::AccountSsh, comment)?;
    keeper.keep(name, &made)?;
    Ok((made.public, true))
}

/// Whether `name` is the name of an account's pair: `ssh-` and a name of
/// letters, digits, `_`, `-` and `.` that begins with neither `.` nor `-`
/// -- a name of a directory's, never a path, `..` or a hidden file.
fn is_an_account_s(name: &str) -> bool {
    name.strip_prefix("ssh-").is_some_and(|account| {
        account
            .chars()
            .next()
            .is_some_and(|first| first != '.' && first != '-')
            && account
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    })
}

/// The public half of the OpenSSH private key file `private`, kept under
/// `name`, as `authorized_keys` and `known_hosts` take it.
///
/// # Errors
///
/// [`Error::NotAKey`] where `private` is no OpenSSH ed25519 key file.
pub fn public_half(name: &str, private: &str) -> Result<String, Error> {
    key_file::public_of(private).map_err(|error| Error::NotAKey {
        name: name.to_owned(),
        why: atomos_error::said(&error),
    })
}

/// [`Error::Unusable`] for `what`, saying what refused it: what a step of
/// making a pair maps its failure to.
fn unusable<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |error| Error::Unusable {
        what,
        errno: error.to_string(),
    }
}

/// A pair nobody has seen before, of the register's `kind`: an account's
/// (Q-250), or a key of the backup's, where its file names none.
///
/// ed25519, and no choice of algorithm: it is what OpenSSH recommends, what
/// the `ssh` module accepts, and one key type is one thing that can be wrong.
/// OpenSSL makes the key (decision 0040); the file it is kept in is
/// OpenSSH's own, written here.
///
/// # Errors
///
/// [`Error::Unkinded`] where `kind`'s keys are not Ed25519;
/// [`Error::Unusable`] if the machine cannot produce the key or randomness.
pub fn made(kind: KeyKind, comment: &str) -> Result<Pair, Error> {
    if kind.algorithm() != Some(Algorithm::Key(key::Kind::Ed25519)) {
        return Err(Error::Unkinded {
            kind,
            asked: "an OpenSSH Ed25519 key",
        });
    }
    let key = PrivateKey::made(kind).map_err(unusable("making an ed25519 key"))?;
    let seed = key
        .ed25519_seed()
        .map_err(unusable("reading an ed25519 key's seed"))?;
    let public = key
        .public()
        .and_then(|public| public.raw())
        .map_err(unusable("reading an ed25519 key's public half"))?;
    let public = <[u8; 32]>::try_from(public.as_slice())
        .map_err(unusable("an ed25519 key's public half of 32 bytes"))?;
    let mut check = [0u8; 4];
    let filled = random::private(&mut check).map_err(|error| error.why);
    filled.map_err(unusable("randomness for a key file"))?;
    let private = key_file::written(seed.expose_secret(), &public, comment, check)
        .map_err(unusable("writing OpenSSH's key file"))?;
    Ok(Pair {
        public: key_file::public_line(&public, comment),
        private,
    })
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_secret::SecretString;

    use super::{Error, InMemory, Keeper, Pair, pair, public_half};

    /// What a keeper of a test says, as its error.
    fn keeping(why: String) -> Error {
        Error::Keeping { why }
    }

    /// Verifies: REQ-VAULT-250. Technique: example. Oracle: specification.
    /// A step of making a pair that fails is said as the step, with what
    /// refused it beneath.
    #[test]
    fn a_step_of_making_a_pair_that_fails_says_what_refused_it() {
        let refused = super::unusable("making an ed25519 key")("OpenSSL said no");
        assert!(matches!(
            &refused,
            Error::Unusable { what: "making an ed25519 key", errno } if errno == "OpenSSL said no"
        ));
    }

    #[test]
    fn the_public_half_of_a_key_file_is_the_one_made_with_it() {
        let pair = super::made(KeyKind::BackupPull, "backup_pull_keeper").expect("made");
        assert_eq!(
            public_half("backup_pull_keeper", pair.private()).expect("read"),
            pair.public()
        );
        assert!(public_half("backup_pull_keeper", "no key").is_err());
    }

    #[test]
    fn a_pair_shown_for_debugging_shows_its_public_half_and_never_its_private_one() {
        let pair = super::made(KeyKind::AccountSsh, "nick@gw01").expect("a pair");
        let shown = format!("{pair:?}");
        assert_eq!(shown, format!("Pair {{ public: {:?}, .. }}", pair.public));
        assert!(!shown.contains("PRIVATE"), "{shown}");
    }

    /// Verifies: REQ-BUILD-785, REQ-VAULT-250. Technique: partition (none
    /// kept, kept, another account, another signer). Oracle: relation (a pair kept answers
    /// the public half it was made with, byte for byte; one made answers a
    /// key never answered before).
    #[test]
    fn a_pair_is_made_once_kept_and_answered_again_unchanged() {
        let keeper = InMemory::default();
        let (made, fresh) = pair(&keeper, "ssh-nick", "nick@gw").expect("made");
        assert!(fresh, "made now");
        assert!(
            made.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5") && made.ends_with(" nick@gw"),
            "an `authorized_keys` line with the account and the machine: {made}"
        );
        let kept = keeper.kept("ssh-nick").expect("read").expect("kept");
        assert!(
            kept.expose_secret()
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
                && kept
                    .expose_secret()
                    .ends_with("-----END OPENSSH PRIVATE KEY-----\n")
                && !kept.expose_secret().contains('\r'),
            "OpenSSH's own private key file, with unix line endings"
        );
        let (again, fresh) = pair(&keeper, "ssh-nick", "another comment").expect("kept");
        assert!(!fresh, "kept, not made");
        assert_eq!(again, made, "the key kept, answered again byte for byte");
        let (other, fresh) = pair(&keeper, "ssh-ada", "ada@gw").expect("made");
        assert!(fresh);
        assert_ne!(other, made, "another account, another key");
        let (elsewhere, _) = pair(&InMemory::default(), "ssh-nick", "nick@gw").expect("made");
        assert_ne!(elsewhere, made, "two signers never agree on a key");
    }

    /// A keeper that keeps `kept` as every name, and keeps nothing.
    #[derive(Debug)]
    struct Holding(String);

    impl Keeper for Holding {
        fn kept(&self, _: &str) -> Result<Option<SecretString>, Error> {
            Ok(Some(SecretString::from(self.0.as_str())))
        }

        fn keep(&self, _: &str, _: &Pair) -> Result<(), Error> {
            Err(keeping("kept nothing".to_owned()))
        }
    }

    /// A keeper that cannot read or keep, saying why.
    #[derive(Debug)]
    struct Failing(bool);

    impl Keeper for Failing {
        fn kept(&self, name: &str) -> Result<Option<SecretString>, Error> {
            if self.0 {
                Err(keeping(format!("{name} cannot be read")))
            } else {
                Ok(None)
            }
        }

        fn keep(&self, name: &str, _: &Pair) -> Result<(), Error> {
            Err(keeping(format!("{name} appeared meanwhile")))
        }
    }

    /// Verifies: REQ-BUILD-785, REQ-VAULT-251. Technique: partition.
    /// Oracle: specification (never replaced, never a path, the keeper's
    /// word said): what is kept and is no key, half a key, a name that is a path
    /// or no account's, and a keeper that refuses -- each refused naming
    /// it, and nothing made over it.
    #[test]
    fn what_is_no_account_s_key_is_refused_and_never_replaced() {
        let made = super::made(KeyKind::AccountSsh, "nick@gw").expect("made");
        // A keeper that keeps nothing says so; nothing is kept over it.
        assert!(matches!(
            Holding(String::new()).keep("ssh-nick", &made),
            Err(Error::Keeping { .. })
        ));
        let half = &made.private()[..made.private().len() / 2];
        for kept in ["a note to myself\n", half] {
            let refused =
                pair(&Holding(kept.to_owned()), "ssh-nick", "").expect_err("no key is kept");
            assert!(
                matches!(refused, Error::NotAKey { .. }),
                "{}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(
                said.contains("\"ssh-nick\"") && said.contains("Move it aside"),
                "{said}"
            );
        }
        for name in [
            "ssh-",
            "nick",
            "ssh-../../.bashrc",
            "ssh-.hidden",
            "ssh--option",
            "ssh-a/b",
            "ssh-nick\n",
            "wireguard-private-phone",
        ] {
            assert!(
                matches!(pair(&InMemory::default(), name, ""), Err(Error::Name(named)) if named == name),
                "{name:?}"
            );
        }
        for name in ["ssh-nick", "ssh-backup_pull", "ssh-a.b-c", "ssh-N1"] {
            assert!(pair(&InMemory::default(), name, "").is_ok(), "{name}");
        }
        let unread = pair(&Failing(true), "ssh-nick", "").expect_err("unread");
        assert_eq!(atomos_error::said(&unread), "ssh-nick cannot be read");
        let unkept = pair(&Failing(false), "ssh-nick", "").expect_err("unkept");
        assert_eq!(atomos_error::said(&unkept), "ssh-nick appeared meanwhile");
        let memory = InMemory::default();
        memory.keep("ssh-nick", &made).expect("kept");
        assert!(memory.keep("ssh-nick", &made).is_err(), "never kept over");
    }

    #[test]
    fn a_pair_is_made_of_an_ed25519_kind_alone() {
        // Verifies: a pair is made by its register kind (M4.62): an OpenSSH
        // pair of an Ed25519 kind, and none of another.
        // Technique: partition of the kinds by algorithm (oracle: the
        // register's algorithm of each).
        assert!(super::made(KeyKind::AccountSsh, "nick@gw01").is_ok());
        for kind in [KeyKind::Receiver, KeyKind::WireGuardLink] {
            let error = super::made(kind, "a key")
                .map(|_| ())
                .expect_err("a kind of another algorithm");
            assert!(
                matches!(&error, Error::Unkinded { kind: said, asked }
                    if (*said, *asked) == (kind, "an OpenSSH Ed25519 key")),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
