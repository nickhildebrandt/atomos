// SPDX-License-Identifier: Apache-2.0

//! The build's one way to a signature or a key (roadmap M15.155;
//! [decision 0056] as amended 2026-12-30, the coordinator's reading
//! D-20261230-0244 of the owner's D-20261230-0055-4): **a build never holds
//! a key.** Every step and the build's end ask for what a key makes through
//! [`Signing`], which carries each request to the signer that holds the
//! key and brings back its answer -- a signature, a certificate, a public
//! half -- in `atomos-signer`'s one protocol
//! ([`atomos_signer::protocol`]):
//!
//! - a UKI's Authenticode, by the project's Secure Boot db key: the build
//!   hands over the image itself, whole, in a file in memory sealed against
//!   every change, and the signer works out its Authenticode digest, builds
//!   the signed attributes that name it and signs them
//!   ([`crate::secure_boot`]);
//! - a kernel module, by the module key: the build hands over the module
//!   itself, sealed so too, which the signer holds to an unsigned ELF
//!   object and hashes itself ([`crate::secure_boot`]);
//! - a machine's PCR policy, by its two policy keys, one for each phase of
//!   its boot: the build hands over the image itself, sealed so too, and
//!   names the banks -- and for the `ready` phase whether the machine's
//!   barrier measures `atomos-pools`; the signer measures what PCR 11 will
//!   hold of it and works out each phase's policy it signs
//!   ([`crate::pcr_policy`]);
//! - an account's SSH key pair (`keys: [generate]`): the build hands over
//!   its name and comment, and the signer makes it or reads the one it
//!   kept, keeps its private half for the operator and answers the public
//!   half alone ([`crate::material`]).
//!
//! The signer signs nothing it did not build or hash itself, whatever the
//! request: no request carries a digest or a value to be signed, and a
//! digest the build made is never what it signs (the coordinator's ruling
//! 1 on the enginesigning review). The build works out the same digests
//! itself, to hold each answer to the key's certificate or public half
//! before it lays it.
//!
//! Nothing of a key reaches the build's process: no type of the engine
//! holds one, and the types that do are the signer's, in a crate the
//! engine does not link. A refusal, or a signer gone, ends what asked,
//! naming the request -- never a signature made here instead.
//!
//! **Where the signer is.** On an administrator's computer it is a process
//! of its own beside the build ([`Signing::beside`]): the build's own
//! program again, started under [`SIGNER`] with its end of a pair of
//! sockets, which opens
//! the project's keys where the build used to, answers this build alone,
//! and ends with it. On the Management Plane the build's driver carries the
//! requests to `atomos-signer` (roadmap M9.23); on the release machine the
//! owner's own command answers them. Each is a [`Session`] the build is
//! handed ([`Signing::new`]).
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::ffi::OsStr;
use std::os::fd::AsFd as _;
use std::sync::OnceLock;

use atomos_confinement::launch;
use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::key::PublicKey;
use atomos_image::signed_data::{self, Signatory};
use atomos_signer::protocol::{Answer, Operation, Request};
use atomos_signer::session::Session;

/// The name this program is started under to be the signer beside a build:
/// a word no command of a person's is, which the command line keeps for it.
pub const SIGNER: &str = "__sign";

atomos_error::error! {
    /// Why what a key makes was not had.
    #[derive(Debug)]
    pub enum Error {
        /// The signer could not be asked, or its answer not read: gone, or
        /// silent past its patience.
        #[error("the signer could not be asked for {asked}")]
        Unasked {
            /// What was asked.
            asked: Operation,
            /// Why.
            #[source]
            source: atomos_signer::client::Error,
        },

        /// The signer refused, and said why.
        #[error("the signer refused {asked}: {why}")]
        Refused {
            /// What was asked.
            asked: Operation,
            /// What the signer said.
            why: String,
        },

        /// The signer answered with an answer of another kind than the
        /// request's.
        #[error("the signer answered {asked} with an answer of another kind")]
        Unanswered {
            /// What was asked.
            asked: Operation,
        },

        /// A certificate or a public half the signer answered is not one a
        /// firmware or a TPM takes.
        #[error("the signer's {what} is not one: {why}")]
        Unusable {
            /// Which.
            what: &'static str,
            /// Why.
            why: String,
        },

        /// The signer beside the build could not be started.
        #[error("the signer beside the build could not be started")]
        Unstarted(#[source] Box<launch::Error>),

        /// The pair of sockets between the build and its signer, or the empty
        /// input it is handed, could not be made.
        #[error("the connection to the signer beside the build could not be made")]
        Unconnected(#[source] std::io::Error),

        /// What is to be signed -- a kernel module or a UKI -- could not be
        /// laid in a sealed file in memory, the one way it is handed to the
        /// signer.
        #[error("what is to be signed could not be laid in a sealed file to hand to the signer")]
        Unhanded(#[source] std::io::Error),

        /// A signature could not be laid into what was signed, or is not the
        /// certificate's key's.
        #[error(transparent)]
        Signature(#[from] signed_data::Error),

        /// The image could not be measured, or is no UKI.
        #[error(transparent)]
        Measured(#[from] atomos_image::pcr::Error),

        /// The image names another PCR policy key than the signer's, or none.
        #[error(
            "the image's .pcrpkey is not the public half of the PCR policy key it is signed with: a \
             policy no machine would check"
        )]
        Mismatched,

        /// A PCR policy's signature the signer answered was not made with its
        /// policy key over the policy.
        #[error("the PCR policy's signature the signer answered was not made with its policy key")]
        Unbelieved,

        /// The image's initramfs does not end with the archive that carries the
        /// `ready` phase's key ([`Signing::laid`]).
        #[error(
            "the image's initramfs does not end with the public half of the `ready` phase's PCR \
             policy key it is signed with: a policy nothing on the machine would be sealed to"
        )]
        Unlaid,

        /// The signer answered one public half for both phases: its policy
        /// would hold in either.
        #[error(
            "the `ready` phase's PCR policy key is the first PCR policy key: a key of its own signs \
             the `ready` phase, or what is sealed to the one phase opens in the other"
        )]
        Shared,

        /// The archive that carries the `ready` phase's key could not be
        /// written.
        #[error("the archive of the `ready` phase's PCR policy key")]
        Laid(#[from] atomos_image::initramfs::Error),

        /// What was handed to be signed as a kernel module is no ELF file.
        #[error("secure boot: what is to be signed as a kernel module is no ELF file")]
        NotAModule,

        /// A kernel module that carries a signature already.
        #[error("secure boot: the module is signed already")]
        SignedAlready,

        /// A module's signature longer than the kernel's format can say.
        #[error("secure boot: the module's signature is longer than the kernel's format can say")]
        Long,
    }
}

/// A PCR policy key's public half, as the signer answered it.
#[derive(Debug)]
pub struct PolicyPublic {
    /// As `.pcrpkey` carries it: a `SubjectPublicKeyInfo` in PEM.
    pub(crate) pem: Vec<u8>,
    /// What systemd names it by: SHA-256 of its public half as PKCS #1
    /// writes it.
    pub(crate) fingerprint: [u8; 32],
    /// The key, which the policy's signature is held to.
    pub(crate) key: PublicKey,
}

impl PolicyPublic {
    /// As `.pcrpkey` carries it: a `SubjectPublicKeyInfo` in PEM.
    #[must_use]
    pub fn pem(&self) -> &[u8] {
        &self.pem
    }
}

/// A build's way to its signer: one [`Session`], and what the signer
/// answered once of its keys' public parts, kept for the build's length.
#[derive(Debug)]
pub struct Signing {
    /// Declared first: dropped first, which ends the signer beside.
    session: Session,
    /// The signer beside the build, where the build started one: held for
    /// its end, which dropping it waits for.
    _beside: Option<Beside>,
    db: OnceLock<Signatory>,
    module: OnceLock<Signatory>,
    policy: OnceLock<PolicyPublic>,
    ready: OnceLock<PolicyPublic>,
    /// Whether the machine's barrier measures `atomos-pools` before
    /// `sysinit`, so that the `ready` phase's path starts with it.
    pools: bool,
}

impl Signing {
    /// The build's way to the signer at the other end of `session`.
    #[must_use]
    pub fn new(session: Session) -> Self {
        Self {
            session,
            _beside: None,
            db: OnceLock::new(),
            module: OnceLock::new(),
            policy: OnceLock::new(),
            ready: OnceLock::new(),
            pools: false,
        }
    }

    /// This way to the signer, for a machine whose barrier measures the
    /// phase word `atomos-pools` into PCR 11 before any pool is read where
    /// `pools` says so -- one that keeps its device vault on a pool: the
    /// `ready` phase's policy is then asked after that word (decision 0065
    /// as amended 2026-12-29, roadmap M4.60).
    #[must_use]
    pub fn measuring_the_pools(self, pools: bool) -> Self {
        Self { pools, ..self }
    }

    /// Whether the machine's barrier measures `atomos-pools`
    /// ([`Self::measuring_the_pools`]).
    pub(crate) fn measuring_pools(&self) -> bool {
        self.pools
    }

    /// The signer of an administrator's computer, started beside the build
    /// as `program` -- the build's own program again -- under [`SIGNER`] and
    /// `arguments`, the places of the keys it opens; its end of the
    /// connection handed as descriptor 3
    /// (`atomos_syscall::io::take_counted`), nothing as its standard input
    /// and output -- also where the build has none --, the build's standard
    /// error as its own, where it says why it ends; its
    /// environment `environment`, and nothing else of the build's
    /// ([`launch::environment`]). It answers this build alone and ends with
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Unconnected`] or [`Error::Unstarted`].
    #[expect(
        clippy::disallowed_methods,
        reason = "the signer beside a build is the build's own program again, handed its end of the session as a counted socket, and no helper of a desktop program: started by the launcher itself, as the bus's broker is (decision 0350; roadmap M15.155)"
    )]
    pub fn beside(
        program: &std::path::Path,
        arguments: &[&OsStr],
        environment: &[&OsStr],
    ) -> Result<Self, Error> {
        use atomos_syscall::net::{AddressFamily, SocketType};
        let pair =
            atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None);
        let (ours, theirs) = pair.map_err(|errno| Error::Unconnected(errno.into()))?;
        let counted = format!("{}=1", atomos_syscall::io::COUNTED);
        let own = launch::environment();
        let environment: Vec<&OsStr> = std::iter::once(OsStr::new(&counted))
            .chain(own.iter().map(std::ffi::OsString::as_os_str))
            .chain(environment.iter().copied())
            .collect();
        let arguments: Vec<&OsStr> = std::iter::once(OsStr::new(SIGNER))
            .chain(arguments.iter().copied())
            .collect();
        let nothing = std::fs::File::open("/dev/null").map_err(Error::Unconnected)?;
        let error = said_by_the_signer();
        let helper = launch::Helper::start(&launch::Program {
            path: program,
            arguments: &arguments,
            descriptors: &[
                (nothing.as_fd(), 0),
                (nothing.as_fd(), 1),
                (error.as_fd(), 2),
                (theirs.as_fd(), atomos_syscall::io::INHERITED_START),
            ],
            environment: &environment,
        })
        .map_err(|error| Error::Unstarted(Box::new(error)))?;
        Ok(Self {
            _beside: Some(Beside(helper)),
            ..Self::new(Session::new(ours))
        })
    }

    /// `request` asked, and its answer, where it is no refusal.
    ///
    /// # Errors
    ///
    /// [`Error::Unasked`] or [`Error::Refused`].
    pub(crate) fn asked(&self, request: &Request) -> Result<Answer, Error> {
        self.asked_handing(request, None)
    }

    /// `request` asked with `handed` beside it where there is one, and its
    /// answer, where it is no refusal.
    fn asked_handing(
        &self,
        request: &Request,
        handed: Option<std::os::fd::BorrowedFd<'_>>,
    ) -> Result<Answer, Error> {
        let asked = request.operation();
        let answered = match handed {
            Some(handed) => self.session.ask_handing(request, handed),
            None => self.session.ask(request),
        };
        match answered {
            Ok(Answer::Refused(why)) => Err(Error::Refused { asked, why }),
            Ok(answer) => Ok(answer),
            Err(source) => Err(Error::Unasked { asked, source }),
        }
    }

    /// The certificate the signer answers `request` with.
    fn certificate(&self, request: &Request, what: &'static str) -> Result<Signatory, Error> {
        let der = self.answered(request, Answer::certificate)?;
        let certificate = Certificate::read_der(&der).map_err(|error| Error::Unusable {
            what,
            why: atomos_error::said(&error),
        })?;
        Ok(Signatory::of(&certificate)?)
    }

    /// The project's Secure Boot db certificate, as its signer answers it
    /// once: what a UKI is signed under (Q-405).
    ///
    /// # Errors
    ///
    /// What asking said, and [`Error::Unusable`] or [`Error::Signature`] for
    /// a certificate no firmware takes.
    pub fn db(&self) -> Result<&Signatory, Error> {
        if let Some(db) = self.db.get() {
            return Ok(db);
        }
        let answered = self.certificate(&Request::DbCertificate, "db certificate")?;
        Ok(self.db.get_or_init(|| answered))
    }

    /// The module key's certificate, as its signer answers it once: what a
    /// kernel module is signed under, and what names the signer where a
    /// result it signed is kept.
    ///
    /// # Errors
    ///
    /// As [`Self::db`].
    pub fn module_signer(&self) -> Result<&Signatory, Error> {
        if let Some(module) = self.module.get() {
            return Ok(module);
        }
        let answered = self.certificate(&Request::ModuleCertificate, "module certificate")?;
        Ok(self.module.get_or_init(|| answered))
    }

    /// The machine's first PCR policy key's public half, as its signer
    /// answers it once: what `.pcrpkey` carries, held to what every TPM
    /// loads.
    ///
    /// # Errors
    ///
    /// What asking said, and [`Error::Unusable`] for a key a TPM does not
    /// load.
    pub fn policy(&self) -> Result<&PolicyPublic, Error> {
        if let Some(policy) = self.policy.get() {
            return Ok(policy);
        }
        let pem = self.answered(&Request::PolicyPublic, Answer::public)?;
        let answered = crate::pcr_policy::loadable(pem)?;
        Ok(self.policy.get_or_init(|| answered))
    }

    /// The machine's `ready` phase's PCR policy key's public half, as its
    /// signer answers it once: what the archive at the end of an image's
    /// initramfs carries ([`Self::laid`]), held to what every TPM loads and
    /// to being another key than the first.
    ///
    /// # Errors
    ///
    /// As [`Self::policy`], and [`Error::Shared`] where the signer answered
    /// the first key's public half for it.
    pub fn ready_policy(&self) -> Result<&PolicyPublic, Error> {
        if let Some(ready) = self.ready.get() {
            return Ok(ready);
        }
        let first = self.policy()?.fingerprint;
        let pem = self.answered(&Request::ReadyPolicyPublic, Answer::public)?;
        let answered = crate::pcr_policy::loadable(pem)?;
        if answered.fingerprint == first {
            return Err(Error::Shared);
        }
        Ok(self.ready.get_or_init(|| answered))
    }

    /// What `kind` takes of the signer's answer to `request`, asked with
    /// `handed` beside it -- a kernel module or a UKI, whole, in a file in
    /// memory sealed against every change, which the signer checks and
    /// hashes itself: never a digest of the build's (the coordinator's
    /// ruling 1 on the enginesigning review).
    ///
    /// # Errors
    ///
    /// [`Error::Unhanded`] where the sealed file cannot be made, what asking
    /// said, and [`Error::Unanswered`] for an answer of another kind.
    pub(crate) fn answered_handing<T>(
        &self,
        request: &Request,
        handed: &[u8],
        kind: fn(Answer) -> Option<T>,
    ) -> Result<T, Error> {
        let sealed = atomos_syscall::fs::memfd_sealed("atomos signed", handed);
        let sealed = sealed.map_err(|unsealed| Error::Unhanded(unsealed.into()))?;
        let asked = request.operation();
        kind(self.asked_handing(request, Some(sealed.as_fd()))?).ok_or(Error::Unanswered { asked })
    }

    /// The public half of the machine's SSH key pair kept as `name`, as
    /// `authorized_keys` takes it, and whether the signer made it now:
    /// made, with `comment`, where it keeps none, and kept for the
    /// operator, its private half never answered.
    ///
    /// # Errors
    ///
    /// What asking said.
    pub fn ssh_pair(&self, name: &str, comment: &str) -> Result<(String, bool), Error> {
        let request = Request::PairSsh {
            name: name.to_owned(),
            comment: comment.to_owned(),
        };
        self.answered(&request, Answer::paired)
    }

    /// What `kind` takes of the signer's answer to `request`, or
    /// [`Error::Unanswered`] for an answer of another kind.
    pub(crate) fn answered<T>(
        &self,
        request: &Request,
        kind: fn(Answer) -> Option<T>,
    ) -> Result<T, Error> {
        let asked = request.operation();
        kind(self.asked(request)?).ok_or(Error::Unanswered { asked })
    }
}

/// The build's standard error, which the signer beside it says why it
/// ended on: a channel handed to a child (CONTRIBUTING.md §6b).
#[expect(
    clippy::disallowed_methods,
    reason = "the standard error handed to the signer beside the build, which says there why it ended (CONTRIBUTING.md §6b)"
)]
fn said_by_the_signer() -> std::io::Stderr {
    std::io::stderr()
}

/// The signer beside a build, waited for as it ends -- which it does once
/// the build's end of the session is closed: [`Signing`] declares it after
/// its session, which is dropped first -- and ended where it does not end
/// within its patience.
#[derive(Debug)]
struct Beside(launch::Helper);

impl Drop for Beside {
    fn drop(&mut self) {
        if !matches!(
            self.0.wait_within(atomos_signer::client::PATIENCE),
            Ok(Some(_))
        ) {
            // Ended as every helper is; how is said by nothing here.
            let _ended = self.0.end();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::time::Instant;

    use atomos_signer::protocol::Operation;

    use super::{Error, Signing};

    /// Verifies: REQ-BUILD-785. Technique: partition (a signer that ends at
    /// once, one that never ends, a program that is not there). Oracle:
    /// specification. A signer started beside the build that ends before
    /// it answers leaves the request unasked, naming it; one that does not
    /// end with the build is ended once its patience is past; and a
    /// program that cannot be started is refused as unstarted.
    #[test]
    fn a_signer_beside_the_build_is_asked_ended_or_refused_as_unstarted() {
        let at = tempfile::tempdir().expect("a directory");
        let ending = at.path().join("ending");
        atomos_testkit::executable::write(&ending, "#!/bin/sh\nexit 0\n", 0o755);
        let signing = Signing::beside(&ending, &[OsStr::new("--test-run")], &[]).expect("started");
        assert!(matches!(
            signing.db(),
            Err(Error::Unasked {
                asked: Operation::DbCertificate,
                ..
            })
        ));
        drop(signing);
        let staying = at.path().join("staying");
        atomos_testkit::executable::write(&staying, "#!/bin/sh\nexec /bin/sleep 600\n", 0o755);
        let signing = Signing::beside(&staying, &[], &[]).expect("started");
        let begun = Instant::now();
        drop(signing);
        // Waited for its patience, then ended -- never the ten minutes.
        assert!(begun.elapsed() < atomos_testkit::timeout::Timeout::Start.duration());
        let refused = Signing::beside(&at.path().join("none"), &[], &[])
            .map(|_| ())
            .expect_err("not there");
        assert!(matches!(refused, Error::Unstarted(_)), "{refused:?}");
    }
}
