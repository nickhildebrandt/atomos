// SPDX-License-Identifier: Apache-2.0

//! The keys a signer of a build holds, and each request answered by the key
//! it names: a refusal where the signer holds no such key says why, as its
//! starter gave it -- the command that makes the key, where it is not
//! there.

use std::os::fd::OwnedFd;

use atomos_image::pcr::Phase;
use atomos_signer::protocol::{Answer, Bank, Banks, LARGEST_IMAGE, LARGEST_MODULE, Request};
use atomos_signer::session::Session;

use crate::pcr_policy::{PolicyKey, PolicyKeys};
use crate::secure_boot::DbKey;
use crate::ssh::{InMemory, Keeper};

/// A key a signer holds, or why it holds none: what its starter said, told
/// to whoever asks for what the key makes.
pub type Held<T> = Result<T, String>;

atomos_error::error! {
    /// Why a request was not answered, or a test run's keys not made.
    #[derive(Debug)]
    pub enum Error {
        /// The key the request names is not held, for the reason its starter
        /// gave.
        #[error("{why}")]
        Unheld {
            /// What the signer's starter said.
            why: String,
        },
        /// The db key could not be made or could not sign.
        #[error(transparent)]
        SecureBoot(#[from] crate::secure_boot::Error),
        /// The PCR policy key could not be made, written or sign.
        #[error(transparent)]
        PcrPolicy(#[from] crate::pcr_policy::Error),
        /// A machine's key pair could not be made, read or kept.
        #[error(transparent)]
        Ssh(#[from] crate::ssh::Error),
        /// A PCR bank no image's policy is signed for.
        #[error(
            "a PCR policy is signed for the SHA-256 bank alone: the image's .pcrsig names no other"
        )]
        Bank,
        /// A request to sign with nothing handed beside it to be signed.
        #[error("no {what} was handed beside the request to sign one")]
        Unhanded {
            /// What was to be handed: a kernel module, or a UKI.
            what: &'static str,
        },
        /// What is to be signed handed in a file that can still change.
        #[error(
            "the {what} was handed in a file not sealed against writing, growing and shrinking: \
             what is checked and signed could change after"
        )]
        Unsealed {
            /// What was handed.
            what: &'static str,
        },
        /// What is to be signed handed in a file that could not be read.
        #[error("the {what} handed could not be read")]
        Unread {
            /// What was handed.
            what: &'static str,
            /// What reading it said.
            #[source]
            source: std::io::Error,
        },
        /// What is to be signed handed of another length than its request's.
        #[error("the {what} handed is {read} bytes long, not the {length} its request says")]
        Length {
            /// What was handed.
            what: &'static str,
            /// What the request said.
            length: u64,
            /// What was read, at most one byte past the largest of its kind.
            read: u64,
        },
        /// A purpose whose key a TPM holds.
        #[error(
            "the signer of a build holds no key of the purpose {purpose}: that is a TPM's, which \
             the device signer holds"
        )]
        Tpm {
            /// The purpose, as the protocol names it.
            purpose: &'static str,
        },
    }
}

/// The keys a signer of a build holds.
#[derive(Debug)]
pub struct Keys {
    /// The project's Secure Boot db key, which also signs the kernel's
    /// modules here (decision 0054).
    db: Held<DbKey>,
    /// The machine's two PCR policy keys, the first and the `ready`
    /// phase's.
    policy: Held<PolicyKeys>,
    /// Where the machine's SSH key pairs are kept, which the signer makes
    /// and reads.
    pairs: Held<Box<dyn Keeper>>,
}

impl Keys {
    /// A signer that holds `db` and `policy`, or says why not, and keeps no
    /// machine's key pairs.
    #[must_use]
    pub fn new(db: Held<DbKey>, policy: Held<PolicyKeys>) -> Self {
        Self {
            db,
            policy,
            pairs: Err(
                "the signer beside this build was named no directory of the machine's keys, \
                 where its key pairs are kept"
                    .to_owned(),
            ),
        }
    }

    /// These keys, the machine's key pairs kept by `pairs`, or not, saying
    /// why.
    #[must_use]
    pub fn keeping(self, pairs: Held<Box<dyn Keeper>>) -> Self {
        Self { pairs, ..self }
    }

    /// A signer of a test run's own keys: a db key and two PCR policy keys
    /// made for the run, which nothing but the run's firmware and TPM trust
    /// (roadmap M0.47), held in memory and gone with it.
    ///
    /// # Errors
    ///
    /// [`Error::SecureBoot`] or [`Error::PcrPolicy`] where OpenSSL could
    /// not make a key.
    pub fn of_a_test_run() -> Result<Self, Error> {
        let db = DbKey::of_a_test_run()?;
        let policy = PolicyKeys::generate()?;
        Ok(Self::new(Ok(db), Ok(policy)).keeping(Ok(Box::new(InMemory::default()))))
    }

    /// `request` answered by the key it names: what the key makes, or a
    /// refusal saying why not -- with nothing handed beside it.
    #[must_use]
    pub fn answer(&self, request: Request) -> Answer {
        self.answer_handed(request, None)
    }

    /// `request` answered with `handed` beside it, where the build handed a
    /// descriptor: the sealed file of a kernel module or a UKI, which the
    /// signer reads, holds to what it is to be and hashes itself.
    #[must_use]
    pub fn answer_handed(&self, request: Request, handed: Option<OwnedFd>) -> Answer {
        self.answered(request, handed)
            .unwrap_or_else(|error| Answer::Refused(atomos_error::said(&error)))
    }

    /// `request` answered, or why not.
    fn answered(&self, request: Request, handed: Option<OwnedFd>) -> Result<Answer, Error> {
        match request {
            Request::DbCertificate | Request::ModuleCertificate => {
                Ok(Answer::Certificate(self.db()?.certificate().to_vec()))
            }
            Request::SignAuthenticode { length } => {
                let db = self.db()?;
                let image = read_handed(handed, length, (LARGEST_IMAGE, UKI))?;
                Ok(Answer::Signed(db.sign_authenticode(image)?))
            }
            Request::SignModule { length } => {
                let db = self.db()?;
                let module = read_handed(handed, length, (LARGEST_MODULE, MODULE))?;
                Ok(Answer::Signed(db.sign_module(&module)?))
            }
            Request::PolicyPublic => Ok(Answer::Public(self.policy(Phase::Moment)?.public_pem()?)),
            Request::ReadyPolicyPublic => {
                Ok(Answer::Public(self.policy(Phase::Ready)?.public_pem()?))
            }
            Request::SignPolicy { length, banks } => {
                let key = self.policy(Phase::Moment)?;
                let image = read_policy_s(handed, length, &banks)?;
                Ok(Answer::Signatures(vec![key.sign_policy(&image)?]))
            }
            Request::SignReadyPolicy {
                length,
                banks,
                pools,
            } => {
                let key = self.policy(Phase::Ready)?;
                let image = read_policy_s(handed, length, &banks)?;
                Ok(Answer::Signatures(vec![
                    key.sign_ready_policy(&image, pools)?,
                ]))
            }
            Request::PairSsh { name, comment } => {
                let (public, made) = crate::ssh::pair(self.pairs()?, &name, &comment)?;
                Ok(Answer::Paired { public, made })
            }
            other => Err(Error::Tpm {
                purpose: other.operation().purpose().word(),
            }),
        }
    }

    /// The db key, or why this signer holds none.
    fn db(&self) -> Result<&DbKey, Error> {
        self.db
            .as_ref()
            .map_err(|why| Error::Unheld { why: why.clone() })
    }

    /// Where the machine's key pairs are kept, or why this signer keeps
    /// none.
    fn pairs(&self) -> Result<&dyn Keeper, Error> {
        match &self.pairs {
            Ok(keeper) => Ok(keeper.as_ref()),
            Err(why) => Err(Error::Unheld { why: why.clone() }),
        }
    }

    /// The PCR policy key of `phase`, or why this signer holds none.
    fn policy(&self, phase: Phase) -> Result<&PolicyKey, Error> {
        self.policy
            .as_ref()
            .map(|keys| keys.key(phase))
            .map_err(|why| Error::Unheld { why: why.clone() })
    }

    /// These keys answering every request on `connection` until its other
    /// end closes it: the signer beside a build, which answers that build
    /// alone.
    ///
    /// # Errors
    ///
    /// A connection that failed.
    pub fn serve(
        &self,
        connection: std::os::fd::OwnedFd,
    ) -> Result<(), atomos_signer::client::Error> {
        atomos_signer::session::serve(connection, |request, handed| {
            self.answer_handed(request, handed)
        })
    }

    /// These keys answering on a thread of this process, and the asker's
    /// end of their session: what a test run signs through, whose keys are
    /// the run's own, made in memory -- `atomos test`'s, and a test's of a
    /// build. A build's signer is a process of its own
    /// (`atomos_engine::signing::Signing::beside`), never a thread of the
    /// build's.
    ///
    /// # Errors
    ///
    /// What the kernel said where the pair of sockets or the thread could
    /// not be made.
    pub fn on_a_thread(self) -> Result<Session, std::io::Error> {
        use atomos_syscall::net::{AddressFamily, SocketType};
        let (build, signer) =
            atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)?;
        std::thread::Builder::new()
            .name("atomos-build-signer".to_owned())
            .spawn(move || {
                // Ends with the build's end; what ended it otherwise is the
                // session's to say, as its requests go unanswered.
                let _served = self.serve(signer);
            })?;
        Ok(Session::new(build))
    }
}

/// What a kernel module handed to be signed is called.
const MODULE: &str = "kernel module";

/// What a UKI handed to be signed is called.
const UKI: &str = "UKI";

/// What was handed beside a request to sign it -- a kernel module or a UKI,
/// `what`, `length` bytes long: read from a file sealed against writing,
/// growing and shrinking -- so that what the signer checked and hashed is
/// what the build lays -- and at most `largest` read.
///
/// # Errors
///
/// [`Error::Unhanded`] where nothing was handed, [`Error::Unsealed`] for a
/// file that can still change, [`Error::Unread`] where it cannot be read,
/// and [`Error::Length`] for a file of another length than the request's.
fn read_handed(
    handed: Option<OwnedFd>,
    length: u64,
    (largest, what): (u64, &'static str),
) -> Result<Vec<u8>, Error> {
    use atomos_syscall::fs::SealFlags;
    let handed = handed.ok_or(Error::Unhanded { what })?;
    let sealed = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK;
    let seals = atomos_syscall::fs::fcntl_get_seals(&handed).unwrap_or_else(|_| SealFlags::empty());
    if !seals.contains(sealed) {
        return Err(Error::Unsealed { what });
    }
    let bytes = whole(handed, largest).map_err(|source| Error::Unread { what, source })?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read != length {
        return Err(Error::Length { what, length, read });
    }
    Ok(bytes)
}

/// The UKI handed beside a request to sign its PCR policy in `banks`: the
/// SHA-256 bank alone, which every image's `.pcrsig` is signed for, refused
/// before anything is read.
///
/// # Errors
///
/// [`Error::Bank`] for another bank, and what [`read_handed`] says.
fn read_policy_s(handed: Option<OwnedFd>, length: u64, banks: &Banks) -> Result<Vec<u8>, Error> {
    if banks.banks() != [Bank::Sha256] {
        return Err(Error::Bank);
    }
    read_handed(handed, length, (LARGEST_IMAGE, UKI))
}

/// What `handed` holds from its start, at most one byte past `largest`.
fn whole(handed: OwnedFd, largest: u64) -> Result<Vec<u8>, std::io::Error> {
    let mut file = std::fs::File::from(handed);
    let mut bytes = Vec::new();
    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(0))?;
    std::io::Read::read_to_end(&mut std::io::Read::take(&mut file, largest + 1), &mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_cryptography::certificate::Certificate;
    use atomos_cryptography::key::PublicKey;
    use atomos_image::pcr::Phase;
    use atomos_signer::protocol::{Answer, Bank, Banks, BootStart, Request};

    use super::Keys;
    use crate::pcr_policy::PolicyKeys;
    use crate::secure_boot::DbKey;

    /// `bytes` in a file in memory sealed against every change, as a build
    /// hands a module or a UKI to its signer.
    fn in_memory_sealed(bytes: &[u8]) -> OwnedFd {
        OwnedFd::from(atomos_syscall::fs::memfd_sealed("handed", bytes).expect("sealed"))
    }

    /// A request to sign what is handed, by its length; what is handed;
    /// and what the signer calls it.
    type Asked<'a> = (fn(u64) -> Request, &'a [u8], &'static str);

    /// How long `bytes` are, as a request says it.
    fn length_of(bytes: &[u8]) -> u64 {
        u64::try_from(bytes.len()).expect("a length")
    }

    /// The request to sign the policy of an image `length` bytes long in
    /// the SHA-256 bank.
    fn policy_of(length: u64) -> Request {
        Request::SignPolicy {
            length,
            banks: Banks::sha256(),
        }
    }

    /// The request to sign the `ready` phase's policy of an image `length`
    /// bytes long in the SHA-256 bank, for a machine whose barrier measures
    /// the pools' word where `pools` says so.
    fn ready_policy_of(length: u64, pools: bool) -> Request {
        Request::SignReadyPolicy {
            length,
            banks: Banks::sha256(),
            pools,
        }
    }

    /// `keys`' answers for the `ready` phase, whose key's public half is
    /// `ready`: that half, and the policy of an image that carries its
    /// archive signed for the phase after the pools' word or without it,
    /// verifying under that key alone -- never under `first`, the first
    /// key's.
    fn signed_for_the_ready_phase(keys: &Keys, ready: &[u8], first: &PublicKey) {
        assert_eq!(
            keys.answer(Request::ReadyPolicyPublic),
            Answer::Public(ready.to_vec())
        );
        let laid = atomos_image::pcr::laid(ready.to_vec()).expect("laid");
        let image = atomos_testkit::uki::with_initrd_on_systemd_stub("1", ready, &laid);
        let value = atomos_image::pcr::measured(&image, atomos_image::pcr::SYSTEM_PROFILE)
            .expect("measured");
        let ready = PublicKey::read_pem(ready).expect("SPKI");
        for pools in [false, true] {
            let signatures = keys
                .answer_handed(
                    ready_policy_of(length_of(&image), pools),
                    Some(in_memory_sealed(&image)),
                )
                .signatures()
                .expect("a ready policy's signature");
            let path = atomos_image::pcr::ready_path(pools);
            let approved = atomos_image::pcr::policy(&atomos_image::pcr::after(&value, path));
            assert_eq!(signatures.len(), 1, "one for the one bank");
            let signature = signatures.first().expect("the one bank's");
            assert!(ready.verify(&approved, signature), "{path:?}");
            assert!(!first.verify(&approved, signature), "the ready key's alone");
        }
    }

    /// Verifies: REQ-BUILD-785. Technique: partition. Oracle: specification
    /// (atomos-signer's protocol: each operation of a build's purposes and
    /// its answer). Each request of a build's is answered by the key it
    /// names, its signature verifying under that key's certificate or
    /// public half over what the signer built from the request.
    #[test]
    fn each_request_is_answered_by_the_key_it_names() {
        let db = DbKey::of_a_test_run().expect("a db key");
        let certificate = db.certificate().to_vec();
        let policy = PolicyKeys::generate().expect("policy keys");
        let public = policy.key(Phase::Moment).public_pem().expect("public");
        let ready = policy.key(Phase::Ready).public_pem().expect("public");
        let keys = Keys::new(Ok(db), Ok(policy));
        for request in [Request::DbCertificate, Request::ModuleCertificate] {
            assert_eq!(
                keys.answer(request),
                Answer::Certificate(certificate.clone())
            );
        }
        let read = Certificate::read_der(&certificate).expect("DER");
        let signatory =
            atomos_image::signed_data::Signatory::of(&read).expect("an RSA certificate");
        let module = atomos_testkit::machine_code::object_of_64_bits(b"a module");
        let signature = keys
            .answer_handed(
                Request::SignModule {
                    length: length_of(&module),
                },
                Some(in_memory_sealed(&module)),
            )
            .signed()
            .expect("a module's signature");
        signatory
            .detached_by(&module, &signature)
            .expect("the db key's, over the module");
        let image = atomos_testkit::uki::on_systemd_stub("1", &public, "an image");
        let signature = keys
            .answer_handed(
                Request::SignAuthenticode {
                    length: length_of(&image),
                },
                Some(in_memory_sealed(&image)),
            )
            .signed()
            .expect("an image's signature");
        let (unsigned, digest) =
            atomos_image::signed_data::authenticode_hash(image.clone()).expect("an image");
        signatory
            .signed_by(unsigned, &digest, &signature)
            .expect("the db key's, over the image's digest worked out here");
        assert_eq!(
            keys.answer(Request::PolicyPublic),
            Answer::Public(public.clone())
        );
        let signatures = keys
            .answer_handed(policy_of(length_of(&image)), Some(in_memory_sealed(&image)))
            .signatures()
            .expect("a policy's signature");
        let public = PublicKey::read_pem(&public).expect("SPKI");
        assert_eq!(signatures.len(), 1, "one for the one bank");
        let signature = signatures.first().expect("the one bank's");
        let value = atomos_image::pcr::measured(&image, atomos_image::pcr::SYSTEM_PROFILE)
            .expect("measured");
        assert!(public.verify(&atomos_image::pcr::policy(&value), signature));
        signed_for_the_ready_phase(&keys, &ready, &public);
        let keeper = crate::ssh::InMemory::default();
        let keys = keys.keeping(Ok(Box::new(keeper)));
        let pair = || Request::PairSsh {
            name: "ssh-nick".to_owned(),
            comment: "nick@gw".to_owned(),
        };
        let (public, made) = keys.answer(pair()).paired().expect("a pair");
        assert!(made && public.starts_with("ssh-ed25519 ") && public.ends_with(" nick@gw"));
        assert_eq!(
            keys.answer(pair()),
            Answer::Paired {
                public,
                made: false
            },
            "kept, and answered again"
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: partition, fault-injection.
    /// Oracle: specification. What the signer holds no key for is refused
    /// saying why -- the reason its starter gave, a bank it signs for no
    /// policy, a TPM's purpose -- and nothing is signed.
    #[test]
    fn what_the_signer_holds_no_key_for_is_refused_saying_why() {
        let keys = Keys::new(
            Err("no db key here".to_owned()),
            Err("no policy key".to_owned()),
        );
        for request in [
            Request::DbCertificate,
            Request::ModuleCertificate,
            Request::SignAuthenticode { length: 0 },
            Request::SignModule { length: 0 },
        ] {
            assert_eq!(
                keys.answer(request),
                Answer::Refused("no db key here".to_owned())
            );
        }
        for request in [
            Request::PolicyPublic,
            Request::ReadyPolicyPublic,
            Request::SignPolicy {
                length: 0,
                banks: Banks::sha256(),
            },
            ready_policy_of(0, true),
        ] {
            assert_eq!(
                keys.answer(request),
                Answer::Refused("no policy key".to_owned())
            );
        }
        let pair = Request::PairSsh {
            name: "ssh-nick".to_owned(),
            comment: String::new(),
        };
        let unkept = keys.answer(pair.clone());
        assert!(
            matches!(&unkept, Answer::Refused(why) if why.contains("no directory of the machine's keys")),
            "{unkept:?}"
        );
        let keys = keys.keeping(Err("kept nowhere".to_owned()));
        assert_eq!(
            keys.answer(pair),
            Answer::Refused("kept nowhere".to_owned())
        );
        let held = Keys::of_a_test_run().expect("a test run's");
        let named = held.answer(Request::PairSsh {
            name: "ssh-../x".to_owned(),
            comment: String::new(),
        });
        assert!(
            matches!(&named, Answer::Refused(why) if why.contains("is not the name of an account's")),
            "{named:?}"
        );
        for banks in [vec![Bank::Sha256, Bank::Sha384], vec![Bank::Sha384]] {
            let banks = Banks::of(banks).expect("banks");
            for request in [
                Request::SignPolicy {
                    length: 0,
                    banks: banks.clone(),
                },
                Request::SignReadyPolicy {
                    length: 0,
                    banks: banks.clone(),
                    pools: false,
                },
            ] {
                let answer = held.answer(request);
                assert!(
                    matches!(&answer, Answer::Refused(why) if why.contains("SHA-256 bank alone")),
                    "{answer:?}"
                );
            }
        }
        for (request, says) in [
            (
                Request::SignBootStart {
                    kept: Vec::new(),
                    start: BootStart {
                        boot: [0; 16],
                        count: 1,
                        epoch_key: Vec::new(),
                    },
                },
                "journal-anchor",
            ),
            (Request::CreateAttestation, "attestation"),
        ] {
            let answer = held.answer(request);
            assert!(
                matches!(&answer, Answer::Refused(why) if why.contains(says)),
                "{answer:?}"
            );
        }
    }

    /// `asked` refused by `keys` -- naming what was to be handed -- where
    /// nothing was handed, a file that can still change, one of another
    /// length; and answered where it was handed sealed, of its length.
    fn read_only_as_handed(keys: &Keys, (request, handed, named): Asked<'_>) {
        use atomos_syscall::fs::MemfdFlags;
        let length = length_of(handed);
        let refused = |file: Option<OwnedFd>, length: u64| {
            keys.answered(request(length), file)
                .map(|_| ())
                .expect_err("refused")
        };
        assert!(matches!(
            refused(None, length),
            super::Error::Unhanded { what } if what == named
        ));
        let writable = std::fs::File::from(
            atomos_syscall::fs::memfd_create("handed", MemfdFlags::ALLOW_SEALING)
                .expect("a file in memory"),
        );
        std::io::Write::write_all(&mut &writable, handed).expect("written");
        assert!(matches!(
            refused(Some(OwnedFd::from(writable)), length),
            super::Error::Unsealed { what } if what == named
        ));
        let null = OwnedFd::from(std::fs::File::open("/dev/null").expect("a file"));
        assert!(matches!(
            refused(Some(null), length),
            super::Error::Unsealed { .. }
        ));
        assert!(matches!(
            refused(Some(in_memory_sealed(handed)), length + 1),
            super::Error::Length { what, length: asked, read }
                if what == named && asked == length + 1 && read == length
        ));
        // Handed as asked: signed.
        assert!(
            keys.answered(request(length), Some(in_memory_sealed(handed)))
                .is_ok()
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: partition, fault-injection.
    /// Oracle: specification (the coordinator's ruling 1 on the
    /// enginesigning review). A module, a UKI's Authenticode and a UKI's
    /// policy are each signed only as the signer read what was handed from
    /// a sealed file of the length asked: nothing handed, a file that can
    /// still be written, one of another length, and no file in memory at
    /// all are refused, saying which -- and nothing is signed.
    #[test]
    fn what_is_signed_is_read_only_from_a_sealed_file_of_its_length() {
        let keys = Keys::of_a_test_run().expect("a test run's");
        let module = atomos_testkit::machine_code::object_of_64_bits(b"a module");
        let public = keys
            .policy(Phase::Moment)
            .expect("held")
            .public_pem()
            .expect("public");
        let image = atomos_testkit::uki::on_systemd_stub("1", &public, "an image");
        let ready = keys
            .policy(Phase::Ready)
            .expect("held")
            .public_pem()
            .expect("public");
        let laid = atomos_image::pcr::laid(ready.clone()).expect("laid");
        let readied = atomos_testkit::uki::with_initrd_on_systemd_stub("1", &ready, &laid);
        let asked: [Asked<'_>; 4] = [
            (
                |length| Request::SignModule { length },
                module.as_slice(),
                "kernel module",
            ),
            (
                |length| Request::SignAuthenticode { length },
                image.as_slice(),
                "UKI",
            ),
            (policy_of, image.as_slice(), "UKI"),
            (
                |length| ready_policy_of(length, true),
                readied.as_slice(),
                "UKI",
            ),
        ];
        for asked in asked {
            read_only_as_handed(&keys, asked);
        }
        // The image's signed attributes, handed as a module: no module.
        let certificate =
            Certificate::read_der(keys.db().expect("held").certificate()).expect("DER");
        let attributes = atomos_image::signed_data::Signatory::of(&certificate)
            .expect("an RSA certificate")
            .authenticode_message(&[3; 32])
            .expect("the attributes");
        assert!(matches!(
            keys.answered(
                Request::SignModule {
                    length: length_of(&attributes)
                },
                Some(in_memory_sealed(&attributes))
            ),
            Err(super::Error::SecureBoot(
                crate::secure_boot::Error::NotAModule(_)
            ))
        ));
        // A digest handed as an image, to be signed as Authenticode or for
        // a policy: no image.
        for request in [
            Request::SignAuthenticode { length: 32 },
            policy_of(32),
            ready_policy_of(32, false),
        ] {
            let refused = keys
                .answered(request, Some(in_memory_sealed(&[3; 32])))
                .map(|_| ())
                .expect_err("refused");
            assert!(
                matches!(
                    refused,
                    super::Error::SecureBoot(crate::secure_boot::Error::Signature(_))
                        | super::Error::PcrPolicy(crate::pcr_policy::Error::Measured(_))
                ),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-BUILD-785. Technique: scenario. Oracle: specification.
    /// Keys answering on a thread answer the build's session in turn, and
    /// the thread ends with the session.
    #[test]
    fn keys_on_a_thread_answer_the_session_until_it_ends() {
        let keys = Keys::of_a_test_run().expect("a test run's");
        let session = keys.on_a_thread().expect("a thread");
        let certificate = session
            .ask(&Request::DbCertificate)
            .expect("answered")
            .certificate()
            .expect("a certificate");
        let read = Certificate::read_der(&certificate).expect("DER");
        assert_eq!(
            read.subject_common_name().as_deref(),
            Some("atomos test run")
        );
        assert!(matches!(
            session.ask(&Request::PolicyPublic),
            Ok(Answer::Public(public)) if public.starts_with(b"-----BEGIN PUBLIC KEY-----")
        ));
    }
}
