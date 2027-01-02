// SPDX-License-Identifier: Apache-2.0

//! The operations of each purpose, done against the TPM. The journal's
//! anchor key is made again from its template at each use and kept
//! nowhere; every other key is kept by its caller as the TPM marshalled it,
//! and held to its purpose's kind and attributes before it is used
//! (`atomos_tpm`): a kept key of one purpose is refused as another's.
//!
//! **The brake log's checkpoint key** (decision 0097): made for Setup's
//! installation unit alone, which the admissions hold to
//! (`atomos_signer::admission::INSTALLATION`, D-20261227-1526-11), and
//! signing the brake log's checkpoints alone, whose note the signer writes
//! itself from the typed fields ([`atomos_tpm::checkpoint::message`]). No
//! program asks for it yet: the brake log's move onto it is
//! 01-brakestateless's (item 4).
//!
//! **The attestation key** (roadmap M18.4): made under the storage parent,
//! and quoting the PCRs asked for over the qualifying data a verifier gave
//! -- a quote says the TPM's state truly, whoever asked.
//!
//! **The journal's anchor key** (roadmap M4.123, requirement R1): bound to
//! the moment of decision 0065 -- the image's PCR-policy key, PCR 7 as it is
//! and PCR 12 at noughts -- and used in it alone. The moment is the one
//! `atomos-init` handed on: the image's PCR public key and its signature of
//! PCR 11 under `/run/systemd`. A boot's start is signed only for the boot
//! this is, as systemd hands it on ([`atomos_signer::BOOT`]): a request for
//! another boot's ID is refused before the TPM is asked.
//!
//! The anchor key is a primary of the owner hierarchy, which each operation
//! makes again from its template (`atomos_tpm::key::template`) -- one
//! `TPM2_CreatePrimary`, counted on swtpm by `atomos-tpm`'s oracle, where a
//! kept key was one `TPM2_Load` -- and lets go of: nothing of it lies
//! outside the TPM between boots (vaultcentral's rule of row 17, under
//! D-20261231-1922). Its caller keeps its public half and its name, no
//! secret; a check and a signature name the key meant, and are refused where
//! the key this moment makes is named otherwise, a name that cannot be the
//! key's before the TPM is asked. Its cost, the choice of a primary over a
//! persistent handle, and its form on a TPM whose owner hierarchy is closed:
//! docs/boot/tpm.md, "The journal's anchor key".
//!
//! **Its rotation is a new template.** The template is the key's identity:
//! its attributes, its curve, its policy and its `unique`
//! (`atomos_tpm::key::UNIQUE`, whose generation is raised to rotate it).
//! So a change of its policy is a rotation: the anchor's move under the
//! allowed PCR 7 branch (06-setupseals2), a policy bound to `TPM2_Sign`
//! alone (03-sealer's weighing of `PolicyCommandCode`), a new image
//! PCR-policy key or another Secure Boot state each make another key,
//! whose public half the journal anchors anew; the old key is not lost but
//! no longer made, as no template names it.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
// The image's signature of PCR 11 and its PCR public key, as `atomos-init`
// hands them on.
use atomos_image_names::policy::{KEY as POLICY_KEY, SIGNATURE};
use atomos_signer::message;
use atomos_signer::protocol::{Answer, BootStart, Curve, KeyPublic, Request};
use atomos_syscall_process::bounded;
use atomos_tpm::key::{self, KeyBlob};
use atomos_tpm::parent::{self, StorageParent};
use atomos_tpm::policy::{Moment, PolicyKey, SignedPolicy};
use atomos_tpm::{attestation, checkpoint};

/// The machine the operations are done on: its TPM, the root its files
/// are read under, and the boot it runs.
#[derive(Debug, Clone)]
pub struct Machine {
    /// Which TPM is asked.
    device: Device,
    /// Where `/run` is read: `/` on a machine.
    root: PathBuf,
    /// The boot this is, as systemd says it (`%b`): `None` where it was not
    /// handed on.
    boot: Option<String>,
}

atomos_error::error! {
    /// Why an operation was not done, said as the refusal the caller is given.
    #[derive(Debug)]
    pub enum Refusal {
        /// The TPM, the moment or the kept key refused.
        #[error(transparent)]
        Tpm(#[from] atomos_tpm::Error),
        /// A file of the moment could not be read.
        #[error("{path} could not be read: {why}")]
        Unread {
            /// The file.
            path: String,
            /// What the kernel said.
            why: std::io::Error,
        },
        /// The start asked for is no message of the protocol's.
        #[error(transparent)]
        Unsigned(#[from] atomos_signer::protocol::Unread),
        /// Which boot this is was not handed on.
        #[error(
            "which boot this is was not handed on in {variable}: a boot's start is signed in that boot alone"
        )]
        Unbooted {
            /// Where it is handed on.
            variable: &'static str,
        },
        /// The boot asked for is not this one.
        #[error(
            "the boot asked for is {asked}, and this boot is {running}: a boot's start is signed in that boot alone"
        )]
        AnotherBoot {
            /// The boot asked for.
            asked: String,
            /// This one.
            running: String,
        },
        /// A purpose whose key the device signer does not hold: a build's,
        /// which the signer that answers a build holds (roadmap M15.155).
        #[error(
            "the device signer holds no key of the purpose {purpose}: that is a build's, answered by \
             the signer beside the build"
        )]
        NotHeld {
            /// The purpose's word.
            purpose: &'static str,
        },
        /// A purpose whose keys this signer does not hold: a TLS key in a TPM
        /// is a usage key, which only an approved act makes. An interim: it
        /// stands until M18.32's device half makes a device's TLS key a usage
        /// key under decision 0291's policy (REQ-TPM-35).
        #[error(
            "this signer holds no key of the purpose {purpose}: a TLS key in the TPM is a usage key, \
             made and held under an approved act's policy"
        )]
        Unheld {
            /// The purpose's word.
            purpose: &'static str,
        },
    }
}

impl Machine {
    /// This machine: its TPM on the kernel's resource manager, its files
    /// under `/`, its boot as its unit hands it on
    /// ([`atomos_signer::BOOT`]).
    #[must_use]
    pub fn this() -> Self {
        Self::new(
            Device::Kernel,
            PathBuf::from("/"),
            std::env::var(atomos_signer::BOOT).ok(),
        )
    }

    /// The machine whose TPM is `device`, whose files are under `root`, and
    /// that runs `boot`, as systemd says a boot's identifier (`%b`).
    #[must_use]
    pub fn new(device: Device, root: PathBuf, boot: Option<String>) -> Self {
        Self { device, root, boot }
    }

    /// `request` done.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] the caller is told.
    pub fn done(&self, request: &Request) -> Result<Answer, Refusal> {
        // What can be refused without the TPM is refused first: a kept key
        // or a name that is none, a message that is none.
        match request {
            Request::CreateJournalAnchor => self.anchored(Asked::Create),
            Request::CheckJournalAnchor { name } => self.anchored(Asked::Check(key::named(name)?)),
            Request::SignBootStart { name, start } => {
                // A name that is none, another boot, or a moment not handed
                // on: refused before the TPM is asked.
                let name = key::named(name)?;
                self.this_boot(start)?;
                self.anchored(Asked::Sign {
                    name,
                    message: message::boot_start(start)?,
                    signature: Self::read(&self.handed(SIGNATURE))?,
                })
            }
            Request::CreateBrakeCheckpoint => {
                let (mut tpm, parent) = self.opened()?;
                let (blob, public) = checkpoint::create(&mut tpm, &parent)?;
                Ok(Answer::Created {
                    kept: blob.to_bytes(),
                    public: answered(public),
                })
            }
            Request::SignCheckpoint { kept, checkpoint } => {
                let kept = KeyBlob::read(kept)?;
                let head = checkpoint.checked()?;
                let message = checkpoint::message(head.size, head.root, head.anchored, head.pruned);
                let (mut tpm, parent) = self.opened()?;
                Ok(Answer::Signed(checkpoint::sign(
                    &mut tpm, &parent, &kept, &message,
                )?))
            }
            Request::CreateAttestation => {
                let (mut tpm, parent) = self.opened()?;
                let (blob, _) = attestation::create(&mut tpm, &parent)?;
                let area = attestation::area(&blob)?
                    .marshalled_sized()
                    .map_err(atomos_tpm::Error::from)?;
                Ok(Answer::Attesting {
                    kept: blob.to_bytes(),
                    area,
                })
            }
            Request::Quote {
                kept,
                pcrs,
                qualifying,
            } => {
                let kept = KeyBlob::read(kept)?;
                let (mut tpm, parent) = self.opened()?;
                let quoted =
                    attestation::quote(&mut tpm, &parent, &kept, &pcrs.numbers(), qualifying)?;
                Ok(Answer::Quoted {
                    attested: quoted.attested,
                    signature: quoted.signature,
                })
            }
            Request::DbCertificate
            | Request::SignAuthenticode { .. }
            | Request::ModuleCertificate
            | Request::SignModule { .. }
            | Request::PolicyPublic
            | Request::SignPolicy { .. }
            | Request::PairSsh { .. }
            | Request::ReadyPolicyPublic
            | Request::SignReadyPolicy { .. } => Err(Refusal::NotHeld {
                purpose: request.operation().purpose().word(),
            }),
            Request::SignCertificateVerify { .. } | Request::SignCertificateVerify12 { .. } => {
                Err(Refusal::Unheld {
                    purpose: request.operation().purpose().word(),
                })
            }
        }
    }

    /// The TPM opened, and the storage parent taken in it.
    fn opened(&self) -> Result<(Tpm, StorageParent), Refusal> {
        let mut tpm = Tpm::open(self.device).map_err(atomos_tpm::Error::from)?;
        let parent = parent::take(&mut tpm)?;
        Ok((tpm, parent))
    }

    /// An operation of the journal's anchor key done, in the moment the
    /// image's PCR-policy key binds it to.
    fn anchored(&self, asked: Asked<'_>) -> Result<Answer, Refusal> {
        let policy_key = self.policy_key()?;
        let (mut tpm, parent) = self.opened()?;
        let moment = Moment::of(&mut tpm, policy_key)?;
        match asked {
            Asked::Create => Ok(anchor(key::create(&mut tpm, &parent, &moment)?)),
            Asked::Check(name) => Ok(anchor(key::check(&mut tpm, &parent, &moment, name)?)),
            Asked::Sign {
                name,
                message,
                signature,
            } => {
                let pcr_11 = tpm
                    .pcrs(&atomos_tpm::policy::pcrs(
                        atomos_init_interface::sealed_key::POLICED,
                    ))
                    .map_err(atomos_tpm::Error::from)?;
                let signed = SignedPolicy::read(&signature, moment.key(), pcr_11.first())?;
                Ok(Answer::Signed(key::sign(
                    &mut tpm, &parent, &moment, &signed, name, &message,
                )?))
            }
        }
    }

    /// The image's PCR-policy key, as `atomos-init` handed it on.
    fn policy_key(&self) -> Result<PolicyKey, Refusal> {
        Ok(PolicyKey::read(&Self::read(&self.handed(POLICY_KEY))?)?)
    }

    /// Where `atomos-init` handed on `file`, one of
    /// [`atomos_image_names::policy::FILES`].
    fn handed(&self, file: &str) -> PathBuf {
        self.root.join(atomos_init_interface::policy::TO).join(file)
    }

    /// The bytes of `path`, a file of the moment's: at most what the
    /// largest signature is, read through the one bounded read
    /// (`atomos_syscall_process::bounded`), and a longer file refused.
    fn read(path: &Path) -> Result<Vec<u8>, Refusal> {
        let unread = |why| Refusal::Unread {
            path: path.display().to_string(),
            why,
        };
        let most = u64::try_from(atomos_tpm::policy::LARGEST_SIGNATURE).unwrap_or(u64::MAX);
        let file = std::fs::File::open(path).map_err(unread)?;
        bounded::read(file, most).map_err(|error| unread(error.into()))
    }

    /// `start` held to this boot, as systemd names it.
    fn this_boot(&self, start: &BootStart) -> Result<(), Refusal> {
        let running = self
            .boot
            .as_deref()
            .map(|boot| boot.trim().to_ascii_lowercase().replace('-', ""))
            .ok_or(Refusal::Unbooted {
                variable: atomos_signer::BOOT,
            })?;
        let asked = atomos_hexadecimal::encode(start.boot);
        if running != asked {
            return Err(Refusal::AnotherBoot { asked, running });
        }
        Ok(())
    }
}

/// A request read as far as it is without the TPM.
enum Asked<'a> {
    /// Make the anchor key.
    Create,
    /// Hold the anchor key this moment makes to the name given.
    Check(&'a [u8]),
    /// Sign a boot's start by the anchor key of the name given, the
    /// image's signature of PCR 11 read.
    Sign {
        /// The anchor key's name.
        name: &'a [u8],
        /// What is signed: the message the signer builds.
        message: Vec<u8>,
        /// systemd-measure's JSON, as `atomos-init` handed it on.
        signature: Vec<u8>,
    },
}

/// The anchor key `made` as the protocol answers it.
fn anchor(made: key::Anchor) -> Answer {
    Answer::Anchor {
        public: answered(made.public),
        area: made.area,
    }
}

/// `public` as the protocol answers it.
fn answered(public: key::Public) -> KeyPublic {
    KeyPublic {
        curve: match public.curve {
            atomos_cryptography::public_key::Curve::P256 => Curve::P256,
            atomos_cryptography::public_key::Curve::P384 => Curve::P384,
        },
        spki: public.spki,
        name: public.name,
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tpm::Device;
    use atomos_signer::protocol::{BootStart, CheckpointHead, Curve, KeyPublic, Pcrs, Request};

    use super::{Machine, POLICY_KEY, Refusal, SIGNATURE};

    /// A machine whose files are under a directory of the test's own -- the
    /// image's PCR public key handed on where `key` says so, this boot
    /// `5a...`, where `booted` -- and whose TPM refuses every connection.
    fn machine(
        key: bool,
        booted: bool,
    ) -> (
        Machine,
        atomos_testkit::shallow::Directory,
        std::os::fd::OwnedFd,
    ) {
        let root = atomos_testkit::shallow::directory("signer").expect("a directory");
        let handed = root.path().join(atomos_init_interface::policy::TO);
        std::fs::create_dir_all(&handed).expect("a directory");
        if key {
            std::fs::write(
                handed.join(POLICY_KEY),
                include_bytes!("../tests/fixtures/policy-key/image.pem"),
            )
            .expect("written");
            std::fs::write(handed.join(SIGNATURE), b"{}").expect("written");
        }
        let (held, at) = atomos_testkit::listening::refusing();
        let machine = Machine::new(
            Device::Emulator { port: at.port() },
            root.path().to_owned(),
            booted.then(|| "5A".repeat(16)),
        );
        (machine, root, held)
    }

    /// A boot's start of `boot`, by the anchor key named `name`.
    fn sign(boot: [u8; 16], name: Vec<u8>) -> Request {
        Request::SignBootStart {
            name,
            start: BootStart {
                boot,
                count: 1,
                epoch_key: vec![1; 32],
            },
        }
    }

    /// Two marshalled halves of one byte each: framed as a kept key is.
    fn framed() -> Vec<u8> {
        vec![0, 1, 0xaa, 0, 1, 0xbb]
    }

    /// An anchor key's name as the TPM gives one: SHA-256's identifier and
    /// a digest.
    fn named() -> Vec<u8> {
        [&[0, 0x0b][..], &[0x5c; 32]].concat()
    }

    /// A checkpoint of four leaves, pruned below `pruned` where given.
    fn head(pruned: Option<u64>) -> CheckpointHead {
        CheckpointHead {
            size: 4,
            root: [7; 32],
            anchored: Some(3),
            pruned,
        }
    }

    /// Verifies: REQ-TPM-32, REQ-TPM-31, REQ-TPM-5. Technique: partition.
    /// Oracle: specification. A kept key that is none, and a checkpoint no
    /// reader of the log takes, are refused before the TPM is asked.
    #[test]
    fn a_brake_checkpoint_or_a_quote_that_is_none_is_refused_before_the_tpm_is_asked() {
        let (machine, _root, _held) = machine(true, true);
        for request in [
            Request::SignCheckpoint {
                kept: vec![0, 9, 1],
                checkpoint: head(None),
            },
            Request::Quote {
                kept: vec![0, 9, 1],
                pcrs: Pcrs::of(&[7]).expect("a selection"),
                qualifying: Vec::new(),
            },
        ] {
            let refused = machine.done(&request).expect_err("refused");
            assert!(
                matches!(refused, Refusal::Tpm(atomos_tpm::Error::Unread(_))),
                "{refused:?}"
            );
        }
        let refused = machine
            .done(&Request::SignCheckpoint {
                kept: framed(),
                checkpoint: head(Some(5)),
            })
            .expect_err("refused");
        assert!(
            matches!(
                refused,
                Refusal::Unsigned(atomos_signer::protocol::Unread::Pruned { pruned: 5, size: 4 })
            ),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-TPM-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_boot_s_start_for_another_boot_is_refused_naming_both_before_the_tpm_is_asked() {
        let (machine, _root, _held) = machine(true, true);
        let refused = machine
            .done(&sign([0x11; 16], named()))
            .expect_err("refused");
        assert!(
            matches!(
                &refused,
                Refusal::AnotherBoot { asked, running }
                    if *asked == "11".repeat(16) && *running == "5a".repeat(16)
            ),
            "{refused:?}"
        );
        assert!(
            refused.to_string().contains("signed in that boot alone"),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-TPM-39, REQ-TPM-8. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_name_that_cannot_be_the_anchor_key_s_is_refused_before_the_tpm_is_asked() {
        let (machine, _root, _held) = machine(true, true);
        for name in [
            Vec::new(),
            vec![0, 0x0b, 1],
            [&[0, 0x0c][..], &[0x5c; 48]].concat(),
        ] {
            for request in [
                Request::CheckJournalAnchor { name: name.clone() },
                sign([0x5a; 16], name.clone()),
            ] {
                let refused = machine.done(&request).expect_err("refused");
                assert!(
                    matches!(refused, Refusal::Tpm(atomos_tpm::Error::NotTheKey { .. })),
                    "{refused:?}"
                );
            }
        }
    }

    /// Verifies: REQ-TPM-8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_moment_not_handed_on_is_refused_naming_its_file() {
        let (machine, _root, _held) = machine(false, true);
        for request in [Request::CreateJournalAnchor, sign([0x5a; 16], named())] {
            let refused = machine.done(&request).expect_err("refused");
            assert!(
                matches!(
                    &refused,
                    Refusal::Unread { path, .. }
                        if path.ends_with(POLICY_KEY) || path.ends_with(SIGNATURE)
                ),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-TPM-8. Technique: boundary value, a moment's file one
    /// byte past the largest signature. Oracle: specification -- refused as
    /// unread, naming its file, never cut to the bound.
    #[test]
    fn a_moment_longer_than_the_largest_signature_is_refused_naming_its_file() {
        let (machine, root, _held) = machine(true, true);
        std::fs::write(
            root.path()
                .join(atomos_init_interface::policy::TO)
                .join(POLICY_KEY),
            vec![b'#'; atomos_tpm::policy::LARGEST_SIGNATURE + 1],
        )
        .expect("written");
        let refused = machine
            .done(&Request::CreateJournalAnchor)
            .expect_err("refused");
        assert!(
            matches!(
                &refused,
                Refusal::Unread { path, why }
                    if path.ends_with(POLICY_KEY)
                        && why.kind() == std::io::ErrorKind::InvalidData
            ),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-TPM-6. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_tpm_that_does_not_answer_is_refused_as_unreached() {
        let (machine, _root, _held) = machine(true, true);
        for request in [
            Request::CreateJournalAnchor,
            Request::CheckJournalAnchor { name: named() },
            sign([0x5a; 16], named()),
            Request::CreateBrakeCheckpoint,
            Request::SignCheckpoint {
                kept: framed(),
                checkpoint: head(Some(2)),
            },
            Request::CreateAttestation,
            Request::Quote {
                kept: framed(),
                pcrs: Pcrs::of(&[7, 11]).expect("a selection"),
                qualifying: vec![1; 32],
            },
        ] {
            let refused = machine.done(&request).expect_err("refused");
            assert!(
                matches!(
                    refused,
                    Refusal::Tpm(atomos_tpm::Error::Tpm(
                        atomos_cryptography::tpm::Error::Unreached { .. }
                    ))
                ),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-BUILD-785. Technique: partition. Oracle: specification
    /// (atomos-signer's table: purposes 4 to 6, 10 and 11 are a build's). Every
    /// operation of a build's purpose is refused naming its purpose, before
    /// any TPM is asked: the device signer holds none of a build's keys.
    #[test]
    fn a_build_s_purpose_is_refused_naming_it_and_no_tpm_is_asked() {
        // No TPM answers here: a refusal of the TPM's would say so.
        let (machine, _root, _held) = machine(true, true);
        let policy = Request::SignPolicy {
            length: 3,
            banks: atomos_signer::protocol::Banks::sha256(),
        };
        for (request, purpose) in [
            (Request::DbCertificate, "secure-boot-db"),
            (Request::SignAuthenticode { length: 1 }, "secure-boot-db"),
            (Request::ModuleCertificate, "kernel-module"),
            (Request::SignModule { length: 2 }, "kernel-module"),
            (Request::PolicyPublic, "pcr-policy"),
            (policy, "pcr-policy"),
            (
                Request::PairSsh {
                    name: "ssh-nick".to_owned(),
                    comment: String::new(),
                },
                "machine-key",
            ),
            (Request::ReadyPolicyPublic, "pcr-policy-ready"),
            (
                Request::SignReadyPolicy {
                    length: 4,
                    banks: atomos_signer::protocol::Banks::sha256(),
                    pools: true,
                },
                "pcr-policy-ready",
            ),
        ] {
            let refused = machine.done(&request).expect_err("refused");
            assert!(
                matches!(refused, Refusal::NotHeld { purpose: said } if said == purpose),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-TPM-8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_boot_s_start_where_the_boot_was_not_handed_on_is_refused_before_the_tpm_is_asked() {
        let (machine, _root, _held) = machine(true, false);
        let refused = machine
            .done(&sign([0x5a; 16], named()))
            .expect_err("refused");
        assert!(
            matches!(
                refused,
                Refusal::Unbooted {
                    variable: atomos_signer::BOOT
                }
            ),
            "{refused:?}"
        );
        assert!(refused.to_string().contains("ATOMOS_BOOT"), "{refused:?}");
    }

    /// Verifies: REQ-TPM-6, REQ-TPM-8. Technique: partition. Oracle: specification.
    #[test]
    fn this_machine_is_the_kernel_s_tpm_files_under_the_root_and_the_boot_its_unit_hands_on() {
        let machine = Machine::this();
        assert_eq!(machine.device, Device::Kernel);
        assert_eq!(machine.root, std::path::PathBuf::from("/"));
        assert_eq!(machine.boot, std::env::var(atomos_signer::BOOT).ok());
    }

    /// Verifies: REQ-TPM-7. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_key_s_curve_is_answered_as_the_protocol_names_it() {
        use atomos_cryptography::public_key::Curve as Made;
        for (made, said) in [(Made::P256, Curve::P256), (Made::P384, Curve::P384)] {
            let public = atomos_tpm::key::Public {
                curve: made,
                spki: vec![1, 2],
                name: vec![3],
            };
            assert_eq!(
                super::answered(public),
                KeyPublic {
                    curve: said,
                    spki: vec![1, 2],
                    name: vec![3],
                }
            );
        }
    }

    /// Verifies: REQ-TPM-35. Technique: exhaustive. Oracle: specification.
    /// The device signer holds no TLS key: each TLS request is refused,
    /// naming its purpose, before the TPM is asked.
    #[test]
    fn a_tls_request_is_refused_naming_its_purpose() {
        use atomos_cryptography::tls::forwarding::{Role, SignatureDigest, TranscriptHash};
        let (machine, _root, _held) = machine(true, true);
        for (request, purpose) in [
            (
                Request::SignCertificateVerify {
                    role: Role::Server,
                    kept: vec![1],
                    transcript: TranscriptHash::Sha256([2; 32]),
                },
                "tls-server",
            ),
            (
                Request::SignCertificateVerify {
                    role: Role::Client,
                    kept: vec![1],
                    transcript: TranscriptHash::Sha384([2; 48]),
                },
                "tls-client",
            ),
            (
                Request::SignCertificateVerify12 {
                    kept: vec![1],
                    server: "radius.example".to_owned(),
                    digest: SignatureDigest::Sha256,
                    messages: vec![1],
                },
                "eap-tls-client",
            ),
        ] {
            let refused = machine.done(&request).expect_err("refused");
            let said = atomos_error::said(&refused);
            assert!(
                matches!(refused, Refusal::Unheld { purpose: named } if named == purpose),
                "{said}"
            );
            assert!(
                said.starts_with(&format!(
                    "this signer holds no key of the purpose {purpose}:"
                )),
                "{said}"
            );
        }
    }
}
