// SPDX-License-Identifier: Apache-2.0

//! Mozilla's content signatures, verified as Firefox verifies them: the
//! signature autograph makes for a document Mozilla publishes -- its Remote
//! Settings' changesets among them, which carry the revocations of
//! Mozilla's root program (D-20261227-1555-6; roadmap M4.270) -- by a
//! key whose certificate a URL beside the signature serves, and whose chain
//! ends at a root the verifier holds, never at one the document's server
//! names (Firefox's `ContentSignatureVerifier.cpp` and `AppTrustDomain.cpp`,
//! mozilla-central 652e50498933 of 2026-12-27).
//!
//! [`verify`] takes the message, the signature, the chain as its URL serves
//! it -- PEM, the signer's certificate first -- the signer's name the
//! caller expects, the [`Root`] and the moment to judge the chain at, and
//! holds them to these checks, each refusal by its own [`Unverified`]:
//!
//! 1. the chain verifies to the root at the moment, by OpenSSL -- every
//!    certificate valid then, each signature, `basicConstraints` and path
//!    lengths, at OpenSSL's security level 2 ([`crate::certificate::verify`])
//!    -- the served certificates after the first only as candidates for
//!    the path, a root among them no anchor, and a certificate that holds
//!    an extension twice, or one OpenSSL cannot decode, no part of any
//!    path -- and the chain OpenSSL found valid is asked of the program's
//!    revocation source as every chain atomos verifies is
//!    ([`crate::tls::revocation::Checked`]; decision 0415 item 5), its root
//!    taken as one that may be public: every certificate of it by OneCRL
//!    and the signer's by CRLite -- as Firefox's `CSTrustDomain` asks
//!    Mozilla's list of revoked intermediates of a signer's chain, by the
//!    reading of its source this check's brief cites, not read again here
//!    --; a chain revoked, or one the check cannot describe, is refused by
//!    its own [`Unverified::Revoked`];
//! 2. the signer's certificate is no authority's -- its `basicConstraints`
//!    does not say `cA` (RFC 5280, 4.2.1.9) -- as Firefox's path building
//!    holds the first certificate to an end entity's, and it names the
//!    purpose of code signing (RFC 5280, 4.2.1.12, `id-kp-codeSigning`),
//!    which Firefox asks of every path it builds; and no served certificate
//!    above it names purposes without it -- an extended key usage not
//!    read names none, though no certificate of a chain verified at 1.
//!    holds one;
//! 3. a DNS name of its `subjectAltName` is the signer's name, as the
//!    caller expects it -- exactly, ASCII's case aside: no wildcard and no
//!    common name stand for it, stricter than Firefox's host name check,
//!    which would take a wildcard that Mozilla issues none of;
//! 4. its key is ECDSA's on P-384;
//! 5. the signature is base64url without padding (RFC 4648, section 5) of
//!    96 bytes, the integers `r` and `s` of 48 bytes each, big-endian, as
//!    autograph writes them, and ECDSA over SHA-384 of [`PREFIX`] and the
//!    message verifies with that key -- by [`Certificate::verifies`], the
//!    one verification of a signature someone else made, held to the
//!    floor of the policy's [`Purpose::ForeignSignatures`], whose refusal
//!    is said by name ([`Unverified::Unverifiable`]), never judged.
//!
//! Where they part from Firefox's: the signer's name is matched more
//! strictly (3.). The list a signer's chain is judged by is the one the
//! machine holds: a list fetched is judged by the list before it, which
//! stays until the new one is verified, and a machine with none judges by
//! what it has and refuses nothing for want of one (decision 0415 item 7).
//!
//! Which documents are whose -- the signer's name of a collection, the
//! moment a changeset is of -- is the reader's, `atomos-feeds`'s; this
//! module verifies bytes. The scheme is Mozilla's, dictated to every
//! client of its documents: the standing exception EX-5 ([`crate::policy`]).
//!
//! [`Purpose::ForeignSignatures`]: crate::policy::Purpose::ForeignSignatures

use std::fmt;

use atomos_openssl::error::ErrorStack;
use atomos_openssl::nid::Nid;

use crate::Refused;
use crate::certificate::{self, Algorithm, Certificate, Unverifiable};
use crate::digest::Sha2;
use crate::key::Kind;
use crate::tls::revocation::{Authority, Checked};

/// What every content signature is taken over before its message: a domain
/// of its own, so that no signature over other bytes is one of a document
/// (Firefox's `kPREFIX`).
pub const PREFIX: &[u8] = b"Content-Signature:\x00";

/// How long a signature is, in bytes: `r` and `s` of P-384, each as long as
/// the curve's order.
pub const LENGTH: usize = 96;

/// The root of Mozilla's production signers, Firefox's
/// `ContentSignatureProdRoot` (`security/manager/ssl/content-signature-prod.pem`
/// at mozilla-central 652e50498933, byte for byte): `root-ca-production-amo`,
/// RSA-4096, valid from 2024-02-01 to 2200-12-03, its DER's SHA-256
/// `c8a80e9afaef4e219b6fb5d7a71d0f101223bac5001ac28f9b0d43dc59a106db` --
/// the root the chains Mozilla serves end at, compared on 2026-12-28. It
/// changes with an image alone.
const MOZILLA_PRODUCTION: &[u8] =
    include_bytes!("../data/content-signature/mozilla-production-root.pem");

/// The root a signer's chain must end at: its certificate.
#[derive(Debug, Clone)]
pub struct Root(Certificate);

impl Root {
    /// Mozilla's production root, which Firefox holds every content
    /// signature of Mozilla's to.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL cannot read the certificate the crate
    /// carries, which its tests read.
    pub fn mozilla_production() -> Result<Self, Refused> {
        Certificate::read_pem(MOZILLA_PRODUCTION).map(Self)
    }

    /// The root that `pem`, one certificate in PEM, is: where the signer
    /// held to is another than Mozilla's production signers -- a test
    /// world's own, whose fetcher is held to the root its signer chains to.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL reads no certificate in `pem`.
    pub fn read_pem(pem: &[u8]) -> Result<Self, Refused> {
        Certificate::read_pem(pem).map(Self)
    }

    /// The SHA-256 of its DER: how Firefox and this crate's tests name it.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not write it.
    pub fn fingerprint(&self) -> Result<[u8; 32], Refused> {
        self.0.fingerprint()
    }
}

/// Why a content signature is not taken: each check of [`verify`] that
/// fails, in its order.
#[derive(Debug, thiserror::Error)]
pub enum Unverified {
    /// The chain served is no certificate in PEM, or none at all.
    #[error("the chain served beside the signature is not read as certificates in PEM")]
    NoChain(#[source] Refused),
    /// The chain does not verify to the root at the moment judged: a
    /// certificate expired or not yet valid, a signature or an authority
    /// that does not hold, another root.
    #[error("the signer's chain does not verify to the root it must end at")]
    Untrusted(#[source] certificate::Unverified),
    /// The chain verifies to the root, and the revocation source says a
    /// certificate of it is revoked ([`certificate::Unverified::Revoked`]),
    /// or it could not be described to the source, or is revoked and its
    /// leaf's serial could not be read
    /// ([`certificate::Unverified::Unjudged`]).
    #[error("the signer's chain is refused by the revocation check")]
    Revoked(#[source] certificate::Unverified),
    /// The signer's certificate is an authority's: its `basicConstraints`
    /// says `cA`.
    #[error(
        "the signer's certificate {subject:?} is an authority's (basicConstraints cA), which \
         no content signer's is"
    )]
    Authority {
        /// The certificate's subject, by its common name.
        subject: String,
    },
    /// The signer's certificate names no purpose of code signing, or a
    /// certificate above it names purposes without it.
    #[error(
        "the certificate {subject:?} of the signer's chain is not for code signing \
         (id-kp-codeSigning), which every content signer's is"
    )]
    Purpose {
        /// The certificate's subject, by its common name.
        subject: String,
    },
    /// The signer's certificate is not the signer's whose documents these
    /// are.
    #[error("the signer's certificate is not {signer}'s: it names {names}")]
    Signer {
        /// The signer's name the caller expects.
        signer: String,
        /// The DNS names its certificate holds.
        names: Names,
    },
    /// The signer's certificate's DNS names are not read: one holds a NUL
    /// or a byte past 0x7F, which no `dNSName` does (RFC 5280, 4.2.1.6).
    #[error("the signer's certificate's DNS names cannot be read")]
    NameUnreadable(#[source] Refused),
    /// The signer's key is not ECDSA's on P-384.
    #[error("the signer's key is no ECDSA key on P-384, which every content signature is made by")]
    Key,
    /// The signature is not base64url of [`LENGTH`] bytes.
    #[error(
        "the signature is not base64url without padding of {LENGTH} bytes, \
         its r and s on P-384: it is {length} characters"
    )]
    Encoding {
        /// How many characters it is.
        length: usize,
    },
    /// The signature does not verify over the message with the signer's
    /// key: the message or the signature changed.
    #[error("the signature does not verify over the message with the signer's key")]
    Signature,
    /// The one verification of a signature someone else made did not
    /// judge it: the key beneath the policy's floor, or refused by
    /// OpenSSL.
    #[error("the signature is not judged by the floor of signatures someone else made")]
    Unverifiable(#[source] Unverifiable),
}

/// The DNS names a certificate holds, as a refusal says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names(pub Vec<String>);

impl fmt::Display for Names {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return formatter.write_str("no DNS name");
        }
        formatter.write_str(&self.0.join(", "))
    }
}

/// Whether `signature`, base64url as autograph writes it, is a content
/// signature of `message` by `signer`, whose certificate is the first of
/// `chain` -- PEM, as the signature's `x5u` serves it -- and chains to
/// `root` at `at`, in seconds since 1970, its chain judged for revocation
/// as `checked` says: the five checks this module names, in their order.
///
/// # Errors
///
/// [`Unverified`], the first check that fails.
pub fn verify(
    message: &[u8],
    signature: &str,
    chain: &[u8],
    signer: &str,
    root: &Root,
    at: i64,
    checked: &Checked,
) -> Result<(), Unverified> {
    let served = Certificate::read_pem_chain(chain).map_err(Unverified::NoChain)?;
    let Some((leaf, above)) = served.split_first() else {
        return Err(Unverified::NoChain(Refused::policy("it holds none")));
    };
    let verification = certificate::Verification {
        at: Some(at),
        ..certificate::Verification::default()
    };
    certificate::verify(
        leaf,
        above,
        std::slice::from_ref(&root.0),
        &verification,
        Authority::Public,
        checked,
    )
    .map_err(|unverified| match unverified {
        certificate::Unverified::Chain(_) => Unverified::Untrusted(unverified),
        certificate::Unverified::Revoked { .. } | certificate::Unverified::Unjudged(_) => {
            Unverified::Revoked(unverified)
        }
    })?;
    if leaf.x509.is_authority() {
        return Err(Unverified::Authority {
            subject: leaf.subject_common_name().unwrap_or_default(),
        });
    }
    for (certificate, required) in
        std::iter::once((leaf, true)).chain(above.iter().map(|above| (above, false)))
    {
        match signs_code(certificate) {
            Ok(Some(true)) => {}
            Ok(None) if !required => {}
            Ok(Some(false) | None) | Err(_) => {
                return Err(Unverified::Purpose {
                    subject: certificate.subject_common_name().unwrap_or_default(),
                });
            }
        }
    }
    let names = leaf.dns_names().map_err(Unverified::NameUnreadable)?;
    if !names.iter().any(|name| name.eq_ignore_ascii_case(signer)) {
        return Err(Unverified::Signer {
            signer: signer.to_owned(),
            names: Names(names),
        });
    }
    let key = leaf.public_key().map_err(|_| Unverified::Key)?;
    if key.kind() != Some(Kind::EcdsaP384) {
        return Err(Unverified::Key);
    }
    let raw = crate::base64::decode_url(signature)
        .ok()
        .filter(|raw| raw.len() == LENGTH)
        .ok_or_else(|| Unverified::Encoding {
            length: signature.chars().count(),
        })?;
    // The integers as autograph writes them are what the one verification
    // of a signature someone else made reads; zero for r or s is no
    // signature at all (SEC 1, 4.1.3), one that does not hold.
    let prefixed = [PREFIX, message].concat();
    match leaf.verifies(Algorithm::Ecdsa(Sha2::Sha384), &prefixed, &raw) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Unverified::Signature),
        Err(refused) => Err(Unverified::Unverifiable(refused)),
    }
}

/// Whether `certificate` names the purpose of code signing among those of
/// its extended key usage; `None` where it names no purposes at all, an
/// error where it holds the extension twice or one OpenSSL cannot decode.
fn signs_code(certificate: &Certificate) -> Result<Option<bool>, ErrorStack> {
    Ok(certificate.x509.extended_key_usage()?.map(|purposes| {
        purposes
            .iter()
            .any(|purpose| purpose.nid() == Nid::CODE_SIGN)
    }))
}

#[cfg(test)]
mod tests {
    use super::{LENGTH, Names, PREFIX, Root, Unverified, signs_code, verify};
    use crate::certificate;
    use crate::certificate::tests::issued_below_the_profiles as issue;
    use crate::certificate::{Algorithm, Certificate, Issuer, Request, Role, Serial, Unverifiable};
    use crate::digest::Sha2;
    use crate::key::{Kind, PrivateKey};
    use crate::public_key;
    use crate::tls::revocation::tests::{AS_OF, OneCrlListing, unchecked};
    use crate::tls::revocation::{Description, Roots, Source};

    /// Firefox's own test of content signatures: its files, as
    /// `security/manager/ssl/tests/unit/test_content_signing/` and
    /// `test_signed_apps/xpcshellTestRoot.pem` hold them at mozilla-central
    /// 652e50498933 (2026-12-27), made by its `pycert.py` from the
    /// `.certspec` beside each; and the expectations of
    /// `test_content_signing.js` beside them.
    fn fixture(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/tests/fixtures/content-signature/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).expect("the fixture is there")
    }

    /// Firefox's test name of its OneCRL signer, and of its new tab's.
    const ONECRL: &str = "oneCRL-signer.mozilla.org";
    const NEW_TAB: &str = "remotenewtab.content-signature.mozilla.org";

    /// 2026-01-01 00:00:00 UTC, while Firefox's test certificates are valid
    /// (2024-11-27 to 2027-02-05).
    const AT: i64 = 1_767_225_600;

    /// Firefox's test root.
    fn firefox_root() -> Root {
        Root(Certificate::read_pem(&fixture("xpcshellTestRoot.pem")).expect("a root"))
    }

    /// The chain of Firefox's leaf `leaf` and its intermediate, in PEM.
    fn firefox_chain(leaf: &str) -> Vec<u8> {
        [
            fixture(&format!("content_signing_{leaf}.pem")),
            fixture("content_signing_int.pem"),
        ]
        .join(&b"\n"[..])
    }

    /// Firefox's test document, and its good signature.
    fn document() -> (Vec<u8>, String) {
        let signature = String::from_utf8(fixture("test.txt.signature")).expect("text");
        (fixture("test.txt"), signature.trim().to_owned())
    }

    /// Verifies: REQ-SIGN-222. Technique: differential. Oracle: reference.
    /// The root carried is Firefox's `ContentSignatureProdRoot`, by the
    /// SHA-256 Firefox's file and Mozilla's served chains hold it to.
    #[test]
    fn the_production_root_is_firefox_s() {
        let root = Root::mozilla_production().expect("the root carried reads");
        assert_eq!(
            atomos_hexadecimal::encode(root.fingerprint().expect("its DER")),
            "c8a80e9afaef4e219b6fb5d7a71d0f101223bac5001ac28f9b0d43dc59a106db"
        );
        assert_eq!(
            root.0.subject_common_name().as_deref(),
            Some("root-ca-production-amo")
        );
        assert!(root.0.signed_itself().expect("checked"));
    }

    /// Verifies: REQ-SIGN-222. Technique: partition. Oracle: specification.
    /// A root given in PEM is the certificate it holds -- Firefox's test
    /// root, which its test signers chain to -- and PEM of no certificate
    /// is refused.
    #[test]
    fn a_root_given_is_the_certificate_its_pem_holds() {
        let pem = fixture("xpcshellTestRoot.pem");
        let root = Root::read_pem(&pem).expect("a root");
        assert_eq!(
            root.fingerprint().expect("its DER"),
            firefox_root().fingerprint().expect("its DER")
        );
        let (document, signature) = document();
        verify(
            &document,
            &signature,
            &firefox_chain("onecrl_ee"),
            ONECRL,
            &root,
            AT,
            &unchecked(),
        )
        .expect("Firefox's test document, signed under its test root");
        assert!(Root::read_pem(b"no certificate").is_err());
    }

    /// Verifies: REQ-SIGN-222. Technique: differential. Oracle: reference.
    /// Firefox's good signature verifies with each chain Firefox's test
    /// takes it with, under the signer's name each holds.
    #[test]
    fn firefox_s_good_signature_verifies_with_each_signer_s_chain() {
        let (message, signature) = document();
        let root = firefox_root();
        for (leaf, signer) in [("onecrl_ee", ONECRL), ("remote_newtab_ee", NEW_TAB)] {
            let verified = verify(
                &message,
                &signature,
                &firefox_chain(leaf),
                signer,
                &root,
                AT,
                &unchecked(),
            );
            assert!(verified.is_ok(), "{leaf}: {verified:?}");
        }
        // The signer's name is matched as DNS names are, its case aside.
        let shouted = ONECRL.to_ascii_uppercase();
        assert!(
            verify(
                &message,
                &signature,
                &firefox_chain("onecrl_ee"),
                &shouted,
                &root,
                AT,
                &unchecked()
            )
            .is_ok()
        );
    }

    /// Verifies: REQ-REVOCATION-37. Technique: partition. Oracle: specification.
    /// By decision 0415 item 5, as Firefox holds a signer's chain to
    /// Mozilla's list of revoked intermediates: once OpenSSL found the
    /// chain valid it is asked of the program's source, once -- the
    /// intermediate Firefox's test signer chains through, listed by OneCRL
    /// by its issuer and serial, refuses the signature, naming the signer's
    /// certificate by subject and serial, OneCRL and its moment; the same
    /// chain not listed verifies; and a chain that does not verify asks
    /// nothing.
    #[test]
    fn a_signer_s_chain_whose_intermediate_onecrl_lists_is_refused_naming_it() {
        let (message, signature) = document();
        let root = firefox_root();
        let chain = firefox_chain("onecrl_ee");
        let roots = Roots::read(&fixture("xpcshellTestRoot.pem")).expect("the root");
        let described = Description::presented(&chain, &roots).expect("described");
        let intermediate = described
            .certificates()
            .get(1)
            .expect("the intermediate")
            .issuer_serial;
        let (listing, checked) = OneCrlListing::checked(&[intermediate]);
        let refused =
            verify(&message, &signature, &chain, ONECRL, &root, AT, &checked).expect_err("refused");
        match &refused {
            Unverified::Revoked(certificate::Unverified::Revoked {
                subject,
                serial,
                authority,
                as_of,
            }) => {
                assert_eq!(
                    (subject.as_str(), serial.as_str()),
                    ("ee", "5b1329d427fc465ebe7d221c2c168f558120b4b3")
                );
                assert_eq!((*authority, *as_of), (Source::OneCrl, AS_OF));
            }
            other => panic!("refused as revoked, not {other:?}"),
        }
        assert_eq!(
            atomos_error::said(&refused),
            "the signer's chain is refused by the revocation check: the certificate of ee, \
             serial 5b1329d427fc465ebe7d221c2c168f558120b4b3, or one of its chain, is revoked, as \
             Mozilla's OneCRL said, as of 5 (milliseconds since 1970)"
        );
        assert_eq!(listing.asked(), 1);
        let (unlisted, checked) = OneCrlListing::checked(&[]);
        verify(&message, &signature, &chain, ONECRL, &root, AT, &checked)
            .expect("not listed: taken");
        assert_eq!(unlisted.asked(), 1);
        let production = Root::mozilla_production().expect("root");
        let untrusted = verify(
            &message,
            &signature,
            &chain,
            ONECRL,
            &production,
            AT,
            &checked,
        );
        assert!(
            matches!(untrusted, Err(Unverified::Untrusted(_))),
            "{untrusted:?}"
        );
        assert_eq!(
            unlisted.asked(),
            1,
            "a chain that does not verify is asked nothing"
        );
    }

    /// Verifies: REQ-SIGN-222. Technique: partition, differential. Oracle: reference.
    /// Each of Firefox's refusals is a refusal here, for its cause.
    #[test]
    fn each_of_firefox_s_refusals_is_refused_for_its_cause() {
        let (message, signature) = document();
        let root = firefox_root();
        let chain = firefox_chain("onecrl_ee");
        let checked = unchecked();
        // The production root is not the test chain's.
        assert!(matches!(
            verify(
                &message,
                &signature,
                &chain,
                ONECRL,
                &Root::mozilla_production().expect("root"),
                AT,
                &checked
            ),
            Err(Unverified::Untrusted(_))
        ));
        // Firefox's bad signature.
        let bad = "WqRXFQ7tnlVufpg7A-ZavXvWd2Zln0o4woHBy26C2rUWM4GJke4pE8ecHiXoi-7KnZXty6Pe3s4o3yAIyKDP9jUC52Ek1Gq25j_X703nP5rk5gM1qz5Fe-qCWakPPl6L";
        assert!(matches!(
            verify(&message, bad, &chain, ONECRL, &root, AT, &checked),
            Err(Unverified::Signature)
        ));
        // A key on P-256, and an RSA key.
        for leaf in ["onecrl_wrong_key_ee", "onecrl_RSA_ee"] {
            assert!(
                matches!(
                    verify(
                        &message,
                        &signature,
                        &firefox_chain(leaf),
                        ONECRL,
                        &root,
                        AT,
                        &checked
                    ),
                    Err(Unverified::Key)
                ),
                "{leaf}"
            );
        }
        // No intermediate.
        let alone = fixture("content_signing_onecrl_ee.pem");
        assert!(matches!(
            verify(&message, &signature, &alone, ONECRL, &root, AT, &checked),
            Err(Unverified::Untrusted(_))
        ));
        // Another signer's name, none, a related one, and no names at all.
        for (leaf, signer) in [
            ("onecrl_ee", NEW_TAB),
            ("remote_newtab_ee", ONECRL),
            ("onecrl_ee", ""),
            ("onecrl_ee", "subdomain.oneCRL-signer.mozilla.org"),
            ("onecrl_ee", "mozilla.org"),
            ("onecrl_no_SAN_ee", ONECRL),
        ] {
            let refused = verify(
                &message,
                &signature,
                &firefox_chain(leaf),
                signer,
                &root,
                AT,
                &checked,
            );
            assert!(
                matches!(&refused, Err(Unverified::Signer { signer: said, .. }) if said == signer),
                "{leaf} as {signer:?}: {refused:?}"
            );
        }
        // Expired, and not yet valid.
        for leaf in ["onecrl_ee_expired", "onecrl_ee_not_valid_yet"] {
            assert!(
                matches!(
                    verify(
                        &message,
                        &signature,
                        &firefox_chain(leaf),
                        ONECRL,
                        &root,
                        AT,
                        &checked
                    ),
                    Err(Unverified::Untrusted(_))
                ),
                "{leaf}"
            );
        }
        // And a chain valid now is not, judged after it ends.
        assert!(matches!(
            verify(
                &message,
                &signature,
                &chain,
                ONECRL,
                &root,
                1_801_000_000 + 86_400 * 365,
                &checked
            ),
            Err(Unverified::Untrusted(_))
        ));
    }

    /// Verifies: REQ-SIGN-222. Technique: partition. Oracle: specification.
    /// A root served in the chain is no anchor: the chain of Firefox's test
    /// signer with Firefox's test root served after its intermediate does
    /// not verify to Mozilla's production root, and verifies to the test
    /// root only where that is the root held.
    #[test]
    fn a_root_served_in_the_chain_is_no_anchor() {
        let (message, signature) = document();
        let served = [firefox_chain("onecrl_ee"), fixture("xpcshellTestRoot.pem")].join(&b"\n"[..]);
        let production = Root::mozilla_production().expect("the root");
        let refused = verify(
            &message,
            &signature,
            &served,
            ONECRL,
            &production,
            AT,
            &unchecked(),
        );
        assert!(
            matches!(refused, Err(Unverified::Untrusted(_))),
            "{refused:?}"
        );
        let verified = verify(
            &message,
            &signature,
            &served,
            ONECRL,
            &firefox_root(),
            AT,
            &unchecked(),
        );
        assert!(verified.is_ok(), "{verified:?}");
    }

    /// Verifies: REQ-SIGN-222. Technique: differential. Oracle: reference.
    /// Autograph's own signature, the one its verifier's tests take
    /// (`verifier/contentsignature/verifier_test.go`, mozilla-services/
    /// autograph 00bd0080929c of 2026-12-16): over `foobarbaz1234abcd` by
    /// its test signer's key, whose public half is kept, under a chain of
    /// the test's own as autograph's test makes its own; and refused over
    /// the empty message, as autograph's test refuses it.
    #[test]
    fn autograph_s_signature_verifies_with_its_signer_s_key() {
        const AUTOGRAPH: &str = "qGjS1QmB2xANizjJqrGmIPoojzjBrTV5kgi01p1ELnfKwH4E3UDTZRf-9K7PCEwjt0\
                                 mOzd1bBmRBKcnWZNFAMvAduBwfAPHFGpX-YKBoRSLHuA6QuiosEydnZEs5ykAR";
        let key = String::from_utf8(fixture("autograph-signer.pub.pem")).expect("PEM");
        let (chain, root) = own_chain("", SIGNER, &key);
        let at = FROM + 86_400;
        let verified = verify(
            b"foobarbaz1234abcd",
            AUTOGRAPH,
            &chain,
            ONECRL,
            &root,
            at,
            &unchecked(),
        );
        assert!(verified.is_ok(), "{verified:?}");
        assert!(matches!(
            verify(b"", AUTOGRAPH, &chain, ONECRL, &root, at, &unchecked()),
            Err(Unverified::Signature)
        ));
    }

    /// Verifies: REQ-SIGN-222. Technique: partition. Oracle: specification.
    /// Another message, the prefix left off, and each byte of the signature
    /// changed, never verify.
    #[test]
    fn a_changed_message_or_signature_does_not_verify() {
        let (message, signature) = document();
        let root = firefox_root();
        let chain = firefox_chain("onecrl_ee");
        let mut changed = message.clone();
        changed[0] ^= 1;
        let more = [&message[..], b" "].concat();
        let prefixed = [PREFIX, &message[..]].concat();
        for other in [
            &changed[..],
            &more[..],
            &message[..message.len() - 1],
            &prefixed[..],
            b"",
        ] {
            assert!(matches!(
                verify(other, &signature, &chain, ONECRL, &root, AT, &unchecked()),
                Err(Unverified::Signature)
            ));
        }
        let raw = crate::base64::decode_url(&signature).expect("base64url");
        assert_eq!(raw.len(), LENGTH);
        for at in [0, LENGTH / 2 - 1, LENGTH / 2, LENGTH - 1] {
            let mut flipped = raw.clone();
            flipped[at] ^= 0x80;
            let flipped = crate::base64::encode_url(&flipped);
            assert!(
                matches!(
                    verify(&message, &flipped, &chain, ONECRL, &root, AT, &unchecked()),
                    Err(Unverified::Signature)
                ),
                "byte {at}"
            );
        }
        // r or s nought is no signature.
        for half in [0, 1] {
            let mut nought = raw.clone();
            nought[half * LENGTH / 2..(half + 1) * LENGTH / 2].fill(0);
            let nought = crate::base64::encode_url(&nought);
            assert!(matches!(
                verify(&message, &nought, &chain, ONECRL, &root, AT, &unchecked()),
                Err(Unverified::Signature)
            ));
        }
    }

    /// Verifies: REQ-SIGN-222. Technique: boundary, syntax. Oracle: specification.
    /// A signature of another length, padded, in standard base64 or with
    /// white space, and a chain of no certificate, are refused as such.
    #[test]
    fn a_signature_or_a_chain_in_another_form_is_refused_as_such() {
        let (message, signature) = document();
        let root = firefox_root();
        let chain = firefox_chain("onecrl_ee");
        let raw = crate::base64::decode_url(&signature).expect("base64url");
        let standard = crate::base64::encode(&raw);
        assert_ne!(
            standard, signature,
            "the fixture uses the URL alphabet's own characters"
        );
        let short = crate::base64::encode_url(&raw[..LENGTH - 1]);
        let long = crate::base64::encode_url(&[&raw[..], &[1]].concat());
        for other in [
            standard.clone(),
            short,
            long,
            format!("{signature}=="),
            format!(" {signature}"),
            format!("p384ecdsa={signature}"),
            format!("{signature}\u{e9}"),
            String::new(),
        ] {
            let refused = verify(&message, &other, &chain, ONECRL, &root, AT, &unchecked());
            assert!(
                matches!(&refused, Err(Unverified::Encoding { length }) if *length == other.chars().count()),
                "{other:?}: {refused:?}"
            );
        }
        for nothing in [
            &b""[..],
            b"no certificate here",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n",
        ] {
            assert!(matches!(
                verify(
                    &message,
                    &signature,
                    nothing,
                    ONECRL,
                    &root,
                    AT,
                    &unchecked()
                ),
                Err(Unverified::NoChain(_))
            ));
        }
    }

    /// 2026-12-22 00:00:00 UTC, and a year after: the moments the test's
    /// own signers are valid between.
    const FROM: i64 = 1_797_897_600;
    const UNTIL: i64 = FROM + 365 * 86_400;

    /// A request for an authority `subject` of `role`, of no purpose, from
    /// [`FROM`] until [`UNTIL`].
    fn request(subject: &str, role: Role) -> Request<'_> {
        Request {
            subject: Some(subject),
            serial: Serial::Random,
            from: FROM,
            until: UNTIL,
            role,
            usage: None,
            names: &[],
            permitted: None,
        }
    }

    /// `message`'s content signature by `key`, as autograph writes one.
    fn signed(key: &PrivateKey, message: &[u8]) -> String {
        let der = key.sign(&[PREFIX, message].concat()).expect("signed");
        let (r, s) = public_key::ecdsa_integers(&der).expect("DER");
        let mut raw = vec![0; LENGTH];
        raw[LENGTH / 2 - r.len()..LENGTH / 2].copy_from_slice(&r);
        raw[LENGTH - s.len()..].copy_from_slice(&s);
        crate::base64::encode_url(&raw)
    }

    /// `key`'s public key, a `SubjectPublicKeyInfo` in PEM.
    fn public(key: &PrivateKey) -> String {
        key.public().expect("public").pem().expect("PEM")
    }

    /// The extensions of a test signer's certificate beyond its key usage
    /// and its name: an end entity's, for code signing.
    const SIGNER: &str = "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=codeSigning\n";

    /// An end entity's constraints alone, of no purpose.
    const END: &str = "basicConstraints=critical,CA:FALSE\n";

    /// A root and an intermediate of the test's own, the intermediate's
    /// extensions beyond an authority's constraints and key usage `middle`,
    /// and a signer below it under [`ONECRL`] of the key `signer` -- its
    /// public key in PEM -- whose extensions beyond its key usage and its
    /// name are `leaf`, each as OpenSSL's configuration writes them, the
    /// intermediate and the signer made by the `openssl` command (the
    /// crate issues no certificate for code signing): the chain in PEM, and
    /// the root.
    fn own_chain(middle: &str, leaf: &str, signer: &str) -> (Vec<u8>, Root) {
        let root_key =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let root = issue(
            &request("a test root", Role::Authority { path_length: 1 }),
            &root_key.public().expect("public"),
            Issuer::Itself(&root_key),
        )
        .expect("issued");
        let middle_key =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let directory = tempfile::tempdir().expect("a directory");
        let write = |name: &str, text: &str| {
            std::fs::write(directory.path().join(name), text).expect("written");
        };
        write("root.pem", &root.pem().expect("PEM"));
        write("root.key", root_key.pem().expect("PEM").expose_secret());
        write("middle.pub", &public(&middle_key));
        write("middle.key", middle_key.pem().expect("PEM").expose_secret());
        write("signer.pub", signer);
        write(
            "middle.cnf",
            &format!(
                "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n\
                 {middle}"
            ),
        );
        write(
            "signer.cnf",
            &format!("keyUsage=critical,digitalSignature\nsubjectAltName=DNS:{ONECRL}\n{leaf}"),
        );
        let run = |arguments: &[&str]| crate::key::tests::openssl(directory.path(), arguments);
        let made = |subject: &str, key: &str, issuer: &str, serial: &str, name: &str| {
            run(&[
                "x509",
                "-new",
                "-force_pubkey",
                &format!("{name}.pub"),
                "-subj",
                subject,
                "-CA",
                &format!("{issuer}.pem"),
                "-CAkey",
                &format!("{key}.key"),
                "-set_serial",
                serial,
                "-not_before",
                "20261222000000Z",
                "-not_after",
                "20271222000000Z",
                "-extfile",
                &format!("{name}.cnf"),
                "-sha384",
                "-out",
                &format!("{name}.pem"),
            ]);
            std::fs::read_to_string(directory.path().join(format!("{name}.pem"))).expect("made")
        };
        let middle = made("/CN=an intermediate", "root", "root", "2", "middle");
        let leaf = made("/CN=a signer", "middle", "middle", "3", "signer");
        ([leaf, middle].concat().into_bytes(), Root(root))
    }

    /// A certificate of `subject` for `key`, issued by `issuer` under
    /// `issuer_key` from [`FROM`] until [`UNTIL`] -- an authority's of path
    /// length 0 where `signer` is `None`, or a signer's under the DNS name
    /// `signer`, its bytes as written -- that holds an extended key usage
    /// of code signing `copies` times, made by OpenSSL's builder, as the
    /// `openssl` command's configuration holds one extension of a kind at
    /// most.
    fn built(
        subject: &str,
        key: &PrivateKey,
        issuer: &Certificate,
        issuer_key: &PrivateKey,
        signer: Option<&[u8]>,
        copies: usize,
    ) -> Certificate {
        use atomos_openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
        use atomos_openssl::bn::BigNum;
        use atomos_openssl::hash::MessageDigest;
        use atomos_openssl::nid::Nid;
        use atomos_openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
        use atomos_openssl::x509::{X509, X509Extension, X509NameBuilder};

        let mut name = X509NameBuilder::new().expect("a name");
        name.append_entry_by_nid(Nid::COMMONNAME, subject)
            .expect("a common name");
        let name = name.build().expect("the name");
        let mut builder = X509::builder().expect("a builder");
        builder.set_version(2).expect("version 3");
        let serial = BigNum::from_u32(if signer.is_none() { 2 } else { 3 }).expect("a number");
        builder
            .set_serial_number(&Asn1Integer::from_bn(&serial).expect("a serial"))
            .expect("the serial");
        builder.set_subject_name(&name).expect("the subject");
        builder
            .set_issuer_name(issuer.x509.subject_name())
            .expect("the issuer");
        builder
            .set_pubkey(&key.public().expect("public").key)
            .expect("the key");
        builder
            .set_not_before(&Asn1Time::from_unix(FROM).expect("a time"))
            .expect("the start");
        builder
            .set_not_after(&Asn1Time::from_unix(UNTIL).expect("a time"))
            .expect("the end");
        let mut constraints = BasicConstraints::new();
        constraints.critical();
        let mut usage = KeyUsage::new();
        usage.critical();
        if let Some(signer) = signer {
            usage.digital_signature();
            let names = crate::der::sequence(&[&crate::der::tagged(0x82, signer)]);
            builder
                .append_extension(
                    X509Extension::new_from_der(
                        &Asn1Object::from_str("2.5.29.17").expect("an identifier"),
                        false,
                        &Asn1OctetString::new_from_bytes(&names).expect("a value"),
                    )
                    .expect("the name"),
                )
                .expect("added");
        } else {
            constraints.ca().pathlen(0);
            usage.key_cert_sign();
        }
        builder
            .append_extension(constraints.build().expect("the constraints"))
            .expect("added");
        builder
            .append_extension(usage.build().expect("the usage"))
            .expect("added");
        for _ in 0..copies {
            builder
                .append_extension(
                    ExtendedKeyUsage::new()
                        .code_signing()
                        .build()
                        .expect("the purposes"),
                )
                .expect("added");
        }
        builder
            .sign(&issuer_key.key, MessageDigest::sha384())
            .expect("signed");
        Certificate {
            x509: builder.build(),
        }
    }

    /// A chain of the test's own under a root of its own, made by
    /// [`built`]: an intermediate that holds an extended key usage of code
    /// signing `middle` times, and below it the signer of the key `signer`
    /// under the DNS name `name`, whose certificate holds it `leaf` times:
    /// the chain in PEM, and the root.
    fn built_chain(
        middle: usize,
        leaf: usize,
        signer: &PrivateKey,
        name: &[u8],
    ) -> (Vec<u8>, Root) {
        let root_key =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let root = issue(
            &request("a test root", Role::Authority { path_length: 1 }),
            &root_key.public().expect("public"),
            Issuer::Itself(&root_key),
        )
        .expect("issued");
        let middle_key =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let intermediate = built(
            "an intermediate",
            &middle_key,
            &root,
            &root_key,
            None,
            middle,
        );
        let signing = built(
            "a signer",
            signer,
            &intermediate,
            &middle_key,
            Some(name),
            leaf,
        );
        (
            [
                signing.pem().expect("PEM"),
                intermediate.pem().expect("PEM"),
            ]
            .concat()
            .into_bytes(),
            Root(root),
        )
    }

    /// Verifies: REQ-SIGN-222. Technique: partition, decision-table. Oracle: specification.
    /// A signer whose certificate names code signing verifies under an
    /// intermediate that names no purposes, or code signing; a signer
    /// whose certificate names another purpose, or none, and an
    /// intermediate that names purposes without code signing, are refused
    /// by that certificate, though every other check would hold: what
    /// Firefox's path building asks, which its test files hold no breaker
    /// of. A signer that is an authority is refused as such; an extended
    /// key usage held twice, by the signer or the intermediate, or one
    /// OpenSSL cannot decode, fails the chain, and one held twice is read
    /// as no purposes.
    #[test]
    fn a_chain_not_for_code_signing_is_refused_by_its_certificate() {
        let signer =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let message = b"a changeset";
        let signature = signed(&signer, message);
        let at = FROM + 86_400;
        let verified = |middle: &str, leaf: &str| {
            let (chain, root) = own_chain(middle, leaf, &public(&signer));
            verify(message, &signature, &chain, ONECRL, &root, at, &unchecked())
        };
        let both = format!("{END}extendedKeyUsage=codeSigning,serverAuth\n");
        for (middle, leaf) in [
            ("", SIGNER),
            ("", both.as_str()),
            ("extendedKeyUsage=codeSigning\n", SIGNER),
        ] {
            let taken = verified(middle, leaf);
            assert!(taken.is_ok(), "{middle:?} {leaf:?}: {taken:?}");
        }
        let other = format!("{END}extendedKeyUsage=serverAuth\n");
        for (middle, leaf, refused) in [
            ("", other.as_str(), "a signer"),
            ("", END, "a signer"),
            (
                "extendedKeyUsage=serverAuth,clientAuth\n",
                SIGNER,
                "an intermediate",
            ),
        ] {
            let taken = verified(middle, leaf);
            assert!(
                matches!(&taken, Err(Unverified::Purpose { subject }) if subject == refused),
                "{middle:?} {leaf:?}: {taken:?}"
            );
        }
        assert_eq!(
            verified("", &other).map_err(|refused| refused.to_string()),
            Err(
                "the certificate \"a signer\" of the signer's chain is not for code signing \
                 (id-kp-codeSigning), which every content signer's is"
                    .to_owned()
            )
        );
        let authority = verified(
            "",
            "basicConstraints=critical,CA:TRUE\nextendedKeyUsage=codeSigning\n",
        );
        assert!(
            matches!(&authority, Err(Unverified::Authority { subject }) if subject == "a signer"),
            "{authority:?}"
        );
        assert_eq!(
            authority.map_err(|refused| refused.to_string()),
            Err(
                "the signer's certificate \"a signer\" is an authority's (basicConstraints cA), \
                 which no content signer's is"
                    .to_owned()
            )
        );
        // An extended key usage held twice, by the signer or by the
        // intermediate, is read as no purposes at all, and fails the chain
        // before: OpenSSL takes a certificate that holds an extension twice
        // as part of no path. The chain of once each verifies.
        for (middle, leaf, taken) in [(1, 1, true), (1, 2, false), (2, 1, false)] {
            let (chain, root) = built_chain(middle, leaf, &signer, ONECRL.as_bytes());
            let verified = verify(message, &signature, &chain, ONECRL, &root, at, &unchecked());
            if taken {
                assert!(verified.is_ok(), "{verified:?}");
            } else {
                assert!(
                    matches!(verified, Err(Unverified::Untrusted(_))),
                    "{middle} {leaf}: {verified:?}"
                );
            }
            let served = Certificate::read_pem_chain(&chain).expect("PEM");
            for (certificate, copies) in served.iter().zip([leaf, middle]) {
                let purposes = signs_code(certificate);
                if copies == 1 {
                    assert!(matches!(purposes, Ok(Some(true))), "{purposes:?}");
                } else {
                    assert!(purposes.is_err(), "{purposes:?}");
                }
            }
        }
        let undecodable = verified("", &format!("{END}2.5.29.37=DER:0500\n"));
        assert!(
            matches!(undecodable, Err(Unverified::Untrusted(_))),
            "{undecodable:?}"
        );
    }

    /// Verifies: REQ-SIGN-222. Technique: partition. Oracle: specification.
    /// Each refusal says its cause, and the names a certificate holds.
    #[test]
    fn each_refusal_says_its_cause() {
        assert_eq!(Names(Vec::new()).to_string(), "no DNS name");
        assert_eq!(
            Names(vec!["a.test".to_owned(), "b.test".to_owned()]).to_string(),
            "a.test, b.test"
        );
        let (message, signature) = document();
        let root = firefox_root();
        let refused = verify(
            &message,
            &signature,
            &firefox_chain("onecrl_no_SAN_ee"),
            ONECRL,
            &root,
            AT,
            &unchecked(),
        )
        .expect_err("no name");
        assert_eq!(
            refused.to_string(),
            "the signer's certificate is not oneCRL-signer.mozilla.org's: it names no DNS name"
        );
        let refused = verify(
            &message,
            &signature,
            &firefox_chain("onecrl_ee"),
            NEW_TAB,
            &root,
            AT,
            &unchecked(),
        )
        .expect_err("another name");
        assert_eq!(
            refused.to_string(),
            "the signer's certificate is not remotenewtab.content-signature.mozilla.org's: it \
             names oneCRL-signer.mozilla.org"
        );
        assert_eq!(
            Unverified::Key.to_string(),
            "the signer's key is no ECDSA key on P-384, which every content signature is made by"
        );
        assert_eq!(
            Unverified::Encoding { length: 3 }.to_string(),
            "the signature is not base64url without padding of 96 bytes, its r and s on P-384: \
             it is 3 characters"
        );
        assert_eq!(
            Unverified::Signature.to_string(),
            "the signature does not verify over the message with the signer's key"
        );
        assert_eq!(
            Unverified::Unverifiable(Unverifiable::Curve).to_string(),
            "the signature is not judged by the floor of signatures someone else made"
        );
        let untrusted = verify(
            &message,
            &signature,
            &firefox_chain("onecrl_ee_expired"),
            ONECRL,
            &root,
            AT,
            &unchecked(),
        )
        .expect_err("expired");
        assert_eq!(
            atomos_error::said(&untrusted),
            "the signer's chain does not verify to the root it must end at: certificate has \
             expired (at depth 0 of the chain)"
        );
        let none = verify(&message, &signature, b"", ONECRL, &root, AT, &unchecked())
            .expect_err("no chain");
        assert_eq!(
            atomos_error::said(&none),
            "the chain served beside the signature is not read as certificates in PEM: it holds \
             none"
        );
    }

    /// Verifies: REQ-SIGN-222. Technique: fault injection of a signer's
    /// key beneath the floor of signatures someone else made -- ECDSA on
    /// secp256k1, no curve of NIST's -- in a chain that holds otherwise.
    /// Oracle: the policy's floor (`Purpose::ForeignSignatures`) -- the
    /// content signature is refused by its key, as every key but P-384's
    /// is, and the one verification of a signature someone else made
    /// refuses the same certificate by its curve, never judging it.
    #[test]
    fn a_signer_s_key_beneath_the_floor_is_refused_by_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let run = |arguments: &[&str]| crate::key::tests::openssl(directory.path(), arguments);
        run(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:secp256k1",
            "-out",
            "beneath.key",
        ]);
        run(&[
            "pkey",
            "-in",
            "beneath.key",
            "-pubout",
            "-out",
            "beneath.pub",
        ]);
        let beneath = std::fs::read_to_string(directory.path().join("beneath.pub")).expect("read");
        let (chain, root) = own_chain("", SIGNER, &beneath);
        let message = b"a changeset";
        let signature = crate::base64::encode_url(&[1; LENGTH]);
        let refused = verify(
            message,
            &signature,
            &chain,
            ONECRL,
            &root,
            FROM + 86_400,
            &unchecked(),
        );
        assert!(matches!(refused, Err(Unverified::Key)), "{refused:?}");
        let signer = Certificate::read_pem_chain(&chain)
            .expect("read")
            .into_iter()
            .next()
            .expect("the signer's");
        let judged = signer.verifies(Algorithm::Ecdsa(Sha2::Sha384), message, &[1; 64]);
        assert!(matches!(judged, Err(Unverifiable::Curve)), "{judged:?}");
    }

    /// Verifies: REQ-CRYPTO-291, REQ-SIGN-222. Technique: fault injection
    /// of a signer's DNS name holding a NUL, and one holding a byte past
    /// 0x7F, in a chain that holds otherwise. Oracle: specification (RFC
    /// 5280, 4.2.1.6: a `dNSName` is an `IA5String`) -- the signature is
    /// refused as its signer's names cannot be read, though the name is
    /// the signer's up to the NUL.
    #[test]
    fn a_signer_whose_dns_name_no_ia5_string_holds_is_refused_by_it() {
        let signer =
            PrivateKey::made(crate::policy::keys::KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let message = b"a changeset";
        let signature = signed(&signer, message);
        for name in [
            [ONECRL.as_bytes(), b"\0.example.test"].concat(),
            [ONECRL.as_bytes(), b"\xc3"].concat(),
        ] {
            let (chain, root) = built_chain(1, 1, &signer, &name);
            let refused = verify(
                message,
                &signature,
                &chain,
                ONECRL,
                &root,
                FROM + 86_400,
                &unchecked(),
            )
            .expect_err("refused");
            assert!(
                matches!(refused, Unverified::NameUnreadable(_)),
                "{refused:?}"
            );
            let said = atomos_error::said(&refused);
            assert!(
                said.starts_with("the signer's certificate's DNS names cannot be read: ")
                    && said.contains(
                        "a DNS name holding a NUL or a byte past 0x7F, which no IA5String holds"
                    ),
                "{said}"
            );
        }
        let (chain, root) = built_chain(1, 1, &signer, ONECRL.as_bytes());
        assert!(
            verify(
                message,
                &signature,
                &chain,
                ONECRL,
                &root,
                FROM + 86_400,
                &unchecked()
            )
            .is_ok()
        );
    }
}
