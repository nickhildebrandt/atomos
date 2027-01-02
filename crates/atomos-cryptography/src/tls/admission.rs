// SPDX-License-Identifier: Apache-2.0

//! The certificate an administrator's key issues a client for one
//! connection to a machine's receiver (decision 0098), and how the receiver
//! judges one.
//!
//! A machine admits its project's administrators by their Ed25519 keys,
//! which its image lists. An administrator's key never leaves the command
//! that opened it: for each connection a key of the moment is made, P-384
//! as every key of a TLS certificate of atomos's ([`super::Server`]), and
//! the administrator's key signs an X.509 certificate over it -- by
//! `atomos-pki`'s admission profile (decision 0346), handed to the client
//! as a [`Credential`] -- for one **principal**, `update:<machine>` or
//! `report:<machine>`, its one subject alternative name, a URI (a common
//! name holds 64 characters, and a machine's name alone may hold 63),
//! valid for minutes, and for a TLS client alone. The receiver holds what a client shows to it in
//! the handshake ([`judged`]): signed by an administrator the machine
//! admits, whose key has not lapsed; for a principal of the machine's own;
//! within its validity, and valid for no longer than [`LONGEST`]. A
//! certificate taken on the way is of no use after its minutes, nor for any
//! other machine, nor for the other principal.
//!
//! The administrator's key is no certificate authority's of the Web PKI,
//! and no certificate of its own stands for it: the machine knows it as the
//! 32 bytes its image lists, and the certificate is held to them by its
//! signature alone -- as SSH's certificates are to a `cert-authority` key
//! (OpenSSH's `PROTOCOL.certkeys`), and as RFC 7250's raw public keys stand
//! for a certificate. So no chain is built and no name compared; what is
//! judged is said here, and nothing is left to a verifier's defaults.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::fmt;

use atomos_openssl::asn1::{Asn1Time, Asn1TimeRef};
use atomos_openssl::pkey::{Id, PKey, Private};
use atomos_openssl::x509::{X509, X509Ref};

use crate::Refused;
use crate::certificate::Certificate;
use crate::key::PrivateKey;

/// The longest a certificate may be valid for, from its first second to
/// its last, in seconds: an hour. `atomos publish` issues one valid five
/// minutes back and ten ahead; a certificate valid for longer is one an
/// administrator's key was made to sign for more than a connection, and a
/// receiver takes none.
pub const LONGEST: i64 = 60 * 60;

/// The length of an Ed25519 public key, as the image lists one.
pub const ED25519: usize = 32;

/// What a certificate is issued for: what `atomos-pki`'s admission
/// profile is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked<'a> {
    /// The administrator whose key issues it, as the project names them:
    /// its issuer's common name.
    pub administrator: &'a str,
    /// The one principal it is for: `update:<machine>` or
    /// `report:<machine>`, its one subject alternative name.
    pub principal: &'a str,
    /// The first second it is valid in, since 1970.
    pub from: i64,
    /// The last second it is valid in.
    pub until: i64,
}

/// A client's key of the moment and the certificate an administrator's key
/// issued over it: what one connection shows a receiver, and nothing else.
pub struct Credential {
    pub(super) certificate: X509,
    pub(super) key: PKey<Private>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Credential").finish_non_exhaustive()
    }
}

impl Credential {
    /// The credential `certificate` is over `key`: what `atomos-pki`'s
    /// admission profile issued, and the key of the moment it was issued
    /// over.
    ///
    /// # Errors
    ///
    /// [`Refused`] where `key` is not the key `certificate` certifies.
    pub fn new(certificate: &Certificate, key: PrivateKey) -> Result<Self, Refused> {
        if !certificate.certifies(&key) {
            return Err(Refused::policy(
                "a credential's key is the key its certificate certifies, and this is another",
            ));
        }
        Ok(Self {
            certificate: certificate.x509.clone(),
            key: key.key,
        })
    }

    /// The certificate, DER-encoded: what a receiver is shown.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL cannot encode it.
    pub fn certificate(&self) -> Result<Vec<u8>, Refused> {
        Ok(self.certificate.to_der()?)
    }
}

/// An administrator a machine admits: what its image lists of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// Their name in the project.
    pub name: String,
    /// Their Ed25519 public key.
    pub key: [u8; ED25519],
    /// The last second their key is valid in, since 1970: the end of the
    /// day it expires.
    pub until: i64,
}

/// A certificate a receiver took: whose, and for what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// The administrator whose key issued it.
    pub administrator: String,
    /// The principal it is for, one of the receiver's own.
    pub principal: String,
}

atomos_error::error! {
    /// Why a receiver took no certificate.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The client showed none.
        #[error("the client showed no certificate")]
        Shown,
        /// It is no certificate OpenSSL reads, or its principal is a URI
        /// holding a NUL or a byte past 0x7F, which no `IA5String` holds.
        #[error("the client's certificate does not read: {why}")]
        Unread {
            /// What OpenSSL said.
            why: String,
        },
        /// It names no principal, or more than one.
        #[error("the client's certificate names no one principal")]
        Unnamed,
        /// It is for a principal that is not the receiver's.
        #[error("the client's certificate is for {named:?}, which is not this machine's")]
        Elsewhere {
            /// The principal it names.
            named: String,
        },
        /// It is not valid yet.
        #[error(
            "the client's certificate is not valid until {from}: this machine's clock is behind, \
             or the administrator's is ahead"
        )]
        Early {
            /// When it becomes valid, as the certificate says it.
            from: String,
        },
        /// It is no longer valid.
        #[error(
            "the client's certificate was valid until {until}: this machine's clock is ahead, or \
             the administrator's is behind"
        )]
        Late {
            /// When it stopped being valid, as the certificate says it.
            until: String,
        },
        /// It is valid for longer than [`LONGEST`].
        #[error("the client's certificate is valid for longer than an hour")]
        Lasting,
        /// No administrator the machine admits issued it.
        #[error("the client's certificate is issued by no administrator this machine admits")]
        Unadmitted,
        /// The administrator who issued it has a key past its days.
        #[error("the client's certificate is issued by {administrator}, whose key has expired")]
        Lapsed {
            /// The administrator.
            administrator: String,
        },
        /// It was shown with another certificate above it, which no admission
        /// has.
        #[error("the client showed a chain of certificates, where an admission is one")]
        Chained,
    }
}

/// `certificate`, DER-encoded, judged as a receiver for `principals` judges
/// what a client shows it, at `now`, seconds since 1970: the admission it
/// is, or why it is none.
///
/// # Errors
///
/// [`Refusal`]: unread, for no principal of `principals`, outside its
/// validity or valid for longer than [`LONGEST`], issued by no
/// administrator of `admitted`, or by one whose key lapsed.
pub fn judged(
    certificate: &[u8],
    admitted: &[Admitted],
    principals: &[String],
    now: i64,
) -> Result<Admission, Refusal> {
    let certificate = X509::from_der(certificate).map_err(|why| Refusal::Unread {
        why: why.to_string(),
    })?;
    judged_certificate(&certificate, admitted, principals, now)
}

/// [`judged`], of a certificate OpenSSL read.
///
/// The signature first: until an administrator's key is found to have
/// signed it, everything in the certificate is a stranger's to write, and
/// a refusal says nothing of it -- a principal or a time a stranger chose,
/// logged as though an administrator had mistaken the machine, would mislead
/// whoever reads the journal. Only a certificate an admitted key signed is
/// judged by what it says.
pub(super) fn judged_certificate(
    certificate: &X509Ref,
    admitted: &[Admitted],
    principals: &[String],
    now: i64,
) -> Result<Admission, Refusal> {
    let issuer = admitted
        .iter()
        .find(|administrator| {
            PKey::public_key_from_raw_bytes(&administrator.key, Id::ED25519)
                .and_then(|key| certificate.verify(&key))
                .unwrap_or(false)
        })
        .ok_or(Refusal::Unadmitted)?;
    let unread = |why: atomos_openssl::error::ErrorStack| Refusal::Unread {
        why: why.to_string(),
    };
    let names = certificate.subject_alt_names().ok_or(Refusal::Unnamed)?;
    // A URI no `IA5String` holds is refused by the binding's words, not as
    // a name absent.
    let principal = match (names.iter().next(), names.len()) {
        (Some(name), 1) => name
            .uri()
            .map_err(unread)?
            .ok_or(Refusal::Unnamed)?
            .to_owned(),
        _ => return Err(Refusal::Unnamed),
    };
    if !principals.contains(&principal) {
        return Err(Refusal::Elsewhere { named: principal });
    }
    let at = Asn1Time::from_unix(now).map_err(unread)?;
    let (from, until) = (certificate.not_before(), certificate.not_after());
    if after(from, &at).map_err(unread)? {
        return Err(Refusal::Early {
            from: from.to_string(),
        });
    }
    if after(&at, until).map_err(unread)? {
        return Err(Refusal::Late {
            until: until.to_string(),
        });
    }
    let lasts = from.diff(until).map_err(unread)?;
    if i64::from(lasts.days) * 86_400 + i64::from(lasts.secs) > LONGEST {
        return Err(Refusal::Lasting);
    }
    if now > issuer.until {
        return Err(Refusal::Lapsed {
            administrator: issuer.name.clone(),
        });
    }
    Ok(Admission {
        administrator: issuer.name.clone(),
        principal,
    })
}

/// Whether `one` is later than `other`.
fn after(
    one: &Asn1TimeRef,
    other: &Asn1TimeRef,
) -> Result<bool, atomos_openssl::error::ErrorStack> {
    Ok(one.compare(other)? == std::cmp::Ordering::Greater)
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_secret::SecretBox;

    use super::{Admission, Admitted, Asked, Credential, LONGEST, Refusal, judged};
    use crate::Refused;
    use crate::certificate::{
        self, AlternativeName, ExtendedKeyUsage, Issuer, Request, Role, Serial,
    };
    use crate::key::{Kind, PrivateKey};

    /// What `atomos-pki`'s admission profile issues for `asked`, by the
    /// administrator's key, its seed `issuer`: the same certificate, made
    /// here by the encoder without the profile's bound on its lifetime, so
    /// that a receiver is shown what no profile issues too.
    pub(crate) fn issued(
        issuer: &SecretBox<[u8; 32]>,
        asked: &Asked<'_>,
    ) -> Result<Credential, Refused> {
        let authority = PrivateKey::ed25519_from_seed(issuer.expose_secret())?;
        let key = PrivateKey::generated(Kind::EcdsaP384)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a receiver's tests show it certificates no profile issues (decision 0346)"
        )]
        let certificate = certificate::issue(
            &Request {
                subject: None,
                serial: Serial::Random,
                from: asked.from,
                until: asked.until,
                role: Role::Leaf,
                usage: Some(ExtendedKeyUsage::Client),
                names: &[AlternativeName::Uri(asked.principal)],
                constraints: None,
                cross: None,
            },
            &key.public()?,
            Issuer::Named(asked.administrator, &authority),
        )?;
        Credential::new(&certificate, key)
    }

    /// An administrator's key, its seed `seed` repeated, and its public
    /// half.
    fn administrator(seed: u8) -> (SecretBox<[u8; 32]>, [u8; 32]) {
        let private = atomos_openssl::pkey::PKey::private_key_from_raw_bytes(
            &[seed; 32],
            atomos_openssl::pkey::Id::ED25519,
        )
        .expect("a key");
        let public: [u8; 32] = private
            .raw_public_key()
            .expect("its public half")
            .try_into()
            .expect("32 bytes");
        (SecretBox::new(Box::new([seed; 32])), public)
    }

    /// Now, in seconds since 1970.
    fn now() -> i64 {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after 1970")
                .as_secs(),
        )
        .expect("in range")
    }

    /// The certificate `seed`'s administrator issues for `principal`, valid
    /// from `from` to `until`, DER-encoded.
    fn certificate(seed: u8, principal: &str, (from, until): (i64, i64)) -> Vec<u8> {
        let (key, _) = administrator(seed);
        issued(
            &key,
            &Asked {
                administrator: "ada",
                principal,
                from,
                until,
            },
        )
        .expect("issued")
        .certificate()
        .expect("encoded")
    }

    /// The administrators a machine admits: `seed`'s, as `ada`, until
    /// `until`.
    fn admitting(seed: u8, until: i64) -> Vec<Admitted> {
        vec![Admitted {
            name: "ada".to_owned(),
            key: administrator(seed).1,
            until,
        }]
    }

    fn principals() -> Vec<String> {
        vec!["update:gw".to_owned(), "report:gw".to_owned()]
    }

    #[test]
    fn a_certificate_an_admitted_key_issued_for_this_machine_is_taken() {
        let now = now();
        let shown = certificate(1, "update:gw", (now - 300, now + 600));
        assert_eq!(
            judged(&shown, &admitting(1, now + 86_400), &principals(), now),
            Ok(Admission {
                administrator: "ada".to_owned(),
                principal: "update:gw".to_owned(),
            })
        );
        // OpenSSL reads it back as what it is said to be: the issuer's and
        // the subject's names, a client's certificate of no authority.
        let read = atomos_openssl::x509::X509::from_der(&shown).expect("read");
        let text = String::from_utf8(read.to_text().expect("text")).expect("text");
        for said in [
            "Issuer: CN=ada",
            "URI:update:gw",
            "CA:FALSE",
            "Digital Signature",
            "TLS Web Client Authentication",
            "ED25519",
            "NIST CURVE: P-384",
        ] {
            assert!(text.contains(said), "{said}: {text}");
        }
    }

    #[test]
    fn a_certificate_is_refused_for_every_way_it_is_not_this_machine_s_admission() {
        let now = now();
        let window = (now - 300, now + 600);
        let admitted = admitting(1, now + 86_400);
        let principals = principals();
        let refused = |shown: &[u8], admitted: &[Admitted], at: i64| {
            judged(shown, admitted, &principals, at).expect_err("refused")
        };
        // Another machine's principal.
        assert_eq!(
            refused(&certificate(1, "update:other", window), &admitted, now),
            Refusal::Elsewhere {
                named: "update:other".to_owned()
            }
        );
        // Issued by a key the machine does not admit.
        assert_eq!(
            refused(&certificate(2, "update:gw", window), &admitted, now),
            Refusal::Unadmitted
        );
        // A stranger's, for another machine, outside every window: judged
        // by its signature alone, so that nothing it says is said back.
        for stranger in [
            certificate(2, "update:other", window),
            certificate(2, "update:gw", (now - 10, now + LONGEST)),
            certificate(2, "update:gw", (now + 3_600, now + 3_900)),
        ] {
            assert_eq!(refused(&stranger, &admitted, now), Refusal::Unadmitted);
        }
        // Before its time, and after it.
        let shown = certificate(1, "report:gw", window);
        assert!(matches!(
            refused(&shown, &admitted, now - 301),
            Refusal::Early { .. }
        ));
        assert!(matches!(
            refused(&shown, &admitted, now + 601),
            Refusal::Late { .. }
        ));
        // Valid for more than an hour.
        assert_eq!(
            refused(
                &certificate(1, "update:gw", (now - 10, now + LONGEST)),
                &admitted,
                now
            ),
            Refusal::Lasting
        );
        // By an administrator whose key has expired.
        assert_eq!(
            refused(&shown, &admitting(1, now - 1), now),
            Refusal::Lapsed {
                administrator: "ada".to_owned()
            }
        );
        // No certificate at all, and one whose subject names nothing.
        assert!(matches!(
            refused(b"no certificate", &admitted, now),
            Refusal::Unread { .. }
        ));
        assert_eq!(refused(&nameless(&[]), &admitted, now), Refusal::Unnamed);
        // One named by a host name, not a principal, and one named twice.
        for names in [
            &["gw.example.com"][..],
            &["gw.example.com", "nas.example.com"],
        ] {
            assert_eq!(
                refused(&nameless(names), &admitted, now),
                Refusal::Unnamed,
                "{names:?}"
            );
        }
        // Judged at a moment no certificate's time can be held to.
        assert!(matches!(
            refused(&shown, &admitted, i64::MAX),
            Refusal::Unread { .. }
        ));
    }

    /// A certificate that names no principal: no name at all, or the hosts
    /// `hosts`.
    fn nameless(hosts: &[&str]) -> Vec<u8> {
        let named = (!hosts.is_empty()).then(|| {
            let mut named = atomos_openssl::x509::extension::SubjectAlternativeName::new();
            for host in hosts {
                named.dns(host);
            }
            named.build().expect("a name")
        });
        admitted_certificate(named)
    }

    /// A certificate the key `1`'s administrator admits signs, valid for no
    /// time at all from now, its alternative names `named` where given.
    fn admitted_certificate(named: Option<atomos_openssl::x509::X509Extension>) -> Vec<u8> {
        let key = atomos_openssl::pkey::PKey::private_key_from_raw_bytes(
            &[1; 32],
            atomos_openssl::pkey::Id::ED25519,
        )
        .expect("a key");
        let mut builder = atomos_openssl::x509::X509::builder().expect("a builder");
        builder.set_pubkey(&key).expect("its key");
        if let Some(named) = named {
            builder.append_extension(named).expect("named");
        }
        let now = atomos_openssl::asn1::Asn1Time::days_from_now(0).expect("now");
        builder.set_not_before(&now).expect("from");
        builder.set_not_after(&now).expect("until");
        builder
            .sign(&key, atomos_openssl::hash::MessageDigest::null())
            .expect("signed");
        builder.build().to_der().expect("encoded")
    }

    /// Verifies: REQ-CRYPTO-291. Technique: fault injection of a principal
    /// holding a NUL, and one holding a byte past 0x7F, in a certificate an
    /// admitted key signed. Oracle: specification (RFC 5280, 4.2.1.6: a
    /// `uniformResourceIdentifier` is an `IA5String`) -- it is refused as
    /// a certificate that does not read, by the URI's words, not as one
    /// that names no principal.
    #[test]
    fn a_principal_no_ia5_string_holds_is_refused_by_its_words() {
        let now = now();
        let admitted = admitting(1, now + 86_400);
        for principal in [&b"update:gw\0x"[..], b"update:gw\xc3"] {
            let names = crate::der::sequence(&[&crate::der::tagged(0x86, principal)]);
            let extension = atomos_openssl::x509::X509Extension::new_from_der(
                &atomos_openssl::asn1::Asn1Object::from_str("2.5.29.17").expect("an identifier"),
                false,
                &atomos_openssl::asn1::Asn1OctetString::new_from_bytes(&names).expect("a value"),
            )
            .expect("an extension");
            let refused = judged(
                &admitted_certificate(Some(extension)),
                &admitted,
                &principals(),
                now,
            )
            .expect_err("refused");
            assert!(
                matches!(&refused, Refusal::Unread { why }
                    if why.contains("a URI holding a NUL or a byte past 0x7F")),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_refusal_says_why_and_a_credential_says_nothing_of_itself() {
        assert_eq!(
            Refusal::Elsewhere {
                named: "update:other".to_owned()
            }
            .to_string(),
            "the client's certificate is for \"update:other\", which is not this machine's"
        );
        assert_eq!(
            Refusal::Shown.to_string(),
            "the client showed no certificate"
        );
        let (key, _) = administrator(3);
        let credential = issued(
            &key,
            &Asked {
                administrator: "ada",
                principal: "report:gw",
                from: 0,
                until: 60,
            },
        )
        .expect("issued");
        assert_eq!(format!("{credential:?}"), "Credential { .. }");
        // A credential is its certificate's key's, and no other key's.
        let shown = credential.certificate().expect("encoded");
        let read = crate::certificate::Certificate::read_der(&shown).expect("read");
        let other = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        assert_eq!(
            Credential::new(&read, other)
                .map(|_| ())
                .expect_err("refused")
                .to_string(),
            "a credential's key is the key its certificate certifies, and this is another"
        );
    }
}
