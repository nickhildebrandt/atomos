// SPDX-License-Identifier: Apache-2.0

//! The certificate an administrator's key issues a client for one
//! connection to a machine's receiver (decision 0098), and how the receiver
//! judges one.
//!
//! A machine admits its project's administrators by their Ed25519 keys,
//! which its image lists. An administrator's key never leaves the command
//! that opened it: for each connection a key of the moment is made, P-384
//! as every key of a TLS certificate of atomos's ([`super::Server`]), and
//! the administrator's key signs an X.509 certificate over it
//! ([`issued`]) -- for one **principal**, `update:<machine>` or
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

use std::fmt;

use atomos_openssl::asn1::{Asn1Integer, Asn1Time, Asn1TimeRef};
use atomos_openssl::bn::BigNum;
use atomos_openssl::ec::{EcGroup, EcKey};
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{Id, PKey, Private};
use atomos_openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use atomos_openssl::x509::{X509, X509NameBuilder, X509Ref};

/// The longest a certificate may be valid for, from its first second to
/// its last, in seconds: an hour. `atomos publish` issues one valid five
/// minutes back and ten ahead; a certificate valid for longer is one an
/// administrator's key was made to sign for more than a connection, and a
/// receiver takes none.
pub const LONGEST: i64 = 60 * 60;

/// The length of an Ed25519 public key, as the image lists one.
pub const ED25519: usize = 32;

/// Why a certificate could not be issued.
#[derive(Debug, thiserror::Error)]
#[error("the connection's certificate could not be issued: {why}")]
pub struct Unissued {
    why: String,
}

impl From<atomos_openssl::error::ErrorStack> for Unissued {
    fn from(stack: atomos_openssl::error::ErrorStack) -> Self {
        Self {
            why: stack.to_string(),
        }
    }
}

impl From<crate::random::Unavailable> for Unissued {
    fn from(unavailable: crate::random::Unavailable) -> Self {
        Self {
            why: format!("no serial could be drawn: {}", unavailable.why),
        }
    }
}

/// What a certificate is issued for.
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
    /// The certificate, DER-encoded: what a receiver is shown.
    ///
    /// # Errors
    ///
    /// [`Unissued`] where OpenSSL cannot encode it.
    pub fn certificate(&self) -> Result<Vec<u8>, Unissued> {
        Ok(self.certificate.to_der()?)
    }
}

/// A certificate for `asked`, over a P-384 key of the moment made here,
/// issued by the administrator's Ed25519 key, its 32-byte seed `issuer`:
/// version 3, a random serial, `asked.administrator` its issuer, an empty
/// subject and `asked.principal` its one alternative name, critical as an
/// empty subject's has to be (RFC 5280 4.2.1.6), valid from `asked.from` to
/// `asked.until`, for a TLS client alone -- no certificate authority, a
/// digital signature its one use.
///
/// # Errors
///
/// [`Unissued`] where OpenSSL cannot make the key or the certificate, or
/// no randomness can be had for the serial.
pub fn issued(issuer: &atomos_secret::Key, asked: &Asked<'_>) -> Result<Credential, Unissued> {
    let authority = PKey::private_key_from_raw_bytes(issuer.expose_secret(), Id::ED25519)?;
    let curve = EcGroup::from_curve_name(Nid::SECP384R1)?;
    let key = PKey::from_ec_key(EcKey::generate(&curve)?)?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(serial()?.as_ref())?;
    let mut issuer = X509NameBuilder::new()?;
    issuer.append_entry_by_nid(Nid::COMMONNAME, asked.administrator)?;
    let issuer = issuer.build()?;
    builder.set_issuer_name(&issuer)?;
    let subject = X509NameBuilder::new()?.build()?;
    builder.set_subject_name(&subject)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(Asn1Time::from_unix(asked.from)?.as_ref())?;
    builder.set_not_after(Asn1Time::from_unix(asked.until)?.as_ref())?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
    let principal = SubjectAlternativeName::new()
        .critical()
        .uri(asked.principal)
        .build()?;
    builder.append_extension(principal)?;
    // Ed25519 signs the message itself: no digest is named (RFC 8410).
    builder.sign(&authority, MessageDigest::null())?;
    Ok(Credential {
        certificate: builder.build(),
        key,
    })
}

/// A serial of 128 random bits, positive and of its full length (RFC 5280
/// 4.1.2.2): the first bit clear, the second set.
fn serial() -> Result<Asn1Integer, Unissued> {
    let mut bytes = [0u8; 16];
    crate::random::public(&mut bytes)?;
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(BigNum::from_slice(&bytes)?.to_asn1_integer()?)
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

/// Why a receiver took no certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The client showed none.
    #[error("the client showed no certificate")]
    Shown,
    /// It is no certificate OpenSSL reads.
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
    let names = certificate.subject_alt_names().ok_or(Refusal::Unnamed)?;
    let principal = match (names.iter().next(), names.len()) {
        (Some(name), 1) => name.uri().ok_or(Refusal::Unnamed)?.to_owned(),
        _ => return Err(Refusal::Unnamed),
    };
    if !principals.contains(&principal) {
        return Err(Refusal::Elsewhere { named: principal });
    }
    let unread = |why: atomos_openssl::error::ErrorStack| Refusal::Unread {
        why: why.to_string(),
    };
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
mod tests {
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
                permitted: None,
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
        let key = atomos_openssl::pkey::PKey::private_key_from_raw_bytes(
            &[1; 32],
            atomos_openssl::pkey::Id::ED25519,
        )
        .expect("a key");
        let mut builder = atomos_openssl::x509::X509::builder().expect("a builder");
        builder.set_pubkey(&key).expect("its key");
        if !hosts.is_empty() {
            let mut named = atomos_openssl::x509::extension::SubjectAlternativeName::new();
            for host in hosts {
                named.dns(host);
            }
            let named = named.build().expect("a name");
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

    #[test]
    fn a_machine_without_randomness_issues_nothing_and_says_why() {
        let unissued = super::Unissued::from(crate::random::Unavailable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        });
        assert!(
            atomos_error::said(&unissued).contains("no serial could be drawn: "),
            "{}",
            atomos_error::said(&unissued)
        );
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
