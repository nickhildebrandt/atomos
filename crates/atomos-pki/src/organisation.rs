// SPDX-License-Identifier: Apache-2.0

//! An organisation's own certificate authority, which a project names for
//! its machines to trust (the owner, 2026-12-23 06:52, D-20261223-0652-4),
//! valid for the project's own domain alone (D-20261224-1413-11).
//!
//! [`Authority::read`] takes the PEM a project gives and refuses, with a
//! sentence, what is no authority to trust: text that is not one
//! certificate alone, a private key beside it, a certificate that is no
//! authority (RFC 5280, 4.2.1.9), one whose days are over, and one whose
//! key is weaker than [`STRENGTH`] bits.
//!
//! What the authority vouches for is held to the project domain however
//! far its own name constraints reach, or where it has none, by an anchor
//! of atomos's that certifies the authority anew ([`Constrained`]): a
//! [`Profile::ConstraintAnchor`] permitting the domain alone -- its DNS
//! names, and the hosts of URIs and mailboxes at it and below it -- and no
//! address, and below it a [`Profile::CrossCertificate`] of the authority's
//! subject and key under the same constraint, or the narrower one its own
//! leave ([`ProjectDomain::held`]). Whatever the authority signed chains,
//! through the cross-certificate, to the anchor, and every verifier that
//! reads a store -- OpenSSL, `GnuTLS`, NSS, Go's and webpki -- holds a chain
//! to the constraints of each certificate on it, in the forms of name it
//! constrains: what none of them holds to a subtree is said in decision
//! 0391's record. The anchor's key is made for that one signature and
//! dropped: nothing atomos keeps can sign under the anchor again, so the
//! pair is made once and kept ([`Constrained::read`]), and made anew for
//! another domain or another authority.

use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::policy::keys::KeyKind;

use crate::domain::{Held, ProjectDomain, Unheld};
use crate::profile::{self, Profile, Unissued};

/// The fewest bits of security an authority's key has, as NIST SP 800-57
/// counts them: the cryptography policy's floor, "nothing under 128 bits"
/// ([`atomos_cryptography::policy::CLASSICAL`], the weakest groups it
/// allows): RSA of 3072 bits, a curve of 256.
pub const STRENGTH: u32 = 128;

/// The PEM label of a certificate (RFC 7468, 5.1).
const CERTIFICATE: &str = "CERTIFICATE";

/// What a PEM block's opening line begins with (RFC 7468, 2).
const BEGIN: &str = "-----BEGIN ";

atomos_error::error! {
    /// Why a text is no authority a project's machines trust.
    #[derive(Debug)]
    pub enum Refused {
        /// It holds a private key: what signs in the authority's name, which is
        /// never given to a machine that trusts it.
        #[error(
            "it holds a private key ({label}): an authority is trusted by its certificate alone, and \
             its key stays with the organisation; take the key out and keep it secret"
        )]
        PrivateKey {
            /// The block's label, as written.
            label: String,
        },
        /// It holds a block that is no certificate.
        #[error("it holds a {label} block, and an authority is given as one certificate alone")]
        Other {
            /// The block's label, as written.
            label: String,
        },
        /// It holds no certificate, or more than one.
        #[error(
            "it holds {found} certificates, and an authority is given as one; give each its own entry"
        )]
        NotOne {
            /// How many it holds.
            found: usize,
        },
        /// OpenSSL could not read it as a certificate, or it carries its
        /// `nameConstraints` more than once, which RFC 5280 (4.2) forbids.
        #[error("it is no certificate OpenSSL can read: {0}")]
        Unread(atomos_cryptography::Refused),
        /// The certificate is no authority's, or its key may sign none.
        #[error(
            "{name} is not a certificate authority: its basicConstraints do not say it may sign \
             certificates (RFC 5280, 4.2.1.9), or its keyUsage leaves keyCertSign out (4.2.1.3)"
        )]
        NotAuthority {
            /// Its name, as [`Authority::name`] says it.
            name: String,
        },
        /// Its days are over.
        #[error("{name} expired on {ended}, and nothing it signed is valid any more")]
        Expired {
            /// Its name.
            name: String,
            /// When it ended, as a certificate writes it.
            ended: String,
        },
        /// Its key is weaker than the policy allows.
        #[error(
            "{name}'s key has {bits} bits of security, and an authority's has {STRENGTH} at the \
             least (NIST SP 800-57): RSA of 3072 bits, or a curve of 256"
        )]
        Weak {
            /// Its name.
            name: String,
            /// Its bits of security.
            bits: u32,
        },
    }
}

/// An organisation's authority, read and judged.
#[derive(Debug, Clone)]
pub struct Authority {
    certificate: Certificate,
    /// The DER of its own `nameConstraints`, read once: none where it
    /// carries none.
    constraints: Option<Vec<u8>>,
    name: String,
    fingerprint: String,
    ends: i64,
}

impl Authority {
    /// The authority `pem` gives, judged at `now`, seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`Refused`] saying why it is none to trust.
    pub fn read(pem: &str, now: i64) -> Result<Self, Refused> {
        let mut found = 0;
        for line in pem.lines() {
            let Some(label) = line
                .trim_end()
                .strip_prefix(BEGIN)
                .and_then(|rest| rest.strip_suffix("-----"))
            else {
                continue;
            };
            if label.ends_with("PRIVATE KEY") {
                return Err(Refused::PrivateKey {
                    label: label.to_owned(),
                });
            }
            if label != CERTIFICATE {
                return Err(Refused::Other {
                    label: label.to_owned(),
                });
            }
            found += 1;
        }
        if found != 1 {
            return Err(Refused::NotOne { found });
        }
        let certificate = Certificate::read_pem(pem.as_bytes()).map_err(Refused::Unread)?;
        let digest = certificate.fingerprint().map_err(Refused::Unread)?;
        let name = named(&certificate, &digest);
        let constraints = certificate
            .name_constraints()
            .map_err(Refused::Unread)?
            .map(<[u8]>::to_vec);
        if !certificate.is_authority() || !certificate.signs_certificates() {
            return Err(Refused::NotAuthority { name });
        }
        let ends = certificate.not_after().map_err(Refused::Unread)?;
        if ends < now {
            let ended = atomos_cryptography::certificate::written(ends).map_err(Refused::Unread)?;
            return Err(Refused::Expired { name, ended });
        }
        let bits = certificate
            .public_key()
            .map_err(Refused::Unread)?
            .security_bits();
        if bits < STRENGTH {
            return Err(Refused::Weak { name, bits });
        }
        Ok(Self {
            certificate,
            constraints,
            name,
            fingerprint: atomos_hexadecimal::encode_upper_separated(digest, ':'),
            ends,
        })
    }

    /// Its subject's common name, as a person reads it; its fingerprint
    /// where it has none.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The SHA-256 of its DER, in pairs of upper-case hexadecimal digits
    /// with colons between, as a browser shows a certificate's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// When it ends, in seconds since 1970.
    #[must_use]
    pub fn ends(&self) -> i64 {
        self.ends
    }

    /// The certificate.
    #[must_use]
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// What it is held to under `domain`: the domain's subtree, or the
    /// part of it its own name constraints permit (D-20261224-1413-11;
    /// [`ProjectDomain::held`]).
    ///
    /// # Errors
    ///
    /// [`Unheld`] where its own name constraints do not read, or leave
    /// nothing of the domain.
    pub fn held(&self, domain: &ProjectDomain) -> Result<Held, Unheld> {
        domain.held(self.constraints.as_deref())
    }

    /// The anchor and the cross-certificate that hold it to `domain`, made
    /// at `now` with a key made for them and dropped: valid from when the
    /// authority is, or an hour before `now` where it began earlier, until
    /// it ends -- or until the anchor's profile ends, a root's, where that
    /// is sooner.
    ///
    /// # Errors
    ///
    /// [`Unissued`] where its own name constraints leave nothing of the
    /// domain ([`Unissued::Unheld`]), it began after it ends by the
    /// profile's bound, or the cryptography would not make a key or sign.
    pub fn constrained(&self, domain: &ProjectDomain, now: i64) -> Result<Constrained, Unissued> {
        // What it is held to is known before anything is made.
        let key = profile::key(KeyKind::ConstraintAnchor)?;
        let from = self
            .certificate
            .not_before()?
            .max(now.saturating_sub(profile::BACKDATING));
        let until = self.ends.min(profile::root_until(from));
        let name = anchor_name(&self.certificate, domain)?;
        let holding = Profile::ConstraintAnchor {
            domain,
            name: &name,
        };
        let anchor = profile::issue(&holding, &key.public()?, Issuer::Itself(&key), from, until)?;
        let held = self.held(domain)?;
        let crossing = Profile::CrossCertificate {
            of: &self.certificate,
            constraints: held.der(),
        };
        let theirs = self.certificate.public_key()?;
        let issuer = Issuer::Authority(&anchor, &key);
        let cross = profile::issue(&crossing, &theirs, issuer, from, until)?;
        Ok(Constrained { anchor, cross })
    }
}

/// What [`anchor_name`]'s digest is a name of, its [`Framed`](atomos_cryptography::digest::Framed) domain.
const ANCHOR: &str = "the constraint anchor of an organisation's authority and a domain";

/// The common name of the anchor that holds the authority of
/// `certificate` to `domain`: `atomos constraint` and the first ten bytes,
/// in hexadecimal, of the framed SHA-256 of the authority's fingerprint and
/// the domain -- the one anchor of that authority and domain, named within
/// X.520's sixty-four characters of a common name whatever the authority's
/// own name and the domain's length.
///
/// # Errors
///
/// [`Refused`](atomos_cryptography::Refused) where OpenSSL cannot write
/// the certificate's DER.
fn anchor_name(
    certificate: &Certificate,
    domain: &ProjectDomain,
) -> Result<String, atomos_cryptography::Refused> {
    let digest = atomos_cryptography::digest::framed(
        ANCHOR,
        &[&certificate.fingerprint()?, domain.as_str().as_bytes()],
    );
    Ok(format!(
        "atomos constraint {}",
        atomos_hexadecimal::encode_upper_separated(&digest[..10], ':')
    ))
}

/// `certificate`'s name as a person reads it: its subject's common name,
/// or its `fingerprint` where it has none.
fn named(certificate: &Certificate, fingerprint: &[u8]) -> String {
    match certificate.subject_common_name() {
        Some(name) => name,
        None => format!(
            "the authority {}",
            atomos_hexadecimal::encode_upper_separated(fingerprint, ':')
        ),
    }
}

/// An authority held to a domain: the anchor atomos made for it, and the
/// authority certified anew by it.
#[derive(Debug, Clone)]
pub struct Constrained {
    anchor: Certificate,
    cross: Certificate,
}

atomos_error::error! {
    /// Why a kept pair is not the one an authority is held to its domain by.
    #[derive(Debug)]
    pub enum Unkept {
        /// It is not two certificates OpenSSL can read.
        #[error("it is not the two certificates atomos writes, an anchor and a cross-certificate")]
        Unread,
        /// Its cross-certificate is of another authority, or another domain's,
        /// or its anchor did not sign it.
        #[error("it holds the anchor of another authority or domain: {why}")]
        Another {
            /// What does not hold.
            why: String,
        },
        /// The pair ended, by the anchor's profile, before the authority did.
        #[error("the pair ended on {ended}, seconds since 1970")]
        Ended {
            /// When.
            ended: i64,
        },
    }
}

impl Constrained {
    /// The pair as [`Constrained::pem`] wrote it, held to be `authority`'s
    /// for `domain` at `now`, seconds since 1970: the anchor named for both
    /// and signed by itself, the cross-certificate of the authority's
    /// subject and key, the anchor's signature over it, the name
    /// constraints of each as the profiles write them -- the domain's on
    /// the anchor, what the authority is held to on the cross-certificate
    /// ([`Authority::held`]) -- and neither ended.
    ///
    /// # Errors
    ///
    /// [`Unkept`] where it is none, another's, or ended.
    pub fn read(
        pem: &str,
        authority: &Authority,
        domain: &ProjectDomain,
        now: i64,
    ) -> Result<Self, Unkept> {
        let unread = |_: atomos_cryptography::Refused| Unkept::Unread;
        let certificates = Certificate::read_pem_chain(pem.as_bytes()).map_err(unread)?;
        let mut certificates = certificates.into_iter();
        let (Some(anchor), Some(cross), None) = (
            certificates.next(),
            certificates.next(),
            certificates.next(),
        ) else {
            return Err(Unkept::Unread);
        };
        let another = |why: &str| Unkept::Another {
            why: why.to_owned(),
        };
        let name = anchor_name(&authority.certificate, domain).map_err(unread)?;
        if anchor.subject_common_name().as_deref() != Some(name.as_str())
            || !anchor.signed_by(&anchor).unwrap_or(false)
        {
            return Err(another("its anchor is named for another"));
        }
        let key = authority.certificate.public_key().and_then(|key| key.der());
        let key = key.map_err(unread)?;
        let theirs = cross.public_key().and_then(|key| key.der());
        let theirs = theirs.map_err(unread)?;
        if theirs != key || !cross.signed_by(&anchor).unwrap_or(false) {
            return Err(another(
                "its cross-certificate is not of this authority by this anchor",
            ));
        }
        let anchored = domain.anchored();
        let held = authority.held(domain).map_err(|_| Unkept::Unread)?;
        if anchor.name_constraints().ok().flatten() != Some(anchored.der())
            || cross.name_constraints().ok().flatten() != Some(held.der())
        {
            return Err(another(
                "its name constraints are not those that hold this authority to this domain",
            ));
        }
        let ended = cross.not_after().map_err(unread)?;
        let ended = ended.min(anchor.not_after().map_err(unread)?);
        if ended <= now {
            return Err(Unkept::Ended { ended });
        }
        Ok(Self { anchor, cross })
    }

    /// The anchor.
    #[must_use]
    pub fn anchor(&self) -> &Certificate {
        &self.anchor
    }

    /// The cross-certificate.
    #[must_use]
    pub fn cross(&self) -> &Certificate {
        &self.cross
    }

    /// Both in PEM, the anchor first: what is kept, and what
    /// [`Constrained::read`] reads.
    ///
    /// # Errors
    ///
    /// [`atomos_cryptography::Refused`] where OpenSSL would not write
    /// them.
    pub fn pem(&self) -> Result<String, atomos_cryptography::Refused> {
        Ok(format!("{}{}", self.anchor.pem()?, self.cross.pem()?))
    }
}
