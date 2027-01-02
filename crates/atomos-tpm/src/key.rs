// SPDX-License-Identifier: Apache-2.0

//! The journal's anchor key: an ECDSA signing key the TPM makes again from
//! atomos's template each time it is used, which signs only where decision
//! 0065's moment holds (roadmap M4.123, requirement R1 of the sealer); and
//! what the TPM's other signing keys share with it -- a key kept outside the
//! TPM ([`KeyBlob`]), a key's public half, a key held to its kind.
//!
//! **Where it is** (vaultcentral's rule of row 17 under D-20261231-1922: no
//! blob at rest): nowhere but in the TPM. It is a primary of the owner
//! hierarchy, made by `TPM2_CreatePrimary` from its template ([`template`])
//! and let go of after each use; its private key is derived from the
//! hierarchy's seed and the template (TPM 2.0 Part 1, §26), so the same
//! template makes the same key at every boot and nothing of it is kept on a
//! disk. What a caller holds is its public half and its name, which are no
//! secret: [`check`] and [`sign`] make the key of this moment again and are
//! refused where it is named otherwise. Why a primary and not a persistent
//! handle, what each use costs, and the form on a TPM whose owner hierarchy
//! is closed (06-tpmownerauth's to build, by the coordinator's ruling of
//! 2027-01-01 15:40): docs/boot/tpm.md, "The journal's anchor key".
//!
//! **Its template** is its identity: its attributes, its curve, its policy
//! -- the moment's digest -- and its `unique` ([`UNIQUE`]). A change of any
//! is a rotation: another key, whose public half the journal anchors anew.
//! A moment of another Secure Boot state or another image's PCR-policy key
//! makes another key, as does a TPM cleared since; a new generation of
//! [`UNIQUE`] makes another on purpose. The anchor's move under the allowed
//! PCR 7 branch (06-setupseals2) and a policy bound to `TPM2_Sign` alone
//! (03-sealer's weighing of `PolicyCommandCode`) are each such a change of
//! its template, and so a rotation.
//!
//! **Its attributes** ([`ATTRIBUTES`], the one way a key of this kind is
//! made):
//!
//! - `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`: the TPM made its
//!   secret and it never leaves the TPM or its hierarchy.
//! - `sign`, neither `restricted` nor `decrypt`: it signs digests the
//!   signer hands it, and nothing else.
//! - `userWithAuth` clear: no authorization value opens it, its policy
//!   alone -- the moment ([`crate::policy::Moment`]).
//! - `adminWithPolicy` clear: the ADMIN role takes the empty authorization,
//!   so that `TPM2_Certify` of this key by whatever identity the machine is
//!   given stays possible; with it set, and no `PolicyCommandCode(Certify)`
//!   in the policy, no certifier could ever vouch for it.
//! - `noDA`: a machine that loses power without `TPM2_Shutdown` counts a
//!   dictionary-attack failure at its next start, and a TPM in lockout
//!   refuses every key without `noDA` (measured, research
//!   `device-identity-spikes/repro-da.sh`): the journal of such a machine
//!   would lose its anchor exactly when it matters.
//!
//! **Its curve**: P-384, atomos's curve, where the TPM offers it
//! (`TPM2_TestParms`), else P-256 -- CONTRIBUTING §4's standing exception
//! "a key inside a TPM, what the TPM offers". ECDSA over the curve's digest.

use atomos_cryptography::public_key::{self, Curve};
use atomos_cryptography::tpm::{
    self as binding, KeyPair, Kind, ObjectPublic, Primary, SigningKey, Template, Tpm, attribute,
};
use atomos_cryptography::tpm_policy::SHA256;

use crate::Error;
use crate::parent::StorageParent;
use crate::policy::{Moment, SignedPolicy};

/// The anchor key's `TPMA_OBJECT`: `fixedTPM`, `fixedParent`,
/// `sensitiveDataOrigin`, `noDA` and `sign`; nothing else.
pub const ATTRIBUTES: u32 = attribute::FIXED_TPM
    | attribute::FIXED_PARENT
    | attribute::SENSITIVE_DATA_ORIGIN
    | attribute::NO_DA
    | attribute::SIGN;

/// The largest marshalled half of a kept key: a `TPM2B_PUBLIC` of an ECC
/// key is about 150 bytes and a `TPM2B_PRIVATE` about 130; no TPM's
/// structures are larger than a few hundred bytes.
pub const LARGEST_HALF: usize = 2048;

/// SHA-384 by the TCG's identifier (`TPM_ALG_SHA384`): the digest an anchor
/// key's scheme names on P-384.
const SHA384: u16 = 0x000c;

/// A key the TPM made under the storage parent, kept outside it -- the
/// brake log's checkpoint key, the attestation key, a usage key --: its
/// `TPM2B_PUBLIC` followed by its `TPM2B_PRIVATE`, each a two-byte
/// big-endian length and its bytes -- the two files `tpm2_create` writes,
/// one after the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBlob {
    /// The two halves.
    pair: KeyPair,
}

impl KeyBlob {
    /// The key the TPM made, as `pair` keeps it.
    pub(crate) fn of(pair: KeyPair) -> Self {
        Self { pair }
    }

    /// Its two halves, as the binding takes them.
    pub(crate) fn pair(&self) -> &KeyPair {
        &self.pair
    }

    /// The key as it is kept.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.pair.public.as_slice(), self.pair.wrapped.as_slice()].concat()
    }

    /// The key kept as `bytes`. Only its framing is read here; the TPM reads
    /// the structures when it loads them, and the key's own module holds
    /// them to its kind.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where `bytes` are not two marshalled halves of at
    /// most [`LARGEST_HALF`] bytes each and nothing after them.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let (public, rest) = half(bytes).ok_or(Error::Unread("its public area"))?;
        let (private, rest) = half(rest).ok_or(Error::Unread("its private part"))?;
        if !rest.is_empty() {
            return Err(Error::Unread("bytes after its private part"));
        }
        Ok(Self {
            pair: KeyPair {
                public: public.to_vec(),
                wrapped: private.to_vec(),
            },
        })
    }
}

/// The first marshalled `TPM2B` of `bytes`, length and all, and the bytes
/// after it: none where it is empty, longer than [`LARGEST_HALF`] or cut
/// short. A kept key's framing, and the vault's seal's
/// ([`crate::vault::Sealed`]).
pub(crate) fn half(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*length));
    if length == 0 || length > LARGEST_HALF || rest.len() < length {
        return None;
    }
    Some(bytes.split_at(2 + length))
}

/// A signing key's public half: the curve, the key as a
/// `SubjectPublicKeyInfo` in DER, and the name the TPM knows it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// Its curve.
    pub curve: Curve,
    /// `SubjectPublicKeyInfo`, DER.
    pub spki: Vec<u8>,
    /// Its TPM name: the name algorithm, then the digest of its public area.
    pub name: Vec<u8>,
}

/// The curve the anchor key is made on: P-384 where `tpm` offers it, else
/// P-256.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not answer.
pub fn curve(tpm: &mut Tpm) -> Result<Curve, Error> {
    Ok(chosen(tpm.offers(Curve::P384)?))
}

/// The curve the anchor key is made on, where the TPM does or does not
/// offer P-384: P-256 every PC Client TPM offers.
#[must_use]
pub fn chosen(offers_p384: bool) -> Curve {
    if offers_p384 {
        Curve::P384
    } else {
        Curve::P256
    }
}

/// The anchor key's `unique`: atomos's label of it and its template's
/// generation, padded with noughts to the 32 bytes every TPM takes. A new
/// generation is a rotation: another key, whatever else the template holds.
pub const UNIQUE: [u8; 32] = padded(b"atomos journal anchor 1");

/// `label` followed by noughts to 32 bytes: a label longer does not compile.
const fn padded(label: &[u8]) -> [u8; 32] {
    let mut unique = [0; 32];
    let mut at = 0;
    while at < label.len() {
        unique[at] = label[at];
        at += 1;
    }
    unique
}

/// The template the anchor key is made from under `moment` on `curve`: a
/// primary of [`ATTRIBUTES`], the moment's digest its policy, [`UNIQUE`]
/// its `unique`.
#[must_use]
pub fn template(moment: &Moment, curve: Curve) -> Primary {
    Primary {
        template: Template {
            attributes: ATTRIBUTES,
            curve,
            policy: Some(moment.digest()),
        },
        unique: UNIQUE,
    }
}

/// The anchor key as the TPM made it from its template: its public half,
/// and its public area as the TPM marshalled it (`TPM2B_PUBLIC`), whose
/// digest its name is -- what a verifier reads its attributes and its
/// policy from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// Its public half.
    pub public: Public,
    /// Its `TPM2B_PUBLIC`.
    pub area: Vec<u8>,
}

/// The anchor key of `moment`, made by `tpm` from its template in the owner
/// hierarchy, in a session salted by `parent`, and let go of: the same key
/// for the same moment and template, at every boot.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not make it; [`Error::NotTheKey`]
/// where what it made is no ECDSA key of the template's curve and
/// attributes.
pub fn create(tpm: &mut Tpm, parent: &StorageParent, moment: &Moment) -> Result<Anchor, Error> {
    let curve = curve(tpm)?;
    let (made, area) = tpm.primary(parent.handle(), &template(moment, curve))?;
    let (public, _) = held(made, ATTRIBUTES, ANCHOR)?;
    Ok(Anchor { public, area })
}

/// The anchor key of `moment` made again, held to `name` -- the one its
/// caller was answered when the journal's anchor began.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not make it; [`Error::NotTheKey`]
/// where the key this moment makes is named otherwise: the moment's Secure
/// Boot state or PCR-policy key, or the template's generation, is another,
/// or the TPM was cleared since.
pub fn check(
    tpm: &mut Tpm,
    parent: &StorageParent,
    moment: &Moment,
    name: &[u8],
) -> Result<Anchor, Error> {
    let anchor = create(tpm, parent, moment)?;
    if anchor.public.name != name {
        return Err(renamed(&anchor.public.name, name));
    }
    Ok(anchor)
}

/// `name`, where it can be the anchor key's: SHA-256's identifier -- the
/// name algorithm of its template -- and a digest of SHA-256's 32 bytes;
/// held before the TPM is asked for anything.
///
/// # Errors
///
/// [`Error::NotTheKey`] where it cannot, the name given said.
pub fn named(name: &[u8]) -> Result<&[u8], Error> {
    match name.split_first_chunk::<2>() {
        Some((algorithm, digest))
            if u16::from_be_bytes(*algorithm) == SHA256 && digest.len() == 32 =>
        {
            Ok(name)
        }
        _ => Err(Error::NotTheKey {
            key: ANCHOR,
            why: format!(
                "the name given, {} ({} bytes), is no SHA-256 name -- its identifier and 32 bytes \
                 of digest --, as the anchor key's template names it",
                atomos_hexadecimal::encode(name),
                name.len()
            ),
        }),
    }
}

/// Why the key this moment makes, named `found`, is not the anchor key
/// named `expected`.
fn renamed(found: &[u8], expected: &[u8]) -> Error {
    Error::NotTheKey {
        key: ANCHOR,
        why: format!(
            "the key this moment makes is named {}, not {}: it was made under another Secure \
             Boot state, another image's PCR-policy key or another generation of its template, \
             or the TPM was cleared since",
            atomos_hexadecimal::encode(found),
            atomos_hexadecimal::encode(expected)
        ),
    }
}

/// What the anchor key is called where a key is held to it.
const ANCHOR: &str = "the journal's anchor key";

/// `loaded`, a key's public area as the TPM answered it, held to an ECDSA
/// signing key's kind -- P-256 or P-384, signing with the digest of its
/// curve's strength -- and to exactly `attributes`, as `key` -- what such a
/// key is called -- is made: its public half, and the policy it is bound
/// to.
pub(crate) fn held(
    loaded: ObjectPublic,
    attributes: u32,
    key: &'static str,
) -> Result<(Public, Vec<u8>), Error> {
    let not = |why: String| Error::NotTheKey { key, why };
    let Kind::Ecc {
        curve,
        x,
        y,
        signs_with,
    } = &loaded.kind
    else {
        return Err(not(format!("it is a {:?} object", loaded.kind)));
    };
    let curve =
        Curve::of(*curve).ok_or_else(|| not(format!("its curve is the TCG's {curve:#06x}")))?;
    // ECDSA with the digest of the curve's strength, the one scheme the
    // anchor key is made with ([`Curve::digest`]): a key that names another
    // is not it, and nothing signs for it with the curve's digest.
    let scheme = match curve {
        Curve::P256 => SHA256,
        Curve::P384 => SHA384,
    };
    if *signs_with != Some(scheme) {
        return Err(not(match signs_with {
            Some(digest) => format!(
                "its ECDSA scheme signs with the TCG's digest {digest:#06x}, not {scheme:#06x}"
            ),
            None => "its scheme is not ECDSA".to_owned(),
        }));
    }
    if loaded.attributes != attributes {
        return Err(not(format!(
            "its attributes are {:#010x}, not {attributes:#010x}",
            loaded.attributes
        )));
    }
    let spki = public_key::ecc_subject_public_key_info(curve, x, y)
        .map_err(|why| not(format!("its point is no key on {curve} ({why})")))?;
    Ok((
        Public {
            curve,
            spki,
            name: loaded.name,
        },
        loaded.policy,
    ))
}

/// `message` signed by the anchor key named `name`, made again from its
/// template in `moment` as `signed` -- the image's signature of PCR 11 --
/// shows it: ECDSA over the curve's digest of it, as DER. Whether the
/// moment holds is the TPM's to decide, by the policy the key was made
/// with: nothing here compares it first.
///
/// # Errors
///
/// [`Error::Tpm`] with `atomos_cryptography::tpm::Error::PolicyRefused`
/// where it does not -- after `sysinit`, with PCR 12 at anything but
/// noughts, under a policy another key signed --; [`Error::NotTheKey`]
/// where the key this moment makes is named otherwise than `name`, which
/// is asked nothing.
pub fn sign(
    tpm: &mut Tpm,
    parent: &StorageParent,
    moment: &Moment,
    signed: &SignedPolicy,
    name: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let curve = curve(tpm)?;
    let (r, s) = tpm
        .sign(
            parent.handle(),
            SigningKey::Primary {
                primary: &template(moment, curve),
                name,
            },
            curve,
            &moment.steps(signed),
            &curve.digest(message),
        )
        .map_err(|error| match error {
            binding::Error::OtherPrimary { found, expected } => renamed(&found, &expected),
            error => Error::Tpm(error),
        })?;
    signature(&r, &s)
}

/// The TPM's ECDSA signature, its integers `r` and `s`, in DER: a zero
/// integer, which no ECDSA signature holds, refused as an unfit answer.
pub(crate) fn signature(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Error> {
    public_key::ecdsa_signature(r, s)
        .map_err(|why| Error::Tpm(binding::Error::Unfit(format!("the TPM's signature: {why}"))))
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tpm::{Kind, ObjectPublic, attribute};
    use proptest::prelude::*;

    use super::{ANCHOR, ATTRIBUTES, KeyBlob, LARGEST_HALF, named};
    use crate::Error;

    /// Verifies: REQ-TPM-4. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_curve_is_p_384_where_the_tpm_offers_it_and_p_256_where_not() {
        use atomos_cryptography::public_key::Curve;
        assert_eq!(super::chosen(true), Curve::P384);
        assert_eq!(super::chosen(false), Curve::P256);
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn the_anchor_key_s_attributes_are_its_five_bits_of_tpm_2_0_part_2() {
        // fixedTPM 1, fixedParent 4, sensitiveDataOrigin 5, noDA 10, sign 18;
        // userWithAuth 6, adminWithPolicy 7, restricted 16, decrypt 17 clear.
        assert_eq!(
            ATTRIBUTES,
            (1 << 1) | (1 << 4) | (1 << 5) | (1 << 10) | (1 << 18)
        );
        for clear in [6, 7, 16, 17] {
            assert_eq!(ATTRIBUTES & (1 << clear), 0, "bit {clear}");
        }
        // The names atomos's code uses are those bits.
        assert_eq!(
            attribute::USER_WITH_AUTH
                | attribute::ADMIN_WITH_POLICY
                | attribute::RESTRICTED
                | attribute::DECRYPT,
            (1 << 6) | (1 << 7) | (1 << 16) | (1 << 17)
        );
    }

    /// Two halves framed as a kept key.
    fn framed(public: &[u8], private: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for half in [public, private] {
            bytes.extend_from_slice(&u16::try_from(half.len()).expect("short").to_be_bytes());
            bytes.extend_from_slice(half);
        }
        bytes
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-5. Technique: property. Oracle: relation.
        /// A kept key reads back as the bytes it is kept as.
        #[test]
        fn a_kept_key_reads_back_as_it_was_kept(
            public in proptest::collection::vec(any::<u8>(), 1..=LARGEST_HALF),
            private in proptest::collection::vec(any::<u8>(), 1..=LARGEST_HALF),
        ) {
            let bytes = framed(&public, &private);
            let blob = KeyBlob::read(&bytes).expect("read");
            prop_assert_eq!(blob.to_bytes(), bytes);
        }

        /// Verifies: REQ-TPM-5. Technique: property. Oracle: invariant.
        /// Any bytes are read or refused, never more.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(blob) = KeyBlob::read(&bytes) {
                prop_assert_eq!(blob.to_bytes(), bytes);
            }
        }
    }

    /// Verifies: REQ-TPM-5. Technique: partition. Oracle: relation.
    #[test]
    fn a_kept_key_of_two_framed_halves_reads_back_as_kept() {
        let bytes = framed(&[1, 2, 3], &[4, 5]);
        assert_eq!(KeyBlob::read(&bytes).expect("read").to_bytes(), bytes);
    }

    /// Verifies: REQ-TPM-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_kept_key_that_is_not_two_halves_is_refused_naming_what() {
        let refused = |bytes: &[u8], what: &str| matches!(KeyBlob::read(bytes), Err(Error::Unread(said)) if said == what);
        assert!(refused(&[], "its public area"));
        assert!(refused(&[0, 0], "its public area"));
        assert!(refused(&[0, 2, 1], "its public area"));
        let too_long = framed(&vec![1; LARGEST_HALF + 1], &[1]);
        assert!(refused(&too_long, "its public area"));
        assert!(refused(&[0, 1, 1], "its private part"));
        let mut trailing = framed(&[1], &[2]);
        trailing.push(3);
        assert!(refused(&trailing, "bytes after its private part"));
    }

    /// The public area of an anchor key on P-256, its point the curve's
    /// generator (SP 800-186, 3.2.1.3), with `attributes`.
    fn loaded(kind: Kind, attributes: u32) -> ObjectPublic {
        ObjectPublic {
            kind,
            attributes,
            policy: vec![9; 32],
            name: vec![0, 0x0b, 1],
        }
    }

    /// A point on `curve`, by the TCG's identifier, its x the generator's
    /// of P-256 and its y `y`.
    fn point(curve: u16, y: Vec<u8>) -> Kind {
        Kind::Ecc {
            signs_with: Some(super::SHA256),
            curve,
            x: atomos_hexadecimal::decode::<Vec<u8>>(
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            )
            .expect("hex"),
            y,
        }
    }

    /// The y of P-256's generator.
    fn generator_y() -> Vec<u8> {
        atomos_hexadecimal::decode::<Vec<u8>>(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        )
        .expect("hex")
    }

    /// The generator of P-256.
    fn generator() -> Kind {
        point(0x0003, generator_y())
    }

    /// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_loaded_key_is_the_anchor_key_only_as_an_ecdsa_key_of_its_curves_and_attributes() {
        let (public, policy) =
            super::held(loaded(generator(), ATTRIBUTES), ATTRIBUTES, super::ANCHOR)
                .expect("the anchor key");
        assert_eq!(public.curve, atomos_cryptography::public_key::Curve::P256);
        assert_eq!(public.name, [0, 0x0b, 1]);
        assert_eq!(policy, [9; 32]);
        let refused = |loaded: ObjectPublic| {
            super::held(loaded, ATTRIBUTES, super::ANCHOR)
                .err()
                .map_or_else(String::new, |error| {
                    error
                        .to_string()
                        .replacen("the key is not the journal's anchor key: ", "", 1)
                })
        };
        assert_eq!(refused(loaded(Kind::Rsa, ATTRIBUTES)), "it is a Rsa object");
        assert_eq!(
            refused(loaded(point(0x0010, generator_y()), ATTRIBUTES)),
            "its curve is the TCG's 0x0010"
        );
        assert_eq!(
            refused(loaded(generator(), ATTRIBUTES | attribute::USER_WITH_AUTH)),
            format!(
                "its attributes are {:#010x}, not {ATTRIBUTES:#010x}",
                ATTRIBUTES | attribute::USER_WITH_AUTH
            )
        );
        let signing = |signs_with| {
            let Kind::Ecc { curve, x, y, .. } = generator() else {
                unreachable!("generator() is a point, an ECC key's kind")
            };
            Kind::Ecc {
                curve,
                x,
                y,
                signs_with,
            }
        };
        assert_eq!(
            refused(loaded(signing(Some(super::SHA384)), ATTRIBUTES)),
            "its ECDSA scheme signs with the TCG's digest 0x000c, not 0x000b"
        );
        assert_eq!(
            refused(loaded(signing(None), ATTRIBUTES)),
            "its scheme is not ECDSA"
        );
        assert!(
            refused(loaded(point(0x0003, vec![1; 32]), ATTRIBUTES))
                .starts_with("its point is no key on P-256 ("),
            "a point off the curve is no key"
        );
    }

    /// Verifies: REQ-TPM-39. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 1, §26: a primary is its template's, every field of it).
    /// The anchor key's template: its attributes, the moment's digest as its
    /// policy, on the curve asked, its `unique` atomos's label and
    /// generation -- each moment its own template, the same moment the same.
    #[test]
    fn the_anchor_key_s_template_is_its_attributes_the_moment_s_policy_and_its_unique() {
        use atomos_cryptography::public_key::Curve;
        use atomos_cryptography::tpm::Template;

        use crate::policy::{Moment, PolicyKey};

        let key = |pem: &[u8]| PolicyKey::read(pem).expect("a key");
        let one = key(include_bytes!(
            "../tests/fixtures/policy-key/policy-key-one.pem"
        ));
        let moment = Moment::new(one.clone(), [7; 32]);
        let made = super::template(&moment, Curve::P256);
        assert_eq!(
            made.template,
            Template {
                attributes: ATTRIBUTES,
                curve: Curve::P256,
                policy: Some(moment.digest()),
            }
        );
        assert_eq!(made.unique, super::UNIQUE);
        assert_eq!(super::template(&moment, Curve::P256), made);
        // Another Secure Boot state, another PCR-policy key, another curve:
        // each another template, so another key.
        let other = key(include_bytes!(
            "../tests/fixtures/policy-key/policy-key-other.pem"
        ));
        for (moment, curve) in [
            (Moment::new(one, [8; 32]), Curve::P256),
            (Moment::new(other, [7; 32]), Curve::P256),
            (moment, Curve::P384),
        ] {
            assert_ne!(super::template(&moment, curve), made);
        }
    }

    /// Verifies: REQ-TPM-39. Technique: boundary. Oracle: specification.
    /// The `unique` is the label and its generation in ASCII, then noughts
    /// to the 32 bytes a P-256 TPM's `TPM2B_ECC_PARAMETER` holds.
    #[test]
    fn the_unique_is_atomos_s_label_and_generation_padded_with_noughts_to_32_bytes() {
        let label = b"atomos journal anchor 1";
        assert_eq!(&super::UNIQUE[..label.len()], label);
        assert!(super::UNIQUE[label.len()..].iter().all(|&byte| byte == 0));
        assert_eq!(super::padded(&[1; 32]), [1; 32]);
        assert_eq!(super::padded(&[]), [0; 32]);
    }

    /// Verifies: REQ-TPM-39. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_this_moment_makes_of_another_name_is_refused_naming_both_and_why() {
        let refused = super::renamed(&[0, 0x0b, 1], &[0, 0x0b, 2]).to_string();
        assert_eq!(
            refused,
            "the key is not the journal's anchor key: the key this moment makes is named \
             000b01, not 000b02: it was made under another Secure Boot state, another image's \
             PCR-policy key or another generation of its template, or the TPM was cleared since"
        );
    }

    /// Verifies: REQ-TPM-39. Technique: boundary, partition. Oracle:
    /// specification.
    #[test]
    fn a_name_is_the_anchor_key_s_only_as_sha_256_s_identifier_and_32_bytes() {
        let name = [&[0, 0x0b][..], &[0x5c; 32]].concat();
        assert_eq!(named(&name).expect("a SHA-256 name"), name.as_slice());
        for other in [
            Vec::new(),
            vec![0],
            vec![0, 0x0b],
            [&[0, 0x0b][..], &[0x5c; 31]].concat(),
            [&[0, 0x0b][..], &[0x5c; 33]].concat(),
            [&[0, 0x0c][..], &[0x5c; 32]].concat(),
            [&[0, 0x0c][..], &[0x5c; 48]].concat(),
        ] {
            assert!(
                matches!(named(&other), Err(Error::NotTheKey { key: ANCHOR, .. })),
                "{other:02x?}"
            );
        }
        assert_eq!(
            named(&[0, 0x0c, 1]).expect_err("refused").to_string(),
            "the key is not the journal's anchor key: the name given, 000c01 (3 bytes), is no \
             SHA-256 name -- its identifier and 32 bytes of digest --, as the anchor key's \
             template names it"
        );
    }

    /// Verifies: REQ-TPM-4. Technique: boundary. Oracle: specification
    /// (SEC 1 §4.1.3: an ECDSA signature's integers lie in [1, n-1]).
    #[test]
    fn a_signature_of_a_zero_integer_is_refused_as_the_tpm_s_unfit_answer() {
        assert_eq!(
            super::signature(&[1], &[2]).expect("DER"),
            [0x30, 6, 0x02, 1, 1, 0x02, 1, 2]
        );
        for (r, s) in [(&[0_u8][..], &[2_u8][..]), (&[1], &[0, 0])] {
            let refused = super::signature(r, s).expect_err("no signature");
            assert!(
                matches!(
                    &refused,
                    Error::Tpm(atomos_cryptography::tpm::Error::Unfit(said))
                        if said.starts_with("the TPM's signature: ")
                ),
                "{refused:?}"
            );
        }
    }
}
