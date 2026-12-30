// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Elliptic curve keys over Weierstrass curves (`EC_KEY`), the groups
//! they are keys of (`EC_GROUP`) and the points of those groups
//! (`EC_POINT`): what ECDSA signs with and ECDH agrees with, on a named
//! curve such as P-256 or P-384.

use std::{fmt, ptr};

use crate::bn::{BigNumContextRef, BigNumRef};
use crate::error::{ErrorStack, Refusal};
use crate::nid::Nid;
use crate::raw::foreign::{ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p};

/// The first byte of a point in SEC 1's uncompressed form (section
/// 2.3.3).
const UNCOMPRESSED_TAG: u8 = 0x04;

/// How a point is written as bytes (SEC 1, section 2.3.3). atomos writes
/// and reads P-384's points in one form alone, the uncompressed one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PointConversionForm(ffi::point_conversion_form_t);

impl PointConversionForm {
    /// `0x04`, then the x and the y coordinate, each as wide as the field.
    pub const UNCOMPRESSED: PointConversionForm =
        PointConversionForm(ffi::point_conversion_form_t_POINT_CONVERSION_UNCOMPRESSED);
}

impl fmt::Debug for PointConversionForm {
    /// The name the crate gives the value (`PointConversionForm::UNCOMPRESSED`), or the
    /// number OpenSSL gives one the crate names not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UNCOMPRESSED => f.write_str("PointConversionForm::UNCOMPRESSED"),
            Self(other) => f.debug_tuple("PointConversionForm").field(&other).finish(),
        }
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::EC_GROUP;
    fn drop = ffi::EC_GROUP_free;

    /// The group of an elliptic curve: its field, its equation and its
    /// generator, owned.
    pub struct EcGroup;
    /// The group of an elliptic curve, borrowed.
    pub struct EcGroupRef;
}

impl EcGroup {
    /// `EC_GROUP_new_by_curve_name()` (`openssl/ec.h`): the group of the named
    /// curve `nid`.
    ///
    /// # Errors
    ///
    /// If OpenSSL knows no curve of that name.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use atomos_openssl::ec::EcGroup;
    /// use atomos_openssl::nid::Nid;
    /// use atomos_openssl::pkey::PKey;
    ///
    /// let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
    /// let key = PKey::generate_ec(&group)?;
    /// assert_eq!(key.ec_curve(), Some(Nid::SECP384R1));
    /// # Ok(()) }
    /// ```
    #[doc(alias = "EC_GROUP_new_by_curve_name")]
    pub fn from_curve_name(nid: Nid) -> Result<EcGroup, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::EC_GROUP_new_by_curve_name(nid.as_raw()) })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { EcGroup::from_ptr(made) })
    }
}

impl EcGroupRef {
    /// `EC_GROUP_get_curve_name()` (`openssl/ec.h`): the name of the group's
    /// curve: every group of this crate is made by
    /// [`EcGroup::from_curve_name`], so it is a named curve's, and none of
    /// explicit parameters is ever made.
    #[doc(alias = "EC_GROUP_get_curve_name")]
    #[must_use]
    pub fn curve_name(&self) -> Nid {
        // SAFETY: OS-3: the group is live for the call.
        Nid::from_raw(unsafe { ffi::EC_GROUP_get_curve_name(self.as_ptr()) })
    }

    /// `EC_GROUP_get_order()` (`openssl/ec.h`): the order of the group's
    /// generator, written to `order`.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot copy it.
    #[doc(alias = "EC_GROUP_get_order")]
    pub fn order(
        &self,
        order: &mut BigNumRef,
        context: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the group, the number and the context are live for
        // the call, the number and the context reached through `&mut`;
        // OpenSSL copies the order into the number.
        cvt(unsafe { ffi::EC_GROUP_get_order(self.as_ptr(), order.as_ptr(), context.as_ptr()) })?;
        Ok(())
    }
}

impl fmt::Debug for EcGroupRef {
    /// The curve's short name, or `None` where OpenSSL's table has none.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.curve_name().short_name().ok();
        f.debug_struct("EcGroup").field("curve", &name).finish()
    }
}

impl fmt::Debug for EcGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::EC_POINT;
    fn drop = ffi::EC_POINT_free;

    /// A point of an elliptic curve's group, owned.
    pub struct EcPoint;
    /// A point of an elliptic curve's group, borrowed.
    pub struct EcPointRef;
}

impl EcPoint {
    /// `EC_POINT_new()` (`openssl/ec.h`): a new point of `group`: the point at
    /// infinity until it is set.
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the point.
    #[doc(alias = "EC_POINT_new")]
    pub fn new(group: &EcGroupRef) -> Result<EcPoint, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-3: the group is live for the
        // call, and the point keeps no reference to it. OS-4: the pointer
        // is checked for null, and `new` hands its one reference over.
        let made = cvt_p(unsafe { ffi::EC_POINT_new(group.as_ptr()) })?;
        // SAFETY: OS-4: checked for null above, and the call hands its one
        // reference over to the owner made here.
        Ok(unsafe { EcPoint::from_ptr(made) })
    }

    /// `EC_POINT_new()` and `EC_POINT_oct2point()` (`openssl/ec.h`): the point
    /// of `group` that `bytes` write in SEC 1's uncompressed form (section
    /// 2.3.3): `0x04`, then the x and the y coordinate, each as wide as the
    /// field. The one form atomos writes is the one it reads, so one point has
    /// one byte string: the compressed form (`0x02`, `0x03`), the hybrid form
    /// (`0x06`, `0x07`, which RFC 5480 section 2.2 says MUST NOT be used) and
    /// the point at infinity (`0x00`), which is no public key (SEC 1, section
    /// 3.2.2), are refused, and so is a point that is not on the curve.
    ///
    /// # Errors
    ///
    /// [`Refusal::Malformed`](crate::error::Refusal::Malformed) for a form
    /// other than the uncompressed one; OpenSSL's error where `bytes`
    /// write no point of the group.
    #[doc(alias = "EC_POINT_new")]
    #[doc(alias = "EC_POINT_oct2point")]
    pub fn from_bytes(
        group: &EcGroupRef,
        bytes: &[u8],
        context: &mut BigNumContextRef,
    ) -> Result<EcPoint, ErrorStack> {
        if bytes.first() != Some(&UNCOMPRESSED_TAG) {
            return Err(ErrorStack::refused(Refusal::Malformed(
                "a point in another form than SEC 1's uncompressed one",
            )));
        }
        Self::from_any_form(group, bytes, context)
    }

    /// The point of `group` that `bytes` write in any of SEC 1's forms
    /// (`EC_POINT_oct2point`): for what OpenSSL itself wrote of a key it
    /// holds, which the crate then writes uncompressed.
    pub(crate) fn from_any_form(
        group: &EcGroupRef,
        bytes: &[u8],
        context: &mut BigNumContextRef,
    ) -> Result<EcPoint, ErrorStack> {
        let point = EcPoint::new(group)?;
        // SAFETY: OS-3: the group, the point -- owned above -- and the
        // context are live for the call. OS-6: OpenSSL reads `bytes.len()`
        // bytes, the slice's own length.
        cvt(unsafe {
            ffi::EC_POINT_oct2point(
                group.as_ptr(),
                point.as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
                context.as_ptr(),
            )
        })?;
        Ok(point)
    }
}

impl EcPointRef {
    /// `EC_POINT_mul()` (`openssl/ec.h`): the point set to `group`'s generator
    /// times `scalar`: the public point of the private scalar.
    ///
    /// # Errors
    ///
    /// If the point is not of `group`, or OpenSSL cannot multiply.
    #[doc(alias = "EC_POINT_mul")]
    pub fn mul_generator(
        &mut self,
        group: &EcGroupRef,
        scalar: &BigNumRef,
        context: &mut BigNumContextRef,
    ) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the group, the point -- reached through `&mut` --,
        // the scalar and the context are live for the call; the two null
        // pointers ask for no second term, a point times a scalar, as
        // `EC_POINT_mul` allows.
        cvt(unsafe {
            ffi::EC_POINT_mul(
                group.as_ptr(),
                self.as_ptr(),
                scalar.as_ptr(),
                ptr::null(),
                ptr::null(),
                context.as_ptr(),
            )
        })?;
        Ok(())
    }

    /// `EC_POINT_point2oct()` (`openssl/ec.h`): the point written in `form`.
    ///
    /// # Errors
    ///
    /// If the point is not of `group`.
    #[doc(alias = "EC_POINT_point2oct")]
    pub fn to_bytes(
        &self,
        group: &EcGroupRef,
        form: PointConversionForm,
        context: &mut BigNumContextRef,
    ) -> Result<Vec<u8>, ErrorStack> {
        let written = |into: *mut u8, room: usize| {
            // SAFETY: OS-3: the group, the point and the context are live
            // for the call. OS-6: OpenSSL writes at most `room` bytes to
            // `into`, a buffer of that length, or none where it is null and
            // `room` nought, and answers the length either way, nought for
            // an error.
            let length = unsafe {
                ffi::EC_POINT_point2oct(
                    group.as_ptr(),
                    self.as_ptr(),
                    form.0,
                    into,
                    room,
                    context.as_ptr(),
                )
            };
            if length == 0 {
                Err(ErrorStack::get())
            } else {
                Ok(length)
            }
        };
        let mut bytes = vec![0; written(ptr::null_mut(), 0)?];
        let length = written(bytes.as_mut_ptr(), bytes.len())?;
        bytes.truncate(length);
        Ok(bytes)
    }
}

impl fmt::Debug for EcPointRef {
    /// The type's name alone: a point is read by its bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcPoint").finish_non_exhaustive()
    }
}

impl fmt::Debug for EcPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::{EcGroup, EcPoint, PointConversionForm};
    use crate::bn::{BigNum, BigNumContext};
    use crate::error::Refusal;
    use crate::nid::Nid;
    use crate::pkey::PKey;
    use crate::raw::sys as ffi;

    /// A P-256 public key whose explicit parameters name P-256's field,
    /// equation and order, with twice P-256's generator as its generator:
    /// a valid group that matches no named curve.
    const UNNAMED: &str = "-----BEGIN PUBLIC KEY-----
MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAA
AAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA////
///////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSd
NgiG5wSTamZ44ROdJreBn36QBEEEfPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI
/EdmmXgHd1UQ247QQCk9msafdDDbun2t5jzpgimeBLedInhz0QIhAP////8AAAAA
//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABBLUN9N8KBKDA+nQR5t99tCA
nVVdwVJ6RrGbgZhTrPbBLB6BGDg6NcmQxBZvYf8cx8AOWCu05cZhPsDqvs+4zws=
-----END PUBLIC KEY-----
";

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_generated_on_a_named_curve_is_a_key_of_that_curve() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        assert_eq!(group.curve_name(), Nid::SECP384R1);
        assert_eq!(
            format!("{group:?}"),
            "EcGroup { curve: Some(\"secp384r1\") }"
        );
        let key = PKey::generate_ec(&group).expect("a key");
        assert_eq!(key.ec_curve(), Some(Nid::SECP384R1));
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_that_is_no_curve_is_refused() {
        assert!(EcGroup::from_curve_name(Nid::SHA1).is_err());
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_of_explicit_parameters_that_match_no_curve_has_no_name() {
        let key = PKey::public_key_from_pem(UNNAMED.as_bytes()).expect("a key");
        assert_eq!(key.id(), crate::pkey::Id::EC);
        assert_eq!(key.ec_curve(), None);
    }

    /// Verifies: OS-1. Technique: partition. Oracle: specification.
    ///
    /// The declarations of the enum of point forms are OpenSSL's: bindgen
    /// declares each of its forms, and each is SEC 1's first byte of that
    /// form.
    #[test]
    fn the_forms_are_sec_1_s_first_bytes_and_atomos_names_the_uncompressed_alone() {
        // SEC 1, 2.3.3: 0x02 or 0x03 a compressed point, 0x04 an
        // uncompressed one, 0x06 or 0x07 a hybrid one, the low bit y's.
        assert_eq!(ffi::point_conversion_form_t_POINT_CONVERSION_COMPRESSED, 2);
        assert_eq!(PointConversionForm::UNCOMPRESSED.0, 4);
        assert_eq!(ffi::point_conversion_form_t_POINT_CONVERSION_HYBRID, 6);
    }

    /// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-272. Technique: partition. Oracle: specification.
    #[test]
    fn p_384_s_order_and_generator_are_the_standard_s() {
        // FIPS 186-5's P-384 (SP 800-186, 3.2.1.4): n, and G = 1 * G.
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let mut context = BigNumContext::new().expect("a context");
        let mut order = BigNum::new().expect("a number");
        group.order(&mut order, &mut context).expect("the order");
        assert_eq!(
            hex::encode(order.to_vec()),
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
             581a0db248b0a77aecec196accc52973"
        );
        let mut generator = EcPoint::new(&group).expect("a point");
        assert_eq!(format!("{generator:?}"), "EcPoint { .. }");
        generator
            .mul_generator(&group, &BigNum::from_u32(1).expect("one"), &mut context)
            .expect("multiplied");
        let written = generator
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
            .expect("written");
        assert_eq!(
            hex::encode(&written),
            "04\
             aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
             5502f25dbf55296c3a545e3872760ab7\
             3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
             0a60b1ce1d7e819d7a431d7c90ea0e5f"
        );
        // Read back, the same point; one byte changed, no point of the
        // curve, refused.
        let read = EcPoint::from_bytes(&group, &written, &mut context).expect("on the curve");
        assert_eq!(
            read.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
                .expect("written"),
            written
        );
        let mut off = written.clone();
        off[96] ^= 1;
        assert!(EcPoint::from_bytes(&group, &off, &mut context).is_err());
    }

    /// Verifies: REQ-CRYPTO-272. Technique: partition. Oracle: specification.
    ///
    /// The strict elliptic curve constructors (archreview-r46 Q2-3,
    /// archreview-r91 Q2-3). Inputs: partition (each of SEC 1's forms of one
    /// point, and the point at infinity). Decided by: SEC 1, section 2.3.3 (the
    /// forms' first bytes), RFC 5480 section 2.2 (the hybrid form MUST NOT be
    /// used).
    #[test]
    fn a_point_is_read_in_the_uncompressed_form_alone() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let mut context = BigNumContext::new().expect("a context");
        let mut point = EcPoint::new(&group).expect("a point");
        point
            .mul_generator(&group, &BigNum::from_u32(5).expect("5"), &mut context)
            .expect("multiplied");
        let uncompressed = point
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
            .expect("written");
        let odd = uncompressed[64] & 1;
        let mut compressed = vec![0x02 | odd];
        compressed.extend_from_slice(&uncompressed[1..33]);
        let mut hybrid = uncompressed.clone();
        hybrid[0] = 0x06 | odd;
        // Each form is a point OpenSSL itself reads; the crate reads one.
        for other in [&compressed, &hybrid] {
            assert!(EcPoint::from_any_form(&group, other, &mut context).is_ok());
            let refused = EcPoint::from_bytes(&group, other, &mut context).expect_err("refused");
            assert!(
                matches!(refused.refusal(), Some(Refusal::Malformed(_))),
                "{other:02x?}"
            );
        }
        let infinity = EcPoint::new(&group)
            .expect("the point at infinity")
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
            .expect("written");
        assert_eq!(infinity, [0]);
        let refused = EcPoint::from_bytes(&group, &infinity, &mut context).expect_err("refused");
        assert!(matches!(refused.refusal(), Some(Refusal::Malformed(_))));
        assert!(EcPoint::from_bytes(&group, &[], &mut context).is_err());
        assert!(EcPoint::from_bytes(&group, &uncompressed, &mut context).is_ok());
    }

    /// Verifies: REQ-CRYPTO-272. Technique: partition. Oracle: specification.
    #[test]
    fn a_point_is_written_and_moved_only_with_its_own_group() {
        let p384 = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let p256 = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let mut context = BigNumContext::new().expect("a context");
        let mut point = EcPoint::new(&p384).expect("a point");
        let one = BigNum::from_u32(1).expect("one");
        assert!(point.mul_generator(&p256, &one, &mut context).is_err());
        point
            .mul_generator(&p384, &one, &mut context)
            .expect("multiplied");
        assert!(
            point
                .to_bytes(&p256, PointConversionForm::UNCOMPRESSED, &mut context)
                .is_err()
        );
        // A key is not made of a point of another group either.
        assert!(PKey::public_key_from_ec_point(&p256, &point).is_err());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_form_shows_its_name() {
        assert_eq!(
            format!("{:?}", PointConversionForm::UNCOMPRESSED),
            "PointConversionForm::UNCOMPRESSED"
        );
        assert_eq!(
            format!(
                "{:?}",
                PointConversionForm(ffi::point_conversion_form_t_POINT_CONVERSION_HYBRID)
            ),
            "PointConversionForm(6)"
        );
    }
}
