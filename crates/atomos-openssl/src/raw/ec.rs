// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Elliptic curve keys over Weierstrass curves (`EC_KEY`) and the groups
//! they are keys of (`EC_GROUP`): what ECDSA signs with and ECDH agrees
//! with, on a named curve such as P-256 or P-384.

use std::fmt;

use crate::error::ErrorStack;
use crate::nid::Nid;
use crate::pkey::{HasParams, Private};
use crate::raw::foreign::{
    ForeignType, ForeignTypeRef, foreign_type_and_impl_send_sync,
    generic_foreign_type_and_impl_send_sync,
};
use crate::raw::sys as ffi;
use crate::util::ForeignTypeRefExt;
use crate::{cvt, cvt_p};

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
    /// The group of the named curve `nid` (`EC_GROUP_new_by_curve_name`).
    ///
    /// # Errors
    ///
    /// If OpenSSL knows no curve of that name.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use atomos_openssl::ec::{EcGroup, EcKey};
    /// use atomos_openssl::nid::Nid;
    ///
    /// let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
    /// let key = EcKey::generate(&group)?;
    /// assert_eq!(key.group().curve_name(), Some(Nid::SECP384R1));
    /// # Ok(()) }
    /// ```
    pub fn from_curve_name(nid: Nid) -> Result<EcGroup, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        unsafe {
            let made = cvt_p(ffi::EC_GROUP_new_by_curve_name(nid.as_raw()))?;
            Ok(EcGroup::from_ptr(made))
        }
    }
}

impl EcGroupRef {
    /// The name of the group's curve, if it is a named curve; a group read
    /// from explicit parameters that match no named curve has none.
    #[must_use]
    pub fn curve_name(&self) -> Option<Nid> {
        // SAFETY: OS-3: the group is live for the call.
        let nid = unsafe { ffi::EC_GROUP_get_curve_name(self.as_ptr()) };
        if nid > 0 {
            Some(Nid::from_raw(nid))
        } else {
            None
        }
    }
}

impl fmt::Debug for EcGroupRef {
    /// The curve's short name, or `None` for a group without one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.curve_name().and_then(|nid| nid.short_name().ok());
        f.debug_struct("EcGroup").field("curve", &name).finish()
    }
}

impl fmt::Debug for EcGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

generic_foreign_type_and_impl_send_sync! {
    type CType = ffi::EC_KEY;
    fn drop = ffi::EC_KEY_free;

    /// An elliptic curve key, its group and its public point and, where
    /// it is tagged [`Private`], its private scalar; owned.
    pub struct EcKey<T>;
    /// An elliptic curve key, borrowed.
    pub struct EcKeyRef<T>;
}

impl<T> EcKeyRef<T>
where
    T: HasParams,
{
    /// The group the key is a key of (`EC_KEY_get0_group`), borrowed for as
    /// long as the key is.
    #[must_use]
    pub fn group(&self) -> &EcGroupRef {
        // SAFETY: OS-3: the key is live for the call. OS-11: a key tagged
        // `HasParams` holds its parameters, so the group is not null. OS-4:
        // `get0` lends the group, borrowed here for the key's lifetime.
        unsafe { EcGroupRef::from_const_ptr(ffi::EC_KEY_get0_group(self.as_ptr())) }
    }
}

impl EcKey<Private> {
    /// A new key pair on `group` (`EC_KEY_generate_key`).
    ///
    /// # Errors
    ///
    /// If OpenSSL cannot make the key.
    pub fn generate(group: &EcGroupRef) -> Result<EcKey<Private>, ErrorStack> {
        crate::init();
        // SAFETY: OS-2: initialised above. OS-4: the pointer is checked for
        // null, and `new` hands its one reference over.
        let key = unsafe { EcKey::from_ptr(cvt_p(ffi::EC_KEY_new())?) };
        // SAFETY: OS-3: the key and the group are live for the call; the
        // key keeps a copy of the group of its own.
        cvt(unsafe { ffi::EC_KEY_set_group(key.as_ptr(), group.as_ptr()) })?;
        // SAFETY: OS-3: the key is live, owned above.
        cvt(unsafe { ffi::EC_KEY_generate_key(key.as_ptr()) })?;
        Ok(key)
    }
}

impl<T> fmt::Debug for EcKeyRef<T> {
    /// The type's name alone; nothing of the key itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcKey").finish_non_exhaustive()
    }
}

impl<T> fmt::Debug for EcKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::{EcGroup, EcKey};
    use crate::nid::Nid;
    use crate::pkey::PKey;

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

    #[test]
    fn a_key_generated_on_a_named_curve_is_a_key_of_that_curve() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        assert_eq!(group.curve_name(), Some(Nid::SECP384R1));
        assert_eq!(
            format!("{group:?}"),
            "EcGroup { curve: Some(\"secp384r1\") }"
        );
        let key = EcKey::generate(&group).expect("a key");
        assert_eq!(key.group().curve_name(), Some(Nid::SECP384R1));
        assert_eq!(format!("{key:?}"), "EcKey { .. }");
    }

    #[test]
    fn a_name_that_is_no_curve_is_refused() {
        assert!(EcGroup::from_curve_name(Nid::SHA1).is_err());
    }

    #[test]
    fn a_group_of_explicit_parameters_that_match_no_curve_has_no_name() {
        let key = PKey::public_key_from_pem(UNNAMED.as_bytes()).expect("a key");
        let key = key.ec_key().expect("an EC key");
        assert_eq!(key.group().curve_name(), None);
        assert_eq!(format!("{:?}", key.group()), "EcGroup { curve: None }");
    }
}
