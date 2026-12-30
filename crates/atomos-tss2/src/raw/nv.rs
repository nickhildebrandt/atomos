// SPDX-License-Identifier: Apache-2.0

//! An NV index's public area (`TPMS_NV_PUBLIC`) between its marshalled
//! bytes, by `libtss2-mu`, and its fields.

use super::commands::zeroed;
use super::{Sized2b, checked, ffi};
use crate::{Error, NvPublic};

/// The most bytes a marshalled `TPMS_NV_PUBLIC` takes: its structure's
/// size in memory.
const MOST: usize = size_of::<ffi::TPMS_NV_PUBLIC>();

/// `public` as a marshalled `TPMS_NV_PUBLIC`.
pub(crate) fn marshal(public: &NvPublic) -> Result<Vec<u8>, Error> {
    let mut area: ffi::TPMS_NV_PUBLIC = zeroed();
    area.nvIndex = public.index;
    area.nameAlg = public.name_algorithm;
    area.attributes = public.attributes;
    area.authPolicy = ffi::TPM2B_DIGEST::of(&public.policy)?;
    area.dataSize = public.size;
    marshalled(&area)
}

/// `area` marshalled.
pub(super) fn marshalled(area: &ffi::TPMS_NV_PUBLIC) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; MOST];
    let mut offset = 0;
    // SAFETY: TS-4: the structure borrowed for the call; the buffer the
    // call writes within the length it is given, from the local offset.
    let answered = unsafe {
        ffi::Tss2_MU_TPMS_NV_PUBLIC_Marshal(
            core::ptr::from_ref(area),
            bytes.as_mut_ptr(),
            bytes.len(),
            &raw mut offset,
        )
    };
    checked("Tss2_MU_TPMS_NV_PUBLIC_Marshal", answered)?;
    bytes.truncate(offset);
    Ok(bytes)
}

/// The `TPMS_NV_PUBLIC` the bytes marshal, nothing after it.
pub(super) fn unmarshalled(bytes: &[u8]) -> Result<ffi::TPMS_NV_PUBLIC, Error> {
    let mut area: ffi::TPMS_NV_PUBLIC = zeroed();
    let mut offset = 0;
    // SAFETY: TS-4: the bytes borrowed for the call, read within their
    // length from the local offset; the structure written.
    let answered = unsafe {
        ffi::Tss2_MU_TPMS_NV_PUBLIC_Unmarshal(
            bytes.as_ptr(),
            bytes.len(),
            &raw mut offset,
            &raw mut area,
        )
    };
    checked("Tss2_MU_TPMS_NV_PUBLIC_Unmarshal", answered)?;
    if offset != bytes.len() {
        return Err(Error::Failed(atomos_foreign::Failure::new(
            "Tss2_MU_TPMS_NV_PUBLIC_Unmarshal",
            0,
            format!("{} bytes after the structure", bytes.len() - offset),
        )));
    }
    Ok(area)
}

/// The digests an index's name is taken in (`TPMI_ALG_HASH`, TPM 2.0 Part
/// 2, section 9.27, by the TCG Algorithm Registry's identifiers): SHA-1,
/// SHA-256, SHA-384, SHA-512, SM3-256 and SHA3-256, -384 and -512. The
/// marshalling reads the field as any `UINT16`.
const HASHES: [u16; 8] = [
    0x0004, 0x000b, 0x000c, 0x000d, 0x0012, 0x0027, 0x0028, 0x0029,
];

/// The public area a marshalled `TPMS_NV_PUBLIC` holds, its name taken in
/// a digest ([`HASHES`]).
pub(crate) fn unmarshal(bytes: &[u8]) -> Result<NvPublic, Error> {
    let area = unmarshalled(bytes)?;
    if !HASHES.contains(&area.nameAlg) {
        return Err(Error::Unknown {
            what: "TPMS_NV_PUBLIC",
            algorithm: area.nameAlg,
            done: "read",
        });
    }
    Ok(NvPublic {
        index: area.nvIndex,
        name_algorithm: area.nameAlg,
        attributes: area.attributes,
        policy: area.authPolicy.held().to_vec(),
        size: area.dataSize,
    })
}

#[cfg(test)]
mod tests {
    use super::{marshal, unmarshal};
    use crate::{Error, NvPublic};

    /// Verifies: TS-1, TS-4. Technique: a worked example and its round trip.
    /// Oracle: TPM 2.0 Part 2, section 13.5 -- the index, nameAlg,
    /// attributes, authPolicy as a `TPM2B` and dataSize, big-endian.
    #[test]
    fn an_nv_public_area_is_marshalled_as_tpm_2_0_lays_it_out_and_reads_back() {
        let public = NvPublic {
            index: 0x0150_0016,
            name_algorithm: 0x000b,
            attributes: 0x2004_0004,
            policy: vec![1, 2],
            size: 8,
        };
        let bytes = marshal(&public).expect("marshalled");
        assert_eq!(
            bytes,
            [
                0x01, 0x50, 0x00, 0x16, 0x00, 0x0b, 0x20, 0x04, 0x00, 0x04, 0x00, 0x02, 1, 2, 0x00,
                0x08
            ]
        );
        assert_eq!(unmarshal(&bytes), Ok(public));
        assert!(matches!(unmarshal(&bytes[..15]), Err(Error::Failed(_))));
        assert!(matches!(
            unmarshal(&[bytes.as_slice(), &[0]].concat()),
            Err(Error::Failed(_))
        ));
        let mut unnamed = bytes.clone();
        unnamed[4..6].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(
            unmarshal(&unnamed),
            Err(Error::Unknown {
                what: "TPMS_NV_PUBLIC",
                algorithm: 0xffff,
                done: "read",
            })
        );
    }
}
