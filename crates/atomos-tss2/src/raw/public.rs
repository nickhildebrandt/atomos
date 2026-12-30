// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0's structures of objects and signatures between their marshalled
//! bytes (TPM 2.0 Part 2), by `libtss2-mu`, and their fields: a public area
//! built from a [`Public`] and read into one, a private part, an
//! attestation and a signature marshalled, a signature and a capability
//! read.

use core::ptr;

use super::commands::{Output, zeroed};
use super::{Sized2b, checked, ffi, handles, id};
use crate::{Capability, Error, Parameters, Public, RsaSignature, Scheme, Signature};

/// `TPM_ALG_RSA`.
const RSA: u16 = id(ffi::TPM2_ALG_RSA);
/// `TPM_ALG_KEYEDHASH`.
const KEYEDHASH: u16 = id(ffi::TPM2_ALG_KEYEDHASH);
/// `TPM_ALG_ECC`.
const ECC: u16 = id(ffi::TPM2_ALG_ECC);
/// `TPM_ALG_ECDSA`.
const ECDSA: u16 = id(ffi::TPM2_ALG_ECDSA);
/// `TPM_ALG_RSASSA`.
const RSASSA: u16 = id(ffi::TPM2_ALG_RSASSA);
/// `TPM_ALG_NULL`.
const NULL: u16 = id(ffi::TPM2_ALG_NULL);

/// The most bytes a marshalled `TPM2B_PUBLIC` takes: its structure's size
/// in memory, which no marshalling exceeds -- a size field per buffer,
/// never more than the buffer it sizes.
const PUBLIC_MOST: usize = size_of::<ffi::TPM2B_PUBLIC>();

/// The public area `public` describes, as a `TPMT_PUBLIC`.
fn area(public: &Public) -> Result<ffi::TPMT_PUBLIC, Error> {
    let mut area: ffi::TPMT_PUBLIC = zeroed();
    area.nameAlg = public.name_algorithm;
    area.objectAttributes = public.attributes;
    area.authPolicy = ffi::TPM2B_DIGEST::of(&public.policy)?;
    match &public.parameters {
        Parameters::Ecc {
            scheme,
            curve,
            x,
            y,
        } => {
            area.type_ = ECC;
            let mut parameters: ffi::TPMS_ECC_PARMS = zeroed();
            parameters.symmetric.algorithm = NULL;
            parameters.scheme.scheme = scheme.algorithm;
            parameters.scheme.details.anySig.hashAlg = scheme.hash;
            parameters.curveID = *curve;
            parameters.kdf.scheme = NULL;
            area.parameters.eccDetail = parameters;
            area.unique.ecc = ffi::TPMS_ECC_POINT {
                x: ffi::TPM2B_ECC_PARAMETER::of(x)?,
                y: ffi::TPM2B_ECC_PARAMETER::of(y)?,
            };
        }
        Parameters::Rsa {
            scheme,
            bits,
            exponent,
            modulus,
        } => {
            area.type_ = RSA;
            let mut parameters: ffi::TPMS_RSA_PARMS = zeroed();
            parameters.symmetric.algorithm = NULL;
            parameters.scheme.scheme = scheme.algorithm;
            parameters.scheme.details.anySig.hashAlg = scheme.hash;
            parameters.keyBits = *bits;
            parameters.exponent = *exponent;
            area.parameters.rsaDetail = parameters;
            area.unique.rsa = ffi::TPM2B_PUBLIC_KEY_RSA::of(modulus)?;
        }
        Parameters::KeyedHash { scheme, unique } => {
            area.type_ = KEYEDHASH;
            let mut parameters: ffi::TPMS_KEYEDHASH_PARMS = zeroed();
            parameters.scheme.scheme = scheme.algorithm;
            parameters.scheme.details.hmac.hashAlg = scheme.hash;
            area.parameters.keyedHashDetail = parameters;
            area.unique.keyedHash = ffi::TPM2B_DIGEST::of(unique)?;
        }
        Parameters::Other(algorithm) => {
            return Err(Error::Unknown {
                what: "TPMT_PUBLIC",
                algorithm: *algorithm,
                done: "build",
            });
        }
    }
    Ok(area)
}

/// `public` as a marshalled `TPM2B_PUBLIC`.
pub(crate) fn marshal(public: &Public) -> Result<Vec<u8>, Error> {
    let mut sized: ffi::TPM2B_PUBLIC = zeroed();
    sized.publicArea = area(public)?;
    marshalled_area(&sized)
}

/// `sized` marshalled.
fn marshalled_area(sized: &ffi::TPM2B_PUBLIC) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; PUBLIC_MOST];
    let mut offset = 0;
    // SAFETY: TS-4: the structure borrowed for the call; the buffer the
    // call writes within the length it is given, from the local offset.
    let answered = unsafe {
        ffi::Tss2_MU_TPM2B_PUBLIC_Marshal(
            ptr::from_ref(sized),
            bytes.as_mut_ptr(),
            bytes.len(),
            &raw mut offset,
        )
    };
    checked("Tss2_MU_TPM2B_PUBLIC_Marshal", answered)?;
    bytes.truncate(offset);
    Ok(bytes)
}

/// The public area an output of the ESAPI holds, marshalled.
pub(super) fn marshalled(owner: &handles::Tpm2bPublic) -> Result<Vec<u8>, Error> {
    // SAFETY: TS-5: the owner holds a live structure the ESAPI allocated,
    // read while it is borrowed.
    marshalled_area(unsafe { &*owner.pointer() })
}

/// The `TPM2B_PUBLIC` the bytes marshal, nothing after it.
pub(super) fn unmarshalled(bytes: &[u8]) -> Result<ffi::TPM2B_PUBLIC, Error> {
    let mut sized: ffi::TPM2B_PUBLIC = zeroed();
    let mut offset = 0;
    // SAFETY: TS-4: the bytes borrowed for the call, read within their
    // length from the local offset; the structure written.
    let answered = unsafe {
        ffi::Tss2_MU_TPM2B_PUBLIC_Unmarshal(
            bytes.as_ptr(),
            bytes.len(),
            &raw mut offset,
            &raw mut sized,
        )
    };
    checked("Tss2_MU_TPM2B_PUBLIC_Unmarshal", answered)?;
    whole("Tss2_MU_TPM2B_PUBLIC_Unmarshal", offset, bytes.len())?;
    Ok(sized)
}

/// Nothing after the structure `call` read: `offset` is `length`.
fn whole(call: &'static str, offset: usize, length: usize) -> Result<(), Error> {
    if offset == length {
        Ok(())
    } else {
        Err(Error::Failed(atomos_foreign::Failure::new(
            call,
            0,
            format!(
                "{} bytes after the structure",
                length.saturating_sub(offset)
            ),
        )))
    }
}

/// A scheme as it was read: no scheme where its algorithm is none, whose
/// details the marshalling neither writes nor reads.
fn read_scheme(scheme: Scheme) -> Scheme {
    if scheme.algorithm == NULL {
        Scheme::NULL
    } else {
        scheme
    }
}

/// The public area a marshalled `TPM2B_PUBLIC` holds.
pub(crate) fn unmarshal(bytes: &[u8]) -> Result<Public, Error> {
    let sized = unmarshalled(bytes)?;
    let area = &sized.publicArea;
    let parameters = match area.type_ {
        ECC => {
            // SAFETY: TS-6: the type is ECC, so the unmarshalling wrote the
            // ECC member of the parameters' union.
            let parameters = unsafe { area.parameters.eccDetail };
            // SAFETY: TS-6: and the ECC member of the unique field's.
            let point = unsafe { area.unique.ecc };
            Parameters::Ecc {
                scheme: read_scheme(Scheme {
                    algorithm: parameters.scheme.scheme,
                    // SAFETY: TS-6: every scheme's details are a digest
                    // first or nothing, which the unmarshalling zeroes.
                    hash: unsafe { parameters.scheme.details.anySig.hashAlg },
                }),
                curve: parameters.curveID,
                x: point.x.held().to_vec(),
                y: point.y.held().to_vec(),
            }
        }
        RSA => {
            // SAFETY: TS-6: the type is RSA, so the unmarshalling wrote the
            // RSA member of the parameters' union.
            let parameters = unsafe { area.parameters.rsaDetail };
            // SAFETY: TS-6: and the RSA member of the unique field's.
            let modulus = unsafe { area.unique.rsa };
            Parameters::Rsa {
                scheme: read_scheme(Scheme {
                    algorithm: parameters.scheme.scheme,
                    // SAFETY: TS-6: as the ECC scheme's.
                    hash: unsafe { parameters.scheme.details.anySig.hashAlg },
                }),
                bits: parameters.keyBits,
                exponent: parameters.exponent,
                modulus: modulus.held().to_vec(),
            }
        }
        KEYEDHASH => {
            // SAFETY: TS-6: the type is a keyed hash, so the unmarshalling
            // wrote the keyed-hash member of the parameters' union.
            let parameters = unsafe { area.parameters.keyedHashDetail };
            // SAFETY: TS-6: and the keyed-hash member of the unique field's.
            let unique = unsafe { area.unique.keyedHash };
            Parameters::KeyedHash {
                scheme: read_scheme(Scheme {
                    algorithm: parameters.scheme.scheme,
                    // SAFETY: TS-6: an HMAC's details are its digest, an
                    // XOR's a digest first, none's zeroed.
                    hash: unsafe { parameters.scheme.details.hmac.hashAlg },
                }),
                unique: unique.held().to_vec(),
            }
        }
        other => Parameters::Other(other),
    };
    Ok(Public {
        name_algorithm: area.nameAlg,
        attributes: area.objectAttributes,
        policy: area.authPolicy.held().to_vec(),
        parameters,
    })
}

/// The private part an output of the ESAPI holds, as a marshalled
/// `TPM2B_PRIVATE`.
pub(super) fn private(owner: &handles::Tpm2bPrivate) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; size_of::<ffi::TPM2B_PRIVATE>()];
    let mut offset = 0;
    // SAFETY: TS-4, TS-5: the owner holds a live structure the ESAPI
    // allocated, borrowed for the call; the buffer written within its
    // length from the local offset.
    let answered = unsafe {
        ffi::Tss2_MU_TPM2B_PRIVATE_Marshal(
            owner.as_ptr(),
            bytes.as_mut_ptr(),
            bytes.len(),
            &raw mut offset,
        )
    };
    checked("Tss2_MU_TPM2B_PRIVATE_Marshal", answered)?;
    bytes.truncate(offset);
    Ok(bytes)
}

/// The `TPM2B_PRIVATE` the bytes marshal, nothing after it.
pub(super) fn private_unmarshalled(bytes: &[u8]) -> Result<ffi::TPM2B_PRIVATE, Error> {
    let mut private = ffi::TPM2B_PRIVATE::empty();
    let mut offset = 0;
    // SAFETY: TS-4: the bytes borrowed for the call, read within their
    // length from the local offset; the structure written.
    let answered = unsafe {
        ffi::Tss2_MU_TPM2B_PRIVATE_Unmarshal(
            bytes.as_ptr(),
            bytes.len(),
            &raw mut offset,
            &raw mut private,
        )
    };
    checked("Tss2_MU_TPM2B_PRIVATE_Unmarshal", answered)?;
    whole("Tss2_MU_TPM2B_PRIVATE_Unmarshal", offset, bytes.len())?;
    Ok(private)
}

/// The attestation an output of the ESAPI holds, as a marshalled
/// `TPM2B_ATTEST`.
pub(super) fn attest_marshalled(owner: &handles::Tpm2bAttest) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; size_of::<ffi::TPM2B_ATTEST>()];
    let mut offset = 0;
    // SAFETY: TS-4, TS-5: as `private`.
    let answered = unsafe {
        ffi::Tss2_MU_TPM2B_ATTEST_Marshal(
            owner.as_ptr(),
            bytes.as_mut_ptr(),
            bytes.len(),
            &raw mut offset,
        )
    };
    checked("Tss2_MU_TPM2B_ATTEST_Marshal", answered)?;
    bytes.truncate(offset);
    Ok(bytes)
}

/// The signature an output of the ESAPI holds, as a marshalled
/// `TPMT_SIGNATURE`.
pub(super) fn signature_marshalled(owner: &handles::TpmtSignature) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; size_of::<ffi::TPMT_SIGNATURE>() + 2];
    let mut offset = 0;
    // SAFETY: TS-4, TS-5: as `private`.
    let answered = unsafe {
        ffi::Tss2_MU_TPMT_SIGNATURE_Marshal(
            owner.as_ptr(),
            bytes.as_mut_ptr(),
            bytes.len(),
            &raw mut offset,
        )
    };
    checked("Tss2_MU_TPMT_SIGNATURE_Marshal", answered)?;
    bytes.truncate(offset);
    Ok(bytes)
}

/// The signature an output of the ESAPI holds.
pub(super) fn signature(owner: &handles::TpmtSignature) -> Signature {
    // SAFETY: TS-5: the owner holds a live structure the ESAPI allocated.
    let signature = unsafe { &*owner.pointer() };
    if signature.sigAlg == ECDSA {
        // SAFETY: TS-6: the algorithm is ECDSA, so the TPM's answer
        // unmarshalled into the ECDSA member.
        let ecdsa = unsafe { signature.signature.ecdsa };
        Signature::Ecdsa {
            hash: ecdsa.hash,
            r: ecdsa.signatureR.held().to_vec(),
            s: ecdsa.signatureS.held().to_vec(),
        }
    } else if signature.sigAlg == RSASSA {
        // SAFETY: TS-6: the algorithm is RSASSA, so the TPM's answer
        // unmarshalled into the RSASSA member.
        let rsassa = unsafe { signature.signature.rsassa };
        Signature::Rsassa(RsaSignature {
            hash: rsassa.hash,
            signature: rsassa.sig.held().to_vec(),
        })
    } else {
        Signature::Other(signature.sigAlg)
    }
}

/// `signature` as the `TPMT_SIGNATURE` a command takes: ECDSA and RSASSA as
/// themselves.
pub(super) fn signature_of(signature: &Signature) -> Result<ffi::TPMT_SIGNATURE, Error> {
    let mut written: ffi::TPMT_SIGNATURE = zeroed();
    match signature {
        Signature::Ecdsa { hash, r, s } => {
            written.sigAlg = ECDSA;
            written.signature.ecdsa = ffi::TPMS_SIGNATURE_ECC {
                hash: *hash,
                signatureR: ffi::TPM2B_ECC_PARAMETER::of(r)?,
                signatureS: ffi::TPM2B_ECC_PARAMETER::of(s)?,
            };
            Ok(written)
        }
        Signature::Rsassa(rsassa) => {
            written.sigAlg = RSASSA;
            written.signature.rsassa = ffi::TPMS_SIGNATURE_RSA {
                hash: rsassa.hash,
                sig: ffi::TPM2B_PUBLIC_KEY_RSA::of(&rsassa.signature)?,
            };
            Ok(written)
        }
        Signature::Other(algorithm) => Err(Error::Unknown {
            what: "TPMT_SIGNATURE",
            algorithm: *algorithm,
            done: "build",
        }),
    }
}

/// What a capability's answer holds, of those atomos asks.
pub(super) fn capability(data: &ffi::TPMS_CAPABILITY_DATA) -> Capability {
    match data.capability {
        ffi::TPM2_CAP_TPM_PROPERTIES => {
            // SAFETY: TS-6: the capability is the TPM's properties, which the
            // unmarshalling wrote.
            let list = unsafe { &data.data.tpmProperties };
            Capability::Properties(
                list.tpmProperty
                    .iter()
                    .take(list.count as usize)
                    .map(|tagged| (tagged.property, tagged.value))
                    .collect(),
            )
        }
        ffi::TPM2_CAP_COMMANDS => {
            // SAFETY: TS-6: the capability is the commands', which the
            // unmarshalling wrote.
            let list = unsafe { &data.data.command };
            Capability::Commands(
                list.commandAttributes
                    .iter()
                    .take(list.count as usize)
                    .copied()
                    .collect(),
            )
        }
        other => Capability::Other(other),
    }
}

#[cfg(test)]
mod tests {
    use super::{marshal, unmarshal};
    use crate::{Error, Parameters, Public, Scheme};

    /// An ECDSA P-256 signing key's template.
    fn ecc() -> Public {
        Public {
            name_algorithm: 0x000b,
            attributes: 0x0004_0072,
            policy: vec![7; 32],
            parameters: Parameters::Ecc {
                scheme: Scheme {
                    algorithm: 0x0018,
                    hash: 0x000b,
                },
                curve: 0x0003,
                x: Vec::new(),
                y: Vec::new(),
            },
        }
    }

    /// Verifies: TS-4, TS-6. Technique: round trip, a public area of each
    /// type built. Oracle: TPM 2.0 Part 2, section 12.2.4 -- what is
    /// marshalled reads back as it was built, by the library's own
    /// unmarshalling.
    #[test]
    fn a_public_area_of_each_type_reads_back_as_it_was_built() {
        let rsa = Public {
            name_algorithm: 0x000b,
            attributes: 0x0006_0040,
            policy: Vec::new(),
            parameters: Parameters::Rsa {
                scheme: Scheme::NULL,
                bits: 2048,
                exponent: 0,
                modulus: vec![0xa5; 256],
            },
        };
        let sealed = Public {
            name_algorithm: 0x000b,
            attributes: 0x0000_0412,
            policy: vec![9; 32],
            parameters: Parameters::KeyedHash {
                scheme: Scheme::NULL,
                unique: Vec::new(),
            },
        };
        for public in [ecc(), rsa, sealed] {
            let bytes = marshal(&public).expect("marshalled");
            assert_eq!(unmarshal(&bytes), Ok(public));
        }
    }

    /// Verifies: TS-1, TS-4. Technique: a worked example. Oracle: TPM 2.0
    /// Part 2's marshalling (big-endian, a `TPM2B`'s size first): an ECC
    /// template's first fields as the specification lays them -- the
    /// structure as `ffi` declares it, marshalled by the library itself.
    #[test]
    fn an_ecc_template_is_marshalled_as_tpm_2_0_lays_it_out() {
        let bytes = marshal(&ecc()).expect("marshalled");
        let size = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        assert_eq!(size + 2, bytes.len());
        // type, nameAlg, objectAttributes, then authPolicy's size.
        assert_eq!(
            bytes[2..14],
            [
                0x00, 0x23, 0x00, 0x0b, 0x00, 0x04, 0x00, 0x72, 0x00, 0x20, 7, 7
            ]
        );
    }

    /// Verifies: TS-4. Technique: partition -- bytes cut short, bytes
    /// after the structure, and a type the binding does not build. Oracle:
    /// the library's refusal, and the binding's.
    #[test]
    fn bytes_that_are_no_public_area_and_a_type_not_built_are_refused() {
        let bytes = marshal(&ecc()).expect("marshalled");
        assert!(matches!(
            unmarshal(&bytes[..bytes.len() - 1]),
            Err(Error::Failed(_))
        ));
        let longer = [bytes.as_slice(), &[0]].concat();
        assert!(matches!(unmarshal(&longer), Err(Error::Failed(_))));
        let other = Public {
            parameters: Parameters::Other(0x0025),
            ..ecc()
        };
        assert_eq!(
            marshal(&other),
            Err(Error::Unknown {
                what: "TPMT_PUBLIC",
                algorithm: 0x0025,
                done: "build"
            })
        );
    }
}
