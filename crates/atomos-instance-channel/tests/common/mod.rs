// SPDX-License-Identifier: Apache-2.0

//! What the channel's integration tests share: fields of a length and a
//! fill, and the two requests an instance sends, built from them.

use atomos_instance_channel::{
    CERTIFICATE, CREDENTIAL_SECRET, Enrolment, Octets, Proof, Request, TPM_STRUCTURE,
};

/// A field of `length` bytes, each `fill`.
pub(crate) fn octets<const LONGEST: usize>(length: usize, fill: u8) -> Octets<LONGEST> {
    Octets::new(vec![fill; length]).expect("within the field's bound")
}

/// An enrolment whose fields are each `length` bytes long, at most their
/// bound.
pub(crate) fn enrolment(length: usize) -> Request {
    Request::Enrolment(Enrolment {
        endorsement_certificate: octets(length.min(CERTIFICATE), 0xe1),
        attestation_key: octets(length.min(TPM_STRUCTURE), 0xa1),
    })
}

/// A proof whose fields are each `length` bytes long, at most their bound.
pub(crate) fn proof(length: usize) -> Request {
    let tpm = |fill| octets(length.min(TPM_STRUCTURE), fill);
    Request::Proof(Proof {
        credential_secret: octets(length.min(CREDENTIAL_SECRET), 0x5e),
        instance_key: tpm(0x1c),
        certification: tpm(0xce),
        certification_signature: tpm(0xc5),
        quote: tpm(0x90),
        quote_signature: tpm(0x95),
    })
}
