// SPDX-License-Identifier: Apache-2.0

//! The channel between a virtual machine instance of atomos's own cluster
//! and its node ([decision 0374](../../../docs/decisions/0374-the-instance-channel.md),
//! roadmap M11.18): where it is, and the frames it carries.
//!
//! An instance holds no durable state; its identity is a key born in its
//! ephemeral vTPM and certified at its start by its node's issuer (the
//! owner's F8, research stateless-ha section 4.2). The instance asks over
//! vsock: it connects to the host, context ID 2, at [`PORT`]. On the node
//! a listener of its own, unprivileged, takes the connection, reads each
//! frame the instance sends as a [`Request`] and asks the issuer over its
//! Varlink interface ([`issuer`]), naming the instance by the context ID
//! the host's kernel reports for the connection -- never by anything the
//! instance says, since no request carries one. The issuer's reply, read
//! as an [`Answer`], is the frame the listener hands back.
//!
//! # The exchange
//!
//! The TCG's enrolment as an attestation CA runs it (Q-345):
//!
//! 1. The instance sends an [`Enrolment`]: its endorsement key's
//!    certificate and its attestation key's public area.
//! 2. The issuer answers with a [`Challenge`]: `TPM2_MakeCredential`'s
//!    credential and encrypted secret, made to the endorsement key for the
//!    attestation key's name, and two nonces of its own.
//! 3. The instance sends its [`Proof`]: the secret `TPM2_ActivateCredential`
//!    gave back, its instance key's public area, `TPM2_Certify` of that key
//!    with the first nonce as qualifying data, and `TPM2_Quote` over PCR 7
//!    and 11 with the second, each with its signature.
//! 4. The issuer answers with the instance key's certificates
//!    ([`Issued`]), or with a [`Refusal`] at either step.
//!
//! The TPM's structures are carried as the TPM wrote them; this crate
//! reads their bounds, never their content, which the issuer judges.
//!
//! # The wire format
//!
//! A frame is a header of [`HEADER`] bytes and a body:
//!
//! | Bytes | Field |
//! | --- | --- |
//! | 15 | the format's name, [`MAGIC`] |
//! | 1 | the kind ([`Kind`]) |
//! | 2 | the body's length, big-endian, at most its kind's [`Kind::longest_body`] |
//! | the length | the body: the kind's fields, in their order |
//!
//! A field of bytes is its length, two bytes big-endian, then the bytes:
//! at least one and at most its bound (the TPM's `TPM2B` form). A nonce is
//! its [`NONCE`] bytes alone; a count or a reason one byte. Every frame
//! has exactly one encoding: its fields in one order, each of the one
//! length its bytes have, and nothing after the last -- so a frame read is
//! the frame [`Request::encoded`] and its sibling write, byte for byte,
//! and two frames that differ are two messages. The format carries no
//! number of a version (decision 0082 as amended by Q-535: no format of
//! atomos's own does before 1.0): a frame that does not begin with the
//! format's name is refused as no frame of it. A reader refuses, with the
//! [`Error`] that names it, bytes without the name, a kind it does not
//! know or that does not travel its way, a length past its kind's bound or
//! other than its body's, a field empty or past its bound, an unknown
//! reason, and bytes after the last field.
//!
//! | Kind | Number | From | Body |
//! | --- | --- | --- | --- |
//! | [`Enrolment`] | 1 | instance | endorsement certificate, attestation key's public area |
//! | [`Proof`] | 2 | instance | activated secret, instance key's public area, certification, its signature, quote, its signature |
//! | [`Challenge`] | 17 | issuer | credential, encrypted secret, certification nonce, quote nonce |
//! | [`Issued`] | 18 | issuer | a count of 1 to [`LONGEST_CHAIN`], then that many certificates, the instance's first |
//! | [`Refusal`] | 19 | issuer | a reason ([`Reason`]) |
//!
//! An instance's first request written as its one frame, and read on the
//! node as the listener reads a stream -- its header first, then the frame
//! whole:
//!
//! ```
//! use atomos_instance_channel::{Direction, Enrolment, HEADER, Header, Kind, Octets, Request};
//!
//! let enrolment = Request::Enrolment(Enrolment {
//!     endorsement_certificate: Octets::new(vec![0x30, 0x82, 0x01, 0x0a])?,
//!     attestation_key: Octets::new(vec![0x00, 0x01, 0x00, 0x0b])?,
//! });
//! let frame = enrolment.encoded();
//!
//! let header = frame.first_chunk::<HEADER>().ok_or("no header")?;
//! let header = Header::read(*header, Direction::Request)?;
//! assert_eq!(header.kind, Kind::Enrolment);
//! assert_eq!(HEADER + header.length, frame.len());
//! assert_eq!(Request::read(&frame)?, enrolment);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod frame;
pub mod issuer;
mod message;

pub use frame::{Direction, Error, HEADER, Header, Kind, OutOfBounds};
pub use message::{
    Answer, CERTIFICATE, CREDENTIAL, CREDENTIAL_SECRET, Challenge, ENCRYPTED_SECRET, Enrolment,
    Issued, LONGEST_CHAIN, NONCE, Octets, Proof, Reason, Refusal, Request, TPM_STRUCTURE,
};

/// The format's name, the first bytes of every frame.
pub const MAGIC: &[u8; 15] = b"atomos-instance";

/// The vsock port the node's listener takes connections on, on every
/// context ID of the host. Below 1024, so that only a process holding
/// `CAP_NET_BIND_SERVICE` binds it (vsock(7)): systemd, which hands the
/// socket to the listener, never the listener itself or another
/// unprivileged program of the node.
pub const PORT: u32 = 640;

/// The context ID of a peer no instance has: the hypervisor (0), the
/// listener's own machine over the loopback transport (1), the host (2),
/// or `VMADDR_CID_ANY` (`u32::MAX`), which names no machine. A connection
/// from one of them is no instance's, whatever it sends.
#[must_use]
pub const fn is_instance(cid: u32) -> bool {
    cid > 2 && cid != u32::MAX
}
