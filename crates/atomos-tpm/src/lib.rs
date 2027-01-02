// SPDX-License-Identifier: Apache-2.0

//! atomos's own objects in the TPM, and what they mean: the storage parent
//! they are made under, taken as the machine keeps it ([`parent`]); the
//! moment of decision 0065 as a policy ([`policy`]) -- its digest worked out
//! without a TPM, and a session walked through it from the signature the
//! image carries; the journal's anchor key ([`key`]), a signing key that
//! signs in that moment alone, made again from its template in the owner
//! hierarchy at each use and kept nowhere outside the TPM (decision 0065 as
//! amended 2026-12-23; roadmap M18.4, M4.123); the velocity brake log's
//! checkpoint key ([`checkpoint`], decision 0097); the vault's seal
//! ([`vault`]); a device's own unlock key, made, kept and sealed by its
//! installation ([`device`], D-20261224-0120); a person's one record on a
//! machine, sealed under their password and this TPM, which their store key
//! and their files' key derive from ([`person`], decision 0316 point 4,
//! D-20261230-0108-4); the NV indices of decision 0094's table ([`nv`]),
//! each held to its Name, and a log's anchor among them, read, begun and
//! raised ([`anchor`]). And the device's identity, as proposed for M18.4:
//! its endorsement key ([`endorsement`]), the attestation key
//! ([`attestation`]), a verifier's credential activated ([`credential`]),
//! the usage keys under two approvals ([`usage`]), and a usage key as a
//! signer of notes ([`note`]).
//!
//! The TPM itself is reached through `atomos_cryptography::tpm` -- the one
//! place atomos's code talks to it (decision 0074): a context on the
//! kernel's resource manager, `/dev/tpmrm0`, never on a device or a stack's
//! configuration taken from the environment.

#![forbid(unsafe_code)]

pub mod anchor;
pub mod attestation;
pub mod checkpoint;
pub mod credential;
pub mod device;
pub mod endorsement;
pub mod key;
pub mod note;
pub mod nv;
pub mod parent;
pub mod person;
pub mod policy;
pub mod record;
pub mod usage;
pub mod vault;

atomos_error::error! {
    /// Why a TPM object of atomos's could not be made, read or used.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        /// The TPM, or the stack in front of it, refused.
        #[error(transparent)]
        Tpm(#[from] atomos_cryptography::tpm::Error),
        /// What is kept at the storage parent's handle is no storage key.
        #[error(
            "the object at {handle:#010x} is no storage key ({what}): atomos makes its keys only under \
         a restricted decryption key that is fixedTPM, fixedParent and noDA"
        )]
        NoStorageKey {
            /// The handle.
            handle: u32,
            /// What is there, and what it lacks.
            what: String,
        },
        /// Nothing is kept at the storage parent's handle, and the TPM's owner
        /// hierarchy holds an authorization (`ownerAuthSet`) nothing on the
        /// machine was given: another system set it, so neither systemd's
        /// setup of the TPM makes the storage key nor atomos Setup lays
        /// atomos's NV indices (decision 0078, the research's row "Owner
        /// authorization set and forgotten").
        #[error(
            "nothing is kept at the TPM's handle {handle:#010x}, where the storage key goes, and the \
         TPM's owner hierarchy has an authorization nothing on this machine was given -- another \
         system set it: no storage key is made, and atomos Setup lays none of atomos's NV \
         indices, until the TPM is cleared in the firmware's setup"
        )]
        OwnerElsewhere {
            /// The storage parent's handle.
            handle: u32,
        },
        /// The image's PCR public key could not be read, or is no RSA-2048 key
        /// of the exponent 65537.
        #[error("the image's PCR public key is unfit: {0}")]
        PolicyKey(String),
        /// The image's signature of PCR 11 could not be read, or names another
        /// key or PCR.
        #[error("the image's PCR signature is unfit: {0}")]
        PolicySignature(String),
        /// PCR 12 holds something: this boot configured the kernel from outside
        /// its image, and nothing is bound to it (decision 0065).
        #[error(
            "PCR 12 holds {0}, not noughts: this boot configured the kernel from outside its image, and \
         no key is bound to it"
        )]
        Configured(String),
        /// A key is not the key of atomos's it is held to: one kept outside the
        /// TPM is of another kind, attributes or policy, or the anchor key this
        /// moment makes is of another name than the one held.
        #[error("the key is not {key}: {why}")]
        NotTheKey {
            /// The key it is held to, as a sentence names it.
            key: &'static str,
            /// What it is instead.
            why: String,
        },
        /// An object kept outside the TPM is not the vault's seal as atomos
        /// seals it: another kind, other attributes, or another policy than the
        /// moment's.
        #[error("the object is not the vault's seal: {0}")]
        NotTheSeal(String),
        /// The vault's seal, made by this TPM for this image's PCR-policy key
        /// and reference, under another PCR 7: the machine's measured Secure
        /// Boot state is not the one it was sealed for -- a firmware update, a
        /// certificate enrolled in db or dbx, Secure Boot turned off (Q-499).
        #[error(
            "the vault's seal was made for another Secure Boot state of this machine: PCR 7 was {sealed} \
         when it was sealed, and is {now} now"
        )]
        AnotherSecureBootState {
            /// PCR 7 the seal was made for, hexadecimal.
            sealed: String,
            /// PCR 7 now, hexadecimal.
            now: String,
        },
        /// PCR 7 -- the machine's measured Secure Boot state -- holds another
        /// value than the one the record of the last version marked good was to
        /// be written under: measured since it was read, it is never followed,
        /// and nothing is written.
        #[error(
            "PCR 7 held {held} as {index} was to be written under it, and holds {now} now: the \
         machine's measured Secure Boot state changed during the write, and nothing is written \
         under another"
        )]
        SecureBootChanged {
            /// The record.
            index: atomos_cryptography::tpm_policy::nv::NvIndex,
            /// PCR 7 as it was read, hexadecimal.
            held: String,
            /// PCR 7 now, hexadecimal.
            now: String,
        },
        /// The policy worked out without a TPM is not the one the TPM works out
        /// for the same steps: nothing is sealed to a policy that might never
        /// open.
        #[error(
            "the policy worked out here, {computed}, is not the TPM's own for the same steps, \
         {tpm}: nothing is sealed to it"
        )]
        Disagrees {
            /// The digest worked out without a TPM, hexadecimal.
            computed: String,
            /// The TPM's, hexadecimal.
            tpm: String,
        },
        /// An index of atomos's is missing from the TPM: atomos Setup defines
        /// each as it installs the machine, and nothing at run time does
        /// (D-20261223-0423-2) -- said with the one way to lay it.
        #[error(
            "the TPM holds no NV index at the handle of {0}: atomos Setup defines it as it installs \
         the machine, and nothing defines it again at run time -- the machine was installed \
         otherwise, or the TPM cleared or the index taken away since; installing the machine \
         with atomos Setup lays it"
        )]
        Missing(atomos_cryptography::tpm_policy::nv::NvIndex),
        /// What the TPM holds at the handle of an index of atomos's is named
        /// otherwise: another program's, or defined of other attributes or
        /// under another policy.
        #[error(
            "the NV index at the handle of {index} is named {}, which no index atomos defines there \
         is: another program defined it, or it was taken away and defined anew of other \
         attributes or under another policy, and atomos neither reads, writes nor takes it away",
            atomos_hexadecimal::encode(found)
        )]
        Foreign {
            /// The index of atomos's whose handle it holds.
            index: atomos_cryptography::tpm_policy::nv::NvIndex,
            /// The Name the TPM gives it.
            found: Vec<u8>,
        },
        /// Bytes given as a key kept outside the TPM are none.
        #[error("the bytes are no kept key: {0}")]
        Unread(&'static str),
        /// A structure the TPM answered, or one handed over, is none of its
        /// kind.
        #[error(transparent)]
        Structure(#[from] atomos_attestation::Malformed),
        /// A name a note's signer is given names no key of a note.
        #[error("{name:?} cannot name a key of a note: it is empty or holds a space or a plus")]
        NoteName {
            /// The name.
            name: String,
        },
        /// The TPM keeps certificates of endorsement keys, and makes none of
        /// their keys: neither the key kept at the endorsement key's handle nor
        /// one made from a certificate's template is a certificate's.
        #[error(
            "the endorsement key's certificate at {index:#010x} ({template}) is of a key this TPM \
         neither keeps nor makes from that template: the certificate is not this TPM's"
        )]
        Uncertified {
            /// The index of the first certificate.
            index: u32,
            /// Its template, by the profile's name.
            template: &'static str,
        },
        /// An index of the endorsement key's -- a certificate's, or the low
        /// range's template or nonce -- whose attributes say that another than
        /// the TPM's maker defined it or writes it, or that it was never
        /// written: nothing it holds is read (`endorsement`'s rule of who wrote
        /// an index).
        #[error(
            "the endorsement key's {what} index {index:#010x} is not as the TPM's maker defines and \
         writes one, and nothing it holds is read: {why}"
        )]
        WritableIndex {
            /// The index.
            index: u32,
            /// What it keeps: `certificate`, `template` or `nonce`.
            what: &'static str,
            /// Each attribute that is not its maker's, and what it lets.
            why: String,
        },
        /// The low range keeps an endorsement key's nonce and no template, a
        /// pair the EK Credential Profile 2.7, §2.2.2.6, forbids: no key is
        /// made from it.
        #[error(
            "the endorsement key's nonce index {nonce:#010x} is kept and its template index \
         {template:#010x} is not, which the EK Credential Profile forbids: no key is made from \
         them"
        )]
        NonceWithoutTemplate {
            /// The nonce's index.
            nonce: u32,
            /// The template's index.
            template: u32,
        },
        /// The key the TPM made from an endorsement key's template is not of
        /// that template: its public area differs from the template's beyond
        /// the unique field, and it is not taken as the endorsement key.
        #[error(
            "the key the TPM made from the endorsement key's template {template} is not of it: its \
         {differs} are not the template's, and it is not taken as the endorsement key"
        )]
        NotOfTemplate {
            /// The template, by the profile's name.
            template: &'static str,
            /// The fields of `TPMT_PUBLIC` that differ, by their names there.
            differs: String,
        },
        /// What is kept as a person's key is not one atomos seals for the
        /// purpose asked: no such key's text -- another purpose's among it --,
        /// an object of another kind, attributes or policy, or a record that
        /// does not open with what the TPM opened.
        #[error("this is not a person's key as atomos seals one: {0}")]
        NotAPersonsKey(String),
        /// A key could not be derived, or the machine gave no randomness for
        /// one: said as the derivation said it.
        #[error("{0}")]
        Underived(String),
    }
}
