// SPDX-License-Identifier: Apache-2.0

//! The admission atomos Setup signs, from what its bundle opened (roadmap
//! M8.14, an act of the register by decision 0379): the machine's
//! facts, the register's checkpoint the bundle carried, the list entry of
//! the key that signs it -- and last its TPM's quote over every other line.
//!
//! The order is the act's: the key is held to the bundle's administrator
//! list first ([`crate::enrolling`]), so that nothing is quoted or signed
//! for a key Setup does not take; then the act is written without its
//! quote, the quote made over its digest ([`Act::quoted`]) by the TPM --
//! a function the caller hands in, the TPM's attestation key -- and the act
//! signed once, by the key at the machine. An infrastructure machine's act
//! is made and signed as any other's, and a person with `full` makes its
//! admission from it ([`Admits`]): every key Setup takes holds `enrol`
//! alone.

use atomos_register::act::{Act, ActId, Admission, Body, Kind, Role, Signed};
use atomos_register::device::Device;
use atomos_register::identity::{Id, Subject};
use atomos_register::standing::Refusal;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::administrator::rights::Place;

use crate::state::{Enrolling, State, enrolling};

/// What Setup read of the machine it admits, before its quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The endorsement key's public area: the machine's identity in the
    /// register.
    pub identity: Vec<u8>,
    /// Its name in the project.
    pub name: String,
    /// Its site, where it has one.
    pub site: Option<String>,
    /// The class it is a device of, where it is one.
    pub class: Option<String>,
    /// What it serves, as its configuration says.
    pub role: Role,
    /// The SHA-256 of each key bound to it.
    pub keys: Vec<[u8; 32]>,
    /// The device's part: its `under`, `quote` and `signature` are made
    /// here, whatever they say.
    pub device: Device,
}

/// What makes an admission made in Setup count (the coordinator's L3,
/// 2026-12-30): the register logging it, or -- for an infrastructure
/// machine -- the admission a person holding `full` makes from it with
/// `atomos device admit <medium>` on their own computer, which is the
/// register rule's (roadmap M8.14, part B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admits {
    /// The act itself, once the register has logged it.
    Itself,
    /// An infrastructure machine's: the `full`-signed admission made from
    /// it.
    Full,
}

/// An admission made and signed in Setup.
#[derive(Debug, Clone)]
pub struct Made {
    /// The act, signed by the key at the machine.
    pub signed: Signed,
    /// What makes it count.
    pub admits: Admits,
}

/// Why the TPM made no quote, as the function that asks it says.
pub type Unquoted = Box<dyn std::error::Error + Send + Sync>;

atomos_error::error! {
    /// Why Setup made no admission.
    #[derive(Debug)]
    pub enum Unmade {
        /// The bundle's administrator list does not replay.
        #[error("the bundle's administrator list is none the register logged")]
        Listed(#[source] Refusal),
        /// A key Setup does not take.
        #[error(transparent)]
        Enrolling(#[from] Enrolling),
        /// The key's public half could not be had.
        #[error("the key at the machine")]
        Key(#[source] atomos_vault::administrator::Error),
        /// No act's id could be drawn.
        #[error("no act's id could be drawn")]
        Random(#[source] atomos_cryptography::random::Unavailable),
        /// The TPM made no quote.
        #[error("the TPM made no quote of the admission")]
        Quote(#[source] Unquoted),
        /// The act could not be signed: a fact no statement of the form holds,
        /// or the key could not sign.
        #[error("the admission could not be signed")]
        Signed(#[source] atomos_statement::Unsigned),
        /// The act, signed, is none the register's reader takes: a fact
        /// past what an act writes.
        #[error("the admission made is none the register reads")]
        Unwritable(#[source] atomos_register::act::Error),
    }
}

/// The admission of the machine `facts` describe, made against `state` and
/// signed by `key`, its quote made by `quote` over the digest of every
/// other line.
///
/// # Errors
///
/// [`Unmade`]: a list no register logged, a key Setup does not take --
/// whereupon nothing is quoted or signed -- no randomness, a quote the TPM
/// did not make, a signature the key did not make, and an act the
/// register's reader does not take.
pub fn made(
    state: &State,
    facts: Facts,
    key: &PrivateKey,
    quote: impl FnOnce(&[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), Unquoted>,
) -> Result<Made, Unmade> {
    let listed = state.listed().map_err(Unmade::Listed)?;
    let public = key.public().map_err(Unmade::Key)?;
    enrolling(
        &listed,
        &public,
        Place {
            machine: &facts.name,
            site: facts.site.as_deref(),
        },
    )?;
    let project = listed.project().to_owned();
    let admits = match facts.role {
        Role::Infrastructure => Admits::Full,
        Role::Endpoint => Admits::Itself,
    };
    let mut device = Device {
        under: listed.key_id(&public),
        quote: Vec::new(),
        signature: Vec::new(),
        ..facts.device
    };
    let admission = Admission {
        identity: facts.identity,
        name: Some(facts.name),
        site: facts.site,
        class: facts.class,
        owner: None,
        role: facts.role,
        checkpoint: Some(state.head()),
        device: None,
        keys: facts.keys,
    };
    let mut act = Act {
        about: Id::of(&project, Subject::Device, &admission.identity),
        project,
        kind: Kind::Admit,
        id: ActId::new().map_err(Unmade::Random)?,
        subject: Subject::Device,
        body: Body::Admission(Admission {
            device: Some(device.clone()),
            ..admission.clone()
        }),
    };
    // Written without its quote, the act's every line has a digest; the
    // TPM quotes it, and the act is written again with the quote put in.
    let digest = act
        .quoted()
        .map_err(atomos_statement::Unsigned::Form)
        .map_err(Unmade::Signed)?;
    (device.quote, device.signature) = quote(&digest).map_err(Unmade::Quote)?;
    act.body = Body::Admission(Admission {
        device: Some(device),
        ..admission
    });
    let signed = act.signed(key).map_err(Unmade::Signed)?;
    // Read back as the register will read it, so that Setup never hands
    // on an act the register cannot log.
    atomos_register::act::read(signed.text().as_bytes()).map_err(Unmade::Unwritable)?;
    Ok(Made { signed, admits })
}
