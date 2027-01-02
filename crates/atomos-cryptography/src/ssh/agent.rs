// SPDX-License-Identifier: Apache-2.0

//! The SSH agent protocol's messages atomos sends and reads
//! (draft-ietf-sshm-ssh-agent, OpenSSH's `PROTOCOL.agent`): a key added
//! with its constraints, a key removed, and the agent's answer -- each
//! message a `uint32` of its length and then its bytes, in [`super::wire`]'s
//! encoding. The connection to the agent is the caller's.
//!
//! A key is added with `SSH_AGENTC_ADD_ID_CONSTRAINED`, its Ed25519 halves
//! as OpenSSH writes them -- the point, then the seed and the point -- and
//! its constraints after them:
//!
//! - **lifetime** (`SSH_AGENT_CONSTRAIN_LIFETIME`): the agent forgets the
//!   key that many seconds after it was added;
//! - **confirm** (`SSH_AGENT_CONSTRAIN_CONFIRM`): the agent asks its person
//!   before each signature;
//! - **destination** (`restrict-destination-v00@openssh.com`, OpenSSH 8.9
//!   and later): the agent signs only to authenticate a user to a host
//!   whose host key is one of the hops listed, from this computer or from
//!   a host listed, so that an agent forwarded to any other host signs for
//!   nothing.
//!
//! The message holds the private key, so it is written into secret memory
//! ([`Buffer`]) and never copied out.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_secret::Buffer;

use super::wire::{self, Bounded, ED25519, Reader, TooLong, Writer};
use crate::key::{self, PrivateKey};

/// `SSH_AGENT_FAILURE`: the agent did not do what it was asked.
const FAILURE: u8 = 5;

/// `SSH_AGENT_SUCCESS`: it did.
const SUCCESS: u8 = 6;

/// `SSH_AGENTC_REMOVE_IDENTITY`: a key taken away, by its public blob.
const REMOVE_IDENTITY: u8 = 18;

/// `SSH_AGENTC_ADD_ID_CONSTRAINED`: a key added with constraints.
const ADD_ID_CONSTRAINED: u8 = 25;

/// `SSH_AGENT_EXTENSION_FAILURE`: an extension the agent knows refused.
const EXTENSION_FAILURE: u8 = 28;

/// `SSH_AGENT_CONSTRAIN_LIFETIME`.
const CONSTRAIN_LIFETIME: u8 = 1;

/// `SSH_AGENT_CONSTRAIN_CONFIRM`.
const CONSTRAIN_CONFIRM: u8 = 2;

/// `SSH_AGENT_CONSTRAIN_EXTENSION`.
const CONSTRAIN_EXTENSION: u8 = 255;

/// The name of OpenSSH's destination constraint.
pub const DESTINATION: &str = "restrict-destination-v00@openssh.com";

/// The longest answer read from an agent: a few bytes are every answer to
/// what is asked here.
pub const LONGEST_REPLY: usize = 256 * 1024;

/// A host an added key may authenticate a user to: its name, which the
/// agent says when it asks, and the keys it is known by -- a host key of
/// its own, or a certificate one of its authorities signed, of which the
/// host has to show one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// The host's name.
    pub host: String,
    /// The public blobs of its host keys (RFC 4253, section 6.6).
    pub keys: Vec<Vec<u8>>,
    /// The public blobs of the certificate authorities whose certificate
    /// of a host key the host may show instead.
    pub authorities: Vec<Vec<u8>>,
}

/// One constraint of an added key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Constraint {
    /// Forgotten this many seconds after it was added.
    Lifetime(u32),
    /// Every signature asked of its person first.
    Confirm,
    /// Signing only to authenticate a user to one of these hosts, from this
    /// computer.
    Destination(Vec<Hop>),
}

impl Constraint {
    /// What it is called where an agent is told that it lacks it.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Lifetime(_) => "lifetime (SSH_AGENT_CONSTRAIN_LIFETIME)",
            Self::Confirm => "confirm (SSH_AGENT_CONSTRAIN_CONFIRM)",
            Self::Destination(_) => DESTINATION,
        }
    }
}

atomos_error::error! {
    /// Why a message was not written.
    #[derive(Debug)]
    pub enum Unwritten {
        /// The key is no Ed25519 key, or OpenSSL would not say its halves.
        #[error("the key cannot be handed to an agent: {why}")]
        Key {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// A field longer than a `string` holds.
        #[error(transparent)]
        TooLong(#[from] TooLong),
    }
}

/// What an agent answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// It did what it was asked.
    Success,
    /// It did not: `SSH_AGENT_FAILURE`, or an extension's failure.
    Failure,
}

atomos_error::error! {
    /// Why an agent's answer does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unanswered {
        /// Longer than any answer to what is asked here.
        #[error("the agent's answer is {length} bytes, and an answer is at most {LONGEST_REPLY}")]
        Long {
            /// How long it says it is.
            length: usize,
        },
        /// Not a message of the protocol: shorter than its length says, or
        /// empty.
        #[error("the agent's answer is no message of the agent protocol")]
        Wire(#[from] wire::Error),
        /// A message that answers nothing asked: neither success nor failure.
        #[error("the agent answered with message {kind}, neither success nor failure")]
        Kind {
            /// Its number.
            kind: u8,
        },
    }
}

/// The message that adds the Ed25519 key `key` with `comment` under
/// `constraints`, framed.
///
/// # Errors
///
/// [`Unwritten`] for a key that is no Ed25519 key, or a field a `string`
/// does not hold.
pub fn add_identity(
    key: &PrivateKey,
    comment: &str,
    constraints: &[Constraint],
) -> Result<Buffer, Unwritten> {
    let refused = |why| Unwritten::Key { why };
    let seed = key.ed25519_seed().map_err(refused)?;
    let point = key
        .public()
        .and_then(|public| public.raw())
        .map_err(refused)?;
    let point: [u8; wire::POINT] = point
        .as_slice()
        .try_into()
        .map_err(|_| refused(crate::Refused::policy("an Ed25519 point is 32 bytes")))?;
    let mut private = Buffer::with_capacity(key::SEED + wire::POINT);
    private.extend_from_slice(seed.expose_secret());
    private.extend_from_slice(&point);
    let mut body = Buffer::with_capacity(1024);
    let mut writer = Writer::new(&mut body);
    writer
        .byte(ADD_ID_CONSTRAINED)
        .string(ED25519)
        .string(&point)
        .string(Bounded::new("private key", private.expose_secret())?)
        .string(Bounded::new("comment", comment.as_bytes())?);
    for constraint in constraints {
        match constraint {
            Constraint::Lifetime(seconds) => {
                writer.byte(CONSTRAIN_LIFETIME).uint32(*seconds);
            }
            Constraint::Confirm => {
                writer.byte(CONSTRAIN_CONFIRM);
            }
            Constraint::Destination(hops) => {
                let written = destination(hops)?;
                writer
                    .byte(CONSTRAIN_EXTENSION)
                    .string(Bounded::new("extension name", DESTINATION.as_bytes())?)
                    .string(Bounded::new("destination constraint", &written)?);
            }
        }
    }
    framed(body.expose_secret())
}

/// The message that removes the key whose public blob is `blob`, framed.
///
/// # Errors
///
/// [`TooLong`] for a blob a `string` does not hold.
pub fn remove_identity(blob: &[u8]) -> Result<Vec<u8>, TooLong> {
    let mut body = Vec::new();
    Writer::new(&mut body)
        .byte(REMOVE_IDENTITY)
        .string(Bounded::new("key", blob)?);
    let mut message = Vec::with_capacity(4 + body.len());
    Writer::new(&mut message).string(Bounded::new("message", &body)?);
    Ok(message)
}

/// The answer `message` -- one message, its length first -- says.
///
/// # Errors
///
/// [`Unanswered`] for what is no answer of the protocol to a key added or
/// removed.
pub fn reply(message: &[u8]) -> Result<Reply, Unanswered> {
    let mut reader = Reader::new(message);
    let length = usize::try_from(reader.uint32()?).unwrap_or(usize::MAX);
    if length > LONGEST_REPLY {
        return Err(Unanswered::Long { length });
    }
    let mut body = Reader::new(reader.bytes(length)?);
    if !reader.is_done() {
        return Err(Unanswered::Wire(wire::Error::Trailing));
    }
    match body.byte()? {
        SUCCESS => Ok(Reply::Success),
        FAILURE | EXTENSION_FAILURE => Ok(Reply::Failure),
        kind => Err(Unanswered::Kind { kind }),
    }
}

/// How many bytes the message whose first four bytes are `head` is, its
/// length's four with it: what a reader of the socket reads to.
///
/// # Errors
///
/// [`Unanswered::Long`] past [`LONGEST_REPLY`].
pub fn framed_length(head: [u8; 4]) -> Result<usize, Unanswered> {
    let length = usize::try_from(u32::from_be_bytes(head)).unwrap_or(usize::MAX);
    if length > LONGEST_REPLY {
        return Err(Unanswered::Long { length });
    }
    Ok(4 + length)
}

/// The destination constraint's body: each hop a constraint from this
/// computer -- a first hop, its user, name and keys empty -- to the host.
fn destination(hops: &[Hop]) -> Result<Vec<u8>, TooLong> {
    let mut constraints = Vec::new();
    for hop in hops {
        let mut from = Vec::new();
        Writer::new(&mut from).string(b"").string(b"").string(b"");
        let mut to = Vec::new();
        let mut writer = Writer::new(&mut to);
        writer
            .string(b"")
            .string(Bounded::new("host name", hop.host.as_bytes())?)
            .string(b"");
        for blob in &hop.keys {
            // The key, and that it is no certificate authority's.
            writer.string(Bounded::new("host key", blob)?).byte(0);
        }
        for blob in &hop.authorities {
            // An authority, whose certificate of a host key stands for it.
            writer.string(Bounded::new("host authority", blob)?).byte(1);
        }
        let mut constraint = Vec::new();
        Writer::new(&mut constraint)
            .string(Bounded::new("from hop", &from)?)
            .string(Bounded::new("to hop", &to)?)
            .string(b"");
        Writer::new(&mut constraints).string(Bounded::new("constraint", &constraint)?);
    }
    Ok(constraints)
}

/// `body` with its length in front of it, in secret memory.
fn framed(body: &[u8]) -> Result<Buffer, Unwritten> {
    let mut message = Buffer::with_capacity(4 + body.len());
    Writer::new(&mut message).string(Bounded::new("message", body)?);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::{
        Constraint, DESTINATION, Hop, LONGEST_REPLY, Reply, Unanswered, add_identity,
        framed_length, remove_identity, reply,
    };
    use crate::key::PrivateKey;
    use crate::ssh::wire::{self, Reader};

    /// The RFC 8032 test 1 key: its seed and its point.
    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const POINT: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    fn key() -> PrivateKey {
        let seed: [u8; 32] = atomos_hexadecimal::decode(SEED).expect("32 bytes as hexadecimal");
        PrivateKey::ed25519_from_seed(&seed).expect("a key")
    }

    /// Verifies: REQ-IDENTITY-142. Technique: known answer. Oracle:
    /// draft-ietf-sshm-ssh-agent sections 4.2 and 4.2.6, and OpenSSH's
    /// PROTOCOL.agent for `restrict-destination-v00@openssh.com` -- the
    /// message's bytes, field by field, as the specifications lay them out.
    #[test]
    fn a_key_is_added_with_every_constraint_in_the_specification_s_bytes() {
        let hop = Hop {
            host: "gw".to_owned(),
            keys: vec![wire::ed25519_blob(&[7; 32])],
            authorities: vec![wire::ed25519_blob(&[8; 32])],
        };
        let message = add_identity(
            &key(),
            "atomos office ada",
            &[
                Constraint::Lifetime(28_800),
                Constraint::Confirm,
                Constraint::Destination(vec![hop.clone()]),
            ],
        )
        .expect("written");
        let bytes = message.expose_secret();
        let mut reader = Reader::new(bytes);
        let length = reader.uint32().expect("a length");
        assert_eq!(usize::try_from(length).expect("a length"), bytes.len() - 4);
        assert_eq!(reader.byte().expect("a kind"), 25);
        assert_eq!(reader.string().expect("its kind"), b"ssh-ed25519");
        assert_eq!(
            atomos_hexadecimal::encode(reader.string().expect("its point")),
            POINT
        );
        assert_eq!(
            atomos_hexadecimal::encode(reader.string().expect("its private half")),
            format!("{SEED}{POINT}")
        );
        assert_eq!(reader.string().expect("a comment"), b"atomos office ada");
        assert_eq!(reader.byte().expect("lifetime"), 1);
        assert_eq!(reader.uint32().expect("seconds"), 28_800);
        assert_eq!(reader.byte().expect("confirm"), 2);
        assert_eq!(reader.byte().expect("an extension"), 255);
        assert_eq!(reader.string().expect("its name"), DESTINATION.as_bytes());
        let mut constraints = Reader::new(reader.string().expect("its body"));
        assert!(reader.is_done());
        let mut constraint = Reader::new(constraints.string().expect("one constraint"));
        assert!(constraints.is_done());
        let mut from = Reader::new(constraint.string().expect("from"));
        for _ in 0..3 {
            assert_eq!(from.string().expect("an empty field"), b"");
        }
        assert!(from.is_done());
        let mut to = Reader::new(constraint.string().expect("to"));
        assert_eq!(to.string().expect("no user"), b"");
        assert_eq!(to.string().expect("the host"), b"gw");
        assert_eq!(to.string().expect("reserved"), b"");
        assert_eq!(to.string().expect("a host key"), hop.keys[0].as_slice());
        assert_eq!(to.byte().expect("no authority"), 0);
        assert_eq!(
            to.string().expect("an authority"),
            hop.authorities[0].as_slice()
        );
        assert_eq!(to.byte().expect("an authority"), 1);
        assert!(to.is_done());
        assert_eq!(constraint.string().expect("reserved"), b"");
        assert!(constraint.is_done());
    }

    /// Verifies: REQ-IDENTITY-142. Technique: partition. Oracle:
    /// draft-ietf-sshm-ssh-agent section 4.2.4 and 4.1 -- a removal names
    /// the key's blob, and an answer is success, failure, or no answer.
    #[test]
    fn a_removal_names_its_key_and_an_answer_is_success_failure_or_refused() {
        let blob = wire::ed25519_blob(&[3; 32]);
        let message = remove_identity(&blob).expect("written");
        let mut reader = Reader::new(&message);
        let mut body = Reader::new(reader.string().expect("one message"));
        assert_eq!(body.byte().expect("its kind"), 18);
        assert_eq!(body.string().expect("its key"), blob.as_slice());
        assert!(body.is_done() && reader.is_done());
        assert_eq!(reply(&[0, 0, 0, 1, 6]), Ok(Reply::Success));
        assert_eq!(reply(&[0, 0, 0, 1, 5]), Ok(Reply::Failure));
        assert_eq!(reply(&[0, 0, 0, 1, 28]), Ok(Reply::Failure));
        assert_eq!(reply(&[0, 0, 0, 1, 12]), Err(Unanswered::Kind { kind: 12 }));
        assert_eq!(
            reply(&[0, 0, 0, 2, 6]),
            Err(Unanswered::Wire(wire::Error::Short))
        );
        assert_eq!(
            reply(&[0, 0, 0, 1, 6, 0]),
            Err(Unanswered::Wire(wire::Error::Trailing))
        );
        assert_eq!(
            reply(&[0, 0, 0, 0]),
            Err(Unanswered::Wire(wire::Error::Short))
        );
        let long = u32::try_from(LONGEST_REPLY + 1)
            .expect("a length")
            .to_be_bytes();
        assert_eq!(
            framed_length(long),
            Err(Unanswered::Long {
                length: LONGEST_REPLY + 1
            })
        );
        assert_eq!(framed_length([0, 0, 0, 5]), Ok(9));
        let mut too_long = long.to_vec();
        too_long.push(6);
        assert!(matches!(reply(&too_long), Err(Unanswered::Long { .. })));
    }

    /// Verifies: REQ-IDENTITY-142. Technique: partition. Oracle: the
    /// protocol -- a key that is no Ed25519 key is refused, and every
    /// constraint is named as an agent would be told it lacks it.
    #[test]
    fn a_key_of_another_kind_is_refused_and_each_constraint_named() {
        let p384 = PrivateKey::made(crate::policy::keys::KeyKind::probe(
            crate::key::Kind::EcdsaP384,
        ))
        .expect("a key");
        assert!(add_identity(&p384, "x", &[]).is_err());
        assert_eq!(
            Constraint::Confirm.name(),
            "confirm (SSH_AGENT_CONSTRAIN_CONFIRM)"
        );
        assert_eq!(Constraint::Destination(Vec::new()).name(), DESTINATION);
        assert_eq!(
            Constraint::Lifetime(1).name(),
            "lifetime (SSH_AGENT_CONSTRAIN_LIFETIME)"
        );
        let said = atomos_error::said(&Unanswered::Kind { kind: 9 });
        assert_eq!(
            said,
            "the agent answered with message 9, neither success nor failure"
        );
    }
}
