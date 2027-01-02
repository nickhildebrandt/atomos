// SPDX-License-Identifier: Apache-2.0

//! The SSH host key the device vault keeps, held for the host key agent
//! across the agent's own restarts (the coordinator's ruling on speed-r15
//! D-1 (a), 2026-12-31; Q-499; D-20261223-0423-2): `atomos-keyring
//! host-key`, the agent unit's main process, beside OpenSSH's `ssh-agent`,
//! which its unit starts after it and which speaks no `sd_notify`.
//!
//! **At the unit's first start of a boot** the key is taken from the
//! keyring itself, at its socket that gives secrets, as systemd takes a
//! unit's credential there ([`taken`]): the keyring gives it to this unit's
//! own program because its table says so (`take`, [`crate::credentials`]),
//! and no credential step of systemd's stands in the unit's way at a
//! restart, which failed at every start once the keyring had ended
//! (measured, speed-r15). Once the key is in the agent and its public half
//! written beside the name `sshd` is told, its record -- the boot's
//! identifier and the key's seed, [`LENGTH`] bytes -- is handed to systemd's
//! file descriptor store under [`RECORD`] as a file of secret memory
//! (`atomos_secret::handover`, decision 0156 as amended 2026-12-27): never
//! on a disk, never swapped, in no core dump, and let go of when the unit
//! stops.
//!
//! **At a restart** systemd hands the record back, and the key is read from
//! it ([`read`]) and nothing is asked of the keyring: a record of
//! another boot counts as none; one that cannot be read, or whose public
//! half is not the one the first start wrote, is refused, and no other key
//! is served.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::io::{Read, Write};
use std::path::Path;

use atomos_cryptography::key::{PrivateKey, SEED};
use atomos_cryptography::ssh::agent::{self as protocol, Reply};
use atomos_cryptography::ssh::key_file::{self, Ed25519};
use atomos_cryptography::ssh::wire::POINT;
use atomos_secret::{Bytes, SecretBox};

/// The name the record is kept under in the unit's store.
pub const RECORD: &str = "host-key";

/// The environment variable the boot's identifier is found in, as systemd
/// says it (`%b`, the unit's `Environment=`): where the kernel says it,
/// `/proc/sys/kernel/random/boot_id`, the unit's `ProcSubset=pid` hides.
pub const BOOT: &str = "ATOMOS_BOOT";

/// The length of a boot's identifier as systemd says it: 128 bits in 32
/// hexadecimal digits.
pub const BOOT_LENGTH: usize = 32;

/// The length of a record: the boot's identifier as systemd says it, then
/// the key's seed.
pub const LENGTH: usize = BOOT_LENGTH + SEED;

/// The boot's identifier as systemd says it, `said`: 32 hexadecimal digits,
/// kept as they are said; none where it is not that.
#[must_use]
pub fn boot(said: &str) -> Option<[u8; BOOT_LENGTH]> {
    <[u8; BOOT_LENGTH]>::try_from(said.as_bytes())
        .ok()
        .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
}

/// The host key, held to its seed's point.
#[derive(Debug)]
pub struct Key(Ed25519);

impl Key {
    /// The key of the OpenSSH private key file `text` the keyring gave.
    ///
    /// # Errors
    ///
    /// [`key_file::Error`]: why it is no unenciphered Ed25519 key whose
    /// fields agree.
    pub fn of_file(text: &str) -> Result<Self, key_file::Error> {
        key_file::ed25519_of(text).map(Self)
    }

    /// Its public line, as `sshd` reads it beside the name it is told and
    /// `known_hosts` takes it: its type and its blob.
    #[must_use]
    pub fn line(&self) -> String {
        key_file::public_line(&self.0.public, "")
    }

    /// Its record at the boot `boot`: the boot's identifier, then its seed.
    #[must_use]
    pub fn record(&self, boot: &[u8; BOOT_LENGTH]) -> SecretBox<[u8; LENGTH]> {
        SecretBox::init_with_mut(|record| {
            let (said, seed) = record.split_at_mut(BOOT_LENGTH);
            said.copy_from_slice(boot);
            seed.copy_from_slice(self.0.seed.expose_secret());
        })
    }

    /// The request that adds it to an agent, framed and in secret memory:
    /// `SSH_AGENTC_ADD_ID_CONSTRAINED` with no constraint and no comment,
    /// as the agent protocol's one writer in atomos writes it
    /// ([`protocol::add_identity`]).
    fn adding(&self) -> Result<atomos_secret::Buffer, protocol::Unwritten> {
        let key = PrivateKey::ed25519_from_seed(self.0.seed.expose_secret())
            .map_err(|why| protocol::Unwritten::Key { why })?;
        protocol::add_identity(&key, "", &[])
    }
}

/// What a record handed back holds.
#[derive(Debug)]
pub enum Recorded {
    /// The key of this boot.
    This(Key),
    /// A record of another boot: it counts as none.
    AnotherBoot,
}

atomos_error::error! {
    /// Why a record handed back was refused: no key is served then.
    #[derive(Debug)]
    pub enum Refused {
        /// It is no record systemd keeps: no file of secret memory, or not as
        /// long as a record.
        #[error("the record systemd handed back could not be read")]
        Unread(#[from] atomos_secret::Unhanded),
        /// No public half was written beside the name `sshd` is told, to hold
        /// it to.
        #[error("no public half was written at {path} to hold the record to")]
        Unwritten {
            /// Where the first start writes it.
            path: String,
            /// What reading it said.
            #[source]
            why: std::io::Error,
        },
        /// Its seed makes no Ed25519 key.
        #[error("its seed makes no Ed25519 key")]
        Unmade,
        /// Its key's public half is not the one the first start wrote.
        #[error(
            "its key's public half {recorded} is not the one written beside the name sshd is told, {written}"
        )]
        AnotherKey {
            /// The record's key's public line.
            recorded: String,
            /// The first start's.
            written: String,
        },
    }
}

/// Whether the record `bytes` is one of the boot `boot`: what it names
/// first.
#[must_use]
pub fn of_the_boot(bytes: &[u8; LENGTH], boot: &[u8; BOOT_LENGTH]) -> bool {
    bytes.starts_with(boot)
}

/// The record `bytes` handed back, read at the boot `boot` and held to the
/// public half the first start wrote, `written` -- the line of the file
/// beside the name `sshd` is told: a record of another boot counts as none
/// whatever it holds; this boot's is the key its seed makes, where that
/// key's public line is the one written.
///
/// # Errors
///
/// [`Refused`]: its seed makes no key, or another key than the one written.
pub fn read(
    bytes: &[u8; LENGTH],
    boot: &[u8; BOOT_LENGTH],
    written: &str,
) -> Result<Recorded, Refused> {
    if !of_the_boot(bytes, boot) {
        return Ok(Recorded::AnotherBoot);
    }
    // The seed, the record's second half -- [`LENGTH`] is the two halves'
    // -- copied into the key's own secret memory.
    let seed = SecretBox::<[u8; SEED]>::init_with_mut(|kept| {
        kept.copy_from_slice(&bytes[BOOT_LENGTH..]);
    });
    let public = atomos_cryptography::key::PrivateKey::ed25519_from_seed(seed.expose_secret())
        .and_then(|key| key.public())
        .and_then(|public| public.raw())
        .ok()
        .and_then(|public| <[u8; POINT]>::try_from(public).ok())
        .ok_or(Refused::Unmade)?;
    let key = Key(Ed25519 { seed, public });
    let line = key.line();
    let first: Vec<&str> = written.split_whitespace().take(2).collect();
    if first.join(" ") != line {
        return Err(Refused::AnotherKey {
            recorded: line,
            written: first.join(" "),
        });
    }
    Ok(Recorded::This(key))
}

atomos_error::error! {
    /// Why the agent did not take the key.
    #[derive(Debug)]
    pub enum Unadded {
        /// Its socket could not be talked to.
        #[error("the agent could not be asked")]
        Unasked(#[source] std::io::Error),
        /// It answered that it did not take it.
        #[error("the agent refused the key")]
        Refused,
        /// Its answer is no answer of the agent protocol to a key added.
        #[error(transparent)]
        Unanswered(#[from] protocol::Unanswered),
        /// The request could not be written.
        #[error(transparent)]
        Unwritten(#[from] protocol::Unwritten),
    }
}

/// The key added to the agent at the other end of `agent`, which answers
/// that it took it.
///
/// # Errors
///
/// [`Unadded`]: the agent was not reached, or did not take it.
pub fn add(agent: &mut (impl Read + Write), key: &Key) -> Result<(), Unadded> {
    // Flushed, so that a writer that holds what it is given sends it.
    agent
        .write_all(key.adding()?.expose_secret())
        .and_then(|()| agent.flush())
        .map_err(Unadded::Unasked)?;
    // The answer's length first, then as many bytes as it says: read
    // whole, as the protocol's one reader takes it.
    let mut head = [0_u8; 4];
    agent.read_exact(&mut head).map_err(Unadded::Unasked)?;
    let mut rest = vec![0_u8; protocol::framed_length(head)?.saturating_sub(head.len())];
    agent.read_exact(&mut rest).map_err(Unadded::Unasked)?;
    match protocol::reply(&[head.as_slice(), &rest].concat())? {
        Reply::Success => Ok(()),
        Reply::Failure => Err(Unadded::Refused),
    }
}

/// The longest credential the keyring gives: systemd's own bound.
const LONGEST: usize = atomos_secret::credential::LONGEST;

/// The credential `credential` of the unit `unit`, taken from the
/// keyring's socket that gives secrets at `socket` as systemd takes it: its
/// end bound to the name systemd gives it, `<random>/unit/<unit>/<credential>`,
/// and read to its end into secret memory. Empty where the keyring gave
/// nothing.
///
/// # Errors
///
/// What the system said: no socket there, nobody answering, a name not
/// bound.
pub fn taken(socket: &Path, unit: &str, credential: &str) -> Result<Bytes, std::io::Error> {
    use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType, bind, connect};
    let mut random = [0_u8; 8];
    atomos_syscall_process::random::fill(&mut random)?;
    let name = format!(
        "{:016x}/unit/{unit}/{credential}",
        u64::from_be_bytes(random)
    );
    let end = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    bind(&end, &SocketAddrUnix::new_abstract_name(name.as_bytes())?)?;
    connect(&end, &SocketAddrUnix::new(socket)?)?;
    atomos_secret::whole(&mut std::os::unix::net::UnixStream::from(end), LONGEST)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use atomos_cryptography::ssh::key_file;

    use super::{
        BOOT_LENGTH, Key, LENGTH, Recorded, Refused, Unadded, add, boot, of_the_boot, read,
    };

    /// A new key's OpenSSH private key file, as `ssh-keygen` writes one.
    fn made() -> String {
        // A seed from the machine's randomness, as a key made at random
        // has one.
        let mut seed = [0_u8; atomos_cryptography::key::SEED];
        atomos_syscall_process::random::fill(&mut seed).expect("randomness");
        let key = atomos_cryptography::key::PrivateKey::ed25519_from_seed(&seed).expect("a key");
        let seed = key.ed25519_seed().expect("its seed");
        let public: [u8; 32] = key
            .public()
            .and_then(|public| public.raw())
            .expect("its point")
            .try_into()
            .expect("32 bytes");
        key_file::written(seed.expose_secret(), &public, "root@gw01", [9; 4])
            .expect("written")
            .expose_secret()
            .to_owned()
    }

    /// Verifies: the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31:
    /// the agent serves the key of the boot's first start. Technique: round
    /// trip. Oracle: the key file the keyring gave and its public line.
    ///
    /// A record made at a boot reads back, at that boot, as the key it was
    /// made of, held to the public half written -- comment and all on the
    /// line written, which `sshd` reads past.
    #[test]
    fn a_record_reads_back_as_the_key_it_was_made_of() {
        let text = made();
        let key = Key::of_file(&text).expect("the key");
        let this = [7; BOOT_LENGTH];
        let record = key.record(&this);
        let written = format!("{} root@gw01\n", key.line());
        assert_eq!(
            key_file::public_of(&text).ok().as_deref(),
            Some(written.trim_end())
        );
        let again = read(record.expose_secret(), &this, &written);
        assert!(
            matches!(&again, Ok(Recorded::This(again)) if again.line() == key.line()),
            "{again:?}"
        );
    }

    /// Verifies: the ruling's rules -- a record of another boot counts as
    /// none; one whose public half is not the one the first start wrote is
    /// refused. Technique: partition. Oracle: the ruling.
    #[test]
    fn a_record_of_another_boot_counts_as_none_and_another_key_is_refused() {
        let key = Key::of_file(&made()).expect("the key");
        let other = Key::of_file(&made()).expect("another key");
        let this = [7; BOOT_LENGTH];
        let record = key.record(&this);
        assert!(of_the_boot(record.expose_secret(), &this));
        assert!(!of_the_boot(record.expose_secret(), &[8; BOOT_LENGTH]));
        assert!(matches!(
            read(record.expose_secret(), &[8; BOOT_LENGTH], "anything"),
            Ok(Recorded::AnotherBoot)
        ));
        let refused = read(record.expose_secret(), &this, &other.line());
        assert!(
            matches!(
                &refused,
                Err(Refused::AnotherKey { recorded, written })
                    if (recorded, written) == (&key.line(), &other.line())
            ),
            "{refused:?}"
        );
        assert!(matches!(
            read(record.expose_secret(), &this, ""),
            Err(Refused::AnotherKey { .. })
        ));
    }

    /// Verifies: the boot's identifier is read as systemd's `%b` says it
    /// (32 hexadecimal digits, systemd.unit(5) "Specifiers"), anything else
    /// none. Technique: partition. Oracle: systemd.unit(5).
    #[test]
    fn the_boot_is_read_as_systemd_says_it() {
        assert_eq!(
            boot("0123456789abcdef0123456789abcdef"),
            Some(*b"0123456789abcdef0123456789abcdef")
        );
        for not in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef-123456789abcdef",
        ] {
            assert_eq!(boot(not), None, "{not}");
        }
    }

    /// An agent as a test plays it: what it was sent, and the answer it
    /// gives.
    struct Agent {
        sent: Vec<u8>,
        answer: std::io::Cursor<Vec<u8>>,
    }

    impl Write for Agent {
        fn write(&mut self, bytes: &[u8]) -> Result<usize, std::io::Error> {
            self.sent.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> Result<(), std::io::Error> {
            Ok(())
        }
    }

    impl Read for Agent {
        fn read(&mut self, into: &mut [u8]) -> Result<usize, std::io::Error> {
            self.answer.read(into)
        }
    }

    /// Verifies: the key is added as the agent protocol says
    /// (draft-ietf-sshm-ssh-agent: `SSH_AGENTC_ADD_ID_CONSTRAINED` 25, an
    /// Ed25519 key's type, its point, its seed and point, an empty comment
    /// and no constraint), an agent's `SSH_AGENT_SUCCESS` (6) alone is taken
    /// for its yes, its `SSH_AGENT_FAILURE` (5) for its no, and any other
    /// answer for none. Technique: partition over the answers. Oracle: the
    /// draft.
    #[test]
    fn the_key_is_added_as_the_agent_protocol_says() {
        let text = made();
        let key = Key::of_file(&text).expect("the key");
        let mut agent = Agent {
            sent: Vec::new(),
            answer: std::io::Cursor::new(vec![0, 0, 0, 1, 6]),
        };
        add(&mut agent, &key).expect("added");
        let read = key_file::ed25519_of(&text).expect("read");
        let mut wanted = vec![25];
        for field in [
            &b"ssh-ed25519"[..],
            &read.public[..],
            &[&read.seed.expose_secret()[..], &read.public[..]].concat(),
            b"",
        ] {
            wanted.extend_from_slice(&u32::try_from(field.len()).expect("short").to_be_bytes());
            wanted.extend_from_slice(field);
        }
        let mut framed = u32::try_from(wanted.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(&wanted);
        assert_eq!(agent.sent, framed);
        let answered = |answer: Vec<u8>| {
            add(
                &mut Agent {
                    sent: Vec::new(),
                    answer: std::io::Cursor::new(answer),
                },
                &key,
            )
        };
        assert!(matches!(
            answered(vec![0, 0, 0, 1, 5]),
            Err(Unadded::Refused)
        ));
        for answer in [vec![0, 0, 0, 1, 12], vec![0, 0, 0, 0]] {
            assert!(matches!(answered(answer), Err(Unadded::Unanswered(_))));
        }
        for answer in [Vec::new(), vec![0, 0, 0, 2, 6]] {
            assert!(matches!(answered(answer), Err(Unadded::Unasked(_))));
        }
        assert_eq!(LENGTH, 64);
    }
}
