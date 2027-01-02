// SPDX-License-Identifier: Apache-2.0

//! `atomos ssh add`: the administrator's SSH login key, derived from their
//! seed (decision 0452), handed to the SSH agent `SSH_AUTH_SOCK` names and
//! written to no file (REQ-IDENTITY-142) -- with three constraints, never
//! without them (decisions-r9 R9-2):
//!
//! - **confirm**: the agent asks its person before each signature, so that
//!   a program of theirs, or a host they forwarded the agent to, signs
//!   nothing they did not allow (D-20261228-0320-3: the person decides,
//!   once or for good, in the agent's own dialog);
//! - **destination** (OpenSSH's `restrict-destination-v00@openssh.com`):
//!   the agent signs only to log in to a machine of the project, known by
//!   the host key the project recorded for it (`atomos ssh admit`) or by a
//!   certificate of the project's SSH host authority (decision 0268), so
//!   that a forwarded agent signs for no other host;
//! - **lifetime**: the agent forgets the key after [`LIFETIME`], a working
//!   day.
//!
//! Where the agent refuses the key with them, nothing is added, and the
//! command says which constraint the agent lacks: it asks the agent again
//! with a key of no use to anyone, made for the question, one constraint at
//! a time, and takes each such key away again. The key handed over is the
//! one the project's file names for the person (`login`), or none.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_cryptography::identity::Public;
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::ssh::agent::{self, Constraint, Hop, Reply};
use atomos_cryptography::tls::Uninterrupted;
use atomos_error::{Context as _, Error};
use atomos_output::{Output, Summary};

use crate::vault::{self, Asking};

/// How long the agent keeps the key: eight hours, a working day.
pub(crate) const LIFETIME: u32 = 8 * 60 * 60;

/// How long a key made only to ask the agent what it lacks is kept: a
/// second, should it not be taken away.
const PROBED: u32 = 1;

/// How long the agent has to answer a message: adding a key asks nobody.
const ANSWERED: Duration = Duration::from_secs(30);

/// The comment of a key made only to ask the agent a question.
const QUESTION: &str = "atomos: a question, of no use";

/// The hosts the key may log in to: each machine of the project whose host
/// key the project recorded, by that key and by a certificate of the
/// project's SSH host authorities, `authorities`.
///
/// # Errors
///
/// A project that records no machine's host key: nothing to restrict the
/// key to.
fn hops(
    read: &atomos_config::project::Project,
    display: &str,
    authorities: &[atomos_vault::administrator::PublicKey],
) -> Result<Vec<Hop>, Error> {
    let hops: Vec<Hop> = read
        .ssh_host_machines()
        .into_iter()
        .filter_map(|host| {
            read.recorded_ssh_host_key(&host).map(|key| Hop {
                host,
                keys: vec![key.blob()],
                authorities: authorities
                    .iter()
                    .map(atomos_vault::administrator::PublicKey::blob)
                    .collect(),
            })
        })
        .collect();
    if hops.is_empty() {
        return Err(Error::message(format!(
            "{display} records no machine's SSH host key, and the key is handed to an agent only \
         restricted to the project's machines: `atomos ssh admit <machine> --key <key> \
         --fingerprint <fingerprint>` records a machine's SSH host key first"
        )));
    }
    Ok(hops)
}

/// `atomos ssh add`: the login key of the seed `asking` opens, added to the
/// agent `SSH_AUTH_SOCK` names, restricted to the machines of the project
/// whose file is `project` -- or, `rehearsed`, what would be added, said
/// with nothing asked and nothing handed over.
///
/// # Errors
///
/// No agent, a project that records no host key, a seed that does not
/// open or whose keys the project's file names for nobody, or an agent
/// that refuses the key -- said with the constraint it lacks.
pub(crate) fn add(
    project: &Path,
    rehearsed: bool,
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    let display = project.display().to_string();
    let read = crate::admin::read(project)?;
    let hops = hops(&read, &display, &crate::ssh_hosts::authorities(project)?)?;
    let socket = std::env::var_os("SSH_AUTH_SOCK")
        .filter(|socket| !socket.is_empty())
        .context(
            "SSH_AUTH_SOCK names no SSH agent: start one -- OpenSSH's `ssh-agent`, or your \
             session's -- and run this in it. No agent is started for the key, and the key is \
             written to no file",
        )?;
    let socket = Path::new(&socket);
    let hosts = hops
        .iter()
        .map(|hop| hop.host.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if rehearsed {
        let mut summary = Summary::new("SSH login key would be added to the agent");
        summary.row(["Agent", &socket.display().to_string()]);
        summary.row(["Seed", &vault::seed_file()?.display().to_string()]);
        summary.row(["Asks", "before each signature"]);
        summary.row(["Signs for", &hosts]);
        summary.row([
            "Kept",
            &format!("{} hours, then forgotten", LIFETIME / 3600),
        ]);
        output.summary(&summary);
        return Ok(());
    }
    let seed = vault::administrator_seed(asking)?;
    let identity = seed.identity().context("making the keys of your seed")?;
    let public = identity
        .public()
        .context("the public halves of your seed's keys")?;
    named(&read, &display, &public)?;
    let login = atomos_vault::administrator::PublicKey::from_blob(
        &atomos_cryptography::ssh::wire::ed25519_blob(&public.login),
    )?;
    let comment = format!("atomos {}", read.name.value);
    let message = request(identity.login(), &comment, &hops)?;
    if asked(socket, message.expose_secret())? == Reply::Failure {
        let said = match lacking(&mut |message: &[u8]| asked(socket, message), &hops)? {
            Lacking::Nothing => {
                "it takes each constraint alone, and refused them together".to_owned()
            }
            Lacking::Everything => {
                "it refuses every key -- is it locked? `ssh-add -X` unlocks it".to_owned()
            }
            Lacking::These(lacking) => format!(
                "it lacks {} -- an agent that forgets a key in time, asks before each \
                 signature and keeps a key to the project's machines (OpenSSH 8.9 or later) \
                 is needed",
                lacking.join(" and ")
            ),
        };
        return Err(Error::message(format!(
            "the SSH agent at {} refused the key with its constraints, and nothing was added: \
             {said}",
            socket.display()
        )));
    }
    let mut summary = Summary::new("SSH login key added to the agent");
    summary.row(["Agent", &socket.display().to_string()]);
    summary.row(["Key", &login.fingerprint()]);
    summary.row(["Asks", "before each signature"]);
    summary.row(["Signs for", &hosts]);
    summary.row([
        "Kept",
        &format!("{} hours, then forgotten", LIFETIME / 3600),
    ]);
    output.summary(&summary);
    Ok(())
}

/// The message that hands `login`, the login key, to the agent with
/// `comment` and its three constraints -- forgotten after [`LIFETIME`],
/// every signature asked of its person first, signing only to log in to
/// `hops` -- and never without them.
///
/// # Errors
///
/// A key that is no Ed25519 key, or a field the protocol does not hold.
fn request(
    login: &PrivateKey,
    comment: &str,
    hops: &[Hop],
) -> Result<atomos_secret::Buffer, Error> {
    Ok(agent::add_identity(
        login,
        comment,
        &[
            Constraint::Lifetime(LIFETIME),
            Constraint::Confirm,
            Constraint::Destination(hops.to_vec()),
        ],
    )?)
}

/// That `public`, the keys of the seed opened, are the ones the project's
/// file `read`, at `display`, names for one of its administrators.
///
/// # Errors
///
/// A seed whose keys no entry names: another person's, or one the
/// project does not know yet.
fn named(
    read: &atomos_config::project::Project,
    display: &str,
    public: &Public,
) -> Result<(), Error> {
    for entry in &read.administrators {
        if atomos_config::schema::administrators::seeded(display, entry)?.as_ref() == Some(public) {
            return Ok(());
        }
    }
    Err(Error::message(format!(
        "{display} names the keys of this seed for nobody, and the key is handed to an agent \
         only for a project that knows it: the seed beside your key is not the one your entry \
         was listed with -- `ATOMOS_ADMIN_KEY` names another key -- or your entry was listed \
         without them"
    )))
}

/// What the agent at `socket` answers `message`.
///
/// # Errors
///
/// An agent that cannot be reached, does not answer within [`ANSWERED`],
/// or answers no message of the protocol.
fn asked(socket: &Path, message: &[u8]) -> Result<Reply, Error> {
    let reaching = || format!("asking the SSH agent at {}", socket.display());
    let mut stream = Uninterrupted::new(
        UnixStream::connect(socket).with_context(reaching)?,
        ANSWERED,
    );
    stream.write_all(message).with_context(reaching)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).with_context(reaching)?;
    let mut answer = vec![0u8; agent::framed_length(head).with_context(reaching)?];
    answer[..4].copy_from_slice(&head);
    stream.read_exact(&mut answer[4..]).with_context(reaching)?;
    agent::reply(&answer).with_context(reaching)
}

/// What an agent that refused a key with its constraints lacks.
#[derive(Debug, PartialEq, Eq)]
enum Lacking {
    /// Nothing: it takes each constraint alone.
    Nothing,
    /// Everything: it refuses a key with no constraint at all -- locked,
    /// or no agent of the protocol's.
    Everything,
    /// These constraints, by name.
    These(Vec<&'static str>),
}

/// What an agent answers a message: [`asked`] of its socket.
type Ask<'a> = dyn FnMut(&[u8]) -> Result<Reply, Error> + 'a;

/// Whether the agent `ask` asks takes a key made for the question with
/// `constraints` -- the key taken away again where it does.
///
/// # Errors
///
/// An agent that cannot be reached, or no key made for the question.
fn takes(ask: &mut Ask<'_>, constraints: &[Constraint]) -> Result<bool, Error> {
    let question = PrivateKey::made(KeyKind::AgentQuestion).context("making a key to ask with")?;
    let message = agent::add_identity(&question, QUESTION, constraints)?;
    if ask(message.expose_secret())? == Reply::Failure {
        return Ok(false);
    }
    let blob = atomos_cryptography::ssh::wire::ed25519_blob(
        &question
            .public()
            .and_then(|public| public.raw())
            .ok()
            .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
            .context("the question's key's public half")?,
    );
    ask(&agent::remove_identity(&blob)?)?;
    Ok(true)
}

/// The constraints of the key the agent `ask` asks lacks: a key with none
/// asked first, then the lifetime alone, then each of the others with a
/// lifetime -- each key made for a question taken away again at once.
///
/// # Errors
///
/// An agent that cannot be reached, or no key made for the question.
fn lacking(ask: &mut Ask<'_>, hops: &[Hop]) -> Result<Lacking, Error> {
    if !takes(ask, &[])? {
        return Ok(Lacking::Everything);
    }
    let lifetime = Constraint::Lifetime(PROBED);
    if !takes(ask, std::slice::from_ref(&lifetime))? {
        return Ok(Lacking::These(vec![lifetime.name()]));
    }
    let mut lacking = Vec::new();
    for constraint in [Constraint::Confirm, Constraint::Destination(hops.to_vec())] {
        if !takes(ask, &[lifetime.clone(), constraint.clone()])? {
            lacking.push(constraint.name());
        }
    }
    Ok(if lacking.is_empty() {
        Lacking::Nothing
    } else {
        Lacking::These(lacking)
    })
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::ssh::agent::{Constraint, DESTINATION, Hop, Reply};

    use super::{Lacking, PROBED, lacking, request};

    /// Verifies: REQ-IDENTITY-142, decision 0452 item 6. Technique: known
    /// answer. Oracle: draft-ietf-sshm-ssh-agent sections 4.2 and 4.2.6 and
    /// OpenSSH's PROTOCOL.agent, the bytes laid out apart from this
    /// workspace (Python's `struct`, field by field) -- the command's own
    /// request hands the RFC 8032 test 1 key over with a lifetime of eight
    /// hours, confirm and the destination `gw`, and with no fewer: a
    /// constraint left out of it changes these bytes.
    #[test]
    fn the_login_key_is_handed_over_with_its_three_constraints_in_these_bytes() {
        const GOLDEN: &str = "\
            0000011e190000000b7373682d6564323535313900000020d75a980182b10ab7\
            d54bfed3c964073a0ee172f3daa62325af021a68f707511a000000409d61b19d\
            effd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60d75a9801\
            82b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0000000d\
            61746f6d6f73206f6666696365010000708002ff000000247265737472696374\
            2d64657374696e6174696f6e2d763030406f70656e7373682e636f6d00000062\
            0000005e0000000c000000000000000000000000000000460000000000000002\
            677700000000000000330000000b7373682d6564323535313900000020070707\
            0707070707070707070707070707070707070707070707070707070707000000\
            0000";
        let seed: [u8; 32] = atomos_hexadecimal::decode(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .expect("32 bytes as hexadecimal");
        let key = atomos_cryptography::key::PrivateKey::ed25519_from_seed(&seed).expect("a key");
        let message = request(&key, "atomos office", &hops()).expect("written");
        assert_eq!(atomos_hexadecimal::encode(message.expose_secret()), GOLDEN);
    }

    /// The hops of a project of one machine, `gw`.
    fn hops() -> Vec<Hop> {
        vec![Hop {
            host: "gw".to_owned(),
            keys: vec![atomos_cryptography::ssh::wire::ed25519_blob(&[7; 32])],
            authorities: Vec::new(),
        }]
    }

    /// What a stand-in agent that refuses each message `refuses` says is
    /// lacking, and the kinds of the messages it was asked, each with
    /// whether it asked for a destination.
    fn asked_of(refuses: impl Fn(&[u8]) -> bool) -> (Lacking, Vec<(u8, bool)>) {
        let mut asked = Vec::new();
        let lacks = lacking(
            &mut |message: &[u8]| {
                let destined = message
                    .windows(DESTINATION.len())
                    .any(|window| window == DESTINATION.as_bytes());
                asked.push((message[4], destined));
                Ok(if refuses(message) {
                    Reply::Failure
                } else {
                    Reply::Success
                })
            },
            &hops(),
        )
        .expect("asked");
        (lacks, asked)
    }

    /// Verifies: REQ-IDENTITY-142. Technique: fault injection. Oracle:
    /// specification (decision 0452 item 6) -- what an agent lacks is
    /// found by keys of no use, each taken away again where it was taken:
    /// the destination, the lifetime, or everything, as the agent refuses
    /// them; a key with every constraint taken alone is no lack.
    #[test]
    fn an_agent_is_asked_what_it_lacks_with_keys_it_is_given_back() {
        let (lacks, asked) = asked_of(|message| {
            message
                .windows(DESTINATION.len())
                .any(|window| window == DESTINATION.as_bytes())
        });
        assert_eq!(lacks, Lacking::These(vec![DESTINATION]));
        assert_eq!(
            asked,
            [
                (25, false),
                (18, false),
                (25, false),
                (18, false),
                (25, false),
                (18, false),
                (25, true)
            ]
        );
        // The lifetime alone, a second, the end of its message.
        let alone = [1, 0, 0, 0, u8::try_from(PROBED).expect("a byte")];
        let (lacks, asked) = asked_of(|message| message.ends_with(&alone));
        assert_eq!(
            lacks,
            Lacking::These(vec![Constraint::Lifetime(PROBED).name()])
        );
        assert_eq!(asked, [(25, false), (18, false), (25, false)]);
        let (lacks, asked) = asked_of(|_| true);
        assert_eq!(lacks, Lacking::Everything);
        assert_eq!(asked, [(25, false)]);
        let (lacks, _) = asked_of(|_| false);
        assert_eq!(lacks, Lacking::Nothing);
    }
}
