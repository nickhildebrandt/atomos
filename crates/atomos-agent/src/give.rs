// SPDX-License-Identifier: Apache-2.0

//! What the agent gives the units systemd starts (Q-128): an entry of the
//! vault, as a credential.
//!
//! A unit says `LoadCredential=<credential>:/run/atomos-agent/give`, and when
//! it starts, systemd connects here and reads the credential into that unit's
//! own credential directory -- in memory, never on a disk, and the unit's
//! alone. Which unit is asking, systemd says in the name it gives its end of
//! the connection: `<random>/unit/<unit>/<credential>`. That is believed only
//! because the kernel says who is on the other end, and it is systemd itself,
//! the machine's first process, as root: anybody else could give their end
//! any name. The table says which entry each unit's credential is; anything
//! else is given nothing.

use std::io::Write as _;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_vault::Vault;
use secrecy::ExposeSecret as _;

use crate::credentials::Table;
use crate::kept::Kept;

/// Where systemd asks.
pub const SOCKET: &str = "/run/atomos-agent/give";

/// How long a credential may take to be read before the connection is let
/// go: systemd reads at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// What is given, and to whom.
#[derive(Debug)]
pub struct Giver {
    /// Which unit's credential is which entry.
    pub table: Table,
    /// The vault the image carries.
    pub vault: Arc<Vault>,
    /// The machine's runtime vault.
    pub kept: Arc<Mutex<Kept>>,
    /// Who asks for a unit: [`Asker::SYSTEMD`] -- or, where a test is the
    /// one asking, the test.
    pub asker: Asker,
}

/// The process that asks for a unit's credential, and the user it runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asker {
    /// Its process id.
    pub process: u32,
    /// Its user's id.
    pub user: u32,
}

impl Asker {
    /// systemd: the machine's first process, as root.
    pub const SYSTEMD: Self = Self {
        process: 1,
        user: 0,
    };
}

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn: the credential, or nothing.
pub fn serve(listener: &UnixListener, giver: &Giver) {
    for stream in listener.incoming() {
        match stream.and_then(|stream| {
            stream.set_write_timeout(Some(PATIENCE))?;
            Ok(stream)
        }) {
            Ok(mut stream) => match give(&mut stream, giver) {
                Ok(said) => eprintln!("atomos-agent: {said}"),
                // Closed with nothing written: the unit's credential is
                // empty, never somebody else's.
                Err(why) => eprintln!("atomos-agent: a credential was not given: {why}"),
            },
            Err(error) => eprintln!("atomos-agent: a connection for a credential: {error}"),
        }
    }
}

/// The unit and the credential it asks for, in the name systemd gives its end
/// of the connection: `<random>/unit/<unit>/<credential>`.
#[must_use]
pub fn asked(name: &[u8]) -> Option<(&str, &str)> {
    let name = std::str::from_utf8(name).ok()?;
    let (_, rest) = name.split_once("/unit/")?;
    let (unit, credential) = rest.split_once('/')?;
    (!unit.is_empty() && !credential.is_empty() && !credential.contains('/'))
        .then_some((unit, credential))
}

/// Gives the unit on the other end of `stream` its credential, and says so.
fn give(stream: &mut UnixStream, giver: &Giver) -> Result<String, String> {
    let peer = rustix::net::sockopt::socket_peercred(&*stream)
        .map_err(|error| format!("who asked could not be told: {error}"))?;
    let pid = u32::try_from(peer.pid.as_raw_nonzero().get()).unwrap_or(0);
    if (Asker {
        process: pid,
        user: peer.uid.as_raw(),
    }) != giver.asker
    {
        return Err(format!(
            "process {pid} asked, which is not systemd -- only systemd says which unit asks"
        ));
    }
    let address = stream
        .peer_addr()
        .map_err(|error| format!("where systemd asked from could not be told: {error}"))?;
    let (unit, credential) = address
        .as_abstract_name()
        .and_then(asked)
        .ok_or("systemd's end of the connection names no unit and credential")?;
    let entry = giver.table.given(unit, credential).ok_or_else(|| {
        format!("{unit} asked for its credential {credential}, which no entry is for")
    })?;
    let secret = {
        let kept = giver.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.holds(entry) {
            kept.get(entry)
        } else {
            giver.vault.get(entry)
        }
    }
    .map_err(|error| format!("{unit}'s credential {credential}: {error}"))?;
    stream
        .write_all(secret.expose_secret())
        .map_err(|error| format!("{unit}'s credential {credential} was not taken: {error}"))?;
    Ok(format!("{unit} was given its credential {credential}"))
}

#[cfg(test)]
mod tests {
    use super::asked;

    #[test]
    fn the_unit_and_credential_are_read_from_systemd_s_name() {
        assert_eq!(
            asked(b"a3f1c2d4e5f60718/unit/ssh.service/ssh_host_ed25519_key"),
            Some(("ssh.service", "ssh_host_ed25519_key"))
        );
        for name in [
            &b"a3f1/unit/ssh.service"[..],
            b"a3f1/unit//key",
            b"a3f1/unit/ssh.service/",
            b"a3f1/unit/ssh.service/a/b",
            b"a3f1/service/ssh.service/key",
            b"\xff/unit/ssh.service/key",
        ] {
            assert_eq!(asked(name), None, "{name:?}");
        }
    }
}
