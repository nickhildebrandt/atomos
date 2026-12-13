// SPDX-License-Identifier: Apache-2.0

//! What the keyring keeps for the machine (Q-016, Q-128): an entry a unit
//! hands it, in the machine's runtime vault -- the first of them the SSH host
//! key Debian's `sshd-keygen` makes on the first boot.
//!
//! A unit connects, writes the entry's name, a line break and the secret,
//! and closes its side; the keyring answers `kept`, or `refused:` and why. Which
//! unit it is, the kernel says: the process on the other end, and the control
//! group systemd started it in -- never what the unit says it is. The table
//! says which unit may keep which entry. An entry is kept once: a machine's
//! key is made once, and nothing replaces it.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_vault::Vault;
use secrecy::SecretBox;

use crate::credentials::Table;
use crate::runtime::Kept;
use crate::say;

/// Where a unit hands the keyring something to keep.
pub const SOCKET: &str = "/run/atomos-keyring/keep";

/// The most an entry kept may be: far past a key.
pub const MOST: usize = 64 << 10;

/// How long a unit may take to hand an entry over.
const PATIENCE: Duration = Duration::from_secs(10);

/// What is kept, and for whom.
#[derive(Debug)]
pub struct Keeper {
    /// Which unit may keep which entry.
    pub table: Table,
    /// The vault the image carries: a name it holds is not kept as well.
    pub vault: Arc<Vault>,
    /// The machine's runtime vault.
    pub kept: Arc<Mutex<Kept>>,
    /// The unit a process is in, by its process id: [`crate::peer::unit_of`]
    /// -- or, where a test is the one asking, the unit it stands for.
    pub unit_of: fn(u32) -> Option<String>,
}

/// Answers whoever connects to `listener` for as long as it is there, each
/// in turn. A connection that could not be accepted, or not given its time
/// limits, is waited out and said as [`atomos_journal::accepting`] has it.
pub fn serve(listener: &UnixListener, keeper: &Keeper) {
    serve_from(
        listener.incoming().map(|stream| {
            stream.and_then(|stream| {
                stream.set_read_timeout(Some(PATIENCE))?;
                stream.set_write_timeout(Some(PATIENCE))?;
                Ok(stream)
            })
        }),
        |mut stream| answer(&mut stream, keeper),
        std::thread::sleep,
    );
}

/// [`serve`]: each of `connections` answered by `answer`, and one that could
/// not be accepted waited out by `pause` and said.
fn serve_from<S>(
    connections: impl IntoIterator<Item = std::io::Result<S>>,
    answer: impl FnMut(S),
    pause: impl FnMut(Duration),
) {
    atomos_journal::accepting::serve(connections, SOCKET, answer, pause, |priority, line| {
        crate::say(priority, line);
    });
}

/// What `stream` is answered: kept, or refused and why.
fn answer(stream: &mut UnixStream, keeper: &Keeper) {
    let answer = match keep(stream, keeper) {
        Ok(said) => {
            say!(Priority::Info, "{said}");
            "kept\n".to_owned()
        }
        Err(error) => {
            say!(Priority::Warning, "something was not kept: {error}");
            format!("refused: {error}\n")
        }
    };
    // A unit that left before the answer is told nothing.
    let _ = stream.write_all(answer.as_bytes());
}

/// Why what a unit handed over was not kept.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// Who asked could not be told.
    #[error(transparent)]
    Untold(#[from] crate::peer::Untold),
    /// A process in no unit.
    #[error("process {pid} asked, and is in no unit the kernel names")]
    Unitless {
        /// The process.
        pid: u32,
    },
    /// Nothing could be read.
    #[error("{unit} handed nothing over: {why}")]
    Nothing {
        /// The unit.
        unit: String,
        /// What the system said.
        why: std::io::Error,
    },
    /// No line break after a name.
    #[error("{unit} handed over no name")]
    Unnamed {
        /// The unit.
        unit: String,
    },
    /// A name that is no text.
    #[error("{unit} handed over a name that is no text")]
    NotText {
        /// The unit.
        unit: String,
    },
    /// More than an entry kept may be.
    #[error("{unit} handed over more than {MOST} bytes for {entry}")]
    TooMuch {
        /// The unit.
        unit: String,
        /// The entry.
        entry: String,
    },
    /// An entry the table does not let the unit keep.
    #[error("{unit} may not keep {entry}")]
    Forbidden {
        /// The unit.
        unit: String,
        /// The entry.
        entry: String,
    },
    /// An entry in the vault the image carries.
    #[error(
        "{entry} is in the vault this image was built with, and a name is in one half or the \
         other (Q-128)"
    )]
    InTheVault {
        /// The entry.
        entry: String,
    },
    /// An entry kept already.
    #[error("{entry} is kept already, and what is kept is never replaced")]
    KeptAlready {
        /// The entry.
        entry: String,
    },
    /// The runtime vault did not take it; said with every cause under it.
    #[error("{}", atomos_journal::said(why))]
    Unkept {
        /// What the runtime vault said.
        why: crate::runtime::Failure,
    },
}

/// What the keyring answered a unit that handed it something to keep: it was
/// refused, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why}")]
pub struct Refused {
    /// Why, as the keyring said it.
    pub why: String,
}

/// Keeps what the unit on the other end of `stream` hands over, and says so.
fn keep(stream: &mut UnixStream, keeper: &Keeper) -> Result<String, Error> {
    let pid = crate::peer::of(stream)?.process;
    let unit = (keeper.unit_of)(pid).ok_or(Error::Unitless { pid })?;
    // Wiped when it goes: the secret passes through it.
    let mut request = zeroize::Zeroizing::new(Vec::new());
    (&mut *stream)
        .take(u64::try_from(MOST + 128).unwrap_or(u64::MAX))
        .read_to_end(&mut request)
        .map_err(|why| Error::Nothing {
            unit: unit.clone(),
            why,
        })?;
    let Some(at) = request.iter().position(|&byte| byte == b'\n') else {
        return Err(Error::Unnamed { unit });
    };
    let Ok(entry) = std::str::from_utf8(&request[..at]) else {
        return Err(Error::NotText { unit });
    };
    let entry = entry.to_owned();
    let secret = &request[at + 1..];
    if secret.len() > MOST {
        return Err(Error::TooMuch { unit, entry });
    }
    if !keeper.table.keeps(&unit, &entry) {
        return Err(Error::Forbidden { unit, entry });
    }
    if keeper.vault.holds(&entry) {
        return Err(Error::InTheVault { entry });
    }
    let mut kept = keeper.kept.lock().unwrap_or_else(PoisonError::into_inner);
    if kept.holds(&entry) {
        return Err(Error::KeptAlready { entry });
    }
    kept.keep(&entry, &SecretBox::new(Box::new(secret.to_vec())))
        .map_err(|why| Error::Unkept { why })?;
    Ok(format!("{entry} was kept for {unit}"))
}

/// Hands the keyring at `socket` `secret` to keep as `entry`: what it answered,
/// kept or why not.
///
/// # Errors
///
/// Where the keyring could not be reached or did not answer; what it
/// answered is [`Refused`] where it did not keep it.
pub fn hand_over(
    socket: &Path,
    entry: &str,
    secret: &[u8],
) -> std::io::Result<Result<(), Refused>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.write_all(entry.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.write_all(secret)?;
    stream.shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    Ok(match answer.trim_end_matches('\n') {
        "kept" => Ok(()),
        answer => Err(Refused {
            why: answer
                .strip_prefix("refused: ")
                .unwrap_or("the keyring said nothing")
                .to_owned(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::serve_from;

    #[test]
    fn a_connection_not_accepted_is_waited_out_and_the_next_answered() {
        // Out of descriptors twice, then a connection, then once more: each
        // failure waited out, twice as long as the one before, a run begun
        // again after the connection between -- and the connection answered.
        let connections = vec![
            Err(std::io::Error::from_raw_os_error(24)),
            Err(std::io::Error::from_raw_os_error(24)),
            Ok("asked"),
            Err(std::io::Error::from_raw_os_error(24)),
        ];
        let (mut answered, mut paused) = (Vec::new(), Vec::new());
        serve_from(
            connections,
            |stream| answered.push(stream),
            |pause: std::time::Duration| paused.push(pause.as_millis()),
        );
        assert_eq!(answered, ["asked"]);
        assert_eq!(paused, [10, 20, 10]);
    }
}
