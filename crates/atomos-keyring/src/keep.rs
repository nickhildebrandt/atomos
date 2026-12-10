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

use atomos_vault::Vault;
use secrecy::SecretBox;

use crate::credentials::Table;
use crate::kept::Kept;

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
/// in turn.
pub fn serve(listener: &UnixListener, keeper: &Keeper) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream.and_then(|stream| {
            stream.set_read_timeout(Some(PATIENCE))?;
            stream.set_write_timeout(Some(PATIENCE))?;
            Ok(stream)
        }) else {
            continue;
        };
        let answer = match keep(&mut stream, keeper) {
            Ok(said) => {
                eprintln!("<6>atomos-keyring: {said}");
                "kept\n".to_owned()
            }
            Err(why) => {
                eprintln!("<4>atomos-keyring: something was not kept: {why}");
                format!("refused: {why}\n")
            }
        };
        // A unit that left before the answer is told nothing.
        let _ = stream.write_all(answer.as_bytes());
    }
}

/// Keeps what the unit on the other end of `stream` hands over, and says so.
fn keep(stream: &mut UnixStream, keeper: &Keeper) -> Result<String, String> {
    let pid = crate::peer::of(stream)?.process;
    let unit = (keeper.unit_of)(pid)
        .ok_or_else(|| format!("process {pid} asked, and is in no unit the kernel names"))?;
    // Wiped when it goes: the secret passes through it.
    let mut request = zeroize::Zeroizing::new(Vec::new());
    (&mut *stream)
        .take(u64::try_from(MOST + 128).unwrap_or(u64::MAX))
        .read_to_end(&mut request)
        .map_err(|error| format!("{unit} handed nothing over: {error}"))?;
    let at = request
        .iter()
        .position(|&byte| byte == b'\n')
        .ok_or_else(|| format!("{unit} handed over no name"))?;
    let entry = std::str::from_utf8(&request[..at])
        .map_err(|_| format!("{unit} handed over a name that is no text"))?
        .to_owned();
    let secret = &request[at + 1..];
    if secret.len() > MOST {
        return Err(format!(
            "{unit} handed over more than {MOST} bytes for {entry}"
        ));
    }
    if !keeper.table.keeps(&unit, &entry) {
        return Err(format!("{unit} may not keep {entry}"));
    }
    if keeper.vault.holds(&entry) {
        return Err(format!(
            "{entry} is in the vault this image was built with, and a name is in one half or \
             the other (Q-128)"
        ));
    }
    let mut kept = keeper.kept.lock().unwrap_or_else(PoisonError::into_inner);
    if kept.holds(&entry) {
        return Err(format!(
            "{entry} is kept already, and what is kept is never replaced"
        ));
    }
    kept.keep(&entry, &SecretBox::new(Box::new(secret.to_vec())))
        .map_err(|failure| crate::said(&failure))?;
    Ok(format!("{entry} was kept for {unit}"))
}

/// Hands the keyring at `socket` `secret` to keep as `entry`: what it answered,
/// kept or why not.
///
/// # Errors
///
/// Where the keyring could not be reached or did not answer.
pub fn hand_over(socket: &Path, entry: &str, secret: &[u8]) -> std::io::Result<Result<(), String>> {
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
        answer => Err(answer
            .strip_prefix("refused: ")
            .unwrap_or("the keyring said nothing")
            .to_owned()),
    })
}
