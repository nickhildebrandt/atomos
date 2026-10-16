// SPDX-License-Identifier: Apache-2.0

//! What the agent keeps for the machine (Q-016, Q-128): an entry a unit
//! hands it, in the machine's runtime vault -- the first of them the SSH host
//! key Debian's `sshd-keygen` makes on the first boot.
//!
//! A unit connects, writes the entry's name, a line break and the secret,
//! and closes its side; the agent answers `kept`, or `refused:` and why. Which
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

/// Where a unit hands the agent something to keep.
pub const SOCKET: &str = "/run/atomos-agent/keep";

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
    /// The unit a process is in, by its process id.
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
                eprintln!("atomos-agent: {said}");
                "kept\n".to_owned()
            }
            Err(why) => {
                eprintln!("atomos-agent: something was not kept: {why}");
                format!("refused: {why}\n")
            }
        };
        // A unit that left before the answer is told nothing.
        let _ = stream.write_all(answer.as_bytes());
    }
}

/// The unit process `pid` is in, as the kernel's control group for it says:
/// the last part of its path, where that is a unit's name.
#[must_use]
pub fn unit_of(pid: u32) -> Option<String> {
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    unit_in(&groups)
}

/// The unit a control group file names, as [`unit_of`] reads it.
fn unit_in(groups: &str) -> Option<String> {
    let path = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
    let unit = path.rsplit('/').next()?;
    [".service", ".scope"]
        .iter()
        .any(|kind| unit.len() > kind.len() && unit.ends_with(kind))
        .then(|| unit.to_owned())
}

/// Keeps what the unit on the other end of `stream` hands over, and says so.
fn keep(stream: &mut UnixStream, keeper: &Keeper) -> Result<String, String> {
    let peer = rustix::net::sockopt::socket_peercred(&*stream)
        .map_err(|error| format!("who asked could not be told: {error}"))?;
    let pid = u32::try_from(peer.pid.as_raw_nonzero().get()).unwrap_or(0);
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
        .map_err(|failure| failure.to_string())?;
    Ok(format!("{entry} was kept for {unit}"))
}

/// Hands the agent at `socket` `secret` to keep as `entry`: what it answered,
/// kept or why not.
///
/// # Errors
///
/// Where the agent could not be reached or did not answer.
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
            .unwrap_or("the agent said nothing")
            .to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::unit_in;

    #[test]
    fn the_unit_is_the_control_group_systemd_started_it_in() {
        assert_eq!(
            unit_in("0::/system.slice/atomos-host-key.service\n").as_deref(),
            Some("atomos-host-key.service")
        );
        assert_eq!(
            unit_in("0::/user.slice/user-1000.slice/session-2.scope\n").as_deref(),
            Some("session-2.scope")
        );
        for groups in [
            "0::/\n",
            "0::/system.slice\n",
            "1:name=x:/a.service\n",
            "0::/.service\n",
        ] {
            assert_eq!(unit_in(groups), None, "{groups:?}");
        }
    }
}
