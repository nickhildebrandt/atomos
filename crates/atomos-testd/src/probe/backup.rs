// SPDX-License-Identifier: Apache-2.0

//! The SFTP target the machine backs up to (V6), which the prober stands for on
//! the side of its way out.

use std::net::Ipv4Addr;
use std::path::Path;

use super::world::{on_the_loopback, the_world_s_zone};
use super::{Prober, RUN, run};
use crate::answer::start;

/// The target's terms, as `atomos test` hands them (V6): `target`, the host,
/// the port, the account and the directory, and `allow`, the key it lets the
/// machine in by. None where it was handed none, or terms that are not.
fn target_terms(text: &str) -> Option<(String, u16, String, String, String)> {
    let mut target = None;
    let mut allowed = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[..] {
            ["target", host, port, user, directory] => {
                target = Some((
                    host.to_owned(),
                    port.parse().ok()?,
                    user.to_owned(),
                    directory.to_owned(),
                ));
            }
            ["allow", key] => allowed = Some(key.to_owned()),
            _ => {}
        }
    }
    let (host, port, user, directory) = target?;
    Some((host, port, user, directory, allowed?))
}

impl Prober {
    /// The SFTP target the machine backs up to (V6), on the side of its way
    /// out, at the address the world's zone gives its name or the one it is
    /// written as: Debian's sshd, which lets in the account the address names
    /// by the machine's key alone, and serves it SFTP and nothing else, into
    /// the directory the address names.
    pub(super) fn backed_up(&mut self, handed: &str, host_key: &str) -> Result<(), String> {
        let Some((host, port, user, directory, allowed)) = target_terms(handed) else {
            return Ok(());
        };
        let Some((namespace, _)) = self.way_out() else {
            return Err(
                "the machine backs up to a target on the internet, and the prober is not its way \
                 to it"
                    .to_owned(),
            );
        };
        let address: Ipv4Addr = match host.parse() {
            Ok(address) => address,
            Err(_) => the_world_s_zone()?
                .address_of(&host)
                .ok_or_else(|| format!("the world has no address for {host}"))?,
        };
        on_the_loopback(&namespace, address)?;
        // The account, if it is not there yet, and the directory it writes.
        let _ = run(&[
            "useradd",
            "--system",
            "--no-create-home",
            "--home-dir",
            &directory,
            "--shell",
            "/usr/sbin/nologin",
            &user,
        ]);
        // No password, and not locked: sshd without PAM refuses an account
        // whose password is locked, `!`, a key or not.
        run(&["usermod", "--password", "*", &user])?;
        run(&["mkdir", "-p", &directory])?;
        run(&["chown", &format!("{user}:"), &directory])?;
        let held = Path::new(RUN).join("backup");
        std::fs::create_dir_all(&held).map_err(|error| atomos_journal::said(&error))?;
        std::fs::create_dir_all("/run/sshd").map_err(|error| atomos_journal::said(&error))?;
        let written = |name: &str, contents: &str, mode: &str| {
            let path = held.join(name);
            std::fs::write(&path, contents)
                .map_err(|error| format!("{}: {}", path.display(), atomos_journal::said(&error)))?;
            run(&["chmod", mode, &path.to_string_lossy()]).map(|_| path)
        };
        let key = written("host_key", host_key, "0600")?;
        let authorised = written("authorized_keys", &format!("{allowed}\n"), "0644")?;
        let config = written(
            "sshd_config",
            &format!(
                "Port {port}\nListenAddress {address}\nHostKey {}\nAuthorizedKeysFile {}\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 PermitRootLogin no\nUsePAM no\nStrictModes no\nPidFile {}\n\
                 Subsystem sftp internal-sftp\nForceCommand internal-sftp\n",
                key.display(),
                authorised.display(),
                held.join("sshd.pid").display()
            ),
            "0644",
        )?;
        let config = config.to_string_lossy().into_owned();
        self.running.push(start(&[
            "ip",
            "netns",
            "exec",
            &namespace,
            "/usr/sbin/sshd",
            "-D",
            "-e",
            "-f",
            &config,
        ])?);
        Ok(())
    }
}
