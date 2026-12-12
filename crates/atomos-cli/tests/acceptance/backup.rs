// SPDX-License-Identifier: Apache-2.0

//! The SFTP target a virtual machine backs its pool up to, stood up for the
//! test, and the backup found on it and restored (V6).

use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_testkit::qemu::Card;

use super::booted::tail;
use super::vaulted::{PASSPHRASE, atomos_typed};

/// The machine that backs its pool up (V6).
pub(crate) const BACKED_UP_CONFIGURATION: &str = "data/machines/backup/keeper.atomos.yaml";

/// Its card, on QEMU's own network, through which it reaches the host.
pub(crate) const BACKED_UP_CARD: Card<'static> = Card {
    mac: "52:54:00:00:06:01",
    netdev: "user,ipv6=off",
    slot: Some(0x10),
};

/// An SFTP server on the host, run by the test as the account it runs as,
/// on a port of the loopback nobody else holds: the backup's target. Stopped
/// when it is dropped.
pub(crate) struct SftpTarget {
    pub(crate) sshd: std::process::Child,
    pub(crate) port: u16,
    /// Its host key, as a `.pub` file has it.
    pub(crate) host_key: String,
    /// The private key it lets the machine in by.
    pub(crate) client: PathBuf,
    /// The directory the repositories are in.
    pub(crate) directory: PathBuf,
}

impl SftpTarget {
    pub(crate) fn serving(at: &Path) -> Self {
        let keys = |name: &str| {
            let key = at.join(name);
            let made = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
                .arg(&key)
                .status()
                .expect("ssh-keygen runs");
            assert!(made.success(), "ssh-keygen made no {name}");
            key
        };
        let (host, client) = (keys("target-host"), keys("target-client"));
        let directory = at.join("repositories");
        std::fs::create_dir_all(&directory).expect("a directory for the repositories");
        let authorised = at.join("authorized_keys");
        std::fs::copy(client.with_extension("pub"), &authorised).expect("the client's key");
        // A port nobody holds, as the kernel gives one: held for a moment,
        // then given up for sshd to take.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        let config = at.join("sshd_config");
        std::fs::write(
            &config,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile {}\n\
                 StrictModes no\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
                host.display(),
                authorised.display(),
                at.join("sshd.pid").display()
            ),
        )
        .expect("sshd's configuration");
        let sshd = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stderr(std::fs::File::create(at.join("sshd.log")).expect("a log"))
            .spawn()
            .expect("sshd starts");
        let host_key = std::fs::read_to_string(host.with_extension("pub"))
            .expect("the host key")
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            sshd,
            port,
            host_key,
            client,
            directory,
        }
    }
}

impl Drop for SftpTarget {
    fn drop(&mut self) {
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
    }
}

/// The keeper's vault, made from the project's: the key the target lets it
/// in by, read from its file whole, and the repository's key, typed.
pub(crate) fn the_keeper_s_vault(at: &Path, target: &SftpTarget) {
    let folder = at.as_os_str();
    atomos_typed(
        &["admin".as_ref(), "init".as_ref(), folder, "tester".as_ref()],
        &[PASSPHRASE, PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            "--file".as_ref(),
            target.client.as_os_str(),
            folder,
            "backup-ssh".as_ref(),
        ],
        &[PASSPHRASE],
    );
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            folder,
            "backup-repository".as_ref(),
        ],
        &[PASSPHRASE, "the repository's own key"],
    );
}

/// What the keeper's backup said, and what its target holds: the newest
/// backup restored beside the pool and verified, the repository's count said,
/// and on the host the machine's repository restic's, a snapshot in it.
pub(crate) fn the_backup_is_on_its_target_and_restores(said: &str, target: &SftpTarget) {
    assert!(
        said.contains("the subvolume srv of data restores from the newest backup"),
        "the restore did not say it verified the subvolume:\n{}",
        tail(said)
    );
    assert!(
        said.contains("the repository holds") && said.contains("the pool data is backed up"),
        "the backup did not say what the repository holds:\n{}",
        tail(said)
    );
    // And the repository is on the target, restic's: its config, and at
    // least one snapshot of the machine.
    let repository = target.directory.join("keeper");
    assert!(
        repository.join("config").is_file(),
        "no repository at {}",
        repository.display()
    );
    assert!(
        std::fs::read_dir(repository.join("snapshots")).is_ok_and(|entries| entries.count() > 0),
        "no snapshot in {}",
        repository.display()
    );
}
