// SPDX-License-Identifier: Apache-2.0

//! What `sshd` itself reads the files of this build with (§7): a directory
//! of the test's own and a host key made in it -- a part of the ssh
//! module's tests (`ssh.rs`), apart by its seam.

/// The configuration this build writes, `configuration`, its include of
/// OpenSSH's own directory moved into `directory`: never the directory of
/// the machine the test runs on, whose files are not the image's.
pub(crate) fn included_from(configuration: &str, directory: &std::path::Path) -> String {
    configuration.replace(
        "Include /etc/ssh/sshd_config.d/*.conf",
        &format!("Include {}/sshd_config.d/*.conf", directory.display()),
    )
}

/// What `sshd` reads the files of this build with: a directory of the
/// test's own, and a host key made in it for the occasion, which `sshd`
/// wants to start from.
pub(crate) struct Reader {
    directory: tempfile::TempDir,
    key: std::path::PathBuf,
}

impl Reader {
    pub(crate) fn new() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-sshd-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let key = directory.path().join("host_key");
        let made = atomos_testkit::run::pinned("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .output()
            .expect("unshare runs");
        assert!(made.status.success(), "a host key for the occasion");
        Self { directory, key }
    }

    /// `sshd`, given `arguments`, reading `configuration`, its include
    /// moved into the test's directory.
    pub(crate) fn read(&self, configuration: &str, arguments: &[&str]) -> std::process::Output {
        let file = self.directory.path().join("sshd_config");
        std::fs::write(&file, included_from(configuration, self.directory.path()))
            .expect("written");
        atomos_testkit::run::pinned("/usr/sbin/sshd")
            .args(arguments)
            .arg("-f")
            .arg(&file)
            .arg("-h")
            .arg(&self.key)
            .output()
            .expect("unshare runs")
    }

    /// `sshd -T`'s reading for a connection by `user`, lowercase: what it
    /// would do for that account.
    pub(crate) fn read_for(&self, configuration: &str, user: &str) -> String {
        let effective = self.read(
            configuration,
            &[
                "-T",
                "-C",
                &format!("user={user},host=client,addr=192.168.10.20"),
            ],
        );
        assert!(effective.status.success(), "{effective:?}");
        String::from_utf8_lossy(&effective.stdout).to_lowercase()
    }
}
