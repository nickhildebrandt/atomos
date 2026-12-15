// SPDX-License-Identifier: Apache-2.0

//! The SFTP target a virtual machine backs its pool up to, stood up for the
//! test, and the backup found on it and restored (V6) -- read back on the
//! host by restic itself, as the machine took it from its snapshots
//! (M19.6).

use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{Card, Disk, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{it_handed_over, tail};
use super::building::{built_answering, enrolled_firmware, signing_keys, started_from};
use super::kept::vault_secret;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::{edited, in_its_project};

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
        // sshd on a port proven its own before the keeper is pointed at it
        // (`atomos_testkit::listening`): one found free can be another's by
        // the time sshd binds it.
        let (sshd, port) = listening::started(
            Transport::Tcp,
            |port| {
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
                Command::new("/usr/sbin/sshd")
                    .args(["-D", "-e", "-f"])
                    .arg(&config)
                    .stderr(std::fs::File::create(at.join("sshd.log")).expect("a log"))
                    .spawn()
                    .expect("sshd starts")
            },
            std::process::Child::id,
        )
        .expect("sshd listens on a port of its own");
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
        &[PASSPHRASE, REPOSITORY_KEY],
    );
}

/// What the keeper's backup said, and what its target holds: the newest
/// backup restored beside the pool and verified, the repository's count said,
/// and on the host the machine's repository restic's, a snapshot in it.
pub(crate) fn the_backup_is_on_its_target_and_restores(said: &str, target: &SftpTarget) {
    assert!(
        said.contains("the dataset srv of data restores from the newest backup"),
        "the restore did not say it verified the dataset:\n{}",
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

/// The repository's own key, as [`the_keeper_s_vault`] types it.
const REPOSITORY_KEY: &str = "the repository's own key";

/// The keeper, its file changed by `changed` and its target served on the
/// host, built and booted -- to be asked again where `asked` -- until its
/// daemon has answered every claim: the machine, what it said, and the
/// target.
pub(crate) fn keeper_booted(
    at: &Path,
    changed: impl Fn(&str) -> String,
    asked: bool,
) -> (Machine, String, SftpTarget) {
    let target = SftpTarget::serving(at);
    in_its_project(at, BACKED_UP_CONFIGURATION);
    let project = at.join(atomos_config::project::FILE);
    let account = std::env::var("USER").expect("the account the test runs as");
    let written = std::fs::read_to_string(&project).expect("the project");
    let written = edited(&written, "sftp://atomos@", &format!("sftp://{account}@"));
    let written = edited(&written, ":2222/", &format!(":{}/", target.port));
    // Where this checkout's test keeps them: its directory is named for the
    // checkout too.
    let written = edited(
        &written,
        "/var/tmp/atomos-qemu-built-backup/repositories",
        &target.directory.display().to_string(),
    );
    std::fs::write(
        &project,
        edited(
            &written,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIReplacedByTheTestBeforeItBuilds",
            &target.host_key,
        ),
    )
    .expect("the project, its target written in");
    let configuration = at.join("keeper.atomos.yaml");
    std::fs::write(
        &configuration,
        changed(
            &std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join(BACKED_UP_CONFIGURATION),
            )
            .expect("the machine's file"),
        ),
    )
    .expect("the machine's file");
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    the_keeper_s_vault(at, &target);
    let disk = built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "passphrase_keeper");
    let file = at.join("keeper.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");
    let started = started_from(at);
    let disk = Disk::of(&started);
    let machine = Machine::boot_disk_credited(
        &enrolled_firmware(&at.join("keys"), at),
        if asked { disk.asked(at) } else { disk },
        at,
        2048,
        &[BACKED_UP_CARD],
        &[("atomos.vault", own.as_str())],
    );
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);
    (machine, said, target)
}

/// The keeper's file with a second dataset, `ledger` at `/var/lib/ledger`,
/// and the operator's test that writes a ledger to both while the pool is
/// backed up (M19.6): a line a number, counted up, written to the one and
/// then to the other, until the backup has run.
pub(crate) fn written_while_backed_up(file: &str) -> String {
    edited(
        file,
        "        path: /srv\n",
        "        path: /srv\n      - name: ledger\n        path: /var/lib/ledger\n",
    ) + "\ntests:\n  - name: backed-up-while-written\n    timeout: 10min\n    command:\n      \
         - /bin/sh\n      - -c\n      - >-\n        ( n=0; while [ ! -e /run/ledger-stop ];\n        \
         do n=$((n + 1)); echo $n >> /srv/ledger; echo $n >> /var/lib/ledger/ledger;\n        \
         done ) & sleep 2; systemctl start atomos-backup-data.service; ran=$?;\n        \
         touch /run/ledger-stop; wait; exit $ran\n"
}

/// The keeper's file with the operator's tests that keep a file of known
/// content and its hash, back the pool up, and then restore the newest
/// backup beside the pool and check it (M19.6).
pub(crate) fn kept_and_checked(file: &str) -> String {
    file.to_owned()
        + "\ntests:\n  - name: a-file-kept\n    timeout: 10min\n    command:\n      - /bin/sh\n      \
            - -c\n      - >-\n        head -c 1048576 /dev/urandom > /srv/kept &&\n        \
            sha256sum /srv/kept > /srv/kept.sha256 &&\n        \
            systemctl start atomos-backup-data.service\n  - name: restored-and-checked\n    \
            timeout: 10min\n    command: [/usr/bin/systemctl, start, \
            atomos-restore-check-data.service]\n"
}

/// The keeper's repository on the host, read by restic: the newest backup,
/// restored into a directory of the test's, and what restic says of it.
pub(crate) fn restored_on_the_host(at: &Path, target: &SftpTarget) -> (PathBuf, String) {
    let key = at.join("repository-key");
    std::fs::write(&key, REPOSITORY_KEY).expect("the repository's key");
    let restic = |arguments: &[&str]| {
        let out = Command::new("restic")
            .arg("--repo")
            .arg(target.directory.join("keeper"))
            .arg("--password-file")
            .arg(&key)
            .arg("--no-cache")
            .args(arguments)
            .output()
            .expect("restic runs");
        assert!(out.status.success(), "restic {arguments:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let into = at.join("restored");
    restic(&["restore", "latest", "--target", &into.display().to_string()]);
    (into, restic(&["snapshots", "--json", "latest"]))
}

/// That the newest backup on the target was read from the pool's snapshots'
/// place alone, and holds both ledgers as they stood at one moment: each
/// counted from one without a gap, and the one written first at most a
/// line ahead of the other -- which a snapshot of each taken at a moment of
/// its own would not hold, the writer being faster than two snapshots.
pub(crate) fn held_as_one_moment(said: &str, target: &SftpTarget, at: &Path) {
    assert!(
        said.contains("TESTD ok tests:backed-up-while-written "),
        "the ledger was not written while the pool was backed up:\n{}",
        tail(said)
    );
    let (restored, snapshots) = restored_on_the_host(at, target);
    assert!(
        snapshots.contains("\"paths\":[\"/run/atomos-backup/data\"]"),
        "the newest backup read more than the snapshots' place: {snapshots}"
    );
    let place = restored.join("run/atomos-backup/data");
    let counted = |file: &Path| -> u64 {
        let text = std::fs::read_to_string(file).expect("a ledger restored");
        let mut last = 0;
        for line in text.lines() {
            let n: u64 = line.parse().expect("a number a line");
            assert_eq!(n, last + 1, "{} has a gap after {last}", file.display());
            last = n;
        }
        last
    };
    let first = counted(&place.join("srv/ledger"));
    let second = counted(&place.join("ledger/ledger"));
    assert!(first > 0, "nothing was written before the snapshot");
    assert!(
        first == second || first == second + 1,
        "the two datasets are of two moments: {first} lines and {second}"
    );
}

/// That the file the operator's test kept was restored on the host as it
/// was kept -- its hash the one taken beside it -- and the check of the
/// restore on the machine held.
pub(crate) fn kept_as_it_was(said: &str, target: &SftpTarget, at: &Path) {
    for test in [
        "tests:a-file-kept",
        "tests:restored-and-checked",
        "backup:restorable/data",
    ] {
        assert!(
            said.contains(&format!("TESTD ok {test} ")),
            "{test} did not hold:\n{}",
            tail(said)
        );
    }
    let (restored, _) = restored_on_the_host(at, target);
    let srv = restored.join("run/atomos-backup/data/srv");
    let hashed = Command::new("sha256sum")
        .arg("kept")
        .current_dir(&srv)
        .output()
        .expect("sha256sum runs");
    assert_eq!(
        String::from_utf8_lossy(&hashed.stdout)
            .split_whitespace()
            .next(),
        std::fs::read_to_string(srv.join("kept.sha256"))
            .expect("the hash kept beside it")
            .split_whitespace()
            .next(),
        "the file came back other than it was kept"
    );
}

/// The newest backup restored beside the pool and checked on the machine,
/// and the file restored on the host as it was kept; then every pack of the
/// repository damaged on the target, and the machine's check, asked again,
/// fails.
pub(crate) fn restored_then_damaged(
    machine: &mut Machine,
    said: &str,
    target: &SftpTarget,
    at: &Path,
) {
    kept_as_it_was(said, target, at);
    damaged(target);
    let again = plain(&machine.ask_again(Timeout::Scenario.duration()));
    assert!(
        again.contains("TESTD failed backup:restorable/data "),
        "a damaged backup passed its check:\n{}",
        tail(&again)
    );
}

/// Every pack of the keeper's repository on the target with a byte turned
/// round in its middle: a backup damaged where it is kept.
pub(crate) fn damaged(target: &SftpTarget) {
    let data = target.directory.join("keeper/data");
    let mut turned = 0;
    for group in std::fs::read_dir(&data).expect("the repository's packs") {
        for pack in std::fs::read_dir(group.expect("a group").path()).expect("its packs") {
            let pack = pack.expect("a pack").path();
            // restic keeps what it wrote read-only.
            std::fs::set_permissions(&pack, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .expect("a pack made writable");
            let mut bytes = std::fs::read(&pack).expect("a pack read");
            let middle = bytes.len() / 2;
            bytes[middle] ^= 0xff;
            std::fs::write(&pack, bytes).expect("a pack written");
            turned += 1;
        }
    }
    assert!(turned > 0, "no pack in {}", data.display());
}
