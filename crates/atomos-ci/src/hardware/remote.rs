// SPDX-License-Identifier: Apache-2.0

//! The machine under test, as `cargo xtask hardware` reaches it: OpenSSH's
//! `ssh`, started by [`crate::process`] (§15.15), and what the
//! machine says of itself (decision 0263).
//!
//! Every connection is non-interactive (`BatchMode=yes`) and holds the
//! machine to the host key it is known by (`StrictHostKeyChecking=yes`,
//! from the known hosts named or the user's own): a machine that answers
//! with another key is not the machine, and is said so. A command for the
//! machine is one string its shell reads, each word quoted for it, so that
//! a word -- a reason, a path -- is one word there whatever it holds.

use std::path::PathBuf;
use std::time::Duration;

use crate::process::Program;

/// The file whose line is the machine's boot.
pub const BOOT: &str = "/proc/sys/kernel/random/boot_id";

/// The file whose words are the command line the machine's kernel was
/// started with, the image's verity root hash among them.
pub const COMMAND_LINE: &str = "/proc/cmdline";

/// How long a connection may take to be made.
pub const CONNECT: Duration = Duration::from_secs(10);

/// What `ssh` ends with when the connection, not the command, failed.
pub const UNREACHED: i32 = 255;

/// What OpenSSH says when the machine's host key is not the one known.
pub const HOST_KEY_REFUSED: &str = "Host key verification failed";

/// A machine, as SSH reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// `user@host`, or a host.
    pub destination: String,
    /// The known hosts the machine's key is held to, where not the user's.
    pub known_hosts: Option<PathBuf>,
}

impl Remote {
    /// The options every connection is made with, a connection given
    /// `connect` to be made.
    fn options(&self, connect: Duration) -> Vec<String> {
        let mut options = vec![
            "BatchMode=yes".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            format!("ConnectTimeout={}", connect.as_secs()),
            // A machine asleep for a cycle answers no keepalive: two minutes
            // of silence before the connection is given up.
            "ServerAliveInterval=15".to_owned(),
            "ServerAliveCountMax=8".to_owned(),
        ];
        if let Some(known_hosts) = &self.known_hosts {
            options.push(format!("UserKnownHostsFile={}", known_hosts.display()));
        }
        options
            .into_iter()
            .flat_map(|option| ["-o".to_owned(), option])
            .collect()
    }

    /// `words` run by the machine's shell, the connection given `connect`.
    #[must_use]
    pub fn ssh(&self, connect: Duration, words: &[&str]) -> Program {
        Program::new("ssh")
            .args(self.options(connect))
            .arg("--")
            .arg(&self.destination)
            .arg(command(words))
    }

    /// The host part of the destination: what follows its last `@`.
    #[must_use]
    pub fn host(&self) -> &str {
        self.destination
            .rsplit_once('@')
            .map_or(self.destination.as_str(), |(_, host)| host)
    }
}

/// `word` as a POSIX shell reads it back as one word: as it is where it
/// holds nothing the shell reads specially, else in single quotes, each of
/// its own single quotes ended, escaped and begun again.
#[must_use]
pub fn quoted(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_./=:,+@%-".contains(character));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// `words` as one command line for the machine's shell.
#[must_use]
pub fn command(words: &[&str]) -> String {
    words
        .iter()
        .map(|word| quoted(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A machine's boot and image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The boot, as the kernel names it: a UUID, new at every boot.
    pub boot: String,
    /// The image: the verity root hash its kernel was started with
    /// (`roothash=`, as PID 1 reads it: `atomos_image_names::parameter`),
    /// none where it was started with none.
    pub image: Option<String>,
}

/// Why what the machine said is no identity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the machine's boot and command line are not what {BOOT} and {COMMAND_LINE} hold: {said:?}"
)]
pub struct Unidentified {
    /// What it said.
    pub said: String,
}

/// The machine's identity from what `cat` of [`BOOT`] and [`COMMAND_LINE`]
/// said: a boot's UUID on the first line, the kernel's command line on the
/// second.
///
/// # Errors
///
/// [`Unidentified`] where the first line is no UUID's text or there is no
/// second.
pub fn read(said: &str) -> Result<Identity, Unidentified> {
    let unidentified = || Unidentified {
        said: said.to_owned(),
    };
    let mut lines = said.lines();
    let boot = lines.next().unwrap_or_default().trim();
    let command_line = lines.next().ok_or_else(unidentified)?;
    // A boot's id is a UUID's text, read by the one UUID's reader (roadmap
    // M3.339).
    atomos_uuid::Uuid::read(boot).map_err(|_| unidentified())?;
    Ok(Identity {
        boot: boot.to_owned(),
        image: atomos_image_names::parameter(command_line, atomos_image_names::ROOT_HASH)
            .map(str::to_owned),
    })
}

/// The status a unit's program ended with, from what `systemctl show
/// --property=ActiveState,SubState,ExecMainStatus` said of it: where it
/// ended -- `active` and `exited`, as a unit that remains after its exit
/// is, `failed`, or `inactive` -- its `ExecMainStatus`; none while it runs,
/// and none for an answer that says no state and status.
#[must_use]
pub fn ended(said: &str) -> Option<i32> {
    let value = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    let status = value("ExecMainStatus")?.parse().ok()?;
    match (value("ActiveState")?, value("SubState")?) {
        ("active", "exited") | ("failed" | "inactive", _) => Some(status),
        _ => None,
    }
}

/// The unit a systemd drop-in at `path` belongs to:
/// `/run/systemd/system/<unit>.d/<file>` or the same under
/// `/etc/systemd/system/`; none for any other file.
#[must_use]
pub fn unit_of(path: &str) -> Option<&str> {
    let rest = path
        .strip_prefix("/run/systemd/system/")
        .or_else(|| path.strip_prefix("/etc/systemd/system/"))?;
    let (directory, file) = rest.split_once('/')?;
    let unit = directory.strip_suffix(".d")?;
    (!unit.is_empty() && !file.is_empty() && !file.contains('/')).then_some(unit)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Identity, Remote, command, ended, quoted, read, unit_of};

    fn remote(known_hosts: Option<&str>) -> Remote {
        Remote {
            destination: "root@192.0.2.7".to_owned(),
            known_hosts: known_hosts.map(PathBuf::from),
        }
    }

    #[test]
    fn a_connection_is_held_to_the_machine_s_known_key_and_never_asks() {
        let said = remote(Some("/keys/known"))
            .ssh(Duration::from_secs(5), &["cat", "/a b"])
            .said();
        assert_eq!(
            said,
            "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 \
             -o ServerAliveInterval=15 -o ServerAliveCountMax=8 \
             -o UserKnownHostsFile=/keys/known -- root@192.0.2.7 cat '/a b'"
        );
        assert_eq!(remote(None).host(), "192.0.2.7");
        let bare = Remote {
            destination: "laptop".to_owned(),
            known_hosts: None,
        };
        assert_eq!(bare.host(), "laptop");
    }

    #[test]
    fn a_word_is_quoted_only_where_the_shell_would_read_it_otherwise() {
        assert_eq!(
            quoted("/run/atomos-hardware-harness"),
            "/run/atomos-hardware-harness"
        );
        assert_eq!(quoted("--unit=a-b"), "--unit=a-b");
        assert_eq!(quoted(""), "''");
        assert_eq!(
            quoted("reboot: it's $HOME; `x`"),
            "'reboot: it'\\''s $HOME; `x`'"
        );
        assert_eq!(command(&["logger", "--", "a b"]), "logger -- 'a b'");
    }

    #[test]
    fn a_machine_says_its_boot_and_the_image_it_runs() {
        let said =
            "0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6\nquiet roothash=5ad98194 lockdown=integrity\n";
        assert_eq!(
            read(said),
            Ok(Identity {
                boot: "0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6".to_owned(),
                image: Some("5ad98194".to_owned()),
            })
        );
        // Said twice, the image is the root PID 1 verified, the one said last.
        let twice =
            read("0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6\nroothash=00 quiet roothash=5ad98194\n")
                .expect("read");
        assert_eq!(twice.image.as_deref(), Some("5ad98194"));
        let plain = read("0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6\nquiet\n").expect("read");
        assert_eq!(plain.image, None);
        assert!(read("0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6").is_err());
        assert!(read("not-a-boot\nquiet\n").is_err());
        assert!(read("0f6e0c1a-2b3c-4d5e-8f90-a1b2c3d4e5fg\nquiet\n").is_err());
        assert!(read("0f6e0c1a-2b3c-4d5e+8f90-a1b2c3d4e5f6\nquiet\n").is_err());
        assert_eq!(
            read("0F6E0C1A-2B3C-4D5E-8F90-A1B2C3D4E5F6\nquiet\n").map(|identity| identity.boot),
            Ok("0F6E0C1A-2B3C-4D5E-8F90-A1B2C3D4E5F6".to_owned())
        );
        assert!(read("0f6e0c1a2b3c4d5e8f90a1b2c3d4e5f6\nquiet\n").is_err());
        assert_eq!(
            read("").expect_err("nothing").to_string(),
            "the machine's boot and command line are not what /proc/sys/kernel/random/boot_id \
             and /proc/cmdline hold: \"\""
        );
    }

    #[test]
    fn a_drop_in_restarts_the_unit_it_belongs_to_and_nothing_else_does() {
        assert_eq!(
            unit_of("/run/systemd/system/atomos-desktop.service.d/50-render-node.conf"),
            Some("atomos-desktop.service")
        );
        assert_eq!(
            unit_of("/etc/systemd/system/a.service.d/x.conf"),
            Some("a.service")
        );
        assert_eq!(unit_of("/run/systemd/system/a.service"), None);
        assert_eq!(unit_of("/run/systemd/system/a.service.d/"), None);
        assert_eq!(unit_of("/run/systemd/system/.d/x.conf"), None);
        assert_eq!(unit_of("/run/systemd/system/a.service/x.conf"), None);
        assert_eq!(unit_of("/run/systemd/system/a.service.d/b/x.conf"), None);
        assert_eq!(unit_of("/run/other/a.service.d/x.conf"), None);
    }

    #[test]
    fn a_unit_has_ended_when_it_remains_exited_or_failed_and_says_its_status() {
        let state = |active: &str, sub: &str, status: &str| {
            format!("ActiveState={active}\nSubState={sub}\nExecMainStatus={status}\n")
        };
        assert_eq!(ended(&state("active", "exited", "0")), Some(0));
        assert_eq!(ended(&state("failed", "failed", "1")), Some(1));
        assert_eq!(ended(&state("inactive", "dead", "0")), Some(0));
        assert_eq!(ended(&state("active", "running", "0")), None);
        assert_eq!(ended(&state("activating", "start", "0")), None);
        assert_eq!(ended(&state("failed", "failed", "x")), None);
        assert_eq!(ended("ActiveState=failed\nExecMainStatus=1\n"), None);
        assert_eq!(ended("SubState=exited\nExecMainStatus=1\n"), None);
        assert_eq!(ended(""), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_quoted_word_is_read_back_by_the_shell_as_itself(word in "[\\PC]{0,40}") {
            // Single quotes keep everything, so the word unquoted is the
            // quoted text with the quoting taken away.
            let written = quoted(&word);
            let read_back = if written.starts_with('\'') {
                written[1..written.len() - 1].replace("'\\''", "'")
            } else {
                written.clone()
            };
            prop_assert_eq!(read_back, word);
        }

        #[test]
        fn an_identity_read_from_any_text_has_a_boot_of_the_kernel_s_form(said in "[\\PC\n]{0,120}") {
            if let Ok(identity) = read(&said) {
                prop_assert_eq!(identity.boot.len(), 36);
                prop_assert!(said.starts_with(identity.boot.as_str()) || said.trim_start().starts_with(identity.boot.as_str()));
            }
        }
    }
}
