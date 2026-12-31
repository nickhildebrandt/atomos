// SPDX-License-Identifier: Apache-2.0

//! An account's entry broken by one field changed (`account-changed`): its
//! line of `/etc/passwd` or `/etc/shadow` read and written again by
//! atomos-accounts' line types, every other line as it was, and the file
//! replaced whole -- its mode and owner kept, a reader meeting the old text
//! or the new and never a file cut short -- then put back the same way. No
//! image carries `usermod`, which refuses an account a process runs as
//! anyway (decision 0325 as amended 2026-12-30: shadow lays nothing), and
//! the account database is never edited as text by a script.

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_accounts::{passwd, shadow};
use atomos_error::said;
use atomos_syscall_process::replacement::{Attributes, Existing, Owner, Permissions, replace};

/// Where the accounts' files are on the machine.
pub(super) const ETC: &str = "/etc";

/// The field of an account's entry a breaker changes, and what to. Its
/// `Debug` leaves a password field's value out (§5d rule 48).
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Change {
    /// Its login shell, passwd(5)'s seventh field.
    Shell(String),
    /// Its user id, passwd(5)'s third field.
    Uid(u32),
    /// Its home directory, passwd(5)'s sixth field.
    Home(String),
    /// Its password field, shadow(5)'s second.
    Password(String),
}

impl std::fmt::Debug for Change {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shell(shell) => formatter.debug_tuple("Shell").field(shell).finish(),
            Self::Uid(uid) => formatter.debug_tuple("Uid").field(uid).finish(),
            Self::Home(home) => formatter.debug_tuple("Home").field(home).finish(),
            Self::Password(_) => formatter.debug_tuple("Password").finish_non_exhaustive(),
        }
    }
}

impl Change {
    /// The change a breakers line names by `field` -- `shell`, `uid`,
    /// `home` or `password` -- and `value`: none for another word, a uid
    /// that is no decimal number of 32 bits, or a value that holds a colon
    /// or a line break, which would make the line another.
    pub(super) fn read(field: &str, value: &str) -> Option<Self> {
        if value.contains([':', '\n']) {
            return None;
        }
        match field {
            "shell" => Some(Self::Shell(value.to_owned())),
            "home" => Some(Self::Home(value.to_owned())),
            "password" => Some(Self::Password(value.to_owned())),
            "uid" if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
                value.parse().ok().map(Self::Uid)
            }
            _ => None,
        }
    }

    /// The file of the account database it changes, by its name in `/etc`.
    fn file(&self) -> &'static str {
        match self {
            Self::Shell(_) | Self::Uid(_) | Self::Home(_) => "passwd",
            Self::Password(_) => "shadow",
        }
    }

    /// `line` with the field changed, where it is an entry of `account`'s;
    /// none where it is no entry, or another's.
    fn of(&self, line: &str, account: &str) -> Option<String> {
        let user = || {
            passwd::read(line)
                .ok()
                .filter(|entry| entry.name == account)
        };
        Some(match self {
            Self::Shell(shell) => passwd::Entry { shell, ..user()? }.to_string(),
            Self::Uid(uid) => passwd::Entry {
                uid: *uid,
                ..user()?
            }
            .to_string(),
            Self::Home(home) => passwd::Entry { home, ..user()? }.to_string(),
            Self::Password(password) => shadow::Entry {
                password,
                ..shadow::read(line)
                    .ok()
                    .filter(|entry| entry.name == account)?
            }
            .to_string(),
        })
    }
}

/// A file of the account database as it was before a breaker changed it:
/// its text, its mode and its owner, which [`Kept::restored`] puts back.
#[derive(Debug)]
pub(super) struct Kept {
    path: PathBuf,
    text: Vec<u8>,
    attributes: (u32, u32, u32),
}

impl Kept {
    /// The file written back as it was, replaced whole.
    pub(super) fn restored(self) -> Result<(), String> {
        replaced(&self.path, &self.text, self.attributes)
    }
}

/// `text`, `account`'s entries in it each changed as `change` says, every
/// other line as it was.
fn rewritten(text: &str, account: &str, change: &Change) -> Option<String> {
    let mut found = false;
    let mut out = String::with_capacity(text.len() + 16);
    for piece in text.split_inclusive('\n') {
        let (line, end) = piece
            .strip_suffix('\n')
            .map_or((piece, ""), |line| (line, "\n"));
        match change.of(line, account) {
            Some(changed) => {
                found = true;
                out.push_str(&changed);
            }
            None => out.push_str(line),
        }
        out.push_str(end);
    }
    found.then_some(out)
}

/// `text` written as the content of `path`, given `(mode, user, group)`,
/// replaced whole.
fn replaced(path: &Path, text: &[u8], (mode, user, group): (u32, u32, u32)) -> Result<(), String> {
    replace(
        path,
        Attributes {
            permissions: Permissions::Exactly(mode),
            owner: Owner::Of { user, group },
        },
        Existing::Replaced,
        |mut file| file.write_all(text),
    )
    .map_err(|error| format!("{} could not be replaced: {}", path.display(), said(&error)))
}

/// The content of the file at `path` and what it is: its mode and owner.
fn read(path: &Path) -> Result<(Vec<u8>, std::fs::Metadata), std::io::Error> {
    let text = std::fs::read(path)?;
    Ok((text, std::fs::metadata(path)?))
}

/// `account`'s entry in the account database beneath `etc` changed as
/// `change` says: the file it is in, as it was, to put it back.
pub(super) fn changed(etc: &Path, account: &str, change: &Change) -> Result<Kept, String> {
    let path = etc.join(change.file());
    let (text, metadata) = read(&path)
        .map_err(|error| format!("{} could not be read: {}", path.display(), said(&error)))?;
    let attributes = (metadata.mode() & 0o7777, metadata.uid(), metadata.gid());
    let written = std::str::from_utf8(&text)
        .ok()
        .and_then(|text| rewritten(text, account, change))
        .ok_or_else(|| format!("{} has no entry of {account}", path.display()))?;
    replaced(&path, written.as_bytes(), attributes)?;
    Ok(Kept {
        path,
        text,
        attributes,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use super::super::{Declared, Module, declared};
    use super::{Change, changed, replaced};

    /// The account database of a machine with root and a service account,
    /// its files with the modes Debian gives them.
    const PASSWD: &str =
        "root:x:0:0:root:/root:/bin/bash\nkeeper:x:998:998::/nonexistent:/usr/sbin/nologin\n";
    const SHADOW: &str = "root:*:20000:0:99999:7:::\n# kept\nkeeper:!:20000::::::";

    /// A directory standing for `/etc`, with the two files.
    fn etc() -> tempfile::TempDir {
        let etc = tempfile::Builder::new()
            .prefix("atomos-testd-etc-")
            .tempdir()
            .expect("a directory of the test's own");
        for (name, text, mode) in [("passwd", PASSWD, 0o644), ("shadow", SHADOW, 0o640)] {
            let path = etc.path().join(name);
            std::fs::write(&path, text).expect("written");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("mode");
        }
        etc
    }

    /// Verifies: REQ-SEC-3, REQ-PERM-181. Technique: partition. Oracle:
    /// specification (passwd(5), shadow(5)).
    ///
    /// Each field a breaker changes -- the shell, the user id, the home in
    /// passwd, the password field in shadow -- is changed in the account's
    /// line alone, every other line and the file's mode as they were, a
    /// last line without a break kept so; and the mend puts the file back
    /// byte for byte.
    #[test]
    fn a_field_of_one_entry_is_changed_and_the_file_put_back_as_it_was() {
        let etc = etc();
        for (change, file, line) in [
            (
                Change::Shell("/bin/sh".to_owned()),
                "passwd",
                "keeper:x:998:998::/nonexistent:/bin/sh",
            ),
            (
                Change::Uid(4242),
                "passwd",
                "keeper:x:4242:998::/nonexistent:/usr/sbin/nologin",
            ),
            (
                Change::Home("/broken".to_owned()),
                "passwd",
                "keeper:x:998:998::/broken:/usr/sbin/nologin",
            ),
            (
                Change::Password("broken".to_owned()),
                "shadow",
                "keeper:broken:20000::::::",
            ),
        ] {
            let path = etc.path().join(file);
            let was = std::fs::read_to_string(&path).expect("readable");
            let mode = std::fs::metadata(&path).expect("there").mode() & 0o7777;
            let kept = changed(etc.path(), "keeper", &change).expect("changed");
            let now = std::fs::read_to_string(&path).expect("readable");
            let expected = was
                .split_inclusive('\n')
                .map(|piece| {
                    if piece.starts_with("keeper:") {
                        format!("{line}{}", if piece.ends_with('\n') { "\n" } else { "" })
                    } else {
                        piece.to_owned()
                    }
                })
                .collect::<String>();
            assert_eq!(now, expected, "{change:?}");
            assert_eq!(
                std::fs::metadata(&path).expect("there").mode() & 0o7777,
                mode,
                "{change:?}"
            );
            kept.restored().expect("put back");
            assert_eq!(
                std::fs::read_to_string(&path).expect("readable"),
                was,
                "{change:?}"
            );
            assert_eq!(
                std::fs::metadata(&path).expect("there").mode() & 0o7777,
                mode,
                "{change:?}"
            );
        }
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    ///
    /// An account the file has no entry of is no breaking at all, the file
    /// as it was: a breaker that is wrong is said, never one that changed
    /// nothing and claims it did. And root's entry is changed as any other.
    #[test]
    fn an_account_with_no_entry_is_said_and_the_file_left_as_it_was() {
        let etc = etc();
        let why =
            changed(etc.path(), "nobody", &Change::Password("x".to_owned())).expect_err("no entry");
        assert!(why.ends_with("shadow has no entry of nobody"), "{why}");
        assert_eq!(
            std::fs::read_to_string(etc.path().join("shadow")).expect("readable"),
            SHADOW
        );
        let kept =
            changed(etc.path(), "root", &Change::Password("broken".to_owned())).expect("changed");
        assert!(
            std::fs::read_to_string(etc.path().join("shadow"))
                .expect("readable")
                .starts_with("root:broken:20000:0:99999:7:::\n")
        );
        kept.restored().expect("put back");
        let why = changed(
            &etc.path().join("none"),
            "root",
            &Change::Shell("/bin/sh".to_owned()),
        )
        .expect_err("no file");
        assert!(why.contains("could not be read"), "{why}");
    }

    /// Verifies: REQ-SEC-3. Technique: fault-injection. Oracle: specification.
    ///
    /// A file that cannot be replaced is said by its path, never taken as
    /// broken: here its directory is not there.
    #[test]
    fn a_file_that_cannot_be_replaced_is_said_by_its_path() {
        let etc = etc();
        let path = etc.path().join("none").join("passwd");
        let why = replaced(&path, PASSWD.as_bytes(), (0o644, 0, 0)).expect_err("no directory");
        assert!(
            why.starts_with(&format!("{} could not be replaced: ", path.display())),
            "{why}"
        );
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification
    /// (§5d rule 48).
    ///
    /// A change says its field and value, but a password field's value
    /// never: a breakers line that is said in a failure gives no password
    /// away.
    #[test]
    fn a_change_says_itself_but_a_password_never() {
        for (change, says) in [
            (Change::Shell("/bin/sh".to_owned()), r#"Shell("/bin/sh")"#),
            (Change::Uid(7), "Uid(7)"),
            (Change::Home("/broken".to_owned()), r#"Home("/broken")"#),
            (Change::Password("hidden".to_owned()), "Password(..)"),
        ] {
            assert_eq!(format!("{change:?}"), says);
        }
    }

    /// Verifies: REQ-SEC-3. Technique: partition, boundary. Oracle:
    /// specification (`docs/boot/testd.md`).
    ///
    /// A breakers line's field is one of the four words, a uid decimal
    /// digits of 32 bits, and no value holds a colon or a line break.
    #[test]
    fn a_change_is_read_from_its_word_and_value_or_none() {
        assert_eq!(
            Change::read("shell", "/bin/sh"),
            Some(Change::Shell("/bin/sh".to_owned()))
        );
        assert_eq!(
            Change::read("home", "/broken"),
            Some(Change::Home("/broken".to_owned()))
        );
        assert_eq!(
            Change::read("password", "broken"),
            Some(Change::Password("broken".to_owned()))
        );
        assert_eq!(
            Change::read("uid", "4294967295"),
            Some(Change::Uid(u32::MAX))
        );
        for (field, value) in [
            ("uid", "4294967296"),
            ("uid", ""),
            ("uid", "+1"),
            ("gecos", "x"),
            ("shell", "/bin:sh"),
            ("password", "a\nb"),
        ] {
            assert_eq!(Change::read(field, value), None, "{field} {value:?}");
        }
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification
    /// (`docs/boot/testd.md`).
    ///
    /// An account's entry is broken by one field of it changed: the
    /// breakers line names the account, the field's word and the value; a
    /// uid that is no number, a field of no known word and a line short of
    /// its value are none the build writes, and read as none.
    #[test]
    fn the_breakers_file_reads_an_account_change_as_the_document_writes_it() {
        let read = declared(
            "users:shell/keeper\taccount-changed\tkeeper\tshell\t/bin/sh\n\
             system:root/no_password\taccount-changed\troot\tpassword\tbroken\n\
             users:id/ada\taccount-changed\tada\tuid\t-1\n\
             users:home/ada\taccount-changed\tada\tgecos\tx\n\
             users:x/ada\taccount-changed\tada\tshell\n",
        );
        for (id, account, change) in [
            (
                "users:shell/keeper",
                "keeper",
                Change::Shell("/bin/sh".to_owned()),
            ),
            (
                "system:root/no_password",
                "root",
                Change::Password("broken".to_owned()),
            ),
        ] {
            assert_eq!(
                read[id],
                Declared::Module {
                    module: Module::AccountChanged {
                        account: account.to_owned(),
                        change,
                    },
                    voter: false,
                },
            );
        }
        assert_eq!(read.len(), 2, "{read:?}");
    }
}
