// SPDX-License-Identifier: Apache-2.0

//! `atomos admin init --sign-commits`: the project's Git repository told to
//! sign every commit and tag with the administrator's key (Q-349), as Git
//! signs with an OpenSSH key -- `gpg.format ssh` and the key's file as
//! `user.signingKey`, which `ssh-keygen -Y sign` reads under its passphrase.
//!
//! Written into the repository's own configuration as Git writes it,
//! without running Git (CONTRIBUTING §3): under Git's own lock,
//! `config.lock`, made new -- a lock there, Git's while it writes or one a
//! stopped Git left, refuses the write, named, and is never waited for nor
//! taken away -- synced and renamed over the file
//! (`atomos_config::edit::replaced_under_lock`). What is written is a
//! section of its own after everything the file says, its values quoted as
//! git-config(1) reads them, so that a path holding `#`, `;`, a quote or a
//! backslash is the path Git signs with, and the last assignment of each
//! variable, the one Git takes. It is written only where the file, read as
//! Git reads it (`atomos_git_configuration`), does not say all four already
//! -- in whatever spelling, section or order -- so that telling a
//! repository twice changes nothing, and a value a later line overrode is
//! said again.
//!
//! One file is judged: `include.path` and `includeIf` are not followed, the
//! worktree's own `config.worktree`, which Git reads after this file where
//! the repository asks for it, is not read, and neither are the user's and
//! the system's configuration, which rank below this file. A worktree's
//! configuration is its repository's, which `commondir` names.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_git_configuration::{Configuration, MOST_BYTES, appended, quoted, truth};

/// The line the section starts with: what it is, for a person reading the
/// file. Never read back -- the values are.
const MARK: &str = "# Signed with the administrator's key: `atomos admin init --sign-commits`.";

/// The repository's configuration file, of the repository the directory
/// `from` is in: `.git/config` of the first directory up from it that has a
/// `.git`, a directory or the file a worktree has in its place.
///
/// # Errors
///
/// No repository there, or a `.git` file that names none.
pub(crate) fn config_of(from: &Path) -> Result<PathBuf, Error> {
    let absolute =
        std::path::absolute(from).with_context(|| format!("finding {}", from.display()))?;
    for directory in absolute.ancestors() {
        let dot_git = directory.join(".git");
        if dot_git.is_dir() {
            return Ok(dot_git.join("config"));
        }
        if dot_git.is_file() {
            let said = std::fs::read_to_string(&dot_git)
                .context(format!("reading {}", dot_git.display()))?;
            let named = said
                .lines()
                .find_map(|line| line.strip_prefix("gitdir:"))
                .map(str::trim)
                .with_context(|| format!("{} names no repository", dot_git.display()))?;
            let git_directory = directory.join(named);
            let common = match std::fs::read_to_string(git_directory.join("commondir")) {
                Ok(common) => git_directory.join(common.trim()),
                Err(_) => git_directory,
            };
            return Ok(common.join("config"));
        }
    }
    anyhow::bail!(
        "{} is in no Git repository, and --sign-commits tells the project's repository to sign \
         its commits: `git init` makes one",
        absolute.display()
    )
}

/// The section that makes Git sign with the key at `key`, its path in
/// git-config(1)'s quotes.
///
/// # Errors
///
/// A path holding a NUL character, which no value of Git's holds.
fn section(key: &str) -> Result<String, Error> {
    let path = quoted(key).with_context(|| format!("telling Git to sign with {key:?}"))?;
    Ok(format!(
        "{MARK}\n[gpg]\n\tformat = ssh\n[user]\n\tsigningKey = {path}\n[commit]\n\tgpgSign = \
         true\n[tag]\n\tgpgSign = true\n"
    ))
}

/// The key `configuration` makes Git sign every commit and tag with: the
/// value Git takes of `user.signingKey`, where the value it takes of
/// `gpg.format` is `ssh`, and of `commit.gpgSign` and `tag.gpgSign` true as
/// Git reads a boolean. None where it signs not so.
fn signing_key(configuration: &Configuration) -> Option<&str> {
    let value = |variable: &str| {
        configuration
            .last(variable)
            .map(|assignment| assignment.value.as_deref())
    };
    let signs = value("gpg.format") == Some(Some("ssh"))
        && value("commit.gpgSign").and_then(truth) == Some(true)
        && value("tag.gpgSign").and_then(truth) == Some(true);
    value("user.signingKey").flatten().filter(|_| signs)
}

/// `text` as one word of a POSIX shell's command line: as it is where it
/// holds nothing a shell reads otherwise, in single quotes otherwise.
fn shell_word(text: &str) -> String {
    if !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/._-+=:,@".contains(character))
    {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// What the configuration file `config` holds, none where it is not there:
/// a regular file -- a link is refused, as its writer refuses one, and a
/// pipe is never waited on -- read up to one byte past what the reader
/// reads at all, as UTF-8.
fn held(config: &Path) -> Result<Option<String>, Error> {
    use std::io::Read as _;
    let reading = || format!("reading {}", config.display());
    match std::fs::symlink_metadata(config) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(reading),
        Ok(metadata) => anyhow::ensure!(
            metadata.is_file(),
            "{} is no regular file -- a link, a directory or a pipe -- and atomos writes Git's \
             configuration as Git does, a file of its own: put the file in its place",
            config.display()
        ),
    }
    let mut bytes = Vec::new();
    std::fs::File::open(config)
        .and_then(|file| {
            file.take(
                u64::try_from(MOST_BYTES)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut bytes)
        })
        .with_context(reading)?;
    // Too long is said before what is read is decoded: the bound may cut a
    // character in two.
    anyhow::ensure!(
        bytes.len() <= MOST_BYTES,
        "{} goes on past {MOST_BYTES} bytes, more than a repository's configuration holds: \
         shorten it, then run this again",
        config.display()
    );
    String::from_utf8(bytes).map(Some).map_err(|_| {
        anyhow::anyhow!(
            "{} holds text that is no UTF-8, and atomos reads and writes Git's configuration as \
             UTF-8: write it so, then run this again",
            config.display()
        )
    })
}

/// `said`, the text of the configuration file `config`, read as Git reads
/// it -- and refused where it assigns one of the four variables signing
/// takes a value Git refuses as it signs: a truth value that is none, a key
/// or a format without a value, a format Git does not know. Appending the
/// right one after it would leave Git stopping at the wrong one.
fn read(config: &Path, said: &str) -> Result<Configuration, Error> {
    let configuration = Configuration::read(said).with_context(|| {
        format!(
            "{} is not read as Git reads its configuration: put it right, then run this again",
            config.display()
        )
    })?;
    if let Some(refused) = configuration.assignments().iter().find(|assignment| {
        assignment.subsection.is_none()
            && match (assignment.section.as_str(), assignment.key.as_str()) {
                ("commit" | "tag", "gpgsign") => truth(assignment.value.as_deref()).is_none(),
                ("user", "signingkey") => assignment.value.is_none(),
                ("gpg", "format") => !matches!(
                    assignment.value.as_deref(),
                    Some("openpgp" | "x509" | "ssh")
                ),
                _ => false,
            }
    }) {
        anyhow::bail!(
            "{}, line {}: `{}.{}` is given a value Git does not take, and Git stops at it when it \
             signs: put it right, then run this again",
            config.display(),
            refused.line,
            refused.section,
            refused.key
        );
    }
    Ok(configuration)
}

/// The key `key` by its absolute path, as UTF-8: what the configuration
/// names.
fn absolute(key: &Path) -> Result<String, Error> {
    let key = std::path::absolute(key).with_context(|| format!("finding {}", key.display()))?;
    key.into_os_string().into_string().map_err(|key| {
        anyhow::anyhow!(
            "{}: the key's path is no UTF-8, and atomos writes Git's configuration as UTF-8 \
             text -- keep the key at a path in UTF-8 (`ATOMOS_ADMIN_KEY`)",
            Path::new(&key).display()
        )
    })
}

/// The configuration file of the repository the project whose file is
/// `project` is in, as [`config_of`] finds it.
///
/// # Errors
///
/// As [`config_of`].
pub(crate) fn config_of_project(project: &Path) -> Result<PathBuf, Error> {
    let directory = project.parent().unwrap_or_else(|| Path::new("."));
    config_of(if directory.as_os_str().is_empty() {
        Path::new(".")
    } else {
        directory
    })
}

/// What a summary says of the repository the project whose file is
/// `project` is in, for the key at `key`: that Git signs with it, where its
/// configuration says so; that it signs with another key still, and the
/// command that makes it sign with this one, where it signs with another;
/// why that is not known, where the configuration cannot be read as Git
/// reads it; nothing where there is no repository, or it does not sign.
pub(crate) fn summarised(project: &Path, key: &Path) -> Option<[String; 2]> {
    let config = config_of_project(project).ok()?;
    let signing = absolute(key).and_then(|key| {
        let said = held(&config)?.unwrap_or_default();
        let read = read(&config, &said)?;
        Ok(signing_key(&read).map(|signed| (signed == key, signed.to_owned(), key)))
    });
    match signing {
        Ok(Some((true, _, _))) => {
            Some(["Git signs with it".to_owned(), config.display().to_string()])
        }
        Ok(Some((false, signed, key))) => Some([
            "Git signs with".to_owned(),
            format!(
                "{signed} still, not this key: `git config --file {} user.signingKey {}` makes \
                 it sign with this one",
                shell_word(&config.display().to_string()),
                shell_word(&key)
            ),
        ]),
        Ok(None) => None,
        Err(error) => Some(["Git".to_owned(), atomos_error::said(error.as_ref())]),
    }
}

/// Whether the repository whose configuration file is `config` can be told
/// to sign with the key at `key`: asked before anything is made, so that
/// what would refuse it -- a file Git does not read, a key's path no value
/// holds -- refuses with nothing changed.
///
/// # Errors
///
/// As [`configure`] before it writes.
pub(crate) fn ready(config: &Path, key: &Path) -> Result<(), Error> {
    section(&absolute(key)?)?;
    read(config, &held(config)?.unwrap_or_default()).map(drop)
}

/// The repository whose configuration file is `config` told to sign with
/// the key at `key`, where it does not already: its section appended under
/// Git's lock.
///
/// # Errors
///
/// A configuration that cannot be read or that Git refuses, a key at a path
/// no configuration can name, a lock there, a file changed while it was
/// written, or one that cannot be written -- each with the file as it was.
pub(crate) fn configure(config: &Path, key: &Path) -> Result<(), Error> {
    let key = absolute(key)?;
    let said = held(config)?;
    let text = said.as_deref().unwrap_or_default();
    if signing_key(&read(config, text)?) == Some(key.as_str()) {
        return Ok(());
    }
    let written = appended(text, &section(&key)?);
    let mut lock = config.as_os_str().to_owned();
    lock.push(".lock");
    atomos_config::edit::replaced_under_lock(
        config,
        Path::new(&lock),
        said.as_deref(),
        &written,
        0o644,
    )
    .with_context(|| format!("writing {}", config.display()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_git_configuration::Configuration;
    use proptest::prelude::*;

    use super::{
        MARK, absolute, config_of, config_of_project, configure, held, read, ready, shell_word,
        signing_key, summarised,
    };

    /// Whether the repository whose configuration file is `config` signs
    /// every commit and tag with the key at `key`, as Git reads the file --
    /// what `configure` asks before it writes.
    fn signs_with(config: &Path, key: &Path) -> Result<bool, anyhow::Error> {
        let key = absolute(key)?;
        let said = held(config)?.unwrap_or_default();
        Ok(signing_key(&read(config, &said)?) == Some(key.as_str()))
    }

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-git-signing-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A repository's configuration file holding `text`, in a directory of
    /// the test's own.
    fn repository(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let at = directory();
        std::fs::create_dir_all(at.path().join(".git")).expect("a repository");
        let config = at.path().join(".git/config");
        std::fs::write(&config, text).expect("config");
        (at, config)
    }

    /// The value Git takes of `variable` in the file `config`.
    fn taken(config: &Path, variable: &str) -> Option<String> {
        let said = std::fs::read_to_string(config).expect("read");
        Configuration::read(&said)
            .expect("Git reads it")
            .last(variable)
            .and_then(|assignment| assignment.value.clone())
    }

    #[test]
    fn a_repository_is_told_once_to_sign_with_the_key() {
        // Requirement (Q-349): the repository signs every commit and tag
        // with the administrator's key, told once. Technique: state
        // transition (untold, told, told anew). Oracle: the values Git
        // takes, read by git-config(1)'s grammar, and the file's bytes.
        let at = directory();
        let repository = at.path().join("office");
        std::fs::create_dir_all(repository.join(".git")).expect("a repository");
        std::fs::create_dir_all(repository.join("sites")).expect("a directory in it");
        std::fs::write(repository.join(".git/config"), "[core]\n\tbare = false").expect("config");
        let project = repository.join("atomos.project.yaml");
        let config = config_of_project(&project).expect("found");
        assert_eq!(config, repository.join(".git/config"));
        let key = Path::new("/home/a/.ssh/id_atomos");
        assert!(!signs_with(&config, key).expect("read"));
        configure(&config, key).expect("configured");
        let once = std::fs::read_to_string(&config).expect("read");
        assert!(
            once.starts_with(&format!("[core]\n\tbare = false\n\n{MARK}\n"))
                && once.contains("\tsigningKey = \"/home/a/.ssh/id_atomos\"\n")
                && once.ends_with("[tag]\n\tgpgSign = true\n"),
            "{once}"
        );
        assert!(signs_with(&config, key).expect("read"));
        assert_eq!(taken(&config, "core.bare").as_deref(), Some("false"));
        configure(&config, key).expect("again");
        assert_eq!(std::fs::read_to_string(&config).expect("read"), once);
        // Told anew of another file, it signs with the last.
        let other = Path::new("/home/b/id_atomos");
        configure(&config, other).expect("anew");
        assert!(signs_with(&config, other).expect("read"));
        assert!(!signs_with(&config, key).expect("read"));
        assert_eq!(
            config_of(&repository.join("sites")).expect("found"),
            repository.join(".git/config")
        );
        // A repository with no configuration yet is given one; one that is
        // not a file is said.
        std::fs::remove_file(&config).expect("removed");
        assert!(!signs_with(&config, key).expect("nothing there"));
        configure(&config, Path::new("/k")).expect("made");
        assert!(
            std::fs::read_to_string(&config)
                .expect("read")
                .starts_with(MARK)
        );
        std::fs::remove_file(&config).expect("removed");
        std::fs::create_dir(&config).expect("a directory where it goes");
        assert!(configure(&config, Path::new("/k")).is_err());
        assert!(signs_with(&config, Path::new("/k")).is_err());
    }

    #[test]
    fn what_the_file_says_already_in_any_spelling_is_not_written_again() {
        // Requirement (R19-12): "already signing" is what the file says as
        // Git reads it -- sections and names in any case, a boolean in any
        // of Git's words -- never a substring. Technique: partition over
        // the spellings Git takes for the same values. Oracle: the file's
        // bytes, unchanged.
        let told = "[GPG]\n\tFormat = ssh\n[User]\n\tSigningkey = /k # mine\n[commit] gpgsign\n\
                    [tag]\n\tgpgSign = 1\n";
        let (_at, config) = repository(told);
        configure(&config, Path::new("/k")).expect("nothing to tell");
        assert_eq!(std::fs::read_to_string(&config).expect("read"), told);
        assert!(signs_with(&config, Path::new("/k")).expect("read"));
    }

    #[test]
    fn a_value_a_later_line_overrode_is_said_again() {
        // Requirement (R19-12): the section's text in the file is not
        // enough -- a later assignment Git takes over it is found, and the
        // repository told again. Technique: state (told, then overridden).
        // Oracle: the values Git takes after.
        let (_at, config) = repository("");
        configure(&config, Path::new("/k")).expect("configured");
        let told = std::fs::read_to_string(&config).expect("read");
        std::fs::write(&config, format!("{told}[commit]\n\tgpgSign = false\n"))
            .expect("overridden");
        assert!(!signs_with(&config, Path::new("/k")).expect("read"));
        configure(&config, Path::new("/k")).expect("told again");
        assert!(signs_with(&config, Path::new("/k")).expect("read"));
        assert_eq!(taken(&config, "commit.gpgSign").as_deref(), Some("true"));
    }

    #[test]
    fn a_key_path_of_any_character_is_the_path_git_reads() {
        // Requirement: the path Git signs with is the key's, whatever it
        // holds. Technique: partition over the characters git-config(1)'s
        // value grammar treats apart -- the comment starters `#` and `;`,
        // the escape `\`, the quote, white space at either end and inside,
        // a tab, a line feed, non-ASCII. Oracle: git-config(1)'s grammar
        // (atomos_git_configuration, held to Git itself by its oracle test).
        for key in [
            "/home/a/#keys/id",
            "/home/a/;keys/id",
            "/home/a/back\\slash",
            "/home/a/\"quoted\"",
            "/home/a/ two  spaces /id ",
            "/home/a/tab\there",
            "/home/a/line\nfeed",
            "/home/\u{e4}nna/\u{1f511}",
            "/home/a/\\\"#;\\n",
        ] {
            let (_at, config) = repository("[core]\n\tbare = false\n");
            configure(&config, Path::new(key)).expect("configured");
            assert_eq!(taken(&config, "user.signingKey").as_deref(), Some(key));
            assert!(
                signs_with(&config, Path::new(key)).expect("read"),
                "{key:?}"
            );
        }
    }

    #[test]
    fn a_held_lock_refuses_and_leaves_the_configuration_byte_for_byte() {
        // Requirement (R19-12): Git's lock protocol -- a `config.lock` there
        // refuses the write, named, never waited for nor taken away.
        // Technique: state transition (lock held). Oracle: the error names
        // the lock; both files byte-identical.
        let (at, config) = repository("[core]\n\tbare = false\n");
        let lock = at.path().join(".git/config.lock");
        std::fs::write(&lock, "git writes\n").expect("held");
        let said = format!(
            "{:#}",
            configure(&config, Path::new("/k")).expect_err("locked")
        );
        assert!(
            said.contains(&format!("{} is there", lock.display())),
            "{said}"
        );
        assert_eq!(
            std::fs::read(&config).expect("read"),
            b"[core]\n\tbare = false\n"
        );
        assert_eq!(std::fs::read(&lock).expect("read"), b"git writes\n");
    }

    #[test]
    fn a_configuration_git_refuses_or_a_path_no_value_holds_is_said_unchanged() {
        // Requirement: a file Git itself refuses is not written to, and a
        // key's path no configuration can name is refused. Technique:
        // partition over the refusals. Oracle: the error names the file,
        // its line or the path; the bytes stay.
        let (_at, config) = repository("[core]\n\tbare = \"false\n");
        let said = format!(
            "{:#}",
            configure(&config, Path::new("/k")).expect_err("refused")
        );
        assert!(
            said.contains("is not read as Git reads its configuration") && said.contains("line 2"),
            "{said}"
        );
        assert!(signs_with(&config, Path::new("/k")).is_err());
        assert_eq!(
            std::fs::read(&config).expect("read"),
            b"[core]\n\tbare = \"false\n"
        );
        let (_at, config) = repository("");
        let said = format!(
            "{:#}",
            configure(&config, Path::new("/k\0ey")).expect_err("a NUL")
        );
        assert!(said.contains("NUL"), "{said}");
        let not_utf8 = {
            use std::os::unix::ffi::OsStrExt as _;
            std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/k\xff"))
        };
        let said = format!("{:#}", configure(&config, &not_utf8).expect_err("no UTF-8"));
        assert!(said.contains("no UTF-8"), "{said}");
        assert!(signs_with(&config, &not_utf8).is_err());
        assert_eq!(std::fs::read(&config).expect("read"), b"");
    }

    #[test]
    fn a_value_git_stops_at_when_it_signs_is_refused_at_its_line_unchanged() {
        // Requirement (R19-12, the review): Git reads every assignment, not
        // only the last, and stops at a value it refuses as it signs; a
        // section appended after such a value would be said done while Git
        // still stops. Technique: partition over the four variables' refused
        // values. Oracle: the refusal names the line and the variable; the
        // bytes stay.
        for (text, named) in [
            (
                "[core]\n[commit]\n\tgpgSign = maybe\n",
                "line 3: `commit.gpgsign`",
            ),
            ("[tag]\n\tgpgSign = 2x\n", "line 2: `tag.gpgsign`"),
            ("[user]\n\tsigningKey\n", "line 2: `user.signingkey`"),
            ("[gpg]\n\tformat = pgp\n", "line 2: `gpg.format`"),
            ("[gpg]\n\tformat\n", "line 2: `gpg.format`"),
        ] {
            let (_at, config) = repository(text);
            let said = format!(
                "{:#}",
                configure(&config, Path::new("/k")).expect_err("refused")
            );
            assert!(said.contains(named), "{text:?}: {said}");
            assert!(ready(&config, Path::new("/k")).is_err(), "{text:?}");
            assert_eq!(std::fs::read_to_string(&config).expect("read"), text);
        }
        // What Git takes -- a subsection's, every format it knows -- stands.
        for text in [
            "[commit \"x\"]\n\tgpgSign = maybe\n",
            "[gpg]\n\tformat = openpgp\n\tformat = x509\n",
            "[user]\n\tsigningKey = /elsewhere\n[commit]\n\tgpgSign = off\n",
        ] {
            let (_at, config) = repository(text);
            ready(&config, Path::new("/k")).expect("ready");
            configure(&config, Path::new("/k")).expect("configured");
            assert!(
                signs_with(&config, Path::new("/k")).expect("read"),
                "{text:?}"
            );
        }
    }

    #[test]
    fn only_a_regular_file_of_utf_8_within_the_reader_s_bound_is_read() {
        // Requirement (CONTRIBUTING §3, inputs bounded): the configuration
        // is read as a regular file -- never through a link, never a pipe
        // waited on -- of UTF-8, up to the reader's bound. Technique:
        // partition over what can stand at the path. Oracle: the refusal
        // says which; nothing changes.
        let (at, config) = repository("[core]\n");
        let link = at.path().join(".git/linked");
        std::os::unix::fs::symlink(&config, &link).expect("linked");
        let said = format!(
            "{:#}",
            configure(&link, Path::new("/k")).expect_err("a link")
        );
        assert!(said.contains("is no regular file"), "{said}");
        // A path that cannot be looked at -- below a file -- is said.
        let below = config.join("config");
        let said = format!(
            "{:#}",
            signs_with(&below, Path::new("/k")).expect_err("below a file")
        );
        assert!(
            said.starts_with(&format!("reading {}", below.display())),
            "{said}"
        );
        std::fs::write(&config, b"[core]\n\tname = \xe4\n").expect("Latin-1");
        let said = format!(
            "{:#}",
            signs_with(&config, Path::new("/k")).expect_err("no UTF-8")
        );
        assert!(said.contains("no UTF-8"), "{said}");
        // Past the bound, a character cut in two by it: too long, not "no
        // UTF-8" (the review's finding 4).
        let mut long = format!(
            "[core]\n#{}",
            "x".repeat(atomos_git_configuration::MOST_BYTES - 8)
        );
        long.push_str("\u{e4}\u{e4}\n");
        assert_eq!(long.len(), atomos_git_configuration::MOST_BYTES + 5);
        assert!(!long.is_char_boundary(atomos_git_configuration::MOST_BYTES + 1));
        std::fs::write(&config, &long).expect("long");
        let said = format!(
            "{:#}",
            configure(&config, Path::new("/k")).expect_err("long")
        );
        assert!(said.contains("goes on past 1048576 bytes"), "{said}");
        assert_eq!(std::fs::read_to_string(&config).expect("read"), long);
        // Ready, and ready where nothing is there yet.
        std::fs::write(&config, "[core]\n").expect("written");
        ready(&config, Path::new("/k")).expect("ready");
        std::fs::remove_file(&config).expect("removed");
        ready(&config, Path::new("/k")).expect("ready where none is");
        assert!(ready(&config, Path::new("/k\0")).is_err());
    }

    #[test]
    fn a_summary_says_whether_git_signs_with_the_key_or_why_it_is_not_known() {
        // Requirement: `renew` says whether the repository signs with the
        // key's file, and says why where that is not known -- never silence
        // over an error. Technique: partition (signs, signs otherwise,
        // unreadable, no repository). Oracle: the row.
        let (at, config) = repository("");
        let project = at.path().join("atomos.project.yaml");
        assert_eq!(summarised(&project, Path::new("/k")), None);
        configure(&config, Path::new("/k")).expect("configured");
        assert_eq!(
            summarised(&project, Path::new("/k")),
            Some(["Git signs with it".to_owned(), config.display().to_string()])
        );
        std::fs::write(&config, "[commit]\n\tgpgSign = maybe\n").expect("written");
        let [what, why] = summarised(&project, Path::new("/k")).expect("said");
        assert_eq!(what, "Git");
        assert!(why.contains("line 2: `commit.gpgsign`"), "{why}");
        assert_eq!(
            summarised(Path::new("/atomos.project.yaml"), Path::new("/k")),
            None
        );
        // Signing with another key still: said, with the command that
        // makes it sign with this one, each path one word of the shell's.
        let (at, config) = repository("");
        let project = at.path().join("atomos.project.yaml");
        configure(&config, Path::new("/old key")).expect("configured");
        let [what, why] = summarised(&project, Path::new("/home/a/it's")).expect("said");
        assert_eq!(what, "Git signs with");
        assert_eq!(
            why,
            format!(
                "/old key still, not this key: `git config --file {} user.signingKey \
                 '/home/a/it'\\''s'` makes it sign with this one",
                config.display()
            )
        );
    }

    #[test]
    fn a_path_named_in_a_command_is_one_word_of_the_shell_s() {
        // Requirement: the command a summary names runs as shown, whatever
        // the path. Technique: partition (plain, empty, white space, a
        // single quote, a character a shell expands). Oracle: POSIX
        // sh's single-quote rule, by hand.
        assert_eq!(
            shell_word("/home/a/.ssh/id_atomos"),
            "/home/a/.ssh/id_atomos"
        );
        assert_eq!(shell_word(""), "''");
        assert_eq!(shell_word("/a b"), "'/a b'");
        assert_eq!(shell_word("/it's"), "'/it'\\''s'");
        assert_eq!(shell_word("/$HOME/*"), "'/$HOME/*'");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_key_path_and_any_configuration_git_reads_end_signing_with_it_and_nothing_else_moved(
            key in proptest::collection::vec(any::<char>().prop_filter("no NUL", |c| *c != '\0'), 1..40)
                .prop_map(|characters| format!("/{}", characters.into_iter().collect::<String>())),
            before in proptest::sample::select(vec![
                "",
                "[core]\n\tbare = false",
                "[core]\n\tbare = false\n",
                "[alias]\n\tst = status \\",
                "[user]\n\tsigningKey = /other\n[commit]\n\tgpgSign = false\n",
                "# a comment without its line's end",
                "[include]\n\tpath = elsewhere\n",
            ]),
        ) {
            // Requirement (R19-12): after `configure`, the file read back as
            // Git reads it makes Git sign with the key, every assignment it
            // held before reads as it did, and telling it again changes
            // nothing. Technique: property over every path (all of Unicode
            // but NUL) and a partition of files. Oracle: the invariant, by
            // git-config(1)'s grammar.
            let (_at, config) = repository(before);
            let earlier = Configuration::read(before).expect("Git reads it");
            configure(&config, Path::new(&key)).expect("configured");
            let written = std::fs::read_to_string(&config).expect("read");
            let after = Configuration::read(&written).expect("Git reads it");
            prop_assert!(after.assignments().starts_with(earlier.assignments()));
            prop_assert!(signs_with(&config, Path::new(&key)).expect("read"));
            configure(&config, Path::new(&key)).expect("again");
            prop_assert_eq!(std::fs::read_to_string(&config).expect("read"), written);
        }
    }

    /// Debian's Git, pinned with the other oracles' packages and laid over the
    /// machine's in namespaces of the test's own (decision 0077), as a command
    /// its arguments are added to: nothing of it is installed where the tests
    /// run. The machine's `/usr` is the overlay's lowest layer, so Git is looked
    /// for in the environment itself first -- a pin that is missing fails here
    /// rather than being masked by a Git the machine happens to have. It runs
    /// through within its category's bound, the namespaces' first process
    /// ended with it.
    fn pinned_git() -> atomos_testkit::run::Command {
        let script = format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
            atomos_testkit::oracle::laid_over()
        );
        // Named, and a directory with its usr: laid_over has seen to both.
        let environment = std::path::PathBuf::from(
            std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).unwrap_or_default(),
        );
        assert!(
            environment.join("usr/bin/git").is_file(),
            "/usr/bin/git is not in the pinned environment {}: name its package in \
             ci/oracles/packages, and run `cargo xtask oracles pin`",
            environment.display()
        );
        let bound = atomos_testkit::timeout::Timeout::Start
            .duration()
            .as_secs()
            .to_string();
        let mut command = atomos_testkit::run::command("unshare");
        command.args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            "/usr/bin/git",
        ]);
        command
    }

    #[test]
    #[ignore = "an oracle: needs the pinned Git, and unshare, and the mechanism stage runs it"]
    fn git_reads_back_the_signing_key_at_a_path_of_any_character() {
        // Requirement: the path Git signs with is the key's. Technique:
        // partition, as above. Oracle: Git itself, Debian's, pinned, `git config --get`.
        for key in [
            "/home/a/#keys/id",
            "/home/a/;keys/id",
            "/home/a/back\\slash",
            "/home/a/\"quoted\"",
            "/home/a/ two  spaces /id ",
            "/home/a/tab\there",
            "/home/\u{e4}nna/\u{1f511}",
        ] {
            let (at, config) = repository("[core]\n\tbare = false\n");
            configure(&config, Path::new(key)).expect("configured");
            let out = pinned_git()
                .args(["config", "--file"])
                .arg(&config)
                .args(["--get", "user.signingKey"])
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("HOME", at.path())
                .output()
                .expect("unshare runs: util-linux's, which every Debian machine has");
            assert!(out.status.success(), "{key:?}: {out:?}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                format!("{key}\n"),
                "{key:?}"
            );
            for variable in ["commit.gpgSign", "tag.gpgSign"] {
                let out = pinned_git()
                    .args(["config", "--file"])
                    .arg(&config)
                    .args(["--type=bool", "--get", variable])
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("HOME", at.path())
                    .output()
                    .expect("unshare runs: util-linux's, which every Debian machine has");
                assert_eq!(String::from_utf8_lossy(&out.stdout), "true\n", "{variable}");
            }
        }
    }

    #[test]
    fn a_worktree_s_configuration_is_its_repository_s() {
        let at = directory();
        let common = at.path().join("main/.git");
        let own = common.join("worktrees/feature");
        std::fs::create_dir_all(&own).expect("the worktree's git directory");
        // Two directories up, as Git writes it: the repository's own.
        let two_up = Path::new("..").join("..");
        std::fs::write(own.join("commondir"), format!("{}\n", two_up.display()))
            .expect("commondir");
        let tree = at.path().join("feature");
        std::fs::create_dir_all(&tree).expect("the worktree");
        std::fs::write(tree.join(".git"), format!("gitdir: {}\n", own.display())).expect(".git");
        assert_eq!(
            config_of(&tree).expect("found"),
            own.join(&two_up).join("config")
        );
        let plain = at.path().join("plain");
        let plain_own = at.path().join("plain.git");
        std::fs::create_dir_all(&plain).expect("a directory");
        std::fs::create_dir_all(&plain_own).expect("its git directory");
        let beside = Path::new("..").join("plain.git");
        std::fs::write(
            plain.join(".git"),
            format!("gitdir: {}\n", beside.display()),
        )
        .expect(".git");
        assert_eq!(
            config_of(&plain).expect("found"),
            plain.join(&beside).join("config")
        );
        std::fs::write(plain.join(".git"), "nothing\n").expect(".git");
        assert!(config_of(&plain).is_err());
        // A project named by its file alone is the working directory's: this
        // crate's, in a repository.
        assert!(
            config_of_project(Path::new("atomos.project.yaml"))
                .expect("found")
                .ends_with("config")
        );
    }

    #[test]
    fn a_directory_in_no_repository_is_said() {
        let said = format!("{:#}", config_of(Path::new("/")).expect_err("none"));
        assert!(said.contains("is in no Git repository"), "{said}");
        let said = format!(
            "{:#}",
            config_of_project(Path::new("/atomos.project.yaml")).expect_err("none")
        );
        assert!(said.contains("is in no Git repository"), "{said}");
    }
}
