// SPDX-License-Identifier: Apache-2.0

//! `atomos admin init --sign-commits`: the project's Git repository told to
//! sign every commit and tag with the administrator's key (Q-349), as Git
//! signs with an OpenSSH key -- `gpg.format ssh` and the key's file as
//! `user.signingKey`, which `ssh-keygen -Y sign` reads under its passphrase.
//!
//! Written into the repository's own configuration as Git reads it, without
//! running Git: a section of its own, appended once, whose values come after
//! any said before and so are the ones Git takes. A worktree's configuration
//! is its repository's, which `commondir` names.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};

/// The line the section starts with, by which it is found again.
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

/// The section that makes Git sign with the key at `key`.
fn section(key: &Path) -> String {
    format!(
        "{MARK}\n[gpg]\n\tformat = ssh\n[user]\n\tsigningKey = {}\n[commit]\n\tgpgSign = \
         true\n[tag]\n\tgpgSign = true\n",
        key.display()
    )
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

/// The key the configuration file `config` tells its repository to sign
/// with, where `atomos admin init --sign-commits` told it: the last
/// `signingKey` after the last of its sections. Nothing where it did not, or
/// the file cannot be read.
pub(crate) fn configured_key(config: &Path) -> Option<PathBuf> {
    let said = std::fs::read_to_string(config).ok()?;
    let (_, section) = said.rsplit_once(MARK)?;
    section
        .lines()
        .filter_map(|line| line.trim().strip_prefix("signingKey = "))
        .next_back()
        .map(PathBuf::from)
}

/// The repository whose configuration file is `config` told to sign with
/// the key at `key`: written whole, by the one writer of every file atomos
/// replaces, held to what was read of it, and under Git's own lock of it --
/// `config.lock`, made where nothing is and taken away once the file is in
/// place, as Git takes it -- so that a `git config` at the same moment is
/// refused by Git rather than written over, and this one refused where Git
/// holds it.
///
/// # Errors
///
/// A configuration that cannot be read or written, one Git writes now, or
/// one changed meanwhile, with nothing written.
pub(crate) fn configure(config: &Path, key: &Path) -> Result<(), Error> {
    let key = std::path::absolute(key).with_context(|| format!("finding {}", key.display()))?;
    let before = match std::fs::read_to_string(config) {
        Ok(said) => Some(said),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("reading {}", config.display())),
    };
    let wanted = section(&key);
    let mut written = before.clone().unwrap_or_default();
    if written.contains(&wanted) {
        return Ok(());
    }
    if !written.is_empty() && !written.ends_with('\n') {
        written.push('\n');
    }
    written.push_str(&wanted);
    let mut lock = config.as_os_str().to_owned();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
    {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => anyhow::bail!(
            "{} is there: Git writes {} now, or a Git that stopped left it -- run this again \
             once it is done, or remove it where no Git runs; nothing was written",
            lock.display(),
            config.display()
        ),
        made => drop(made.with_context(|| format!("making {}", lock.display()))?),
    }
    let replaced = crate::writing::replaced(&[atomos_yaml_edit::Replacement {
        path: config.to_owned(),
        before,
        after: Some(written),
        mode: 0o644,
    }]);
    let removed = std::fs::remove_file(&lock);
    replaced.with_context(|| format!("writing {}", config.display()))?;
    removed.with_context(|| format!("taking {} away", lock.display()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{MARK, config_of, config_of_project, configure, configured_key};

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-git-signing-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_repository_is_told_once_to_sign_with_the_key() {
        let at = directory();
        let repository = at.path().join("office");
        std::fs::create_dir_all(repository.join(".git")).expect("a repository");
        std::fs::create_dir_all(repository.join("sites")).expect("a directory in it");
        std::fs::write(repository.join(".git/config"), "[core]\n\tbare = false").expect("config");
        let project = repository.join("atomos.project.yaml");
        let config = config_of_project(&project).expect("found");
        assert_eq!(config, repository.join(".git/config"));
        configure(&config, Path::new("/home/a/.ssh/id_atomos")).expect("configured");
        let once = std::fs::read_to_string(&config).expect("read");
        assert!(
            once.starts_with("[core]\n\tbare = false\n# Signed")
                && once.contains("\tformat = ssh\n")
                && once.contains("\tsigningKey = /home/a/.ssh/id_atomos\n")
                && once.ends_with("[tag]\n\tgpgSign = true\n"),
            "{once}"
        );
        configure(&config, Path::new("/home/a/.ssh/id_atomos")).expect("again");
        let twice = std::fs::read_to_string(&config).expect("read");
        assert_eq!(twice, once);
        assert_eq!(twice.matches(MARK).count(), 1);
        assert_eq!(
            configured_key(&config),
            Some(Path::new("/home/a/.ssh/id_atomos").to_owned())
        );
        // Told anew of another file, it signs with the last.
        configure(&config, Path::new("/home/b/id_atomos")).expect("anew");
        assert_eq!(
            configured_key(&config),
            Some(Path::new("/home/b/id_atomos").to_owned())
        );
        std::fs::write(&config, once.replace(MARK, "# something else")).expect("written");
        assert_eq!(configured_key(&config), None);
        std::fs::write(&config, &once).expect("written");
        assert_eq!(
            config_of(&repository.join("sites")).expect("found"),
            repository.join(".git/config")
        );
        // A repository with no configuration yet is given one; one that is
        // not a file is said.
        std::fs::remove_file(&config).expect("removed");
        configure(&config, Path::new("/k")).expect("made");
        assert!(
            std::fs::read_to_string(&config)
                .expect("read")
                .starts_with(MARK)
        );
        // Git's lock held: refused, nothing written, the lock left to Git.
        let lock = repository.join(".git/config.lock");
        std::fs::write(&lock, "").expect("Git's lock");
        let said = format!(
            "{:#}",
            configure(&config, Path::new("/elsewhere")).expect_err("Git writes it")
        );
        assert!(
            said.contains("Git writes") && said.contains("nothing was written"),
            "{said}"
        );
        assert!(lock.exists());
        std::fs::remove_file(&lock).expect("let go");
        // Let go, it is written, and Git's lock taken away again.
        configure(&config, Path::new("/elsewhere")).expect("configured");
        assert!(!lock.exists());
        std::fs::remove_file(&config).expect("removed");
        std::fs::create_dir(&config).expect("a directory where it goes");
        assert!(configure(&config, Path::new("/k")).is_err());
        assert_eq!(configured_key(&config), None);
        std::fs::remove_dir(&config).expect("removed");
        std::fs::remove_dir(repository.join(".git")).expect("removed");
        let said = format!(
            "{:#}",
            configure(&config, Path::new("/k")).expect_err("no directory")
        );
        assert!(said.contains("config.lock"), "{said}");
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
