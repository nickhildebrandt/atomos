// SPDX-License-Identifier: Apache-2.0

//! `atomos init`: a project's first configuration (Q-223) -- named after the
//! directory, every block but the name commented out, the vault beside it
//! under a passphrase strong enough to be committed, the keys directory, and
//! the lines `.gitignore` needs so that neither the keys nor the project's
//! cache are.
//!
//! The vault is committed, not ignored: it is sealed, and whoever builds the
//! project needs it. The keys directory holds private halves in the clear,
//! and the project's cache what a build can make again.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_output::{Output, Summary};

/// Make a project's first configuration in `directory`.
///
/// # Errors
///
/// A directory that holds a configuration already, a name that cannot be
/// made of it, a passphrase too weak, or a file that cannot be written.
pub(crate) fn init(directory: &Path, asking: &crate::vault::Asking, output: &Output) -> Result<()> {
    let absolute = std::path::absolute(directory)
        .with_context(|| format!("finding {}", directory.display()))?;
    let held: Vec<String> = std::fs::read_dir(directory)
        .with_context(|| format!("reading {}", directory.display()))?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".atomos.yaml"))
        .collect();
    if !held.is_empty() {
        anyhow::bail!(
            "{} holds a configuration already -- {} -- and init makes the first one",
            directory.display(),
            held.join(", ")
        );
    }
    let name = named(&absolute)?;
    let configuration = directory.join(format!("{name}.atomos.yaml"));
    std::fs::write(&configuration, template(&name))
        .with_context(|| format!("writing {}", configuration.display()))?;
    // The vault, its passphrase asked for and held to what a committed vault
    // needs; the configuration taken back out where it cannot be made, so
    // that init can be run again.
    if let Err(error) = crate::vault::create(&configuration, asking, output) {
        let _ = std::fs::remove_file(&configuration);
        return Err(error);
    }
    let keys = crate::material::beside(&configuration);
    keys_directory(&keys)?;
    let ignored = ignored(
        directory,
        &[format!("/{}/", file_name(&keys)), "/.atomos/".to_owned()],
    )?;

    let mut summary = Summary::new("Project made");
    summary.row(["Configuration", &configuration.display().to_string()]);
    summary.row([
        "Vault",
        &crate::vault::beside(&configuration).display().to_string(),
    ]);
    summary.row(["Keys", &keys.display().to_string()]);
    summary.row([
        ".gitignore",
        &if ignored.is_empty() {
            "said both already".to_owned()
        } else {
            ignored.join(", ")
        },
    ]);
    summary.section("Next");
    summary.row(["atomos validate", "what it describes"]);
    summary.row([
        "atomos vault set <entry>".to_owned(),
        "a secret a block names as vault:<entry>".to_owned(),
    ]);
    output.summary(&summary);
    Ok(())
}

/// The build's name, from the directory's: its letters and digits, in lower
/// case -- what a build name and a hostname both take.
fn named(directory: &Path) -> Result<String> {
    let name: String = directory
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .take(63)
        .collect();
    if name.is_empty() || !name.starts_with(|first: char| first.is_ascii_lowercase()) {
        anyhow::bail!(
            "{} gives no name a build can have -- letters and digits, a letter first: run init \
             in a directory named for the machine",
            directory.display()
        );
    }
    Ok(name)
}

/// The keys directory, made for the operator alone.
fn keys_directory(keys: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    if keys.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(keys)
        .with_context(|| format!("making {}", keys.display()))
}

/// A path's last part, as text.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `lines` in the `.gitignore` of `directory`, each once: those it did not
/// say yet added at its end, and said.
fn ignored(directory: &Path, lines: &[String]) -> Result<Vec<String>> {
    let file: PathBuf = directory.join(".gitignore");
    let mut said = match std::fs::read_to_string(&file) {
        Ok(said) => said,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", file.display()));
        }
    };
    let added: Vec<String> = lines
        .iter()
        .filter(|line| !said.lines().any(|there| there.trim() == line.as_str()))
        .cloned()
        .collect();
    if added.is_empty() {
        return Ok(added);
    }
    if !said.is_empty() && !said.ends_with('\n') {
        said.push('\n');
    }
    said.push_str("# The private halves of the keys atomos makes, and what a build makes again.\n");
    for line in &added {
        said.push_str(line);
        said.push('\n');
    }
    std::fs::write(&file, said).with_context(|| format!("writing {}", file.display()))?;
    Ok(added)
}

/// The configuration `atomos init` writes for `name`: the name, and every
/// other block commented out, as the schema's page writes it.
fn template(name: &str) -> String {
    format!(
        "# {name} -- made by `atomos init`. Every block below the name is commented out:\n\
         # take the `#` off one to say what this machine is. `atomos validate` checks\n\
         # what is written; the blocks are in docs/schema/README.md.\n\
         \n\
         name: {name}\n\
         \n\
         # How the image reaches its machine: installation, network_boot or vm.\n\
         # target: installation\n\
         \n\
         # system:\n\
         #   timezone: Europe/Berlin\n\
         #   keyboard: de\n\
         #   locale: de_DE.UTF-8\n\
         \n\
         # networks:\n\
         #   - name: uplink\n\
         #     role: consumer\n\
         #     address: dhcp\n\
         #     public: true\n\
         #   - name: office\n\
         #     role: provider\n\
         #     vlan: 10\n\
         #     address: 192.168.10.1/24\n\
         \n\
         # dns:\n\
         #   upstream: [9.9.9.9, 149.112.112.112]\n\
         \n\
         # users:\n\
         #   - name: ada\n\
         #     ssh_keys:\n\
         #       - ssh-ed25519 AAAA... ada@laptop\n\
         \n\
         # ssh:\n\
         #   reachable_from: [office]\n\
         #   users:\n\
         #     - name: ada\n\
         #       keys: declared\n\
         \n\
         # packages:\n\
         #   - htop\n\
         \n\
         # apps:\n\
         #   - name: wiki\n\
         #     description: The office's wiki\n\
         #     command: [/usr/bin/wiki]\n\
         #     isolated: false\n\
         #     port: 8080\n\
         #     reachable_from: [office]\n\
         \n\
         # The secrets the blocks name as vault:<entry> are in {name}.atomos.vault\n\
         # beside this file -- `atomos vault set <entry>` puts one in. How the machine\n\
         # opens it at boot:\n\
         # vault:\n\
         #   unlock: passphrase\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{named, template};
    use std::path::Path;

    #[test]
    fn a_name_is_made_of_the_directory_s_letters_and_digits() {
        assert_eq!(
            named(Path::new("/home/ada/Office-Gateway_2")).ok(),
            Some("officegateway2".to_owned())
        );
        assert!(
            named(Path::new("/home/ada/2fast")).is_err(),
            "a letter first"
        );
        assert!(named(Path::new("/home/ada/---")).is_err());
        assert!(named(Path::new("/")).is_err());
    }

    #[test]
    fn what_init_writes_is_a_configuration_that_builds() {
        // The name, and every other block a comment: a minimal, hardened
        // Debian that boots to a console.
        let written = template("office");
        let config = atomos_config::parse("office.atomos.yaml", &written).expect("it parses");
        assert_eq!(config.name.value, "office");
        assert!(config.apps.is_empty() && config.networks.is_empty());
    }
}
