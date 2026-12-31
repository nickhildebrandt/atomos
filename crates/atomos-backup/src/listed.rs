// SPDX-License-Identifier: Apache-2.0

//! What the image tells the backup's programs, read as the build writes it
//! (crates/atomos-modules/src/backup/mod.rs): each pool's datasets
//! ([`DATASETS`](atomos_backup_moment::keeping::DATASETS)), the settings
//! ([`SETTINGS`](atomos_backup_moment::keeping::SETTINGS)), the pool's
//! restore order ([`ORDERS`](atomos_backup_moment::keeping::ORDERS)) and the
//! signers ([`ALLOWED_SIGNERS`](atomos_backup_moment::keeping::ALLOWED_SIGNERS)).

use atomos_backup_moment::keeping::NAMESPACE;

/// A dataset of a pool's list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Its name below the pool's root.
    pub(crate) name: String,
    /// Where it is mounted.
    pub(crate) path: String,
    /// Whether the pool's key opens it -- a restore puts it back and it
    /// holds a moment marker -- rather than the early key.
    pub(crate) pool_key: bool,
}

/// The datasets `text`, a pool's list, names: a line each, `<name> <path>
/// <pool|early>`; an empty line and a comment passed over.
///
/// # Errors
///
/// The first line that is none, said.
pub(crate) fn datasets(text: &str) -> Result<Vec<Listed>, String> {
    let mut listed = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split(' ').collect();
        let pool_key = match words.as_slice() {
            [_, _, "pool"] => true,
            [_, _, "early"] => false,
            _ => return Err(format!("{line:?} is no line of a pool's datasets")),
        };
        listed.push(Listed {
            name: words[0].to_owned(),
            path: words[1].to_owned(),
            pool_key,
        });
    }
    Ok(listed)
}

/// The setting `name` of `text`, the settings: the value of its line
/// `<name>=<value>`.
pub(crate) fn setting<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
}

/// A pool's restore order as the image carries it: `restore <order>
/// <moment|newest>` or `confirm <order>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Carried {
    /// A restore, named `order`.
    Restore(String),
    /// A confirmation of the restore `order`.
    Confirm(String),
}

/// The order `text`, a pool's file of its order, carries.
///
/// # Errors
///
/// Its line, where it is no order.
pub(crate) fn carried(text: &str) -> Result<Carried, String> {
    let line = text.lines().next().unwrap_or_default();
    match line.split(' ').collect::<Vec<_>>().as_slice() {
        ["restore", order, _] => Ok(Carried::Restore((*order).to_owned())),
        ["confirm", order] => Ok(Carried::Confirm((*order).to_owned())),
        _ => Err(format!("{line:?} is no restore order")),
    }
}

/// The public key `text`, the allowed signers, names for `machine`'s
/// signatures of the backup's: its line `<machine> namespaces="<namespace>"
/// <key>`, as the build writes it.
pub(crate) fn signer<'a>(text: &'a str, machine: &str) -> Option<&'a str> {
    let namespaces = format!("namespaces=\"{NAMESPACE}\" ");
    text.lines().find_map(|line| {
        line.strip_prefix(machine)?
            .strip_prefix(' ')?
            .strip_prefix(namespaces.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::{Carried, Listed, carried, datasets, setting, signer};

    /// Partition: a dataset of each key, a comment and an empty line.
    /// Oracle: the list's lines as the build writes them.
    #[test]
    fn a_pool_s_list_is_read_line_by_line() {
        assert_eq!(
            datasets("# made by atomos\n\nsrv /srv pool\natomos-journal /var/log/journal early\n"),
            Ok(vec![
                Listed {
                    name: "srv".to_owned(),
                    path: "/srv".to_owned(),
                    pool_key: true,
                },
                Listed {
                    name: "atomos-journal".to_owned(),
                    path: "/var/log/journal".to_owned(),
                    pool_key: false,
                },
            ])
        );
    }

    /// Partition: a line of another key, and one of too few words.
    #[test]
    fn a_line_no_list_has_is_refused() {
        for line in ["srv /srv vault", "srv /srv"] {
            assert_eq!(
                datasets(line),
                Err(format!("{line:?} is no line of a pool's datasets"))
            );
        }
    }

    /// Partition: a setting there, one not, one whose name begins
    /// another's.
    #[test]
    fn a_setting_is_its_line_s_value() {
        let text = "machine=files\nkeep=14\nkeeper=no\n";
        assert_eq!(setting(text, "machine"), Some("files"));
        assert_eq!(setting(text, "keep"), Some("14"));
        assert_eq!(setting(text, "hub"), None);
    }

    /// Partition: each kind of order, and a line of neither.
    #[test]
    fn a_carried_order_is_read() {
        assert_eq!(
            carried("restore 20261229T101010Z newest\n"),
            Ok(Carried::Restore("20261229T101010Z".to_owned()))
        );
        assert_eq!(
            carried("confirm 20261229T101010Z"),
            Ok(Carried::Confirm("20261229T101010Z".to_owned()))
        );
        assert_eq!(
            carried("undo 1"),
            Err("\"undo 1\" is no restore order".to_owned())
        );
        assert_eq!(carried(""), Err("\"\" is no restore order".to_owned()));
    }

    /// Partition: the machine's line, another machine's, and one of
    /// another namespace.
    #[test]
    fn a_machine_s_signer_is_its_line_s_key() {
        let text = "keeper namespaces=\"atomos-backup\" ssh-ed25519 AAAAone\n\
                    files namespaces=\"git\" ssh-ed25519 AAAAgit\n\
                    files namespaces=\"atomos-backup\" ssh-ed25519 AAAAtwo\n";
        assert_eq!(signer(text, "files"), Some("ssh-ed25519 AAAAtwo"));
        assert_eq!(signer(text, "keeper"), Some("ssh-ed25519 AAAAone"));
        assert_eq!(signer(text, "printer"), None);
    }
}
