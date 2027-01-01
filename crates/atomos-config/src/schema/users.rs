// SPDX-License-Identifier: Apache-2.0

//! Accounts, their groups and their SSH keys.
//!
//! Keys go into the image at build time, because the root filesystem is
//! immutable. That is not a limitation to work around: it is what makes
//! slipping a key in afterwards impossible (master prompt section 20).
//!
//! There is no password field, and there will not be one. Password
//! authentication does not exist on these systems.
//!
//! ## A service user is declared here too
//!
//! An account a service runs as is an account, so it is declared where accounts
//! are declared ([§11c]) — with one line saying what kind it is, and the module
//! that runs the service naming it. What that one line means is decided once
//! ([§12b]): a system id, a group of its own, no password, no shell, no home, and
//! nothing that could log in. The check step refuses the fields that would
//! contradict it rather than quietly ignoring them.
//!
//! [§11c]: ../../../../CONTRIBUTING.md
//! [§12b]: ../../../../CONTRIBUTING.md

use std::collections::BTreeMap;

use atomos_graph::{Graph, Relation};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One account.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    /// Login name.
    pub name: Spanned<String>,

    /// Supplementary groups. The user's own group is created regardless.
    #[serde(default)]
    pub groups: Vec<Spanned<String>>,

    /// Login shell: a person's choice, written for every person (decision
    /// 0100), and never for a service account, which has none.
    #[serde(default)]
    pub shell: Option<Spanned<String>>,

    /// Whether this account exists for a service rather than for a person.
    ///
    /// One line, and six consequences that are not negotiable (§12b): a system
    /// id, a group of its own containing only it, no password, no login shell,
    /// no home directory, and nothing anywhere that would let anybody in. The
    /// point of the marker is that nobody assembles those by hand. Written
    /// on every account (decision 0100): a person or a program is a fact,
    /// and taking it for a person's gave the account the more rights.
    pub service: Spanned<bool>,

    /// The id the account has (Q-125, amended 2026-12-24). It may be
    /// written on any account; it is needed where the one its name leads to
    /// would be another declared account's too. A fact, the number its files on a pool or a mount carry. Absent,
    /// the id is the one its name leads to; two accounts that would share
    /// one are refused, naming both, and never given another, so that no
    /// other account the file declares, removes or renames moves it. One an
    /// account the image already has holds is refused by the build where a
    /// pool or a mount keeps files that outlive the image; and once a build
    /// gave it, the project's lock list keeps it.
    #[serde(default)]
    pub uid: Option<Spanned<u32>>,
}

impl Described for User {
    const BLOCK: &'static Block = {
        let (name, groups, shell, service, uid) = match None::<&Self> {
            Some(Self {
                name,
                groups,
                shell,
                service,
                uid,
            }) => (
                Some(name),
                Some(groups),
                Some(shell),
                Some(service),
                Some(uid),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "User",
            help: "One account.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the account's name"),
                    "Login name.",
                ),
                Field::of(
                    groups,
                    "groups",
                    Kind::Opening,
                    Absence::Nothing("none: the account is let into no group's files or programs"),
                    "Supplementary groups. The user's own group is created regardless.",
                ),
                Field::of(
                    shell,
                    "shell",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on a person's account; /bin/bash is recommended; \
                            refused on a service account, which has none",
                    ),
                    "Login shell: a person's choice, written for every person (decision 0100), and \
                        never for a service account, which has none.",
                )
                .recommending(crate::choices::recommended_shell),
                Field::of(
                    service,
                    "service",
                    Kind::Fact,
                    Absence::Refused(
                        "a person's account or a program's, a fact; taken for a person's, an \
                            account had the more rights (decision 0100)",
                    ),
                    "Whether this account exists for a service rather than for a person. One line, \
                        and six consequences that are not negotiable (\u{a7}12b): a system id, a \
                        group of its own containing only it, no password, no login shell, no home \
                        directory, and nothing anywhere that would let anybody in. The point of \
                        the marker is that nobody assembles those by hand. Written on every \
                        account (decision 0100): a person or a program is a fact, and taking it \
                        for a person's gave the account the more rights.",
                ),
                Field::of(
                    uid,
                    "uid",
                    Kind::Fact,
                    Absence::Derived("the id its name leads to"),
                    "The id the account has (Q-125, amended 2026-12-24): a fact, the number \
                        its files on a pool or a mounted home carry, needed where the one its \
                        name leads to would be another declared account's too. Two accounts \
                        that would share one are refused, naming both, and never given another; \
                        once a build gave it, the project's lock list keeps it.",
                ),
            ],
        }
    };
}

/// The shell of an account that logs in nowhere: a service account's.
pub const NOLOGIN: &str = "/usr/sbin/nologin";

/// Where people's homes are: `/home/<name>`, made by the build for every
/// person, and none for a service account.
pub const HOMES: &str = "/home";

/// The mode of a person's home, wherever it is made -- by the build in the
/// image, or given at every start where a filesystem holds it: the
/// person's alone, as nobody else reads what a person keeps, and OpenSSH
/// refuses a wider one anyway.
pub const HOME_MODE: u32 = 0o700;

/// The home of the person whose account is `name`, under [`HOMES`]: the one
/// place a home is said, for [`User::home`] and for an account the build
/// makes by its name alone.
#[must_use]
pub fn home_of(name: &str) -> String {
    format!("{HOMES}/{name}")
}

impl User {
    /// The shell the account logs in with: a person's written one, and
    /// [`NOLOGIN`] for a service account, which writes none.
    #[must_use]
    pub fn login_shell(&self) -> &str {
        self.shell.as_ref().map_or(NOLOGIN, |s| &s.value)
    }

    /// Whether this account is a service's rather than a person's.
    #[must_use]
    pub fn is_a_service(&self) -> bool {
        self.service.value
    }

    /// Its home: a person's, under [`HOMES`]; a service account has none.
    #[must_use]
    pub fn home(&self) -> Option<String> {
        (!self.is_a_service()).then(|| home_of(&self.name.value))
    }
}

atomos_error::error! {
    /// Accounts that each join the group of the next, and the last the first's:
    /// an account is made after the one whose group it joins, so none of them
    /// can be made first.
    #[derive(Debug, Clone)]
    pub struct Circles<'c> {
        /// Each circle by its shortest way round from its first declared
        /// account: each account on it, and the entry of its groups that names
        /// the next.
        pub circles: Vec<Vec<(&'c User, &'c Spanned<String>)>>,
    }
}

impl std::fmt::Display for Circles<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { circles } = self;
        write!(formatter, "{}", in_words(circles))
    }
}

/// Circles in words: each account joining the next one's group, the
/// circles one after another.
fn in_words(circles: &[Vec<(&User, &Spanned<String>)>]) -> String {
    circles
        .iter()
        .map(|circle| {
            circle
                .iter()
                .map(|(user, group)| format!("{} joins the group {}", user.name.value, group.value))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The accounts in an order they can be made in: one that joins the group
/// of another declared account after that account, whose group it is --
/// each as soon as it can be, and as declared among those that can be made
/// at once. One graph of the one dependency model's ([`atomos_graph`],
/// decision 0159): the check that refuses a circle and the build that makes
/// the accounts read the same order.
///
/// # Errors
///
/// [`Circles`], every circle with every account on it, where accounts join
/// each other's groups round.
pub fn in_order(users: &[User]) -> Result<Vec<&User>, Circles<'_>> {
    let mut places: BTreeMap<&str, usize> = BTreeMap::new();
    for (place, user) in users.iter().enumerate() {
        places.entry(user.name.value.as_str()).or_insert(place);
    }
    // An account comes after each other declared account whose group it
    // joins, for that entry of its groups; its own group is its own.
    let mut joins = Vec::new();
    for (place, user) in users.iter().enumerate() {
        for (entry, group) in user.groups.iter().enumerate() {
            if let Some(&theirs) = places.get(group.value.as_str())
                && theirs != place
            {
                joins.push((place, Relation::OrderedAfter, theirs, entry));
            }
        }
    }
    let graph = Graph::of_edges(0..users.len(), joins);
    let order = graph.order(Relation::orders).map_err(|cyclic| Circles {
        circles: cyclic
            .cycles
            .iter()
            .map(|cycle| {
                cycle
                    .path
                    .iter()
                    .map(|join| (&users[*join.from], &users[*join.from].groups[*join.reason]))
                    .collect()
            })
            .collect(),
    })?;
    Ok(order.iter().map(|node| &users[graph[node]]).collect())
}

/// Check every declared account.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, users: &[User]) -> Result<(), Error> {
    let mut seen: Vec<&str> = Vec::with_capacity(users.len());
    for user in users {
        validate_name(path, &user.name)?;
        if seen.contains(&user.name.value.as_str()) {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&user.name),
                field: "users.name".to_owned(),
                problem: "declared twice".to_owned(),
                expected: "each account named once".to_owned(),
                found: format!("{:?} again", user.name.value),
                remedy: "merge the two entries; the second would otherwise silently win".to_owned(),
            }
            .at());
        }
        seen.push(&user.name.value);

        for group in &user.groups {
            validate_group(path, group)?;
        }
        super::once(path, &user.groups, "users.groups", "group")?;
        if let Some(shell) = &user.shell {
            validate_shell(path, shell)?;
        }
        validate_uid(path, user)?;
    }
    Ok(())
}

/// A written id in the account's own range: a person's among the persons',
/// a service account's in the system range -- the one thing the system
/// treats differently by an id.
fn validate_uid(path: &str, user: &User) -> Result<(), Error> {
    let Some(uid) = &user.uid else {
        return Ok(());
    };
    let range = crate::accounts::range_of(user);
    if range.contains(&uid.value) {
        return Ok(());
    }
    let kind = if user.is_a_service() {
        "a service account's"
    } else {
        "a person's"
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(uid),
        field: "users.uid".to_owned(),
        problem: format!("outside {kind} ids"),
        expected: format!("an id from {} to {}", range.start, range.end - 1),
        found: uid.value.to_string(),
        remedy: format!(
            "{kind} id is one of {} to {}: the system tells a person from a service by it",
            range.start,
            range.end - 1
        ),
    }
    .at())
}

/// A name by the one grammar, at most 32 characters, which `useradd` takes;
/// a group it joins keeps the system's own spelling (`_ssh` is Debian's).
fn validate_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    if name.value == "root" {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(name),
            field: "users.name".to_owned(),
            problem: "root is the account every image already has".to_owned(),
            expected: "an account of its own for each person or service".to_owned(),
            found: "\"root\"".to_owned(),
            remedy: "name the person; an account for root itself is not declared, and root \
                     logs in over SSH only where the ssh block names it, by the key the build \
                     makes it (`keys: [generate]`)"
                .to_owned(),
        }
        .at());
    }
    super::units::named(
        path,
        "users.name",
        name,
        super::units::ACCOUNT_NAME,
        "is an account's login name",
    )
}

/// The group a graphics card's primary node is opened by, besides root
/// (Debian's `video`, which opens cameras' V4L2 nodes and framebuffer
/// devices too): no account joins it, a person's or a service's, since a
/// process of it that becomes DRM's master whenever no session holds the
/// card reads every session's framebuffers (decision 0293, rule 1).
const CARDS_GROUP: &str = "video";

/// That `group` is a group's name by Debian's rule for a system account or
/// group (`SYS_NAME_REGEX`): the groups a person joins are the image's own,
/// base-passwd's or a package's, made by that rule -- `_ssh` among them.
fn validate_group(path: &str, group: &Spanned<String>) -> Result<(), Error> {
    if group.value == CARDS_GROUP {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(group),
            field: "users.groups".to_owned(),
            problem: "the video group opens every graphics card's primary node, which no \
                      account is granted, a person's or a service's: a process of it becomes \
                      DRM's master whenever no session holds the card and reads every \
                      session's framebuffers (decision 0293, rule 1); it opens every \
                      camera's V4L2 node (/dev/video*) and every framebuffer device \
                      (/dev/fb*) as well"
                .to_owned(),
            expected: "a group that grants no graphics card, camera or framebuffer device"
                .to_owned(),
            found: format!("{:?}", group.value),
            remedy: "leave it out: a session's compositor draws on the card logind hands it, \
                     and an app draws on the GPU's render node, which the person in front \
                     opens without a group; a service that records from a camera takes it \
                     from PipeWire, never from /dev/video* (Q-593, decision 0223)"
                .to_owned(),
        }
        .at());
    }
    if atomos_accounts::name::Rule::System.admits(&group.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(group),
        field: "users.groups".to_owned(),
        problem: "not a usable group name".to_owned(),
        expected: "the same shape as a login name".to_owned(),
        found: format!("{:?}", group.value),
        remedy: "give the group name, not a numeric id".to_owned(),
    }
    .at())
}

/// Key types a person signs in with: Ed25519, on a FIDO2 security key or
/// not -- the `sshd` this project configures accepts these alone (the ssh
/// module's `PubkeyAcceptedAlgorithms`). Ed25519 first because it is what
/// people should use; on a security key because that is the strongest there
/// is -- the private key never leaves the token, and every login needs it
/// touched (Q-087).
const ACCEPTED_KEY_TYPES: &[&str] = &["ssh-ed25519", SECURITY_KEY];

/// The key type of a security key, which the ssh claims ask about.
pub(crate) const SECURITY_KEY: &str = "sk-ssh-ed25519@openssh.com";

/// Key types OpenSSH knows that sign nobody in here, each with why: `sshd`
/// on this machine is told to refuse every one.
///
/// Refused here rather than accepted and written: a key the check passed and
/// the server then refuses is a login that fails on the machine, with nothing
/// at build time saying why. Keys held in a TPM, a Secure Enclave, Windows
/// Hello or a PIV card are mostly of these: P-256 or RSA.
const REFUSED_KEY_TYPES: &[(&str, &str)] = &[
    (
        "ssh-rsa",
        "an RSA key, which atomos does not take for signing in: persons sign in with Ed25519 \
         alone, and whoever has an RSA key makes a new one (the owner's decision of \
         2026-12-24, D-20261224-0120-6)",
    ),
    (
        "ecdsa-sha2-nistp256",
        "an ECDSA key on P-256, which atomos does not take for signing in: Ed25519 alone \
         (Q-087, the owner's decision of 2026-12-23)",
    ),
    (
        "ecdsa-sha2-nistp384",
        "an ECDSA key on P-384, which atomos does not take for signing in: Ed25519 alone (Q-087)",
    ),
    (
        "ecdsa-sha2-nistp521",
        "an ECDSA key on P-521, which atomos does not take for signing in: Ed25519 alone (Q-087)",
    ),
    (
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "a security key's ECDSA key on P-256, which atomos does not take for signing in: a \
         security key signs in with its Ed25519 key (Q-087)",
    ),
    ("ssh-dss", "a DSA key, which OpenSSH itself no longer takes"),
];

/// What makes a key that signs in, said wherever a key is refused for its
/// type.
const MAKE_ONE: &str = "sign in with an Ed25519 key, made with `ssh-keygen -t ed25519`, or with a \
                        FIDO2 security key's Ed25519 key (`sk-ssh-ed25519`), made with \
                        `ssh-keygen -t ed25519-sk`, and give its .pub line here";

/// `<type> <base64> [comment]`, with a type a person signs in with.
///
/// A private key pasted here is called out by its kind rather than reported
/// as a malformed public key: it is a mistake with consequences, and the
/// message should say so. A key is what the one judgement of one takes for
/// a key ([`atomos_secret_patterns::private_key()`]); a value that only
/// names the words is no key, and is refused as the public key it is not.
pub(super) fn validate_ssh_key(
    path: &str,
    key: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let value = key.value.trim();

    if let Some(kind) = atomos_secret_patterns::private_key(value.as_bytes()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(key),
            field: field.to_owned(),
            problem: "this is a private key".to_owned(),
            expected: "a public key, as found in a .pub file".to_owned(),
            found: kind.to_string(),
            remedy: "the private key belongs on the machine you connect *from*, and it is now \
                     in this file and in your shell history; treat it as compromised and \
                     generate a new pair"
                .to_owned(),
        }
        .at());
    }

    // One line: `authorized_keys` is read a line at a time, so a newline inside
    // a key is a second line nothing here has checked -- options, another key,
    // a type this file is meant to refuse.
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(key),
            field: field.to_owned(),
            problem: "the key is more than one line".to_owned(),
            expected: "one key on one line, as a .pub file holds it".to_owned(),
            found: format!("{:?}", truncate(value, 40)),
            remedy: "give each key as its own entry in the list".to_owned(),
        }
        .at());
    }

    let mut parts = value.split_whitespace();
    let key_type = parts.next().unwrap_or_default();
    let body = parts.next().unwrap_or_default();

    let type_ok = ACCEPTED_KEY_TYPES.contains(&key_type);
    let body_ok = body.len() >= 16
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));

    if type_ok && body_ok {
        return Ok(());
    }
    let refused = REFUSED_KEY_TYPES
        .iter()
        .find(|(refused, _)| *refused == key_type)
        .map(|(_, why)| *why);
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(key),
        field: field.to_owned(),
        problem: match refused {
            Some(why) => why.to_owned(),
            None if type_ok => "the key body is not base64".to_owned(),
            None => format!("unknown key type {key_type:?}"),
        },
        expected: format!(
            "one of {}, then a base64 body",
            ACCEPTED_KEY_TYPES.join(", ")
        ),
        found: format!("{:?}", truncate(value, 40)),
        remedy: if refused.is_some() {
            MAKE_ONE.to_owned()
        } else {
            "paste the whole single line from the .pub file, including the type prefix".to_owned()
        },
    }
    .at())
}

fn validate_shell(path: &str, shell: &Spanned<String>) -> Result<(), Error> {
    // `/etc/passwd` ends a field at a colon and an account at a newline: a
    // shell with either in it would be read as more fields, or as an account
    // of its own -- one with an empty password field and whatever id it says.
    if shell.value.chars().any(|c| c == ':' || c.is_control()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(shell),
            field: "users.shell".to_owned(),
            problem: "a colon or a control character, which /etc/passwd reads as the end of a \
                      field or of an account"
                .to_owned(),
            expected: "an absolute path such as /bin/bash or /usr/sbin/nologin".to_owned(),
            found: format!("{:?}", truncate(&shell.value, 40)),
            remedy: "give the path of the program alone".to_owned(),
        }
        .at());
    }
    if shell.value.starts_with('/') && !shell.value.contains("..") {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(shell),
        field: "users.shell".to_owned(),
        problem: "not an absolute path".to_owned(),
        expected: "an absolute path such as /bin/bash or /usr/sbin/nologin".to_owned(),
        found: format!("{:?}", shell.value),
        remedy: "the shell is resolved by the kernel, which does not search a PATH".to_owned(),
    }
    .at())
}

fn truncate(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_owned();
    }
    let head: String = value.chars().take(limit).collect();
    format!("{head}...")
}

#[cfg(test)]
mod tests {
    use atomos_text_location::Location;
    use atomos_yaml::Spanned;

    use super::validate_group;

    // Technique: the names the rule's texts name and its length's boundary;
    // oracle: Debian's `SYS_NAME_REGEX` (adduser.conf(5)), as
    // `atomos_accounts::name::Rule::System` writes it.

    /// A group a person joins is named by Debian's rule for a system
    /// group: `_apt` and `nobody` are names, and so are 32 bytes, 33 not.
    #[test]
    fn a_group_s_name_is_debian_s_for_a_system_group() {
        let group = |name: &str| Spanned::new(name.to_owned(), Location::UNKNOWN);
        let longest = "a".repeat(32);
        for name in ["_apt", "nobody", longest.as_str()] {
            assert!(validate_group("p", &group(name)).is_ok(), "{name}");
        }
        for name in [
            format!("a{longest}"),
            "Sudo".to_owned(),
            "2wheel".to_owned(),
        ] {
            assert!(validate_group("p", &group(&name)).is_err(), "{name}");
        }
    }
}
