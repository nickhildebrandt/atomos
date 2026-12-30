// SPDX-License-Identifier: Apache-2.0

//! The realiser of an aggregate's owner (decision 0275 point 4; roadmap
//! M3.140, M3.207): each aggregate's composer, a pure function of the
//! owner's parameters, what the tree holds where the owner writes and the
//! contributions its view hands it -- the accounts' first, which adds every
//! contributed account and group to the four account databases the tree
//! holds ([`crate::accounts_owner`]). An aggregate with no composer here is
//! refused by name.

use atomos_accounts::passwd;
use atomos_accounts::tables::{GROUP, GSHADOW, PASSWD, SHADOW, Tables};
use atomos_objects::{Aggregate, NormalPath, TreePath};

use crate::accounts_owner::{NO_HOME, databases, kept};
use crate::declaration::Resource;
use crate::identifiers::allocate;
use crate::realise::{Body, Entry, Patch, Refusal, View};
use crate::resource::{Account, Group, Mode, Owns};

/// The entries `owns` adds to the tree: its aggregate's composition.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an aggregate this crate has no composer of, and
/// the composer's own refusal.
pub(crate) fn realise(owns: &Owns, view: &mut dyn View) -> Result<Patch, Refusal> {
    match &owns.aggregate {
        Aggregate::Accounts => compose(owns, view),
        other => Err(Refusal::Unmet(format!(
            "the aggregate {other} has no composer among the realisers"
        ))),
    }
}

/// The four databases: what the tree holds -- each file read whole, with
/// its mode and owner, which it keeps -- and after it every contributed
/// group, every contributed account with a group of its own, and each
/// account joined to the groups it is a member of, all in the order of
/// their names, so that the bytes are the same in whatever order the
/// contributions come.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an owner that does not own the four databases or
/// whose parameters say no identifiers kept, databases that do not read, a
/// contribution of another kind, contributions whose identifiers cannot be
/// given ([`allocate`]), and a membership of a group the databases do not
/// hold.
fn compose(owns: &Owns, view: &mut dyn View) -> Result<Patch, Refusal> {
    let unmet = |why: String| Refusal::Unmet(why);
    if owns.paths != databases() {
        return Err(unmet(
            "the accounts' owner owns /etc/passwd, /etc/group, /etc/shadow and /etc/gshadow, \
             and these alone"
                .to_owned(),
        ));
    }
    let kept = kept(owns).map_err(|unkept| unmet(atomos_error::said(&unkept)))?;
    let (passwd, passwd_held) = had(view, PASSWD)?;
    let (group, group_held) = had(view, GROUP)?;
    let (shadow, shadow_held) = had(view, SHADOW)?;
    let (gshadow, gshadow_held) = had(view, GSHADOW)?;
    let held = [passwd_held, group_held, shadow_held, gshadow_held];
    let base = Tables::read(&passwd, &group, &shadow, &gshadow)
        .map_err(|unread| unmet(atomos_error::said(&unread)))?;
    let mut accounts: Vec<Account> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    for contribution in view.contributions(&Aggregate::Accounts) {
        match contribution {
            Resource::Account(account) => accounts.push(account),
            Resource::Group(group) => groups.push(group),
            // The owner's own claims are its own, read from its parameters
            // above.
            Resource::Owns(own) if own == *owns => {}
            other => {
                return Err(unmet(format!(
                    "{} is no contribution to the accounts",
                    other.canonical()
                )));
            }
        }
    }
    let allocation = allocate(&base, &kept, &accounts, &groups)
        .map_err(|unallocated| unmet(atomos_error::said(&unallocated)))?;
    let written = |unwritten| unmet(atomos_error::said(&unwritten));
    let mut tables = base;
    for (name, gid) in &allocation.groups {
        tables = tables.with_group(name.text(), *gid).map_err(written)?;
    }
    // Each account once, in the order of the names -- the allocation's,
    // which gave each its identifiers.
    accounts.sort();
    accounts.dedup();
    for (account, identifiers) in accounts.iter().zip(allocation.accounts.values()) {
        let name = account.name.text();
        tables = tables
            .with_group(name, identifiers.gid)
            .and_then(|tables| {
                tables.with_user(&passwd::Entry {
                    name,
                    password: "x",
                    uid: identifiers.uid,
                    gid: identifiers.gid,
                    // Its comment is its name: the field every tool shows
                    // and nothing parses.
                    gecos: name,
                    home: account.home.as_ref().map_or(NO_HOME, NormalPath::text),
                    shell: account.shell.text(),
                })
            })
            .map_err(written)?;
    }
    for account in &accounts {
        for group in &account.groups {
            tables = tables
                .joined(group.text(), account.name.text())
                .map_err(written)?;
        }
    }
    let mut patch = Patch::new();
    for ((path, text), had) in tables.files().into_iter().zip(held) {
        let (mode, uid, gid) = had.unwrap_or_else(|| made(path));
        let mode = Mode::new(mode).map_err(|invalid| unmet(atomos_error::said(&invalid)))?;
        patch = patch.with(
            NormalPath::from(TreePath::built(path.to_owned())),
            Entry {
                body: Body::File(text.as_bytes().to_vec()),
                mode,
                uid,
                gid,
            },
        )?;
    }
    Ok(patch)
}

/// The mode and the owner a database the tree had and keeps.
type Held = (u16, u32, u32);

/// The text of the database at `file` the tree holds -- empty where it has
/// none --, with the mode and the owner it has there: a database is
/// written back with what the base said of it, which for `/etc/shadow` is
/// Debian's `0640`, `root:shadow`.
///
/// # Errors
///
/// [`Refusal::Unmet`] for what is no file, or a file that is no text --
/// something the view has at the path and cannot hand whole among them,
/// which is never read as no database at all.
fn had(view: &mut dyn View, file: &str) -> Result<(String, Option<Held>), Refusal> {
    let path = NormalPath::from(TreePath::built(file.to_owned()));
    match view.entry(&path) {
        None if view.path(&path).is_none() => Ok((String::new(), None)),
        Some(Entry {
            body: Body::File(bytes),
            mode,
            uid,
            gid,
        }) => String::from_utf8(bytes)
            .map(|text| (text, Some((mode.bits(), uid, gid))))
            .map_err(|_| {
                Refusal::Unmet(format!("{file} is no text, and an account database is one"))
            }),
        None | Some(_) => Err(Refusal::Unmet(format!(
            "{file} is no file, and an account database is one"
        ))),
    }
}

/// The mode and the owner of a database the tree had not: root's, every
/// account's to read where it names accounts and groups, and root's and
/// its group's alone where it would hold passwords.
fn made(file: &str) -> Held {
    if file == PASSWD || file == GROUP {
        (0o644, 0, 0)
    } else {
        (0o640, 0, 0)
    }
}
