// SPDX-License-Identifier: Apache-2.0

//! The realiser of an aggregate's owner (decision 0275 point 4; roadmap
//! M3.140): each aggregate's composer, a pure function of the owner's
//! parameters and the contributions its view hands it -- the accounts'
//! first, which writes the four account databases from the base's fixed
//! table the owner carries ([`crate::accounts_owner`]) and every
//! contribution. An aggregate with no composer here is refused by name.

use atomos_accounts::sysusers::{self, Declaration, Primary, User};
use atomos_objects::{Aggregate, NormalPath, TreePath};

use crate::accounts_owner::{NO_HOME, databases, table};
use crate::declaration::Resource;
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

/// The four databases `owns` and the contributions the view hands make,
/// each root's: `/etc/passwd` and `/etc/group` `0644`, the shadow files
/// `0000`, the shadow files' dates the day of the build's
/// `SOURCE_DATE_EPOCH`.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an owner that does not own the four databases or
/// carries no table, a contribution of another kind, one whose identifiers
/// the view does not give, and contributions that do not make one set of
/// accounts with the table: a name made twice, an identifier given twice,
/// a membership of a group nothing makes.
fn compose(owns: &Owns, view: &mut dyn View) -> Result<Patch, Refusal> {
    let unmet = |why: String| Refusal::Unmet(why);
    if owns.paths != databases() {
        return Err(unmet(
            "the accounts' owner owns /etc/passwd, /etc/group, /etc/shadow and /etc/gshadow, \
             and these alone"
                .to_owned(),
        ));
    }
    let (mut declarations, _) =
        table(owns).map_err(|untabled| unmet(atomos_error::said(&untabled)))?;
    let mut accounts: Vec<Account> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    for contribution in view.contributions(&Aggregate::Accounts) {
        match contribution {
            Resource::Account(account) => accounts.push(account),
            Resource::Group(group) => groups.push(group),
            // The owner's own claims are its table's, read from its
            // parameters above.
            Resource::Owns(own) if own == *owns => {}
            other => {
                return Err(unmet(format!(
                    "{} is no contribution to the accounts",
                    other.canonical()
                )));
            }
        }
    }
    accounts.sort();
    groups.sort();
    for group in &groups {
        let gid = view.group(&group.name).ok_or_else(|| {
            unmet(format!(
                "the accounts' owner gave {} no identifier",
                group.name
            ))
        })?;
        declarations.push(Declaration::Group {
            name: group.name.text().to_owned(),
            gid,
        });
    }
    let mut members = Vec::new();
    for account in &accounts {
        let name = account.name.text().to_owned();
        let identifiers = view.account(&account.name).ok_or_else(|| {
            unmet(format!(
                "the accounts' owner gave {} no identifiers",
                account.name
            ))
        })?;
        if identifiers.gid != identifiers.uid {
            declarations.push(Declaration::Group {
                name: name.clone(),
                gid: identifiers.gid,
            });
        }
        declarations.push(Declaration::User(User {
            name: name.clone(),
            uid: identifiers.uid,
            group: Primary::Own,
            gecos: None,
            home: Some(
                account
                    .home
                    .as_ref()
                    .map_or(NO_HOME, NormalPath::text)
                    .to_owned(),
            ),
            shell: Some(account.shell.text().to_owned()),
            locked: false,
        }));
        members.extend(account.groups.iter().map(|group| Declaration::Member {
            user: name.clone(),
            group: group.text().to_owned(),
        }));
    }
    declarations.extend(members);
    let resolved = sysusers::Accounts::resolve(&declarations).map_err(|unresolved| {
        unmet(format!(
            "the base's table and the contributions do not make one set of accounts: {}",
            atomos_error::said(&unresolved)
        ))
    })?;
    let written = resolved.databases(view.source_date());
    let mut patch = Patch::new();
    for (path, mode, text) in written.files() {
        // `systemd-sysusers`' modes, 0644 and 0000: four octal digits.
        let bits = u16::try_from(mode).unwrap_or(u16::MAX);
        let mode = Mode::new(bits).map_err(|invalid| unmet(atomos_error::said(&invalid)))?;
        patch = patch.with(
            NormalPath::from(TreePath::built(path.to_owned())),
            Entry {
                body: Body::File(text.as_bytes().to_vec()),
                mode,
                uid: 0,
                gid: 0,
            },
        )?;
    }
    Ok(patch)
}
