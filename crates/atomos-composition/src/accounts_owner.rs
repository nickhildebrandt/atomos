// SPDX-License-Identifier: Apache-2.0

//! The accounts' aggregate's owner (decision 0275 point 4; roadmap
//! M3.140): its resource, the base's table it carries, and what it claims
//! of the aggregate. Its composer is the realiser of its kind,
//! `realiser_owns`; an account's own entries are `realiser_account`'s.
//!
//! **One table.** The base's fixed accounts are the sysusers.d(5)
//! declarations its recipes install -- systemd's `basic.conf` among them
//! (decision 0026 as amended) -- and the owner carries them as its
//! parameters ([`owner`]), so that they stand in the catalogue as a
//! claimant of their own: `account:root`, `uid:0`, every group's `gid:`,
//! claimed by the owner, meet any contribution that claims them again
//! (the judgement over claimants decides what follows). The composer
//! writes the four databases from that table and every contribution, as
//! `systemd-sysusers --root` writes them
//! ([`atomos_accounts::sysusers::Accounts::databases`]): the base's
//! declarations first, then each contribution as a declaration of the same
//! kind with the identifiers the accounts' owner gave it
//! ([`crate::identifiers`]), read through the view -- `account:<name>`,
//! never the whole of passwd.
//!
//! What the composer decides and no contribution can: no account has a
//! password (`!*`, root's `!unprovisioned` as systemd writes it); an
//! account without a home of its own has `/nonexistent`, a path no service
//! can write into by accident; the shadow files are root's alone, `0000`.

use std::collections::{BTreeMap, BTreeSet};

use atomos_accounts::sysusers::{self, Declaration};
use atomos_objects::{Aggregate, Line, Name, NormalPath, Object, TreePath};

use crate::resource::{Form, Owns, Structured};

/// The key of the owner's parameters that holds the base's table.
const TABLE: &str = "table";

/// The home of an account that has none of its own: a path that does not
/// exist, as Debian's own system accounts carry -- a service whose home is
/// `/`, `systemd-sysusers`' default, could write there by accident.
pub(crate) const NO_HOME: &str = "/nonexistent";

/// The mode of every home: nobody else reads what a person or a service
/// keeps there, and OpenSSH refuses a wider one anyway.
pub const HOME: u16 = 0o700;

atomos_error::error! {
    /// Why a table is none the accounts' owner takes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Untabled {
        /// A line that is no fixed declaration.
        #[error("the base's table of accounts does not read")]
        Read(#[source] sysusers::Refused),
        /// Declarations that do not make one set of accounts.
        #[error("the base's table of accounts does not make one set of accounts")]
        Resolve(#[source] sysusers::Unresolved),
        /// A line no line of the vocabulary holds, or parameters that are no
        /// table.
        #[error("the accounts' owner's parameters are no table of declarations")]
        Parameters,
    }
}

/// The owner of the accounts' aggregate, writing the four account
/// databases from the base's fixed table `table` -- the sysusers.d(5)
/// files of the base, read in the order of their names, one after
/// another -- and every contribution.
///
/// The table is carried as its declarations' lines, a tab as the blank
/// `systemd-sysusers` reads it as, comments and empty lines left out.
///
/// # Errors
///
/// [`Untabled`] for a table that does not read, or does not make one set
/// of accounts with fixed identifiers.
pub fn owner(table: &str) -> Result<Owns, Untabled> {
    let declarations = sysusers::read(table).map_err(Untabled::Read)?;
    sysusers::Accounts::resolve(&declarations).map_err(Untabled::Resolve)?;
    let lines = table
        .lines()
        .filter(|line| {
            let line = line.trim_start_matches([' ', '\t']);
            !line.is_empty() && !line.starts_with('#')
        })
        .map(|line| {
            // A tab is a blank to `systemd-sysusers`, and no field it
            // takes holds one.
            let line = Line::read(&line.replace('\t', " ")).map_err(|_| Untabled::Parameters)?;
            Structured::new(Form::Text(line)).map_err(|_| Untabled::Parameters)
        })
        .collect::<Result<Vec<_>, _>>();
    let list = Structured::new(Form::List(lines?)).map_err(|_| Untabled::Parameters)?;
    let key = Line::read(TABLE).map_err(|_| Untabled::Parameters)?;
    let map = Form::Map(BTreeMap::from([(key, list)]));
    let parameters = Structured::new(map).map_err(|_| Untabled::Parameters)?;
    Ok(Owns {
        aggregate: Aggregate::Accounts,
        paths: databases(),
        parameters,
    })
}

/// The four account databases, where the owner writes them.
pub(crate) fn databases() -> BTreeSet<NormalPath> {
    ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"]
        .into_iter()
        .map(|path| NormalPath::from(TreePath::built(path.to_owned())))
        .collect()
}

/// The base's table `owns` carries ([`owner`]): its declarations, and the
/// accounts they make.
///
/// # Errors
///
/// [`Untabled`] for parameters that hold no table, or one that does not
/// read or resolve.
pub fn table(owns: &Owns) -> Result<(Vec<Declaration>, sysusers::Accounts), Untabled> {
    let Form::Map(entries) = owns.parameters.form() else {
        return Err(Untabled::Parameters);
    };
    let Some(Form::List(lines)) = entries
        .iter()
        .find(|(key, _)| key.text() == TABLE)
        .map(|(_, value)| value.form())
    else {
        return Err(Untabled::Parameters);
    };
    let mut text = String::new();
    for line in lines {
        let Form::Text(line) = line.form() else {
            return Err(Untabled::Parameters);
        };
        text.push_str(line.text());
        text.push('\n');
    }
    let declarations = sysusers::read(&text).map_err(Untabled::Read)?;
    let accounts = sysusers::Accounts::resolve(&declarations).map_err(Untabled::Resolve)?;
    Ok((declarations, accounts))
}

/// The names `owns`'s table makes, with their identifiers: what the owner
/// claims of the aggregate beside composing it -- every account and its
/// user identifier, every group and its group identifier, every
/// membership -- or nothing where it carries no table, which its composer
/// refuses.
pub(crate) fn claimed(owns: &Owns) -> Vec<Object> {
    let Ok((declarations, accounts)) = table(owns) else {
        return Vec::new();
    };
    // Every name sysusers.d(5) takes is a name of the vocabulary.
    let named = |name: &str| Name::read(name).ok();
    let mut objects = Vec::new();
    for user in accounts.users() {
        objects.extend(named(user.name).map(Object::Account));
        objects.push(Object::Uid(user.id));
    }
    for group in accounts.groups() {
        objects.extend(named(group.name).map(Object::Group));
        objects.push(Object::Gid(group.id));
    }
    for declaration in &declarations {
        if let Declaration::Member { user, group } = declaration
            && let (Some(account), Some(group)) = (named(user), named(group))
        {
            objects.push(Object::Member { group, account });
        }
    }
    objects
}
