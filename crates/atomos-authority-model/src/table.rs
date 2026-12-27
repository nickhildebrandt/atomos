// SPDX-License-Identifier: Apache-2.0

//! The authority's table: the image's actions, the administrators'
//! accounts and the rules, compiled at build ([`compile`]) from the image's
//! actions' files, its packages' rules files, its `/etc/passwd` and
//! `/etc/group`, and what the project declares -- the administrators the
//! signed list names for the machine, its persons, its groups and its
//! ordinary actions -- written as JSON ([`Table::json`]) to its place on
//! the verified root, and read by the authority at its start ([`read`]):
//! one format between the two, and no XML at run time.
//!
//! **The build fails** on an actions' file that does not read, on an action
//! two files declare, on an action's owner, an administrator or a person
//! that no account of the image is, on a package's rules file that is no
//! declarative form ([`crate::script`]), on one that authorises an action
//! that grants root for anybody but the administrators, on one that keys on
//! a group the project does not declare, and on an action no row
//! classifies that a person who is no administrator could be granted, by
//! its defaults, a rule or an action that implies it ([`crate::rights`]).
//! Compiling the same files in another order gives the same table: the
//! actions are kept by their identifier, and a duplicate is refused
//! whichever file came first.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::action::{self, Action, Implicit, Standing};
use crate::decide;
use crate::policy;
use crate::rights::{
    self, ADMINISTRATIVE, Condition, DECIDED, DESKTOP, Decided, Detail, ORDINARY, Ordinary,
    ROOT_GRANTING, Rule, Whom,
};
use crate::script;

/// Where the image's build lays the table ([`compile`]), on the verified
/// root: the authority's one argument, as its unit names it.
pub const LAID: &str = "/usr/lib/atomos-authority/table.json";

/// Where an image's packages lay their actions' files (polkit(8),
/// "DECLARING ACTIONS"), which the table is compiled from.
pub const ACTIONS: &str = "/usr/share/polkit-1/actions";

/// Where an image's packages lay their rules files, and where an
/// administrator's would be (polkit(8), "AUTHORIZATION RULES"), which the
/// table is compiled from.
pub const RULES: [&str; 2] = ["/usr/share/polkit-1/rules.d", "/etc/polkit-1/rules.d"];

/// The table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
    /// Every action, by its identifier.
    pub actions: BTreeMap<String, Action>,
    /// The uids of the administrators' accounts on the machine: those
    /// holding `full` there in the signed list (decision 0096).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub administrators: BTreeSet<u32>,
    /// The uids of those administrators for whom the signed list declares
    /// the prompt's absence (Q-364): each one of [`Table::administrators`],
    /// whose own challenge is met without a question
    /// ([`crate::decide::unprompted`]).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unprompted: BTreeSet<u32>,
    /// The rules decided elsewhere whose accounts the image has, in
    /// [`DECIDED`]'s order, then the packages' in their files' order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
}

/// What a table is compiled from.
#[derive(Debug, Clone, Copy)]
pub struct Sources<'a> {
    /// The image's actions' files, each by its name and its bytes.
    pub policies: &'a [(&'a str, &'a [u8])],
    /// The packages' rules files, each by its name and its bytes.
    pub scripts: &'a [(&'a str, &'a [u8])],
    /// The image's `/etc/passwd`.
    pub passwd: &'a str,
    /// The image's `/etc/group`.
    pub group: &'a str,
    /// The accounts of the administrators who hold `full` on the machine.
    pub administrators: &'a [&'a str],
    /// The accounts of those administrators for whom the signed list
    /// declares the prompt's absence (Q-364), each one of
    /// [`Sources::administrators`].
    pub unprompted: &'a [&'a str],
    /// The accounts of the image's persons, as the project declares them:
    /// whose session units the login daemon starts.
    pub persons: &'a [&'a str],
    /// The groups the project declares, which a package's rule may key on.
    pub groups: &'a [&'a str],
    /// The image's own ordinary actions, beside [`ORDINARY`].
    pub ordinary: &'a [Ordinary<'a>],
}

/// Why a table could not be compiled, or does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An actions' file that does not read.
    #[error("the actions' file {file} does not read")]
    Policy {
        /// The file.
        file: String,
        /// Why.
        #[source]
        why: policy::Error,
    },
    /// An action two files declare.
    #[error("{action} is declared by both {first} and {second}")]
    Duplicate {
        /// The action.
        action: String,
        /// The file read first.
        first: String,
        /// The other.
        second: String,
    },
    /// An action's owner that is no account of the image's.
    #[error("{action}'s owner {owner} is no account of the image's")]
    Owner {
        /// The action.
        action: String,
        /// The account named.
        owner: String,
    },
    /// An administrator of the machine that is no account of the image's.
    #[error("the administrator's account {0} is no account of the image's")]
    Administrator(String),
    /// An account declared without the prompt that is no administrator's
    /// on the machine.
    #[error(
        "{0} is declared without the prompt, and is no administrator holding full on the machine"
    )]
    Unprompted(String),
    /// A person that is no account of the image's, or is root.
    #[error("the person {0} is no account of the image's that a person holds")]
    Person(String),
    /// A rules file that is no declarative form.
    #[error("the rules file {file} is not translated")]
    Script {
        /// The file.
        file: String,
        /// Why.
        #[source]
        why: script::Error,
    },
    /// A package's rule that would authorise an action granting root.
    #[error(
        "the rules file {file} authorises {action}, which grants root: only the project's \
         administrators holding full become root"
    )]
    RootGranting {
        /// The file.
        file: String,
        /// The action, or the beginning of the actions, it names.
        action: String,
    },
    /// A package's rule keyed on a group the project does not declare.
    #[error(
        "the rules file {file} grants {action} to the group {group}, which the project \
         declares not: a group's members are the project's to name"
    )]
    Group {
        /// The file, which its package ships.
        file: String,
        /// The action, or the beginning of the actions, its rule names.
        action: String,
        /// The group.
        group: String,
    },
    /// An action a person who is no administrator could be granted, on no
    /// row of the classification.
    #[error(
        "{action}, which a person who is no administrator is granted by {by}, is classified \
         neither root-granting nor ordinary"
    )]
    Unclassified {
        /// The action.
        action: String,
        /// What grants it: its defaults, or a rule's reason.
        by: String,
    },
    /// An action on no row of the classification that a person who is no
    /// administrator could be granted through an action that implies it.
    #[error(
        "{action}, implied by {implying}, which a person who is no administrator is granted by \
         {by}, is classified neither root-granting nor ordinary"
    )]
    Implied {
        /// The action.
        action: String,
        /// The action that implies it.
        implying: String,
        /// What grants the implying action: its defaults, or a rule's
        /// reason.
        by: String,
    },
    /// An ordinary row that names an action granting root.
    #[error("{0} is classified ordinary, and grants root")]
    Twice(String),
    /// A table that could not be written as JSON.
    #[error("the authority's table could not be written as JSON")]
    Written(#[source] atomos_json::Error),
    /// A table that is no JSON of the table's form.
    #[error("the authority's table is no JSON of its form")]
    Json(#[source] atomos_json::Error),
    /// A table naming an action by no action's identifier.
    #[error("the authority's table names the action {0:?}, which is no identifier")]
    Identifier(String),
}

/// What the image declares of its accounts and groups, by name.
struct Named<'a> {
    /// Every account, its uid.
    accounts: BTreeMap<&'a str, u32>,
    /// Every group, its gid.
    groups: BTreeMap<&'a str, u32>,
    /// The groups the project declares.
    declared: &'a [&'a str],
}

/// The rule `translated` from `file` is, its accounts resolved; none where
/// the image lacks one of them -- it grants nobody.
///
/// # Errors
///
/// [`Error::Group`] for a group the project does not declare,
/// [`Error::RootGranting`] for a rule that authorises an action that
/// grants root, or the beginning of one, for anybody but the
/// administrators.
fn packaged(
    file: &str,
    translated: script::Translated,
    named: &Named<'_>,
) -> Result<Option<Rule>, Error> {
    let group = translated.group.as_deref();
    let administrators = group.is_some_and(|group| ADMINISTRATIVE.contains(&group));
    if let Some(group) = group.filter(|group| !administrators && !named.declared.contains(group)) {
        return Err(Error::Group {
            file: file.to_owned(),
            action: translated.action.clone(),
            group: group.to_owned(),
        });
    }
    let root = ROOT_GRANTING.iter().any(|granting| {
        if translated.prefix {
            granting.action.starts_with(&translated.action)
                || (granting.prefix && translated.action.starts_with(granting.action))
        } else {
            granting.names(&translated.action)
        }
    });
    if root && translated.implicit != Implicit::No && !administrators {
        return Err(Error::RootGranting {
            file: file.to_owned(),
            action: translated.action,
        });
    }
    // The root-granting refusal comes before a group or an account the
    // image lacks is passed over, so that a file is refused whatever image
    // it is compiled for.
    let gid = match group {
        Some(_) if administrators => None,
        Some(group) => match named.groups.get(group) {
            Some(gid) => Some(*gid),
            None => return Ok(None),
        },
        None => None,
    };
    let uid = match &translated.user {
        Some(user) => match named.accounts.get(user.as_str()) {
            Some(uid) => Some(*uid),
            None => return Ok(None),
        },
        None => None,
    };
    let standing = if translated.active {
        Some(Standing::Active)
    } else if translated.local {
        Some(Standing::Inactive)
    } else {
        None
    };
    Ok(Some(Rule {
        action: translated.action,
        prefix: translated.prefix,
        uid,
        gid,
        administrators,
        standing,
        details: Vec::new(),
        implicit: translated.implicit,
        reason: format!("the package's rules file {file}"),
        packaged: true,
    }))
}

/// The rule `decided` is on the image, where the image has its account and
/// a person to start the session of.
fn decided_rule(decided: &Decided, named: &Named<'_>, sessions: &BTreeSet<String>) -> Option<Rule> {
    let (uid, standing) = match decided.whom {
        // A rule for an account the image does not have grants nobody, and
        // is left out.
        Whom::Account(name) => (Some(*named.accounts.get(name)?), None),
        Whom::Standing(standing) => (None, Some(standing)),
    };
    let mut details = Vec::new();
    for detail in decided.details {
        let (key, values) = match detail {
            Detail::Is(key, value) => (*key, BTreeSet::from([(*value).to_owned()])),
            // No person: no session to start, and the rule grants nobody.
            Detail::PersonsSession(_) if sessions.is_empty() => return None,
            Detail::PersonsSession(key) => (*key, sessions.clone()),
        };
        details.push(Condition {
            key: key.to_owned(),
            values,
        });
    }
    Some(Rule {
        action: decided.action.to_owned(),
        prefix: false,
        uid,
        gid: None,
        administrators: false,
        standing,
        details,
        implicit: decided.implicit,
        reason: decided.reason.to_owned(),
        packaged: false,
    })
}

/// The image's actions from its actions' files, each action's owners
/// resolved.
fn declared_actions(
    sources: &Sources<'_>,
    named: &Named<'_>,
) -> Result<BTreeMap<String, Action>, Error> {
    let mut actions = BTreeMap::new();
    let mut declaring: BTreeMap<String, &str> = BTreeMap::new();
    let mut files: Vec<&(&str, &[u8])> = sources.policies.iter().collect();
    // A duplicate names its two files in the order of their names,
    // whatever order they came in.
    files.sort_by_key(|(name, _)| *name);
    for (file, bytes) in files {
        let declared = policy::read(bytes).map_err(|why| Error::Policy {
            file: (*file).to_owned(),
            why,
        })?;
        for mut declared in declared {
            if let Some(first) = declaring.get(&declared.identifier) {
                return Err(Error::Duplicate {
                    action: declared.identifier,
                    first: (*first).to_owned(),
                    second: (*file).to_owned(),
                });
            }
            for owner in &declared.owners {
                let uid = named
                    .accounts
                    .get(owner.as_str())
                    .ok_or_else(|| Error::Owner {
                        action: declared.identifier.clone(),
                        owner: owner.clone(),
                    })?;
                declared.action.owners.insert(*uid);
            }
            declaring.insert(declared.identifier.clone(), file);
            actions.insert(declared.identifier, declared.action);
        }
    }
    Ok(actions)
}

/// Every action of `table` a person who is no administrator could be
/// granted stands on a row of the classification: one the decision may
/// authorise them for, or ask them for, by its defaults or by a rule not
/// for the administrators alone, or through an action that implies it and
/// that they could be granted so -- one step, as the decision takes it
/// ([`decide::granted_to_a_person`], which may ask a row the decision
/// would never use, and never fewer).
///
/// Every action granted directly is judged before any granted through
/// another, so that a row is never asked for an action implied by one that
/// itself still waits for its classification -- were that one found to
/// grant root, the implied action would be reached by nobody. The actions
/// a person could be granted are found once, and the implications read
/// from them: the work grows with the actions and what they imply, not
/// with their square.
///
/// # Errors
///
/// [`Error::Twice`] for an ordinary row that names an action granting
/// root, [`Error::Unclassified`] for an action on no row granted by its
/// own defaults or a rule, [`Error::Implied`] for one granted through an
/// action that implies it.
fn classified(table: &Table, ordinary: &[Ordinary<'_>]) -> Result<(), Error> {
    let rows: Vec<&Ordinary<'_>> = ORDINARY.iter().chain(ordinary).collect();
    if let Some(row) = rows.iter().find(|row| rights::grants_root(row.action)) {
        return Err(Error::Twice(row.action.to_owned()));
    }
    let unclassified = |identifier: &str| {
        !rights::grants_root(identifier) && !rows.iter().any(|row| row.action == identifier)
    };
    let mut granted = Vec::new();
    for (identifier, action) in &table.actions {
        if let Some(by) = decide::granted_to_a_person(table, (identifier, action)) {
            if unclassified(identifier) {
                return Err(Error::Unclassified {
                    action: identifier.clone(),
                    by,
                });
            }
            granted.push((identifier, action, by));
        }
    }
    for (implying, action, by) in granted {
        // An implied action the image lacks is never checked: the
        // decision refuses it as not registered.
        let implied = action
            .implies
            .iter()
            .find(|implied| unclassified(implied) && table.actions.contains_key(*implied));
        if let Some(implied) = implied {
            return Err(Error::Implied {
                action: implied.clone(),
                implying: implying.clone(),
                by,
            });
        }
    }
    Ok(())
}

/// The table `sources` compile to.
///
/// # Errors
///
/// [`Error`]: a file that does not read, an action declared twice, an
/// owner, administrator or person that is no account, a rules file that is
/// no declarative form, that authorises an action granting root for
/// anybody but the administrators or that keys on a group the project does
/// not declare, or an action a person could be granted that no row
/// classifies.
pub fn compile(sources: &Sources<'_>) -> Result<Table, Error> {
    let named = Named {
        accounts: atomos_accounts::passwd::entries(sources.passwd)
            .map(|entry| (entry.name, entry.uid))
            .collect(),
        groups: atomos_accounts::group::entries(sources.group)
            .map(|entry| (entry.name, entry.gid))
            .collect(),
        declared: sources.groups,
    };
    let actions = declared_actions(sources, &named)?;
    let administrators = sources
        .administrators
        .iter()
        .map(|administrator| {
            named
                .accounts
                .get(administrator)
                .copied()
                .ok_or_else(|| Error::Administrator((*administrator).to_owned()))
        })
        .collect::<Result<BTreeSet<u32>, Error>>()?;
    // The prompt's absence is an administrator's alone, never anybody
    // else's the signed list does not name (Q-364).
    let unprompted = sources
        .unprompted
        .iter()
        .map(|account| {
            named
                .accounts
                .get(account)
                .copied()
                .filter(|uid| administrators.contains(uid))
                .ok_or_else(|| Error::Unprompted((*account).to_owned()))
        })
        .collect::<Result<BTreeSet<u32>, Error>>()?;
    let sessions = sources
        .persons
        .iter()
        .map(|person| match named.accounts.get(person) {
            Some(uid) if *uid != 0 => Ok(format!("{DESKTOP}{person}.service")),
            _ => Err(Error::Person((*person).to_owned())),
        })
        .collect::<Result<BTreeSet<String>, Error>>()?;
    let mut rules: Vec<Rule> = DECIDED
        .iter()
        .filter_map(|decided| decided_rule(decided, &named, &sessions))
        .collect();
    let mut scripts: Vec<&(&str, &[u8])> = sources.scripts.iter().collect();
    // polkit runs the rules files in the order of their names.
    scripts.sort_by_key(|(name, _)| *name);
    for (file, bytes) in scripts {
        let translated = script::read(bytes).map_err(|why| Error::Script {
            file: (*file).to_owned(),
            why,
        })?;
        for rule in translated {
            rules.extend(packaged(file, rule, &named)?);
        }
    }
    let table = Table {
        actions,
        administrators,
        unprompted,
        rules,
    };
    classified(&table, sources.ordinary)?;
    Ok(table)
}

impl Table {
    /// The table as the build writes it: JSON, the same bytes for the same
    /// table.
    ///
    /// # Errors
    ///
    /// [`Error::Written`] where serde's writer fails.
    pub fn json(&self) -> Result<String, Error> {
        atomos_json::to_string_pretty(self)
            .map(|written| written + "\n")
            .map_err(Error::Written)
    }

    /// The action `identifier`, where the image has it.
    #[must_use]
    pub fn action(&self, identifier: &str) -> Option<&Action> {
        self.actions.get(identifier)
    }

    /// Every action that implies `action`, by its identifier and
    /// declaration, in the order of identifiers: those whose authorisation
    /// without a question may meet `action`'s challenge or implicit refusal
    /// (polkit(8), `org.freedesktop.policykit.imply`; one step, as polkit
    /// takes it) -- never where `action` grants root and the subject is no
    /// administrator (`decide::decide`, its step 5).
    pub fn implying<'t>(&'t self, action: &'t str) -> impl Iterator<Item = (&'t str, &'t Action)> {
        self.actions
            .iter()
            .filter(move |(_, implying)| implying.implies.contains(action))
            .map(|(identifier, implying)| (identifier.as_str(), implying))
    }

    /// Whether `uid` is an administrator's account on the machine.
    #[must_use]
    pub fn administrator(&self, uid: u32) -> bool {
        self.administrators.contains(&uid)
    }

    /// Whether `action` grants root: one of [`rights::ROOT_GRANTING`].
    #[must_use]
    pub fn grants_root(&self, action: &str) -> bool {
        rights::grants_root(action)
    }
}

/// The table `bytes`, as [`Table::json`] wrote it.
///
/// # Errors
///
/// [`Error::Json`] for no JSON of the table's form, [`Error::Identifier`]
/// for an action, implied action or rule's action that is no identifier,
/// [`Error::Unprompted`] for an account without the prompt that is no
/// administrator's.
pub fn read(bytes: &[u8]) -> Result<Table, Error> {
    let table: Table = atomos_json::from_slice(bytes).map_err(Error::Json)?;
    let named = table
        .actions
        .iter()
        .flat_map(|(identifier, action)| {
            std::iter::once(identifier.as_str()).chain(action.implies.iter().map(String::as_str))
        })
        .chain(table.rules.iter().map(|rule| {
            // A beginning ends in the dot before its next word.
            if rule.prefix {
                rule.action.strip_suffix('.').unwrap_or("")
            } else {
                rule.action.as_str()
            }
        }));
    for identifier in named {
        if !action::identifier(identifier) {
            return Err(Error::Identifier(identifier.chars().take(64).collect()));
        }
    }
    if let Some(uid) = table.unprompted.difference(&table.administrators).next() {
        return Err(Error::Unprompted(format!("the account of uid {uid}")));
    }
    Ok(table)
}
