// SPDX-License-Identifier: Apache-2.0

//! A check decided: who may ask it ([`checker`]), what the table answers
//! the subject ([`decide`]), the verdict that answer is once presence is
//! known ([`verdict`]), and the one entry that composes them fail closed
//! ([`check`]): every error on the way -- a subject that does not resolve,
//! details that do not read, a caller who may not ask -- is a refusal.
//!
//! **Who may check for whom** (polkit's rule, trusteddialog's lab): root
//! and the action's owners check for any subject and pass details -- a
//! [`Mechanism`]; anybody else checks for itself alone, its own process,
//! and passes none. polkit lets any caller check every process of its own
//! user; here only its own process, so that one of a person's programs
//! cannot learn another's answers or wake a question for it.
//!
//! **The decision**, in this order:
//!
//! 1. an action the image does not have is refused (polkit's
//!    "not registered");
//! 2. a subject of root is authorised, as polkit authorises it: it holds
//!    every right already, and an action grants it nothing it lacks;
//! 3. the first rule that applies -- those decided elsewhere
//!    ([`crate::rights::DECIDED`]) first, then the packages' translated
//!    ones ([`crate::script`]) -- answers with its implicit authorisation;
//!    where none does, an action that grants root is refused to whoever is
//!    no administrator, and any other is answered by its own implicit
//!    authorisation for the subject's standing: `no` refuses, `yes`
//!    authorises, `auth_self*` challenges the subject's own person,
//!    `auth_admin*` challenges an administrator who is the subject and
//!    refuses anybody else -- no other person authenticates over their
//!    shoulder;
//! 4. a challenge, whatever answered it, is met first by a temporary
//!    authorisation of the subject's process and user for the action and
//!    these details, as polkit checks its temporary authorisations after
//!    the implicit answer;
//! 5. a challenge, or the action's own implicit refusal, is met by an
//!    action that implies this one and that the subject is authorised for
//!    without a question -- by its implicit `yes`, a rule's or a temporary
//!    authorisation -- from where that one's authorisation came (polkit(8),
//!    `org.freedesktop.policykit.imply`; one step, as polkit takes it),
//!    never for an action that grants root to whoever is no administrator.
//!
//! An answer is an [`Outcome`]; a challenge becomes a question only where
//! the person is present ([`verdict`]), and is refused where nobody is:
//! a challenge on a machine without a screen, or at a locked one, refuses
//! at once (never a hang).

use std::collections::BTreeSet;

use atomos_access::presence::{Absence, Present};
use atomos_access::record::Source;
use atomos_access::verdict::Verdict;
use atomos_dbus::value::Value;

use crate::action::{Implicit, LONGEST_IDENTIFIER, Standing};
use crate::subject::Details;
use crate::table::Table;
use crate::temporary::Temporary;

/// The subject of a check, as the kernel and logind name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject<I> {
    /// Its process's identity, as the caller names a process.
    pub process: I,
    /// Its user.
    pub uid: u32,
    /// The groups it is in: its own and its supplementary ones.
    pub groups: BTreeSet<u32>,
    /// Where it stands.
    pub standing: Standing,
}

/// The caller of a check, as the kernel names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller<I> {
    /// Its process's identity.
    pub process: I,
    /// Its user.
    pub uid: u32,
}

/// The proof that a check was asked by a mechanism -- root, or the
/// action's owner -- and of what: the one word a temporary authorisation
/// is kept on, and for the subject, action and details checked alone.
/// Only [`checker`] makes one.
#[derive(Debug, PartialEq, Eq)]
pub struct Mechanism<I> {
    /// The subject's process.
    pub(crate) process: I,
    /// The subject's user.
    pub(crate) uid: u32,
    /// The action checked.
    pub(crate) action: String,
    /// The details passed.
    pub(crate) details: Details,
}

/// Who checks.
#[derive(Debug, PartialEq, Eq)]
pub enum Checker<I> {
    /// Root or the action's owner, for any subject: the proof, for the
    /// check alone.
    Mechanism(Mechanism<I>),
    /// The subject's own process, for itself.
    Itself,
}

/// Why a caller may not ask a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unentitled {
    /// It checks for another process.
    #[error("only root and the action's owners check for another process")]
    Another,
    /// It passes details.
    #[error("only root and the action's owners pass details")]
    Details,
}

/// Who `caller` is in checking `action` for `subject` with `details`.
///
/// # Errors
///
/// [`Unentitled`] where it may not ask: for another process, or with
/// details, without being root or an owner of the action.
pub fn checker<I: Eq + Clone>(
    table: &Table,
    caller: &Caller<I>,
    subject: &Subject<I>,
    action: &str,
    details: &Details,
) -> Result<Checker<I>, Unentitled> {
    let owner = table
        .action(action)
        .is_some_and(|known| known.owners.contains(&caller.uid));
    if caller.uid == 0 || owner {
        return Ok(Checker::Mechanism(Mechanism {
            process: subject.process.clone(),
            uid: subject.uid,
            action: action.to_owned(),
            details: details.clone(),
        }));
    }
    if caller.process != subject.process || caller.uid != subject.uid {
        return Err(Unentitled::Another);
    }
    if !details.is_empty() {
        return Err(Unentitled::Details);
    }
    Ok(Checker::Itself)
}

/// Who authenticates where a check challenges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authenticates {
    /// The subject's own person.
    Itself,
    /// An administrator, who is the subject's own person.
    Administrator,
}

/// A challenge: who authenticates, and whether the answer is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    /// Who.
    pub authenticates: Authenticates,
    /// Whether a yes is kept a while ([`crate::temporary::KEPT`]).
    pub keep: bool,
}

/// Why a check is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The image has no such action.
    #[error("the action {0} is not registered")]
    Unregistered(String),
    /// The action grants root, and the subject is no administrator.
    #[error("the action grants root, which only the project's administrators holding full become")]
    Root,
    /// The action's implicit authorisation, or a rule's, is `no`.
    #[error("the action is not authorised for a subject standing so")]
    Implicit,
    /// The action needs an administrator, and the subject is none.
    #[error("the action needs one of the project's administrators, and the subject is none")]
    Administrator,
}

/// What a check answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Authorised, from where.
    Authorised(Source),
    /// Refused, and why.
    Refused(Refusal),
    /// A person authenticates first, from where the challenge came.
    Challenged(Challenge, Source),
}

/// What the table answers `subject` checked for `action` with `details`
/// at `now`, beside the `temporary` authorisations.
#[must_use]
pub fn decide<I: Eq + Clone>(
    table: &Table,
    temporary: &Temporary<I>,
    subject: &Subject<I>,
    action: &str,
    details: &Details,
    now: u64,
) -> Outcome {
    // 1. An action the image does not have.
    let Some(known) = table.action(action) else {
        return Outcome::Refused(Refusal::Unregistered(
            action.chars().take(LONGEST_IDENTIFIER).collect(),
        ));
    };
    // 2. Root, which an action grants nothing.
    if subject.uid == 0 {
        return Outcome::Authorised(Source::Default);
    }
    let administrator = table.administrator(subject.uid);
    let barred = table.grants_root(action) && !administrator;
    // 3. A rule, decided elsewhere or a package's; root for the
    // administrators alone; the action's own implicit authorisation.
    let ruled = table
        .rules
        .iter()
        .find(|rule| rule.applies(action, subject, administrator, details));
    let outcome = match ruled {
        Some(rule) => {
            let source = if rule.packaged {
                Source::Package
            } else {
                Source::Project
            };
            implicitly(administrator, rule.implicit, source)
        }
        None if barred => return Outcome::Refused(Refusal::Root),
        None => implicitly(
            administrator,
            known.defaults.of(subject.standing),
            Source::Default,
        ),
    };
    // 4. A challenge met by a temporary authorisation.
    let challenged = matches!(outcome, Outcome::Challenged(..));
    if challenged && temporary.covering(subject, action, details, now).is_some() {
        return Outcome::Authorised(Source::Temporary);
    }
    // 5. A challenge, or the action's own refusal, met by an implying
    // action authorised without a question.
    let implicitly_refused = ruled.is_none()
        && matches!(
            outcome,
            Outcome::Refused(Refusal::Implicit | Refusal::Administrator)
        );
    if (challenged || implicitly_refused) && !barred {
        let implied = table
            .actions
            .iter()
            .filter(|(identifier, implying)| {
                implying.implies.contains(action) && identifier.as_str() != action
            })
            .find_map(|(identifier, _)| {
                unasked(table, temporary, subject, identifier, details, now)
            });
        if let Some(source) = implied {
            return Outcome::Authorised(source);
        }
    }
    outcome
}

/// Where `subject`'s authorisation for `action` without a question comes
/// from, where it has one: a rule's `yes`, a temporary authorisation, or
/// its implicit `yes` -- the root-granting actions to an administrator
/// alone.
fn unasked<I: Eq + Clone>(
    table: &Table,
    temporary: &Temporary<I>,
    subject: &Subject<I>,
    action: &str,
    details: &Details,
    now: u64,
) -> Option<Source> {
    let administrator = table.administrator(subject.uid);
    let ruled = table
        .rules
        .iter()
        .find(|rule| rule.applies(action, subject, administrator, details));
    match ruled {
        Some(rule) if rule.implicit == Implicit::Yes && rule.packaged => Some(Source::Package),
        Some(rule) if rule.implicit == Implicit::Yes => Some(Source::Project),
        Some(_) => None,
        None if table.grants_root(action) && !administrator => None,
        None if temporary.covering(subject, action, details, now).is_some() => {
            Some(Source::Temporary)
        }
        None => table
            .action(action)
            .filter(|known| known.defaults.of(subject.standing) == Implicit::Yes)
            .map(|_| Source::Default),
    }
}

/// What `implicit` answers a subject, an administrator or not, from
/// `source`.
fn implicitly(administrator: bool, implicit: Implicit, source: Source) -> Outcome {
    let challenge = |authenticates| {
        Outcome::Challenged(
            Challenge {
                authenticates,
                keep: implicit.keeps(),
            },
            source,
        )
    };
    match implicit {
        Implicit::No => Outcome::Refused(Refusal::Implicit),
        Implicit::Yes => Outcome::Authorised(source),
        Implicit::AuthSelf | Implicit::AuthSelfKeep => challenge(Authenticates::Itself),
        Implicit::AuthAdmin | Implicit::AuthAdminKeep if administrator => {
            challenge(Authenticates::Administrator)
        }
        Implicit::AuthAdmin | Implicit::AuthAdminKeep => Outcome::Refused(Refusal::Administrator),
    }
}

/// The verdict of `outcome`, the person's `presence` known: a challenge is
/// a question to a person present, and a refusal where nobody is.
#[must_use]
pub fn verdict(outcome: Outcome, presence: Result<Present, Absence>) -> Verdict<Challenge> {
    match outcome {
        Outcome::Authorised(source) => Verdict::allow(format!("authorised ({})", source.word())),
        Outcome::Refused(refusal) => Verdict::refuse(atomos_error::said(&refusal)),
        Outcome::Challenged(challenge, _) => match presence {
            Ok(present) => Verdict::ask(challenge, present, "a person authenticates"),
            Err(absence) => Verdict::refuse(format!(
                "nobody is present to authenticate: {}",
                atomos_error::said(&absence)
            )),
        },
    }
}

/// Why a check failed before it was decided: each is a refusal
/// ([`check`]).
#[derive(Debug, thiserror::Error)]
pub enum Failure<E> {
    /// The subject did not resolve: the kernel's or the bus's word on it
    /// was not had.
    #[error("the subject did not resolve")]
    Subject(#[source] E),
    /// The details did not read.
    #[error("the details did not read")]
    Details(#[source] crate::subject::Error),
    /// The caller may not ask this check.
    #[error("the caller may not ask this check")]
    Unentitled(#[source] Unentitled),
}

/// A check's verdict, and the mechanism's proof to keep its answer by
/// where the answer is a challenge whose yes is kept.
#[derive(Debug)]
pub struct Checked<I> {
    /// The verdict.
    pub verdict: Verdict<Challenge>,
    /// The proof [`Temporary::keep`] takes once the person says yes; none
    /// but for a mechanism's check challenged so.
    pub mechanism: Option<Mechanism<I>>,
}

/// What a check is asked of.
#[derive(Debug)]
pub struct Asked<'a, I, E> {
    /// Who asks.
    pub caller: &'a Caller<I>,
    /// The subject, as the kernel and logind resolved it, or why not.
    pub subject: Result<Subject<I>, E>,
    /// The action.
    pub action: &'a str,
    /// The details, as the bus carried them: `a{ss}`.
    pub details: &'a Value,
    /// Whether the person is present, or why not.
    pub presence: Result<Present, Absence>,
    /// The authority's clock, in seconds.
    pub now: u64,
}

/// The check `asked` decided by `table` beside the `temporary`
/// authorisations: [`checker`], [`decide`] and [`verdict`] composed, and
/// every failure on the way a refusal through [`Verdict::of`] -- the one
/// entry a mechanism's question reaches the model by.
#[must_use]
pub fn check<I: Eq + Clone, E: std::error::Error + 'static>(
    table: &Table,
    temporary: &Temporary<I>,
    asked: Asked<'_, I, E>,
) -> Checked<I> {
    checked(table, temporary, asked).unwrap_or_else(|failure| Checked {
        verdict: Verdict::of(Err(failure)),
        mechanism: None,
    })
}

/// The check `asked`, or the failure that ends it.
fn checked<I: Eq + Clone, E: std::error::Error + 'static>(
    table: &Table,
    temporary: &Temporary<I>,
    asked: Asked<'_, I, E>,
) -> Result<Checked<I>, Failure<E>> {
    let subject = asked.subject.map_err(Failure::Subject)?;
    let details = crate::subject::details(asked.details).map_err(Failure::Details)?;
    let who = checker(table, asked.caller, &subject, asked.action, &details)
        .map_err(Failure::Unentitled)?;
    let outcome = decide(
        table,
        temporary,
        &subject,
        asked.action,
        &details,
        asked.now,
    );
    let kept = matches!(
        outcome,
        Outcome::Challenged(Challenge { keep: true, .. }, _)
    );
    let mechanism = match who {
        Checker::Mechanism(proof) if kept => Some(proof),
        Checker::Mechanism(_) | Checker::Itself => None,
    };
    Ok(Checked {
        verdict: verdict(outcome, asked.presence),
        mechanism,
    })
}
