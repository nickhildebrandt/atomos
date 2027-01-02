// SPDX-License-Identifier: Apache-2.0

//! The velocity brake's limits (decision 0097): for a class of
//! security-critical acts, how many one administrator may make in an hour
//! and in a day, and how many every administrator together may, before the
//! executor blocks the next until an approval names it.
//!
//! ```yaml
//! brake:
//!   device_admissions: [200/h, 400/d]
//!   deletions: [2/h]
//!   project:
//!     deletions: [3/h]
//! ```
//!
//! Optional, and so is every field: each class has atomos's standard
//! ([`atomos_brake::class::Class::default_limit`]), realistic for the work
//! a project does by hand and well short of what a stolen key does in a
//! minute -- the project's twice one administrator's. A class written takes
//! a list of rates, a count of acts `/h`, `/d` or both -- the window not
//! written keeps its standard, an hour's held to a day written below it.
//! Under `project`, the same for every administrator's acts together: what
//! many keys, or a name renamed, do.
//!
//! A limit lowered takes effect at once: each machine judges an update by
//! the lower of the limits it runs under and those the update declares. A
//! limit raised above its standard weakens every machine: a warning until
//! the project acknowledges it with a reason ([`raised`]), and on each
//! machine a weakening that needs four eyes before the version carrying it
//! is written. Nothing is ever unlimited: bulk work beyond a limit is an
//! approval, `atomos approve`.

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope, Window};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::{Counted, Per, Rate};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::warnings::{self, Warning};

/// What a class's absent limits mean, their pair where it says `{}`.
const LIMITS: Absence = Absence::Standard(
    "`{}`; a window written alone keeps the other's standard, an hour's held to a day written \
     below it",
);

/// The standard limits of the class `Class::ALL[C]` for the scope
/// `Scope::ALL[S]`, as a file writes them: what the registry's texts of
/// the class's field state ([`super::registry::Field::stated`]), computed
/// where the brake keeps them, never typed.
fn standard<const C: usize, const S: usize>() -> String {
    let limit = Class::ALL[C].default_limit(Scope::ALL[S]);
    format!("[{}/h, {}/d]", limit.hour, limit.day)
}

/// A class's rates, as written.
pub type Rates = Spanned<Vec<Spanned<Rate>>>;

/// The block: one administrator's limits, a field for each class of the
/// catalogue ([`atomos_brake::class::Class::ALL`]) by its word, and the
/// project's under `project` ([`Together`]).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Brake {
    /// Described in [`Self::BLOCK`] as `administrator_grants`.
    #[serde(default)]
    pub administrator_grants: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `administrator_removals`.
    #[serde(default)]
    pub administrator_removals: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `publications`.
    #[serde(default)]
    pub publications: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `device_admissions`.
    #[serde(default)]
    pub device_admissions: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `device_locks`.
    #[serde(default)]
    pub device_locks: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `certificate_revocations`.
    #[serde(default)]
    pub certificate_revocations: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `shell_access`.
    #[serde(default)]
    pub shell_access: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `secret_reads`.
    #[serde(default)]
    pub secret_reads: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `secret_changes`.
    #[serde(default)]
    pub secret_changes: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `deletions`.
    #[serde(default)]
    pub deletions: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `backup_reductions`.
    #[serde(default)]
    pub backup_reductions: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `weakenings`.
    #[serde(default)]
    pub weakenings: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `identity_changes`.
    #[serde(default)]
    pub identity_changes: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `containment`.
    #[serde(default)]
    pub containment: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `project`.
    #[serde(default)]
    pub project: Option<Spanned<Together>>,
}

impl Described for Brake {
    const BLOCK: &'static Block = {
        let (
            administrator_grants,
            administrator_removals,
            publications,
            device_admissions,
            device_locks,
            certificate_revocations,
            shell_access,
            secret_reads,
            secret_changes,
            deletions,
            backup_reductions,
            weakenings,
            identity_changes,
            containment,
            project,
        ) = match None::<&Self> {
            Some(Self {
                administrator_grants,
                administrator_removals,
                publications,
                device_admissions,
                device_locks,
                certificate_revocations,
                shell_access,
                secret_reads,
                secret_changes,
                deletions,
                backup_reductions,
                weakenings,
                identity_changes,
                containment,
                project,
            }) => (
                Some(administrator_grants),
                Some(administrator_removals),
                Some(publications),
                Some(device_admissions),
                Some(device_locks),
                Some(certificate_revocations),
                Some(shell_access),
                Some(secret_reads),
                Some(secret_changes),
                Some(deletions),
                Some(backup_reductions),
                Some(weakenings),
                Some(identity_changes),
                Some(containment),
                Some(project),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None,
            ),
        };
        &Block {
            name: "Brake",
            help: "The velocity brake's limits on one administrator: for each class of \
                security-critical acts, how many may be made in an hour and in a day, and under \
                `project` how many every administrator together may.",
            closed: true,
            fields: &[
                Field::of(
                    administrator_grants,
                    "administrator_grants",
                    Kind::Standard,
                    LIMITS,
                    "An administrator added, a key admitted for one or its days extended, an \
                        administrator's rights changed, or the recovery key named or replaced.",
                )
                .stating(standard::<0, 0>),
                Field::of(
                    administrator_removals,
                    "administrator_removals",
                    Kind::Standard,
                    LIMITS,
                    "An administrator removed or suspended, another's key replaced, a key's days \
                        cut, or the recovery key removed.",
                )
                .stating(standard::<1, 0>),
                Field::of(
                    publications,
                    "publications",
                    Kind::Standard,
                    LIMITS,
                    "A version published for a machine.",
                )
                .stating(standard::<2, 0>),
                Field::of(
                    device_admissions,
                    "device_admissions",
                    Kind::Standard,
                    LIMITS,
                    "A device, a guest, a plane instance, an issuing authority or a service \
                        admitted, or one admitted anew in place of another.",
                )
                .stating(standard::<3, 0>),
                Field::of(
                    device_locks,
                    "device_locks",
                    Kind::Standard,
                    LIMITS,
                    "A device or a guest locked, revoked or wiped.",
                )
                .stating(standard::<4, 0>),
                Field::of(
                    certificate_revocations,
                    "certificate_revocations",
                    Kind::Standard,
                    LIMITS,
                    "A plane instance, an issuing authority or a service locked, suspended or \
                        revoked.",
                )
                .stating(standard::<5, 0>),
                Field::of(
                    shell_access,
                    "shell_access",
                    Kind::Standard,
                    LIMITS,
                    "A shell certificate issued for a machine.",
                )
                .stating(standard::<6, 0>),
                Field::of(
                    secret_reads,
                    "secret_reads",
                    Kind::Standard,
                    LIMITS,
                    "A secret of the vault read through a service.",
                )
                .stating(standard::<7, 0>),
                Field::of(
                    secret_changes,
                    "secret_changes",
                    Kind::Standard,
                    LIMITS,
                    "A secret of the vault replaced, rotated or removed.",
                )
                .stating(standard::<8, 0>),
                Field::of(
                    deletions,
                    "deletions",
                    Kind::Standard,
                    LIMITS,
                    "A database cluster, a database, a key-value store, a bucket, a volume or a \
                        workload's mount of one taken out of the version a machine runs.",
                )
                .stating(standard::<9, 0>),
                Field::of(
                    backup_reductions,
                    "backup_reductions",
                    Kind::Standard,
                    LIMITS,
                    "A backup deleted outside its keeping, its keeping cut, a target removed or a \
                        deletion's lock lifted.",
                )
                .stating(standard::<10, 0>),
                Field::of(
                    weakenings,
                    "weakenings",
                    Kind::Standard,
                    LIMITS,
                    "A limit of the brake raised, a lock, a revoke or a suspension ended, or an \
                        act of a kind the register does not know.",
                )
                .stating(standard::<11, 0>),
                Field::of(
                    identity_changes,
                    "identity_changes",
                    Kind::Standard,
                    LIMITS,
                    "A person added, disabled or removed, a credential reset, a role handed out \
                        or taken.",
                )
                .stating(standard::<12, 0>),
                Field::of(
                    containment,
                    "containment",
                    Kind::Standard,
                    LIMITS,
                    "A machine, device or network contained.",
                )
                .stating(standard::<13, 0>),
                Field::of(
                    project,
                    "project",
                    Kind::Part,
                    Absence::Standard(
                        "the standard: every administrator together may make twice what one \
                            administrator may",
                    ),
                    "Every administrator's acts together, a field for each class as above.",
                ),
            ],
        }
    };
}

/// The project's limits, `brake.project`: every administrator's acts
/// together, a field for each class as in [`Brake`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Together {
    /// Described in [`Self::BLOCK`] as `administrator_grants`.
    #[serde(default)]
    pub administrator_grants: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `administrator_removals`.
    #[serde(default)]
    pub administrator_removals: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `publications`.
    #[serde(default)]
    pub publications: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `device_admissions`.
    #[serde(default)]
    pub device_admissions: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `device_locks`.
    #[serde(default)]
    pub device_locks: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `certificate_revocations`.
    #[serde(default)]
    pub certificate_revocations: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `shell_access`.
    #[serde(default)]
    pub shell_access: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `secret_reads`.
    #[serde(default)]
    pub secret_reads: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `secret_changes`.
    #[serde(default)]
    pub secret_changes: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `deletions`.
    #[serde(default)]
    pub deletions: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `backup_reductions`.
    #[serde(default)]
    pub backup_reductions: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `weakenings`.
    #[serde(default)]
    pub weakenings: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `identity_changes`.
    #[serde(default)]
    pub identity_changes: Option<Rates>,
    /// Described in [`Self::BLOCK`] as `containment`.
    #[serde(default)]
    pub containment: Option<Rates>,
}

impl Described for Together {
    const BLOCK: &'static Block = {
        let (
            administrator_grants,
            administrator_removals,
            publications,
            device_admissions,
            device_locks,
            certificate_revocations,
            shell_access,
            secret_reads,
            secret_changes,
            deletions,
            backup_reductions,
            weakenings,
            identity_changes,
            containment,
        ) = match None::<&Self> {
            Some(Self {
                administrator_grants,
                administrator_removals,
                publications,
                device_admissions,
                device_locks,
                certificate_revocations,
                shell_access,
                secret_reads,
                secret_changes,
                deletions,
                backup_reductions,
                weakenings,
                identity_changes,
                containment,
            }) => (
                Some(administrator_grants),
                Some(administrator_removals),
                Some(publications),
                Some(device_admissions),
                Some(device_locks),
                Some(certificate_revocations),
                Some(shell_access),
                Some(secret_reads),
                Some(secret_changes),
                Some(deletions),
                Some(backup_reductions),
                Some(weakenings),
                Some(identity_changes),
                Some(containment),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Together",
            help: "The velocity brake's limits on every administrator's acts together, a field \
                for each class as for one administrator.",
            closed: true,
            fields: &[
                Field::of(
                    administrator_grants,
                    "administrator_grants",
                    Kind::Standard,
                    LIMITS,
                    "An administrator added, a key admitted for one or its days extended, an \
                        administrator's rights changed, or the recovery key named or replaced.",
                )
                .stating(standard::<0, 1>),
                Field::of(
                    administrator_removals,
                    "administrator_removals",
                    Kind::Standard,
                    LIMITS,
                    "An administrator removed or suspended, another's key replaced, a key's days \
                        cut, or the recovery key removed.",
                )
                .stating(standard::<1, 1>),
                Field::of(
                    publications,
                    "publications",
                    Kind::Standard,
                    LIMITS,
                    "A version published for a machine.",
                )
                .stating(standard::<2, 1>),
                Field::of(
                    device_admissions,
                    "device_admissions",
                    Kind::Standard,
                    LIMITS,
                    "A device, a guest, a plane instance, an issuing authority or a service \
                        admitted, or one admitted anew in place of another.",
                )
                .stating(standard::<3, 1>),
                Field::of(
                    device_locks,
                    "device_locks",
                    Kind::Standard,
                    LIMITS,
                    "A device or a guest locked, revoked or wiped.",
                )
                .stating(standard::<4, 1>),
                Field::of(
                    certificate_revocations,
                    "certificate_revocations",
                    Kind::Standard,
                    LIMITS,
                    "A plane instance, an issuing authority or a service locked, suspended or \
                        revoked.",
                )
                .stating(standard::<5, 1>),
                Field::of(
                    shell_access,
                    "shell_access",
                    Kind::Standard,
                    LIMITS,
                    "A shell certificate issued for a machine.",
                )
                .stating(standard::<6, 1>),
                Field::of(
                    secret_reads,
                    "secret_reads",
                    Kind::Standard,
                    LIMITS,
                    "A secret of the vault read through a service.",
                )
                .stating(standard::<7, 1>),
                Field::of(
                    secret_changes,
                    "secret_changes",
                    Kind::Standard,
                    LIMITS,
                    "A secret of the vault replaced, rotated or removed.",
                )
                .stating(standard::<8, 1>),
                Field::of(
                    deletions,
                    "deletions",
                    Kind::Standard,
                    LIMITS,
                    "A database cluster, a database, a key-value store, a bucket, a volume or a \
                        workload's mount of one taken out of the version a machine runs.",
                )
                .stating(standard::<9, 1>),
                Field::of(
                    backup_reductions,
                    "backup_reductions",
                    Kind::Standard,
                    LIMITS,
                    "A backup deleted outside its keeping, its keeping cut, a target removed or a \
                        deletion's lock lifted.",
                )
                .stating(standard::<10, 1>),
                Field::of(
                    weakenings,
                    "weakenings",
                    Kind::Standard,
                    LIMITS,
                    "A limit of the brake raised, a lock, a revoke or a suspension ended, or an \
                        act of a kind the register does not know.",
                )
                .stating(standard::<11, 1>),
                Field::of(
                    identity_changes,
                    "identity_changes",
                    Kind::Standard,
                    LIMITS,
                    "A person added, disabled or removed, a credential reset, a role handed out \
                        or taken.",
                )
                .stating(standard::<12, 1>),
                Field::of(
                    containment,
                    "containment",
                    Kind::Standard,
                    LIMITS,
                    "A machine, device or network contained.",
                )
                .stating(standard::<13, 1>),
            ],
        }
    };
}

/// [`written`](Brake::written) for a block with a field for each class.
macro_rules! written {
    ($name:ident) => {
        impl $name {
            /// Each class with what is written of it, in the catalogue's
            /// order.
            #[must_use]
            pub fn written(&self) -> [(Class, Option<&Rates>); Class::ALL.len()] {
                Class::ALL.map(|class| {
                    let rates = match class {
                        Class::AdministratorGrants => &self.administrator_grants,
                        Class::AdministratorRemovals => &self.administrator_removals,
                        Class::Publications => &self.publications,
                        Class::DeviceAdmissions => &self.device_admissions,
                        Class::DeviceLocks => &self.device_locks,
                        Class::CertificateRevocations => &self.certificate_revocations,
                        Class::ShellAccess => &self.shell_access,
                        Class::SecretReads => &self.secret_reads,
                        Class::SecretChanges => &self.secret_changes,
                        Class::Deletions => &self.deletions,
                        Class::BackupReductions => &self.backup_reductions,
                        Class::Weakenings => &self.weakenings,
                        Class::IdentityChanges => &self.identity_changes,
                        Class::Containment => &self.containment,
                    };
                    (class, rates.as_ref())
                })
            }
        }
    };
}

written!(Brake);
written!(Together);

/// What one scope's block writes: each class with its rates.
pub type Written<'a> = [(Class, Option<&'a Rates>); Class::ALL.len()];

impl Brake {
    /// Each scope's block -- this one an administrator's, its `project` the
    /// project's -- with the field it is written under.
    #[must_use]
    pub fn scopes(&self) -> Vec<(Scope, Written<'_>, &'static str)> {
        let mut scopes = vec![(Scope::Actor, self.written(), "brake")];
        if let Some(project) = &self.project {
            scopes.push((Scope::Project, project.value.written(), "brake.project"));
        }
        scopes
    }

    /// Every rate written, with its class, scope and field, in the
    /// catalogue's order, an administrator's first.
    #[must_use]
    pub fn rates(&self) -> Vec<(Class, Scope, String, &Spanned<Rate>)> {
        let mut rates = Vec::new();
        for (scope, block, under) in self.scopes() {
            for (class, written) in block {
                for rate in written.map_or_default(|written| written.value.as_slice()) {
                    rates.push((class, scope, format!("{under}.{}", class.word()), rate));
                }
            }
        }
        rates
    }
}

/// The limits `brake` sets, each class and scope not written at its
/// default -- atomos's defaults alike where there is no block.
///
/// # Errors
///
/// [`Error::Invalid`] at the first rate that is no count of acts an hour
/// or a day, a window written twice, a list with nothing in it, or a class
/// that allows more in an hour than in its day.
pub fn limits(path: &str, brake: Option<&Brake>) -> Result<Limits, Error> {
    let mut limits = Limits::default();
    let Some(brake) = brake else {
        return Ok(limits);
    };
    for (scope, block, under) in brake.scopes() {
        for (class, rates) in block {
            let Some(rates) = rates else { continue };
            let limit = limit(
                path,
                (class, scope),
                &format!("{under}.{}", class.word()),
                rates,
            )?;
            limits = limits.with(class, scope, limit);
        }
    }
    Ok(limits)
}

/// The limit `rates` write for `class` in `scope`, at `field`.
fn limit(
    path: &str,
    (class, scope): (Class, Scope),
    field: &str,
    rates: &Rates,
) -> Result<Limit, Error> {
    let default = class.default_limit(scope);
    let whose = match scope {
        Scope::Actor => "one administrator",
        Scope::Project => "every administrator together",
    };
    let refused = |location, problem: &str, found: String| {
        crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: field.to_owned(),
            problem: problem.to_owned(),
            expected: "a count of acts an hour, a day, or both: [5/h, 10/d]".to_owned(),
            found,
            remedy: format!(
                "write how many {class} {whose} may make in an hour, `/h`, and in a day, `/d`; \
                 leave out a window to keep atomos's default, {} an hour and {} a day",
                default.hour, default.day
            ),
        }
        .at()
    };
    if rates.value.is_empty() {
        return Err(refused(at(rates), "an empty list", "[]".to_owned()));
    }
    let mut limit = default;
    let mut seen: Vec<Window> = Vec::new();
    for rate in &rates.value {
        let Some((window, count)) = counted(&rate.value) else {
            return Err(refused(
                at(rate),
                "no count of acts an hour or a day",
                format!("{:?}", rate.value.to_string()),
            ));
        };
        if seen.contains(&window) {
            return Err(refused(
                at(rate),
                "a window written twice",
                format!("{:?}", rate.value.to_string()),
            ));
        }
        seen.push(window);
        match window {
            Window::Hour => limit.hour = count,
            Window::Day => limit.day = count,
        }
    }
    // A day written below the hour's default holds the hour to it: at
    // most three a day is at most three in any hour of it.
    if !seen.contains(&Window::Hour) {
        limit.hour = limit.hour.min(limit.day);
    }
    if limit.hour > limit.day {
        return Err(refused(
            at(rates),
            "more acts allowed in an hour than in the day around it",
            format!("{} an hour and {} a day", limit.hour, limit.day),
        ));
    }
    Ok(limit)
}

/// The window and count `rate` says, where it is a count of acts an hour or
/// a day.
fn counted(rate: &Rate) -> Option<(Window, u64)> {
    match (rate.counted(), rate.per()) {
        (Counted::Packets(count), Per::Hour) => Some((Window::Hour, count)),
        (Counted::Packets(count), Per::Day) => Some((Window::Day, count)),
        _ => None,
    }
}

/// The block on its own terms ([`limits`]).
///
/// # Errors
///
/// As [`limits`].
pub fn validate(path: &str, brake: &Brake) -> Result<(), Error> {
    limits(path, Some(brake)).map(|_| ())
}

/// A warning for each rate written above its class's default in its scope
/// ([`warnings::BRAKE_RAISED`]): a limit raised lets a stolen key do more
/// before anything stops it, which weakens every machine until the project
/// acknowledges it with a reason -- and each machine holds the version that
/// carries it for four eyes.
#[must_use]
pub fn raised(brake: &Brake) -> Vec<Warning> {
    let mut said = Vec::new();
    for (class, scope, field, rate) in brake.rates() {
        let Some((window, count)) = counted(&rate.value) else {
            continue;
        };
        let default = class.default_limit(scope).over(window);
        if count <= default {
            continue;
        }
        let whose = match scope {
            Scope::Actor => "one administrator",
            Scope::Project => "every administrator together",
        };
        let (during, per) = match window {
            Window::Hour => ("an hour", "hour"),
            Window::Day => ("a day", "day"),
        };
        said.push(
            Warning::held(
                &warnings::BRAKE_RAISED,
                format!("{field} per {per}: {count}; default: {default}"),
                format!(
                    "the velocity brake lets {whose} make {count} {class} {during} ({field}, line \
                     {}), above atomos's {default}: a stolen key does that much before any \
                     machine stops it, and every machine holds the version that raises it for \
                     four eyes -- bulk work is an approval, `atomos approve`, and needs no higher \
                     limit",
                    rate.defined.line()
                ),
            )
            // A field holds a rate for each window, each a limit of its
            // own: the subject names both, and a reason for the hour's
            // never answers the day's.
            .of(format!("{field} per {per}"))
            .at(field, at(rate)),
        );
    }
    said
}

#[cfg(test)]
mod tests {
    use atomos_brake::class::Class;
    use atomos_brake::limits::{Limit, Limits, Scope};

    use super::{Brake, Together, limits, raised};
    use crate::schema::registry::{Described, Field, Kind};

    /// The help a class's field says: the brake's own words for one act of
    /// the class ([`Class::act`]), as a sentence.
    fn act_said(class: Class) -> String {
        let act = class.act();
        let mut said: String = act.chars().take(1).flat_map(char::to_uppercase).collect();
        said.push_str(act.get(1..).unwrap_or_default());
        said.push('.');
        said
    }

    /// Of `fields`, how many say a class, and the key of each whose help is
    /// not its class's act said as a sentence.
    fn said_otherwise(fields: &[Field]) -> (usize, Vec<&'static str>) {
        let mut said = 0;
        let mut otherwise = Vec::new();
        for field in fields.iter().filter(|field| field.kind == Kind::Standard) {
            let class = Class::ALL
                .into_iter()
                .find(|class| class.word() == field.key)
                .unwrap_or_else(|| panic!("{}: no class", field.key));
            if field.help != act_said(class) {
                otherwise.push(field.key);
            }
            said += 1;
        }
        (said, otherwise)
    }

    /// Verifies: S-DOC-1. Technique: exhaustive. Oracle: specification
    /// (the brake's own words, `atomos_brake::class::Class::act`).
    ///
    /// Each class's field, for one administrator and for every one
    /// together, says what the brake counts: one act of the class in the
    /// brake's own words, so that the help and what the machine counts are
    /// one text.
    #[test]
    fn each_class_s_field_says_the_act_the_brake_counts() {
        for block in [Brake::BLOCK, Together::BLOCK] {
            assert_eq!(
                said_otherwise(block.fields),
                (Class::ALL.len(), Vec::<&str>::new()),
                "{}",
                block.name
            );
        }
    }

    /// Verifies: S-DOC-1. Technique: partition. Oracle: specification.
    ///
    /// The breaker of the check above: the block's fields with the
    /// weakenings' help in other words than its act -- "Settings
    /// weakened.", where the brake counts a limit raised or a lock, a
    /// revoke or a suspension ended -- are found by the check, naming
    /// `weakenings` alone.
    #[test]
    fn a_help_in_other_words_than_its_act_is_found() {
        let mut fields = Brake::BLOCK.fields.to_vec();
        for field in &mut fields {
            if field.key == "weakenings" {
                field.help = "Settings weakened.";
            }
        }
        assert_eq!(
            said_otherwise(&fields),
            (Class::ALL.len(), vec!["weakenings"])
        );
    }

    /// Verifies: S-DOC-1. Technique: exhaustive. Oracle: specification
    /// (`Class::default_limit`).
    ///
    /// Each class's field, for one administrator and for every one
    /// together, states the limits the brake holds it to where nothing is
    /// written: its texts render them from the brake, and say each class's
    /// own.
    #[test]
    fn each_class_s_field_states_the_limits_the_brake_computes_for_its_scope() {
        for (block, scope) in [
            (Brake::BLOCK, Scope::Actor),
            (Together::BLOCK, Scope::Project),
        ] {
            let mut stated = 0;
            for field in block
                .fields
                .iter()
                .filter(|field| field.kind == Kind::Standard)
            {
                let class = Class::ALL
                    .into_iter()
                    .find(|class| class.word() == field.key)
                    .unwrap_or_else(|| panic!("{}: no class", field.key));
                let limit = class.default_limit(scope);
                assert!(
                    field
                        .absent()
                        .starts_with(&format!("`[{}/h, {}/d]`;", limit.hour, limit.day)),
                    "{}.{}: {}",
                    block.name,
                    field.key,
                    field.absent()
                );
                stated += 1;
            }
            assert_eq!(stated, Class::ALL.len(), "{}", block.name);
        }
    }

    /// The block `text` writes, as the project file's reader reads it.
    fn brake(text: &str) -> Brake {
        atomos_yaml::read(text).expect("it reads")
    }

    /// Why `text` is refused, said whole.
    fn refused(text: &str) -> String {
        let error = limits("atomos.project.yaml", Some(&brake(text))).expect_err("refused");
        atomos_error::said(&error)
    }

    #[test]
    fn no_block_and_an_empty_one_keep_every_default() {
        assert_eq!(limits("p", None).expect("read"), Limits::default());
        assert_eq!(
            limits("p", Some(&brake("{}"))).expect("read"),
            Limits::default()
        );
    }

    #[test]
    fn a_class_written_takes_its_windows_and_keeps_the_default_of_the_other() {
        let read = limits(
            "p",
            Some(&brake(
                "device_admissions: [200/h, 400/d]\ndeletions: [2/h]\nweakenings: [3/d]\n\
                 project:\n  deletions: [4/h]\n  publications: [12/h, 30/d]\n",
            )),
        )
        .expect("read");
        let actor = |class| read.of(class, Scope::Actor);
        assert_eq!(
            actor(Class::DeviceAdmissions),
            Limit {
                hour: 200,
                day: 400
            }
        );
        assert_eq!(
            actor(Class::Deletions),
            Limit {
                hour: 2,
                day: Class::Deletions.default_limit(Scope::Actor).day
            }
        );
        assert_eq!(actor(Class::Weakenings), Limit { hour: 3, day: 3 });
        assert_eq!(
            actor(Class::AdministratorGrants),
            Class::AdministratorGrants.default_limit(Scope::Actor)
        );
        assert_eq!(
            read.of(Class::Deletions, Scope::Project),
            Limit { hour: 4, day: 40 }
        );
        assert_eq!(
            read.of(Class::Publications, Scope::Project),
            Limit { hour: 12, day: 30 }
        );
        // Every class of the catalogue is a field of its own, by its word,
        // in both scopes.
        let every: String = Class::ALL
            .iter()
            .map(|class| [class.word(), ": [1/h]\n"].concat())
            .collect();
        let nested: String = Class::ALL
            .iter()
            .map(|class| ["  ", class.word(), ": [1/h]\n"].concat())
            .collect();
        let read = limits("p", Some(&brake(&format!("{every}project:\n{nested}")))).expect("read");
        assert!(Class::ALL.iter().all(|class| {
            Scope::ALL
                .iter()
                .all(|scope| read.of(*class, *scope).hour == 1)
        }));
    }

    #[test]
    fn what_is_no_count_of_acts_an_hour_or_a_day_is_refused_at_its_line() {
        for (text, problem, field) in [
            ("deletions: []\n", "an empty list", "brake.deletions"),
            (
                "deletions: [2/s]\n",
                "no count of acts an hour or a day",
                "brake.deletions",
            ),
            (
                "deletions: [2MiB/h]\n",
                "no count of acts an hour or a day",
                "brake.deletions",
            ),
            (
                "deletions: [2/h, 3/h]\n",
                "a window written twice",
                "brake.deletions",
            ),
            (
                "deletions: [30/h]\n",
                "more acts allowed in an hour than in the day around it",
                "brake.deletions",
            ),
            (
                "project:\n  deletions: [2/s]\n",
                "no count of acts an hour or a day",
                "brake.project.deletions",
            ),
        ] {
            let said = refused(text);
            assert!(said.contains(problem), "{text}: {said}");
            assert!(said.contains(field), "{text}: {said}");
        }
        assert!(
            refused("deletions: [2/s]\n").contains("atomos's default, 10 an hour and 20 a day")
        );
        assert!(
            refused("project:\n  deletions: [2/s]\n")
                .contains("every administrator together may make")
        );
        let unknown = atomos_yaml::read::<Brake>("everything: [1/h]\n");
        assert!(unknown.is_err());
        // The project's block holds no block of its own.
        let nested = atomos_yaml::read::<Brake>("project:\n  project:\n    deletions: [2/h]\n");
        assert!(nested.is_err());
    }

    #[test]
    fn a_limit_above_its_default_is_a_warning_at_its_rate_and_a_lower_one_none() {
        let written = brake(
            "administrator_grants: [50/h, 60/d]\ndeletions: [1/h, 2/d]\nweakenings: [5/h]\n\
             project:\n  deletions: [21/h]\n",
        );
        let warnings = raised(&written);
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(
            warnings[0]
                .text
                .starts_with("the velocity brake lets one administrator make 50 administrator grants an hour (brake.administrator_grants, line 1), above atomos's 3"),
            "{}",
            warnings[0].text
        );
        assert!(warnings[1].text.contains("60 administrator grants a day"));
        assert!(
            warnings[2].text.starts_with(
                "the velocity brake lets every administrator together make 21 deletions an hour \
                 (brake.project.deletions, line 5), above atomos's 20"
            ),
            "{}",
            warnings[2].text
        );
        assert_eq!(warnings[0].id(), "brake-raised");
        assert_eq!(
            warnings
                .iter()
                .map(|warning| warning.subject.as_deref())
                .collect::<Vec<_>>(),
            [
                Some("brake.administrator_grants per hour"),
                Some("brake.administrator_grants per day"),
                Some("brake.project.deletions per hour")
            ]
        );
        assert_eq!(raised(&Brake::default()), []);
        // A rate the check refuses raises nothing of its own.
        assert_eq!(raised(&brake("deletions: [20MiB/d]\n")), []);
    }
}
