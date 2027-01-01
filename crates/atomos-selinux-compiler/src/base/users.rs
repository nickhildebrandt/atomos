// SPDX-License-Identifier: Apache-2.0

//! The one `SELinux` user and the roles every context of the base is
//! written with. atomos separates by type and by category, never by
//! `SELinux` user (as Bottlerocket and Android do): one user, `system_u`,
//! whose range spans every category, so that a context at any of them is
//! valid; the processes' role, `system_r`, which holds each domain; and the
//! objects' role, `object_r`, which the kernel lets every user hold on an
//! object and which CIL, unlike the kernel's policy language, has the
//! policy declare and give the user (`secilc` 3.12.2 refuses a context of
//! an undeclared `object_r`, and one of a user without it).

use atomos_selinux_policy::{Level, Policy, Range, Statement};

use super::Vocabulary;

/// The reason of the user and the roles.
pub const WHY: &str = "the one SELinux user, system_u, its role for processes, system_r, the \
                       objects' role, object_r, and its range over every category";

/// The one `SELinux` user.
pub const USER: &str = "system_u";

/// The processes' role.
pub const PROCESSES: &str = "system_r";

/// The objects' role, which the policy declares and gives the user, as
/// CIL has it.
pub const OBJECTS: &str = "object_r";

/// The user and the two roles, under their reason; each domain's
/// `roletype` is written where the domain is.
pub(super) fn added(policy: &mut Policy, words: &Vocabulary) {
    let highest = Level {
        sensitivity: words.sensitivity.clone(),
        categories: Some(words.every_category.clone()),
    };
    for statement in [
        Statement::User(words.user.clone()),
        Statement::Role(words.processes.clone()),
        Statement::Role(words.objects.clone()),
        Statement::UserRole {
            user: words.user.clone(),
            role: words.processes.clone(),
        },
        Statement::UserRole {
            user: words.user.clone(),
            role: words.objects.clone(),
        },
        Statement::UserLevel {
            user: words.user.clone(),
            level: words.lowest.clone(),
        },
        Statement::UserRange {
            user: words.user.clone(),
            range: Range {
                low: words.lowest.clone(),
                high: highest,
            },
        },
    ] {
        policy.insert(words.of_users.clone(), statement);
    }
}
