// SPDX-License-Identifier: Apache-2.0

//! The skeleton of the categories (MCS): one sensitivity and the categories
//! it may be given, in their order ([decision 0451] item 8;
//! selinuxhardening §5 rule 1). 2048 of them, the split's form: pods drawn
//! by containerd below 256, workloads with lasting data, persons and apps
//! above. That the kernel, `secilc` and atomos's own compiler take 2048 is
//! 06-cilmls' to prove; should one not, its fallback moves the split inside
//! 1024 and this count with it. The split's table is 05-selinuxbase2's and
//! the constraints that make the categories separate anything are
//! 06-cilmls': until they are written, a category is a label and nothing
//! judges it.
//!
//! [decision 0451]: ../../../../docs/decisions/0451-selinux-is-atomos-s-mandatory-access-control.md

use atomos_selinux_policy::{Categories, Invalid, NameList, Policy, Statement};

use super::Vocabulary;

/// The reason of the categories' skeleton.
pub const WHY: &str = "the categories' skeleton: one sensitivity, s0, and 2048 categories, c0 to \
                       c2047, the split's form";

/// The one sensitivity.
pub const SENSITIVITY: &str = "s0";

/// How many categories there are: `c0` to `c2047`.
pub const COUNT: usize = 2048;

/// The category numbered `number`: `c` and the number.
#[must_use]
pub fn category(number: usize) -> String {
    format!("c{number}")
}

/// The run of every category of `order`, from its first to its last.
///
/// # Errors
///
/// None: a list names one at least ([`Invalid::EmptySet`] if it did not).
pub(super) fn run(order: &NameList) -> Result<Categories, Invalid> {
    let names = order.names();
    names
        .first()
        .zip(names.last())
        .map(|(first, last)| Categories::Run {
            first: first.clone(),
            last: last.clone(),
        })
        .ok_or(Invalid::EmptySet)
}

/// The sensitivity, the categories and their orders, under their reason.
pub(super) fn added(policy: &mut Policy, words: &Vocabulary) {
    let mut statements = vec![
        Statement::Sensitivity(words.sensitivity.clone()),
        Statement::SensitivityOrder(words.sensitivities.clone()),
        Statement::CategoryOrder(words.categories.clone()),
        Statement::SensitivityCategory {
            sensitivity: words.sensitivity.clone(),
            categories: words.every_category.clone(),
        },
    ];
    statements.extend(
        words
            .categories
            .names()
            .iter()
            .cloned()
            .map(Statement::Category),
    );
    for statement in statements {
        policy.insert(words.of_categories.clone(), statement);
    }
}
