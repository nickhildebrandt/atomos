// SPDX-License-Identifier: Apache-2.0

//! What a workload's database and its migrations are called, said once for
//! every crate that names them -- the configuration that derives a
//! workload's objects, the modules' migration declarations and
//! `atomos-db`, which writes them into SQL: no Diesel and nothing of the
//! build side, so that each reaches it.
//!
//! - **The role names** (DAS-100): a workload's roles are its name, each
//!   hyphen an underscore -- a workload's name has no underscore, so two
//!   workloads' roles never meet -- and the role's word ([`role`]), for a
//!   name short enough that every name derived of it is kept whole
//!   ([`NAME_WITH_A_DATABASE`]).
//! - **The phases** (DAS-900, DAS-905): when in a rollout a migration runs
//!   ([`Phase`]), the one vocabulary, a contract naming the expand whose
//!   change it completes where it completes one.
//! - **The order** (DAS-900): a contract completes an expand that runs
//!   before it ([`incomplete`]), the one rule every set of migrations is
//!   held to, whichever order its own runs in.
//!
//! ```
//! use atomos_database_terms::{Phase, role};
//!
//! assert_eq!(role("my-shop", "migrator"), "my_shop_migrator");
//! let phase: Phase<&str> = Phase::Contract { completes: Some("widen") };
//! assert_eq!(phase.word(), "contract");
//! ```

#![forbid(unsafe_code)]

/// The longest identifier PostgreSQL keeps whole: `NAMEDATALEN` less its
/// terminating byte; a longer one is cut, silently, to this many bytes.
pub const LONGEST: usize = 63;

/// The longest name of a workload with a database: its Services'
/// `<name>-database-rw` is one DNS label, and its roles' `<name>_migrator`
/// one PostgreSQL identifier, each 63 characters at most -- a longer name
/// PostgreSQL would cut, and two roles would meet.
pub const NAME_WITH_A_DATABASE: usize = LONGEST - "-database-rw".len();

/// The identifier a workload's name `workload` is in SQL: its schema's
/// name, and the stem of its roles' -- each hyphen an underscore.
#[must_use]
pub fn identifier(workload: &str) -> String {
    workload.replace('-', "_")
}

/// The name a PostgreSQL role of `workload` takes: its [`identifier`] and
/// the role's word `of` -- `owner`, `migrator` or `runtime` (DAS-100).
#[must_use]
pub fn role(workload: &str, of: &str) -> String {
    format!("{}_{of}", identifier(workload))
}

/// When in a rollout a migration runs (atomos-migrations §2.2): an expand
/// before and during the roll, a contract and a convert after the group's
/// finalisation (DAS-905). `N` is what names a migration where its set is
/// written: a module's declared name, a Diesel migration's directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase<N> {
    /// Compatible with the generation before; runs before or during the
    /// roll.
    Expand,
    /// Removes what the generation before needed, after finalisation; it
    /// names the expand whose change it completes, where it completes one
    /// (the parallel change: expand, migrate, contract).
    Contract {
        /// The expand this contract completes.
        completes: Option<N>,
    },
    /// Converts stored data into the new form, after finalisation.
    Convert,
}

impl<N> Phase<N> {
    /// The word a migration's name, or a declaration's canonical form,
    /// writes.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Expand => "expand",
            Self::Contract { .. } => "contract",
            Self::Convert => "convert",
        }
    }
}

/// A migration as the order reads it: its name, and its phase.
pub trait Ordered {
    /// What names a migration in its set.
    type Name: PartialEq;

    /// Its name.
    fn name(&self) -> &Self::Name;

    /// When in a rollout it runs.
    fn phase(&self) -> &Phase<Self::Name>;
}

/// A contract whose expand does not run before it; `N` names the expand.
#[derive(Debug, PartialEq, Eq)]
pub enum Incomplete<'a, M, N> {
    /// It completes an expand that runs only after it: `first`, the first
    /// of the set's expands of that name.
    AfterIt {
        /// The contract.
        contract: &'a M,
        /// The first expand of the name it completes.
        first: &'a M,
    },
    /// It completes an expand the set has none of.
    Without {
        /// The contract.
        contract: &'a M,
        /// The expand it names.
        expand: &'a N,
    },
}

/// The contracts of `members` that complete no expand running before them,
/// `before(contract, expand)` saying whether `expand` runs before
/// `contract` in the set's own order. Of several expands of one name, any
/// one before the contract will do; a contract that completes none is held
/// to nothing -- a field no longer written, removed -- and a name expanded,
/// contracted and expanded again years later is a new expand, which a
/// contract after it may complete.
pub fn incomplete<'a, M: Ordered>(
    members: &[&'a M],
    before: impl Fn(&M, &M) -> bool,
) -> Vec<Incomplete<'a, M, M::Name>> {
    let mut found = Vec::new();
    for &contract in members {
        let Phase::Contract {
            completes: Some(expand),
        } = contract.phase()
        else {
            continue;
        };
        let expands: Vec<&'a M> = members
            .iter()
            .copied()
            .filter(|member| member.name() == expand && matches!(member.phase(), Phase::Expand))
            .collect();
        match expands.first() {
            None => found.push(Incomplete::Without { contract, expand }),
            Some(&first) if !expands.iter().any(|&one| before(contract, one)) => {
                found.push(Incomplete::AfterIt { contract, first });
            }
            Some(_) => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Incomplete, LONGEST, NAME_WITH_A_DATABASE, Ordered, Phase, identifier, incomplete, role,
    };

    /// A migration of a list, run in the list's order.
    #[derive(Debug, PartialEq, Eq)]
    struct Listed {
        name: &'static str,
        phase: Phase<&'static str>,
    }

    impl Ordered for Listed {
        type Name = &'static str;

        fn name(&self) -> &&'static str {
            &self.name
        }

        fn phase(&self) -> &Phase<&'static str> {
            &self.phase
        }
    }

    fn expand(name: &'static str) -> Listed {
        Listed {
            name,
            phase: Phase::Expand,
        }
    }

    fn contract(name: &'static str, completes: Option<&'static str>) -> Listed {
        Listed {
            name,
            phase: Phase::Contract { completes },
        }
    }

    /// The contracts of `list` whose expand does not run before them, in
    /// the list's order: `<contract> after <first expand>` or `<contract>
    /// without <expand>`.
    fn refused(list: &[Listed]) -> Vec<String> {
        let members: Vec<&Listed> = list.iter().collect();
        let at = |one: &Listed| list.iter().position(|member| std::ptr::eq(member, one));
        incomplete(&members, |contract, expand| at(expand) < at(contract))
            .into_iter()
            .map(|found| match found {
                Incomplete::AfterIt { contract, first } => {
                    format!("{} after {}", contract.name, first.name)
                }
                Incomplete::Without { contract, expand } => {
                    format!("{} without {expand}", contract.name)
                }
            })
            .collect()
    }

    /// Verifies: REQ-DATABASE-188.
    ///
    /// REQ-DATABASE-188: a workload's roles are its name with each
    /// hyphen an underscore and the role's word, `my-shop`'s as cnpg's
    /// manifests and `atomos-db` name them.
    /// Technique: partition: a name with hyphens, one without.
    /// Oracle: DAS-100's `<application>_owner`, `_migrator`, `_runtime`.
    #[test]
    fn a_workload_s_roles_are_its_name_with_underscores_and_the_role_s_word() {
        assert_eq!(identifier("my-shop"), "my_shop");
        assert_eq!(role("my-shop", "migrator"), "my_shop_migrator");
        assert_eq!(role("my-shop", "owner"), "my_shop_owner");
        assert_eq!(role("shop", "runtime"), "shop_runtime");
    }

    /// Verifies: REQ-DATABASE-188.
    ///
    /// REQ-DATABASE-188: the longest name with a database keeps its
    /// longest role and its Service's name within PostgreSQL's and DNS's 63.
    /// Technique: boundary value: a name of the longest length.
    /// Oracle: `NAMEDATALEN` 64 less its terminator; RFC 1035's label.
    #[test]
    fn the_longest_name_with_a_database_keeps_every_derived_name_whole() {
        assert_eq!(NAME_WITH_A_DATABASE, 51);
        let longest = "a".repeat(NAME_WITH_A_DATABASE);
        assert!(role(&longest, "migrator").len() <= LONGEST);
        assert_eq!(format!("{longest}-database-rw").len(), LONGEST);
    }

    /// Verifies: REQ-DATABASE-189.
    ///
    /// REQ-DATABASE-189: each phase writes its word.
    /// Technique: partition over the three phases.
    /// Oracle: atomos-migrations §2.2's words.
    #[test]
    fn each_phase_writes_its_word() {
        let words: Vec<&str> = [
            Phase::Expand,
            Phase::Contract {
                completes: Some("a"),
            },
            Phase::Convert,
        ]
        .iter()
        .map(Phase::word)
        .collect();
        assert_eq!(words, ["expand", "contract", "convert"]);
    }

    /// Verifies: REQ-DATABASE-191.
    ///
    /// REQ-DATABASE-191: a contract completes an expand of its name
    /// that runs before it; one after it alone, or none, is refused; a contract
    /// that completes nothing is held to nothing; and a name contracted and
    /// expanded again years later is completed by the contract after the new
    /// expand.
    /// Technique: decision table over where the named expand stands.
    /// Oracle: DAS-900's "a contracting migration that precedes an
    /// expanding one it depends on is refused"; the parallel change.
    #[test]
    fn a_contract_completes_an_expand_that_runs_before_it() {
        let none: [String; 0] = [];
        assert_eq!(
            refused(&[expand("widen"), contract("drop", Some("widen"))]),
            none
        );
        assert_eq!(
            refused(&[contract("drop", Some("widen")), expand("widen")]),
            ["drop after widen"]
        );
        assert_eq!(
            refused(&[contract("drop", Some("widen"))]),
            ["drop without widen"]
        );
        assert_eq!(refused(&[contract("drop", None), expand("x")]), none);
        // 2027 removes an old column, 2028 brings the subject back and
        // a later contract completes the new expand.
        assert_eq!(
            refused(&[
                contract("2027_drop_email", None),
                expand("2028_add_email"),
                contract("2029_drop_old", Some("2028_add_email")),
            ]),
            none
        );
        // Two expands of one name, one before the contract: it completes.
        assert_eq!(
            refused(&[
                expand("widen"),
                contract("drop", Some("widen")),
                expand("widen"),
            ]),
            none
        );
        // A convert of the name completes nothing.
        let convert = Listed {
            name: "widen",
            phase: Phase::Convert,
        };
        assert_eq!(
            refused(&[convert, contract("drop", Some("widen"))]),
            ["drop without widen"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DATABASE-188.
        ///
        /// REQ-DATABASE-188: two workloads' roles never meet, and a
        /// role is an identifier PostgreSQL takes unquoted.
        /// Technique: property over any two names of the configuration's
        /// grammar, its letters, digits and hyphens.
        /// Oracle: DAS-100 ("a name has no underscore, so two workloads'
        /// never meet"); PostgreSQL's unquoted identifiers (PG §4.1.1).
        #[test]
        fn two_workloads_roles_never_meet(
            one in "[a-z]([a-z0-9-]{0,20}[a-z0-9])?",
            other in "[a-z]([a-z0-9-]{0,20}[a-z0-9])?",
        ) {
            let migrator = role(&one, "migrator");
            prop_assert!(migrator
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'));
            prop_assert_eq!(migrator == role(&other, "migrator"), one == other);
        }
    }
}
