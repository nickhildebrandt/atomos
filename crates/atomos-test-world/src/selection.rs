// SPDX-License-Identifier: Apache-2.0

//! How a test names the claims it selects of a machine's: those it says
//! fail where it boots the machine, and those it leaves out or judges alone.
//!
//! A name is a claim's id, or -- ending in `/` or `:`, the end of a part of
//! an id -- the beginning of every id it begins ([`names`]). A test hands
//! the claims it says fail where it boots the machine -- a world it does
//! not stand for, a member of a pool it took away -- to the machine's
//! daemon as the system credential `atomos.failing` (docs/boot/testd.md);
//! the daemon asks and says each as any other and does not give the machine
//! its time to settle for them, and the test checks that each failed and
//! excuses those failures alone. A claim another machine the test starts
//! later answers for -- a bond's partner -- is no such claim: the test
//! defers the machine's round until that machine stands, by the credential
//! `atomos.deferred` (docs/boot/testd.md, "Asked on its line"), and the
//! claim holds when it is asked.
//! A test that leaves claims out names them -- or, judging some alone, every
//! other -- and expands the names into the ids it hands the daemon as
//! `atomos.left-out`, which the daemon reads by id and never asks; `atomos
//! test --leave-out` expands its names alike.
//!
//! The daemon, the tests and `atomos test` read a name by this one rule. Read two ways, a
//! name the test took for a beginning of ids and the daemon for one id
//! excused a failure the daemon had waited the whole window for
//! (`dns:threats/feodo` and `dns:threats/feodo/version`, measured
//! 2026-12-23: sixty seconds of a vaulted machine's start).

/// Whether the name `name` names the claim `id`: the claim itself, or --
/// a name ending in `/` or `:`, the end of a part of an id -- every claim
/// whose id begins with it. Never a claim whose id a name merely begins,
/// which would take a claim nobody named: `dns:valid` names neither
/// `dns:validates` nor `dns:valid/x`.
#[must_use]
pub fn names(name: &str, id: &str) -> bool {
    id == name || (begins_ids(name) && id.starts_with(name))
}

/// Whether the name `name` is the beginning of ids rather than one id: it
/// ends in `/` or `:`, the end of a part of an id ([`names`]).
#[must_use]
pub fn begins_ids(name: &str) -> bool {
    name.ends_with(['/', ':'])
}

/// Whether any of the names in `named` -- apart by spaces or lines, as a
/// credential holds them -- names the claim `id` ([`names`]).
#[must_use]
pub fn any_names(named: &str, id: &str) -> bool {
    named.split_whitespace().any(|name| names(name, id))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{any_names, begins_ids, names};

    #[test]
    fn a_name_is_its_claim_or_the_beginning_of_claims_ending_their_part() {
        assert!(names("dns:validates", "dns:validates"));
        assert!(names("networks:aggregated/", "networks:aggregated/private"));
        assert!(names("dns:", "dns:refuses_forgeries"));
        for (name, id) in [
            // A beginning that ends no part names none it begins.
            ("dns:threats/feodo", "dns:threats/feodo/version"),
            ("dns:valid", "dns:validates"),
            ("boot:machine_id_kept", "boot:machine_id_kept_after_reset"),
            // Nor one it does not begin.
            ("networks:aggregated/", "networks:up/private"),
            ("dns:validates", "dns:valid"),
        ] {
            assert!(!names(name, id), "{name} named {id}");
        }
    }

    #[test]
    fn a_name_ending_a_part_begins_ids_and_any_other_is_one_id() {
        for name in ["dns:", "networks:aggregated/", "updates:"] {
            assert!(begins_ids(name), "{name}");
        }
        for name in ["dns:validates", "networks:aggregated", "", "dns:x."] {
            assert!(!begins_ids(name), "{name}");
        }
    }

    #[test]
    fn the_names_are_apart_by_spaces_or_lines_and_none_names_nothing() {
        let failing = "dns:validates\nnetworks:aggregated/ boot:machine_id_kept\n";
        for id in [
            "dns:validates",
            "networks:aggregated/private",
            "boot:machine_id_kept",
        ] {
            assert!(any_names(failing, id), "{id}");
        }
        for id in ["dns:refuses_forgeries", "networks:up/private"] {
            assert!(!any_names(failing, id), "{id}");
        }
        assert!(!any_names("", "dns:validates"));
        assert!(!any_names(" \n", "dns:validates"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_claim_names_itself_and_a_part_ended_names_what_follows_it(
            part in "[a-z_]{1,8}[:/]",
            rest in "[a-z_/]{0,12}",
        ) {
            let id = format!("{part}{rest}");
            prop_assert!(names(&id, &id));
            prop_assert!(names(&part, &id));
            let told = format!("x:y {part}\n");
            prop_assert!(any_names(&told, &id));
        }

        #[test]
        fn a_name_ending_no_part_names_only_itself(
            name in "[a-z_:/]{0,8}[a-z_]",
            more in "[a-z_/:]{1,8}",
        ) {
            let longer = format!("{name}{more}");
            prop_assert!(!names(&name, &longer));
        }
    }
}
