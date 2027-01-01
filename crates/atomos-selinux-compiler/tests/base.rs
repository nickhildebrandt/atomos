// SPDX-License-Identifier: Apache-2.0

//! The base's one text, and the oracle's answer to it (roadmap M4.327): the
//! print of the whole base ([`Policy::whole_text`]) held to its golden,
//! `tests/golden/oracle/base/policy.cil`, which is what a person reviews; and
//! `secilc` 3.12.2's answer to that same text in the oracle's guest
//! (docs/build/selinux-oracle.md), kept as its readings
//! (`tests/fixtures/oracle/`): it compiled it, and the text it compiled is
//! the golden, by its SHA-256. A change of the base moves the golden
//! (`ATOMOS_BLESS=1`) and leaves the answer to the text before, which fails
//! here until the guest is asked again -- no test calls `secilc`.
//!
//! [`Policy::whole_text`]: atomos_selinux_policy::Policy::whole_text

#[path = "common/files.rs"]
mod files;

use atomos_selinux_compiler::base;
use atomos_selinux_policy::{Policy, Reason, Statement};

use files::kept;

/// The base, made.
fn made() -> Policy {
    base::policy().unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// Requirement: the base prints as its golden, the text people review and
/// the oracle compiles. Verifies: M4.327. Technique: golden. Oracle: the
/// golden, reviewed.
#[test]
fn the_base_prints_as_its_golden() {
    atomos_testkit::golden::held(kept("golden/oracle/base/policy.cil"), made().whole_text());
}

/// Requirement: `secilc`, the oracle, compiled the base's print -- the
/// text it was handed is the golden's, by its SHA-256 -- and said nothing
/// of it. Verifies: M4.327 (02-selinuxrecipes' guest: the base compiles in
/// the oracle's guest). Technique: differential, against the recorded
/// answer of `secilc` 3.12.2. Oracle: reference -- `secilc` of the release
/// the line pins.
#[test]
fn the_oracle_compiled_the_base_s_print_and_said_nothing() {
    let readings = std::fs::read_to_string(kept("fixtures/oracle/readings.tsv"))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let row: Vec<&str> = readings
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|row| row.first() == Some(&"base"))
        .expect("the base's reading");
    let text = made().whole_text();
    let handed = atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()));
    // The case, secilc's status, the policy's and file_contexts' SHA-256,
    // and the SHA-256 of the text it was handed.
    let [_, status, policy, _, input] = row[..] else {
        panic!("a reading of five columns: {row:?}");
    };
    assert_eq!(
        input, handed,
        "the oracle was handed another text than the base's print"
    );
    assert_eq!(status, "0", "secilc refused the base");
    assert_eq!(policy.len(), 64, "no binary policy: {row:?}");
    let said = std::fs::read_to_string(kept("fixtures/oracle/base/messages"))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert_eq!(said, "", "secilc said something of the base");
}

/// Requirement: every statement of the base is under an item of the base,
/// never a program's field, and every type, role and user it names is
/// declared by it -- CIL declares none of them itself, not even `object_r`
/// -- each context's role one its user holds, and its type one its role
/// holds.
/// Verifies: M4.327 (decision 0411 rule 3: every statement says why).
/// Technique: partition over the base's statements. Oracle: specification.
#[test]
fn every_statement_is_an_item_of_the_base_and_every_name_it_uses_is_declared() {
    let policy = made();
    for (reason, _) in policy.parts() {
        assert!(matches!(reason, Reason::Base(_)), "{}", reason.text());
    }
    let declared = |kind: fn(&Statement) -> Option<String>| -> Vec<String> {
        policy.statements().filter_map(kind).collect()
    };
    let types = declared(|statement| match statement {
        Statement::Type(name) => Some(name.to_string()),
        _ => None,
    });
    let roles = declared(|statement| match statement {
        Statement::Role(name) => Some(name.to_string()),
        _ => None,
    });
    let users = declared(|statement| match statement {
        Statement::User(name) => Some(name.to_string()),
        _ => None,
    });
    let role_types: Vec<(String, String)> = policy
        .statements()
        .filter_map(|statement| match statement {
            Statement::RoleType { role, kind } => Some((role.to_string(), kind.to_string())),
            _ => None,
        })
        .collect();
    let held: Vec<(String, String)> = policy
        .statements()
        .filter_map(|statement| match statement {
            Statement::UserRole { user, role } => Some((user.to_string(), role.to_string())),
            _ => None,
        })
        .collect();
    for statement in policy.statements() {
        let named = match statement {
            Statement::SidContext { context, .. }
            | Statement::FileSystemUse { context, .. }
            | Statement::GenericFileSystemContext { context, .. } => {
                let role = context.role.to_string();
                assert!(roles.contains(&role), "the role {role} is not declared");
                let user = context.user.to_string();
                assert!(users.contains(&user), "the user {user} is not declared");
                assert!(
                    held.contains(&(user.clone(), role.clone())),
                    "{user} does not hold {role}"
                );
                let pair = (role, context.kind.to_string());
                assert!(
                    role_types.contains(&pair),
                    "{} does not hold {}",
                    pair.0,
                    pair.1
                );
                pair.1
            }
            Statement::RoleType { role, kind } => {
                assert!(roles.contains(&role.to_string()), "{role}");
                kind.to_string()
            }
            Statement::Access { source, target, .. } => {
                if let atomos_selinux_policy::Target::Named(target) = target {
                    assert!(types.contains(&target.to_string()), "{target}");
                }
                source.to_string()
            }
            _ => continue,
        };
        assert!(types.contains(&named), "{named} is not declared");
    }
}

/// Requirement: a file of `file_t`, the type of a file without a label,
/// may lie only on a file system where one can be made -- one that stores
/// labels, and tmpfs, onto which the root's overlay copies the image's
/// unlabelled files -- and on no file system labelled by path or by its
/// maker otherwise (the stricter side). Verifies: M4.327. Technique:
/// equality over every grant of `filesystem associate` to `file_t`.
/// Oracle: specification.
#[test]
fn a_file_without_a_label_may_lie_only_where_one_can_be_made() {
    let mut on: Vec<String> = made()
        .statements()
        .filter_map(|statement| match statement {
            Statement::Access {
                source,
                target: atomos_selinux_policy::Target::Named(target),
                class,
                ..
            } if source.to_string() == "file_t" && class.to_string() == "filesystem" => {
                Some(target.to_string())
            }
            _ => None,
        })
        .collect();
    on.sort_unstable();
    assert_eq!(
        on,
        [
            "btrfs_t",
            "ext2_t",
            "ext3_t",
            "ext4_t",
            "overlay_t",
            "tmpfs_t",
            "xfs_t",
            "zfs_t"
        ]
    );
}
