// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A policy as the controller carries it (`atomos_bus::controller`): its rules,
//! context by context, each as `(yubya{ys}st)` -- whose context (`0`
//! default, `1` a group, `2` a user) and its id, whether it allows, what it
//! judges (`0` own, `1` send, `2` receive), its fields by their codes
//! ([`FIELDS`]), and the file and the line it comes from, the file empty
//! for the bus's defaults. Every name is read again by its grammar: the
//! broker takes nothing its compiler would not have made.

use std::collections::BTreeMap;

use atomos_dbus::message::Kind;
use atomos_dbus::names::{BusName, ErrorName, InterfaceName, MemberName, ObjectPath};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

use super::{Criteria, Holder, Names, Origin, Permission, Policy, Rule, Verdict};

/// A rule's fields, by their codes: the one name or prefix of its party or
/// its own rule, and the header fields it names.
const FIELDS: [&str; 7] = [
    "name",
    "prefix",
    "interface",
    "member",
    "error",
    "path",
    "type",
];

/// The type of one rule.
fn rule_type() -> Type {
    Type::Struct(vec![
        Type::Byte,
        Type::Uint32,
        Type::Boolean,
        Type::Byte,
        Type::Array(Box::new(Type::DictEntry(
            Box::new(Type::Byte),
            Box::new(Type::String),
        ))),
        Type::String,
        Type::Uint64,
    ])
}

/// `policy`'s rules as a value of `a(yubya{ys}st)`.
///
/// # Errors
///
/// Where the codec cannot make the value: never for a policy of names the
/// grammar holds.
pub fn policy_value(policy: &Policy) -> Result<Value, atomos_dbus::value::Error> {
    let contexts = std::iter::once((Holder::Default, &policy.default))
        .chain(
            policy
                .groups
                .iter()
                .map(|(gid, rules)| (Holder::Group(*gid), rules)),
        )
        .chain(
            policy
                .users
                .iter()
                .map(|(uid, rules)| (Holder::User(*uid), rules)),
        );
    let mut items = Vec::new();
    for (holder, rules) in contexts {
        let (context, id) = match holder {
            Holder::Default => (0_u8, 0),
            Holder::Group(gid) => (1, gid),
            Holder::User(uid) => (2, uid),
        };
        for rule in rules {
            items.push(rule_value(context, id, rule)?);
        }
    }
    Array::new(rule_type(), items).map(Value::from)
}

/// One rule of the context `context` of `id`, as a value.
fn rule_value(context: u8, id: u32, rule: &Rule) -> Result<Value, atomos_dbus::value::Error> {
    let mut fields: Vec<(u8, String)> = Vec::new();
    let names = |names: &Names, fields: &mut Vec<(u8, String)>| match names {
        Names::Any => {}
        Names::Exact(name) => fields.push((0, name.to_string())),
        Names::Prefix(name) => fields.push((1, name.to_string())),
    };
    let permission = match &rule.permission {
        Permission::Own(own) => {
            names(own, &mut fields);
            0_u8
        }
        Permission::Send(criteria) | Permission::Receive(criteria) => {
            names(&criteria.party, &mut fields);
            let header: [(u8, Option<&str>); 5] = [
                (2, criteria.interface.as_deref()),
                (3, criteria.member.as_deref()),
                (4, criteria.error.as_deref()),
                (5, criteria.path.as_deref()),
                (6, criteria.kind.map(Kind::word)),
            ];
            fields.extend(
                header
                    .into_iter()
                    .filter_map(|(code, value)| value.map(|value| (code, value.to_owned()))),
            );
            if matches!(rule.permission, Permission::Send(_)) {
                1
            } else {
                2
            }
        }
    };
    let entries = fields
        .into_iter()
        .map(|(code, value)| (Value::Byte(code), Value::from(value.as_str())))
        .collect();
    let (file, line) = match &rule.origin {
        Origin::Base => ("", 0),
        Origin::Written { file, line } => (file.as_str(), *line),
    };
    Ok(Value::Struct(vec![
        Value::Byte(context),
        Value::Uint32(id),
        Value::Boolean(rule.verdict == Verdict::Allow),
        Value::Byte(permission),
        Array::dictionary(Type::Byte, Type::String, entries)?.into(),
        file.into(),
        Value::Uint64(line),
    ]))
}

/// A policy read from a value of `a(yubya{ys}st)`: `None` for any other,
/// or for a field its grammar refuses.
#[expect(
    clippy::disallowed_methods,
    reason = "a rule's error name is read off the controller's wire, as the launcher compiled it \
              from a policy file (decision 0319)"
)]
#[must_use]
pub fn read_policy(value: &Value) -> Option<Policy> {
    let Value::Array(rules) = value else {
        return None;
    };
    let mut policy = Policy {
        default: Vec::new(),
        groups: BTreeMap::new(),
        users: BTreeMap::new(),
    };
    for item in rules.items() {
        let [
            Value::Byte(context),
            Value::Uint32(id),
            Value::Boolean(allows),
            Value::Byte(permission),
            Value::Array(fields),
            Value::String(file),
            Value::Uint64(line),
        ] = item.fields()?
        else {
            return None;
        };
        let holder = match (context, id) {
            (0, 0) => Holder::Default,
            (1, gid) => Holder::Group(*gid),
            (2, uid) => Holder::User(*uid),
            _ => return None,
        };
        let mut read: BTreeMap<u8, &str> = BTreeMap::new();
        for entry in fields.items() {
            let Value::DictEntry(entry) = entry else {
                return None;
            };
            let (Value::Byte(code), Value::String(text)) = &**entry else {
                return None;
            };
            if usize::from(*code) >= FIELDS.len() || read.insert(*code, text).is_some() {
                return None;
            }
        }
        let party = match (read.get(&0), read.get(&1)) {
            (None, None) => Names::Any,
            (Some(name), None) => Names::Exact(BusName::read(name).ok()?),
            (None, Some(prefix)) => Names::Prefix(BusName::read(prefix).ok()?),
            (Some(_), Some(_)) => return None,
        };
        let header = |code: u8| read.get(&code).copied();
        let permission = match permission {
            0 if (2..=6).all(|code| header(code).is_none()) => Permission::Own(party),
            1 | 2 => {
                let criteria = Criteria {
                    party,
                    interface: header(2).map(InterfaceName::read).transpose().ok()?,
                    member: header(3).map(MemberName::read).transpose().ok()?,
                    error: header(4).map(ErrorName::read).transpose().ok()?,
                    path: header(5).map(ObjectPath::read).transpose().ok()?,
                    kind: match header(6) {
                        None => None,
                        Some(word) => Some(
                            [
                                Kind::MethodCall,
                                Kind::MethodReturn,
                                Kind::Signal,
                                Kind::Error,
                            ]
                            .into_iter()
                            .find(|kind| kind.word() == word)?,
                        ),
                    },
                };
                if *permission == 1 {
                    Permission::Send(criteria)
                } else if matches!(criteria.party, Names::Prefix(_)) {
                    // No file can write a receive_sender_prefix.
                    return None;
                } else {
                    Permission::Receive(criteria)
                }
            }
            _ => return None,
        };
        let origin = if file.is_empty() {
            Origin::Base
        } else {
            Origin::Written {
                file: file.clone(),
                line: *line,
            }
        };
        policy.context(holder).push(Rule {
            verdict: if *allows {
                Verdict::Allow
            } else {
                Verdict::Deny
            },
            permission,
            origin,
        });
    }
    Some(policy)
}
