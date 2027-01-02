// SPDX-License-Identifier: Apache-2.0

//! The ruleset loaded (roadmap M21.57): what the kernel holds of the table
//! held against the compiled value ([`Compiled`]) -- which chains, rules,
//! objects and sets differ -- and the one transaction that makes it the
//! value ([`Plan`]), keeping what is as the value says.
//!
//! **What stays.** A set there as the value declares it is kept with its
//! elements -- what the rules and the owner's callers wrote into it at run
//! time --, and a chain whose rules are the value's, in its order, is left
//! as it is: a reload of a ruleset changed elsewhere never empties a set
//! nor lets a packet through a chain half made. A set, an object or a
//! chain there otherwise is taken away and made again in the same
//! transaction, every rule with it, as the kernel lets nothing a rule
//! refers to be taken away under it.
//!
//! **What differs is drift** ([`differences`]): the same comparison, made
//! after the load and after each change the kernel announces, says every
//! chain, rule list, object and set the kernel holds otherwise than the
//! value.

use std::collections::{BTreeMap, BTreeSet};

use atomos_netlink::nftables::expressions::{Expression, SetReference};
use atomos_netlink::nftables::rules::{Chain, Listed, Named, Object, Rule};
use atomos_netlink::nftables::sets::{self, Element, Set};

use crate::compile::Compiled;
use crate::owner::Drift;

/// What the kernel holds of the table, as its dumps say it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kernel {
    /// Each chain by its name: the chain, where it is one atomos writes.
    pub chains: Vec<(String, Option<Chain>)>,
    /// Each rule, chain by chain.
    pub rules: Vec<Listed>,
    /// Each object by its name and the kernel's number of its kind: the
    /// object, where it is one atomos writes.
    pub objects: Vec<(String, u32, Option<Named>)>,
    /// Each named set by its name: the set, where it is one atomos writes.
    pub sets: Vec<(String, Option<Set>)>,
    /// The elements of each set asked for: the value's sets held that it
    /// gives elements or that are constant, and the rules' own sets.
    pub elements: BTreeMap<String, Vec<Element>>,
}

impl Kernel {
    /// The names of the sets whose elements the comparison reads: each set
    /// of `compiled` it gives elements or that is constant -- one given
    /// none holds none --, of those the kernel holds (`held`, its named
    /// sets by name); and each set of a rule's own that `rules` look up.
    #[must_use]
    pub fn asked(
        compiled: &Compiled,
        held: &[(String, Option<Set>)],
        rules: &[Listed],
    ) -> BTreeSet<String> {
        let mut asked: BTreeSet<String> = compiled
            .sets
            .iter()
            .filter(|(set, elements)| {
                (set.flags.constant || !elements.is_empty())
                    && held.iter().any(|(name, _)| *name == set.name)
            })
            .map(|(set, _)| set.name.clone())
            .collect();
        for rule in rules {
            for expression in &rule.expressions {
                if let Expression::Lookup {
                    set: SetReference::Named(name),
                    ..
                } = expression
                    && name.starts_with("__")
                {
                    asked.insert(name.clone());
                }
            }
        }
        asked
    }
}

/// The transaction that makes the kernel's table the value: what it takes
/// away first, then what it fills and places.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// The rules taken away, by their chain and handle.
    pub delete_rules: Vec<(String, u64)>,
    /// The chains taken away: there and not the value's, or the value's
    /// declared otherwise.
    pub delete_chains: Vec<String>,
    /// The objects taken away, by the kernel's number of their kind and
    /// their name: there otherwise, or there and not the value's -- of a
    /// kind atomos does not write among them.
    pub delete_objects: Vec<(u32, String)>,
    /// The sets taken away.
    pub delete_sets: Vec<String>,
    /// The sets given their elements: those made in the transaction, and
    /// every other the value gives elements that is not constant.
    pub fill: BTreeSet<String>,
    /// The chains whose rules are placed, the value's each in its order.
    pub place: BTreeSet<String>,
}

/// Whether `held`, a set's elements as the kernel holds them, are `given`:
/// as ranges where `set` is of intervals; the same elements where it is
/// constant; every element given among them where it is not.
fn holds(set: &Set, given: &[Element], held: &[Element]) -> bool {
    if set.flags.interval {
        let ranges = |elements: &[Element]| sets::ranges(&set.key, elements).ok();
        return if set.flags.constant {
            ranges(given) == ranges(held)
        } else {
            true
        };
    }
    let held: BTreeSet<&Element> = held.iter().collect();
    let given: BTreeSet<&Element> = given.iter().collect();
    if set.flags.constant {
        held == given
    } else {
        given.is_subset(&held)
    }
}

/// Whether `listed` is `sent`: each expression as sent, a set of the
/// rule's own by the elements the kernel holds of it.
fn same_rule(sent: &Rule, listed: &Listed, elements: &BTreeMap<String, Vec<Element>>) -> bool {
    sent.chain == listed.chain
        && sent.expressions.len() == listed.expressions.len()
        && sent
            .expressions
            .iter()
            .zip(&listed.expressions)
            .all(|(sent, read)| match (sent, read) {
                (
                    Expression::Lookup {
                        source,
                        set: SetReference::Anonymous(own),
                        destination,
                        inverted,
                    },
                    Expression::Lookup {
                        source: read_source,
                        set: SetReference::Named(name),
                        destination: read_destination,
                        inverted: read_inverted,
                    },
                ) => {
                    let held = elements.get(name).map_or(&[][..], Vec::as_slice);
                    let same = if own.interval {
                        sets::ranges(&own.key, held).ok()
                            == sets::ranges(&own.key, &own.elements).ok()
                    } else {
                        held.iter().collect::<BTreeSet<_>>()
                            == own.elements.iter().collect::<BTreeSet<_>>()
                    };
                    name.starts_with("__")
                        && same
                        && (source, destination, inverted)
                            == (read_source, read_destination, read_inverted)
                }
                (sent, read) => sent == read,
            })
}

/// Whether `read`, an object as the kernel holds it, is `sent`: a timeout
/// policy where it holds every timeout sent, the kernel's own said beside
/// them.
fn same_object(sent: &Object, read: &Object) -> bool {
    match (sent, read) {
        (Object::Timeouts(sent), Object::Timeouts(read)) => sent.held_in(read),
        (sent, read) => sent == read,
    }
}

/// How `kernel` differs from `compiled`: each chain, chain's rules,
/// object and set there otherwise, missing or not the value's.
#[must_use]
pub fn differences(compiled: &Compiled, kernel: &Kernel) -> Vec<Drift> {
    let mut drift = Vec::new();
    let chains: BTreeMap<&str, &Option<Chain>> = kernel
        .chains
        .iter()
        .map(|(name, chain)| (name.as_str(), chain))
        .collect();
    for chain in &compiled.chains {
        if chains.get(chain.name.as_str()).copied() != Some(&Some(chain.clone())) {
            drift.push(Drift::Chain(chain.name.clone()));
        }
    }
    for (name, _) in &kernel.chains {
        if !compiled.chains.iter().any(|chain| chain.name == *name) {
            drift.push(Drift::Chain(name.clone()));
        }
    }
    for chain in &compiled.chains {
        if !rules_held(compiled, kernel, &chain.name) {
            drift.push(Drift::Rules(chain.name.clone()));
        }
    }
    let objects: BTreeMap<&str, &Option<Named>> = kernel
        .objects
        .iter()
        .map(|(name, _, object)| (name.as_str(), object))
        .collect();
    for sent in &compiled.objects {
        let held = objects
            .get(sent.name.as_str())
            .copied()
            .and_then(Option::as_ref);
        if !held.is_some_and(|read| same_object(&sent.object, &read.object)) {
            drift.push(Drift::Object(sent.name.clone()));
        }
    }
    for (name, _, _) in &kernel.objects {
        if !compiled.objects.iter().any(|object| object.name == *name) {
            drift.push(Drift::Object(name.clone()));
        }
    }
    for (set, given) in &compiled.sets {
        // A set given no elements that is not constant is its writers':
        // whatever it holds is theirs. A constant one holds none.
        if given.is_empty() && !set.flags.constant {
            continue;
        }
        let held = kernel
            .elements
            .get(&set.name)
            .map_or(&[][..], Vec::as_slice);
        if !holds(set, given, held) {
            drift.push(Drift::Elements(set.name.clone()));
        }
    }
    drift
}

/// Whether the rules of `chain` the kernel holds are the value's, in its
/// order.
fn rules_held(compiled: &Compiled, kernel: &Kernel, chain: &str) -> bool {
    let sent: Vec<&Rule> = compiled
        .rules
        .iter()
        .filter(|rule| rule.chain == chain)
        .collect();
    let listed: Vec<&Listed> = kernel
        .rules
        .iter()
        .filter(|rule| rule.chain == chain)
        .collect();
    sent.len() == listed.len()
        && sent
            .iter()
            .zip(&listed)
            .all(|(sent, listed)| same_rule(sent, listed, &kernel.elements))
}

/// The transaction that makes `kernel`'s table `compiled`: every set, object
/// and chain there otherwise, or there and not the value's, taken away --
/// and then every rule, as one may refer to it --; a chain whose rules
/// differ has them all taken away and the value's placed.
#[must_use]
pub fn plan(compiled: &Compiled, kernel: &Kernel) -> Plan {
    let mut plan = Plan::default();
    let declared: BTreeMap<&str, &(Set, Vec<Element>)> = compiled
        .sets
        .iter()
        .map(|entry| (entry.0.name.as_str(), entry))
        .collect();
    let mut held_sets = BTreeSet::new();
    for (name, held) in &kernel.sets {
        let kept = declared.get(name.as_str()).is_some_and(|(set, given)| {
            held.as_ref() == Some(set)
                && (!set.flags.constant
                    || holds(
                        set,
                        given,
                        kernel.elements.get(name).map_or(&[][..], Vec::as_slice),
                    ))
        });
        if kept {
            held_sets.insert(name.as_str());
        } else {
            plan.delete_sets.push(name.clone());
        }
    }
    for (set, given) in &compiled.sets {
        if !given.is_empty() && (!held_sets.contains(set.name.as_str()) || !set.flags.constant) {
            plan.fill.insert(set.name.clone());
        }
    }
    for (name, kind, held) in &kernel.objects {
        let kept = compiled.objects.iter().any(|sent| {
            sent.name == *name
                && held
                    .as_ref()
                    .is_some_and(|read| same_object(&sent.object, &read.object))
        });
        if !kept {
            // One atomos does not write too, by the number its dump said:
            // left, it would be drift at every start.
            plan.delete_objects.push((*kind, name.clone()));
        }
    }
    for (name, held) in &kernel.chains {
        let kept = compiled
            .chains
            .iter()
            .any(|chain| chain.name == *name && held.as_ref() == Some(chain));
        if !kept {
            plan.delete_chains.push(name.clone());
        }
    }
    // A set, an object or a chain made again takes every rule with it:
    // one may refer to it, and the kernel takes none away under a rule.
    let all = !(plan.delete_sets.is_empty()
        && plan.delete_objects.is_empty()
        && plan.delete_chains.is_empty());
    for chain in &compiled.chains {
        if all || !rules_held(compiled, kernel, &chain.name) {
            plan.place.insert(chain.name.clone());
        }
    }
    for rule in &kernel.rules {
        if plan.place.contains(&rule.chain) || plan.delete_chains.contains(&rule.chain) {
            plan.delete_rules.push((rule.chain.clone(), rule.handle));
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_netlink::nftables::expressions::Expression;
    use atomos_netlink::nftables::rules::{Chain, Named, Object, Rule};
    use atomos_netlink::nftables::sets::{Element, Field, Flags, Key, Set};
    use atomos_netlink::nftables::{TableFamily, TableName};

    use super::{Kernel, differences, plan};
    use crate::compile::Compiled;
    use crate::owner::Drift;

    /// The constant set `bogons` of IPv4 addresses.
    fn bogons() -> Set {
        Set {
            name: "bogons".to_owned(),
            key: Key::new(vec![Field::Ipv4]).expect("a key"),
            flags: Flags {
                constant: true,
                ..Flags::default()
            },
            timeout: None,
            size: None,
            gc_interval: None,
        }
    }

    /// The address 192.0.2.1 as an element.
    fn address() -> Element {
        Element {
            key: vec![192, 0, 2, 1],
            ends: false,
            timeout: None,
            data: None,
        }
    }

    /// A value of `sets` alone.
    fn compiled(sets: Vec<(Set, Vec<Element>)>) -> Compiled {
        Compiled {
            table: TableName {
                family: TableFamily::Inet,
                name: "atomos".to_owned(),
            },
            sets,
            objects: Vec::new(),
            chains: Vec::new(),
            rules: Vec::new(),
        }
    }

    /// Verifies: REQ-FIREWALL-206. Technique: boundary. Oracle:
    /// specification.
    /// A constant set the value gives no elements holds none: its elements
    /// are read where the kernel holds the set, one left there is drift,
    /// and the load makes the set again, empty; one given elements is
    /// held to exactly them.
    #[test]
    fn a_constant_set_given_no_elements_holds_none_after_the_load() {
        let value = compiled(vec![(bogons(), Vec::new())]);
        let held = vec![("bogons".to_owned(), Some(bogons()))];
        assert_eq!(
            Kernel::asked(&value, &held, &[])
                .into_iter()
                .collect::<Vec<_>>(),
            ["bogons"]
        );
        assert!(Kernel::asked(&value, &[], &[]).is_empty());
        let kernel = Kernel {
            sets: held.clone(),
            elements: BTreeMap::from([("bogons".to_owned(), vec![address()])]),
            ..Kernel::default()
        };
        assert_eq!(
            differences(&value, &kernel),
            [Drift::Elements("bogons".to_owned())]
        );
        let planned = plan(&value, &kernel);
        assert_eq!(planned.delete_sets, ["bogons"]);
        assert!(planned.fill.is_empty());
        let emptied = Kernel {
            sets: held,
            elements: BTreeMap::from([("bogons".to_owned(), Vec::new())]),
            ..Kernel::default()
        };
        assert_eq!(differences(&value, &emptied), Vec::<Drift>::new());
        assert_eq!(plan(&value, &emptied).delete_sets, Vec::<String>::new());
        let mut more = address();
        more.key = vec![192, 0, 2, 2];
        let superset = Kernel {
            elements: BTreeMap::from([("bogons".to_owned(), vec![address(), more])]),
            ..emptied
        };
        let given = compiled(vec![(bogons(), vec![address()])]);
        assert_eq!(
            differences(&given, &superset),
            [Drift::Elements("bogons".to_owned())]
        );
        assert_eq!(plan(&given, &superset).delete_sets, ["bogons"]);
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition. Oracle:
    /// specification.
    /// An object of a kind atomos does not write, on a table adopted, is
    /// drift, and the load takes it away by the number of its kind the
    /// dump said, so that the next start finds none.
    #[test]
    fn an_object_of_a_kind_atomos_does_not_write_is_taken_away() {
        let value = compiled(Vec::new());
        let kernel = Kernel {
            objects: vec![("q".to_owned(), 2, None)],
            ..Kernel::default()
        };
        assert_eq!(
            differences(&value, &kernel),
            [Drift::Object("q".to_owned())]
        );
        assert_eq!(plan(&value, &kernel).delete_objects, [(2, "q".to_owned())]);
    }

    /// Verifies: REQ-FIREWALL-206. Technique: partition. Oracle:
    /// specification.
    /// A chain declared otherwise or not the value's, a chain whose rules
    /// differ and an object missing are drift, and the load takes both
    /// chains away and places every chain's rules again; a set of
    /// intervals that is not constant holds what it is given whatever the
    /// kernel holds of it, as its writers add to it.
    #[test]
    fn a_chain_otherwise_or_not_the_value_s_is_taken_away_and_rules_placed_again() {
        let chain = |name: &str| Chain {
            name: name.to_owned(),
            base: None,
        };
        let ranges = Set {
            name: "ranges".to_owned(),
            flags: Flags {
                interval: true,
                ..Flags::default()
            },
            ..bogons()
        };
        let value = Compiled {
            objects: vec![Named {
                name: "c".to_owned(),
                object: Object::Counter,
            }],
            chains: vec![chain("input"), chain("forward")],
            rules: vec![Rule {
                chain: "input".to_owned(),
                expressions: vec![Expression::Counter],
            }],
            ..compiled(vec![(ranges, vec![address()])])
        };
        let kernel = Kernel {
            chains: vec![
                ("input".to_owned(), Some(chain("input"))),
                ("forward".to_owned(), None),
                ("extra".to_owned(), None),
            ],
            ..Kernel::default()
        };
        assert_eq!(
            differences(&value, &kernel),
            [
                Drift::Chain("forward".to_owned()),
                Drift::Chain("extra".to_owned()),
                Drift::Rules("input".to_owned()),
                Drift::Object("c".to_owned()),
            ]
        );
        let plan = plan(&value, &kernel);
        assert_eq!(plan.delete_chains, ["forward", "extra"]);
        assert_eq!(
            plan.place.into_iter().collect::<Vec<_>>(),
            ["forward", "input"]
        );
        assert_eq!(plan.fill.into_iter().collect::<Vec<_>>(), ["ranges"]);
    }
}
