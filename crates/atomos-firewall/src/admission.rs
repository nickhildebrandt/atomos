// SPDX-License-Identifier: Apache-2.0

//! A request admitted: a change of a set's elements, read from the wire by
//! the interface ([`atomos_firewall_interface::call::read`]), judged here
//! against the build's declaration and the caller's user, as the kernel
//! said it at the connection (`SO_PEERCRED`) -- the set declared, the
//! caller among its writers, each text a value of the set's key field by
//! field, each timeout one the set takes -- and made the kernel's elements
//! ([`Admitted`]). Nothing reaches the kernel that was not admitted.
//!
//! **The texts of the values.** An IPv4 or IPv6 address as the standard
//! library reads one -- dotted decimal without leading zeros, RFC 5952's
//! forms and every other RFC 4291 allows --; a hardware address as six
//! pairs of hexadecimal digits joined by colons; a port as decimal digits
//! with no sign and no leading nought, at most 65535. A timeout is between
//! one second and [`LONGEST_TIMEOUT`], and only in a set that takes
//! timeouts.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use atomos_firewall_interface::call::{self, Change};
use atomos_firewall_interface::reply::Refusal;
use atomos_netlink::nftables::sets::{Element, Field, Key, Value};

use crate::declaration::Declaration;

/// The longest timeout an element is asked with: a day.
pub const LONGEST_TIMEOUT: u32 = 86_400;

/// A change admitted: the set's name and the kernel's elements to add and
/// to take away. Only [`admitted`] makes one, so that nothing reaches the
/// owner that was not judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    set: String,
    add: Vec<Element>,
    remove: Vec<Element>,
}

impl Admitted {
    /// The set.
    #[must_use]
    pub fn set(&self) -> &str {
        &self.set
    }

    /// The elements added.
    #[must_use]
    pub fn add(&self) -> &[Element] {
        &self.add
    }

    /// The elements taken away, before those added.
    #[must_use]
    pub fn remove(&self) -> &[Element] {
        &self.remove
    }
}

/// Why a change is not admitted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    /// The caller is no set's writer, or not the set's.
    #[error("the caller may not change the set")]
    NotAllowed,
    /// The interface's refusal: no such set, or an element that is no
    /// value of the set's key.
    #[error("the change is refused: {0}")]
    Refusal(Refusal),
}

/// `change`, asked by the user `caller`, judged against `declaration`.
///
/// # Errors
///
/// [`Denied::NotAllowed`] for a caller who writes no set, before the set
/// is looked for, so that such a caller learns no set's name;
/// [`Denied::Refusal`] with `NoSuchSet` for a set the build did not
/// declare; [`Denied::NotAllowed`] for a caller not among the set's
/// writers; [`Denied::Refusal`] with `ValueRefused` for the first element
/// -- through `add`, then `remove` -- whose text is no value of its field,
/// or whose timeout the set does not take.
pub fn admitted(
    change: &Change,
    caller: u32,
    declaration: &Declaration,
) -> Result<Admitted, Denied> {
    if !declaration
        .sets()
        .any(|declared| declared.writers.contains(&caller))
    {
        return Err(Denied::NotAllowed);
    }
    let declared = declaration
        .set(&change.set)
        .ok_or_else(|| Denied::Refusal(Refusal::NoSuchSet(change.set.clone())))?;
    if !declared.writers.contains(&caller) {
        return Err(Denied::NotAllowed);
    }
    let key = &declared.set.key;
    let takes_timeouts = declared.set.flags.timeout;
    let mut places = 0..;
    let mut convert = |elements: &[call::Element]| {
        elements
            .iter()
            .map(|element| {
                let place = places.next().unwrap_or(usize::MAX);
                let refused = |value| {
                    Denied::Refusal(Refusal::ValueRefused {
                        element: place,
                        value,
                    })
                };
                let values = values(key, &element.values).map_err(|value| refused(Some(value)))?;
                let timeout = match element.timeout {
                    None => None,
                    Some(seconds) if takes_timeouts && (1..=LONGEST_TIMEOUT).contains(&seconds) => {
                        Some(Duration::from_secs(u64::from(seconds)))
                    }
                    Some(_) => return Err(refused(None)),
                };
                let mut admitted = Element::of(key, &values).map_err(|_| refused(None))?;
                admitted.timeout = timeout;
                Ok(admitted)
            })
            .collect::<Result<Vec<_>, Denied>>()
    };
    let add = convert(&change.add)?;
    let remove = convert(&change.remove)?;
    Ok(Admitted {
        set: change.set.clone(),
        add,
        remove,
    })
}

/// The values `texts` say, one for each of `key`'s fields.
///
/// # Errors
///
/// The place of the first text that is no value of its field, or of the
/// first missing or beyond the key's fields.
fn values(key: &Key, texts: &[String]) -> Result<Vec<Value>, usize> {
    let fields = key.fields();
    if texts.len() != fields.len() {
        return Err(texts.len().min(fields.len()));
    }
    fields
        .iter()
        .zip(texts)
        .enumerate()
        .map(|(place, (field, text))| value(*field, text).ok_or(place))
        .collect()
}

/// The value of `field` that `text` says.
fn value(field: Field, text: &str) -> Option<Value> {
    match field {
        Field::Ipv4 => text.parse::<Ipv4Addr>().ok().map(Value::Ipv4),
        Field::Ipv6 => text.parse::<Ipv6Addr>().ok().map(Value::Ipv6),
        Field::Ether => hardware(text).map(Value::Ether),
        Field::Port => port(text).map(Value::Port),
        // Keys of the rules' own, which no caller's set has.
        Field::Interface
        | Field::Protocol
        | Field::State
        | Field::AddressType
        | Field::Icmpv6Type
        | Field::Mark => None,
    }
}

/// A hardware address of six pairs of hexadecimal digits joined by colons.
fn hardware(text: &str) -> Option<[u8; 6]> {
    let mut address = [0; 6];
    let mut pairs = text.split(':');
    for byte in &mut address {
        let pair = pairs.next()?;
        if pair.len() != 2 || !pair.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    pairs.next().is_none().then_some(address)
}

/// A port of decimal digits, with no sign and no leading nought.
fn port(text: &str) -> Option<u16> {
    let digits = text.bytes().all(|digit| digit.is_ascii_digit());
    let leading = text.len() > 1 && text.starts_with('0');
    (digits && !leading).then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use atomos_firewall_interface::call::{Change, Element as Asked};
    use atomos_firewall_interface::reply::Refusal;
    use atomos_netlink::nftables::sets::{Element, Field, Flags, Key, Set, Value};
    use atomos_netlink::nftables::{TableFamily, TableName};
    use proptest::prelude::{any, proptest};

    use super::{Admitted, Denied, LONGEST_TIMEOUT, admitted, hardware, port, value};
    use crate::declaration::{Declaration, Declared};

    /// The link agent's user.
    const AGENT: u32 = 990;

    fn declaration() -> Declaration {
        let set = |name: &str, fields: Vec<Field>, timeout: bool, writers: &[u32]| Declared {
            set: Set {
                name: name.to_owned(),
                key: Key::new(fields).expect("a key"),
                flags: Flags {
                    timeout,
                    ..Flags::default()
                },
                timeout: None,
                size: Some(64),
                gc_interval: None,
            },
            writers: writers.iter().copied().collect::<BTreeSet<_>>(),
        };
        Declaration::new(
            TableName {
                family: TableFamily::Inet,
                name: "atomos".to_owned(),
            },
            vec![
                set("attested", vec![Field::Ipv4, Field::Port], true, &[AGENT]),
                set("pods_own", vec![Field::Ipv6], false, &[AGENT, 991]),
                set("seen", vec![Field::Ether], false, &[]),
                set("macs", vec![Field::Ether], false, &[AGENT]),
            ],
        )
        .expect("a declaration")
    }

    fn asked(values: &[&str], timeout: Option<u32>) -> Asked {
        Asked {
            values: values.iter().map(|value| (*value).to_owned()).collect(),
            timeout,
        }
    }

    fn change(set: &str, add: Vec<Asked>, remove: Vec<Asked>) -> Change {
        Change {
            set: set.to_owned(),
            add,
            remove,
        }
    }

    /// Verifies: REQ-FIREWALL-230. Technique: partition. Oracle:
    /// specification, the contactbriefs addendum (a request of a declared
    /// set, from a user on that set's list).
    /// An allowed caller's change is admitted as the kernel's elements of
    /// the set's key, its timeouts in seconds; another user's, a set the
    /// build did not declare, and a set no program writes are refused.
    #[test]
    fn a_change_is_admitted_from_a_set_s_writer_alone() {
        let declaration = declaration();
        // The interface says a timeout in seconds.
        let seconds = 120;
        let asked_change = change(
            "attested",
            vec![asked(&["192.0.2.7", "51820"], Some(seconds))],
            vec![asked(&["198.51.100.1", "443"], None)],
        );
        let key = Key::new(vec![Field::Ipv4, Field::Port]).expect("a key");
        let mut added = Element::of(
            &key,
            &[Value::Ipv4(Ipv4Addr::new(192, 0, 2, 7)), Value::Port(51820)],
        )
        .expect("an element");
        added.timeout = Some(Duration::from_secs(u64::from(seconds)));
        let removed = Element::of(
            &key,
            &[
                Value::Ipv4(Ipv4Addr::new(198, 51, 100, 1)),
                Value::Port(443),
            ],
        )
        .expect("an element");
        assert_eq!(
            admitted(&asked_change, AGENT, &declaration),
            Ok(Admitted {
                set: "attested".to_owned(),
                add: vec![added],
                remove: vec![removed],
            })
        );
        for stranger in [0, 991, 1000, u32::MAX] {
            assert_eq!(
                admitted(&asked_change, stranger, &declaration),
                Err(Denied::NotAllowed),
                "{stranger}"
            );
        }
        assert_eq!(
            admitted(
                &change("steer", vec![asked(&["1"], None)], vec![]),
                AGENT,
                &declaration
            ),
            Err(Denied::Refusal(Refusal::NoSuchSet("steer".to_owned())))
        );
        // A user who writes no set learns no set's name: whether the set
        // is declared or not, the caller is refused.
        for set in ["steer", "attested"] {
            assert_eq!(
                admitted(
                    &change(set, vec![asked(&["192.0.2.1", "1"], None)], vec![]),
                    1000,
                    &declaration
                ),
                Err(Denied::NotAllowed),
                "{set}"
            );
        }
        assert!(Denied::NotAllowed.to_string().contains("may not"));
        assert_eq!(
            Denied::Refusal(Refusal::NoSuchSet("steer".to_owned())).to_string(),
            "the change is refused: the build declares no set \"steer\""
        );
        assert_eq!(
            admitted(
                &change("seen", vec![asked(&["02:00:00:00:00:01"], None)], vec![]),
                AGENT,
                &declaration
            ),
            Err(Denied::NotAllowed)
        );
        assert!(
            admitted(
                &change("pods_own", vec![asked(&["2001:db8::1"], None)], vec![]),
                991,
                &declaration
            )
            .is_ok()
        );
        // A hardware address of a set its writer asks for, as its six
        // bytes.
        let macs = admitted(
            &change("macs", vec![asked(&["02:00:5e:10:00:01"], None)], vec![]),
            AGENT,
            &declaration,
        )
        .expect("admitted");
        assert_eq!(macs.add[0].key, [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);
    }

    /// Verifies: REQ-FIREWALL-230. Technique: partition. Oracle:
    /// specification, each field's text.
    /// An element whose text is no value of its field, with too few or too
    /// many texts, or with a timeout the set does not take or beyond its
    /// bounds, is refused at its place through `add` and then `remove`.
    #[test]
    fn an_element_that_is_no_value_of_the_key_is_refused_at_its_place() {
        let declaration = declaration();
        let refused = |set: &str, element: Asked, at_remove: bool| {
            let (add, remove) = if at_remove {
                (vec![asked(&["192.0.2.1", "1"], None)], vec![element])
            } else {
                (vec![element], vec![])
            };
            admitted(&change(set, add, remove), AGENT, &declaration)
        };
        let value_refused =
            |element, value| Err(Denied::Refusal(Refusal::ValueRefused { element, value }));
        assert_eq!(
            refused("attested", asked(&["192.0.2.256", "1"], None), false),
            value_refused(0, Some(0))
        );
        assert_eq!(
            refused("attested", asked(&["192.0.2.1", "65536"], None), true),
            value_refused(1, Some(1))
        );
        assert_eq!(
            refused("attested", asked(&["192.0.2.1"], None), false),
            value_refused(0, Some(1))
        );
        assert_eq!(
            refused("attested", asked(&["192.0.2.1", "1", "2"], None), false),
            value_refused(0, Some(2))
        );
        assert_eq!(
            refused("attested", asked(&["192.0.2.1", "1"], Some(0)), false),
            value_refused(0, None)
        );
        assert_eq!(
            refused(
                "attested",
                asked(&["192.0.2.1", "1"], Some(LONGEST_TIMEOUT + 1)),
                false
            ),
            value_refused(0, None)
        );
        assert!(
            refused(
                "attested",
                asked(&["192.0.2.1", "1"], Some(LONGEST_TIMEOUT)),
                false
            )
            .is_ok()
        );
        assert_eq!(
            refused("pods_own", asked(&["2001:db8::1"], Some(1)), false),
            value_refused(0, None)
        );
        assert_eq!(
            refused("pods_own", asked(&["192.0.2.1"], None), false),
            value_refused(0, Some(0))
        );
    }

    /// Verifies: REQ-FIREWALL-230. Technique: boundary. Oracle:
    /// specification, each field's text.
    /// A port is decimal digits with no sign and no leading nought, up to
    /// 65535; a hardware address six pairs of hexadecimal digits joined by
    /// colons; a field of the rules' own takes no text.
    #[test]
    fn a_port_and_a_hardware_address_are_read_by_their_one_form() {
        for (text, read) in [
            ("0", Some(0)),
            ("443", Some(443)),
            ("65535", Some(65535)),
            ("65536", None),
            ("0443", None),
            ("+443", None),
            ("-1", None),
            ("", None),
            ("4 43", None),
        ] {
            assert_eq!(port(text), read, "{text:?}");
        }
        for (text, read) in [
            ("02:00:5e:10:00:01", Some([2, 0, 0x5e, 0x10, 0, 1])),
            ("02:00:5E:10:00:01", Some([2, 0, 0x5e, 0x10, 0, 1])),
            ("02:00:5e:10:00", None),
            ("02:00:5e:10:00:01:02", None),
            ("2:00:5e:10:00:01", None),
            ("02-00-5e-10-00-01", None),
            ("0g:00:5e:10:00:01", None),
            ("+2:00:5e:10:00:01", None),
        ] {
            assert_eq!(hardware(text), read, "{text:?}");
        }
        // The rules' own fields, which no caller's set has, take no text.
        for field in [
            Field::Interface,
            Field::Protocol,
            Field::State,
            Field::AddressType,
            Field::Icmpv6Type,
            Field::Mark,
        ] {
            assert_eq!(value(field, "1"), None, "{field:?}");
        }
    }

    /// The fuzz target's seed `name`: a message of the owner's socket.
    fn seed(name: &str) -> Change {
        let bytes = std::fs::read(format!(
            "{}/../../fuzz/corpus/read_firewall_requests/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("a seed");
        let Ok(atomos_varlink::message::Message::Call(asked)) =
            atomos_varlink::message::read(&bytes)
        else {
            panic!("a call");
        };
        atomos_firewall_interface::call::read(&asked).expect("a change")
    }

    /// Verifies: REQ-FIREWALL-230. Technique: partition. Oracle:
    /// specification.
    /// The fuzz target's seeds read as what they stand for: the agent's
    /// change of `attested` admitted; a hardware address of a set no
    /// program writes refused the caller; a timeout asked of a set that
    /// takes none refused at its element.
    #[test]
    fn the_request_fuzzer_s_seeds_are_judged_as_they_stand_for() {
        let declaration = declaration();
        let attested = admitted(&seed("attested.json"), AGENT, &declaration).expect("admitted");
        assert_eq!((attested.add.len(), attested.remove.len()), (1, 1));
        // The seed asks its element's timeout in the interface's seconds.
        let seconds = seed("attested.json").add[0].timeout.expect("a timeout");
        assert_eq!(
            attested.add[0].timeout,
            Some(Duration::from_secs(u64::from(seconds)))
        );
        assert_eq!(
            admitted(&seed("hardware.json"), AGENT, &declaration),
            Err(Denied::NotAllowed)
        );
        assert_eq!(
            admitted(&seed("refused.json"), AGENT, &declaration),
            Err(Denied::Refusal(Refusal::ValueRefused {
                element: 0,
                value: None
            }))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-230. Technique: property. Oracle: invariant.
        /// Property: any address and port written as the interface says
        /// them are admitted as the key's bytes of exactly them.
        #[test]
        fn any_address_and_port_are_admitted_as_their_bytes(address in any::<u32>(), port_number in any::<u16>()) {
            let address = Ipv4Addr::from(address);
            let admitted = admitted(
                &change("attested", vec![asked(&[&address.to_string(), &port_number.to_string()], None)], vec![]),
                AGENT,
                &declaration(),
            )
            .expect("admitted");
            let mut bytes = address.octets().to_vec();
            bytes.extend(port_number.to_be_bytes());
            bytes.extend([0, 0]);
            assert_eq!(admitted.add[0].key.clone(), bytes);
        }
    }
}
