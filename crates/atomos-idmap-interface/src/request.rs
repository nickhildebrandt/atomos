// SPDX-License-Identifier: Apache-2.0

//! The call `Map`, written by the client ([`call`]) and read by the
//! service ([`read`]) by one definition: the kind of ids by its word, and
//! each extent by its three numbers.
//!
//! What the call says is read whole and strictly before anything is done
//! for it: a parameter the method does not take, a kind it does not name,
//! an extent that is no object of three numbers each of 32 bits, are each
//! refused with `org.varlink.service.InvalidParameter` naming the
//! parameter. Whether the extents may be written is the service's
//! judgement, not this reader's.

use atomos_json::{Map, Value, json};
use atomos_syscall_process::thread::{Extent, Ids};
use atomos_varlink::message::Call;
use atomos_varlink::service::Failure;

use crate::MAP;

/// The parameter that names the kind of ids.
const IDS: &str = "ids";

/// The parameter that holds the extents.
const EXTENTS: &str = "extents";

/// The word the interface names `ids` by: `users` for a user namespace's
/// `uid_map`, `groups` for its `gid_map`.
#[must_use]
pub fn word(ids: Ids) -> &'static str {
    match ids {
        Ids::Users => "users",
        Ids::Groups => "groups",
    }
}

/// The kind of ids `word` names, as [`word`] writes it; none for any other.
#[must_use]
pub fn ids(word: &str) -> Option<Ids> {
    Ids::ALL.into_iter().find(|ids| self::word(*ids) == word)
}

/// What a call of `Map` asks: the kind of ids and the extents, in the
/// order the call gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The map's kind.
    pub ids: Ids,
    /// Its extents.
    pub extents: Vec<Extent>,
}

/// The call that asks for the map of `ids` holding `extents`; its process
/// is passed beside it, its one descriptor.
#[must_use]
pub fn call(ids: Ids, extents: &[Extent]) -> Call {
    let mut parameters = Map::new();
    parameters.insert(IDS.to_owned(), json!(word(ids)));
    parameters.insert(
        EXTENTS.to_owned(),
        Value::Array(
            extents
                .iter()
                .map(|extent| {
                    json!({
                        "inside": extent.inside,
                        "outside": extent.outside,
                        "count": extent.count,
                    })
                })
                .collect(),
        ),
    );
    Call::new(MAP, parameters)
}

/// What `call`, a call of [`MAP`], asks.
///
/// # Errors
///
/// `org.varlink.service.InvalidParameter` naming the first parameter that
/// is not as the interface declares it: one it does not take, `ids`
/// missing or naming no kind, `extents` missing or no array of objects
/// each of the three numbers, each of 32 bits.
pub fn read(call: &Call) -> Result<Asked, Failure> {
    let invalid = |parameter: &str| Failure::InvalidParameter(parameter.to_owned());
    if let Some(unknown) = call
        .parameters
        .keys()
        .find(|key| ![IDS, EXTENTS].contains(&key.as_str()))
    {
        return Err(invalid(unknown));
    }
    let ids = call
        .parameters
        .get(IDS)
        .and_then(Value::as_str)
        .and_then(ids)
        .ok_or_else(|| invalid(IDS))?;
    let Some(Value::Array(given)) = call.parameters.get(EXTENTS) else {
        return Err(invalid(EXTENTS));
    };
    let extents = given
        .iter()
        .map(extent)
        .collect::<Option<Vec<Extent>>>()
        .ok_or_else(|| invalid(EXTENTS))?;
    Ok(Asked { ids, extents })
}

/// The extent `value` gives: an object of exactly `inside`, `outside` and
/// `count`, each a number of 32 bits; none for anything else.
fn extent(value: &Value) -> Option<Extent> {
    let Value::Object(fields) = value else {
        return None;
    };
    if fields.len() != 3 {
        return None;
    }
    let number = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|number| u32::try_from(number).ok())
    };
    Some(Extent {
        inside: number("inside")?,
        outside: number("outside")?,
        count: number("count")?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_json::json;
    use atomos_syscall_process::thread::{Extent, Ids};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;
    use proptest::prelude::*;

    use super::{Asked, call, ids, read, word};
    use crate::MAP;

    /// A call of `Map` with `parameters` as they stand.
    fn with(parameters: &atomos_json::Value) -> Call {
        Call::new(MAP, parameters.as_object().expect("an object").clone())
    }

    /// Verifies: REQ-ENV-9. Technique: exhaustive. Oracle: specification.
    ///
    /// The kind of ids is named by one word each way: every kind, and a
    /// word that names none, held to the interface's description --
    /// `users` and `groups`.
    #[test]
    fn each_kind_of_ids_is_named_by_one_word_read_back_as_it() {
        assert_eq!(word(Ids::Users), "users");
        assert_eq!(word(Ids::Groups), "groups");
        for kind in Ids::ALL {
            assert_eq!(ids(word(kind)), Some(kind));
        }
        assert_eq!(ids("uid_map"), None);
        assert_eq!(ids("Users"), None);
    }

    /// Verifies: REQ-ENV-9. Technique: partition. Oracle: specification.
    ///
    /// A call that is not as the interface declares it is refused naming
    /// its parameter: a parameter it does not take, a kind missing or
    /// unnamed, extents missing, no array, an element no object, one with a
    /// field missing, one more, a number past 32 bits, a negative one, one
    /// written as text -- the Varlink specification's `InvalidParameter`.
    #[test]
    fn a_call_not_as_the_interface_declares_it_is_refused_naming_its_parameter() {
        let one = json!({"inside": 0, "outside": 1000, "count": 1});
        for (parameters, named) in [
            (json!({"ids": "users", "extents": [], "pid": 1}), "pid"),
            (json!({"extents": [one.clone()]}), "ids"),
            (json!({"ids": "everyone", "extents": [one.clone()]}), "ids"),
            (json!({"ids": 1, "extents": [one.clone()]}), "ids"),
            (json!({"ids": "users"}), "extents"),
            (json!({"ids": "users", "extents": one.clone()}), "extents"),
            (json!({"ids": "users", "extents": [1, 2, 3]}), "extents"),
            (
                json!({"ids": "users", "extents": [{"inside": 0, "outside": 1}]}),
                "extents",
            ),
            (
                json!({"ids": "users", "extents": [{"inside": 0, "outside": 1, "count": 1, "more": 1}]}),
                "extents",
            ),
            (
                json!({"ids": "users", "extents": [{"inside": 0, "outside": 4_294_967_296_u64, "count": 1}]}),
                "extents",
            ),
            (
                json!({"ids": "users", "extents": [{"inside": -1, "outside": 1, "count": 1}]}),
                "extents",
            ),
            (
                json!({"ids": "users", "extents": [{"inside": "0", "outside": 1, "count": 1}]}),
                "extents",
            ),
        ] {
            assert_eq!(
                read(&with(&parameters)),
                Err(Failure::InvalidParameter(named.to_owned())),
                "{parameters}"
            );
        }
    }

    /// Verifies: REQ-ENV-9. Technique: boundary. Oracle: relation.
    ///
    /// A call read is the call written, the boundaries of a 32-bit id among
    /// it: nought and the largest id, and no extent.
    #[test]
    fn the_largest_id_and_no_extent_at_all_are_read_as_written() {
        let largest = Extent {
            inside: u32::MAX,
            outside: u32::MAX,
            count: u32::MAX,
        };
        assert_eq!(
            read(&call(Ids::Groups, &[largest])),
            Ok(Asked {
                ids: Ids::Groups,
                extents: vec![largest],
            })
        );
        assert_eq!(
            read(&call(Ids::Users, &[])),
            Ok(Asked {
                ids: Ids::Users,
                extents: Vec::new(),
            })
        );
        // Both parameters are written, the extents an empty array.
        assert_eq!(call(Ids::Users, &[]).parameters.len(), 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ENV-9. Technique: property. Oracle: relation.
        ///
        /// What the client writes, the service reads as it was written (one
        /// definition, both sides), over any kind and any extents.
        #[test]
        fn every_call_written_is_read_back_as_it_was_written(
            users in any::<bool>(),
            extents in proptest::collection::vec((any::<u32>(), any::<u32>(), any::<u32>()), 0..40),
        ) {
            let kind = if users { Ids::Users } else { Ids::Groups };
            let extents: Vec<Extent> = extents
                .into_iter()
                .map(|(inside, outside, count)| Extent { inside, outside, count })
                .collect();
            prop_assert_eq!(
                read(&call(kind, &extents)),
                Ok(Asked { ids: kind, extents })
            );
        }
    }
}
