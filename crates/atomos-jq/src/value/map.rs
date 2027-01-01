// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! An object's members: in the order they were made, found by their names
//! in constant time.
//!
//! atomos's own, in place of jaq-json's `IndexMap`: the members in a
//! vector, and beside them each name's place in it in atomos-lookup's
//! table, the standard library's keyed hash map, whose key keeps a
//! document from choosing which names collide. A member removed keeps the others' order, as jq
//! keeps it, at the cost of moving those after it.

use std::fmt;
use std::rc::Rc;

use atomos_lookup::Lookup;

use crate::value::Value;

/// An object's members, in the order they were made, by their names.
#[derive(Clone, Default)]
pub(crate) struct Map {
    members: Vec<(Rc<str>, Value)>,
    places: Lookup<Rc<str>, usize>,
}

impl Map {
    /// How many members it has.
    pub(crate) fn len(&self) -> usize {
        self.members.len()
    }

    /// The value of the member named `name`.
    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        let place = *self.places.get(name)?;
        self.members.get(place).map(|(_, value)| value)
    }

    /// The value of the member named `name`, to change.
    pub(crate) fn get_mut(&mut self, name: &str) -> Option<&mut Value> {
        let place = *self.places.get(name)?;
        self.members.get_mut(place).map(|(_, value)| value)
    }

    /// Sets the member named `name` to `value`: in its place where there is
    /// one, which gives its former value, else last.
    pub(crate) fn insert(&mut self, name: Rc<str>, value: Value) -> Option<Value> {
        if let Some(former) = self.get_mut(&name) {
            return Some(std::mem::replace(former, value));
        }
        self.places.insert(Rc::clone(&name), self.members.len());
        self.members.push((name, value));
        None
    }

    /// Removes the member named `name`, keeping the others' order, and
    /// gives its value.
    pub(crate) fn remove(&mut self, name: &str) -> Option<Value> {
        let place = self.places.remove(name)?;
        let (_, value) = self.members.remove(place);
        // the members after it each move one place forward
        self.places.change_each(|_, moved| {
            if *moved > place {
                *moved -= 1;
            }
        });
        Some(value)
    }

    /// The members, in their order.
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = (&Rc<str>, &Value)> {
        self.members.iter().map(|(name, value)| (name, value))
    }

    /// The members' values, in their order.
    pub(crate) fn into_values(self) -> impl Iterator<Item = Value> {
        self.members.into_iter().map(|(_, value)| value)
    }
}

impl IntoIterator for Map {
    type Item = (Rc<str>, Value);
    type IntoIter = std::vec::IntoIter<(Rc<str>, Value)>;

    fn into_iter(self) -> Self::IntoIter {
        self.members.into_iter()
    }
}

impl Extend<(Rc<str>, Value)> for Map {
    fn extend<T: IntoIterator<Item = (Rc<str>, Value)>>(&mut self, members: T) {
        for (name, value) in members {
            self.insert(name, value);
        }
    }
}

impl FromIterator<(Rc<str>, Value)> for Map {
    fn from_iter<T: IntoIterator<Item = (Rc<str>, Value)>>(members: T) -> Self {
        let mut map = Self::default();
        map.extend(members);
        map
    }
}

impl PartialEq for Map {
    /// Two objects are equal where they have the same members, whatever
    /// their order, as jq compares them.
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .all(|(name, value)| other.get(name) == Some(value))
    }
}

impl Eq for Map {}

impl fmt::Debug for Map {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_map().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use crate::value::Value;
    use crate::value::map::Map;

    fn map(names: &[&str]) -> Map {
        names
            .iter()
            .zip(0_usize..)
            .map(|(name, value)| (Rc::from(*name), Value::from(value)))
            .collect()
    }

    fn names(map: &Map) -> Vec<&str> {
        map.iter().map(|(name, _)| &**name).collect()
    }

    /// Verifies: REQ-JQ-5. Technique: partition, a name not yet there and a
    /// name already there. Oracle: specification, REQ-JQ-5's order of the
    /// members made (a name set again makes no member, so it keeps its place;
    /// a new one is made last).
    #[test]
    fn members_keep_the_order_they_were_made_in_and_a_name_set_again_keeps_its_place() {
        let mut members = map(&["b", "a", "c"]);
        assert_eq!(names(&members), ["b", "a", "c"]);
        assert_eq!(
            members.insert(Rc::from("a"), Value::Null),
            Some(Value::from(1_usize))
        );
        assert_eq!(names(&members), ["b", "a", "c"]);
        assert_eq!(members.get("a"), Some(&Value::Null));
        assert_eq!(members.insert(Rc::from("d"), Value::Null), None);
        assert_eq!(names(&members), ["b", "a", "c", "d"]);
        assert_eq!(members.len(), 4);
    }

    /// Verifies: REQ-JQ-5. Technique: partition, a name there, the same name
    /// once removed, and a name never there. Oracle: specification, REQ-JQ-5's
    /// order of the members made (a removal makes none, so the others keep
    /// their order) and jq's manual on `del` (the member named is gone).
    #[test]
    fn a_member_removed_leaves_the_others_in_their_order_and_found_by_their_names() {
        let mut members = map(&["a", "b", "c", "d"]);
        assert_eq!(members.remove("b"), Some(Value::from(1_usize)));
        assert_eq!(members.remove("b"), None);
        assert_eq!(names(&members), ["a", "c", "d"]);
        assert_eq!(members.get("c"), Some(&Value::from(2_usize)));
        assert_eq!(members.get("d"), Some(&Value::from(3_usize)));
        *members.get_mut("d").expect("a member") = Value::Null;
        assert_eq!(members.get("d"), Some(&Value::Null));
        assert_eq!(members.get_mut("x"), None);
        assert_eq!(
            members.into_values().collect::<Vec<_>>(),
            [Value::from(0_usize), Value::from(2_usize), Value::Null]
        );
    }

    /// Verifies: REQ-JQ-1. Technique: partition, the same members in another
    /// order, a member fewer, a member of another name, and no member.
    /// Oracle: specification, RFC 8259 section 4 (an object is an unordered
    /// collection of members) and jq's manual on `==` (equal where the two
    /// would be equivalent JSON documents).
    #[test]
    fn objects_are_equal_whatever_the_order_of_their_members() {
        assert_eq!(map(&["a", "b"]).len(), 2);
        let reversed: Map = [
            (Rc::from("b"), Value::from(1_usize)),
            (Rc::from("a"), Value::from(0_usize)),
        ]
        .into_iter()
        .collect();
        assert_eq!(map(&["a", "b"]), reversed);
        assert_ne!(map(&["a", "b"]), map(&["a"]));
        assert_ne!(map(&["a", "b"]), map(&["a", "c"]));
        assert_eq!(Map::default().len(), 0);
    }

    /// Verifies: REQ-JQ-1. Technique: partition, an empty map and one of
    /// two members. Oracle: invariant (a map is shown as the standard
    /// library shows a map of the same members in the same order, the form
    /// an assertion's message reads).
    #[test]
    fn a_map_is_shown_as_the_standard_library_shows_a_map() {
        let standard = |names: &[&str]| {
            let members: std::collections::BTreeMap<&str, Value> = names
                .iter()
                .zip(0_usize..)
                .map(|(name, place)| (*name, Value::from(place)))
                .collect();
            format!("{members:?}")
        };
        assert_eq!(format!("{:?}", map(&["a", "b"])), standard(&["a", "b"]));
        assert_eq!(format!("{:?}", map(&[])), standard(&[]));
    }
}
