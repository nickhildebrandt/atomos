// SPDX-License-Identifier: Apache-2.0

//! The parameters of a request and of an authorisation response: the form
//! encoding, `application/x-www-form-urlencoded`, of a body or of a query
//! (RFC 6749 appendix B), read by `atomos-uri`'s one reader of forms and
//! held to OAuth 2.0's own rules of parameters (section 3.1):
//!
//! - a parameter is given once: one given twice is refused, so that no two
//!   readers -- an inspection before the provider, the provider itself --
//!   take different ones of two;
//! - a parameter given without a value is no parameter: it reads as absent;
//! - a parameter the reader does not know is passed over.
//!
//! A form is bounded where it is read: at most [`FIELDS`] parameters, a
//! name of at most [`NAME`] bytes and a value of at most [`VALUE`], enough
//! for a client assertion of a few keys' worth of claims and no more.
//!
//! Written, every byte but the unreserved characters is escaped, as
//! `atomos-uri`'s [`Query`] writes a query: a text every reader of forms
//! reads alike, a space as `%20`, never `+`.

use std::collections::BTreeMap;

use atomos_uri::Query;

/// The most parameters a form may hold.
pub const FIELDS: usize = 64;

/// The most bytes a parameter's name may decode to.
pub const NAME: usize = 128;

/// The most bytes a parameter's value may decode to.
pub const VALUE: usize = 16_384;

/// Why a form is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form, or past a bound: what `atomos-uri` found, at its
    /// byte.
    #[error("the form is malformed")]
    Form(#[source] atomos_uri::form::Error),
    /// A parameter is given twice (RFC 6749 section 3.1); its name is the
    /// request's and stays unsaid.
    #[error("a parameter is given twice")]
    Repeated,
}

/// A form's parameters, each given once and with a value, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Parameters {
    values: BTreeMap<String, String>,
}

impl Parameters {
    /// The parameters `input` holds, a body or a query without its `?`.
    ///
    /// # Errors
    ///
    /// [`Error::Form`] where it is no form or holds more than the bounds;
    /// [`Error::Repeated`] where a parameter is given twice.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let limits = atomos_uri::form::Limits {
            fields: FIELDS,
            name: NAME,
            value: VALUE,
        };
        let mut values = BTreeMap::new();
        let mut named = std::collections::BTreeSet::new();
        for field in atomos_uri::form::read(input, &limits).map_err(Error::Form)? {
            if !named.insert(field.name.clone()) {
                return Err(Error::Repeated);
            }
            if !field.value.is_empty() {
                values.insert(field.name, field.value);
            }
        }
        Ok(Self { values })
    }

    /// The value of the parameter `name`, where it is given.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// `name` given `value`, in place of what it held; an empty value
    /// gives nothing (RFC 6749 section 3.1).
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        if value.is_empty() {
            self.values.remove(name);
        } else {
            self.values.insert(name.to_owned(), value);
        }
    }

    /// `name` given `value` where there is one.
    pub fn set_some(&mut self, name: &str, value: Option<impl Into<String>>) {
        if let Some(value) = value {
            self.set(name, value);
        }
    }

    /// The parameters written as a form, in the order of their names.
    #[must_use]
    pub fn write(&self) -> String {
        let mut query = Query::default();
        for (name, value) in &self.values {
            query.push(name.clone(), value.clone());
        }
        query.to_string()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;

    use super::{Error, FIELDS, Parameters, VALUE};

    /// Verifies: REQ-IDENTITY-195. Technique: partition. Oracle: specification.
    /// RFC 6749 section 3.1 and appendix B.
    #[test]
    fn a_parameter_is_given_once_and_an_empty_one_is_absent() {
        let read = Parameters::read(b"a=1&b=&c=x%20y+z&&").expect("a form");
        assert_eq!(read.value("a"), Some("1"));
        assert_eq!(read.value("b"), None);
        assert_eq!(read.value("c"), Some("x y z"));
        assert_eq!(read.write(), "a=1&c=x%20y%20z");
        assert_eq!(Parameters::read(read.write().as_bytes()), Ok(read));
        assert_eq!(Parameters::read(b"a=1&a=2"), Err(Error::Repeated));
        // Given twice, once empty: still twice.
        assert_eq!(Parameters::read(b"a=&a=2"), Err(Error::Repeated));
        assert!(matches!(Parameters::read(b"a=%zz"), Err(Error::Form(_))));
        assert!(matches!(Parameters::read(b"a=1;b=2"), Err(Error::Form(_))));
    }

    /// Verifies: REQ-IDENTITY-195. Technique: boundary. Oracle: specification.
    /// Each of the module's bounds, and one past it.
    #[test]
    fn a_form_is_bounded_in_its_count_and_its_lengths() {
        let most = (0..FIELDS)
            .map(|index| format!("p{index}=1"))
            .collect::<Vec<_>>();
        assert!(Parameters::read(most.join("&").as_bytes()).is_ok());
        let past = format!("{}&last=1", most.join("&"));
        assert!(matches!(
            Parameters::read(past.as_bytes()),
            Err(Error::Form(_))
        ));
        let long = format!("v={}", "a".repeat(VALUE));
        assert!(Parameters::read(long.as_bytes()).is_ok());
        let longer = format!("v={}", "a".repeat(VALUE + 1));
        assert!(matches!(
            Parameters::read(longer.as_bytes()),
            Err(Error::Form(_))
        ));
    }

    /// Verifies: REQ-IDENTITY-195. Technique: state-transition. Oracle: specification.
    /// RFC 6749 section 3.1: no value, no parameter.
    #[test]
    fn setting_an_empty_value_takes_the_parameter_away() {
        let mut parameters = Parameters::default();
        parameters.set("a", "1");
        parameters.set_some("b", Some("2"));
        parameters.set_some("c", None::<String>);
        assert_eq!(parameters.write(), "a=1&b=2");
        parameters.set("a", "");
        assert_eq!(parameters.write(), "b=2");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IDENTITY-195. Technique: property. Oracle: relation.
        /// What is written reads as itself, whatever the values hold.
        #[test]
        fn any_parameters_written_read_back(
            values in proptest::collection::btree_map("[a-z_]{1,8}", "[^\\x00]{0,24}", 0..8),
        ) {
            let mut parameters = Parameters::default();
            for (name, value) in &values {
                parameters.set(name, value.clone());
            }
            assert_eq!(Parameters::read(parameters.write().as_bytes()), Ok(parameters));
        }
    }
}
