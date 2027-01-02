// SPDX-License-Identifier: Apache-2.0

//! A scope (RFC 6749 section 3.3): tokens of `NQCHAR`, one space between
//! two, none given twice -- their order means nothing, and is kept as
//! written.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::grammar;

/// Why a text is no scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It holds no token.
    #[error("the scope holds no token")]
    Empty,
    /// A token is empty -- two spaces, a space first or last -- or holds a
    /// character no scope token takes: the token's place among them.
    #[error("the scope's token {0} is empty or holds a character no scope token takes")]
    Token(usize),
    /// A token is given twice.
    #[error("the scope names a token twice")]
    Repeated,
}

/// A scope: its tokens, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    values: Vec<String>,
}

impl Scope {
    /// The scope `text` writes.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is no scope.
    pub fn read(text: &str) -> Result<Self, Error> {
        if text.is_empty() {
            return Err(Error::Empty);
        }
        let mut tokens: Vec<String> = Vec::new();
        for (index, token) in text.split(' ').enumerate() {
            if token.is_empty() || !token.bytes().all(grammar::unquoted) {
                return Err(Error::Token(index));
            }
            if tokens.iter().any(|given| given == token) {
                return Err(Error::Repeated);
            }
            tokens.push(token.to_owned());
        }
        Ok(Self { values: tokens })
    }

    /// Its tokens, as written.
    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        self.values.iter().map(String::as_str)
    }

    /// Whether it holds `token`.
    #[must_use]
    pub fn contains(&self, token: &str) -> bool {
        self.values.iter().any(|given| given == token)
    }

    /// Whether each of its tokens is one of `other`'s: a refreshed token's
    /// scope, which may not grow past the one first granted (RFC 6749
    /// section 6).
    #[must_use]
    pub fn is_within(&self, other: &Self) -> bool {
        self.tokens().all(|token| other.contains(token))
    }
}

impl fmt::Display for Scope {
    /// The scope as a parameter writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.values.join(" "))
    }
}

impl Serialize for Scope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::read(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Scope};

    /// Verifies: REQ-IDENTITY-195. Technique: partition, boundary. Oracle: specification.
    /// RFC 6749 section 3.3 and appendix A.4.
    #[test]
    fn a_scope_is_tokens_of_nqchar_one_space_apart() {
        let scope = Scope::read("openid profile!#[]~").expect("a scope");
        assert_eq!(
            scope.tokens().collect::<Vec<_>>(),
            ["openid", "profile!#[]~"]
        );
        assert_eq!(scope.to_string(), "openid profile!#[]~");
        assert!(scope.contains("openid") && !scope.contains("email"));
        for (text, refused) in [
            ("", Error::Empty),
            (" a", Error::Token(0)),
            ("a ", Error::Token(1)),
            ("a  b", Error::Token(1)),
            ("a \"b\"", Error::Token(1)),
            ("a\\b", Error::Token(0)),
            ("a\tb", Error::Token(0)),
            ("a b a", Error::Repeated),
        ] {
            assert_eq!(Scope::read(text), Err(refused), "{text:?}");
        }
    }

    /// Verifies: REQ-IDENTITY-195. Technique: metamorphic. Oracle: relation.
    /// A scope within itself and within a wider one but not a narrower (RFC
    /// 6749 section 6).
    #[test]
    fn a_narrower_scope_is_within_a_wider_one_alone() {
        let wide = Scope::read("a b c").expect("a scope");
        let narrow = Scope::read("c a").expect("a scope");
        assert!(narrow.is_within(&wide) && wide.is_within(&wide));
        assert!(!wide.is_within(&narrow));
        let read: Scope = atomos_json::from_str("\"a b\"").expect("JSON");
        assert_eq!(atomos_json::to_string(&read).expect("written"), "\"a b\"");
        assert!(atomos_json::from_str::<Scope>("\"a  b\"").is_err());
    }
}
