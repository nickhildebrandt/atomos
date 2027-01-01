// SPDX-License-Identifier: Apache-2.0

//! The search engines a person searches with from the address field: each
//! a name, an address with `%s` where the query goes, and a shortcut --
//! GNOME Web's "bang", `!ddg` -- that picks it for one search; and the one
//! searched with by default.
//!
//! **The defaults** are GNOME Web's without Google (D-20261227-0926:
//! nothing of Google's; browserdesign §10): `DuckDuckGo`, the default, and
//! Bing. A person adds any engine, Google too, and takes any away but the
//! last. No suggestion is asked of an engine while a person types
//! (browserdesign §10): an engine here is only where a search goes.
//!
//! **The query** goes into the address where `%s` stands, encoded for a
//! URL's query by the caller -- the engine's own encoder, the browser's
//! one URL code -- so an engine's address holds `%s` exactly once
//! ([`Engine::new`]).

use std::path::Path;

use atomos_cbor::Value;

use crate::stored::{self, Error, Fields, Format, map, text, text_value};

/// The format: its name, and at most 1 MiB.
const FORMAT: Format = Format {
    magic: b"atomos-web-search-engines\n",
    most: 1024 * 1024,
};

/// Where the query goes in an engine's address.
pub const QUERY: &str = "%s";

/// The most engines kept.
pub const MOST_ENGINES: usize = 64;

/// The longest an engine's name, address or shortcut is, in bytes.
pub const LONGEST: usize = 2048;

/// A search engine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Engine {
    /// Its name.
    name: String,
    /// Its address, `%s` where the query goes.
    address: String,
    /// The shortcut that picks it, none where it has none.
    shortcut: Option<String>,
}

atomos_error::error! {
    /// Why an engine or a change to the engines was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A name, an address or a shortcut empty, too long, or holding a
        /// control character.
        Text(&'static str),
        /// An address without `%s` once.
        Query(usize),
        /// A shortcut with a space in it.
        Shortcut,
        /// A name or a shortcut another engine has.
        Taken(&'static str),
        /// No engine of that name, kept as a field its text does not say: a
        /// name a person gave is their content (decision 0122).
        Absent(String),
        /// The last engine taken away.
        Last,
        /// More engines than are kept.
        TooMany,
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(text) => write!(
                formatter,
                "the engine's {text} is empty, longer than 2048 bytes or holds a control character"
            ),
            Self::Query(number) => write!(
                formatter,
                "the engine's address holds %s {number} times, not once"
            ),
            Self::Shortcut => formatter.write_str("a shortcut holds no space"),
            Self::Taken(text) => write!(formatter, "another engine has the {text} already"),
            Self::Absent(..) => formatter.write_str("there is no engine of that name"),
            Self::Last => formatter.write_str("the last engine stays"),
            Self::TooMany => write!(formatter, "more than {MOST_ENGINES} engines"),
        }
    }
}

/// `text`, the engine's `what`, held to a text's form.
fn checked(text: &str, what: &'static str) -> Result<(), Refused> {
    if text.is_empty() || text.len() > LONGEST || text.chars().any(char::is_control) {
        return Err(Refused::Text(what));
    }
    Ok(())
}

impl Engine {
    /// The engine `name` searching at `address`, picked by `shortcut`.
    ///
    /// # Errors
    ///
    /// Where a text is empty, too long or holds a control character, the
    /// address holds `%s` other than once, or the shortcut a space.
    pub fn new(name: &str, address: &str, shortcut: Option<&str>) -> Result<Self, Refused> {
        checked(name, "name")?;
        checked(address, "address")?;
        let queries = address.matches(QUERY).count();
        if queries != 1 {
            return Err(Refused::Query(queries));
        }
        if let Some(shortcut) = shortcut {
            checked(shortcut, "shortcut")?;
            if shortcut.chars().any(char::is_whitespace) {
                return Err(Refused::Shortcut);
            }
        }
        Ok(Self {
            name: name.to_owned(),
            address: address.to_owned(),
            shortcut: shortcut.map(str::to_owned),
        })
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its address, `%s` where the query goes.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The shortcut that picks it.
    #[must_use]
    pub fn shortcut(&self) -> Option<&str> {
        self.shortcut.as_deref()
    }

    /// Its address around the query: what stands before `%s` and after.
    #[must_use]
    pub fn around(&self) -> (&str, &str) {
        self.address
            .split_once(QUERY)
            .unwrap_or((&self.address, ""))
    }
}

/// The engines and the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engines {
    /// The engines, in the person's order.
    engines: Vec<Engine>,
    /// The default's index.
    default: usize,
}

impl Default for Engines {
    fn default() -> Self {
        let engine = |name: &str, address: &str, shortcut: &str| Engine {
            name: name.to_owned(),
            address: address.to_owned(),
            shortcut: Some(shortcut.to_owned()),
        };
        Self {
            engines: vec![
                engine("DuckDuckGo", "https://duckduckgo.com/?q=%s&kd=-1", "!ddg"),
                engine("Bing", "https://www.bing.com/search?q=%s", "!b"),
            ],
            default: 0,
        }
    }
}

impl Engines {
    /// The defaults: `DuckDuckGo`, the default, and Bing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The engines, in the person's order.
    #[must_use]
    pub fn engines(&self) -> &[Engine] {
        &self.engines
    }

    /// The default.
    #[must_use]
    pub fn default_engine(&self) -> &Engine {
        &self.engines[self.default]
    }

    /// What `text` typed into the address field searches: the engine its
    /// first word picks as a shortcut, with the rest as the query; or the
    /// default, with all of it. None where a shortcut leaves no query.
    #[must_use]
    pub fn search<'a>(&self, text: &'a str) -> Option<(&Engine, &'a str)> {
        let text = text.trim();
        let (first, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let picked = self
            .engines
            .iter()
            .find(|engine| engine.shortcut() == Some(first));
        let (engine, query) = match picked {
            Some(engine) => (engine, rest.trim_start()),
            None => (self.default_engine(), text),
        };
        (!query.is_empty()).then_some((engine, query))
    }

    /// `engine` added, last.
    ///
    /// # Errors
    ///
    /// Where its name or shortcut is another's, or the engines are full.
    pub fn add(&mut self, engine: Engine) -> Result<(), Refused> {
        if self.engines.len() >= MOST_ENGINES {
            return Err(Refused::TooMany);
        }
        self.admits(&engine, None)?;
        self.engines.push(engine);
        Ok(())
    }

    /// Whether `engine` may stand beside the others but the one at
    /// `instead`.
    fn admits(&self, engine: &Engine, instead: Option<usize>) -> Result<(), Refused> {
        for (index, other) in self.engines.iter().enumerate() {
            if Some(index) == instead {
                continue;
            }
            if other.name == engine.name {
                return Err(Refused::Taken("name"));
            }
            if engine.shortcut.is_some() && other.shortcut == engine.shortcut {
                return Err(Refused::Taken("shortcut"));
            }
        }
        Ok(())
    }

    /// The index of the engine `name`.
    fn index(&self, name: &str) -> Result<usize, Refused> {
        self.engines
            .iter()
            .position(|engine| engine.name == name)
            .ok_or_else(|| Refused::Absent(name.to_owned()))
    }

    /// The engine `name` replaced by `engine`, in its place.
    ///
    /// # Errors
    ///
    /// Where there is no engine `name`, or the new name or shortcut is
    /// another's.
    pub fn change(&mut self, name: &str, engine: Engine) -> Result<(), Refused> {
        let index = self.index(name)?;
        self.admits(&engine, Some(index))?;
        self.engines[index] = engine;
        Ok(())
    }

    /// The engine `name` taken away; where it was the default, the first
    /// that stays is.
    ///
    /// # Errors
    ///
    /// Where there is no such engine, or it is the last.
    pub fn remove(&mut self, name: &str) -> Result<(), Refused> {
        let index = self.index(name)?;
        if self.engines.len() == 1 {
            return Err(Refused::Last);
        }
        self.engines.remove(index);
        if self.default == index {
            self.default = 0;
        } else if self.default > index {
            self.default -= 1;
        }
        Ok(())
    }

    /// The engine `name` made the default.
    ///
    /// # Errors
    ///
    /// Where there is no such engine.
    pub fn set_default(&mut self, name: &str) -> Result<(), Refused> {
        self.default = self.index(name)?;
        Ok(())
    }

    /// The engines `bytes` hold.
    ///
    /// # Errors
    ///
    /// Where they are no engines' file, or one that breaks what the
    /// engines keep true.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let value = FORMAT.read(bytes)?;
        let fields = Fields::of(&value, "search")?;
        let listed = fields.array("engines")?;
        if listed.is_empty() || listed.len() > MOST_ENGINES {
            return Err(Error::malformed("search.engines", "one to 64 engines"));
        }
        let mut engines = Self {
            engines: Vec::new(),
            default: 0,
        };
        for (index, value) in listed.iter().enumerate() {
            let place = format!("search.engines[{index}]");
            let engine = Fields::of(value, &place)?;
            let made = Engine::new(
                engine.text("name")?,
                engine.text("address")?,
                engine.optional_text("shortcut")?,
            )
            .map_err(|_| Error::malformed(place.clone(), "a search engine"))?;
            engines
                .admits(&made, None)
                .map_err(|_| Error::malformed(place, "an engine of its own name and shortcut"))?;
            engines.engines.push(made);
        }
        let default = text(fields.get("default")?, "search.default")?;
        engines.default = engines
            .index(default)
            .map_err(|_| Error::malformed("search.default", "one engine's name"))?;
        Ok(engines)
    }

    /// The bytes of the engines' file.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        FORMAT.written(&map([
            ("default", text_value(&self.default_engine().name)),
            (
                "engines",
                Value::Array(
                    self.engines
                        .iter()
                        .map(|engine| {
                            map([
                                ("address", text_value(&engine.address)),
                                ("name", text_value(&engine.name)),
                                (
                                    "shortcut",
                                    stored::optional_text_value(engine.shortcut.as_deref()),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]))
    }

    /// The engines the file at `path` holds; the defaults where there is
    /// no file.
    ///
    /// # Errors
    ///
    /// Where the file cannot be read, or is no engines' file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        FORMAT
            .contents(path)?
            .map_or_else(|| Ok(Self::new()), |bytes| Self::read(&bytes))
    }

    /// The engines written to the file at `path`, replacing it whole.
    ///
    /// # Errors
    ///
    /// Where they cannot be written, or would be larger than their file
    /// may be ([`Error::TooLarge`]); the file is then as it was.
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        FORMAT.replace(path, &self.written())
    }
}

#[cfg(test)]
mod tests;
