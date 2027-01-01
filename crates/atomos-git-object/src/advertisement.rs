// SPDX-License-Identifier: Apache-2.0

//! The capability advertisement (`gitprotocol-v2(5)`, "Capability
//! Advertisement"), which a host answers `GET
//! <repository>/info/refs?service=git-upload-pack` with where the request
//! says `Git-Protocol: version=2`: over HTTP a `# service=git-upload-pack`
//! line and a flush first, as `gitprotocol-http(5)` has a smart server
//! answer, then `version 2` and a capability a line, `<key>[=<value>]`, to a
//! flush.
//!
//! What is read of it is what one object needs: `version 2`, `ls-refs`,
//! and a `fetch` whose features name `filter` and `shallow` -- without them a
//! want of a commit or a tree is answered with all it reaches -- and the
//! names of SHA-1, where it names a hash at all.

use std::io::Read;

use crate::Error;
use crate::line::{Lines, Packet, text};

/// The first line a smart server's answer over HTTP may begin with.
const SERVICE: &[u8] = b"# service=git-upload-pack";

/// The most capabilities an advertisement is read with: Git offers seven.
const MOST: usize = 64;

/// What a host offers, as its advertisement says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Each capability, its key and its value -- empty where it has none.
    offered: Vec<(String, String)>,
}

impl Capabilities {
    /// The value of the capability `key`, where it is offered: empty for
    /// one offered without a value.
    #[must_use]
    pub fn value(&self, key: &str) -> Option<&str> {
        self.offered
            .iter()
            .find(|(offered, _)| offered == key)
            .map(|(_, value)| value.as_str())
    }

    /// Whether the host names its objects' hash, as a request then names
    /// it back (`object-format=sha1`).
    #[must_use]
    pub fn names_object_format(&self) -> bool {
        self.value("object-format").is_some()
    }
}

/// The advertisement `answer` holds, held to what one object needs.
///
/// # Errors
///
/// [`Error::NotVersionTwo`] for an answer of an earlier version,
/// [`Error::Unoffered`] where `fetch` or `ls-refs` is not offered,
/// [`Error::FetchWithout`] for a `fetch` without `filter` or `shallow`,
/// [`Error::ObjectFormat`] for a hash other than SHA-1, and what a stream
/// of packets is refused for ([`Lines::packet`], [`Lines::ended`]).
pub fn read(answer: impl Read) -> Result<Capabilities, Error> {
    let mut lines = Lines::new(answer);
    let mut first = next_data(&mut lines, "the advertisement")?;
    if first == SERVICE {
        match lines.packet()? {
            Some(Packet::Flush) => {}
            _ => {
                return Err(Error::Unexpected {
                    said: "a service line not followed by a flush".to_owned(),
                });
            }
        }
        first = next_data(&mut lines, "the advertisement")?;
    }
    if first != b"version 2" {
        return Err(Error::NotVersionTwo {
            said: crate::said(&first),
        });
    }
    let mut offered = Vec::new();
    loop {
        match lines.packet()? {
            Some(Packet::Flush) => break,
            Some(Packet::Data(data)) if offered.len() < MOST => {
                let line = String::from_utf8_lossy(text(data));
                let (key, value) = line.split_once('=').unwrap_or((&line, ""));
                offered.push((key.to_owned(), value.to_owned()));
            }
            Some(Packet::Data(data)) => {
                return Err(Error::Unexpected {
                    said: crate::said(data),
                });
            }
            Some(Packet::Delimiter | Packet::ResponseEnd) => {
                return Err(Error::Unexpected {
                    said: "a special packet among the capabilities".to_owned(),
                });
            }
            None => {
                return Err(Error::Cut {
                    inside: "the advertisement",
                });
            }
        }
    }
    lines.ended()?;
    let capabilities = Capabilities { offered };
    if capabilities.value("ls-refs").is_none() {
        return Err(Error::Unoffered {
            capability: "ls-refs",
        });
    }
    let fetch = capabilities.value("fetch").ok_or(Error::Unoffered {
        capability: "fetch",
    })?;
    for feature in ["filter", "shallow"] {
        if !fetch.split(' ').any(|offered| offered == feature) {
            return Err(Error::FetchWithout { feature });
        }
    }
    match capabilities.value("object-format") {
        None | Some("sha1") => Ok(capabilities),
        Some(other) => Err(Error::ObjectFormat {
            said: crate::said(other.as_bytes()),
        }),
    }
}

/// The text of the next packet of `lines`, a data packet, without its line
/// feed.
fn next_data<R: Read>(lines: &mut Lines<R>, inside: &'static str) -> Result<Vec<u8>, Error> {
    match lines.packet()? {
        Some(Packet::Data(data)) => Ok(text(data).to_vec()),
        Some(_) => Err(Error::Unexpected {
            said: "a special packet where a line was to come".to_owned(),
        }),
        None => Err(Error::Cut { inside }),
    }
}
