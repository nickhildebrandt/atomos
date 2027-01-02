// SPDX-License-Identifier: Apache-2.0

//! The one reader of Vale's pin, as its installer `ci/install-vale.sh`
//! writes it (decision 0073): the release it installs, the address it
//! fetches the release's archive from and the archive's SHA-256, each a
//! line of its own that assigns a variable of the script,
//!
//! ```text
//! VERSION=3.31.0
//! SHA256=<64 lowercase hexadecimal digits>
//! URL="https://github.com/vale-cli/vale/releases/download/v${VERSION}/..."
//! ```
//!
//! each at the start of its line, each once: the version three numbers
//! apart by dots, the address in double quotes, an `https` address whose
//! one expansion is `${VERSION}`, kept unexpanded as the script writes it.
//! Every other line of the script is its own and read by none here.

use std::collections::BTreeMap;

/// The installer, from the repository's root.
pub const SCRIPT: &str = "ci/install-vale.sh";

/// The variable that names the release.
const VERSION: &str = "VERSION";

/// The variable that names the archive's SHA-256.
const CHECKSUM: &str = "SHA256";

/// The variable that names the archive's address.
const URL: &str = "URL";

/// The one expansion an address may hold: the release, which the script
/// expands where it fetches it.
pub const EXPANDED: &str = "${VERSION}";

/// What the installer pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// The release, `3.31.0`.
    pub version: String,
    /// The archive's address, without its quotes, [`EXPANDED`] in it as
    /// the script writes it.
    pub url: String,
    /// The archive's SHA-256, in lowercase hexadecimal digits.
    pub checksum: String,
}

atomos_error::error! {
    /// Why the installer pins nothing that can be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A variable assigned a second time.
        #[error("{SCRIPT}, line {line}: assigns {name} a second time")]
        Twice {
            /// The line, from one.
            line: usize,
            /// The variable.
            name: &'static str,
        },
        /// A variable never assigned.
        #[error("{SCRIPT} assigns no {0}: the pin is its VERSION, SHA256 and URL")]
        Unassigned(&'static str),
        /// A value out of its form.
        #[error("{SCRIPT}, line {line}: {name} is {value:?}, not {form}")]
        Word {
            /// The line, from one.
            line: usize,
            /// The variable.
            name: &'static str,
            /// Its value, as the line writes it.
            value: String,
            /// The form it must have.
            form: &'static str,
        },
    }
}

/// What `script`, the installer's text, pins.
///
/// # Errors
///
/// [`Malformed`]: one of the three variables assigned twice or never, or
/// its value out of its form.
pub fn read(script: &str) -> Result<Pin, Malformed> {
    let mut assigned: BTreeMap<&'static str, String> = BTreeMap::new();
    for (at, line) in script.lines().enumerate() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let Some(name) = [VERSION, CHECKSUM, URL]
            .into_iter()
            .find(|known| *known == name)
        else {
            continue;
        };
        let line = at + 1;
        let refused = |form| Malformed::Word {
            line,
            name,
            value: value.to_owned(),
            form,
        };
        let value = match name {
            VERSION if super::is_version(value) => value.to_owned(),
            VERSION => return Err(refused(super::VERSION_FORM)),
            CHECKSUM if super::is_checksum(value) => value.to_owned(),
            CHECKSUM => return Err(refused(super::CHECKSUM_FORM)),
            _ => value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .filter(|url| super::is_url(url))
                .ok_or_else(|| refused("an https address in double quotes"))?
                .to_owned(),
        };
        if assigned.insert(name, value).is_some() {
            return Err(Malformed::Twice { line, name });
        }
    }
    let mut taken = |name| assigned.remove(name).ok_or(Malformed::Unassigned(name));
    Ok(Pin {
        version: taken(VERSION)?,
        url: taken(URL)?,
        checksum: taken(CHECKSUM)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{Malformed, Pin, read};

    /// A SHA-256, as the script writes one.
    const SUM: &str = "78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407";

    /// The address the script fetches from, as it writes it.
    const FETCHED: &str = "https://github.com/vale-cli/vale/releases/download/v${VERSION}/vale_${VERSION}_Linux_64-bit.tar.gz";

    /// The repository's installer, as it is.
    const OURS: &str = include_str!("../../../../ci/install-vale.sh");

    /// Verifies: REQ-CI-6247. Technique: partition (the repository's script,
    /// and one of each assignment's forms). Oracle: specification (the pin is
    /// the three assignments, the address without its quotes and unexpanded;
    /// every other line is the script's own).
    #[test]
    fn the_pin_is_the_three_assignments_the_address_unexpanded() {
        let pinned = read(OURS).expect("the repository's installer reads");
        assert_eq!(pinned.url, FETCHED);
        assert_eq!(pinned.checksum.len(), 64);
        let script = format!(
            "#!/bin/bash\nset -euo pipefail\n\nVERSION=3.31.0\nSHA256={SUM}\nURL=\"{FETCHED}\"\n\
             prefix=\"${{1:?the prefix}}\"\n    VERSION=inside a block, not read\n"
        );
        assert_eq!(
            read(&script),
            Ok(Pin {
                version: "3.31.0".to_owned(),
                url: FETCHED.to_owned(),
                checksum: SUM.to_owned(),
            })
        );
    }

    /// Verifies: REQ-CI-6247. Technique: partition (each way a value is out of
    /// its form, a variable twice and one never assigned). Oracle:
    /// specification (the words the coordination's VM tools trust: a version
    /// three numbers apart by dots, a SHA-256 of 64 lowercase hexadecimal
    /// digits, an https address of the characters an address needs,
    /// `${VERSION}` its one expansion).
    #[test]
    fn a_value_out_of_its_form_and_a_variable_twice_or_never_are_refused_by_line() {
        let said = |script: &str| read(script).map_err(|error| atomos_error::said(&error));
        let pinned = |version: &str, sum: &str, url: &str| {
            format!("VERSION={version}\nSHA256={sum}\nURL={url}\n")
        };
        let quoted = format!("\"{FETCHED}\"");
        assert_eq!(
            said(&pinned("3.31", SUM, &quoted)),
            Err(
                "ci/install-vale.sh, line 1: VERSION is \"3.31\", not three numbers apart by dots, \
                 1.2.3"
                    .to_owned()
            )
        );
        assert_eq!(
            said(&pinned("3.31.0", &SUM.to_uppercase(), &quoted)),
            Err(format!(
                "ci/install-vale.sh, line 2: SHA256 is \"{}\", not a SHA-256 in 64 lowercase \
                 hexadecimal digits",
                SUM.to_uppercase()
            ))
        );
        for url in [
            FETCHED.to_owned(),
            "\"http://example.org/vale.tar.gz\"".to_owned(),
            "\"https://example.org/$(id)\"".to_owned(),
            "\"https://example.org/${HOME}\"".to_owned(),
            "\"https://example.org/a b\"".to_owned(),
            "\"https://example.org/vale.tar.gz?at=%24\"".to_owned(),
            "\"https://\"".to_owned(),
        ] {
            assert_eq!(
                said(&pinned("3.31.0", SUM, &url)),
                Err(format!(
                    "ci/install-vale.sh, line 3: URL is {url:?}, not an https address in double \
                     quotes"
                )),
                "{url}"
            );
        }
        assert_eq!(
            said(&format!(
                "{}VERSION=3.31.1\n",
                pinned("3.31.0", SUM, &quoted)
            )),
            Err("ci/install-vale.sh, line 4: assigns VERSION a second time".to_owned())
        );
        assert_eq!(
            read(&format!("SHA256={SUM}\nURL={quoted}\n")),
            Err(Malformed::Unassigned("VERSION"))
        );
        assert_eq!(
            read(&format!("VERSION=3.31.0\nSHA256={SUM}\n")),
            Err(Malformed::Unassigned("URL"))
        );
        assert_eq!(
            said(&format!("VERSION=3.31.0\nURL={quoted}\n")),
            Err(
                "ci/install-vale.sh assigns no SHA256: the pin is its VERSION, SHA256 and URL"
                    .to_owned()
            )
        );
    }
}
