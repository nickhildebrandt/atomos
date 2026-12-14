// SPDX-License-Identifier: Apache-2.0

//! What the build tells the updater, in the file it writes beside it: a line
//! for each setting, its name, a space, its value -- the project and the
//! machine an update must be signed for, and the address the project
//! publishes its versions at. Lines beginning with `#` are the header every
//! file atomos writes carries.

/// Where the build writes it.
pub const FILE: &str = "etc/atomos/update";

/// What the settings say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The project the machine is of.
    pub project: String,
    /// The machine, as the project names it: the class's name for each of a
    /// class's devices, which run one image.
    pub machine: String,
    /// The project's update address, `https://`, ending in `/`: the
    /// machine's files are under `<from><machine>/`.
    pub from: String,
}

impl Settings {
    /// The address of the machine's file `name`.
    #[must_use]
    pub fn url(&self, name: &str) -> String {
        format!("{}{}/{name}", self.from, self.machine)
    }
}

/// Why the settings do not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no setting this file has, or one twice.
    #[error("line {line} of the update's settings, {text:?}, is {why}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What it says.
        text: String,
        /// What about it.
        why: &'static str,
    },
    /// A setting the file does not say.
    #[error("the update's settings do not say its {setting}")]
    Missing {
        /// Which one.
        setting: &'static str,
    },
}

/// The settings `text` says.
///
/// # Errors
///
/// [`Error`] for a line that is none of the three, one said twice, an
/// address that is not `https://` and does not end in `/`, or one left out.
pub fn read(text: &str) -> Result<Settings, Error> {
    let (mut project, mut machine, mut from) = (None, None, None);
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why| Error::Line {
            line: index + 1,
            text: line.to_owned(),
            why,
        };
        let (name, value) = line
            .split_once(' ')
            .filter(|(_, value)| !value.is_empty() && !value.contains(char::is_whitespace))
            .ok_or_else(|| refused("not a name, a space and a value"))?;
        let slot = match name {
            "project" => &mut project,
            "machine" => &mut machine,
            "from" => {
                if !value.starts_with("https://") || !value.ends_with('/') {
                    return Err(refused("not an address of https:// that ends in /"));
                }
                &mut from
            }
            _ => return Err(refused("no setting of an update")),
        };
        if slot.replace(value.to_owned()).is_some() {
            return Err(refused("a setting said before"));
        }
    }
    Ok(Settings {
        project: project.ok_or(Error::Missing { setting: "project" })?,
        machine: machine.ok_or(Error::Missing { setting: "machine" })?,
        from: from.ok_or(Error::Missing { setting: "address" })?,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Settings, read};

    const WRITTEN: &str = "# Written by atomos: updates.\n\
project office\n\
machine gw\n\
from https://images.example.net/office/\n";

    #[test]
    fn the_settings_the_build_writes_read_back() {
        let settings = read(WRITTEN).expect("read");
        assert_eq!(
            settings,
            Settings {
                project: "office".to_owned(),
                machine: "gw".to_owned(),
                from: "https://images.example.net/office/".to_owned(),
            }
        );
        assert_eq!(
            settings.url("manifest"),
            "https://images.example.net/office/gw/manifest"
        );
        // A blank line is nothing.
        assert_eq!(read(&format!("\n{WRITTEN}")).expect("read"), settings);
    }

    #[test]
    fn a_line_that_is_no_setting_is_refused_where_it_is() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("project office\nmachine\n"),
            "line 2 of the update's settings, \"machine\", is not a name, a space and a value"
        );
        assert!(refused("project of fice\n").contains("not a name, a space and a value"));
        assert!(refused("colour blue\n").contains("no setting of an update"));
        assert!(refused("project a\nproject b\n").contains("a setting said before"));
        assert!(refused("from http://images.example.net/\n").contains("not an address"));
        assert!(refused("from https://images.example.net\n").contains("not an address"));
        assert_eq!(
            read("machine gw\nfrom https://a.example/\n"),
            Err(Error::Missing { setting: "project" })
        );
        assert_eq!(
            read("project p\nfrom https://a.example/\n"),
            Err(Error::Missing { setting: "machine" })
        );
        assert_eq!(
            read("project p\nmachine m\n")
                .expect_err("no address")
                .to_string(),
            "the update's settings do not say its address"
        );
    }
}
