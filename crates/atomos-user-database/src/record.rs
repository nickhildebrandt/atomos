// SPDX-License-Identifier: Apache-2.0

//! What a user's and a group's record share, as systemd defines them
//! (`docs/USER_RECORD.md` and `docs/GROUP_RECORD.md`, systemd 257): the
//! disposition, a name, a numeric ID, a home, a shell, a real name -- each
//! held to the rules systemd itself reads a record by
//! (`src/shared/user-record.c` and `src/basic/user-util.c`:
//! `valid_user_group_name` relaxed, `uid_is_valid`, `valid_home`,
//! `json_dispatch_filename_or_path`, `json_dispatch_gecos`), so that what
//! atomos reads is what systemd would have read, and nothing it refuses is
//! ever handed on. A real name systemd mangles rather than refuses, and so
//! does this reader, as systemd does.
//!
//! A record's other fields -- its privileged, secret, signature and status
//! sections, and the many settings of a login -- are not read: no program
//! of atomos's asks for them. Neither are its `perMachine` and `binding`
//! sections, which adjust a record for one machine: only `systemd-homed`
//! writes them, and no atomos image runs it. A record whose ID is in no
//! section but those is refused for having none.

use atomos_json::{Map, Value};

/// The longest name read, in bytes: the C library's `LOGIN_NAME_MAX`, 256
/// with its terminating zero. systemd's relaxed rule sets no length; a
/// name past this one no program of the C library could hand on.
pub const LONGEST_NAME: usize = 255;

/// The longest path read, in bytes: the kernel's `PATH_MAX`, 4096 with its
/// terminating zero.
pub const LONGEST_PATH: usize = 4095;

/// The longest file name a shell may be named by, in bytes: the kernel's
/// `NAME_MAX`.
pub const LONGEST_FILE_NAME: usize = 255;

/// Why a record was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is not JSON.
    #[error("the record is not JSON: {0}")]
    Malformed(String),
    /// It is JSON, and no object.
    #[error("the record is JSON, but no object")]
    NoObject,
    /// A field it must have, it has not.
    #[error("the record has no field {0}")]
    Missing(&'static str),
    /// A field holds another type than the specification's.
    #[error("the record's field {0} is not {1}")]
    Mistyped(&'static str, &'static str),
    /// A field holds a value of the right type that systemd refuses: said
    /// by the field and the rule it breaks, never by what it held -- an
    /// account's name or home is the person's, and stands in no text that
    /// reaches the journal (the coordinator's ruling of 2026-12-30 on
    /// coretech-r87 1(d); decision 0122).
    #[error("the record's field {field} is refused: {rule}")]
    Refused {
        /// The field.
        field: &'static str,
        /// The rule its value breaks.
        rule: &'static str,
    },
}

/// The context an account or group is defined in (the record's
/// `disposition`, or what systemd derives from its ID where it has none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Disposition {
    /// `root` and `nobody`, which the kernel itself gives meaning.
    Intrinsic,
    /// An account services run as.
    System,
    /// An account systemd makes up for a service while it runs
    /// (`DynamicUser=`), whose number the next such service may have.
    Dynamic,
    /// A person's account.
    Regular,
    /// An account of an operating system container's, defined in its
    /// context alone.
    Container,
    /// Any other.
    Reserved,
}

/// A word that names no disposition.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no disposition systemd defines")]
pub struct Unknown(pub String);

impl std::str::FromStr for Disposition {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        [
            Self::Intrinsic,
            Self::System,
            Self::Dynamic,
            Self::Regular,
            Self::Container,
            Self::Reserved,
        ]
        .into_iter()
        .find(|disposition| disposition.word() == word)
        .ok_or_else(|| Unknown(word.to_owned()))
    }
}

/// The largest ID of an account services run as: Debian's `SYSTEM_UID_MAX`
/// and `SYSTEM_GID_MAX`, which its systemd is built with.
pub const LAST_SYSTEM_ID: u32 = 999;

/// The IDs systemd hands `DynamicUser=` services: `DYNAMIC_UID_MIN` to
/// `DYNAMIC_UID_MAX`.
pub const DYNAMIC_IDS: std::ops::RangeInclusive<u32> = 61_184..=65_519;

/// The IDs of operating system containers: `CONTAINER_UID_BASE_MIN` to
/// `CONTAINER_UID_BASE_MAX` and its 65,536.
pub const CONTAINER_IDS: std::ops::RangeInclusive<u32> = 0x0008_0000..=0x6FFF_FFFF;

/// The ID of `nobody`, as of its group.
pub const NOBODY: u32 = 65_534;

impl Disposition {
    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Intrinsic => "intrinsic",
            Self::System => "system",
            Self::Dynamic => "dynamic",
            Self::Regular => "regular",
            Self::Container => "container",
            Self::Reserved => "reserved",
        }
    }

    /// What systemd derives for a record that states none, from its ID and
    /// whether it is `root`'s or `nobody`'s by its name
    /// (`user_record_disposition`, `group_record_disposition`): intrinsic,
    /// then system up to [`LAST_SYSTEM_ID`], dynamic within
    /// [`DYNAMIC_IDS`], container within [`CONTAINER_IDS`], reserved
    /// beyond `INT32_MAX`, and regular for every other.
    #[must_use]
    pub fn derived(id: u32, intrinsic_name: bool) -> Self {
        if id == 0 || id == NOBODY || intrinsic_name {
            Self::Intrinsic
        } else if id <= LAST_SYSTEM_ID {
            Self::System
        } else if DYNAMIC_IDS.contains(&id) {
            Self::Dynamic
        } else if CONTAINER_IDS.contains(&id) {
            Self::Container
        } else if id > 0x7FFF_FFFF {
            Self::Reserved
        } else {
            Self::Regular
        }
    }
}

/// The rule of [`is_name`], as a refusal says it.
pub const NAME_RULE: &str = "not a name by systemd's rules (not empty, not a number, no `:`, \
                             `/` or control character, no space at either end, at most 255 \
                             bytes)";

/// The rule of [`is_path`], as a refusal says it.
pub const PATH_RULE: &str = "not an absolute, normalised path without a control character or \
                             `:`, within systemd's lengths";

/// The rule of [`is_shell`], as a refusal says it.
pub const SHELL_RULE: &str = "neither a file's name nor a normalised path, within systemd's \
                              lengths";

/// The rule of a field every string passes, which is never said.
const ANY_STRING: &str = "every string is taken";

/// The rule of [`is_id`], as a refusal says it.
pub const ID_RULE: &str = "one of the two numbers the kernel's interfaces read as none (65535, \
                           4294967295)";

/// The rule of [`Disposition`], as a refusal says it.
pub const DISPOSITION_RULE: &str = "no disposition systemd defines";

/// The JSON object `input` holds.
pub(crate) fn object(input: &[u8]) -> Result<Map<String, Value>, Error> {
    match atomos_json::from_slice(input) {
        Ok(Value::Object(fields)) => Ok(fields),
        Ok(_) => Err(Error::NoObject),
        Err(error) => Err(Error::Malformed(error.to_string())),
    }
}

/// Whether `text` holds a character systemd counts as a control one
/// (`string_has_cc`): below a space, or DEL.
fn has_control(text: &str) -> bool {
    text.chars()
        .any(|character| character < ' ' || character == '\u{7f}')
}

/// Whether `name` is a name systemd reads a record's by
/// (`valid_user_group_name` with `VALID_USER_RELAX`), within
/// [`LONGEST_NAME`]: not empty, not digits alone, not `-` and digits alone
/// (`-` among them), not `.` or `..`, no space at either end, no control
/// character, no `:` and no `/`.
#[must_use]
pub fn is_name(name: &str) -> bool {
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    !name.is_empty()
        && name.len() <= LONGEST_NAME
        && !digits(name)
        && !name.strip_prefix('-').is_some_and(digits)
        && name != "."
        && name != ".."
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !has_control(name)
        && !name.contains([':', '/'])
}

/// Whether `path` is normalised as systemd has it (`path_is_normalized`,
/// on `path_is_valid_full`), within [`LONGEST_PATH`]: not empty, no `//`,
/// no `.` and no `..` among its parts, none of its parts longer than
/// [`LONGEST_FILE_NAME`], no NUL.
fn is_normalised(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= LONGEST_PATH
        && !path.contains("//")
        && !path.contains('\0')
        && !path
            .split('/')
            .any(|part| part == "." || part == ".." || part.len() > LONGEST_FILE_NAME)
}

/// Whether `path` is a home directory systemd reads (`valid_home`):
/// absolute and normalised, with no control character and no `:`.
#[must_use]
pub fn is_path(path: &str) -> bool {
    path.starts_with('/') && is_normalised(path) && !has_control(path) && !path.contains(':')
}

/// Whether `shell` is a shell systemd reads a record's by
/// (`json_dispatch_filename_or_path`): a file's name -- not empty, not `.`
/// or `..`, no `/`, no NUL, within [`LONGEST_FILE_NAME`] -- or a
/// normalised path.
#[must_use]
pub fn is_shell(shell: &str) -> bool {
    let file_name = !shell.is_empty()
        && shell.len() <= LONGEST_FILE_NAME
        && shell != "."
        && shell != ".."
        && !shell.contains(['/', '\0']);
    file_name || is_normalised(shell)
}

/// Whether `name` is a real name as systemd keeps one (`valid_gecos`, or
/// what `mangle_gecos` leaves): nothing below a space, and no `:`.
#[must_use]
pub fn is_real_name(name: &str) -> bool {
    !name.contains(|character: char| character < ' ' || character == ':')
}

/// `name` as systemd keeps a real name (`json_dispatch_gecos`): as it is
/// where it is valid, and otherwise mangled -- every character below a
/// space and every `:` made a space (`mangle_gecos`).
fn mangled(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character < ' ' || character == ':' {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// Whether `id` is a user's or a group's ID systemd reads (`uid_is_valid`):
/// any but 65535 and 4294967295, which the kernel's interfaces use for
/// "none".
#[must_use]
pub fn is_id(id: u32) -> bool {
    id != 0xFFFF && id != u32::MAX
}

/// The string in `field` of `fields`, held to `valid`, refused by `rule`;
/// none where the field is not there or is `null`.
pub(crate) fn text(
    fields: &Map<String, Value>,
    field: &'static str,
    (valid, rule): (fn(&str) -> bool, &'static str),
) -> Result<Option<String>, Error> {
    match fields.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if valid(text) => Ok(Some(text.clone())),
        Some(Value::String(_)) => Err(Error::Refused { field, rule }),
        Some(_) => Err(Error::Mistyped(field, "a string")),
    }
}

/// The real name `fields` states, as systemd keeps it ([`mangled`]); none
/// where it states none.
pub(crate) fn real_name(fields: &Map<String, Value>) -> Result<Option<String>, Error> {
    Ok(text(fields, "realName", (|_| true, ANY_STRING))?.map(|name| mangled(&name)))
}

/// The ID in `field` of `fields`, held to [`is_id`]; none where the field
/// is not there or is `null`.
pub(crate) fn id(fields: &Map<String, Value>, field: &'static str) -> Result<Option<u32>, Error> {
    match fields.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let id = number
                .as_u64()
                .and_then(|id| u32::try_from(id).ok())
                .ok_or(Error::Mistyped(field, "an ID from 0 to 4294967295"))?;
            if is_id(id) {
                Ok(Some(id))
            } else {
                Err(Error::Refused {
                    field,
                    rule: ID_RULE,
                })
            }
        }
        Some(_) => Err(Error::Mistyped(field, "a number")),
    }
}

/// The disposition `fields` states, where it states one.
pub(crate) fn disposition(fields: &Map<String, Value>) -> Result<Option<Disposition>, Error> {
    const FIELD: &str = "disposition";
    text(fields, FIELD, (|_| true, ANY_STRING))?
        .map(|word| {
            word.parse().map_err(|_: Unknown| Error::Refused {
                field: FIELD,
                rule: DISPOSITION_RULE,
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::{Disposition, is_id, is_name, is_path, is_real_name, is_shell, mangled};

    #[test]
    fn a_name_is_held_to_systemd_s_relaxed_rule() {
        for name in [
            "root",
            "ada",
            "Debian-exim",
            "a b",
            "x.y",
            "_chrony",
            "-a",
            "1a",
            "\u{e9}",
            "a\u{85}",
        ] {
            assert!(is_name(name), "{name}");
        }
        for name in [
            "", "1000", "-", "-1", ".", "..", " ada", "ada ", "a:b", "a/b", "a\nb", "a\u{7f}",
        ] {
            assert!(!is_name(name), "{name:?}");
        }
        assert!(is_name(&"a".repeat(255)));
        assert!(!is_name(&"a".repeat(256)));
    }

    #[test]
    fn a_path_is_held_to_systemd_s_rule_for_a_home() {
        for path in ["/", "/home/ada", "/home/ada/", "/usr/bin/bash", "/a b"] {
            assert!(is_path(path), "{path}");
        }
        for path in [
            "",
            "home/ada",
            "/home//ada",
            "/home/./ada",
            "/home/../ada",
            "/home/ada/.",
            "/home/a:da",
            "/home/a\tda",
        ] {
            assert!(!is_path(path), "{path:?}");
        }
        assert!(is_path(&longest()));
        assert!(!is_path(&format!("{}a", longest())));
        assert!(is_path(&format!("/{}", "a".repeat(255))));
        assert!(!is_path(&format!("/{}", "a".repeat(256))));
        assert!(!is_path(&format!("/home/{}/ada", "a".repeat(256))));
    }

    /// The longest path systemd reads, 4095 bytes, of the longest parts
    /// it reads, 255 bytes.
    fn longest() -> String {
        let path = format!(
            "{}/{}",
            format!("/{}", "a".repeat(255)).repeat(15),
            "a".repeat(254)
        );
        assert_eq!(path.len(), 4095);
        path
    }

    #[test]
    fn a_shell_is_a_file_s_name_or_a_normalised_path() {
        for shell in ["/bin/bash", "bash", "bin/bash", "/usr/sbin/nologin"] {
            assert!(is_shell(shell), "{shell}");
        }
        for shell in [
            "",
            ".",
            "..",
            "/bin//bash",
            "/bin/./bash",
            "../bash",
            "ba\0sh",
        ] {
            assert!(!is_shell(shell), "{shell:?}");
        }
        assert!(!is_shell(&"a".repeat(4096)));
        assert!(is_shell(&longest()));
        assert!(!is_shell(&format!("/bin/{}", "a".repeat(256))));
    }

    #[test]
    fn a_real_name_is_kept_as_systemd_keeps_it() {
        assert_eq!(mangled("Ada Lovelace,,,"), "Ada Lovelace,,,");
        assert_eq!(mangled("Ada:Love\nlace\t"), "Ada Love lace ");
        assert!(is_real_name("Ada Lovelace,,,") && is_real_name(""));
        assert!(!is_real_name("Ada:Lovelace") && !is_real_name("Ada\nLovelace"));
        // DEL is no character `mangle_gecos` takes away.
        assert_eq!(mangled("a\u{7f}"), "a\u{7f}");
        assert!(is_real_name("a\u{7f}"));
    }

    #[test]
    fn the_two_ids_that_mean_none_are_no_id() {
        assert!(is_id(0) && is_id(65_533) && is_id(65_536) && is_id(u32::MAX - 1));
        assert!(!is_id(65_535) && !is_id(u32::MAX));
    }

    #[test]
    fn a_disposition_is_derived_from_the_id_as_systemd_derives_it() {
        let derived = |id| Disposition::derived(id, false);
        assert_eq!(derived(0), Disposition::Intrinsic);
        assert_eq!(derived(65_534), Disposition::Intrinsic);
        assert_eq!(Disposition::derived(1000, true), Disposition::Intrinsic);
        assert_eq!(derived(1), Disposition::System);
        assert_eq!(derived(999), Disposition::System);
        assert_eq!(derived(1000), Disposition::Regular);
        assert_eq!(derived(61_183), Disposition::Regular);
        assert_eq!(derived(61_184), Disposition::Dynamic);
        assert_eq!(derived(65_519), Disposition::Dynamic);
        assert_eq!(derived(65_520), Disposition::Regular);
        assert_eq!(derived(524_287), Disposition::Regular);
        assert_eq!(derived(524_288), Disposition::Container);
        assert_eq!(derived(0x6FFF_FFFF), Disposition::Container);
        assert_eq!(derived(0x7000_0000), Disposition::Regular);
        assert_eq!(derived(0x7FFF_FFFF), Disposition::Regular);
        assert_eq!(derived(0x8000_0000), Disposition::Reserved);
    }

    #[test]
    fn every_disposition_is_read_back_from_its_word() {
        for disposition in [
            Disposition::Intrinsic,
            Disposition::System,
            Disposition::Dynamic,
            Disposition::Regular,
            Disposition::Container,
            Disposition::Reserved,
        ] {
            assert_eq!(disposition.word().parse(), Ok(disposition));
        }
        assert_eq!(
            "foreign".parse::<Disposition>(),
            Err(super::Unknown("foreign".to_owned()))
        );
    }
}
