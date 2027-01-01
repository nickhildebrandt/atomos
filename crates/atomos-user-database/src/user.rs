// SPDX-License-Identifier: Apache-2.0

//! A user's record, as systemd's JSON User Records define it
//! (`docs/USER_RECORD.md`, systemd 257): its name, numbers, real name,
//! home directory, shell and disposition, from the record's regular
//! section.
//!
//! A record without a `uid` is refused: every record the user database
//! answers on an atomos machine -- the C library's accounts, through
//! `io.systemd.NameServiceSwitch`, and the service manager's
//! `DynamicUser=` accounts, through `io.systemd.DynamicUser` -- carries
//! one, and an account no number belongs to is none a program can be
//! told about by the kernel.

use std::path::PathBuf;

use atomos_json::{Map, Value};

use crate::record::{self, Disposition, Error};

/// A user's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// `userName`: the account's name.
    pub name: String,
    /// `uid`: its user ID.
    pub uid: u32,
    /// `gid`: its group's ID -- the user ID where the record names none,
    /// as the specification says.
    pub gid: u32,
    /// `realName`: the person's name, as the C library's records carry it
    /// in GECOS -- further words after commas included.
    pub real_name: Option<String>,
    /// `homeDirectory`: its home directory.
    pub home: Option<PathBuf>,
    /// `shell`: the program a login of its runs.
    pub shell: Option<PathBuf>,
    /// `disposition`: as the record states it, or as systemd derives it
    /// from the ID and the name where the record states none.
    pub disposition: Disposition,
}

/// Reads one user record, the JSON object in `input`.
///
/// # Errors
///
/// [`Error`] where it is no JSON object, lacks its name or its ID, or a
/// field read holds what systemd refuses.
pub fn read(input: &[u8]) -> Result<Record, Error> {
    of(&record::object(input)?)
}

/// The record `fields` are.
pub(crate) fn of(fields: &Map<String, Value>) -> Result<Record, Error> {
    let name = record::text(fields, "userName", (record::is_name, record::NAME_RULE))?
        .ok_or(Error::Missing("userName"))?;
    let uid = record::id(fields, "uid")?.ok_or(Error::Missing("uid"))?;
    let gid = record::id(fields, "gid")?.unwrap_or(uid);
    let intrinsic_name = name == "root" || name == "nobody";
    Ok(Record {
        disposition: record::disposition(fields)?
            .unwrap_or_else(|| Disposition::derived(uid, intrinsic_name)),
        real_name: record::real_name(fields)?,
        home: record::text(
            fields,
            "homeDirectory",
            (record::is_path, record::PATH_RULE),
        )?
        .map(PathBuf::from),
        shell: record::text(fields, "shell", (record::is_shell, record::SHELL_RULE))?
            .map(PathBuf::from),
        name,
        uid,
        gid,
    })
}

/// The name a person is shown by: the real name's first comma-separated
/// word, as GECOS writes it and `AccountsService` reads it, trimmed; the
/// account's name where that is empty.
impl std::fmt::Display for Record {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let real = self
            .real_name
            .as_deref()
            .and_then(|real| real.split(',').next())
            .map(str::trim)
            .filter(|real| !real.is_empty());
        formatter.write_str(real.unwrap_or(&self.name))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Record, read};
    use crate::record::{Disposition, Error};

    #[test]
    fn a_record_the_c_library_s_bridge_writes_is_read() {
        // `userdbctl -j user ada` on a Debian 13 machine: the regular
        // section, and the status section beside it, which is not read.
        let record = read(
            br#"{"userName":"ada","uid":1000,"gid":1000,"realName":"Ada Lovelace,,,",
                "homeDirectory":"/home/ada","shell":"/bin/bash",
                "status":{"6f0e":{"service":"io.systemd.NameServiceSwitch"}}}"#,
        )
        .expect("read");
        assert_eq!(
            record,
            Record {
                name: "ada".to_owned(),
                uid: 1000,
                gid: 1000,
                real_name: Some("Ada Lovelace,,,".to_owned()),
                home: Some(PathBuf::from("/home/ada")),
                shell: Some(PathBuf::from("/bin/bash")),
                disposition: Disposition::Regular,
            }
        );
        assert_eq!(record.to_string(), "Ada Lovelace");
    }

    #[test]
    fn a_dynamic_user_s_record_is_read_with_its_disposition() {
        // `io.systemd.DynamicUser`'s answer for a unit's `DynamicUser=`.
        let record = read(
            br#"{"userName":"atomos-forecasts","uid":61400,"gid":61400,
                "realName":"Dynamic User","homeDirectory":"/","shell":"/usr/sbin/nologin",
                "locked":true,"disposition":"dynamic"}"#,
        )
        .expect("read");
        assert_eq!(record.disposition, Disposition::Dynamic);
        assert_eq!(record.to_string(), "Dynamic User");
    }

    #[test]
    fn what_a_record_leaves_out_is_none_or_derived() {
        let record = read(br#"{"userName":"svc","uid":104,"realName":null}"#).expect("read");
        assert_eq!(record.gid, 104, "the group's ID is the user's");
        assert_eq!(
            (record.real_name, record.home, record.shell),
            (None, None, None)
        );
        assert_eq!(record.disposition, Disposition::System);
        let root = read(br#"{"userName":"root","uid":0}"#).expect("read");
        assert_eq!(root.disposition, Disposition::Intrinsic);
        let nobody = read(br#"{"userName":"nobody","uid":4242}"#).expect("read");
        assert_eq!(nobody.disposition, Disposition::Intrinsic);
        let stated =
            read(br#"{"userName":"ada","uid":1000,"disposition":"system"}"#).expect("read");
        assert_eq!(stated.disposition, Disposition::System);
    }

    #[test]
    fn a_name_shown_falls_back_to_the_account_s() {
        for real in [None, Some(""), Some(" ,Room 3"), Some(",,,")] {
            let record = Record {
                name: "bob".to_owned(),
                uid: 1001,
                gid: 1001,
                real_name: real.map(str::to_owned),
                home: None,
                shell: None,
                disposition: Disposition::Regular,
            };
            assert_eq!(record.to_string(), "bob", "{real:?}");
        }
    }

    #[test]
    fn a_record_systemd_would_refuse_is_refused() {
        let refused = |input: &str| read(input.as_bytes()).expect_err(input);
        assert!(matches!(refused("{"), Error::Malformed(_)));
        assert_eq!(refused("[]"), Error::NoObject);
        assert_eq!(refused(r#"{"uid":1}"#), Error::Missing("userName"));
        assert_eq!(refused(r#"{"userName":"a"}"#), Error::Missing("uid"));
        assert_eq!(
            refused(r#"{"userName":7,"uid":1}"#),
            Error::Mistyped("userName", "a string")
        );
        assert_eq!(
            refused(r#"{"userName":"a","uid":"1"}"#),
            Error::Mistyped("uid", "a number")
        );
        for uid in ["-1", "1.5", "4294967296"] {
            assert_eq!(
                refused(&format!(r#"{{"userName":"a","uid":{uid}}}"#)),
                Error::Mistyped("uid", "an ID from 0 to 4294967295"),
                "{uid}"
            );
        }
        // A real name systemd mangles rather than refuses, and a shell may be
        // a file's name alone.
        let kept = read(br#"{"userName":"a","uid":1,"realName":"A:b\nc","shell":"bash"}"#)
            .expect("read as systemd reads it");
        assert_eq!(kept.real_name.as_deref(), Some("A b c"));
        assert_eq!(kept.shell, Some(PathBuf::from("bash")));
        for (field, value) in [
            ("uid", "65535"),
            ("gid", "4294967295"),
            ("userName", r#""10""#),
            ("userName", r#""a:b""#),
            ("homeDirectory", r#""home""#),
            ("shell", r#""/bin/../sh""#),
            ("disposition", r#""foreign""#),
        ] {
            let mut fields = atomos_json::json!({"userName": "a", "uid": 1});
            fields[field] = atomos_json::from_str(value).expect("a value");
            assert!(
                matches!(refused(&fields.to_string()), Error::Refused { field: refused, .. } if refused == field),
                "{field}: {value}"
            );
        }
    }
}
