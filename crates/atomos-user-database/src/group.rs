// SPDX-License-Identifier: Apache-2.0

//! A group's record, as systemd's JSON Group Records define it
//! (`docs/GROUP_RECORD.md`, systemd 257): its name, ID and disposition,
//! from the record's regular section.
//!
//! Its `members` are not read: the user database's own word on who is in
//! a group is `GetMemberships`, which merges every service's answer
//! (`docs/USER_GROUP_API.md`), and no program of atomos's asks it yet.

use atomos_json::{Map, Value};

use crate::record::{self, Disposition, Error};

/// A group's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// `groupName`: the group's name.
    pub name: String,
    /// `gid`: its ID.
    pub gid: u32,
    /// `disposition`: as the record states it, or as systemd derives it
    /// from the ID where the record states none.
    pub disposition: Disposition,
}

/// Reads one group record, the JSON object in `input`.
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
    let name = record::text(fields, "groupName", (record::is_name, record::NAME_RULE))?
        .ok_or(Error::Missing("groupName"))?;
    let gid = record::id(fields, "gid")?.ok_or(Error::Missing("gid"))?;
    Ok(Record {
        disposition: record::disposition(fields)?
            .unwrap_or_else(|| Disposition::derived(gid, false)),
        name,
        gid,
    })
}

#[cfg(test)]
mod tests {
    use super::{Record, read};
    use crate::record::{Disposition, Error};

    #[test]
    fn a_record_the_c_library_s_bridge_writes_is_read() {
        // `userdbctl -j group sudo` on a Debian 13 machine.
        assert_eq!(
            read(br#"{"groupName":"sudo","gid":27,"members":["ada"],"status":{}}"#),
            Ok(Record {
                name: "sudo".to_owned(),
                gid: 27,
                disposition: Disposition::System,
            })
        );
        let dynamic = read(br#"{"groupName":"x","gid":61500,"disposition":"dynamic"}"#);
        assert_eq!(
            dynamic.map(|group| group.disposition),
            Ok(Disposition::Dynamic)
        );
        // `root` is intrinsic by its ID alone: systemd's groups have no
        // name rule for it.
        let named_root = read(br#"{"groupName":"root","gid":5000}"#);
        assert_eq!(
            named_root.map(|group| group.disposition),
            Ok(Disposition::Regular)
        );
    }

    #[test]
    fn a_record_systemd_would_refuse_is_refused() {
        assert_eq!(read(br#"{"gid":1}"#), Err(Error::Missing("groupName")));
        assert_eq!(read(br#"{"groupName":"g"}"#), Err(Error::Missing("gid")));
        assert!(matches!(
            read(br#"{"groupName":"g","gid":65535}"#),
            Err(Error::Refused { field: "gid", .. })
        ));
        assert!(matches!(
            read(br#"{"groupName":"..","gid":5}"#),
            Err(Error::Refused {
                field: "groupName",
                ..
            })
        ));
    }
}
