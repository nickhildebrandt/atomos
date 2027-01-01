// SPDX-License-Identifier: MIT OR Apache-2.0

//! The readers held to the formats on any fields (§7): an entry written
//! from fields that hold no colon and no line break is read back to them,
//! and a line of any other number of fields is refused with its count.

use atomos_accounts::{Database, Identity, group, passwd};
use proptest::prelude::*;

/// A field as the formats allow one: any text without a colon or a line
/// break.
fn field() -> impl Strategy<Value = String> {
    "[^:\n]{0,12}"
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_passwd_entry_written_from_fields_reads_back_to_them(
        name in field(),
        password in field(),
        uid in any::<u32>(),
        gid in any::<u32>(),
        gecos in field(),
        home in field(),
        shell in field(),
    ) {
        let line = format!("{name}:{password}:{uid}:{gid}:{gecos}:{home}:{shell}");
        let entry = passwd::Entry {
            name: &name,
            password: &password,
            uid,
            gid,
            gecos: &gecos,
            home: &home,
            shell: &shell,
        };
        prop_assert_eq!(passwd::read(&line), Ok(entry));
        prop_assert_eq!(entry.to_string(), line.clone());
        prop_assert_eq!(Database::Passwd.read(&line), Ok(Identity { name: &name, id: uid }));
    }

    #[test]
    fn a_group_entry_written_from_fields_reads_back_to_them(
        name in field(),
        password in field(),
        gid in any::<u32>(),
        members in proptest::collection::vec("[^:,\n]{1,8}", 0..4),
    ) {
        let member_list = members.join(",");
        let line = format!("{name}:{password}:{gid}:{member_list}");
        let entry = group::Entry { name: &name, password: &password, gid, member_list: &member_list };
        prop_assert_eq!(group::read(&line), Ok(entry));
        prop_assert_eq!(entry.members().collect::<Vec<_>>(), members.iter().map(String::as_str).collect::<Vec<_>>());
        prop_assert_eq!(entry.to_string(), line.clone());
        prop_assert_eq!(Database::Group.read(&line), Ok(Identity { name: &name, id: gid }));
    }

    #[test]
    fn a_line_of_another_number_of_fields_is_refused_by_both(
        fields in proptest::collection::vec("[0-9]{1,3}", 1..12),
    ) {
        let line = fields.join(":");
        let count = fields.len();
        if count != 7 {
            prop_assert_eq!(passwd::read(&line), Err(passwd::Error::Fields(count)));
        }
        if count != 4 {
            prop_assert_eq!(group::read(&line), Err(group::Error::Fields(count)));
        }
    }
}
