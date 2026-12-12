// SPDX-License-Identifier: Apache-2.0

//! The partitions the machine may create its pools on (Q-370): listed on the
//! ESP it booted from by whoever marked them -- the `vm` target as it writes
//! its disk, `atomos install` every disk's, `atomos test` the disks it stands
//! in, and the installer -- and never any other.
//!
//! A mark -- atomos's GPT type and a member's name -- is what anybody can
//! write on a disk they put in, whatever bus it is on: USB, an SD card,
//! Thunderbolt, IEEE 1394, a SATA disk plugged in while the machine runs. The
//! list says which partitions were marked by atomos for this machine, each
//! by its partition GUID, which nobody else's disk has unless it was copied
//! from this one. So a member is a partition whose GUID is listed for its
//! pool and number, and whose type and name are what the list says; one
//! merely marked is passed over, named, and never read.
//!
//! The list is [`FILE`], a line per member, `<pool>:<n> <partition GUID>`,
//! the GUID as the kernel says it -- `atomos_image::disk::members_list`
//! writes it. Every line ends with its end; a line that is not a member and
//! its GUID, or a member or a GUID listed twice, makes the whole list
//! unreadable, and no pool is created on it.

/// Where the running machine finds the list: on the ESP `atomos-init`
/// mounts at `/efi`, beside the machine's ID.
pub const FILE: &str = "/efi/EFI/atomos/members.id";

/// One member the list names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its pool.
    pub pool: String,
    /// Its number among the pool's members, from one.
    pub number: u32,
    /// Its partition's GUID, in the order a GPT stores it.
    pub partition: [u8; 16],
}

/// A line of the list that is not a member and its GUID, one of a member or
/// a GUID listed already, or a last line without its end.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no member and its partition's GUID, listed once")]
pub struct Malformed(pub String);

/// The members `text` lists, in its order.
///
/// # Errors
///
/// [`Malformed`]: the first line that is not a member and its GUID, or
/// lists one already listed, or a last line without its end.
pub fn read(text: &str) -> Result<Vec<Listed>, Malformed> {
    let mut out: Vec<Listed> = Vec::new();
    let Some(whole) = text.strip_suffix('\n') else {
        return if text.is_empty() {
            Ok(out)
        } else {
            Err(Malformed(text.to_owned()))
        };
    };
    for line in whole.split('\n') {
        let read = line.split_once(' ').and_then(|(name, written)| {
            let (pool, number) = crate::member_of(name)?;
            let hexadecimal = written
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-');
            let partition = atomos_init::esp::guid(written).filter(|_| hexadecimal)?;
            let once = !out.iter().any(|one| {
                one.partition == partition || (one.pool == pool && one.number == number)
            });
            (pool.len() <= crate::LONGEST_POOL && once).then(|| Listed {
                pool: pool.to_owned(),
                number,
                partition,
            })
        });
        out.push(read.ok_or_else(|| Malformed(line.to_owned()))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{FILE, Listed, Malformed, read};

    const ONE: &str = "3b2f8c1e-0000-4000-8000-000000000001";
    const TWO: &str = "3b2f8c1e-0000-4000-8000-000000000002";

    #[test]
    fn the_list_is_on_the_esp_beside_the_machine_s_id() {
        let (directory, _) = atomos_init::esp::ID_FILE
            .rsplit_once('/')
            .expect("a directory");
        assert_eq!(
            FILE,
            format!("{}/{directory}/members.id", atomos_init::esp::RUNNING_AT)
        );
    }

    #[test]
    fn each_member_is_read_with_its_partition_s_guid() {
        assert_eq!(read(""), Ok(Vec::new()));
        let listed =
            read(&format!("data:1 {ONE}\nsystem:2 {}\n", TWO.to_uppercase())).expect("read");
        assert_eq!(
            listed,
            [
                Listed {
                    pool: "data".to_owned(),
                    number: 1,
                    partition: atomos_init::esp::guid(ONE).expect("a GUID"),
                },
                Listed {
                    pool: "system".to_owned(),
                    number: 2,
                    partition: atomos_init::esp::guid(TWO).expect("a GUID"),
                },
            ]
        );
        let long = "l".repeat(33);
        for refused in [
            format!("data:1 {ONE}"),
            format!("data:1 {ONE}\n\n"),
            "\n".to_owned(),
            format!("data {ONE}\n"),
            format!("data:0 {ONE}\n"),
            "data:1\n".to_owned(),
            format!("data:1 {ONE} x\n"),
            "data:1 not-a-guid\n".to_owned(),
            "data:1 +b2f8c1e-0000-4000-8000-000000000001\n".to_owned(),
            format!("data:1 {ONE}\ndata:1 {TWO}\n"),
            format!("data:1 {ONE}\ndata:2 {ONE}\n"),
            format!("{long}:1 {ONE}\n"),
        ] {
            assert!(read(&refused).is_err(), "{refused:?}");
        }
        assert_eq!(read("x\n"), Err(Malformed("x".to_owned())));
        assert_eq!(
            Malformed("x".to_owned()).to_string(),
            "\"x\" is no member and its partition's GUID, listed once"
        );
    }
}
