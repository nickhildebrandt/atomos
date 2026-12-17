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
//! A GUID is no secret, though: it is in the disk's table and on the ESP,
//! for anybody who holds the disk to read and copy onto a stick. So the
//! list says too what carries each member's disk, as whoever marked it saw
//! it ([`Transport`]), and a member is taken only where it is carried so
//! still: a copy of an internal disk's member on USB is refused.
//!
//! The list is [`FILE`], a line per member, `<pool>:<n> <partition GUID>
//! <transport>`, the GUID as the kernel says it -- `atomos_image::disk::
//! members_list` writes it. Every line ends with its end; a line that is
//! not a member, its GUID and its transport, or a member or a GUID listed
//! twice, makes the whole list unreadable, and no pool is created on it --
//! and so does a list written before atomos wrote the transport, whose
//! lines are a member and its GUID alone: nothing is guessed.

/// Where the running machine finds the list: on the ESP `atomos-init`
/// mounts at `/efi`, beside the machine's ID.
pub const FILE: &str = "/efi/EFI/atomos/members.id";

/// What carries a member's disk: `internal`, fixed in the machine -- ATA,
/// NVM Express, SCSI, `virtio` -- or `external`, one anybody can put in or take out
/// -- USB, an MMC or SD card, Thunderbolt, IEEE 1394, behind a port the
/// firmware calls external, or removable ([`atomos_hardware::transport::external`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Fixed in the machine.
    Internal,
    /// One anybody can put in or take out.
    External,
}

impl Transport {
    /// The word the list says it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::External => "external",
        }
    }

    /// The transport `word` says.
    fn of(word: &str) -> Option<Self> {
        [Self::Internal, Self::External]
            .into_iter()
            .find(|transport| transport.word() == word)
    }
}

/// One member the list names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its pool.
    pub pool: String,
    /// Its number among the pool's members, from one.
    pub number: u32,
    /// Its partition's GUID, in the order a GPT stores it.
    pub partition: [u8; 16],
    /// What carried its disk when it was marked.
    pub transport: Transport,
}

/// Why the list is no list a pool is created on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line that is not a member, its partition's GUID and its transport,
    /// one of a member or a GUID listed already, or a last line without its
    /// end.
    #[error("{0:?} is no member, its partition's GUID and what carries its disk, listed once")]
    Line(String),
    /// A line of a member and its GUID alone: a list written before atomos
    /// wrote what carries each member's disk.
    #[error(
        "{0:?} does not say what carries the member's disk: the list was written before atomos \
         wrote that, and an image built and written again writes it -- nothing is guessed"
    )]
    Old(String),
}

/// The members `text` lists, in its order.
///
/// # Errors
///
/// [`Malformed::Line`]: the first line that is not a member, its GUID and
/// its transport, or lists one already listed, or a last line without its
/// end; [`Malformed::Old`], the first of a member and its GUID alone.
pub fn read(text: &str) -> Result<Vec<Listed>, Malformed> {
    let mut out: Vec<Listed> = Vec::new();
    let Some(whole) = text.strip_suffix('\n') else {
        return if text.is_empty() {
            Ok(out)
        } else {
            Err(Malformed::Line(text.to_owned()))
        };
    };
    for line in whole.split('\n') {
        let fields: Vec<&str> = line.split(' ').collect();
        let (name, written, transport) = match fields[..] {
            [name, written, word] => (name, written, Transport::of(word)),
            [name, written] => (name, written, None),
            _ => return Err(Malformed::Line(line.to_owned())),
        };
        let member = crate::member_of(name).and_then(|(pool, number)| {
            let hexadecimal = written
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-');
            let partition = atomos_init::esp::guid(written).filter(|_| hexadecimal)?;
            let once = !out.iter().any(|one| {
                one.partition == partition || (one.pool == pool && one.number == number)
            });
            (pool.len() <= crate::LONGEST_POOL && once).then_some((pool, number, partition))
        });
        let (Some((pool, number, partition)), Some(transport)) = (member, transport) else {
            return Err(if member.is_some() && fields.len() == 2 {
                Malformed::Old(line.to_owned())
            } else {
                Malformed::Line(line.to_owned())
            });
        };
        out.push(Listed {
            pool: pool.to_owned(),
            number,
            partition,
            transport,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{FILE, Listed, Malformed, Transport, read};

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
        let listed = read(&format!(
            "data:1 {ONE} internal\nsystem:2 {} external\n",
            TWO.to_uppercase()
        ))
        .expect("read");
        assert_eq!(
            listed,
            [
                Listed {
                    pool: "data".to_owned(),
                    number: 1,
                    partition: atomos_init::esp::guid(ONE).expect("a GUID"),
                    transport: Transport::Internal,
                },
                Listed {
                    pool: "system".to_owned(),
                    number: 2,
                    partition: atomos_init::esp::guid(TWO).expect("a GUID"),
                    transport: Transport::External,
                },
            ]
        );
        let long = "l".repeat(33);
        for refused in [
            format!("data:1 {ONE} internal"),
            format!("data:1 {ONE} internal\n\n"),
            "\n".to_owned(),
            format!("data {ONE} internal\n"),
            format!("data:0 {ONE} internal\n"),
            "data:1\n".to_owned(),
            format!("data:1 {ONE} x\n"),
            format!("data:1 {ONE} Internal\n"),
            format!("data:1 {ONE} internal x\n"),
            format!("data:1 {ONE}  internal\n"),
            "data:1 not-a-guid internal\n".to_owned(),
            "data:1 not-a-guid\n".to_owned(),
            "data:1 +b2f8c1e-0000-4000-8000-000000000001 internal\n".to_owned(),
            format!("data:1 {ONE} internal\ndata:1 {TWO} internal\n"),
            format!("data:1 {ONE} internal\ndata:2 {ONE} external\n"),
            format!("{long}:1 {ONE} internal\n"),
        ] {
            assert!(
                matches!(read(&refused), Err(Malformed::Line(_))),
                "{refused:?}"
            );
        }
        assert_eq!(read("x\n"), Err(Malformed::Line("x".to_owned())));
        assert_eq!(
            Malformed::Line("x".to_owned()).to_string(),
            "\"x\" is no member, its partition's GUID and what carries its disk, listed once"
        );
    }

    #[test]
    fn a_list_written_before_the_transport_is_refused_as_old_and_nothing_guessed() {
        // A member and its GUID alone, as atomos listed them first: never
        // read as either transport.
        let old = format!("data:1 {ONE}");
        assert_eq!(read(&format!("{old}\n")), Err(Malformed::Old(old.clone())));
        assert_eq!(
            read(&format!("data:2 {TWO} internal\n{old}\n")),
            Err(Malformed::Old(old.clone()))
        );
        assert!(
            Malformed::Old(old)
                .to_string()
                .ends_with("an image built and written again writes it -- nothing is guessed")
        );
    }
}
