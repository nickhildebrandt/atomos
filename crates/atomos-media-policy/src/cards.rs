// SPDX-License-Identifier: Apache-2.0

//! Which sound cards the machine has, as the kernel says it: a card is
//! there while its control device is (`/dev/snd/controlC<N>`, the device
//! ALSA's card plugin opens first), as atomos's one reader of the kernel's
//! announcements hears it come and go
//! (`atomos_syscall::net::netlink::uevent`), and as sysfs lists it when
//! the policy starts, or when announcements were lost and what they said is
//! read where it is kept.
//!
//! The control device is the card's last part the kernel makes and its
//! first it takes away, so a card heard is a card whole; a card's own
//! `cardN` before it, and its PCM devices beside it, say nothing more.

use atomos_syscall::net::netlink::uevent::{Action, Announcement};

/// A card's control device's directory and prefix in sysfs's class of
/// sound devices, and in `/dev`.
pub const CONTROL: &str = "controlC";

/// What a card is, as the policy hosts it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Card {
    /// Its number, ALSA's index: what `hw:<N>` names.
    pub number: u32,
    /// The kernel's path of its device below `/sys`, the card's own
    /// `sound/cardN` taken off: what [`crate::names::place`] names it by.
    pub device: String,
}

/// What an announcement says of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The card is there.
    Came(Card),
    /// The card of this number is gone.
    Went(u32),
}

/// What `announcement` says of a sound card: none for one of anything but
/// a card's control device coming or going.
#[must_use]
pub fn change(announcement: &Announcement<'_>) -> Option<Change> {
    if announcement.subsystem() != b"sound" {
        return None;
    }
    let devpath = std::str::from_utf8(announcement.devpath()).ok()?;
    let card = of_path(devpath)?;
    match announcement.action() {
        Action::Add => Some(Change::Came(card)),
        Action::Remove => Some(Change::Went(card.number)),
        _ => None,
    }
}

/// The card whose control device is at `devpath` below `/sys`:
/// `<device>/sound/card<N>/controlC<N>`, the two numbers one.
#[must_use]
pub fn of_path(devpath: &str) -> Option<Card> {
    let (card_path, control) = devpath.rsplit_once('/')?;
    let number = number(control.strip_prefix(CONTROL)?)?;
    let (sound, card) = card_path.rsplit_once('/')?;
    if number_of_card(card)? != number {
        return None;
    }
    let device = sound.strip_suffix("/sound")?;
    Some(Card {
        number,
        device: device.to_owned(),
    })
}

/// The cards sysfs lists: each name of `/sys/class/sound` with the target
/// of its link, `../../devices/.../sound/cardN/controlCN` -- the names that
/// are no card's control device, and links that name no card, passed over.
#[must_use]
pub fn listed<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<Card> {
    let mut cards: Vec<Card> = entries
        .into_iter()
        .filter(|(name, _)| name.starts_with(CONTROL))
        .filter_map(|(name, target)| {
            let below = target.trim_start_matches("../");
            let card = of_path(&format!("/{below}"))?;
            (name.strip_prefix(CONTROL).and_then(number) == Some(card.number)).then_some(card)
        })
        .collect();
    cards.sort();
    cards.dedup();
    cards
}

/// `card<N>`'s number.
fn number_of_card(card: &str) -> Option<u32> {
    number(card.strip_prefix("card")?)
}

/// A card's number, decimal digits alone with no leading nought, as the
/// kernel writes it -- a video device's too ([`crate::cameras`]).
pub(crate) fn number(digits: &str) -> Option<u32> {
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use atomos_syscall::net::netlink::uevent::Announcement;
    use proptest::prelude::*;

    use super::{Card, Change, change, listed, of_path};

    const DEVICE: &str = "/devices/pci0000:00/0000:00:1f.3";

    /// The announcement the kernel makes of `action` on `devpath`, of the
    /// subsystem `subsystem`.
    fn said(action: &str, devpath: &str, subsystem: &str) -> Vec<u8> {
        format!(
            "{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0\
             MAJOR=116\0MINOR=11\0DEVNAME=snd/controlC0\0SEQNUM=4711\0"
        )
        .into_bytes()
    }

    fn heard(bytes: &[u8]) -> Option<Change> {
        change(&Announcement::read(bytes).expect("the kernel's form"))
    }

    /// Verifies: REQ-MEDIAPOLICY-1, 2. Technique: partition, a card's control
    /// device added and removed. Oracle: specification, the kernel's
    /// announcement form.
    #[test]
    fn a_card_comes_and_goes_with_its_control_device() {
        let control = format!("{DEVICE}/sound/card0/controlC0");
        let card = Card {
            number: 0,
            device: DEVICE.to_owned(),
        };
        assert_eq!(
            heard(&said("add", &control, "sound")),
            Some(Change::Came(card))
        );
        assert_eq!(
            heard(&said("remove", &control, "sound")),
            Some(Change::Went(0))
        );
        assert_eq!(heard(&said("change", &control, "sound")), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: partition, the invalid classes:
    /// other parts of a card, other subsystems. Oracle: specification.
    #[test]
    fn a_card_s_other_parts_and_other_devices_say_nothing() {
        assert_eq!(
            heard(&said("add", &format!("{DEVICE}/sound/card0"), "sound")),
            None
        );
        assert_eq!(
            heard(&said(
                "add",
                &format!("{DEVICE}/sound/card0/pcmC0D0p"),
                "sound"
            )),
            None
        );
        assert_eq!(
            heard(&said(
                "add",
                &format!("{DEVICE}/sound/card0/controlC0"),
                "usb"
            )),
            None
        );
        assert_eq!(
            heard(&said("add", "/devices/virtual/sound/timer", "sound")),
            None
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: partition, a control device
    /// whose number is not its card's. Oracle: specification.
    #[test]
    fn a_control_device_of_another_card_s_number_is_no_card() {
        assert_eq!(of_path(&format!("{DEVICE}/sound/card1/controlC0")), None);
        assert_eq!(of_path(&format!("{DEVICE}/sound/card1/controlC")), None);
        assert_eq!(of_path(&format!("{DEVICE}/card1/controlC1")), None);
        assert_eq!(of_path("controlC1"), None);
        assert_eq!(
            of_path("/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/sound/card2/controlC2"),
            Some(Card {
                number: 2,
                device: "/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0".to_owned()
            })
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: partition, the sound class's
    /// links as sysfs lists them. Oracle: specification.
    #[test]
    fn sysfs_s_list_names_each_card_once_by_its_control_device() {
        let listed = listed([
            ("card0", "../../devices/pci0000:00/0000:00:1f.3/sound/card0"),
            (
                "controlC0",
                "../../devices/pci0000:00/0000:00:1f.3/sound/card0/controlC0",
            ),
            (
                "pcmC0D0p",
                "../../devices/pci0000:00/0000:00:1f.3/sound/card0/pcmC0D0p",
            ),
            (
                "controlC1",
                "../../devices/pci0000:00/0000:00:1f.3/sound/card0/controlC0",
            ),
            ("timer", "../../devices/virtual/sound/timer"),
        ]);
        assert_eq!(
            listed,
            vec![Card {
                number: 0,
                device: DEVICE.to_owned()
            }]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-1. Technique: property, any path of a
        /// sound device. Oracle: relation, the path read back.
        /// Whatever path a sound device's announcement names, a card read
        /// from it names its own control device back.
        #[test]
        fn a_card_read_names_its_path_back(devpath in "(/[a-z0-9:.C-]{1,12}){0,6}") {
            if let Some(card) = of_path(&devpath) {
                let named = format!(
                    "{}/sound/card{}/controlC{}",
                    card.device, card.number, card.number
                );
                prop_assert_eq!(named, devpath);
            }
        }
    }
}
