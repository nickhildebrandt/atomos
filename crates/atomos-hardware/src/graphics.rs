// SPDX-License-Identifier: Apache-2.0

//! The graphics cards a machine has, read from the kernel's PCI functions
//! of the display class, and whether atomos 1.0 can draw a session on one
//! of them ([decision 0407]): the one reader of them the installer, atomos
//! Setup, the updater and `atomos doctor` judge a machine by, through
//! [`crate::capability::Capability::Graphics`].
//!
//! A graphics card is a PCI function whose class is a display controller
//! (base class `0x03`: VGA, XGA, 3D or other, PCI Code and ID Assignment
//! Specification 1.16, section 1.4), by its vendor and device as its
//! configuration space says them (`vendor`, `device`, `class` under
//! `/sys/bus/pci/devices/<address>`, `drivers/pci/pci-sysfs.c`), and the
//! model udev's hardware database names it by where udev has said it
//! (`ID_MODEL_FROM_DATABASE` in `/run/udev/data/+pci:<address>`). The
//! vendor decides ([`Maker`]): atomos 1.0 draws on every card but
//! NVIDIA's -- Intel's and AMD's with their open drivers, a hypervisor's
//! virtual card or a server's management controller's with theirs or on
//! the firmware's framebuffer. It draws on no NVIDIA card: nouveau, its
//! open driver, is refused by the kernel
//! (`atomos_config::expectations::blocklist`), and its card stays without
//! a driver. A machine with no card in PCI at all -- Hyper-V's synthetic
//! one, QEMU's `ramfb` -- draws in software on the firmware's framebuffer.
//! A machine with at least one card, every one of them NVIDIA's, has
//! nowhere to draw. Whether a card draws in hardware is the session's to
//! find, never this reader's: it names what a person can be told before
//! anything is written.
//!
//! NVIDIA's vendor also names functions that are no graphics card -- the
//! `NVSwitch` of its servers, a bridge (class `0x0680`), its cards' audio,
//! USB and USB-C functions: the class alone makes a function a card here.
//! The functions are listed and their identifiers read by the one reader of
//! them (`crate::pci`). A function on a dock a person plugs in is among
//! the cards, unlike among the machine's parts: what the kernel's drivers
//! refuse is a rule's, wherever the function sits.
//!
//! **AMD's Raven family under SME.** amdgpu refuses Raven's graphics while
//! the kernel encrypts memory with SME: "Due to hardware bugs, S/G Display
//! on raven requires a 1:1 IOMMU mapping, however, SME requires an indirect
//! IOMMU mapping because the encryption bit is beyond the DMA mask of the
//! chip" (Linux 7.3.10, `drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c`:2419-2428,
//! "SME is not compatible with RAVEN"). Its cards are those amdgpu's table
//! marks `CHIP_RAVEN` (`amdgpu_drv.c`:2094-2095), [`RAVEN`]; the screen then
//! stays on the firmware's picture (`simpledrm`), without its driver
//! ([`Card::raven`], the rule `graphics-refused-by-memory-encryption` of
//! [`crate::fitness`]).
//!
//! [decision 0407]: ../../../docs/decisions/0407-no-nvidia-graphics-in-atomos-1-0.md

use std::ffi::OsString;
use std::path::Path;

use serde::Serialize;

use crate::inventory::{Unread, named};

/// Where the kernel lists the PCI functions, under the root: the one
/// reader's (`crate::pci`), which a claim on a machine reads by too.
pub use crate::pci::FUNCTIONS;

/// Where udev keeps what it said of each device, under the root:
/// `+pci:<address>` for a PCI function.
pub const UDEV_DATA: &str = "run/udev/data";

/// The base class of a display controller, the top byte of a function's
/// class.
const DISPLAY: u32 = 0x03;

/// Intel's PCI vendor.
pub const INTEL: u16 = 0x8086;

/// AMD's PCI vendor for its graphics, ATI's of before.
pub const AMD: u16 = 0x1002;

/// NVIDIA's PCI vendor.
pub const NVIDIA: u16 = 0x10de;

/// The device identifiers amdgpu's table marks `CHIP_RAVEN` -- Raven,
/// Picasso, Raven 2 and Dali among them (Linux 7.3.10,
/// `drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c`:2094-2095).
pub const RAVEN: [u16; 2] = [0x15dd, 0x15d8];

/// Who made a graphics card, as atomos 1.0 tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Maker {
    /// Intel: `i915` or `xe`.
    Intel,
    /// AMD: `amdgpu`, or `radeon` for the oldest.
    Amd,
    /// NVIDIA, whose cards atomos 1.0 drives with no driver (decision 0407).
    Nvidia,
    /// Anyone else: a hypervisor's virtual card, a server's management
    /// controller's.
    Other,
}

impl Maker {
    /// The maker of a card of PCI vendor `vendor`.
    #[must_use]
    pub fn of(vendor: u16) -> Self {
        match vendor {
            INTEL => Self::Intel,
            AMD => Self::Amd,
            NVIDIA => Self::Nvidia,
            _ => Self::Other,
        }
    }
}

/// A graphics card: a PCI function of the display class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Its PCI address, as the kernel names the function:
    /// `0000:01:00.0`.
    pub address: String,
    /// Its vendor.
    pub vendor: u16,
    /// Its device, as its vendor numbers them.
    pub device: u16,
    /// Its model as udev's hardware database names it, the name in
    /// brackets where the database gives the chip's before it:
    /// `GeForce RTX 3060 Mobile / Max-Q`. None where udev has said nothing
    /// of it, and in a record, which carries the identifiers alone.
    pub model: Option<String>,
}

impl Card {
    /// Who made it.
    #[must_use]
    pub fn maker(&self) -> Maker {
        Maker::of(self.vendor)
    }

    /// Whether it is of AMD's Raven family, which amdgpu refuses while the
    /// kernel encrypts memory with SME ([`RAVEN`]).
    #[must_use]
    pub fn raven(&self) -> bool {
        self.vendor == AMD && RAVEN.contains(&self.device)
    }

    /// Its line's words after `graphics `, the one way they are written:
    /// `0000:01:00.0 10de:2520`.
    #[must_use]
    pub fn words(&self) -> String {
        format!("{} {:04x}:{:04x}", self.address, self.vendor, self.device)
    }

    /// The card [`Card::words`] wrote, none for any other words.
    #[must_use]
    pub fn read(words: &str) -> Option<Self> {
        let (address, identity) = words.split_once(' ')?;
        let (vendor, device) = identity.split_once(':')?;
        let card = Self {
            address: address.to_owned(),
            vendor: hexadecimal(vendor)?,
            device: hexadecimal(device)?,
            model: None,
        };
        (named(address) && card.words() == words).then_some(card)
    }
}

/// As a person reads it: `NVIDIA's card 10de:2520 at 0000:01:00.0`.
impl std::fmt::Display for Card {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let maker = match self.maker() {
            Maker::Intel => "Intel's card",
            Maker::Amd => "AMD's card",
            Maker::Nvidia => "NVIDIA's card",
            Maker::Other => "a card",
        };
        write!(
            formatter,
            "{maker} {:04x}:{:04x} at {}",
            self.vendor, self.device, self.address
        )
    }
}

/// As JSON says it, `atomos doctor --json`'s: its address, its vendor and
/// device each as the four hexadecimal digits the kernel, the record and a
/// person write -- `"vendor":"10de"` -- and its model where it is known.
impl Serialize for Card {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut card = serializer.serialize_struct("Card", 4)?;
        card.serialize_field("address", &self.address)?;
        card.serialize_field("vendor", &format!("{:04x}", self.vendor))?;
        card.serialize_field("device", &format!("{:04x}", self.device))?;
        match &self.model {
            Some(model) => card.serialize_field("model", model)?,
            None => card.skip_field("model")?,
        }
        card.end()
    }
}

/// Four lowercase hexadecimal digits.
fn hexadecimal(digits: &str) -> Option<u16> {
    crate::sysfs::pci_word(&format!("0x{digits}\n"))
}

/// Whether atomos 1.0 can draw a session on a machine with `cards`: one of
/// them is not NVIDIA's, or it has none and draws in software on the
/// firmware's framebuffer. The machine has
/// [`crate::capability::Capability::Graphics`].
#[must_use]
pub fn drawn_on(cards: &[Card]) -> bool {
    cards.is_empty() || cards.iter().any(|card| card.maker() != Maker::Nvidia)
}

/// What a machine with `cards`, all NVIDIA's, has, each card named, with
/// why.
#[must_use]
pub fn none_drawn_on(cards: &[Card]) -> String {
    let listed = cards
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" and ");
    format!("only {listed}, and atomos 1.0 supports no NVIDIA graphics")
}

/// What a person at Setup is told of a machine with `cards`, all NVIDIA's,
/// in one plain sentence: each card by its model and identifiers, or its
/// identifiers alone where its model is not known, and why nothing is
/// shown there.
#[must_use]
pub fn unsupported(cards: &[Card]) -> String {
    let listed = cards
        .iter()
        .map(|card| {
            let identifiers = format!("{:04x}:{:04x}", card.vendor, card.device);
            card.model.as_ref().map_or(identifiers.clone(), |model| {
                format!("{model}, {identifiers}")
            })
        })
        .collect::<Vec<_>>()
        .join("; ");
    let cards = if cards.len() == 1 {
        "an NVIDIA graphics card"
    } else {
        "NVIDIA graphics cards"
    };
    format!(
        "This computer has only {cards} ({listed}). atomos 1.0 does not support NVIDIA cards, so \
         it cannot show a desktop or a kiosk here."
    )
}

/// The model udev's hardware database names the PCI function `function`
/// by under `root`, where udev has said it: the name in brackets where the
/// database gives the chip's before it, the chip's where the brackets are
/// empty. None where udev has said nothing,
/// or nothing that reads -- the model is only ever said, never judged.
fn model(root: &Path, function: &std::ffi::OsStr) -> Option<String> {
    let mut name = OsString::from("+pci:");
    name.push(function);
    let said = std::fs::read_to_string(root.join(UDEV_DATA).join(name)).ok()?;
    let named = said
        .lines()
        .find_map(|line| line.strip_prefix("E:ID_MODEL_FROM_DATABASE="))?;
    // The model in brackets after the chip's name; the chip's name where
    // the brackets hold none.
    let model = named
        .split_once('[')
        .and_then(|(chip, rest)| {
            rest.split_once(']').map(|(inside, _)| {
                if inside.trim().is_empty() {
                    chip
                } else {
                    inside
                }
            })
        })
        .unwrap_or(named)
        .trim();
    (!model.is_empty() && !model.contains(char::is_control)).then(|| model.to_owned())
}

/// The graphics cards of the machine whose root is `root`, by their
/// addresses, each with its model where udev has said it: none where it
/// has no PCI bus.
///
/// # Errors
///
/// [`Unread`], naming the file, where a function's `class`, `vendor` or
/// `device` cannot be read, or says what the kernel does not write.
pub fn cards(root: &Path) -> Result<Vec<Card>, Unread> {
    let mut cards = Vec::new();
    for function in crate::pci::listed(root)? {
        match card(root, &function) {
            Ok(card) => cards.extend(card),
            // A function taken away while it was read -- a dock unplugged
            // -- is the machine's no longer: its directory gone, it is
            // passed over.
            Err(_) if !function.at.exists() => {}
            Err(unread) => return Err(unread),
        }
    }
    Ok(cards)
}

/// The PCI function `function` of the machine `root` as a graphics card:
/// none where its class is no display controller's.
///
/// # Errors
///
/// [`Unread`], naming the file, where its `class`, `vendor` or `device`
/// cannot be read, is missing, or says what the kernel does not write.
fn card(root: &Path, function: &crate::pci::Function) -> Result<Option<Card>, Unread> {
    let class = present(function, "class", function.class()?)?;
    if class >> 16 != DISPLAY {
        return Ok(None);
    }
    Ok(Some(Card {
        address: crate::inventory::escaped(&function.address),
        vendor: present(function, "vendor", function.vendor()?)?,
        device: present(function, "device", function.device()?)?,
        model: model(root, &function.address),
    }))
}

/// What the one reader read in `function`'s `file`; unread by the file's
/// name where it is missing, which a function the kernel lists never is --
/// [`cards`] passes the function over where its directory went with it.
fn present<T>(function: &crate::pci::Function, file: &str, read: Option<T>) -> Result<T, Unread> {
    read.ok_or_else(|| Unread::File {
        path: function.at.join(file),
        source: std::io::ErrorKind::NotFound.into(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Card, Maker, cards, drawn_on, none_drawn_on, unsupported};

    /// A PCI function under `root`, its files as the kernel writes them.
    fn function(root: &Path, address: &str, class: &str, vendor: &str, device: &str) {
        let at = root.join("sys/bus/pci/devices").join(address);
        std::fs::create_dir_all(&at).expect("made");
        for (file, said) in [("class", class), ("vendor", vendor), ("device", device)] {
            std::fs::write(at.join(file), format!("{said}\n")).expect("written");
        }
    }

    fn card(address: &str, vendor: u16, device: u16) -> Card {
        Card {
            address: address.to_owned(),
            vendor,
            device,
            model: None,
        }
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn the_display_controllers_are_read_by_their_addresses_and_nothing_else() {
        let root = tempfile::tempdir().expect("a root");
        // A hybrid laptop: Intel's integrated graphics, NVIDIA's card with
        // its HDMI audio beside it, and a disk controller.
        function(root.path(), "0000:00:02.0", "0x030000", "0x8086", "0xa7a0");
        function(root.path(), "0000:01:00.0", "0x030200", "0x10de", "0x25a2");
        function(root.path(), "0000:01:00.1", "0x040300", "0x10de", "0x2291");
        function(root.path(), "0000:02:00.0", "0x010802", "0x144d", "0xa80a");
        let read = cards(root.path()).expect("read");
        assert_eq!(
            read,
            [
                card("0000:00:02.0", 0x8086, 0xa7a0),
                card("0000:01:00.0", 0x10de, 0x25a2)
            ]
        );
        assert!(drawn_on(&read));
        // A function taken away while it is read -- its link in the bus's
        // list left with nothing behind it -- is passed over.
        std::os::unix::fs::symlink(
            root.path().join("sys/devices/pci0000:00/0000:05:00.0"),
            root.path().join("sys/bus/pci/devices/0000:05:00.0"),
        )
        .expect("linked");
        assert_eq!(cards(root.path()).expect("read"), read);
        // A machine with no PCI bus has no card.
        let bare = tempfile::tempdir().expect("a root");
        assert_eq!(cards(bare.path()).expect("read"), []);
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_the_kernel_did_not_write_is_unread_by_its_name() {
        let root = tempfile::tempdir().expect("a root");
        function(root.path(), "0000:00:02.0", "0x0300", "0x8086", "0xa7a0");
        let error = cards(root.path()).expect_err("a class of four digits");
        assert!(
            error.path().ends_with("0000:00:02.0/class"),
            "{}",
            atomos_error::said(&error)
        );
        let root = tempfile::tempdir().expect("a root");
        function(root.path(), "0000:00:02.0", "0x030000", "8086", "0xa7a0");
        let error = cards(root.path()).expect_err("a vendor without 0x");
        assert!(
            error.path().ends_with("0000:00:02.0/vendor"),
            "{}",
            atomos_error::said(&error)
        );
        let root = tempfile::tempdir().expect("a root");
        std::fs::create_dir_all(root.path().join("sys/bus/pci/devices/0000:00:02.0"))
            .expect("made");
        let error = cards(root.path()).expect_err("no class");
        assert!(
            error.path().ends_with("0000:00:02.0/class"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn every_card_but_nvidia_s_is_drawn_on() {
        for (vendor, maker, drawn) in [
            (0x8086, Maker::Intel, true),
            (0x1002, Maker::Amd, true),
            (0x10de, Maker::Nvidia, false),
            // QEMU's standard VGA, virtio's GPU, and ASPEED's, a server's
            // management controller's.
            (0x1234, Maker::Other, true),
            (0x1af4, Maker::Other, true),
            (0x1a03, Maker::Other, true),
        ] {
            assert_eq!(Maker::of(vendor), maker, "{vendor:04x}");
            assert_eq!(drawn_on(&[card("0000:00:02.0", vendor, 1)]), drawn);
        }
        // A machine with no card in PCI draws in software on the firmware's
        // framebuffer; one with another card beside NVIDIA's draws there.
        assert!(drawn_on(&[]));
        assert!(drawn_on(&[
            card("0000:01:00.0", 0x10de, 0x2520),
            card("0000:00:02.0", 0x8086, 0xa7a0)
        ]));
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// M4.202 (a machine whose graphics would stop under SME is a finding of the hardware's) --
    /// AMD's Raven family is told by amdgpu's table and by nothing else. Inputs: each of the
    /// table's devices, AMD's card of another family, and another vendor's card of a Raven's
    /// device number. Decided by: amdgpu's table (`amdgpu_drv.c`:2094-2095 of Linux 7.3.10).
    #[test]
    fn amd_s_raven_family_is_told_by_amdgpu_s_table() {
        let root = tempfile::tempdir().expect("a root");
        function(root.path(), "0000:00:02.0", "0x030000", "0x8086", "0x15dd");
        function(root.path(), "0000:05:00.0", "0x030000", "0x1002", "0x15dd");
        function(root.path(), "0000:06:00.0", "0x038000", "0x1002", "0x15d8");
        function(root.path(), "0000:07:00.0", "0x030000", "0x1002", "0x15bf");
        assert_eq!(
            cards(root.path())
                .expect("read")
                .iter()
                .map(|card| (card.address.as_str(), card.raven()))
                .collect::<Vec<_>>(),
            [
                ("0000:00:02.0", false),
                ("0000:05:00.0", true),
                ("0000:06:00.0", true),
                ("0000:07:00.0", false)
            ]
        );
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_drawn_on_by_none_says_what_it_has() {
        assert_eq!(
            none_drawn_on(&[card("0000:01:00.0", 0x10de, 0x2520)]),
            "only NVIDIA's card 10de:2520 at 0000:01:00.0, and atomos 1.0 supports no NVIDIA \
             graphics"
        );
        assert_eq!(
            none_drawn_on(&[
                card("0000:01:00.0", 0x10de, 0x2520),
                card("0000:02:00.0", 0x10de, 0x1eb8)
            ]),
            "only NVIDIA's card 10de:2520 at 0000:01:00.0 and NVIDIA's card 10de:1eb8 at \
             0000:02:00.0, and atomos 1.0 supports no NVIDIA graphics"
        );
        for (vendor, said) in [
            (0x8086, "Intel's card 8086:a7a0 at 0000:00:02.0"),
            (0x1002, "AMD's card 1002:a7a0 at 0000:00:02.0"),
            (0x1af4, "a card 1af4:a7a0 at 0000:00:02.0"),
        ] {
            assert_eq!(card("0000:00:02.0", vendor, 0xa7a0).to_string(), said);
        }
    }

    /// Verifies: REQ-PLANE-30. Technique: syntax. Oracle: specification.
    #[test]
    fn a_card_reads_back_from_its_words_and_from_nothing_else() {
        let written = card("0000:01:00.0", 0x10de, 0x2520);
        assert_eq!(written.words(), "0000:01:00.0 10de:2520");
        // As JSON, `atomos doctor --json`'s, the identifiers as written.
        assert_eq!(
            atomos_json::to_string(&written).expect("json"),
            r#"{"address":"0000:01:00.0","vendor":"10de","device":"2520"}"#
        );
        let named = Card {
            model: Some("GeForce RTX 3060 Mobile".to_owned()),
            ..written.clone()
        };
        assert_eq!(
            atomos_json::to_string(&named).expect("json"),
            r#"{"address":"0000:01:00.0","vendor":"10de","device":"2520","model":"GeForce RTX 3060 Mobile"}"#
        );
        assert_eq!(Card::read(&written.words()), Some(written));
        for refused in [
            "",
            "0000:01:00.0",
            "0000:01:00.0 10de",
            "0000:01:00.0 10DE:2520",
            "0000:01:00.0 10de:25200",
            "0000:01:00.0 10de:2520 more",
            "0000:01:00.0  10de:2520",
            " 10de:2520",
        ] {
            assert_eq!(Card::read(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_s_model_is_the_one_udev_s_database_names_where_udev_said_it() {
        let root = tempfile::tempdir().expect("a root");
        let data = root.path().join("run/udev/data");
        std::fs::create_dir_all(&data).expect("made");
        // A card the database names by its chip and, in brackets, its
        // model; one it names by a model alone; one udev said nothing of;
        // one whose brackets are empty, named by its chip; one whose name
        // is nothing but empty brackets; one udev named no model of.
        for (address, said) in [
            (
                "0000:01:00.0",
                "I:1234\nE:ID_PCI_CLASS_FROM_DATABASE=Display controller\n\
                 E:ID_MODEL_FROM_DATABASE=GA106M [GeForce RTX 3060 Mobile / Max-Q]\n",
            ),
            ("0000:02:00.0", "E:ID_MODEL_FROM_DATABASE=TU117GLM\n"),
            ("0000:04:00.0", "E:ID_MODEL_FROM_DATABASE=GA107 []\n"),
            ("0000:06:00.0", "E:ID_MODEL_FROM_DATABASE= [ ]\n"),
        ] {
            std::fs::write(data.join(format!("+pci:{address}")), said).expect("written");
        }
        std::fs::write(
            data.join("+pci:0000:05:00.0"),
            "E:ID_VENDOR_FROM_DATABASE=NVIDIA\n",
        )
        .expect("written");
        for address in [
            "0000:01:00.0",
            "0000:02:00.0",
            "0000:03:00.0",
            "0000:04:00.0",
            "0000:05:00.0",
            "0000:06:00.0",
        ] {
            function(root.path(), address, "0x030200", "0x10de", "0x2520");
        }
        let models = cards(root.path())
            .expect("read")
            .into_iter()
            .map(|card| card.model)
            .collect::<Vec<_>>();
        assert_eq!(
            models,
            [
                Some("GeForce RTX 3060 Mobile / Max-Q".to_owned()),
                Some("TU117GLM".to_owned()),
                None,
                Some("GA107".to_owned()),
                None,
                None
            ]
        );
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_person_at_setup_is_told_of_nvidia_s_cards_in_one_plain_sentence() {
        let named = Card {
            model: Some("GeForce RTX 3060 Mobile".to_owned()),
            ..card("0000:01:00.0", 0x10de, 0x2520)
        };
        assert_eq!(
            unsupported(std::slice::from_ref(&named)),
            "This computer has only an NVIDIA graphics card (GeForce RTX 3060 Mobile, 10de:2520). \
             atomos 1.0 does not support NVIDIA cards, so it cannot show a desktop or a kiosk here."
        );
        // Without udev's database: the identifiers alone, the same sentence.
        assert_eq!(
            unsupported(&[card("0000:01:00.0", 0x10de, 0x2520)]),
            "This computer has only an NVIDIA graphics card (10de:2520). atomos 1.0 does not \
             support NVIDIA cards, so it cannot show a desktop or a kiosk here."
        );
        assert_eq!(
            unsupported(&[named, card("0000:02:00.0", 0x10de, 0x1eb8)]),
            "This computer has only NVIDIA graphics cards (GeForce RTX 3060 Mobile, 10de:2520; \
             10de:1eb8). atomos 1.0 does not support NVIDIA cards, so it cannot show a desktop or \
             a kiosk here."
        );
    }
}
