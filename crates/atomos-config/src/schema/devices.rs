// SPDX-License-Identifier: Apache-2.0

//! The one device vocabulary (Q-193): the words a service of the project's
//! own and the kiosk are granted devices by, each with the device files it
//! opens. One table ([`VOCABULARY`]) says, for each word, what the person
//! reads -- the files -- and what the machine enforces -- the kernel's
//! device classes or files the unit's device policy admits
//! (`DeviceAllow=`), and the groups the files belong to, which the unit's
//! process joins (`SupplementaryGroups=`). The kiosk and every service read
//! the same row for the same word: one grant, said once. What the policy
//! admits is the program manifest's device (decision 0323): the named one
//! wherever one names the word's files -- the render node, `/dev/kvm`,
//! `/dev/net/tun`, the same device atomos's own units are granted -- and
//! the word's own lines for what no named device holds, none of them naming
//! a named device's file.
//!
//! ```yaml
//! services:
//!   - name: sensors
//!     command: [/usr/libexec/sensors/sensors]
//!     devices: [gpio, serial]
//! ```
//!
//! Two locks hold a grant, and both are needed: the control group's device
//! policy, closed for every unit of atomos's (`DevicePolicy=closed`), which
//! admits the word's classes or files and nothing else; and the files'
//! owner and mode, which admit the word's groups. A class is admitted where
//! all of it is the word's; a file where the class holds more. Where the
//! kernel puts two words' files in one class -- ALSA's playback and capture
//! are both `alsa` -- the group alone tells them apart: atomos gives the
//! devices that may capture -- a PCM's capture devices, the compressed and
//! the hardware-dependent devices -- a group of their own
//! ([`MICROPHONE_GROUP`], `0660`), wherever the sound cards are granted at
//! all ([`rules`]), so that `audio` plays and does not listen.
//!
//! What was there at boot counts (Q-231): systemd turns a class into its
//! device number as the unit starts, from the classes the kernel has
//! registered by then, and checks a file's number then too. A device of a
//! class the kernel knew appears for a service already granted its word; a
//! class whose driver the kernel loads later -- a USB serial adapter plugged
//! in for the first time -- is admitted from the service's next start.
//! Changed hardware means a reboot.
//!
//! The list is closed, as every grant of §12 is: a device nobody named is a
//! device nobody reviewed. `gpio` is the one word beyond Q-193's list, for
//! a device on a board's GPIO pins: the kernel's GPIO character devices,
//! whose uAPI v2 a program asks for lines by, never the retired sysfs
//! interface.
//!
//! The TPM is no word's (Q-193 as amended by the owner's answer of
//! 2026-12-29, D-20261229-2152-8): only atomos's own units talk to the chip
//! -- the kernel's resource manager filters no command, so whatever opens it
//! may set the endorsement's authorization or lock the lockout's out -- and
//! a service's keys and secrets are atomos's to give. `tpm` is refused at
//! its line, saying so ([`TPM_REMOVED`]).

use atomos_program_manifest::Device as Admitted;
use serde::de::{Deserialize, Deserializer, Error};

use super::registry::{Shape, Shaped, Value, Word};

/// The group atomos gives the GPIO controllers' character devices: the
/// kernel's own rule leaves them root's alone (`0600`), and no distribution
/// names a group for them.
pub const GPIO_GROUP: &str = "atomos-gpio";

/// The group atomos gives the sound cards' devices that may capture -- a
/// PCM's capture devices (`pcmC<card>D<device>c`), the compressed devices
/// (`comprC<card>D<device>`) and the hardware-dependent ones
/// (`hwC<card>D<device>`) -- apart from the playback devices' `audio`.
pub const MICROPHONE_GROUP: &str = "atomos-microphone";

/// Where udev is told which devices atomos gives a group of its own: after
/// the distribution's own rules (`50-`, `60-`), whose group it replaces, and
/// before `73-seat-late`, which gives a person at the seat the devices of
/// their session beside the group.
pub const RULES: &str = "/etc/udev/rules.d/70-atomos-devices.rules";

/// What `tpm`, the word that gave a service the TPM's resource manager
/// until the owner's answer of 2026-12-29 (D-20261229-2152-8), is refused
/// with: only atomos's own units talk to the TPM, and the way a service's
/// keys are to come through atomos -- the device signer -- named.
pub const TPM_REMOVED: &str = "tpm is no device any more: only atomos's own units talk to the \
     TPM, and a service's keys are atomos's to give (Q-193 as amended by the owner's answer of \
     2026-12-29, D-20261229-2152-8). The TPM's keys are the device signer's, \
     `atomos-device-signer` (roadmap M4.69), which keeps no key of a service's yet; take `tpm` \
     out";

/// A word of the vocabulary: what a service or the kiosk is granted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Device {
    /// A graphics card's render node: computing and drawing off the screen,
    /// never the screen itself.
    Gpu,
    /// The sound cards, to play sound and set their controls.
    Audio,
    /// The sound cards' capture devices: a microphone, a line in.
    Microphone,
    /// The cameras and video capture devices.
    Camera,
    /// The serial lines: the machine's own, and those of USB adapters.
    Serial,
    /// Hardware virtualisation: what a virtual machine runs on.
    Kvm,
    /// The tunnel device a VPN sends its packets through.
    Tun,
    /// The GPIO controllers: the pins of a board.
    Gpio,
}

/// Every word as the configuration writes it, in the order of
/// [`Device::ALL`]: what a word nobody knows is told to write instead.
const WORDS: [&str; 8] = {
    let [gpu, audio, microphone, camera, serial, kvm, tun, gpio] = VOCABULARY;
    [
        gpu.word,
        audio.word,
        microphone.word,
        camera.word,
        serial.word,
        kvm.word,
        tun.word,
        gpio.word,
    ]
};

/// A word of the vocabulary; `tpm` refused with why ([`TPM_REMOVED`]), never
/// read as another word: nothing is translated before 1.0 (decision 0082).
impl<'de> Deserialize<'de> for Device {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        if word == "tpm" {
            return Err(Error::custom(TPM_REMOVED));
        }
        Self::ALL
            .into_iter()
            .find(|device| device.word() == word)
            .ok_or_else(|| Error::unknown_variant(&word, &WORDS))
    }
}

/// As the configuration writes it: the word ([`Device::word`]).
impl serde::Serialize for Device {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl Shaped for Device {
    const SHAPE: Shape = {
        let (Some(
            Self::Gpu
            | Self::Audio
            | Self::Microphone
            | Self::Camera
            | Self::Serial
            | Self::Kvm
            | Self::Tun
            | Self::Gpio,
        )
        | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "gpu",
                help: "A graphics card's render node: computing and drawing off the screen, never \
                    the screen itself.",
            },
            Word {
                word: "audio",
                help: "The sound cards, to play sound and set their controls.",
            },
            Word {
                word: "microphone",
                help: "The sound cards' capture devices: a microphone, a line in.",
            },
            Word {
                word: "camera",
                help: "The cameras and video capture devices.",
            },
            Word {
                word: "serial",
                help: "The serial lines: the machine's own, and those of USB adapters.",
            },
            Word {
                word: "kvm",
                help: "Hardware virtualisation: what a virtual machine runs on.",
            },
            Word {
                word: "tun",
                help: "The tunnel device a VPN sends its packets through.",
            },
            Word {
                word: "gpio",
                help: "The GPIO controllers: the pins of a board.",
            },
        ]))
    };
}

/// What a word grants: the files a person reads, the kernel's classes and
/// files the device policy admits, and the groups of those files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// The word, as the configuration writes it.
    pub word: &'static str,
    /// The device files it opens, as a person finds them under `/dev`.
    pub opens: &'static [&'static str],
    /// The kernel's character device classes its files are of, as
    /// `/proc/devices` names them.
    pub classes: &'static [&'static str],
    /// What the unit's device policy admits, as the program manifest names
    /// a device (decision 0323): the named device where one names the
    /// word's files -- `gpu`'s render node, `kvm` and `tun` -- so that each
    /// device is defined once, whoever is granted it; and where none does,
    /// the word's own lines of `DeviceAllow=` ([`Admitted::Word`]): a
    /// class, `char-<class>`, where
    /// all of the class is the word's; a file where the class holds more --
    /// `ttyS`'s number the virtual consoles beside the serial lines. No
    /// word's own line names a file or class a named device holds.
    pub admits: Admitted,
    /// The groups its files belong to, which the unit joins: none where
    /// the files are everybody's to open (`0666`), and the policy alone
    /// holds them.
    pub groups: &'static [&'static str],
}

impl Device {
    /// Every word, in the order the vocabulary lists them.
    pub const ALL: [Self; 8] = [
        Self::Gpu,
        Self::Audio,
        Self::Microphone,
        Self::Camera,
        Self::Serial,
        Self::Kvm,
        Self::Tun,
        Self::Gpio,
    ];

    /// Its row of the vocabulary: what a unit granted it is given, which
    /// a module that grants it reads in a constant too.
    #[must_use]
    pub const fn grant(self) -> &'static Grant {
        match self {
            Self::Gpu => &GPU,
            Self::Audio => &AUDIO,
            Self::Microphone => &MICROPHONE,
            Self::Camera => &CAMERA,
            Self::Serial => &SERIAL,
            Self::Kvm => &KVM,
            Self::Tun => &TUN,
            Self::Gpio => &GPIO,
        }
    }

    /// The word, as the configuration writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        self.grant().word
    }
}

impl std::fmt::Display for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// As the configuration writes it, quoted as a word found is quoted in a
/// refusal: `"gpio"`.
impl std::fmt::Debug for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:?}", self.word())
    }
}

/// `gpu`: the first card's render node, the `render` group's to open
/// (`0660`) by udev's own rule -- never the primary node `card0`, whose
/// holder sets the screen's modes, nor another card's (what was there at
/// boot counts).
const GPU: Grant = Grant {
    word: "gpu",
    opens: &["/dev/dri/renderD128"],
    classes: &["drm"],
    admits: Admitted::GraphicsCompute,
    groups: &["render"],
};

/// `audio`: ALSA's devices but those that may capture -- each card's
/// control device and its playback devices, the sequencer and the timer
/// -- in the `audio` group by udev's own rule. The devices that may
/// capture are given another ([`MICROPHONE_GROUP`]): a PCM's capture
/// devices, and the compressed-offload and hardware-dependent devices,
/// whose names do not say which way they go -- a compressed stream may be
/// captured, and a hardware-dependent device speaks to the card's own
/// processor, which may record. So `audio` plays through the PCM's
/// playback devices alone.
const AUDIO: Grant = Grant {
    word: "audio",
    opens: &[
        "/dev/snd/controlC<card>",
        "/dev/snd/pcmC<card>D<device>p",
        "/dev/snd/seq",
        "/dev/snd/timer",
    ],
    classes: &["alsa"],
    admits: Admitted::Word(&["char-alsa rw"]),
    groups: &["audio"],
};

/// `microphone`: ALSA's devices that may capture, which atomos puts in a
/// group of their own -- and, as a capture opens a card's control device
/// first to find its device, the `audio` group's devices as well: what
/// listens may play.
const MICROPHONE: Grant = Grant {
    word: "microphone",
    opens: &[
        "/dev/snd/pcmC<card>D<device>c",
        "/dev/snd/comprC<card>D<device>",
        "/dev/snd/hwC<card>D<device>",
        "/dev/snd/controlC<card>",
        "/dev/snd/pcmC<card>D<device>p",
        "/dev/snd/seq",
        "/dev/snd/timer",
    ],
    classes: &["alsa"],
    admits: Admitted::Word(&["char-alsa rw"]),
    groups: &["audio", MICROPHONE_GROUP],
};

/// `camera`: the devices of the kernel's video capture interface (`V4L2`)
/// and media controllers, the `video` group's by udev's own rule.
const CAMERA: Grant = Grant {
    word: "camera",
    opens: &["/dev/video<n>", "/dev/media<n>"],
    classes: &["video4linux", "media"],
    admits: Admitted::Word(&["char-video4linux rw", "char-media rw"]),
    groups: &["video"],
};

/// `serial`: the machine's serial lines the kernel always makes but the
/// first, and those of USB adapters, the `dialout` group's by udev's own
/// rule. The machine's by their files: their number is the virtual
/// consoles' too. Not the first, `ttyS0`: the machine's console line, on
/// which atomos asks for the vault's passphrase (the keyring's serial
/// agent), and which a service granted it would read along.
const SERIAL: Grant = Grant {
    word: "serial",
    opens: &[
        "/dev/ttyS1",
        "/dev/ttyS2",
        "/dev/ttyS3",
        "/dev/ttyUSB<n>",
        "/dev/ttyACM<n>",
    ],
    classes: &["ttyS", "ttyUSB", "ttyACM"],
    admits: Admitted::Word(&[
        "/dev/ttyS1 rw",
        "/dev/ttyS2 rw",
        "/dev/ttyS3 rw",
        "char-ttyUSB rw",
        "char-ttyACM rw",
    ]),
    groups: &["dialout"],
};

/// `kvm`: `/dev/kvm`, a file of the `misc` class, the `kvm` group's.
const KVM: Grant = Grant {
    word: "kvm",
    opens: &["/dev/kvm"],
    classes: &["misc"],
    admits: Admitted::Virtualisation,
    groups: &["kvm"],
};

/// `tun`: `/dev/net/tun`, a file of the `misc` class, everybody's to open
/// (`0666`): making a tunnel takes the power to administer the network,
/// which the unit that is granted the word holds or not.
const TUN: Grant = Grant {
    word: "tun",
    opens: &["/dev/net/tun"],
    classes: &["misc"],
    admits: Admitted::Tunnel,
    groups: &[],
};

/// `gpio`: the GPIO controllers' character devices, whose lines a program
/// asks for by the kernel's uAPI v2, in the group atomos gives them.
const GPIO: Grant = Grant {
    word: "gpio",
    opens: &["/dev/gpiochip<n>"],
    classes: &["gpiochip"],
    admits: Admitted::Word(&["char-gpiochip rw"]),
    groups: &[GPIO_GROUP],
};

/// Every row, in the order of [`Device::ALL`].
pub const VOCABULARY: [&Grant; 8] = [
    &GPU,
    &AUDIO,
    &MICROPHONE,
    &CAMERA,
    &SERIAL,
    &KVM,
    &TUN,
    &GPIO,
];

/// The groups atomos itself gives devices, each with udev's rule that
/// gives it its files: none of them is a distribution's.
pub const OWN_GROUPS: [(&str, &str); 2] = [
    (
        GPIO_GROUP,
        "SUBSYSTEM==\"gpio\", KERNEL==\"gpiochip[0-9]*\", GROUP=\"atomos-gpio\", MODE=\"0660\"",
    ),
    (
        MICROPHONE_GROUP,
        "SUBSYSTEM==\"sound\", \
         KERNEL==\"pcmC[0-9]*D[0-9]*c|comprC[0-9]*D[0-9]*|hwC[0-9]*D[0-9]*\", \
         GROUP=\"atomos-microphone\", MODE=\"0660\"",
    ),
];

/// The groups of [`OWN_GROUPS`] the words `granted` need: a word's own --
/// and the capture devices' wherever the sound cards are granted at all,
/// so that `audio` plays and does not listen -- each once, in the list's
/// order. None where no word needs one.
#[must_use]
pub fn own_groups(granted: impl IntoIterator<Item = Device>) -> Vec<(&'static str, &'static str)> {
    let granted: Vec<Device> = granted.into_iter().collect();
    OWN_GROUPS
        .into_iter()
        .filter(|(group, _)| {
            granted.iter().any(|word| {
                word.grant().groups.contains(group)
                    || (*group == MICROPHONE_GROUP && *word == Device::Audio)
            })
        })
        .collect()
}

/// The file of udev's rules that gives the groups of [`own_groups`] their
/// files, as [`RULES`] holds it: a header, and a rule a group. None where
/// the words need none.
#[must_use]
pub fn rules(granted: impl IntoIterator<Item = Device>) -> Option<String> {
    let groups = own_groups(granted);
    if groups.is_empty() {
        return None;
    }
    let lines: Vec<&str> = groups.iter().map(|(_, rule)| *rule).collect();
    Some(format!(
        "# Written by atomos: the devices atomos gives a group of its own. The units\n\
         # granted their word in the one device vocabulary (Q-193) join it, and\n\
         # nobody else but root opens them -- a person at the seat aside, whom\n\
         # logind gives the devices of their session.\n\
         # Changes here are replaced on the next build; change the configuration instead.\n{}\n",
        lines.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize as _;
    use serde::de::value::{Error as Refused, StrDeserializer};

    use super::{
        Admitted, Device, GPIO_GROUP, MICROPHONE_GROUP, OWN_GROUPS, TPM_REMOVED, VOCABULARY, WORDS,
        own_groups, rules,
    };

    /// The kernel's character device classes the vocabulary names, as
    /// `/proc/devices` lists them, each by the name its registration gives
    /// it: `drm` (`drivers/gpu/drm/drm_drv.c`, `register_chrdev`), `alsa`
    /// (`sound/core/sound.c`), `video4linux`
    /// (`drivers/media/v4l2-core/v4l2-dev.c`), `media`
    /// (`drivers/media/mc/mc-devnode.c`), `ttyS` (`drivers/tty/serial/8250`,
    /// its `uart_driver`'s `dev_name`), `ttyUSB`
    /// (`drivers/usb/serial/usb-serial.c`), `ttyACM`
    /// (`drivers/usb/class/cdc-acm.c`), `misc` (`drivers/char/misc.c`) and
    /// `gpiochip` (`drivers/gpio/gpiolib.c`).
    const KERNEL_CLASSES: &[&str] = &[
        "drm",
        "alsa",
        "video4linux",
        "media",
        "ttyS",
        "ttyUSB",
        "ttyACM",
        "misc",
        "gpiochip",
    ];

    /// The files the vocabulary admits by their path, each with its class:
    /// fixed numbers of Documentation/admin-guide/devices.txt -- the render
    /// node `226:128`, `kvm` `10:232`, `tun` `10:200`, the serial lines
    /// `4:64` to `4:67`.
    const KERNEL_FILES: &[(&str, &str)] = &[
        ("/dev/dri/renderD128", "drm"),
        ("/dev/kvm", "misc"),
        ("/dev/net/tun", "misc"),
        ("/dev/ttyS0", "ttyS"),
        ("/dev/ttyS1", "ttyS"),
        ("/dev/ttyS2", "ttyS"),
        ("/dev/ttyS3", "ttyS"),
    ];

    /// The files the program manifest's named devices admit by their path
    /// and no word does, each with its class: `/dev/zfs`, a file of `misc`
    /// (ZFS's `zfsdev_attach`, `misc_register`), the first framebuffer,
    /// `29:0` of Documentation/admin-guide/devices.txt, by its node and by
    /// its number as `DeviceAllow=` names it, and the resource manager of
    /// the first TPM, of `tpm` (`drivers/char/tpm/tpm-interface.c`, one
    /// region for the chips and their resource managers), atomos's own
    /// units' alone.
    const NAMED_FILES: &[(&str, &str)] = &[
        ("/dev/zfs", "misc"),
        ("/dev/fb0", "fb"),
        ("/dev/char/29:0", "fb"),
        ("/dev/tpmrm0", "tpm"),
    ];

    /// The machine's console line, on which the keyring's serial agent asks
    /// for the vault's passphrase.
    const CONSOLE_LINE: &str = "/dev/ttyS0";

    /// What a line of `DeviceAllow=` admits: a class whole, by its kind's
    /// prefix, or a file, by its path.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Admits<'a> {
        /// A class of the kernel's, `char-<class>` or `block-<class>`.
        Class(&'a str),
        /// A file under `/dev`.
        File(&'a str),
    }

    /// What `line`, a line of `DeviceAllow=`, admits.
    fn admits(line: &str) -> Admits<'_> {
        let what = line.split_once(' ').map_or(line, |(what, _)| what);
        ["char-", "block-"]
            .iter()
            .find_map(|kind| what.strip_prefix(kind))
            .map_or(Admits::File(what), Admits::Class)
    }

    /// The kernel's class of `file`, a file the vocabulary or a named
    /// device admits by its path.
    fn class_of(file: &str) -> Option<&'static str> {
        KERNEL_FILES
            .iter()
            .chain(NAMED_FILES)
            .find(|(known, _)| *known == file)
            .map(|(_, class)| *class)
    }

    /// Ruling 4 of the services' fold, decision 0323: one definition of
    /// each device. A word whose files a named device of the program
    /// manifest opens resolves to that device -- the render node, `kvm` and
    /// `tun` are those three words' and the named devices no other word
    /// resolves to, the TPM's resource manager none's (Q-193 as amended by
    /// D-20261229-2152-8); a word's own lines ([`Admitted::Word`]) name no
    /// file a named device names, no file of a class a named device admits
    /// whole, no class that holds a named device's file, and no slot's link.
    /// Technique: property over the whole vocabulary against every named
    /// device ([`Admitted::NAMED`]). Oracle: the named devices' own lines,
    /// and the kernel's classes of their files.
    #[test]
    fn no_word_spells_a_device_a_named_one_holds() {
        let named: Vec<String> = Admitted::NAMED
            .iter()
            .flat_map(|device| device.directives())
            .collect();
        let (mut files, mut whole, mut holding) = (Vec::new(), Vec::new(), Vec::new());
        for line in &named {
            match admits(line) {
                Admits::Class(class) => whole.push(class),
                Admits::File(file) => {
                    files.push(file);
                    holding.push(class_of(file).unwrap_or_else(|| panic!("{file}'s class")));
                }
            }
        }
        let resolved: Vec<(&str, Admitted)> = Device::ALL
            .into_iter()
            .filter(|word| !matches!(word.grant().admits, Admitted::Word(_)))
            .map(|word| (word.word(), word.grant().admits))
            .collect();
        assert_eq!(
            resolved,
            [
                ("gpu", Admitted::GraphicsCompute),
                ("kvm", Admitted::Virtualisation),
                ("tun", Admitted::Tunnel),
            ]
        );
        for word in Device::ALL {
            let Admitted::Word(lines) = word.grant().admits else {
                assert!(
                    Admitted::NAMED.contains(&word.grant().admits),
                    "{word}: a named device, or its own lines"
                );
                continue;
            };
            for line in lines {
                match admits(line) {
                    Admits::File(file) => {
                        assert!(!files.contains(&file), "{word}: {file} is a named device's");
                        let class = class_of(file).unwrap_or_else(|| panic!("{file}'s class"));
                        assert!(!whole.contains(&class), "{word}: {file} is of {class}");
                        assert!(
                            !file.starts_with(atomos_program_manifest::facts::SLOT_LINKS),
                            "{word}: {file} is a slot's"
                        );
                    }
                    Admits::Class(class) => {
                        assert!(
                            !whole.contains(&class),
                            "{word}: {class} is a named device's"
                        );
                        assert!(
                            !holding.contains(&class),
                            "{word}: {class} holds a named device's file"
                        );
                    }
                }
            }
        }
    }

    /// Q-193's words as the owner's answer of 2026-12-29 left them
    /// (D-20261229-2152-8: the TPM is atomos's own units' alone), and
    /// `gpio`: technique property over the whole table, oracle the kernel's
    /// own class names and fixed numbers.
    #[test]
    fn every_word_maps_to_device_classes_the_kernel_defines() {
        let words: Vec<&str> = Device::ALL.iter().map(|word| word.word()).collect();
        assert_eq!(
            words,
            [
                "gpu",
                "audio",
                "microphone",
                "camera",
                "serial",
                "kvm",
                "tun",
                "gpio"
            ]
        );
        assert_eq!(words, WORDS);
        for (word, row) in Device::ALL.iter().zip(VOCABULARY) {
            assert_eq!(word.grant(), row, "{word}");
            assert!(!row.opens.is_empty(), "{word} documents its files");
            assert!(!row.classes.is_empty(), "{word}");
            for class in row.classes {
                assert!(KERNEL_CLASSES.contains(class), "{word}: {class}");
            }
            for allowed in row.admits.directives() {
                let (what, access) = allowed.split_once(' ').expect("a path and its access");
                assert_eq!(access, "rw", "{word}");
                // A class the row names, or a file of a fixed number whose
                // class the row names, which the row says it opens.
                let class = what.strip_prefix("char-").or_else(|| {
                    assert!(row.opens.contains(&what), "{word}: {what}");
                    KERNEL_FILES
                        .iter()
                        .find(|(file, _)| *file == what)
                        .map(|(_, class)| *class)
                });
                assert!(
                    class.is_some_and(|class| row.classes.contains(&class)),
                    "{word}: {what}"
                );
                // The console line, where the vault's passphrase is typed,
                // is no word's: neither by its file nor by its class.
                assert!(what != CONSOLE_LINE && what != "char-ttyS", "{word}");
            }
        }
        assert_eq!(format!("{:?}", Device::Gpio), "\"gpio\"");
        assert_eq!(Device::Gpio.to_string(), "gpio");
    }

    /// Technique partition: each group atomos makes is one a word names,
    /// and its rule gives that group, read-write to it alone.
    #[test]
    fn every_group_atomos_gives_a_device_is_a_word_s_and_its_rule_gives_it() {
        for (group, rule) in OWN_GROUPS {
            assert!(group.starts_with("atomos-"), "{group}");
            assert!(rule.contains(&format!("GROUP=\"{group}\"")), "{rule}");
            assert!(rule.ends_with("MODE=\"0660\""), "{rule}");
            assert!(
                VOCABULARY.iter().any(|row| row.groups.contains(&group)),
                "{group}"
            );
        }
        assert_eq!(Device::Gpio.grant().groups, [GPIO_GROUP]);
        assert_eq!(
            Device::Microphone.grant().groups,
            ["audio", MICROPHONE_GROUP]
        );
        assert_eq!(Device::Audio.grant().groups, ["audio"]);
    }

    /// Technique partition over what a machine is granted: nothing of
    /// atomos's groups, `gpio` alone, `audio` alone -- which needs the
    /// capture devices' group, so that it does not listen -- and both;
    /// oracle: the rules each group's word needs.
    #[test]
    fn the_rules_give_each_granted_word_s_group_and_the_capture_devices_beside_audio() {
        let names = |granted: &[Device]| -> Vec<&str> {
            own_groups(granted.iter().copied())
                .into_iter()
                .map(|(group, _)| group)
                .collect()
        };
        assert_eq!(
            names(&[Device::Serial, Device::Camera, Device::Kvm]),
            Vec::<&str>::new()
        );
        assert_eq!(rules([Device::Serial]), None);
        assert_eq!(names(&[Device::Gpio]), [GPIO_GROUP]);
        assert_eq!(names(&[Device::Audio]), [MICROPHONE_GROUP]);
        assert_eq!(
            names(&[Device::Microphone, Device::Gpio, Device::Audio]),
            [GPIO_GROUP, MICROPHONE_GROUP]
        );
        let file = rules([Device::Gpio, Device::Audio]).expect("rules");
        assert!(
            file.starts_with("# Written by atomos: the devices atomos gives a group of its own")
        );
        assert!(file.ends_with(&format!("{}\n{}\n", OWN_GROUPS[0].1, OWN_GROUPS[1].1)));
    }

    /// Q-193 as amended by the owner's answer of 2026-12-29
    /// (D-20261229-2152-8): each word read as itself; `tpm` refused with
    /// why, naming the device signer; any other word told the words there
    /// are. Technique: equivalence classes -- every word that stays, `tpm`,
    /// a word nobody knows. Oracle: the vocabulary's table and the refusal
    /// the decision gives.
    #[test]
    fn each_word_is_read_as_itself_and_tpm_is_refused_naming_the_signer() {
        let read = |word: &str| Device::deserialize(StrDeserializer::<Refused>::new(word));
        for word in Device::ALL {
            assert!(read(word.word()).is_ok_and(|read| read == word), "{word}");
        }
        let refused = read("tpm").err().map(|refused| refused.to_string());
        assert_eq!(refused.as_deref(), Some(TPM_REMOVED));
        for named in ["D-20261229-2152-8", "atomos-device-signer", "M4.69"] {
            assert!(TPM_REMOVED.contains(named), "{named}");
        }
        let unknown = read("usb").err().map(|refused| refused.to_string());
        assert_eq!(
            unknown.as_deref(),
            Some(
                "unknown variant `usb`, expected one of `gpu`, `audio`, `microphone`, `camera`, \
                 `serial`, `kvm`, `tun`, `gpio`"
            )
        );
    }
}
