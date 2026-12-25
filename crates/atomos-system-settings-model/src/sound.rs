// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound page: GNOME Settings' `panels/sound/cc-sound-panel.blp`, its
//! output and input, made of what PipeWire's `PulseAudio` server says of the
//! person's devices ([`atomos_pulseaudio`], decision 0241).
//!
//! Each direction is upstream's group: the device chosen, from the
//! server's sinks or sources -- a source that only listens to a sink, a
//! monitor, left out, as upstream leaves it out -- and its volume, a
//! button that mutes and a scale to 100 percent. Choosing a device makes
//! it the server's default, as upstream's `CcDeviceComboRow` does through
//! `gvc_mixer_control_change_output`. The volume is upstream's
//! `CcVolumeSlider` (`cc-volume-slider.c`): a muted device's scale stands
//! at nothing, the button's icon says the level, and pressing it unmutes,
//! raises a silent device to a quarter, or mutes ([`icon`], [`pressed`]).
//! Where a direction has no device, upstream's group says so. Upstream's configuration (a card's
//! profiles), balance, fade, subwoofer, test, level meters and the sounds'
//! own group are not ported in this slice (roadmap M22.75).

use atomos_gettext::Message;
use atomos_pulseaudio::{Defaults, Device, Direction, Request, percent, scaled};

use crate::text::Text;
use crate::view::{Entry, Group, Kind, Row, View};

/// The page's actions, a group of its own that the page carries.
pub mod actions {
    /// The group's name.
    pub const GROUP: &str = "sound";
    /// Chooses the default output, by its name.
    pub(crate) const OUTPUT: &str = "sound.output";
    /// Chooses the default input, by its name.
    pub const INPUT: &str = "sound.input";
    /// Sets an output's volume: `(name, percent)`.
    pub const OUTPUT_VOLUME: &str = "sound.output-volume";
    /// Sets an input's volume: `(name, percent)`.
    pub const INPUT_VOLUME: &str = "sound.input-volume";
    /// Mutes an output, or not: `(name, muted)`.
    pub const OUTPUT_MUTE: &str = "sound.output-mute";
    /// Mutes an input, or not: `(name, muted)`.
    pub const INPUT_MUTE: &str = "sound.input-mute";
}

/// The page's messages, upstream's.
pub mod messages {
    use atomos_gettext::Message;

    /// The output's group.
    pub(crate) const OUTPUT: Message = Message::new("Output");
    /// The output's device.
    pub(crate) const OUTPUT_DEVICE: Message = Message::new("_Output Device");
    /// The output's volume.
    pub const OUTPUT_VOLUME: Message = Message::new("O_utput Volume");
    /// No output's row.
    pub(crate) const OUTPUT_NONE_TITLE: Message = Message::new("Output Device");
    /// No output.
    pub(crate) const OUTPUT_NONE: Message = Message::new("No Output Devices");
    /// The input's group.
    pub(crate) const INPUT: Message = Message::new("Input");
    /// The input's device.
    pub(crate) const INPUT_DEVICE: Message = Message::new("_Input Device");
    /// The input's volume.
    pub(crate) const INPUT_VOLUME: Message = Message::new("I_nput Volume");
    /// No input's row.
    pub(crate) const INPUT_NONE_TITLE: Message = Message::new("Input Device");
    /// No input.
    pub(crate) const INPUT_NONE: Message = Message::new("No Input Devices");
    /// The button that mutes: its tooltip and name.
    pub(crate) const MUTE: Message = Message::new("Mute");
    /// The button where the scale stands at nothing.
    pub(crate) const UNMUTE: Message = Message::new("Unmute");
    /// The scale's name.
    pub const VOLUME: Message = Message::new("Volume");
}

/// What the server says of the person's devices.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Devices {
    /// The defaults.
    pub defaults: Defaults,
    /// The sinks.
    pub outputs: Vec<Device>,
    /// The sources, monitors among them.
    pub inputs: Vec<Device>,
}

/// The level a silent device's button raises it to, upstream's quarter of
/// the norm (`cc-volume-slider.c`, `mute_cb`).
pub const RAISED: u8 = 25;

/// What pressing a volume's button asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Press {
    /// The device muted, or not.
    Muted(bool),
    /// The device's volume set to this level, in percent.
    Raised(u8),
}

/// What pressing the button of a volume shown at `level` asks, `muted` or
/// not: a muted device is unmuted, a silent one raised to [`RAISED`], any
/// other muted -- upstream's `mute_cb`.
#[must_use]
pub const fn pressed(level: u8, muted: bool) -> Press {
    if muted {
        Press::Muted(false)
    } else if level == 0 {
        Press::Raised(RAISED)
    } else {
        Press::Muted(true)
    }
}

/// The icon of a volume's button in `direction`, shown at `level` --
/// nothing where it is muted -- upstream's `update_volume_icon`: muted at
/// nothing, low under 30 percent, medium under 70, high from there.
/// Upstream's medium is "over 30 and under 70", which leaves exactly 30
/// percent high; here 30 is medium.
#[must_use]
pub const fn icon(direction: Direction, level: u8) -> &'static str {
    let rank = match level {
        0 => 0,
        1..30 => 1,
        30..70 => 2,
        _ => 3,
    };
    match direction {
        Direction::Output => [
            "audio-volume-muted-symbolic",
            "audio-volume-low-symbolic",
            "audio-volume-medium-symbolic",
            "audio-volume-high-symbolic",
        ][rank],
        Direction::Input => [
            "microphone-sensitivity-muted-symbolic",
            "microphone-sensitivity-low-symbolic",
            "microphone-sensitivity-medium-symbolic",
            "microphone-sensitivity-high-symbolic",
        ][rank],
    }
}

/// The tooltip of a volume's button shown at `level`: "Unmute" at
/// nothing, "Mute" otherwise, upstream's `update_mute_button_tooltip`.
#[must_use]
pub const fn tooltip(level: u8) -> Message {
    if level == 0 {
        messages::UNMUTE
    } else {
        messages::MUTE
    }
}

/// The requests that set the volume of the device named `name` in
/// `direction` to `percent`, of what the server said of `devices`: a muted
/// device unmuted first, as upstream's `volume_changed_cb` does, then its
/// channels scaled in proportion ([`scaled`]); a device the server has not
/// named is asked as one channel, which the server refuses.
#[must_use]
pub fn volume(devices: &Devices, direction: Direction, name: &str, percent: u8) -> Vec<Request> {
    let listed = match direction {
        Direction::Output => &devices.outputs,
        Direction::Input => &devices.inputs,
    };
    let device = listed.iter().find(|device| device.name == name);
    let mut asked = Vec::new();
    if device.is_some_and(|device| device.muted) {
        asked.push(Request::Mute(direction, name.to_owned(), false));
    }
    let channels = device.map_or_else(|| vec![0], |device| device.volumes.clone());
    asked.push(Request::Volume(
        direction,
        name.to_owned(),
        scaled(&channels, percent),
    ));
    asked
}

/// A direction's words and actions.
struct Words {
    /// The group's key and title.
    key: &'static str,
    /// Its title.
    title: Message,
    /// The device's row.
    device: Message,
    /// The volume's row.
    volume: Message,
    /// The row where there is no device, and what it says.
    none: (Message, Message),
    /// The action that chooses the device.
    choose: &'static str,
    /// The action that sets the volume.
    level: &'static str,
    /// The action that mutes.
    mute: &'static str,
}

/// The words of `direction`.
const fn words(direction: Direction) -> Words {
    match direction {
        Direction::Output => Words {
            key: "output",
            title: messages::OUTPUT,
            device: messages::OUTPUT_DEVICE,
            volume: messages::OUTPUT_VOLUME,
            none: (messages::OUTPUT_NONE_TITLE, messages::OUTPUT_NONE),
            choose: actions::OUTPUT,
            level: actions::OUTPUT_VOLUME,
            mute: actions::OUTPUT_MUTE,
        },
        Direction::Input => Words {
            key: "input",
            title: messages::INPUT,
            device: messages::INPUT_DEVICE,
            volume: messages::INPUT_VOLUME,
            none: (messages::INPUT_NONE_TITLE, messages::INPUT_NONE),
            choose: actions::INPUT,
            level: actions::INPUT_VOLUME,
            mute: actions::INPUT_MUTE,
        },
    }
}

/// The group of `direction`: its `devices`, the one named `chosen` -- the
/// server's default, or the first where the default is none of them --
/// and its volume.
fn group(direction: Direction, devices: &[&Device], chosen: Option<&str>) -> Group {
    let words = words(direction);
    let shown = devices
        .iter()
        .find(|device| Some(device.name.as_str()) == chosen)
        .or_else(|| devices.first());
    let rows = match shown {
        None => vec![Row::new(
            "none",
            Text::of(words.none.0),
            Kind::Value(Some(Text::of(words.none.1))),
        )],
        Some(shown) => {
            let level = if shown.muted {
                0
            } else {
                percent(&shown.volumes)
            };
            vec![
                Row::new(
                    "device",
                    Text::of(words.device),
                    Kind::Choices {
                        action: words.choose,
                        entries: devices
                            .iter()
                            .map(|device| Entry {
                                name: device.name.clone(),
                                label: device.description.clone(),
                            })
                            .collect(),
                        active: shown.name.clone(),
                    },
                ),
                Row::new(
                    "volume",
                    Text::of(words.volume),
                    Kind::Volume {
                        action: words.level,
                        mute: words.mute,
                        target: shown.name.clone(),
                        level,
                        muted: shown.muted,
                    },
                )
                .with_icon(icon(direction, level)),
            ]
        }
    };
    Group {
        key: words.key,
        title: Some(Text::of(words.title)),
        description: None,
        rows,
    }
}

/// What the page shows of `devices`.
#[must_use]
pub fn view(devices: &Devices) -> View {
    let outputs: Vec<&Device> = devices.outputs.iter().collect();
    let inputs: Vec<&Device> = devices
        .inputs
        .iter()
        .filter(|device| !device.monitor)
        .collect();
    View {
        groups: vec![
            group(
                Direction::Output,
                &outputs,
                devices.defaults.output.as_deref(),
            ),
            group(Direction::Input, &inputs, devices.defaults.input.as_deref()),
        ],
        status: None,
    }
}

/// Every message the page can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![
        messages::OUTPUT,
        messages::OUTPUT_DEVICE,
        messages::OUTPUT_VOLUME,
        messages::OUTPUT_NONE_TITLE,
        messages::OUTPUT_NONE,
        messages::INPUT,
        messages::INPUT_DEVICE,
        messages::INPUT_VOLUME,
        messages::INPUT_NONE_TITLE,
        messages::INPUT_NONE,
        messages::MUTE,
        messages::UNMUTE,
        messages::VOLUME,
    ]
}

#[cfg(test)]
mod tests {
    use atomos_pulseaudio::{Defaults, Device, Direction, NORM, Request};

    use super::{
        Devices, Press, RAISED, actions, all, icon, messages, pressed, tooltip, view, volume,
    };
    use crate::text::Text;
    use crate::view::{Entry, Kind};

    fn device(name: &str, level: u32, muted: bool, monitor: bool) -> Device {
        Device {
            name: name.to_owned(),
            description: format!("{name} described"),
            volumes: vec![level, level / 2],
            muted,
            monitor,
            port: None,
            form_factor: None,
        }
    }

    #[test]
    fn the_default_devices_are_chosen_with_their_volumes() {
        let shown = view(&Devices {
            defaults: Defaults {
                output: Some(String::from("headphones")),
                input: Some(String::from("microphone")),
            },
            outputs: vec![
                device("speakers", NORM, false, false),
                device("headphones", NORM / 4, true, false),
            ],
            inputs: vec![
                device("speakers.monitor", NORM, false, true),
                device("microphone", NORM / 2, false, false),
            ],
        });
        assert_eq!(
            shown.row("output", "device").map(|row| row.kind.clone()),
            Some(Kind::Choices {
                action: actions::OUTPUT,
                entries: vec![
                    Entry {
                        name: String::from("speakers"),
                        label: "speakers described".to_owned(),
                    },
                    Entry {
                        name: String::from("headphones"),
                        label: "headphones described".to_owned(),
                    },
                ],
                active: String::from("headphones"),
            })
        );
        assert_eq!(
            shown.row("output", "volume").map(|row| row.kind.clone()),
            Some(Kind::Volume {
                action: actions::OUTPUT_VOLUME,
                mute: actions::OUTPUT_MUTE,
                target: String::from("headphones"),
                level: 0,
                muted: true,
            })
        );
        assert_eq!(
            shown.row("output", "volume").and_then(|row| row.icon),
            Some("audio-volume-muted-symbolic")
        );
        // The monitor is no input.
        let Some(Kind::Choices { entries, .. }) =
            shown.row("input", "device").map(|row| row.kind.clone())
        else {
            panic!("no input device");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(
            shown.row("input", "volume").map(|row| row.kind.clone()),
            Some(Kind::Volume {
                action: actions::INPUT_VOLUME,
                mute: actions::INPUT_MUTE,
                target: String::from("microphone"),
                level: 50,
                muted: false,
            })
        );
        assert_eq!(
            shown.row("input", "volume").and_then(|row| row.icon),
            Some("microphone-sensitivity-medium-symbolic")
        );
        assert_eq!(shown.groups[0].title, Some(Text::of(messages::OUTPUT)));
        assert_eq!(shown.groups[1].title, Some(Text::of(messages::INPUT)));
    }

    #[test]
    fn without_a_default_the_first_device_is_shown() {
        let shown = view(&Devices {
            defaults: Defaults {
                output: Some(String::from("gone")),
                input: None,
            },
            outputs: vec![device("speakers", NORM, false, false)],
            inputs: vec![device("microphone", NORM, false, false)],
        });
        assert!(matches!(
            shown.row("output", "device").map(|row| row.kind.clone()),
            Some(Kind::Choices { active, .. }) if active == "speakers"
        ));
        assert!(matches!(
            shown.row("input", "volume").map(|row| row.kind.clone()),
            Some(Kind::Volume { target, .. }) if target == "microphone"
        ));
    }

    #[test]
    fn a_direction_without_a_device_says_so() {
        let shown = view(&Devices {
            defaults: Defaults::default(),
            outputs: Vec::new(),
            inputs: vec![device("speakers.monitor", NORM, false, true)],
        });
        let output = shown
            .row("output", "none")
            .unwrap_or_else(|| panic!("no row"));
        assert_eq!(output.title, Text::of(messages::OUTPUT_NONE_TITLE));
        assert_eq!(
            output.kind,
            Kind::Value(Some(Text::of(messages::OUTPUT_NONE)))
        );
        assert_eq!(
            shown.row("input", "none").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::of(messages::INPUT_NONE))))
        );
        assert_eq!(all().len(), 13);
    }

    #[test]
    fn the_button_says_the_level_and_unmutes_raises_or_mutes() {
        for (level, output, input) in [
            (
                0,
                "audio-volume-muted-symbolic",
                "microphone-sensitivity-muted-symbolic",
            ),
            (
                1,
                "audio-volume-low-symbolic",
                "microphone-sensitivity-low-symbolic",
            ),
            (
                29,
                "audio-volume-low-symbolic",
                "microphone-sensitivity-low-symbolic",
            ),
            (
                30,
                "audio-volume-medium-symbolic",
                "microphone-sensitivity-medium-symbolic",
            ),
            (
                69,
                "audio-volume-medium-symbolic",
                "microphone-sensitivity-medium-symbolic",
            ),
            (
                70,
                "audio-volume-high-symbolic",
                "microphone-sensitivity-high-symbolic",
            ),
            (
                100,
                "audio-volume-high-symbolic",
                "microphone-sensitivity-high-symbolic",
            ),
        ] {
            assert_eq!(icon(Direction::Output, level), output, "{level}");
            assert_eq!(icon(Direction::Input, level), input, "{level}");
        }
        assert_eq!(tooltip(0), messages::UNMUTE);
        assert_eq!(tooltip(40), messages::MUTE);
        assert_eq!(pressed(0, true), Press::Muted(false));
        assert_eq!(pressed(0, false), Press::Raised(RAISED));
        assert_eq!(pressed(40, false), Press::Muted(true));
    }

    #[test]
    fn a_volume_unmutes_first_and_keeps_the_balance() {
        let devices = Devices {
            defaults: Defaults::default(),
            outputs: vec![device("speakers", NORM, true, false)],
            inputs: vec![device("microphone", NORM, false, false)],
        };
        assert_eq!(
            volume(&devices, Direction::Output, "speakers", 50),
            vec![
                Request::Mute(Direction::Output, String::from("speakers"), false),
                Request::Volume(
                    Direction::Output,
                    String::from("speakers"),
                    vec![NORM / 2, NORM / 4]
                ),
            ]
        );
        assert_eq!(
            volume(&devices, Direction::Input, "microphone", 100),
            vec![Request::Volume(
                Direction::Input,
                String::from("microphone"),
                vec![NORM, NORM / 2]
            )]
        );
        assert_eq!(
            volume(&devices, Direction::Input, "gone", 100),
            vec![Request::Volume(
                Direction::Input,
                String::from("gone"),
                vec![NORM]
            )]
        );
    }
}
