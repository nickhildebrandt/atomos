// SPDX-License-Identifier: Apache-2.0

//! A hosted card's profile and routes: the person's choice of each kept as
//! the card says it was made, and given back once when the card comes
//! again -- what WirePlumber's `device/state-profile.lua` and
//! `device/state-routes.lua` do.
//!
//! ACP, the card's device, marks a profile or a route that a client chose
//! for the person with `save` (`SPA_PARAM_PROFILE_save`,
//! `SPA_PARAM_ROUTE_save`): the Settings set them so. Only those are kept;
//! what the policy sets itself to give a choice back is set without
//! `save`, so that it is never taken for a new choice. A profile or route
//! is given back once a card's profile became what it is: the person may
//! change it at once, and the policy does not set it back.

use std::collections::BTreeSet;

use atomos_pipewire::param::{Availability, Profile, Props, Route};
use atomos_pipewire::protocol::Direction;

use crate::choices::{Choices, Volumes};

/// The volume of each channel of an output route no choice is kept for,
/// on the linear scale a route's `channelVolumes` say: 40 per cent on the
/// cubic scale a person's slider shows (0.4³), as WirePlumber 0.5's
/// `device.routes.default-sink-volume` gives it -- a normal volume, never
/// the low or the loud one a card's mixer happens to hold. A value of
/// atomos's own, which the laptop round confirms (REQ-MEDIAPOLICY-17).
pub const FIRST_OUTPUT_VOLUME: f32 = 0.064;

/// The volume of each channel of an input route no choice is kept for:
/// whole, as WirePlumber 0.5's `device.routes.default-source-volume`
/// gives it (REQ-MEDIAPOLICY-17).
pub const FIRST_INPUT_VOLUME: f32 = 1.0;

/// What the policy asks a card's device to be set to.
#[derive(Debug, Clone, PartialEq)]
pub enum Set {
    /// The profile of this index.
    Profile(i32),
    /// The route of `index` made active on the profile's device `device`
    /// with the volumes `props`.
    Route {
        /// The route's index.
        index: i32,
        /// The profile's device it is made active on.
        device: i32,
        /// Its volumes.
        props: Props,
    },
}

/// What a card's parameter heard came to: what to set, and whether the
/// person's choices changed and are to be written.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Heard {
    /// What the card's device is to be set to.
    pub set: Option<Set>,
    /// Whether the choices changed.
    pub kept: bool,
}

/// The volumes of a route or a stream as the choices keep them.
#[must_use]
pub fn volumes(props: &Props) -> Volumes {
    Volumes {
        muted: props.mute.unwrap_or(false),
        channels: props.channel_volumes.clone().unwrap_or_default(),
    }
}

/// The volumes kept as a card's or a stream's `Props` are set to them.
#[must_use]
pub fn props(volumes: &Volumes) -> Props {
    Props {
        volume: None,
        mute: Some(volumes.muted),
        channel_volumes: Some(volumes.channels.clone()),
        channel_map: None,
    }
}

/// A card as the policy hosts it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Card {
    /// Its name (`device.name`), what its choices are kept by.
    name: String,
    /// Each profile it has (`EnumProfile`).
    profiles: Vec<Profile>,
    /// Each route it has (`EnumRoute`).
    routes: Vec<Route>,
    /// Its profile, as it said it last: index and name.
    profile: Option<(i32, String)>,
    /// Whether its profile was given back.
    profile_given: bool,
    /// The profile's devices whose route was given back, since the
    /// profile became what it is.
    given: BTreeSet<i32>,
}

impl Card {
    /// The card called `name`.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            ..Self::default()
        }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its profiles, as it listed them.
    pub fn profiles(&mut self, profiles: Vec<Profile>) {
        self.profiles = profiles;
    }

    /// Its routes, as it listed them.
    pub fn routes(&mut self, routes: Vec<Route>) {
        self.routes = routes;
    }

    /// The card's profile said to be `current`, chosen for the person where
    /// `saved`.
    pub fn profile(&mut self, current: &Profile, saved: bool, choices: &mut Choices) -> Heard {
        let name = current
            .name
            .as_ref()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        if self.profile.as_ref().map(|(index, _)| *index) != Some(current.index) {
            self.given.clear();
        }
        self.profile = Some((current.index, name.clone()));
        let mut heard = Heard::default();
        if saved {
            self.profile_given = true;
            heard.kept = choices.profiles.get(&self.name) != Some(&name);
            if heard.kept {
                choices.profiles.insert(self.name.clone(), name);
            }
            return heard;
        }
        if std::mem::replace(&mut self.profile_given, true) {
            return heard;
        }
        let Some(wanted) = choices.profiles.get(&self.name) else {
            return heard;
        };
        heard.set = self
            .profiles
            .iter()
            .find(|profile| {
                profile.name.as_ref().and_then(|name| name.to_str()) == Some(wanted.as_str())
                    && profile.available != Availability::No
                    && profile.index != current.index
            })
            .map(|profile| Set::Profile(profile.index));
        heard
    }

    /// The route `active` said to be active on its profile's device, chosen
    /// for the person where `saved`.
    pub fn route(&mut self, active: &Route, saved: bool, choices: &mut Choices) -> Heard {
        let mut heard = Heard::default();
        let (Some(device), Some(route)) = (
            active.device,
            active.name.as_ref().and_then(|name| name.to_str()),
        ) else {
            return heard;
        };
        let Some((profile_index, profile)) = self.profile.clone() else {
            return heard;
        };
        let key = (self.name.clone(), route.to_owned());
        if saved {
            self.given.insert(device);
            if let Some(props) = &active.props {
                let kept = volumes(props);
                if choices.volumes.get(&key) != Some(&kept) {
                    choices.volumes.insert(key, kept);
                    heard.kept = true;
                }
            }
            let others: Vec<&str> = self
                .routes
                .iter()
                .filter(|other| other.devices.contains(&device) && other.index != active.index)
                .filter_map(|other| other.name.as_ref().and_then(|name| name.to_str()))
                .collect();
            let chosen = choices
                .routes
                .entry((self.name.clone(), profile))
                .or_default();
            let before = chosen.clone();
            chosen.retain(|name| !others.contains(&name.as_str()));
            if !chosen.iter().any(|name| name == route) {
                chosen.push(route.to_owned());
            }
            heard.kept |= *chosen != before;
            return heard;
        }
        if !self.given.insert(device) {
            return heard;
        }
        let wanted = choices
            .routes
            .get(&(self.name.clone(), profile))
            .and_then(|names| {
                self.routes.iter().find(|other| {
                    other
                        .name
                        .as_ref()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| names.iter().any(|wanted| wanted == name))
                        && other.devices.contains(&device)
                        && other.profiles.contains(&profile_index)
                        && other.available != Availability::No
                })
            });
        let (index, name) = match wanted {
            Some(other) => (
                other.index,
                other
                    .name
                    .as_ref()
                    .and_then(|name| name.to_str())
                    .unwrap_or(route),
            ),
            None => (active.index, route),
        };
        // The volumes kept of the route, or the first volumes where none
        // are: a fresh home hears a normal volume.
        let wanted = choices
            .volumes
            .get(&(self.name.clone(), name.to_owned()))
            .map_or_else(|| first(active), props);
        let moved = index != active.index;
        let differs = active.props.as_ref().map(volumes) != Some(volumes(&wanted));
        if moved || differs {
            heard.set = Some(Set::Route {
                index,
                device,
                props: wanted,
            });
        }
        heard
    }
}

/// The volumes a route no choice is kept for is set to: each of its
/// channels at [`FIRST_OUTPUT_VOLUME`], or [`FIRST_INPUT_VOLUME`] for one
/// of input, unmuted. A route that says no channels is given its mute
/// alone.
fn first(active: &Route) -> Props {
    let volume = match active.direction {
        Direction::Input => FIRST_INPUT_VOLUME,
        Direction::Output => FIRST_OUTPUT_VOLUME,
    };
    Props {
        volume: None,
        mute: Some(false),
        channel_volumes: active
            .props
            .as_ref()
            .and_then(|props| props.channel_volumes.as_ref())
            .map(|channels| vec![volume; channels.len()]),
        channel_map: None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_pipewire::param::{Availability, Profile, Props, Route};
    use atomos_pipewire::pod::Text;
    use atomos_pipewire::protocol::Direction;

    use super::{Card, FIRST_INPUT_VOLUME, FIRST_OUTPUT_VOLUME, Heard, Set, volumes};
    use crate::choices::{Choices, Volumes};

    const CARD: &str = "alsa_card.pci-0000_00_1f.3";

    fn text(word: &str) -> Text {
        word.parse().expect("a text")
    }

    fn profile(index: i32, name: &str, available: Availability) -> Profile {
        Profile {
            index,
            name: Some(text(name)),
            description: None,
            priority: None,
            available,
            classes: Vec::new(),
        }
    }

    fn route(index: i32, name: &str, available: Availability, props: Option<Props>) -> Route {
        Route {
            index,
            direction: Direction::Output,
            device: Some(3),
            name: Some(text(name)),
            description: None,
            priority: None,
            available,
            profiles: vec![1, 2],
            devices: vec![3],
            props,
        }
    }

    fn loud(volume: f32, mute: bool) -> Props {
        Props {
            volume: None,
            mute: Some(mute),
            channel_volumes: Some(vec![volume, volume]),
            channel_map: None,
        }
    }

    /// A card listing two profiles and two routes.
    fn card() -> Card {
        let mut card = Card::new(CARD);
        card.profiles(vec![
            profile(1, "output:analog-stereo", Availability::Yes),
            profile(2, "output:hdmi-stereo", Availability::Unknown),
            profile(3, "off", Availability::No),
        ]);
        card.routes(vec![
            route(0, "analog-output-speaker", Availability::Unknown, None),
            route(1, "analog-output-headphones", Availability::Yes, None),
        ]);
        assert_eq!(card.name(), CARD);
        card
    }

    /// Verifies: REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-9. Technique: state
    /// transition, a profile saved, the card gone and back, the person's change
    /// after. Oracle: specification.
    #[test]
    fn a_saved_profile_is_kept_and_given_back_once_when_the_card_comes_again() {
        let mut choices = Choices::default();
        let mut card = card();
        let hdmi = profile(2, "output:hdmi-stereo", Availability::Unknown);
        assert_eq!(
            card.profile(&hdmi, true, &mut choices),
            Heard {
                set: None,
                kept: true
            }
        );
        assert!(!card.profile(&hdmi, true, &mut choices).kept);
        assert_eq!(
            choices.profiles.get(CARD).map(String::as_str),
            Some("output:hdmi-stereo")
        );
        let mut again = self::card();
        let analog = profile(1, "output:analog-stereo", Availability::Yes);
        assert_eq!(
            again.profile(&analog, false, &mut choices).set,
            Some(Set::Profile(2))
        );
        assert_eq!(
            again.profile(&analog, false, &mut choices),
            Heard::default(),
            "given back once: the person may change it"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-9. Technique: partition, a kept profile gone
    /// and one unavailable. Oracle: specification.
    #[test]
    fn a_saved_profile_not_there_or_unavailable_is_not_given_back() {
        let analog = profile(1, "output:analog-stereo", Availability::Yes);
        for wanted in ["off", "output:gone", "output:analog-stereo"] {
            let mut choices = Choices::default();
            choices.profiles.insert(CARD.to_owned(), wanted.to_owned());
            assert_eq!(
                card().profile(&analog, false, &mut choices).set,
                None,
                "{wanted}"
            );
        }
        let mut choices = Choices::default();
        assert_eq!(
            card().profile(&analog, false, &mut choices),
            Heard::default()
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-8. Technique: partition, a route saved and one
    /// not saved. Oracle: specification.
    #[test]
    fn a_saved_route_keeps_its_volumes_and_is_the_profile_s_choice() {
        let mut choices = Choices::default();
        let mut card = card();
        card.profile(
            &profile(1, "output:analog-stereo", Availability::Yes),
            false,
            &mut choices,
        );
        let headphones = route(
            1,
            "analog-output-headphones",
            Availability::Yes,
            Some(loud(0.5, false)),
        );
        assert!(card.route(&headphones, true, &mut choices).kept);
        assert!(!card.route(&headphones, true, &mut choices).kept);
        let unvalued = Route {
            props: None,
            ..headphones.clone()
        };
        assert!(
            !card.route(&unvalued, true, &mut choices).kept,
            "a route that says no volumes keeps the ones kept"
        );
        assert_eq!(
            choices
                .routes
                .get(&(CARD.to_owned(), "output:analog-stereo".to_owned())),
            Some(&vec!["analog-output-headphones".to_owned()])
        );
        let speaker = route(
            0,
            "analog-output-speaker",
            Availability::Unknown,
            Some(loud(0.25, true)),
        );
        assert!(card.route(&speaker, true, &mut choices).kept);
        assert_eq!(
            choices
                .routes
                .get(&(CARD.to_owned(), "output:analog-stereo".to_owned())),
            Some(&vec!["analog-output-speaker".to_owned()]),
            "one route a device: the other gives way"
        );
        assert_eq!(
            choices
                .volumes
                .get(&(CARD.to_owned(), "analog-output-speaker".to_owned())),
            Some(&Volumes {
                muted: true,
                channels: vec![0.25, 0.25]
            })
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-9. Technique: state transition, a profile
    /// becoming what it is, then again. Oracle: specification.
    #[test]
    fn a_route_is_given_back_with_its_volumes_once_a_profile() {
        let mut choices = Choices::default();
        choices.routes.insert(
            (CARD.to_owned(), "output:analog-stereo".to_owned()),
            vec!["analog-output-headphones".to_owned()],
        );
        choices.volumes.insert(
            (CARD.to_owned(), "analog-output-headphones".to_owned()),
            Volumes {
                muted: false,
                channels: vec![0.5, 0.5],
            },
        );
        let mut card = card();
        let speaker = route(
            0,
            "analog-output-speaker",
            Availability::Unknown,
            Some(loud(1.0, false)),
        );
        assert_eq!(
            card.route(&speaker, false, &mut choices),
            Heard::default(),
            "no profile yet"
        );
        card.profile(
            &profile(1, "output:analog-stereo", Availability::Yes),
            false,
            &mut choices,
        );
        assert_eq!(
            card.route(&speaker, false, &mut choices).set,
            Some(Set::Route {
                index: 1,
                device: 3,
                props: loud(0.5, false)
            })
        );
        assert_eq!(card.route(&speaker, false, &mut choices), Heard::default());
        card.profile(
            &profile(2, "output:hdmi-stereo", Availability::Unknown),
            false,
            &mut choices,
        );
        let headphones = route(
            1,
            "analog-output-headphones",
            Availability::Yes,
            Some(loud(0.5, false)),
        );
        assert_eq!(
            card.route(&headphones, false, &mut choices),
            Heard::default(),
            "a route already as kept is left"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-9. Technique: partition, volumes kept of a
    /// route never chosen. Oracle: specification.
    #[test]
    fn a_route_s_volumes_alone_are_given_back_where_no_route_was_chosen() {
        let mut choices = Choices::default();
        choices.volumes.insert(
            (CARD.to_owned(), "analog-output-speaker".to_owned()),
            Volumes {
                muted: true,
                channels: vec![0.1, 0.1],
            },
        );
        let mut card = card();
        card.profile(
            &profile(1, "output:analog-stereo", Availability::Yes),
            false,
            &mut choices,
        );
        let speaker = route(0, "analog-output-speaker", Availability::Unknown, None);
        assert_eq!(
            card.route(&speaker, false, &mut choices).set,
            Some(Set::Route {
                index: 0,
                device: 3,
                props: loud(0.1, true)
            })
        );
        let unnamed = Route {
            name: None,
            ..speaker
        };
        assert_eq!(card.route(&unnamed, true, &mut choices), Heard::default());
    }

    /// Verifies: REQ-MEDIAPOLICY-17. Technique: partition, an output route
    /// and an input route no choice is kept for, at ACP's first volume, at
    /// the first volume already, and of no channels. Oracle: specification,
    /// WirePlumber 0.5's `device.routes.default-sink-volume` and
    /// `default-source-volume`.
    #[test]
    fn a_route_no_choice_is_kept_for_is_given_the_first_volume_once() {
        let mut choices = Choices::default();
        let analog = profile(1, "output:analog-stereo", Availability::Yes);
        let mut card = card();
        card.profile(&analog, false, &mut choices);
        // ACP's own first volume, as the spike measured it on QEMU's card.
        let speaker = route(
            0,
            "analog-output-speaker",
            Availability::Unknown,
            Some(loud(0.064_563, false)),
        );
        assert_eq!(
            card.route(&speaker, false, &mut choices).set,
            Some(Set::Route {
                index: 0,
                device: 3,
                props: loud(FIRST_OUTPUT_VOLUME, false)
            })
        );
        assert_eq!(
            card.route(&speaker, false, &mut choices),
            Heard::default(),
            "once a profile"
        );
        assert!(choices.volumes.is_empty(), "set, never kept as a choice");

        let mut card = self::card();
        card.profile(&analog, false, &mut choices);
        let microphone = Route {
            direction: Direction::Input,
            ..route(
                0,
                "analog-input-mic",
                Availability::Unknown,
                Some(loud(0.3, true)),
            )
        };
        assert_eq!(
            card.route(&microphone, false, &mut choices).set,
            Some(Set::Route {
                index: 0,
                device: 3,
                props: loud(FIRST_INPUT_VOLUME, false)
            })
        );

        let mut card = self::card();
        card.profile(&analog, false, &mut choices);
        let already = route(
            0,
            "analog-output-speaker",
            Availability::Unknown,
            Some(loud(FIRST_OUTPUT_VOLUME, false)),
        );
        assert_eq!(
            card.route(&already, false, &mut choices),
            Heard::default(),
            "a route at the first volume is left"
        );

        let mut card = self::card();
        card.profile(&analog, false, &mut choices);
        let silent = route(0, "analog-output-speaker", Availability::Unknown, None);
        assert_eq!(
            card.route(&silent, false, &mut choices).set,
            Some(Set::Route {
                index: 0,
                device: 3,
                props: Props {
                    volume: None,
                    mute: Some(false),
                    channel_volumes: None,
                    channel_map: None,
                }
            }),
            "a route of no volumes is unmuted alone"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-8, REQ-MEDIAPOLICY-9. Technique: partition,
    /// volumes and mute. Oracle: relation, a round trip through a route's
    /// properties.
    #[test]
    fn volumes_and_props_are_one_another() {
        let props = loud(0.3, true);
        assert_eq!(super::props(&volumes(&props)), props);
        assert_eq!(
            volumes(&Props::default()),
            Volumes {
                muted: false,
                channels: Vec::new()
            }
        );
    }
}
