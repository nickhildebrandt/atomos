// SPDX-License-Identifier: Apache-2.0

//! SPA's own plugins, Debian's `libspa-0.2-modules` as the build machines
//! and the images carry them (D-20261229-1411): the support plugin's loop
//! made and iterated, ALSA's plugin's factories enumerated, and a card
//! that is not there made as the plugin makes it. The build machines have
//! no sound card: the card asked for, the hundredth, is none on any
//! machine.

use std::os::fd::AsRawFd as _;

use atomos_pipewire::param::{ParamId, Profile};
use atomos_pipewire::pod::{Text, Value};
use atomos_pipewire::properties::Properties;
use atomos_spa::{Error, Event, Host, Plugin, Status};

/// `text` as a dictionary's string.
fn text(text: &str) -> Text {
    Text::new(text).expect("no NUL")
}

/// The properties WirePlumber's `monitors/alsa.lua` makes a card's device
/// with, for the card `path`.
fn card(path: &str) -> Properties {
    Properties::new()
        .with(text("api.alsa.path"), text(path))
        .with(text("api.acp.auto-profile"), text("true"))
        .with(text("api.acp.auto-port"), text("true"))
}

/// The support plugin's factories are enumerated, its loop made and
/// iterated without waiting; ALSA's plugin offers its card device among
/// its factories.
#[test]
fn spa_s_plugins_are_loaded_from_the_image_s_directory_and_enumerated() {
    let host = Host::new().expect("SPA's support plugin, of libspa-0.2-modules");
    host.dispatch().expect("an iteration with nothing to do");
    assert!(host.descriptor().as_raw_fd() >= 0, "the loop's descriptor");
    let support = host
        .factories(Plugin::Support)
        .expect("the support plugin's factories");
    for wanted in ["support.system", "support.loop"] {
        assert!(support.contains(&text(wanted)), "{wanted} in {support:?}");
    }
    let alsa = host
        .factories(Plugin::Alsa)
        .expect("ALSA's plugin's factories");
    for wanted in [
        "api.alsa.acp.device",
        "api.alsa.pcm.sink",
        "api.alsa.pcm.source",
    ] {
        assert!(alsa.contains(&text(wanted)), "{wanted} in {alsa:?}");
    }
}

/// A card that is not there is no refusal of ALSA's 1.4.2 plugin: its
/// card profiles' device is made, says its information -- the path it was
/// given, kept twice as the plugin says it twice, and its four parameters
/// --, offers no node, and enumerates the two profiles every card has,
/// `off` and `pro-audio`, and answers its sync. What the plugin refuses
/// is a path that names no card at all; a property with no value is
/// refused before the plugin is asked.
#[test]
fn a_card_that_is_not_there_is_made_with_no_node_and_a_path_of_none_refused() {
    let host = Host::new().expect("SPA's support plugin");
    let device = host
        .card(&card("hw:99"))
        .expect("ACP's device of a card not there");
    host.dispatch().expect("an iteration");
    let events = device.events();
    let [Event::Info(info)] = &events[..] else {
        panic!("its information alone, no node: {events:#?}");
    };
    let properties = info.properties.as_ref().expect("its properties");
    let paths: Vec<&Text> = properties
        .iter()
        .filter(|(key, _)| key.as_bytes() == b"api.alsa.path")
        .filter_map(|(_, value)| value)
        .collect();
    assert_eq!(paths, [&text("hw:99"), &text("hw:99")]);
    assert_eq!(properties.get("alsa.card"), Some(&text("99")));
    let params: Vec<(u32, bool)> = info
        .params
        .as_ref()
        .expect("its parameters")
        .iter()
        .map(|param| (param.id, param.writable()))
        .collect();
    let numbers = [
        ParamId::EnumProfile,
        ParamId::Profile,
        ParamId::EnumRoute,
        ParamId::Route,
    ]
    .map(ParamId::number);
    assert_eq!(
        params,
        [
            (numbers[0], false),
            (numbers[1], true),
            (numbers[2], false),
            (numbers[3], true)
        ]
    );
    let asked = device
        .enum_params(ParamId::EnumProfile, 0, 32)
        .expect("its profiles");
    let names: Vec<Option<Text>> = device
        .events()
        .iter()
        .map(|event| match event {
            Event::Param {
                sequence, param, ..
            } if *sequence == asked => Profile::of(param).expect("a profile").name,
            other => panic!("a profile: {other:?}"),
        })
        .collect();
    assert_eq!(names, [Some(text("off")), Some(text("pro-audio"))]);
    let synced = device.sync().expect("synced");
    assert_eq!(device.events(), [Event::Done { sequence: synced }]);
    device
        .set_param(ParamId::Profile, &Profile::chosen(0, false))
        .expect("the profile `off` chosen");
    let unwritable = Value::Bytes(vec![0; atomos_pipewire::pod::MOST_LENGTH]);
    assert!(matches!(
        device.set_param(ParamId::Profile, &unwritable),
        Err(Error::Unwritable(_))
    ));
    drop(device);

    let refused = host.card(&card("no card"));
    assert!(
        matches!(
            &refused,
            Err(Error::Refused { factory, status: Status(-22) }) if factory == "api.alsa.acp.device"
        ),
        "{refused:?}"
    );
    let unvalued = Properties::try_from(&Value::Struct(vec![
        Value::Int(1),
        Value::String(text("api.alsa.path")),
        Value::None,
    ]))
    .expect("a dictionary");
    assert!(matches!(host.card(&unvalued), Err(Error::Unvalued { key }) if key == "api.alsa.path"));
    host.dispatch().expect("the loop, after the refusals");
}
