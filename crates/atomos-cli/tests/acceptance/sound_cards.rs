// SPDX-License-Identifier: Apache-2.0

//! A sound card's first sight (measurement 0405): what a card's mixer holds
//! once the person's sound server has it, with and without `alsactl`'s
//! initialisation as the card appears, on a booted desktop session's Intel
//! HD Audio card.
//!
//! One boot, three sights of the same card, each read back from the
//! machine: the boot as the image makes it; the card taken from its driver
//! and given back with every udev rule that initialises it masked, so that
//! nothing but the kernel's driver and the sound server set its controls;
//! and the same again with the rules back. Between them the person's
//! volume is set as the Settings set it -- the card's output route, saved
//! as the person's choice -- which the session's policy keeps, so that
//! each later sight says whose the restored level is. At each: every
//! control of the card as `amixer` reads it, the volume of the card's
//! output route, and a tone played through the sink with its level at the
//! sink's monitor.
//! Every reading is printed on a line of its own that starts with
//! [`MEASURED`].
//!
//! Beside it, what the media test holds of every boot: the drivers
//! module's rule as udev reads it and runs it
//! ([`the_card_is_initialised_by_the_drivers_rule`]).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_modules::drivers::{ALSA_INIT, ALSA_INIT_TEXT};

use super::alarms::Desktop;
use super::media::{a_tone_plays_through_the_card, the_card_is_the_default};
use super::media_policy::{the_default_sink_s_route, the_default_sink_s_volume_set};

/// What starts every line of the measurement.
const MEASURED: &str = "MEASURED 0405";

/// Where a udev rule that initialises a sound card masks it in the images
/// measured: alsa-utils' own, which an image before M4.165 holds in
/// `/usr/lib/udev/rules.d`, and the drivers module's. Each is masked by a
/// link to `/dev/null` of its name in `/etc/udev/rules.d`, which udev reads
/// before every other directory of rules; a file of the name there already
/// is set aside in `/run` and put back.
const RULES: &[&str] = &["/etc/udev/rules.d/90-alsa-restore.rules", ALSA_INIT];

/// alsa-utils' own rule, where an image before M4.165 holds it.
const PACKAGE_RULE: &str = "/usr/lib/udev/rules.d/90-alsa-restore.rules";

/// `alsactl init` for the first card, as the drivers module's rule runs it
/// as the card's control device is added.
const INIT_THE_FIRST_CARD: &str =
    "/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init 0";

/// The volume the person sets, as the Settings set it, before the card is
/// taken from its driver: a value no default has, so that a sight that
/// shows it shows the policy's restored choice.
const SET_VOLUME: f64 = 0.37;

/// The card's PCI device, by the first card's link to it, and its driver's
/// directory: what the card is taken from and given back to.
const THE_CARD: &str = "device=$(basename \"$(readlink -f /sys/class/sound/card0/device)\")\n\
                        driver=/sys/bus/pci/drivers/snd_hda_intel\n";

/// One sight of the card: every control's values, by its identity as
/// `amixer` names it, and the volume of the card's output route.
struct Sight {
    /// What the sight is.
    name: &'static str,
    /// `numid=...,iface=...,name='...'` to `values=...`.
    controls: BTreeMap<String, String>,
    /// Each channel's volume of the default sink's card's output route, to
    /// two places.
    volume: String,
}

/// Verifies: REQ-IMAGE-341. Technique: decision-table. Oracle: reference.
///
/// The reference is udev itself, which reads the rule (`udevadm verify`),
/// says which programs it queues for an event (`udevadm test`), and says
/// in the journal what it ran.
///
/// The rule as the booted image holds it is the drivers module's, byte for
/// byte under the two lines every file atomos writes starts with; udev
/// reads it without a fault; as the card's control device is added it
/// queues exactly one program, `alsactl init` of that card, and no
/// `alsactl` as the control device changes or as one of the card's PCM
/// devices is added; and it ran it as the card appeared at the boot. The
/// row of an AMD ACP microphone's card needs that hardware, which QEMU has
/// not.
pub(crate) fn the_card_is_initialised_by_the_drivers_rule(desktop: &Desktop) {
    let held = desktop.as_root(&format!("cat {ALSA_INIT}"));
    assert_eq!(
        held.splitn(3, '\n').nth(2),
        Some(ALSA_INIT_TEXT),
        "{ALSA_INIT} as the image holds it:\n{held}"
    );
    let verified = desktop.as_root(&format!("udevadm verify --resolve-names=never {ALSA_INIT}"));
    let tested = desktop.as_root("udevadm test --action=add /sys/class/sound/controlC0 2>&1");
    let programs = queued(&tested);
    println!("{MEASURED} the drivers module's rule\n{verified}programs: {programs:?}");
    assert_eq!(programs, [INIT_THE_FIRST_CARD], "udev's account:\n{tested}");
    for (action, device) in [("change", "controlC0"), ("add", "pcmC0D0p")] {
        let tested = desktop.as_root(&format!(
            "udevadm test --action={action} /sys/class/sound/{device} 2>&1"
        ));
        let programs = queued(&tested);
        assert!(
            programs.iter().all(|program| !program.contains("alsactl")),
            "udev queues alsactl for {device}'s {action} event: {programs:?}\n{tested}"
        );
    }
    // QEMU's card is not in ALSA's database: alsactl initialises it "using
    // a generic method" and exits 99, which udev says in the journal.
    let ran = desktop.journal("-u systemd-udevd");
    assert!(
        ran.lines().any(|line| line.contains(INIT_THE_FIRST_CARD)),
        "udev ran no {INIT_THE_FIRST_CARD} at the boot:\n{ran}"
    );
}

/// The programs `udevadm test` says it queues for an event.
fn queued(tested: &str) -> Vec<&str> {
    tested
        .lines()
        .filter_map(|line| line.trim().strip_prefix("RUN{program} : "))
        .collect()
}

/// Verifies: REQ-IMAGE-341. Technique: partition. Oracle: observation.
///
/// The classes are a card given back with the rules and without them; the
/// observation is the card's controls as the kernel's driver says them to
/// `amixer`, and the volume of its output route.
///
/// The measurement: the three sights, each read once as the sound server
/// has the card and once after a tone played through it, and what differs
/// between them said control by control. Held: the route's volume after
/// each return of the card is the one the person set before it.
pub(crate) fn the_card_s_first_sight_measured(desktop: &Desktop) {
    the_card_is_the_default(desktop);
    println!(
        "{MEASURED} state\n{}",
        desktop.as_root(
            "findmnt -n -T /var/lib/alsa -o TARGET,FSTYPE,SOURCE; ls -la /var/lib/alsa; \
             systemctl show -p LoadState -p ActiveState -p Result -p ExecMainStatus \
             alsa-restore.service alsa-state.service; ls -l /etc/udev/rules.d \
             /usr/lib/udev/rules.d | grep -i alsa || true; cat /run/udev/alsa-hda-analog-card \
             2>&1 || true"
        )
    );
    println!(
        "{MEASURED} the rules as udev reads them, and what it does as the card's control \
         device appears\n{}",
        desktop.as_root(&format!(
            "udevadm verify --resolve-names=never {PACKAGE_RULE} {ALSA_INIT} 2>&1 || true; \
             udevadm test --action=add /sys/class/sound/controlC0 2>&1 || true"
        ))
    );
    let booted = sight(desktop, "booted");
    let booted_played = played(desktop, "booted, after a tone");
    set_volume(desktop);

    masked(desktop, true);
    given_back(desktop);
    let bare = sight(desktop, "given back, no rule");
    let bare_played = played(desktop, "given back, no rule, after a tone");
    set_volume(desktop);

    masked(desktop, false);
    given_back(desktop);
    let initialised = sight(desktop, "given back, its rules");
    let initialised_played = played(desktop, "given back, its rules, after a tone");
    println!(
        "{MEASURED} journal\n{}",
        desktop
            .as_root(
                "journalctl -b -q --no-pager -o short-monotonic -u systemd-udevd \
                 -u alsa-restore.service -u alsa-state.service; \
                 journalctl -b -q --no-pager -o short-monotonic _COMM=alsactl"
            )
            .lines()
            .filter(|line| line.contains("alsa") || line.contains("controlC"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    println!(
        "{MEASURED} the session's sound server's first words\n{}",
        desktop.as_root(
            "journalctl -b -q --no-pager -o short-monotonic SYSLOG_IDENTIFIER=atomos-media-policy \
             | head -n 3; \
             journalctl -b -q --no-pager -o short-monotonic _COMM=pipewire | head -n 3"
        )
    );
    for (one, other) in [
        (&booted, &initialised),
        (&bare, &initialised),
        (&booted_played, &bare_played),
        (&booted_played, &initialised_played),
        (&bare_played, &initialised_played),
    ] {
        println!("{MEASURED} {}", compared(one, other));
    }
    let set = format!("{SET_VOLUME:.2}");
    for returned in [&bare, &initialised] {
        assert!(
            !returned.volume.is_empty() && returned.volume.split(' ').all(|channel| channel == set),
            "the session's policy did not give back the person's volume {SET_VOLUME} when the \
             card came back ({}): {}",
            returned.name,
            returned.volume
        );
    }
}

/// The card's controls and its output route's volume, read and said.
fn sight(desktop: &Desktop, name: &'static str) -> Sight {
    let contents = desktop.as_root("amixer -c 0 contents");
    let volume =
        the_default_sink_s_route(desktop).map_or_else(String::new, |(_, _, _, volumes)| {
            volumes
                .iter()
                .map(|volume| format!("{volume:.2}"))
                .collect::<Vec<_>>()
                .join(" ")
        });
    println!("{MEASURED} sight: {name}\nvolume: {volume}\n{contents}");
    Sight {
        name,
        controls: controls(&contents),
        volume,
    }
}

/// A tone played through the card from its sink, at the full volume
/// [`a_tone_plays_through_the_card`] sets, its level at the sink's monitor
/// said; then the card's sight.
fn played(desktop: &Desktop, name: &'static str) -> Sight {
    let level = a_tone_plays_through_the_card(desktop);
    println!("{MEASURED} tone: {name}: an RMS of {level:.4} at the sink's monitor");
    sight(desktop, name)
}

/// The person's volume of the card's output route set to [`SET_VOLUME`]
/// as the Settings set it, kept as the person's choice, and said.
fn set_volume(desktop: &Desktop) {
    let route = the_default_sink_s_volume_set(desktop, SET_VOLUME, true);
    println!("{MEASURED} the person's volume set: {route}");
}

/// Every udev rule of [`RULES`] masked, or put back as it was.
fn masked(desktop: &Desktop, mask: bool) {
    let mut script = String::from("set -e\n");
    for place in RULES {
        let name = place.rsplit('/').next().unwrap_or(place);
        let aside = format!("/run/measured-{name}");
        if mask {
            let _ = writeln!(
                script,
                "if [ -f {place} ] && [ ! -L {place} ]; then mv {place} {aside}; fi\n\
                 ln -sfn /dev/null {place}"
            );
        } else {
            let _ = writeln!(
                script,
                "rm -f {place}\nif [ -f {aside} ]; then mv {aside} {place}; fi"
            );
        }
    }
    script.push_str("udevadm control --reload\nls -l /etc/udev/rules.d\n");
    println!(
        "{MEASURED} the rules {}\n{}",
        if mask { "masked" } else { "put back" },
        desktop.as_root(&script)
    );
}

/// The card taken from its driver and given back, as at its first
/// appearance: the driver probes it anew, its controls at the driver's
/// defaults, and udev applies its rules to it as it does at a boot. Waited
/// for until udev has applied them and the session's policy has made its
/// sink the default again.
fn given_back(desktop: &Desktop) {
    let said = desktop.as_root(&format!(
        "set -e\n\
         {THE_CARD}\
         echo \"card $device\"\n\
         printf '%s' \"$device\" > \"$driver/unbind\"\n\
         printf '%s' \"$device\" > \"$driver/bind\"\n\
         udevadm wait --timeout=60 --settle /dev/snd/controlC0\n\
         cat /proc/asound/cards"
    ));
    println!("{MEASURED} given back\n{said}");
    the_card_is_the_default(desktop);
}

/// `amixer contents`' controls: each `numid=` line, the identity, to the
/// `: values=` line under it.
fn controls(contents: &str) -> BTreeMap<String, String> {
    let mut controls = BTreeMap::new();
    let mut identity: Option<&str> = None;
    for line in contents.lines() {
        if line.starts_with("numid=") {
            identity = Some(line);
        } else if let (Some(control), Some(values)) =
            (identity, line.trim_start().strip_prefix(": values="))
        {
            controls.insert(control.to_owned(), values.to_owned());
        }
    }
    controls
}

/// What differs between two sights: every control whose values differ,
/// or that one has and the other not, and the two volumes.
fn compared(one: &Sight, other: &Sight) -> String {
    let mut differing = Vec::new();
    for (control, values) in &one.controls {
        match other.controls.get(control) {
            Some(theirs) if theirs == values => {}
            theirs => differing.push(format!(
                "  {control}: {values} | {}",
                theirs.map_or("(none)", String::as_str)
            )),
        }
    }
    for (control, values) in &other.controls {
        if !one.controls.contains_key(control) {
            differing.push(format!("  {control}: (none) | {values}"));
        }
    }
    format!(
        "\"{}\" against \"{}\": {} of {} controls differ; volumes {} | {}\n{}",
        one.name,
        other.name,
        differing.len(),
        one.controls.len().max(other.controls.len()),
        one.volume.trim(),
        other.volume.trim(),
        differing.join("\n")
    )
}
