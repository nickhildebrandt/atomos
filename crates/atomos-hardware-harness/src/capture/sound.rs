// SPDX-License-Identifier: Apache-2.0

//! `capture sound`: what the machine's sound cards are -- the
//! decemberplan's #15, for the card reader's seeds (`read_sound_cards`)
//! and Settings' Sound page (M22.18, decision 0241).
//!
//! - ALSA's view, `/proc/asound`: its cards, devices and PCMs, and each
//!   card's identifier, its HDA codecs (vendor, subsystem, widgets and
//!   pins), its PCMs' descriptions and its displays' ELDs (a monitor's maker
//!   and model, never a serial: an ELD has none);
//! - each card's sysfs description, its driver by name;
//! - the use-case configuration the card's driver is given: the files of
//!   ALSA's UCM directory named for it (`/usr/share/alsa/ucm2/conf.d/
//!   <driver>/`), by name -- the image's own files, the same on every
//!   machine of that image.
//!
//! The SOF topology a card loads is in the `firmware` capture's kernel
//! log. Not captured: the person's sound server (PipeWire's PulseAudio
//! protocol view), whose socket and cookie are the person's session's and
//! not the harness's to open.

use std::fmt::Write as _;

use super::Captured;
use super::archive::Archive;
use crate::claims::sound;
use crate::machine::Machine;

/// ALSA's directory.
pub const ASOUND: &str = "/proc/asound";

/// ALSA's files about every card.
pub const ASOUND_FILES: [&str; 4] = ["cards", "devices", "pcm", "version"];

/// Where the cards' sysfs descriptions are.
pub const CARDS: &str = "/sys/class/sound";

/// Where ALSA's use-case configurations are, a directory a driver.
pub const UCM: &str = "/usr/share/alsa/ucm2/conf.d";

/// The sound cards captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    archive.copied_all(machine, ASOUND, &ASOUND_FILES);
    let cards = match sound::read(&machine.text(&format!("{ASOUND}/cards")).unwrap_or_default()) {
        Ok(cards) if !cards.is_empty() => cards,
        Ok(_) => {
            return Captured {
                archive,
                evidence: Vec::new(),
                unmet: Some("the machine has no sound card".to_owned()),
            };
        }
        Err(error) => {
            return Captured {
                archive,
                evidence: Vec::new(),
                unmet: Some(format!(
                    "ALSA's list of cards does not read: {}",
                    atomos_error::said(&error)
                )),
            };
        }
    };
    let mut evidence = Vec::new();
    let mut configurations = String::from("card\tdriver\tuse-case file\n");
    for card in &cards {
        let at = format!("{ASOUND}/card{}", card.number);
        archive.copied(machine, &format!("{at}/id"));
        let mut codecs = 0;
        for name in machine.names(&at) {
            if name.starts_with("codec#") || name.starts_with("eld#") {
                codecs += usize::from(name.starts_with("codec#"));
                archive.copied(machine, &format!("{at}/{name}"));
            } else if name.starts_with("pcm") {
                archive.copied(machine, &format!("{at}/{name}/info"));
            }
        }
        let sysfs = format!("{CARDS}/card{}", card.number);
        archive.copied_all(machine, &sysfs, &["id", "number", "uevent"]);
        let driver = std::fs::read_link(machine.path(&format!("{sysfs}/device/driver")))
            .ok()
            .and_then(|target| {
                target
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "-".to_owned());
        let files = machine.names(&format!("{UCM}/{}", card.driver));
        for file in &files {
            let _ = writeln!(
                configurations,
                "{}\t{driver}\t{}/{file}",
                card.number, card.driver
            );
        }
        evidence.push(format!(
            "card {} ({}, driver {driver}): {codecs} codecs, {} use-case files",
            card.number,
            card.id,
            files.len()
        ));
    }
    archive.put("capture/sound/use-cases.tsv", configurations.into_bytes());
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

#[cfg(test)]
mod tests {
    use super::captured;
    use crate::machine::Machine;

    const CARDS: &str = " 0 [sofhdadsp      ]: sof-hda-dsp - sof-hda-dsp\n                      HP-HPEliteBook650-SBKPF\n";

    #[test]
    fn a_card_is_captured_with_its_codecs_pcms_and_use_cases() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for path in [
            "/proc/asound/card0/pcm0p",
            "/sys/class/sound/card0/device",
            "/sys/bus/pci/drivers/sof-audio-pci-intel-tgl",
            "/usr/share/alsa/ucm2/conf.d/sof-hda-dsp",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            ("/proc/asound/cards", CARDS),
            (
                "/proc/asound/version",
                "Advanced Linux Sound Architecture Driver Version k6.12.\n",
            ),
            ("/proc/asound/card0/id", "sofhdadsp\n"),
            ("/proc/asound/card0/codec#0", "Codec: Realtek ALC236\n"),
            ("/proc/asound/card0/eld#2.0", "monitor_present\t\t0\n"),
            (
                "/proc/asound/card0/pcm0p/info",
                "card: 0\nstream: PLAYBACK\n",
            ),
            ("/proc/asound/card0/oss_mixer", "unrelated\n"),
            ("/sys/class/sound/card0/number", "0\n"),
            (
                "/usr/share/alsa/ucm2/conf.d/sof-hda-dsp/sof-hda-dsp.conf",
                "Syntax 6\n",
            ),
        ] {
            machine.write(path, text).expect("written");
        }
        std::os::unix::fs::symlink(
            "../../../bus/pci/drivers/sof-audio-pci-intel-tgl",
            machine.path("/sys/class/sound/card0/device/driver"),
        )
        .expect("linked");
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "capture/sound/use-cases.tsv",
                "proc/asound/card0/codec#0",
                "proc/asound/card0/eld#2.0",
                "proc/asound/card0/id",
                "proc/asound/card0/pcm0p/info",
                "proc/asound/cards",
                "proc/asound/version",
                "sys/class/sound/card0/number",
            ]
        );
        assert!(captured.archive.members().any(|(name, bytes)| {
            name == "capture/sound/use-cases.tsv"
                && bytes
                    == b"card\tdriver\tuse-case file\n0\tsof-audio-pci-intel-tgl\tsof-hda-dsp/sof-hda-dsp.conf\n"
        }));
        assert_eq!(
            captured.evidence,
            ["card 0 (sofhdadsp, driver sof-audio-pci-intel-tgl): 1 codecs, 1 use-case files"]
        );
    }

    #[test]
    fn a_machine_without_a_card_is_unmet_and_a_card_without_a_driver_says_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let captured = captured(&machine);
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no sound card")
        );
        assert!(captured.archive.is_empty());
        std::fs::create_dir_all(machine.path("/proc/asound")).expect("laid out");
        machine
            .write("/proc/asound/cards", "--- no soundcards ---\n")
            .expect("written");
        assert!(super::captured(&machine).unmet.is_some());
        machine
            .write("/proc/asound/cards", " 0 [sofhdadsp      ]: no long name\n")
            .expect("written");
        assert!(
            super::captured(&machine)
                .unmet
                .is_some_and(|unmet| unmet.starts_with("ALSA's list of cards does not read: ")),
        );
        machine.write("/proc/asound/cards", CARDS).expect("written");
        let captured = super::captured(&machine);
        assert_eq!(
            captured.evidence,
            ["card 0 (sofhdadsp, driver -): 0 codecs, 0 use-case files"]
        );
    }
}
