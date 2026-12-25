// SPDX-License-Identifier: GPL-3.0-or-later

//! Where each page's owning service is reached (decision 0217): the power
//! service's, the Network Manager's and the time service's Varlink sockets,
//! PipeWire's `PulseAudio` server's socket in the person's runtime directory
//! (decision 0241), and the bus systemd's localed and accountsservice are
//! on; the decode helper a person's picture is decoded in (decision 0247);
//! how long a service, and the helper, is given to answer; the clock and
//! the time zone the Date & Time page shows, and what About shows of the
//! machine. The program reaches the machine's; a test hands its own --
//! sockets in its directory, objects on its private bus, a fixed clock, a
//! zone and a release of its own, so that its pictures stay those of every
//! machine and every commit.

use std::path::PathBuf;

use atomos_system_settings_model::system::Release;

/// The power service's socket (`atomos-power`, decision 0202).
pub const POWER: &str = atomos_namespace::varlink_socket!("atomos-power", "Power");

/// The atomos Network Manager's socket (decision 0136).
pub const NETWORK: &str =
    atomos_namespace::varlink_socket!("atomos-network-manager", "NetworkManager");

/// The settings daemon's Bluetooth socket, in the person's runtime
/// directory (decision 0226).
pub const BLUETOOTH: &str = concat!(
    "atomos-settingsd/",
    atomos_namespace::reverse_domain!("Bluetooth")
);

/// How long a service is given to answer a call, or to begin a stream: a
/// local service answers in milliseconds; ten seconds is a service that
/// hangs.
pub const ANSWER: std::time::Duration = std::time::Duration::from_secs(10);

/// Where each service is reached.
#[derive(Debug, Clone)]
pub struct Sources {
    /// The power service's socket.
    pub power: PathBuf,
    /// The Network Manager's socket.
    pub network: PathBuf,
    /// The settings daemon's Bluetooth socket.
    pub bluetooth: PathBuf,
    /// The time service's socket (`de.ts13.atomos.Time`, decision 0207).
    pub time: PathBuf,
    /// PipeWire's `PulseAudio` server's socket.
    pub sound: PathBuf,
    /// The bus localed and accountsservice are on.
    pub bus: gio::BusType,
    /// XKB's list of layouts and variants.
    pub layouts: PathBuf,
    /// The decode helper the person's picture is decoded in (decision
    /// 0247): `atomos_picture::client::PROGRAM`, as the image carries it.
    pub decode_helper: PathBuf,
    /// How long a service, or the decode helper, is given to answer.
    pub answer: std::time::Duration,
    /// How long the sound server is given to start one of the Sound page's
    /// own streams -- a meter, the speaker test's sound -- or to say the
    /// test's sound has played: what PipeWire answers once its session
    /// manager has linked the stream, which the page holds to this bound of
    /// its own rather than to the connection's (decision 0241).
    pub linked: std::time::Duration,
    /// The time now, in the machine's zone.
    pub clock: fn() -> Result<glib::DateTime, glib::BoolError>,
    /// The machine's time zone, as its configuration names it.
    pub zone: fn() -> String,
    /// What the machine says of itself, which About shows.
    pub release: fn() -> Release,
}

impl Sources {
    /// The machine's.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            power: PathBuf::from(POWER),
            network: PathBuf::from(NETWORK),
            bluetooth: glib::user_runtime_dir().join(BLUETOOTH),
            time: PathBuf::from(atomos_time_interface::SOCKET),
            sound: atomos_pulseaudio::socket(&glib::user_runtime_dir()),
            bus: gio::BusType::System,
            layouts: PathBuf::from(atomos_system_settings_model::keyboard::LIST),
            decode_helper: PathBuf::from(atomos_picture::client::PROGRAM),
            answer: ANSWER,
            linked: ANSWER,
            clock: glib::DateTime::now_local,
            zone: local_zone,
            release: machine_release,
        }
    }
}

/// What the machine says of itself in `/etc/os-release`, read as GLib
/// reads it: its name a person sees, and its image's version.
#[must_use]
pub fn machine_release() -> Release {
    Release {
        name: glib::os_info("PRETTY_NAME").map(String::from),
        version: glib::os_info("IMAGE_VERSION").map(String::from),
    }
}

/// The machine's time zone as the C library and GLib take it, from
/// `/etc/localtime`, the link into the zone database the system
/// configuration writes (Q-043): its identifier, `Europe/Berlin`.
#[must_use]
pub fn local_zone() -> String {
    glib::TimeZone::local().identifier().to_string()
}

#[cfg(test)]
mod tests {
    use super::{ANSWER, POWER, Sources, local_zone, machine_release};

    #[test]
    fn the_machine_names_itself() {
        // Every machine the tests run on has an os-release with a name.
        assert!(machine_release().name.is_some_and(|name| !name.is_empty()));
    }

    #[test]
    fn the_local_zone_has_a_name() {
        assert_ne!(local_zone(), "");
    }

    /// Requirement: the power page calls the power service where it
    /// serves: the socket systemd holds for it is the program's own place
    /// (decision 0202); a page calling elsewhere is said once as a service
    /// not there and never asked again (decision 0217 as amended
    /// 2026-12-24). Technique: equivalence of the two places. Oracle: the
    /// power service's own constant (`atomos_power::program::SOCKET`).
    #[test]
    fn the_power_page_calls_the_socket_the_power_service_serves() {
        assert_eq!(POWER, atomos_power::program::SOCKET);
        assert_eq!(
            Sources::machine().power,
            std::path::Path::new(atomos_power::program::SOCKET)
        );
    }

    #[test]
    fn the_machine_s_sources_are_its_services_and_this_build() {
        let machine = Sources::machine();
        assert_eq!((machine.release)(), machine_release());
        assert_eq!((machine.zone)(), local_zone());
        assert_eq!(machine.answer, ANSWER);
        assert_eq!(machine.linked, ANSWER);
        assert_eq!(machine.bus, gio::BusType::System);
        assert_eq!(
            machine.time,
            std::path::Path::new("/run/atomos-time/de.ts13.atomos.Time")
        );
        assert!(machine.sound.ends_with("pulse/native"));
        assert!(
            machine
                .bluetooth
                .ends_with("atomos-settingsd/de.ts13.atomos.Bluetooth")
        );
        assert_eq!(
            machine.decode_helper,
            std::path::Path::new(atomos_picture::client::PROGRAM)
        );
    }
}
