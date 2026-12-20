// SPDX-License-Identifier: Apache-2.0

//! The Clocks' alarms put into the image of a machine with a desktop
//! session (decision 0138): the two programs alone -- the broker that wakes
//! the suspended machine, `atomos-wake`, and the service of each person's
//! session that rings the alarms, `atomos-clocks-alarms`. The units and
//! files that run them are the `desktop` module's, written as every module
//! writes.

use atomos_config::schema::Config;
use atomos_config::schema::desktop::ALARMS;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// The two programs of the alarms, as the build is handed them.
#[derive(Clone, Copy)]
pub struct Alarms<'a> {
    /// `atomos-wake`, the broker that holds `CAP_WAKE_ALARM`.
    pub wake: &'a [u8],
    /// `atomos-clocks-alarms`, the service of each person's session.
    pub service: &'a [u8],
}

impl std::fmt::Debug for Alarms<'_> {
    /// Each program by its size, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Alarms")
            .field("wake", &format_args!("{} bytes", self.wake.len()))
            .field("service", &format_args!("{} bytes", self.service.len()))
            .finish()
    }
}

/// The alarms' programs written where their units run them, for a machine
/// with a desktop session: everyone's to run -- the broker runs as a user
/// of the moment, the service as each person -- and linked against the
/// image's own libraries (decision 0039), or the build stops here rather
/// than the session or the broker. Nothing for a machine without one;
/// programs handed for the one and missing for the other are the caller's
/// mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    alarms: Option<&Alarms<'_>>,
) -> Result<(), Error> {
    let alarms = match (config.desktop.is_some(), alarms) {
        (true, Some(alarms)) => alarms,
        (false, None) => return Ok(()),
        (desktop, _) => return Err(Error::Alarms(desktop)),
    };
    for (program, path, named) in [
        (alarms.wake, atomos_wake::serving::PROGRAM, "atomos-wake"),
        (alarms.service, ALARMS, "atomos-clocks-alarms"),
    ] {
        deliver::loadable(rootfs, program, named)?;
        rootfs
            .write(path, program, 0o755)
            .map_err(|error| Error::AlarmsLaid(Box::new(error)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The alarms' two programs, put into the image of a machine with a
    //! desktop session, where their units run them (decision 0138).

    use atomos_config::schema::desktop::ALARMS;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{Alarms, written};
    use crate::build::Error;

    /// A person, and a desktop session for her.
    const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                           desktop:\n  users: [ada]\n";

    /// The machine `gw` whose file is `source`, alone.
    fn on(source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("assembles")
    }

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand the others.
    fn program() -> Vec<u8> {
        let mut out = vec![0u8; 0x40];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out
    }

    #[test]
    fn a_desktop_session_carries_the_broker_and_the_alarm_service_for_everyone_to_run() {
        let wake = program();
        let mut service = program();
        service.push(0);
        let config = on(DESKTOP);
        let mut rootfs = Rootfs::new();
        let alarms = Alarms {
            wake: &wake,
            service: &service,
        };
        assert_eq!(
            format!("{alarms:?}"),
            "Alarms { wake: 64 bytes, service: 65 bytes }"
        );
        written(&config, &mut rootfs, Some(&alarms)).expect("written");
        for (path, program) in [(atomos_wake::serving::PROGRAM, &wake), (ALARMS, &service)] {
            assert_eq!(rootfs.read(path), Some(&program[..]));
            assert_eq!(
                rootfs.entries().get(&path[1..]).map(|entry| entry.mode),
                Some(0o755)
            );
        }
        // A machine without one carries neither.
        let mut rootfs = Rootfs::new();
        written(&on(""), &mut rootfs, None).expect("written");
        assert_eq!(rootfs.read(ALARMS), None);
    }

    #[test]
    fn a_build_handed_the_alarms_for_the_wrong_machine_is_refused() {
        let program = program();
        let alarms = Alarms {
            wake: &program,
            service: &program,
        };
        let handed = written(&on(""), &mut Rootfs::new(), Some(&alarms)).expect_err("handed");
        assert!(matches!(handed, Error::Alarms(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration has no desktop session, and the build was handed the alarms' \
             programs for it"
        );
        let missing = written(&on(DESKTOP), &mut Rootfs::new(), None).expect_err("none");
        assert!(matches!(missing, Error::Alarms(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration has a desktop session, and the build was handed no atomos-wake \
             and atomos-clocks-alarms for it"
        );
    }

    #[test]
    fn a_program_the_image_cannot_run_or_cannot_hold_is_refused() {
        let program = program();
        let unloadable = Alarms {
            wake: &program,
            service: b"no program",
        };
        assert!(matches!(
            written(&on(DESKTOP), &mut Rootfs::new(), Some(&unloadable)),
            Err(Error::Deliver(_))
        ));
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(ALARMS, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let alarms = Alarms {
            wake: &program,
            service: &program,
        };
        let refused = written(&on(DESKTOP), &mut rootfs, Some(&alarms)).expect_err("occupied");
        assert!(matches!(refused, Error::AlarmsLaid(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("the Clocks' alarms"),
            "{}",
            atomos_journal::said(&refused)
        );
    }
}
