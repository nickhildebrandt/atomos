// SPDX-License-Identifier: Apache-2.0

//! The recorder of each resume: a tracefs instance of the harness's own
//! ([`INSTANCE`]), made for one claim and taken away after it, which no
//! recording of anyone else's at tracefs's top shares a buffer, a clock or
//! an event with.
//!
//! [`Instance::made`] makes the instance -- taking away first one that a
//! run that did not end left behind -- and sets it up: its clock `boot`,
//! the clock that counts the time asleep, so that a sleep's events and its
//! resume's lie on one time line with the sleep between them; its buffer
//! ([`BUFFER_KIB`]); and its events ([`EVENTS`]), each added to the
//! instance's `set_event` by a write of its own, and DRM's blanks
//! ([`BLANKS`]) where the kernel offers them: a machine without a DRM driver
//! loaded has none, and its resumes are split all the same, saying that
//! their first frame was not recorded. Each cycle then
//! [`Recorder::begin`]s -- the buffer emptied, tracing on, the wall clock
//! marked -- and is [`Recorder::recorded`] after its resume: the wall
//! clock marked again, tracing off, the trace read whole. The two marks
//! ([`MARK`]) tie the boot clock to the wall clock the alarm and the
//! harness's return are measured by, each to within the moment between
//! reading the wall clock and writing the mark, a few microseconds.
//! [`Instance::removed`] takes the instance away, and its buffer with it.
//!
//! Each write to a file of tracefs is one `write(2)` of the whole value
//! ([`Machine::write`]); nothing runs another program.

use std::path::Path;

use crate::machine::{self, Machine};

/// Where the harness's instance is, under tracefs.
pub const INSTANCE: &str = "/sys/kernel/tracing/instances/atomos-hardware-harness";

/// The buffer per CPU, in KiB: room for one cycle's events many times over
/// -- the test laptop's lid cycle wrote 6,241, about 700 KB in all, most of
/// them devices' callbacks spread over twelve CPUs. tracefs takes it on
/// each CPU for the length of the claim: 48 MiB of memory on the test
/// laptop's twelve, 256 MiB on a machine of 64.
pub const BUFFER_KIB: u32 = 4_096;

/// The events enabled, as `set_event` names them: each step of a sleep
/// and a resume, and each device's power-management callback begun and
/// ended. A resume is split by them.
pub const EVENTS: [&str; 3] = [
    "power:suspend_resume",
    "power:device_pm_callback_start",
    "power:device_pm_callback_end",
];

/// The event of each blank DRM delivers to a client -- the first after the
/// resume being the display's first frame -- enabled where the kernel
/// offers it, which it does only with a DRM driver loaded.
pub const BLANKS: &str = "drm:drm_vblank_event";

/// Where the kernel lists [`BLANKS`] in the instance where it offers it.
pub(super) const BLANKS_OFFERED: &str = "events/drm/drm_vblank_event";

/// What a mark of the wall clock begins with; the nanoseconds since the
/// epoch follow it.
pub const MARK: &str = "hardware-harness wall-clock ";

/// What records each cycle's sleep and resume.
pub trait Recorder {
    /// A cycle's recording begun: the buffer emptied, tracing on and the
    /// wall clock `wall` marked.
    ///
    /// # Errors
    ///
    /// Where a file of the instance could not be written.
    fn begin(&mut self, wall: i64) -> Result<(), Error>;

    /// The cycle's recording ended: the wall clock `wall` marked, tracing
    /// stopped and the trace read whole.
    ///
    /// # Errors
    ///
    /// Where a file of the instance could not be written or read.
    fn recorded(&mut self, wall: i64) -> Result<String, Error>;

    /// Whether the display's blanks ([`BLANKS`]) are recorded.
    fn blanks(&self) -> bool;
}

/// Why the recorder failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The instance's directory could not be made.
    #[error("the tracefs instance {INSTANCE} could not be made")]
    Made(#[source] std::io::Error),
    /// The instance's directory could not be taken away.
    #[error("the tracefs instance {INSTANCE} could not be taken away")]
    Removed(#[source] std::io::Error),
    /// A file of the instance could not be written or read.
    #[error(transparent)]
    Machine(#[from] machine::Error),
}

/// The harness's tracefs instance on a machine.
#[derive(Debug)]
pub struct Instance {
    machine: Machine,
    /// Whether [`BLANKS`] is enabled.
    blanks: bool,
}

impl Instance {
    /// The instance made on `machine` and set up, its tracing off until a
    /// cycle begins.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] for one left behind that could not be taken away,
    /// [`Error::Made`] where it could not be made, and the first file that
    /// could not be written; an instance made and not set up is taken away
    /// again.
    pub fn made(machine: &Machine) -> Result<Self, Error> {
        Self::made_by(machine, |directory| std::fs::create_dir(directory))
    }

    /// The instance made on `machine` by `make`, which makes its
    /// directory as tracefs makes an instance's.
    pub(super) fn made_by(
        machine: &Machine,
        make: impl FnOnce(&Path) -> Result<(), std::io::Error>,
    ) -> Result<Self, Error> {
        let directory = machine.path(INSTANCE);
        if directory.exists() {
            std::fs::remove_dir(&directory).map_err(Error::Removed)?;
        }
        make(&directory).map_err(Error::Made)?;
        let mut instance = Self {
            machine: machine.clone(),
            blanks: false,
        };
        if let Err(error) = instance.set_up() {
            // The failure answered is the setting up's; the instance is
            // taken away for its effect, and the kernel takes everything
            // set in it away with it.
            let _removed = std::fs::remove_dir(&directory);
            return Err(error);
        }
        Ok(instance)
    }

    /// The instance's clock, buffer and events set, and the blanks where
    /// the kernel offers them.
    fn set_up(&mut self) -> Result<(), Error> {
        self.write("tracing_on", "0")?;
        self.write("trace_clock", "boot")?;
        self.write("buffer_size_kb", &BUFFER_KIB.to_string())?;
        self.blanks = self
            .machine
            .path(&format!("{INSTANCE}/{BLANKS_OFFERED}"))
            .is_dir();
        let blanks = self.blanks.then_some(BLANKS);
        for event in EVENTS.into_iter().chain(blanks) {
            // Appended: a write that truncates `set_event` first disables
            // every event the instance has.
            self.machine
                .append(&format!("{INSTANCE}/set_event"), event)?;
        }
        Ok(())
    }

    /// The instance taken away, with everything set in it.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where it could not be.
    pub fn removed(self) -> Result<(), Error> {
        std::fs::remove_dir(self.machine.path(INSTANCE)).map_err(Error::Removed)
    }

    /// `text` written to the instance's file `file`.
    fn write(&self, file: &str, text: &str) -> Result<(), Error> {
        Ok(self.machine.write(&format!("{INSTANCE}/{file}"), text)?)
    }
}

impl Recorder for Instance {
    fn begin(&mut self, wall: i64) -> Result<(), Error> {
        // Opened for writing and truncated, `trace` empties the buffer.
        self.write("trace", "")?;
        self.write("tracing_on", "1")?;
        self.write("trace_marker", &format!("{MARK}{wall}"))
    }

    fn recorded(&mut self, wall: i64) -> Result<String, Error> {
        self.write("trace_marker", &format!("{MARK}{wall}"))?;
        self.write("tracing_on", "0")?;
        Ok(self.machine.text(&format!("{INSTANCE}/trace"))?)
    }

    fn blanks(&self) -> bool {
        self.blanks
    }
}

#[cfg(test)]
mod tests {
    use super::{BLANKS, BLANKS_OFFERED, BUFFER_KIB, EVENTS, Error, INSTANCE, Instance, Recorder};
    use crate::machine::Machine;

    /// A tracefs whose instances are plain directories: what each write
    /// left in the instance is read back.
    fn tracefs(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/sys/kernel/tracing/instances")).expect("laid out");
        machine
    }

    #[test]
    fn a_made_instance_records_each_cycle_between_two_marks_of_the_wall_clock() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        // One left behind by a run that did not end is taken away and made
        // anew.
        std::fs::create_dir(machine.path(INSTANCE)).expect("left behind");
        let mut instance = Instance::made(&machine).expect("made");
        let text = |file: &str| machine.text(&format!("{INSTANCE}/{file}")).expect("read");
        assert_eq!(text("tracing_on"), "0");
        assert_eq!(text("trace_clock"), "boot");
        assert_eq!(text("buffer_size_kb"), BUFFER_KIB.to_string());
        // No DRM driver loaded: the blanks are left out, and said.
        assert_eq!(text("set_event"), EVENTS.concat());
        assert!(!instance.blanks());
        instance.begin(1_798_022_814_439_374_482).expect("begun");
        assert_eq!(text("tracing_on"), "1");
        assert_eq!(text("trace"), "");
        assert_eq!(
            text("trace_marker"),
            "hardware-harness wall-clock 1798022814439374482"
        );
        machine
            .write(&format!("{INSTANCE}/trace"), "# tracer: nop\n")
            .expect("traced");
        let recorded = instance.recorded(1_798_022_896_136_041_764).expect("read");
        assert_eq!(recorded, "# tracer: nop\n");
        assert_eq!(text("tracing_on"), "0");
        assert_eq!(
            text("trace_marker"),
            "hardware-harness wall-clock 1798022896136041764"
        );
        // The kernel takes an instance's files away with it; a plain
        // directory keeps them, and refuses -- as it refuses to be taken
        // away when left behind.
        let refused = instance.removed().expect_err("not empty");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the tracefs instance {INSTANCE} could not be taken away: Directory not empty (os error 39)"
            )
        );
        let refused = Instance::made(&machine).expect_err("left behind, not empty");
        assert!(matches!(refused, Error::Removed(_)), "{refused:?}");
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        std::fs::create_dir(machine.path(INSTANCE)).expect("made by hand");
        Instance {
            machine: machine.clone(),
            blanks: false,
        }
        .removed()
        .expect("taken away");
        assert!(!machine.path(INSTANCE).exists());
    }

    #[test]
    fn the_display_s_blanks_are_recorded_where_the_kernel_offers_them() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        // Made with the event the kernel lists where DRM is loaded.
        let instance = Instance::made_by(&machine, |made| {
            std::fs::create_dir_all(made.join(BLANKS_OFFERED))
        })
        .expect("made");
        assert!(instance.blanks());
        assert_eq!(
            machine
                .text(&format!("{INSTANCE}/set_event"))
                .expect("read"),
            format!("{}{BLANKS}", EVENTS.concat())
        );
    }

    #[test]
    fn an_instance_that_cannot_be_set_up_is_taken_away_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        // Made with a directory where its `tracing_on` is: its first write
        // is refused.
        let refused = Instance::made_by(&machine, |made| {
            std::fs::create_dir(made)?;
            std::fs::create_dir(made.join("tracing_on"))
        })
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            format!("{INSTANCE}/tracing_on could not be written: Is a directory (os error 21)")
        );
        // Taken away again: its `tracing_on` kept it from being, in a
        // plain directory, so the directory is what is left, and only it.
        assert_eq!(
            machine.names(INSTANCE),
            ["tracing_on"],
            "nothing set after the refusal"
        );
        let refused =
            Instance::made(&Machine::under(directory.path().join("none"))).expect_err("no tracefs");
        assert!(matches!(refused, Error::Made(_)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            format!("the tracefs instance {INSTANCE} could not be made")
        );
        let mut instance = Instance {
            machine: Machine::under(directory.path().join("none")),
            blanks: false,
        };
        assert!(instance.begin(0).is_err());
        assert!(instance.recorded(0).is_err());
    }
}
