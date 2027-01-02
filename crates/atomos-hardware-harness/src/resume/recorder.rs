// SPDX-License-Identifier: Apache-2.0

//! The recorder of each sleep and its resume: a tracefs instance of the
//! harness's own ([`INSTANCE`]), made for one claim and taken away after
//! it, which no recording of anyone else's at tracefs's top shares a
//! buffer, a clock or an event with.
//!
//! [`Instance::made`] makes the instance -- taking away first one that a
//! run that did not end left behind -- and sets it up: its clock `boot`,
//! the clock that counts the time asleep, so that a sleep's events and its
//! resume's lie on one time line with the sleep between them; its buffer
//! ([`BUFFER_KIB`]); and its events ([`EVENTS`]), each added to the
//! instance's `set_event` by a write of its own, and DRM's blanks
//! ([`BLANKS`]) where the kernel offers them: a machine without a DRM driver
//! loaded has none, and its resumes are split all the same, saying that
//! their first frame was not recorded.
//!
//! A claim whose sleep logind begins -- `lid` -- has the closing recorded
//! too ([`Span::Closing`]), so that it can be split into its phases
//! (`crate::closing`), in a second instance of the harness's own
//! ([`CLOSING_INSTANCE`]) with a buffer of its own, so that however many
//! events the closing's trace takes, the resume's trace loses none of its:
//! each step of the sleep; systemd-sleep's start, filtered in the kernel to
//! that program alone ([`SLEEP_PROGRAM`]); each control group's freeze and
//! its frozen state; and each switch of a task into an uninterruptible
//! sleep, filtered in the kernel to those ([`UNINTERRUPTIBLE`], the `D` the
//! scheduler reports for an uninterruptible and a killable wait alike),
//! with the kernel stack a `stacktrace` trigger of the same filter records
//! after it ([`CLOSING`]). An idle kernel thread's wait (`TASK_IDLE`) is
//! reported as `I` and is not recorded. Its frames are named by symbol
//! alone, whatever the top instance's options say. Where the kernel offers
//! one of them not, the closing is not recorded, and the claim says which
//! ([`Error::Unoffered`]); where its instance cannot be set up or begun,
//! the closing is not recorded and the claim says why
//! ([`Error::Unrecorded`]): the resume is recorded all the same.
//!
//! Each cycle then [`Recorder::begin`]s in every instance -- the buffer
//! emptied, tracing on, the wall clock read and marked -- and is
//! [`Recorder::recorded`] after its resume, and its closing
//! [`Recorder::closing`]: the wall clock marked again, tracing off, the
//! trace read whole. The two marks ([`MARK`]) tie the boot clock to the
//! wall clock the lid, the alarm and the harness's return are measured by,
//! each to within the moment between reading the wall clock and writing
//! the mark, a few microseconds: the wall clock is read for each
//! instance's first mark after its buffer is emptied, which waits for
//! every CPU to leave it. [`Instance::removed`] takes the instances away,
//! and their buffers, filters and trigger with them.
//!
//! Each write to a file of tracefs is one `write(2)` of the whole value
//! ([`Machine::write`]); nothing runs another program.

use std::path::Path;

use crate::machine::{self, Machine};

/// Where the harness's instance is, under tracefs.
pub const INSTANCE: &str = "/sys/kernel/tracing/instances/atomos-hardware-harness";

/// Where the harness's instance that records a closing is, under tracefs.
pub const CLOSING_INSTANCE: &str = "/sys/kernel/tracing/instances/atomos-hardware-harness-closing";

/// The buffer on each CPU of each instance, in KiB: room for one cycle's
/// events many times over -- the test laptop's lid cycle wrote 6,241,
/// about 700 KB in all, most of them devices' callbacks spread over twelve
/// CPUs. tracefs takes it on each CPU for the length of the claim: 48 MiB
/// of memory on the test laptop's twelve, 256 MiB on a machine of 64, and
/// as much again for a closing's instance.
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

/// The events a closing's instance enables, as `set_event` names them:
/// each step of the sleep, systemd-sleep's start, each control group's
/// freeze and its frozen state, and each uninterruptible switch (Linux
/// 6.12, `include/trace/events/power.h`, `sched.h` and `cgroup.h`).
pub const CLOSING: [&str; 5] = [
    "power:suspend_resume",
    "sched:sched_process_exec",
    "cgroup:cgroup_freeze",
    "cgroup:cgroup_notify_frozen",
    "sched:sched_switch",
];

/// The program whose start the closing's trace records: logind's sleep
/// runs it, as `systemd-suspend.service`'s command.
pub const SLEEP_PROGRAM: &str = "systemd-sleep";

/// The filter of the switches recorded and of the trigger that records
/// their stacks: a task gone into an uninterruptible or killable sleep,
/// which the scheduler reports as the state's second bit.
pub const UNINTERRUPTIBLE: &str = "prev_state == 2";

/// What a claim's recorder records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Span {
    /// The sleep and its resume: [`EVENTS`] and [`BLANKS`].
    Resume,
    /// Also the closing before the sleep, in an instance of its own:
    /// [`CLOSING`], where the kernel offers each of them.
    Closing,
}

/// What a mark of the wall clock begins with; the nanoseconds since the
/// epoch follow it.
pub const MARK: &str = "hardware-harness wall-clock ";

/// What records each cycle's sleep, its resume and its closing.
pub trait Recorder {
    /// A cycle's recording begun: each buffer emptied, tracing on and the
    /// wall clock, read by `wall` after the buffer is emptied, marked.
    ///
    /// # Errors
    ///
    /// Where a file of the resume's instance could not be written; the
    /// closing's that could not be is said by [`Recorder::closing`].
    fn begin(&mut self, wall: &mut dyn FnMut() -> i64) -> Result<(), Error>;

    /// The cycle's recording of its sleep and resume ended: the wall clock
    /// `wall` marked, tracing stopped and the trace read whole.
    ///
    /// # Errors
    ///
    /// Where a file of the instance could not be written or read.
    fn recorded(&mut self, wall: i64) -> Result<String, Error>;

    /// The cycle's recording of its closing ended as
    /// [`Recorder::recorded`] ends the resume's.
    ///
    /// # Errors
    ///
    /// [`Error::Unasked`] where the claim's [`Span`] records no closing,
    /// [`Error::Unoffered`] where the kernel offers an event of it not,
    /// [`Error::Unrecorded`] where its instance could not be set up or
    /// begun, and a file of the closing's instance that could not be
    /// written or read.
    fn closing(&mut self, wall: i64) -> Result<String, Error>;

    /// Whether the display's blanks ([`BLANKS`]) are recorded.
    fn blanks(&self) -> bool;
}

atomos_error::error! {
    /// Why the recorder failed.
    #[derive(Debug)]
    pub enum Error {
        /// An instance's directory could not be made.
        #[error("the tracefs instance {instance} could not be made")]
        Made {
            /// The instance.
            instance: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// An instance's directory could not be taken away.
        #[error("the tracefs instance {instance} could not be taken away")]
        Removed {
            /// The instance.
            instance: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file of an instance could not be written or read.
        #[error(transparent)]
        Machine(#[from] machine::Error),
        /// The claim's span records no closing.
        #[error("the claim records no closing")]
        Unasked,
        /// The kernel offers an event of the closing's not, so none was
        /// recorded.
        #[error("the kernel offers no {0}, so the closing was not recorded")]
        Unoffered(&'static str),
        /// The closing's instance could not be set up or begun, as said.
        #[error("its instance failed, so the closing was not recorded: {0}")]
        Unrecorded(String),
    }
}

/// Whether the closing is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Closing {
    /// The claim's span holds none.
    Unasked,
    /// The kernel offers the event named not.
    Unoffered(&'static str),
    /// Its instance failed, as said.
    Unrecorded(String),
    /// It is, in [`CLOSING_INSTANCE`].
    Recorded,
}

/// The harness's tracefs instances on a machine.
#[derive(Debug)]
pub struct Instance {
    machine: Machine,
    /// Whether [`BLANKS`] is enabled.
    blanks: bool,
    /// Whether the closing is recorded.
    closing: Closing,
}

impl Instance {
    /// The instances made on `machine` and set up to record `span`, their
    /// tracing off until a cycle begins.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] for one left behind that could not be taken away,
    /// [`Error::Made`] where the resume's could not be made, and the first
    /// file of it that could not be written; instances made and not set up
    /// are taken away again. The closing's that could not be made or set
    /// up is taken away and said by [`Recorder::closing`].
    pub fn made(machine: &Machine, span: Span) -> Result<Self, Error> {
        Self::made_by(machine, span, |directory| std::fs::create_dir(directory))
    }

    /// The instances made on `machine` by `make`, which makes each
    /// directory as tracefs makes an instance's, set up to record `span`.
    pub(crate) fn made_by(
        machine: &Machine,
        span: Span,
        make: impl Fn(&Path) -> Result<(), std::io::Error>,
    ) -> Result<Self, Error> {
        let mut instance = Self {
            machine: machine.clone(),
            blanks: false,
            closing: Closing::Unasked,
        };
        // A closing's instance a run that did not end left behind holds its
        // buffer until it is taken away, whatever this claim records.
        instance.left_behind_removed(CLOSING_INSTANCE)?;
        instance.left_behind_removed(INSTANCE)?;
        make(&machine.path(INSTANCE)).map_err(|source| Error::Made {
            instance: INSTANCE,
            source,
        })?;
        if let Err(error) = instance.set_up() {
            // The failure answered is the setting up's; the instance is
            // taken away for its effect, and the kernel takes everything
            // set in it away with it.
            let _removed = std::fs::remove_dir(machine.path(INSTANCE));
            return Err(error);
        }
        if span == Span::Closing
            && let Err(error) = instance.closing_set_up(&make)
        {
            instance.unrecorded(&error);
        }
        Ok(instance)
    }

    /// `instance`, where a run that did not end left it behind, taken away.
    fn left_behind_removed(&self, instance: &'static str) -> Result<(), Error> {
        let directory = self.machine.path(instance);
        if directory.exists() {
            std::fs::remove_dir(&directory)
                .map_err(|source| Error::Removed { instance, source })?;
        }
        Ok(())
    }

    /// The instance's clock, buffer and events set, and the blanks where
    /// the kernel offers them.
    fn set_up(&mut self) -> Result<(), Error> {
        self.started(INSTANCE)?;
        self.blanks = self.offers(BLANKS_OFFERED);
        let blanks = self.blanks.then_some(BLANKS);
        for event in EVENTS.into_iter().chain(blanks) {
            self.enabled(INSTANCE, event)?;
        }
        Ok(())
    }

    /// The closing's instance made by `make` and set up where the kernel
    /// offers every event of [`CLOSING`]: its clock and buffer as the
    /// resume's, its filters and the stacks' trigger set before its events
    /// are enabled.
    fn closing_set_up(
        &mut self,
        make: &impl Fn(&Path) -> Result<(), std::io::Error>,
    ) -> Result<(), Error> {
        if let Some(event) = CLOSING
            .into_iter()
            .find(|event| !self.offers(&offered(event)))
        {
            self.closing = Closing::Unoffered(event);
            return Ok(());
        }
        make(&self.machine.path(CLOSING_INSTANCE)).map_err(|source| Error::Made {
            instance: CLOSING_INSTANCE,
            source,
        })?;
        self.closing = Closing::Recorded;
        self.started(CLOSING_INSTANCE)?;
        // An instance takes the top instance's options: its frames are named
        // by their symbols alone, as the split reads them.
        self.write(CLOSING_INSTANCE, "options/sym-offset", "0")?;
        self.write(CLOSING_INSTANCE, "options/sym-addr", "0")?;
        self.write(
            CLOSING_INSTANCE,
            "events/sched/sched_process_exec/filter",
            &format!("filename ~ \"*/{SLEEP_PROGRAM}\""),
        )?;
        self.write(
            CLOSING_INSTANCE,
            "events/sched/sched_switch/filter",
            UNINTERRUPTIBLE,
        )?;
        self.write(
            CLOSING_INSTANCE,
            "events/sched/sched_switch/trigger",
            &format!("stacktrace if {UNINTERRUPTIBLE}"),
        )?;
        for event in CLOSING {
            self.enabled(CLOSING_INSTANCE, event)?;
        }
        Ok(())
    }

    /// The closing not recorded because of `error`: its instance taken away
    /// for its effect -- the failure kept is `error` -- and the error kept
    /// for [`Recorder::closing`] to say.
    fn unrecorded(&mut self, error: &Error) {
        let _removed = std::fs::remove_dir(self.machine.path(CLOSING_INSTANCE));
        self.closing = Closing::Unrecorded(atomos_error::said(error));
    }

    /// `instance`'s tracing off, its clock `boot` and its buffer
    /// [`BUFFER_KIB`].
    fn started(&self, instance: &str) -> Result<(), Error> {
        self.write(instance, "tracing_on", "0")?;
        self.write(instance, "trace_clock", "boot")?;
        self.write(instance, "buffer_size_kb", &BUFFER_KIB.to_string())
    }

    /// `event` enabled in `instance`: appended, as a write that truncates
    /// `set_event` first disables every event the instance has.
    fn enabled(&self, instance: &str, event: &str) -> Result<(), Error> {
        Ok(self
            .machine
            .append(&format!("{instance}/set_event"), event)?)
    }

    /// Whether the kernel lists the event at `listed` --
    /// `events/<system>/<event>` -- in the harness's instance.
    fn offers(&self, listed: &str) -> bool {
        self.machine.path(&format!("{INSTANCE}/{listed}")).is_dir()
    }

    /// The instances taken away, with everything set in them.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] for the first that could not be; the other is
    /// taken away all the same.
    pub fn removed(self) -> Result<(), Error> {
        let removed = |instance: &'static str| {
            std::fs::remove_dir(self.machine.path(instance))
                .map_err(|source| Error::Removed { instance, source })
        };
        // A closing's instance that failed was taken away then, unless that
        // was refused too: it is tried again.
        let closing = match self.closing {
            Closing::Recorded => removed(CLOSING_INSTANCE),
            Closing::Unrecorded(_) if self.machine.path(CLOSING_INSTANCE).exists() => {
                removed(CLOSING_INSTANCE)
            }
            Closing::Unasked | Closing::Unoffered(_) | Closing::Unrecorded(_) => Ok(()),
        };
        let resume = removed(INSTANCE);
        closing.and(resume)
    }

    /// `text` written to `instance`'s file `file`.
    fn write(&self, instance: &str, file: &str, text: &str) -> Result<(), Error> {
        Ok(self.machine.write(&format!("{instance}/{file}"), text)?)
    }

    /// `instance`'s buffer emptied, its tracing on and the wall clock, read
    /// by `wall` then, marked.
    fn begun(&self, instance: &str, wall: &mut dyn FnMut() -> i64) -> Result<(), Error> {
        // Opened for writing and truncated, `trace` empties the buffer,
        // waiting for every CPU to leave it: the wall clock is read after.
        self.write(instance, "trace", "")?;
        self.write(instance, "tracing_on", "1")?;
        self.write(instance, "trace_marker", &format!("{MARK}{}", wall()))
    }

    /// `instance`'s recording ended at `wall` and its trace read.
    fn ended(&self, instance: &str, wall: i64) -> Result<String, Error> {
        self.write(instance, "trace_marker", &format!("{MARK}{wall}"))?;
        self.write(instance, "tracing_on", "0")?;
        Ok(self.machine.text(&format!("{instance}/trace"))?)
    }
}

impl Recorder for Instance {
    fn begin(&mut self, wall: &mut dyn FnMut() -> i64) -> Result<(), Error> {
        self.begun(INSTANCE, wall)?;
        if self.closing == Closing::Recorded
            && let Err(error) = self.begun(CLOSING_INSTANCE, wall)
        {
            self.unrecorded(&error);
        }
        Ok(())
    }

    fn recorded(&mut self, wall: i64) -> Result<String, Error> {
        self.ended(INSTANCE, wall)
    }

    fn closing(&mut self, wall: i64) -> Result<String, Error> {
        match self.closing {
            Closing::Recorded => self.ended(CLOSING_INSTANCE, wall),
            Closing::Unasked => Err(Error::Unasked),
            Closing::Unoffered(event) => Err(Error::Unoffered(event)),
            Closing::Unrecorded(ref said) => Err(Error::Unrecorded(said.clone())),
        }
    }

    fn blanks(&self) -> bool {
        self.blanks
    }
}

/// Where the kernel lists `event` -- `<system>:<event>`, as `set_event`
/// names it -- in an instance: `events/<system>/<event>`.
pub(crate) fn offered(event: &str) -> String {
    format!("events/{}", event.replacen(':', "/", 1))
}

#[cfg(test)]
mod tests {
    use super::{
        BLANKS, BLANKS_OFFERED, BUFFER_KIB, CLOSING, CLOSING_INSTANCE, Closing, EVENTS, Error,
        INSTANCE, Instance, Recorder, Span, offered,
    };
    use crate::machine::Machine;

    /// A tracefs whose instances are plain directories: what each write
    /// left in the instance is read back.
    fn tracefs(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/sys/kernel/tracing/instances")).expect("laid out");
        machine
    }

    /// An instance's directory made as a kernel with every event of the
    /// closing's makes one: each listed, and its options.
    fn offering(made: &std::path::Path) -> Result<(), std::io::Error> {
        std::fs::create_dir_all(made.join("options"))?;
        for event in CLOSING {
            std::fs::create_dir_all(made.join(offered(event)))?;
        }
        Ok(())
    }

    #[test]
    fn a_made_instance_records_each_cycle_between_two_marks_of_the_wall_clock() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        // Each left behind by a run that did not end is taken away, and the
        // harness's made anew.
        std::fs::create_dir(machine.path(INSTANCE)).expect("left behind");
        std::fs::create_dir(machine.path(CLOSING_INSTANCE)).expect("left behind");
        let mut instance = Instance::made(&machine, Span::Resume).expect("made");
        assert!(!machine.path(CLOSING_INSTANCE).exists());
        let text = |file: &str| machine.text(&format!("{INSTANCE}/{file}")).expect("read");
        assert_eq!(text("tracing_on"), "0");
        assert_eq!(text("trace_clock"), "boot");
        assert_eq!(text("buffer_size_kb"), BUFFER_KIB.to_string());
        // No DRM driver loaded: the blanks are left out, and said.
        assert_eq!(text("set_event"), EVENTS.concat());
        assert!(!instance.blanks());
        instance
            .begin(&mut || 1_798_022_814_439_374_482)
            .expect("begun");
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
        // A claim of the resume alone records no closing, and says so.
        let unasked = instance.closing(0).expect_err("unasked");
        assert!(matches!(unasked, Error::Unasked), "{unasked:?}");
        assert_eq!(unasked.to_string(), "the claim records no closing");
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
        let refused = Instance::made(&machine, Span::Resume).expect_err("left behind, not empty");
        assert!(
            matches!(
                refused,
                Error::Removed {
                    instance: INSTANCE,
                    ..
                }
            ),
            "{refused:?}"
        );
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        std::fs::create_dir(machine.path(INSTANCE)).expect("made by hand");
        Instance {
            machine: machine.clone(),
            blanks: false,
            closing: Closing::Unasked,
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
        let instance = Instance::made_by(&machine, Span::Resume, |made| {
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
    fn a_closing_is_recorded_in_its_own_instance_with_its_filters_and_its_stacks_trigger() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        let text = |file: &str| {
            machine
                .text(&format!("{CLOSING_INSTANCE}/{file}"))
                .expect("read")
        };
        let mut instance = Instance::made_by(&machine, Span::Closing, offering).expect("made");
        // The resume's instance enables the resume's events alone.
        assert_eq!(
            machine
                .text(&format!("{INSTANCE}/set_event"))
                .expect("read"),
            EVENTS.concat()
        );
        assert_eq!(text("tracing_on"), "0");
        assert_eq!(text("trace_clock"), "boot");
        assert_eq!(text("buffer_size_kb"), BUFFER_KIB.to_string());
        assert_eq!(text("set_event"), CLOSING.concat());
        assert_eq!(
            text("events/sched/sched_process_exec/filter"),
            "filename ~ \"*/systemd-sleep\""
        );
        assert_eq!(text("events/sched/sched_switch/filter"), "prev_state == 2");
        assert_eq!(
            text("events/sched/sched_switch/trigger"),
            "stacktrace if prev_state == 2"
        );
        assert_eq!(text("options/sym-offset"), "0");
        assert_eq!(text("options/sym-addr"), "0");
        assert_eq!(
            offered("cgroup:cgroup_notify_frozen"),
            "events/cgroup/cgroup_notify_frozen"
        );
        // Each cycle begins and ends in both, between two marks; each
        // instance's first mark is of the wall clock read after its buffer
        // was emptied.
        let mut wall = 16;
        instance
            .begin(&mut || {
                wall += 1;
                wall
            })
            .expect("begun");
        assert_eq!(text("tracing_on"), "1");
        assert_eq!(
            machine
                .text(&format!("{INSTANCE}/trace_marker"))
                .expect("read"),
            "hardware-harness wall-clock 17"
        );
        assert_eq!(text("trace_marker"), "hardware-harness wall-clock 18");
        machine
            .write(&format!("{CLOSING_INSTANCE}/trace"), "# closing\n")
            .expect("traced");
        assert_eq!(instance.closing(42).expect("read"), "# closing\n");
        assert_eq!(text("tracing_on"), "0");
        assert_eq!(text("trace_marker"), "hardware-harness wall-clock 42");
        // Both taken away: here, plain directories, the closing's refuses
        // first and the resume's is tried all the same.
        let refused = instance.removed().expect_err("not empty");
        assert!(
            matches!(
                refused,
                Error::Removed {
                    instance: CLOSING_INSTANCE,
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_kernel_that_offers_an_event_of_the_closing_not_records_no_closing_and_says_which() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        let mut instance = Instance::made_by(&machine, Span::Closing, |made| {
            for event in CLOSING
                .into_iter()
                .filter(|event| !event.ends_with("frozen"))
            {
                std::fs::create_dir_all(made.join(offered(event)))?;
            }
            Ok(())
        })
        .expect("made");
        assert!(!machine.path(CLOSING_INSTANCE).exists());
        instance.begin(&mut || 17).expect("begun");
        let unoffered = instance.closing(42).expect_err("unoffered");
        assert!(
            matches!(unoffered, Error::Unoffered("cgroup:cgroup_notify_frozen")),
            "{unoffered:?}"
        );
        assert_eq!(
            unoffered.to_string(),
            "the kernel offers no cgroup:cgroup_notify_frozen, so the closing was not recorded"
        );
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        std::fs::create_dir(machine.path(INSTANCE)).expect("made by hand");
        instance.removed().expect("taken away");
    }

    #[test]
    fn an_instance_that_cannot_be_set_up_is_taken_away_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        // Made with a directory where its `tracing_on` is: its first write
        // is refused.
        let refused = Instance::made_by(&machine, Span::Resume, |made| {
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
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        let refused = Instance::made(&Machine::under(directory.path().join("none")), Span::Resume)
            .expect_err("no tracefs");
        assert!(
            matches!(
                refused,
                Error::Made {
                    instance: INSTANCE,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            format!("the tracefs instance {INSTANCE} could not be made")
        );
        let mut instance = Instance {
            machine: Machine::under(directory.path().join("none")),
            blanks: false,
            closing: Closing::Recorded,
        };
        assert!(instance.begin(&mut || 0).is_err());
        assert!(instance.recorded(0).is_err());
        assert!(instance.closing(0).is_err());
    }

    #[test]
    fn a_closing_s_instance_that_cannot_be_made_set_up_or_begun_leaves_the_resume_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = tracefs(directory.path());
        // The closing's instance that cannot be made, set up or begun is
        // taken away, and said for the closing: the resume is recorded all
        // the same.
        let mut instance = Instance::made_by(&machine, Span::Closing, |made| {
            if made.ends_with("atomos-hardware-harness-closing") {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            offering(made)
        })
        .expect("made");
        assert!(!machine.path(CLOSING_INSTANCE).exists());
        instance.begin(&mut || 17).expect("begun");
        let unrecorded = instance.closing(42).expect_err("unrecorded");
        assert!(matches!(unrecorded, Error::Unrecorded(_)), "{unrecorded:?}");
        assert_eq!(
            unrecorded.to_string(),
            format!(
                "its instance failed, so the closing was not recorded: the tracefs instance \
                 {CLOSING_INSTANCE} could not be made: permission denied"
            )
        );
        // Taken away: here a plain directory, which holds the files written.
        let refused = instance.removed().expect_err("not empty");
        assert!(
            matches!(
                refused,
                Error::Removed {
                    instance: INSTANCE,
                    ..
                }
            ),
            "{refused:?}"
        );
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        let mut instance = Instance::made_by(&machine, Span::Closing, |made| {
            offering(made)?;
            if made.ends_with("atomos-hardware-harness-closing") {
                std::fs::create_dir(made.join("trace_clock"))?;
            }
            Ok(())
        })
        .expect("made");
        assert_eq!(
            instance.closing(42).expect_err("unrecorded").to_string(),
            format!(
                "its instance failed, so the closing was not recorded: \
                 {CLOSING_INSTANCE}/trace_clock could not be written: Is a directory (os error \
                 21)"
            )
        );
        // Here a plain directory, which holds the files written, it was not
        // taken away then: it is tried again, and refuses again.
        let refused = instance.removed().expect_err("not empty");
        assert!(
            matches!(
                refused,
                Error::Removed {
                    instance: CLOSING_INSTANCE,
                    ..
                }
            ),
            "{refused:?}"
        );
        std::fs::remove_dir_all(machine.path(INSTANCE)).expect("emptied");
        std::fs::remove_dir_all(machine.path(CLOSING_INSTANCE)).expect("emptied");
        let mut instance = Instance::made_by(&machine, Span::Closing, |made| {
            offering(made)?;
            if made.ends_with("atomos-hardware-harness-closing") {
                std::fs::create_dir(made.join("trace"))?;
            }
            Ok(())
        })
        .expect("made");
        instance.begin(&mut || 17).expect("the resume's begun");
        assert_eq!(
            instance.closing(42).expect_err("unrecorded").to_string(),
            format!(
                "its instance failed, so the closing was not recorded: \
                 {CLOSING_INSTANCE}/trace could not be written: Is a directory (os error 21)"
            )
        );
    }
}
