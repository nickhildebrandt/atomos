// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-update, the updater: what an administrator reads
//! the morning after -- a version written or refused, a trial fallen back,
//! the minimum version raised or held -- and what each of its modes met.

use super::declaration::messages;

messages! {
    /// The program was started with arguments that name none of its modes.
    MODE_UNKNOWN = {
        id: "update-mode-unknown",
        message_id: 0x1b41_815a_cf0d_493f_b0c8_4d67_5022_ba7b,
        kind: Operational,
        category: Build,
        title: "The updater was started in no mode it has",
        explanation: "atomos-update was started with arguments that name none of its modes, \
                      and did nothing. The entry says the arguments and the modes it is \
                      started in by its units, by udev and by a person.",
        remedy: "Start it as the entry says. Where a unit of atomos's started it so, the \
                 image and the program are of different builds: install the machine's \
                 image again.",
        finding: None,
    };

    /// What a mode answers its caller on its standard output could not be
    /// written there.
    ANSWER_NOT_WRITTEN = {
        id: "update-answer-not-written",
        message_id: 0xc122_0135_24f5_49eb_be9c_e74f_f286_e443,
        kind: Operational,
        category: Reliability,
        title: "The updater's answer could not be written",
        explanation: "A mode of atomos-update could not write its answer to whoever asked: \
                      the velocity brake's counts, a device's link for udev, the count the \
                      minimum is raised to, the machine's report, or the verdict on a push \
                      to the administrator's command. The entry says which, and what the \
                      system said. At the error level the answer was for a unit or for \
                      udev, which go without it; at the warning level it was for a \
                      command that went before it was written, and the work is done \
                      all the same.",
        remedy: "At the warning level nothing: the command that asked says the \
                 connection was cut. At the error level, see why the standard output \
                 the unit or udev reads was closed or full.",
        finding: None,
    };

    /// The writer or the receiver was started with no connection it can
    /// hold as its standard input.
    CONNECTION_UNUSABLE = {
        id: "update-connection-unusable",
        message_id: 0x2478_fd0d_27a2_4b1a_831f_0226_3fb3_e47b,
        kind: Operational,
        category: Reliability,
        title: "A push's connection could not be held",
        explanation: "The writer of a push or the receiver is started by systemd for a \
                      connection it accepted, as its standard input, and could not hold \
                      it as a socket; nothing was read or written. The entry says what \
                      the system said, such as too many files open.",
        remedy: "Where the process ran out of descriptors, see what holds them; a \
                 program started by hand rather than by its socket unit has no \
                 connection to hold.",
        finding: None,
    };

    /// The machine's hardware was not read or not recorded for the writer.
    HARDWARE_UNRECORDED = {
        id: "hardware-unrecorded",
        message_id: 0x0d88_4038_3c2b_4f54_9290_5973_e211_a4de,
        kind: Operational,
        category: Hardware,
        title: "The machine's hardware is not on record for the writer",
        explanation: "The hardware the machine has -- its processor's capabilities, its \
                      memory, disks and network ports -- could not be read or recorded by \
                      atomos-update-hardware.service, whose unit then fails, or the writer \
                      could not read the record. A version written is then held to nothing \
                      the machine has, and written past whatever more it asks of it \
                      (decision 0099). The entry says why it was not read.",
        remedy: "See the unit atomos-update-hardware.service and `atomos doctor` on the \
                 machine, and mend what they say; the unit records the hardware again at its \
                 next start.",
        finding: None,
    };

    /// The machine's hardware was read and recorded for the writer.
    HARDWARE_RECORDED = {
        id: "hardware-recorded",
        message_id: 0xb01c_1cd2_084c_460e_b1e9_e54e_c844_94fe,
        kind: Information,
        category: Build,
        title: "The machine's hardware is recorded for the writer",
        explanation: "atomos-update-hardware.service read the hardware the machine has and \
                      recorded it for the writer, which holds every version pushed to what \
                      it needs. The entry says the memory, the processors, the disks and \
                      the wired ports read.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Secure Boot is off or in setup mode in the machine's firmware.
    SECURE_BOOT_OFF = {
        id: "secure-boot-off",
        message_id: 0x2ca2_d309_854a_4d2e_a167_87c3_12f1_fe8e,
        kind: Operational,
        category: Security,
        title: "Secure Boot is not enforced by the firmware",
        explanation: "atomos-update-hardware.service read the firmware's Secure Boot state \
                      as off or in setup mode at this start, and its unit fails. Updates \
                      are written all the same, as refusing them would leave the machine \
                      unpatched.",
        remedy: "Turn Secure Boot on in the firmware settings, with the platform key \
                 enrolled.",
        finding: Some("secure-boot-not-enforced"),
    };

    /// The machine is short of the floor its configuration holds it to, which
    /// the image carries.
    HARDWARE_BELOW_FLOOR = {
        id: "hardware-below-floor",
        message_id: 0xd64f_b2ae_682b_4e02_b15d_81c8_40b2_df11,
        kind: Operational,
        category: Hardware,
        title: "The machine is short of the floor its configuration holds it to",
        explanation: "atomos-update-hardware.service held the machine as read to the floor \
                      the configuration alone holds it to -- the Management Plane's \
                      machine's memory and its local NVMe disk, and nothing on any other \
                      machine -- which the image carries, signed with it, in \
                      /etc/atomos/hardware-floor (decision 0099), and the machine is short \
                      of it: it runs below what it was declared for. The unit fails and says \
                      so at every start; no update is refused for it. The entry names the \
                      shortfall.",
        remedy: "Give the machine what it lacks, or run what it carries on another machine. \
                 Where `atomos doctor` reads the machine otherwise than it is, report the \
                 misreading as a fault of atomos.",
        finding: Some("below-image-minimum"),
    };

    /// A version written recommends more of the machine than it has.
    HARDWARE_BELOW_RECOMMENDED = {
        id: "update-recommends-more",
        message_id: 0xd655_7eef_c97f_41e7_b17e_1eda_1357_cc9c,
        kind: Operational,
        category: Hardware,
        title: "An update recommends more than the machine has",
        explanation: "The version written recommends more of the machine than it has in \
                      one dimension -- memory, processors, disks or ports -- and was \
                      written all the same: the machine has what it needs at the minimum, \
                      and the version runs. The entry names the version and the dimension.",
        remedy: "Give the machine what the version recommends, or acknowledge the finding \
                 of that dimension in the machine's configuration: below-recommended-memory, \
                 below-recommended-processors, below-recommended-disks or \
                 below-recommended-ports.",
        finding: None,
    };

    /// The floor the image carries could not be read: the machine is held to
    /// no floor.
    HARDWARE_FLOOR_UNREAD = {
        id: "hardware-floor-unread",
        message_id: 0xc86a_2a40_4c77_4caf_82a2_0fc6_bfba_6b79,
        kind: Operational,
        category: Hardware,
        title: "The floor the image carries could not be read",
        explanation: "atomos-update-hardware.service recorded the machine's hardware and \
                      could not read the floor its configuration holds it to, which the \
                      image carries in /etc/atomos/hardware-floor (decision 0099): the \
                      machine is held to no floor on this start, and the unit fails. The \
                      entry says why.",
        remedy: "The floor is signed with the image, so a floor that does not read is a fault \
                 of its build: see the file the entry names and `atomos doctor`, and report \
                 it.",
        finding: None,
    };

    /// The reasons to start the machine again an earlier run left could not
    /// be taken away.
    RESTART_REASONS_NOT_CLEARED = {
        id: "restart-reasons-not-cleared",
        message_id: 0xa32f_a824_2176_45d3_b153_e6d4_333c_9595,
        kind: Operational,
        category: Reliability,
        title: "An earlier reason to start the machine again was not taken away",
        explanation: "The trial's unit, which decides whether the machine starts again into \
                      the version before, takes away first the reason an earlier run of it \
                      left in /run/atomos-update-restart, and could not: it decided \
                      nothing, and its unit failed. The entry says what the system said.",
        remedy: "See why /run/atomos-update-restart cannot be written; the unit that \
                 starts the machine again acts on what is left there.",
        finding: None,
    };

    /// The reason to start the machine again could not be left.
    RESTART_NOT_LEFT = {
        id: "restart-reason-not-left",
        message_id: 0x32b8_63f4_4580_4e64_bf06_4b5f_a106_a389,
        kind: Operational,
        category: Reliability,
        title: "The machine is not started again",
        explanation: "atomos-update decided that the machine starts again -- into a version \
                      it wrote, or for a trial whose boot did not complete -- and could \
                      not leave the reason for the unit that starts it again. A version \
                      written is in place, and starts at the machine's next start; a \
                      trial is decided again at its next run. The entry names the \
                      version and what the system said.",
        remedy: "See why /run/atomos-update-restart cannot be written, and start the \
                 machine again by hand where it is to start the version now.",
        finding: None,
    };

    /// A version on trial did not complete its boot: the machine starts
    /// again, a try counted off.
    TRIAL_FALL_BACK = {
        id: "trial-fall-back",
        message_id: 0x1456_637a_b9f5_4113_9f9f_bfc4_9ab0_33c5,
        kind: Operational,
        category: Reliability,
        title: "A version on trial did not complete its boot",
        explanation: "The version that runs is on trial, and its boot did not complete \
                      within the trial window, or a check of the boot's assessment failed \
                      for good: the machine starts again, a try counted off, into this \
                      version's next try or the version before it.",
        remedy: "Read the entries of this boot before this one: the failed unit says why \
                 the version did not complete its boot. Publish a version that mends it.",
        finding: None,
    };

    /// No version on the ESP has a try left: the machine stays where it is.
    TRIAL_NO_TRY_LEFT = {
        id: "trial-no-try-left",
        message_id: 0x0950_91cb_3eb0_4b53_a7ac_a53d_682a_6bca,
        kind: Operational,
        category: Reliability,
        title: "No version on the ESP has a try left",
        explanation: "The version that runs is on trial and its boot did not complete, and \
                      no version on the ESP has a try left: starting the machine again \
                      would start this version again, or one no better, so the machine \
                      stays where it is, and the unit fails.",
        remedy: "A person decides: read why the boots failed, then choose a version from \
                 the boot menu, or publish one that mends it.",
        finding: None,
    };

    /// The boot that runs counts nothing, a check of it failed, and every
    /// newer version on the ESP is out of tries: the machine stays where it
    /// is (decision 0067, amended 2026-12-27).
    TRIAL_STAYED = {
        id: "trial-stayed",
        message_id: 0x9cf3_2ae3_aadc_46e5_a960_7245_b854_4089,
        kind: Operational,
        category: Reliability,
        title: "A check of a boot failed while every newer version is out of tries",
        explanation: "The version that runs counts no try, a check of its boot's assessment \
                      failed, and each newer version on the ESP was written and failed three \
                      times: no version completes a boot on this machine -- as a fault of \
                      the machine's own, a TPM that does not answer or a link down, fails \
                      every version -- so it stays where it is, nothing repaired. The entry \
                      names the version that runs and the versions out of tries.",
        remedy: "A person decides: `systemctl --failed` names the check and `journalctl -b \
                 -u <check>` says why it failed; with that mended, push a version newer than \
                 the newest the entry names, which is not tried again.",
        finding: None,
    };

    /// A boot on trial did not complete though the check of the minimum
    /// left its pass: systemd 257's early done struck that start (roadmap
    /// M9.101).
    TRIAL_EARLY_DONE = {
        id: "trial-early-done",
        message_id: 0x6f15_6c17_3801_607b_812c_d435_a1fa_4169,
        kind: Operational,
        category: Reliability,
        title: "A boot did not complete though the check of the minimum passed",
        explanation: "The version that runs is on trial and its boot did not complete, yet \
                      the check of the minimum left its pass: where no other check of the \
                      boot's assessment failed, systemd 257 counted the check done before \
                      its verdict and judged boot-complete.target's assertion before the \
                      pass was there. The version is tried again, a try counted off; the \
                      next start is marked good where the race does not strike it.",
        remedy: "Nothing where another try follows. Where it struck every try, see whether \
                 another check failed: `systemctl --failed` names it.",
        finding: None,
    };

    /// The trial's unit could not read the boot's state on trial.
    TRIAL_UNDECIDED = {
        id: "trial-undecided",
        message_id: 0xf174_3c14_6cef_47db_91c3_1486_ed96_4025,
        kind: Operational,
        category: Reliability,
        title: "Whether the machine starts again is not decided",
        explanation: "The trial's unit could not read the boot's state on trial -- the \
                      firmware's variables or the ESP -- and the machine is not started \
                      again. The entry says what did not read.",
        remedy: "See why the ESP or the firmware's variables do not read: the unit \
                 decides again at its next run.",
        finding: None,
    };

    /// Whether the version that runs is marked good cannot be said: the
    /// minimum is not raised.
    MARKED_GOOD_UNKNOWN = {
        id: "marked-good-unknown",
        message_id: 0xa3b3_038c_7718_4d6f_b913_6fbe_5645_969a,
        kind: Operational,
        category: Security,
        title: "Whether the version that runs is marked good is not known",
        explanation: "The boot's assessment could not be read -- the firmware's variable or \
                      the ESP unread, or the boot counted in a file the ESP holds under \
                      none of its names -- so the minimum version is not raised, and \
                      atomos-update-raise.service fails rather than skip: a minimum never \
                      raised with nobody told would be no minimum. The entry says what \
                      was read.",
        remedy: "Mend what the entry names; the raise runs again at the next start.",
        finding: None,
    };

    /// A step of the raise read the boot's assessment itself and found the
    /// version that runs not marked good: it writes nothing into the TPM
    /// (roadmap M9.100).
    RAISE_UNMARKED = {
        id: "raise-unmarked",
        message_id: 0xd0ec_1d74_679a_e08d_46c6_787b_cf79_5851,
        kind: Operational,
        category: Security,
        title: "A step of the raise found the version that runs not marked good",
        explanation: "A step of atomos-update-raise.service that writes the TPM -- the record \
                      of the last version marked good, or the minimum version -- read the \
                      boot's assessment itself before it wrote, and found the version that \
                      runs on trial or marked bad: it wrote nothing, as a minimum raised for \
                      a version on trial would never come down. The raise's condition, which \
                      skips the unit then, was taken as passed before it ended (systemd 257's \
                      early done).",
        remedy: "Nothing: the raise runs again once the version is marked good.",
        finding: None,
    };

    /// Whether the clock is set could not be read: it is taken as not set.
    CLOCK_STATE_UNREAD = {
        id: "clock-state-unread",
        message_id: 0x240e_447c_b398_4c20_bf31_2005_3028_2b13,
        kind: Operational,
        category: Reliability,
        title: "Whether the clock is set could not be read",
        explanation: "The time service would not say whether the wall clock is set -- it was not \
                      reached, or gave no answer within ten seconds -- and atomos-update takes it \
                      as not set: a minimum is not told ahead of the clock, and the velocity \
                      brake counts no window across boots by it. At the alert level a push's \
                      writer asked it, and the push failed, nothing judged; or the service said \
                      the clock is synchronised where the kernel marks it unsynchronised or would \
                      not say how it marks it, and a push, which may write a version older than \
                      one taken, does not believe it and is refused, nothing judged. The entry \
                      says the cause, or both answers.",
        remedy: "See `atomos-time status` and the time service's units, atomos-time.socket and \
                 atomos-time.service; where the unit's confinement does not show it the time \
                 service's socket, it is a fault of the image. Where the service and the kernel \
                 disagree, the kernel's flag is the one the steerer (atomos-time-steer.service) \
                 alone clears: see both units' entries, and do not trust the service's word until \
                 they agree.",
        finding: None,
    };

    /// The minimum version or the version that runs could not be read.
    MINIMUM_UNREAD = {
        id: "minimum-unread",
        message_id: 0x8cfd_93f0_1225_4725_aace_458b_7799_9e04,
        kind: Operational,
        category: Security,
        title: "The minimum version could not be read",
        explanation: "The minimum version the TPM holds, or the version that runs as its \
                      image says it in the running root's /usr/lib/os-release, could not be \
                      read, and the version that runs is not held to the minimum, or the \
                      minimum not raised: the unit fails, and a version on trial falls back. \
                      The entry says what did not read.",
        remedy: "Mend what the entry names -- the TPM out of reach, its owner authorization \
                 set by another system, the root's os-release unread -- and start the unit \
                 again.",
        finding: None,
    };

    /// The check of the minimum could not take away an earlier pass or
    /// leave its own: the boot is not marked good on it (roadmap M9.101).
    MINIMUM_PASS_NOT_KEPT = {
        id: "minimum-pass-not-kept",
        message_id: 0x96f2_202f_e898_7aa1_96bf_5bc2_3c54_90f3,
        kind: Operational,
        category: Reliability,
        title: "The check of the minimum could not keep its pass",
        explanation: "The check of the minimum takes away the pass an earlier run left before \
                      it reads anything, and leaves its own on a passing verdict alone, \
                      which boot-complete.target asserts. One of the two could not be done \
                      in /run/atomos-update-floor: the check passes nothing, and a version on \
                      trial is not marked good on this boot. The entry says what the file \
                      system said.",
        remedy: "See why /run/atomos-update-floor could not be written; the next start \
                 checks again.",
        finding: None,
    };

    /// The minimum version the TPM holds, and the version that runs held to
    /// it.
    MINIMUM_IN_FORCE = {
        id: "minimum-in-force",
        message_id: 0x4dee_7fa4_e23d_42ac_b3ac_0750_6d9f_7c0e,
        kind: Operational,
        category: Security,
        title: "The version that runs is held to the minimum version",
        explanation: "The minimum version the machine's TPM holds is in force, and the \
                      version that runs, as its signed image says it, is of its day or \
                      later. The entry names the minimum's day and the version.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The minimum version is ahead of the clock, and not enforced.
    MINIMUM_AHEAD = {
        id: "minimum-ahead-of-clock",
        message_id: 0x1c8d_c0a7_edcc_4068_a696_59dd_5d49_508f,
        kind: Operational,
        category: Security,
        title: "The minimum version is ahead of the clock",
        explanation: "The TPM holds a minimum version after tomorrow, by a clock its keeper \
                      set: its counter was counted ahead, by a process that may open the TPM \
                      or another system's counter. The minimum is not enforced, nor raised; \
                      a version is held instead to the last version this machine marked \
                      good, as the TPM records it beside the minimum, and where it records \
                      none, taken only where its own moment, signed in its image, is of the \
                      last 30 days (decision 0094). The state ends by itself on the \
                      minimum's day. The entry names the day.",
        remedy: "Find what counted the TPM's counter ahead. Nothing lowers it: wait for its \
                 day, or install the machine again with another TPM.",
        finding: None,
    };

    /// The minimum version was raised to the day of the version that runs.
    MINIMUM_RAISED = {
        id: "minimum-raised",
        message_id: 0xd500_d8e7_c773_4d19_bf53_8ad6_c3c0_c134,
        kind: Operational,
        category: Security,
        title: "The minimum version is raised",
        explanation: "The version that runs is marked good, and the minimum version the \
                      machine's TPM holds is raised to its day: no version of an earlier \
                      day is taken again. The entry names the version, the minimum's day \
                      before, and the days it is raised by.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The version that runs is below the minimum version.
    VERSION_BELOW_MINIMUM = {
        id: "version-below-minimum",
        message_id: 0xcdec_99d9_3ceb_4553_b3d9_a824_247c_3c54,
        kind: Operational,
        category: Security,
        title: "The version that runs is below the minimum version",
        explanation: "The version that runs is of a day before the minimum version the TPM \
                      holds; at the critical level the clock was not set when asked, so \
                      the minimum could not be told ahead of it. A version marked good is \
                      never gone back from: one on trial falls back, and one started by \
                      hand from the boot menu is said so, its check failed. The entry \
                      names the version and the minimum's day.",
        remedy: "Start a version of the minimum's day or later. Where the clock was not \
                 set, see `atomos-time status`; the check is judged again once it is.",
        finding: None,
    };

    /// The version that runs is below the last version marked good, which
    /// holds while the minimum is ahead of the clock, or no record holds it and
    /// its own moment is older than 30 days.
    VERSION_BELOW_MARKED_GOOD = {
        id: "version-below-last-marked-good",
        message_id: 0x8986_6f2b_681c_4033_aa75_9b45_5e02_1e1a,
        kind: Operational,
        category: Security,
        title: "The version that runs is below the last version marked good",
        explanation: "The minimum is ahead of the clock, and the version that runs is of a \
                      day before the last version this machine ran and marked good, as the \
                      TPM records it beside the minimum; or the TPM holds no such record, \
                      and the version's own moment, signed in its image, is older than the \
                      last 30 days, so it is held closed (decision 0094). A version marked \
                      good is never gone back from: one on trial falls back; one started by \
                      hand from the boot menu is said so, its check failed. The entry names \
                      the version and the record, or why there is none.",
        remedy: "Start the version recorded or a later one. Where the record was taken away, \
                 the next update published for this machine passes its trial and records \
                 itself once it is marked good.",
        finding: None,
    };

    /// The version that runs is of no day, or of a day after tomorrow.
    VERSION_UNDATED = {
        id: "version-undated",
        message_id: 0x65ec_10bb_7912_4c1c_88f9_a39d_dd9c_2398,
        kind: Operational,
        category: Security,
        title: "The version that runs is of no day the minimum takes",
        explanation: "The version that runs is named for no moment, or for a day after \
                      tomorrow -- its build host's clock ahead -- and is neither held to \
                      the minimum nor raises it, which would put it above every release \
                      before it. The entry names the version.",
        remedy: "Start a version a build named; set the build host's clock and build \
                 again where its version is of a day to come.",
        finding: None,
    };

    /// A version passes, with the minimum ahead and no record beside it, by
    /// its own moment, signed in its image, of the last 30 days.
    ADMITTED_BY_ITS_MOMENT = {
        id: "admitted-by-its-moment",
        message_id: 0xb568_76ba_9fc5_4def_83fa_9f93_3125_b665,
        kind: Operational,
        category: Security,
        title: "The version that runs passes by its own moment",
        explanation: "The minimum is ahead of the clock and the TPM holds no record of the \
                      last version marked good to hold the version that runs to in its \
                      place. It passes, as its own moment, signed in its image, is of the \
                      last 30 days -- no version is admitted that an update still taken \
                      would not have been -- and records itself once it is marked good \
                      (decision 0094). The entry names the version and why there is no \
                      record.",
        remedy: "Nothing, once the version is marked good; see the record's cause where it \
                 was taken away.",
        finding: None,
    };

    /// The record of the last version marked good could not be read.
    MARKED_GOOD_RECORD_UNREAD = {
        id: "marked-good-record-unread",
        message_id: 0x664f_071c_20d1_4e5b_a458_dc94_08a2_c19e,
        kind: Operational,
        category: Security,
        title: "The record of the last version marked good could not be read",
        explanation: "The TPM's record of the last version this machine marked good, beside \
                      the minimum, could not be read this start. At the warning level the \
                      version is held to the minimum alone; at the critical level the \
                      minimum could not hold it -- the clock is not set, the minimum is \
                      ahead of it, or the version is below or without the record -- and the \
                      entry after it says what follows. The entry says why the record was \
                      not read.",
        remedy: "See whether another program's index is at the record's handle, or the TPM \
                 refused; the next start reads it again.",
        finding: None,
    };

    /// The version that runs is recorded as the last version marked good.
    MARKED_GOOD_RECORDED = {
        id: "marked-good-recorded",
        message_id: 0x103e_4d83_4c8b_478f_ab2b_7d86_29d6_8bf4,
        kind: Operational,
        category: Security,
        title: "The version that runs is recorded as the last marked good",
        explanation: "The version that runs, marked good, is recorded in the TPM beside the \
                      minimum as the last version this machine marked good, which a version \
                      is held to while the minimum is ahead of the clock. The entry names \
                      the version.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The version that runs is not recorded as the last version marked good.
    MARKED_GOOD_NOT_RECORDED = {
        id: "marked-good-not-recorded",
        message_id: 0xb6d7_6b4b_42af_4208_b707_4c4d_2b28_cb92,
        kind: Operational,
        category: Security,
        title: "The version that runs is not recorded as the last marked good",
        explanation: "The version that runs, marked good, is not recorded in the TPM as the \
                      last version marked good: it is of no day or a day after tomorrow, the \
                      record or the version did not read, or the TPM did not take the \
                      write. A version is held to the earlier record while the minimum is \
                      ahead of the clock; the raise goes on. The entry says why.",
        remedy: "Mend what the entry names; the next start marked good records it.",
        finding: None,
    };

    /// What the velocity brake counts could not be read for a person or
    /// monitoring.
    BRAKE_UNREAD = {
        id: "brake-unread",
        message_id: 0x6e21_eb14_9759_4e49_9146_fabd_4e33_2482,
        kind: Operational,
        category: Security,
        title: "What the velocity brake counts could not be read",
        explanation: "`atomos-update brake` could not read the ledger on the ESP, what the \
                      image carries, or the boot's clock, and showed nothing. The ledger is \
                      read and never written here. The entry says what did not read.",
        remedy: "Mend what the entry names; the writer puts a ledger that does not read \
                 aside at the next push, and says so.",
        finding: None,
    };

    /// The velocity brake's ledger did not read: put aside, a new one
    /// begun.
    BRAKE_LEDGER_PUT_ASIDE = {
        id: "brake-ledger-put-aside",
        message_id: 0x9106_5583_789c_4390_8fed_98ce_0c2f_7df3,
        kind: Operational,
        category: Security,
        title: "The velocity brake's ledger was put aside",
        explanation: "The velocity brake's ledger on the ESP did not read: it is put aside, \
                      a new one begun, and every act is held for an approval for a day, as \
                      no count is known. The entry says why it did not read.",
        remedy: "Approve what is to pass within the day with `atomos approve`, and find \
                 what changed the ESP.",
        finding: None,
    };

    /// The velocity brake begins an epoch.
    BRAKE_EPOCH = {
        id: "brake-epoch-begun",
        message_id: 0x439e_979e_02a8_4d94_a5ec_ea9f_32cf_f1ce,
        kind: Operational,
        category: Security,
        title: "The velocity brake begins an epoch",
        explanation: "The velocity brake begins an epoch: no count of earlier acts is known \
                      -- the ledger lost, rolled back or not anchored where it was -- so \
                      every act is held for an approval for a day, and the ledger is never \
                      taken for one with nothing in it (decision 0097). The entry says the \
                      cause.",
        remedy: "Approve what is to pass within the day with `atomos approve`, and find \
                 the cause the entry names.",
        finding: None,
    };

    /// The boot's identifier and the TPM's clock were not read.
    BRAKE_UNSENSED = {
        id: "brake-boot-unsensed",
        message_id: 0x281f_b8a4_6bc9_44cd_a5b1_c86b_be3c_9ac5,
        kind: Operational,
        category: Security,
        title: "The velocity brake counts without the TPM's clock",
        explanation: "The boot's identifier and the TPM's clock were not read, and the \
                      velocity brake holds every act of an earlier boot in its windows: it \
                      blocks sooner, never later. The entry says why they were not read.",
        remedy: "See the unit that reads them before the writer, and the TPM's state.",
        finding: None,
    };

    /// The velocity brake's ledger is not held to its anchor in the TPM.
    BRAKE_UNANCHORED = {
        id: "brake-ledger-unanchored",
        message_id: 0x2a3e_80e2_e35f_410f_a1ad_3a80_a546_1c21,
        kind: Operational,
        category: Security,
        title: "The velocity brake's ledger is not held to its anchor",
        explanation: "The velocity brake's ledger is held to the machine's history alone at \
                      this pass, not to its anchor in the TPM, which was not read. The \
                      entry says why.",
        remedy: "See the brake's unit and the TPM's state; the next pass reads the anchor \
                 again.",
        finding: None,
    };

    /// A version passes the velocity brake by an approval.
    BRAKE_APPROVED = {
        id: "brake-passed-approved",
        message_id: 0x4b14_c01c_2c50_4cad_ae51_2831_10c3_3040,
        kind: Operational,
        category: Security,
        title: "An update passes the velocity brake approved",
        explanation: "A version passes the velocity brake by an approval of its acts, which \
                      are recorded as approved and counted. The entry names the version \
                      and who approved it.",
        remedy: "Nothing, where the approvers named meant it.",
        finding: None,
    };

    /// The recovery key approved a version.
    RECOVERY_KEY_APPROVED = {
        id: "recovery-key-approved",
        message_id: 0x540e_a79a_86ab_49be_b711_a327_0fb8_64da,
        kind: Operational,
        category: Security,
        title: "The recovery key approved an update",
        explanation: "The project's recovery key approved a version past the velocity \
                      brake. It gives every consent alone, so every use of it is said \
                      (Q-384). The entry names the version.",
        remedy: "Confirm with every administrator that the use was meant; where it was \
                 not, the paper is in someone else's hands -- replace the recovery key.",
        finding: None,
    };

    /// A version written reaches half a limit of the velocity brake.
    BRAKE_HALF_LIMIT = {
        id: "brake-half-limit",
        message_id: 0x035c_81d1_33e2_402a_8fb9_b94e_ac05_d230,
        kind: Operational,
        category: Security,
        title: "An update reaches half a limit of the velocity brake",
        explanation: "A version written reaches half a limit of the velocity brake: it is \
                      written, and every administrator is told; the next act past the \
                      limit is blocked. The entry names the version and the counts.",
        remedy: "Nothing, where the acts were meant; plan known bulk work as an approved \
                 plan.",
        finding: None,
    };

    /// The velocity brake blocks a version pushed.
    BRAKE_BLOCKED = {
        id: "brake-blocked",
        message_id: 0xc720_1145_62c9_4f4e_aa5e_876f_c3db_a2f1,
        kind: Operational,
        category: Security,
        title: "The velocity brake blocks an update",
        explanation: "A version pushed is not written: its acts go past a limit of the \
                      velocity brake, or want a consent, and the machine keeps the version \
                      it runs. The entry names the version, its signer, the counts, and \
                      the statement an approval names.",
        remedy: "Where the acts were meant, release them with `atomos approve` and the \
                 statement the entry names, signed as the entry says; where they were \
                 not, revoke the signer's key.",
        finding: None,
    };

    /// The velocity brake blocks a version it blocked at an earlier pass.
    BRAKE_STILL_BLOCKED = {
        id: "brake-still-blocked",
        message_id: 0xce88_898d_0962_43d7_88da_a726_359c_bf66,
        kind: Operational,
        category: Security,
        title: "The velocity brake still blocks an update",
        explanation: "A version pushed again is not written: the velocity brake blocked it \
                      at an earlier pass, and it stays blocked until approved, as waiting \
                      is no release. The entry names the version, its signer, the counts, \
                      and the statement an approval names.",
        remedy: "Where the acts were meant, release them with `atomos approve` and the \
                 statement the entry names, signed as the entry says; where they were \
                 not, revoke the signer's key.",
        finding: None,
    };

    /// An approval offered with a version does not release it.
    APPROVAL_NOT_RELEASING = {
        id: "approval-not-releasing",
        message_id: 0x7129_4572_161c_4bd9_a8c8_c1e3_91f8_ce25,
        kind: Operational,
        category: Security,
        title: "An approval does not release an update",
        explanation: "The approval offered with a version the velocity brake blocks does \
                      not release it: signed by someone who may not consent, or for other \
                      acts. The entry names the version and why.",
        remedy: "Have the approval signed as the brake's entry says, and push again.",
        finding: None,
    };

    /// A version pushed is written into the free slot.
    UPDATE_WRITTEN = {
        id: "update-written",
        message_id: 0xba3f_c07e_c93f_4711_b379_1025_09d9_69fb,
        kind: Operational,
        category: Build,
        title: "An update is written",
        explanation: "A version an administrator pushed and signed is written into the free \
                      slot and its UKI onto the ESP: the machine starts it next, on trial, \
                      and keeps it once it starts with no unit failed. The entry names the \
                      version, its signer and where it was written.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The ESP was left untidy after a write.
    ESP_NOT_TIDIED = {
        id: "esp-not-tidied",
        message_id: 0x2b89_cd38_f203_4dbf_8624_c708_2fed_81e0,
        kind: Operational,
        category: Reliability,
        title: "A file on the ESP was not taken away",
        explanation: "The writer could not take away a file of an earlier version from the \
                      ESP; the version pushed is written all the same, and the file takes \
                      room the next update may need. The entry names the file and what \
                      the system said.",
        remedy: "See why the ESP refused; the next write tidies it again.",
        finding: None,
    };

    /// A manifest pushed is refused for its signature.
    UPDATE_SIGNATURE_REFUSED = {
        id: "update-signature-refused",
        message_id: 0x24c9_4e0e_9a46_4f04_b354_3b63_74fe_3f59,
        kind: Operational,
        category: Security,
        title: "An update is refused for its signature",
        explanation: "The manifest pushed is not written: its signature does not hold, it is \
                      not signed by an administrator of the project, or it is signed with \
                      other schemes than an update is taken signed with; or the UKI it \
                      brings is not one the project's key signed as atomos signs, or says \
                      no version in what is signed. Nothing is wrong with the machine, \
                      which keeps the version it runs. The entry says which.",
        remedy: "Publish the version with `atomos publish`, signed by an administrator the \
                 machine admits; where nobody of the project pushed it, find who holds a way \
                 to the receiver.",
        finding: None,
    };

    /// A manifest pushed is refused: not for this machine, or not of now.
    UPDATE_MANIFEST_REFUSED = {
        id: "update-manifest-refused",
        message_id: 0x5744_3b86_1495_4779_818e_d1ca_31b8_cc90,
        kind: Operational,
        category: Security,
        title: "An update is refused for its manifest",
        explanation: "The manifest pushed is not written: it does not read, it is for \
                      another machine or project, it expired, it lasts longer than a month \
                      from this machine's today -- signed so, or this machine's clock runs \
                      behind -- or it brings a version built after tomorrow. The machine \
                      keeps the version it runs. The entry says which.",
        remedy: "Publish the version again with `atomos publish` for this machine; set \
                 the build host's clock where its version is of a day to come, the \
                 publishing host's where the manifest lasts longer than a month, and this \
                 machine's where it runs behind -- `atomos-time status` says how it was \
                 set.",
        finding: None,
    };

    /// A version pushed is refused as older than the minimum version.
    UPDATE_BELOW_MINIMUM = {
        id: "update-below-minimum",
        message_id: 0x5f25_b4ad_d483_4e4f_89f7_f62b_d43d_0b32,
        kind: Operational,
        category: Security,
        title: "An update is refused below the minimum version",
        explanation: "The version pushed was built before the day of the minimum version \
                      the machine's TPM holds: a version marked good is never gone back \
                      from, and nothing is written. The entry names the version and the \
                      minimum's day.",
        remedy: "Publish a version built on the minimum's day or later.",
        finding: None,
    };

    /// A version pushed is refused as older than the version that runs.
    UPDATE_OLDER = {
        id: "update-older",
        message_id: 0x48a3_7bfe_b0c8_4954_a584_d1f5_5008_39e9,
        kind: Operational,
        category: Security,
        title: "An update is refused as older than the version that runs",
        explanation: "The version pushed is older than the version that runs: a machine is \
                      never taken back to an older version, and nothing is written. The \
                      entry names both versions.",
        remedy: "Publish a version newer than the one the machine runs.",
        finding: None,
    };

    /// A version pushed is refused as another publication was taken since
    /// its publisher read the machine.
    UPDATE_SUPERSEDED = {
        id: "update-superseded",
        message_id: 0x102e_9e64_4f04_4ab0_ac28_26b5_363e_d59e,
        kind: Operational,
        category: Security,
        title: "An update is refused as another publication was taken first",
        explanation: "The manifest pushed follows another publication than the one this \
                      machine took last: another administrator's publication was taken \
                      since its publisher read the machine, and this one would replace it \
                      unseen. Nothing is written, nothing of it is counted, and the machine \
                      keeps what it took. The entry names who published what, and when.",
        remedy: "Read the machine again with `atomos publish`, compare what was published \
                 with the project, then publish.",
        finding: None,
    };

    /// A version pushed is refused as it does not suit the machine.
    UPDATE_UNSUITED = {
        id: "update-unsuited",
        message_id: 0xc885_8a80_b703_4def_a8f1_9d1b_932f_2ab6,
        kind: Operational,
        category: Reliability,
        title: "An update is refused as it does not suit the machine",
        explanation: "The version pushed needs more of the machine's hardware than it has, \
                      or is taken only from a later version than the one that runs, as a \
                      component steps one generation at a time. Nothing is written, and \
                      the version that runs stays. The entry says what it needs.",
        remedy: "Push the version it is taken from first, and mark it good; or give the \
                 machine what the version needs.",
        finding: None,
    };

    /// A version pushed is refused as the boot loader would not start it
    /// first (decision 0067, amended 2026-12-30).
    UPDATE_RANKED_BEHIND = {
        id: "update-ranked-behind",
        message_id: 0x93c9_3bd9_0cb1_44e9_816b_3795_039a_1a75,
        kind: Operational,
        category: Security,
        title: "An update is refused as the boot loader would not start it first",
        explanation: "systemd-boot ranks its entries by their sort key before their \
                      version, and would rank the system entry of the version pushed after \
                      an entry already on the machine -- one of the version that runs, or \
                      the pushed version's own atomos Setup -- or would make no entry of it \
                      at all: put in place, it would never start by itself. Nothing is \
                      written, and the version that runs stays. The entry names the entry \
                      ranked before it and both sort keys.",
        remedy: "Where an entry of the version that runs is sorted by another key than \
                 `atomos`, install the machine anew with atomos Setup from a medium of the \
                 version pushed, which writes every entry sorted by `atomos`.",
        finding: None,
    };

    /// A push is not taken: nothing is written now, and nothing is wrong.
    UPDATE_NOT_TAKEN = {
        id: "update-not-taken",
        message_id: 0x5167_f9a1_c00e_476e_9065_3939_72f5_8e67,
        kind: Operational,
        category: Reliability,
        title: "A push is not taken",
        explanation: "The writer took nothing of a push, and nothing is wrong with the \
                      machine: the version that runs is on trial, there is nothing newer, \
                      the version pushed is another system than the one that runs under the \
                      same version -- two images of one moment of their inputs, which \
                      nothing a machine orders by tells apart -- the boot loader is told to \
                      start a pinned entry, an older version chosen at the boot loader's menu \
                      runs beside a newer one marked good -- the update waits for the next \
                      start --, the slot asked for is the one the machine runs \
                      from, the clock is not set by a source that proved who it is, or the \
                      connection was cut and what was written cleared, or kept for the \
                      next push to take up. The entry says which.",
        remedy: "Mend what the entry names and push again; a version on trial is marked good \
                 once its boot completes. Two images of one moment are told apart once the \
                 configuration is a locked input (M9.78).",
        finding: None,
    };

    /// A push took its system up where one cut short left it.
    UPDATE_TAKEN_UP = {
        id: "update-taken-up",
        message_id: 0x95b6_eb3d_5896_476c_87c3_7944_96ae_f703,
        kind: Operational,
        category: Reliability,
        title: "A push took its system up where one cut short left it",
        explanation: "An earlier push to this machine was cut while its system was written, \
                      and what was written of it was kept in the free slot. This push read \
                      it back as it was written and wrote only the rest. The entry names \
                      the version and the byte it was taken up at.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What a push cut short left could not be taken up.
    UPDATE_NOT_TAKEN_UP = {
        id: "update-not-taken-up",
        message_id: 0xece1_578f_9880_4121_aafe_225b_b054_5c25,
        kind: Operational,
        category: Reliability,
        title: "What a push cut short left could not be taken up",
        explanation: "An earlier push to this machine was cut while its system was written, \
                      and this push could not take up what it left: the note of it did not \
                      read, or the bytes did not read back as they were written. The system \
                      is written from its start; nothing is lost but the time. The entry \
                      says why.",
        remedy: "Where the bytes did not read back, see whether the disk is failing; \
                 otherwise nothing.",
        finding: None,
    };

    /// Writing a version pushed failed.
    UPDATE_NOT_WRITTEN = {
        id: "update-not-written",
        message_id: 0x8502_f0dd_08bf_496d_b9f3_ba94_7707_74cf,
        kind: Operational,
        category: Reliability,
        title: "An update could not be written",
        explanation: "Writing the version pushed failed, and the free slot is left cleared; the \
                      machine keeps the version it runs. Either a fault of the machine's -- a \
                      device refused, the ESP is full, the TPM refused -- or what was written is \
                      not what its manifest is signed for: its root hash, the version its signed \
                      os-release says, or the administrators, recovery key and limits it declares \
                      differ from the manifest's (decisions 0078 and 0097), and the version is \
                      noted not to be taken again. At the alert level the ESP has no room left \
                      for the velocity brake's ledger, its one bound: no evidence is taken away \
                      for room, and no act passes until room is made. The entry says what failed.",
        remedy: "Mend what the entry names -- a failing disk, a full ESP -- and push again; \
                 where the image is not its manifest's, publish it again from its build's \
                 record with `atomos publish`.",
        finding: None,
    };

    /// The receiver could not serve a connection.
    RECEIVER_FAILED = {
        id: "receiver-failed",
        message_id: 0xe2d6_7590_4c04_4f7a_80aa_b4a3_d1e4_3334,
        kind: Operational,
        category: Reliability,
        title: "The update's receiver could not serve a connection",
        explanation: "The receiver, started for a connection on its port, could not serve \
                      it for a fault of the machine's: its credentials, the machine's \
                      settings, its administrators or its key did not read, or the writer \
                      or the report could not be reached. The entry says what.",
        remedy: "Mend what the entry names; where the receiver's key is missing, see that \
                 the machine's vault opened at boot.",
        finding: None,
    };

    /// The receiver refused a connection.
    RECEIVER_REFUSED = {
        id: "receiver-refused-connection",
        message_id: 0xfc4e_438e_82dd_439e_92d0_5be9_65b1_dad6,
        kind: Operational,
        category: Security,
        title: "The update's receiver refused a connection",
        explanation: "The receiver refused a connection before reading anything of it: its \
                      client said nothing within the handshake's deadline, or showed no \
                      certificate an admitted administrator's key issued for the machine's \
                      update or report principal. The entry names the peer and why.",
        remedy: "Nothing for a stray connection. Where an administrator's push was \
                 refused, see that their key is admitted and their certificate for this \
                 machine; where they are many, find who tries the port.",
        finding: None,
    };

    /// An administrator pushes a version, handed to the writer.
    PUSH_RECEIVED = {
        id: "push-received",
        message_id: 0x0401_58d2_cee0_4716_8fe0_2ede_4335_8c29,
        kind: Operational,
        category: Security,
        title: "An administrator pushes an update",
        explanation: "An administrator's command connected to the receiver under their \
                      certificate and pushes a version, handed to the writer of the free \
                      slot. The entry names the administrator, the peer and the slot.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A push ended.
    PUSH_ENDED = {
        id: "push-ended",
        message_id: 0x1f4a_c987_d9f8_4ab3_ba82_9a45_ebfe_04ed,
        kind: Operational,
        category: Build,
        title: "A push ended",
        explanation: "A push the receiver relayed ended: the writer's verdict, as the \
                      administrator's command was told it, or the cause where it ended \
                      before the writer said what it did. The entry names the \
                      administrator and the peer.",
        remedy: "Nothing; the writer's own entries say what was written or refused.",
        finding: None,
    };

    /// The report was asked for, and the administrator's command went.
    REPORT_CUT_SHORT = {
        id: "report-cut-short",
        message_id: 0x3ae6_07a8_e618_4809_bf38_e6f7_2cd9_9b16,
        kind: Operational,
        category: Reliability,
        title: "A report was cut short",
        explanation: "An administrator's command asked for the machine's report and went \
                      before the whole report was written. The entry names the \
                      administrator, the peer and the cause.",
        remedy: "Nothing; the command asks again.",
        finding: None,
    };

    /// The machine's report could not be read.
    REPORT_UNREAD = {
        id: "report-unread",
        message_id: 0x6d13_fc2a_26e5_4141_acc7_e165_d265_26ad,
        kind: Operational,
        category: Reliability,
        title: "The machine's report could not be read",
        explanation: "What the machine is -- its settings, the version that runs, its root \
                      hash, its boot's state -- could not be read for the report, and none \
                      was given. The entry says what did not read.",
        remedy: "Mend what the entry names; where the settings are missing, the machine \
                 is not one an update reaches.",
        finding: None,
    };

    /// A device's link to its slot could not be read for udev.
    SLOT_LINK_UNREAD = {
        id: "slot-link-unread",
        message_id: 0x2a6b_f394_9c4e_4fde_823d_e959_41ec_0823,
        kind: Operational,
        category: Reliability,
        title: "A device is linked to no slot",
        explanation: "udev asked which slot a disk or partition is, and the disk the machine \
                      started from or its table could not be read: the device is linked to \
                      none. On a machine that does not start from a slot -- a test's, a \
                      container -- this is so for every device. The entry says why.",
        remedy: "Nothing, where the machine does not start from a slot; otherwise see the \
                 disk the entry names.",
        finding: None,
    };

    /// A program said, as it ended, what the unit it ran in held at most
    /// (measurement 0240, amended 2026-12-26): every part of the updater a unit
    /// starts.
    UNIT_MEMORY_PEAK = {
        id: "unit-memory-peak",
        message_id: 0x6959_6718_e1b3_455e_80f2_933f_aa90_733f,
        kind: Information,
        category: Build,
        title: "The most memory a unit held",
        explanation: "A program of atomos's ended and said the most memory the \
                      unit it ran in held until then, as the kernel counts it for \
                      the unit's group (memory.peak). _SYSTEMD_UNIT names the \
                      unit and ATOMOS_MEMORY_PEAK is the number of bytes. systemd \
                      says the same of a unit that stops only where it used a \
                      second of processor time, 64 MiB or a mebibyte of a disk, \
                      and a unit made for one connection is gone once it ends: \
                      the program says it itself, so that every run of it can be \
                      held to the share of the memory its measurement gives it.",
        remedy: "Nothing: the entry is a reading. Where the number is above the \
                 part's share in measurement 0240, the part grew: measure it \
                 again and find what it holds.",
        finding: None,
    };

    /// What the unit a part of the updater ran in held at most could not be
    /// read as it ended.
    UNIT_MEMORY_PEAK_UNREAD = {
        id: "unit-memory-peak-unread",
        message_id: 0x94dc_dcd4_9e0c_445e_bffc_335b_66e9_d9e8,
        kind: Operational,
        category: Reliability,
        title: "The most memory a unit held could not be read",
        explanation: "A part of the updater a unit starts ended, and could not read what its \
                      unit held at most (memory.peak): the file did not read, or the process \
                      runs in no group of its unit's own -- a group namespace of its own, \
                      which shows it its group as the root, or a group below its unit's. A \
                      part a unit starts runs in its unit's own group, so this is a unit \
                      changed under it, never a reading left out. The entry says which.",
        remedy: "See the unit's drop-ins for a setting that gives it a group namespace or \
                 a group of its own below the unit's, and take it away; where the file did \
                 not read, see the entry's path.",
        finding: None,
    };

    /// The updater asked the time service whether the clock is set, for a
    /// judgement of the minimum version that needs it.
    CLOCK_WAITED = {
        id: "update-clock-waited",
        message_id: 0x9ba7_2edb_b6d7_45a6_a9ef_cb5d_0b54_cbc9,
        kind: Operational,
        category: Reliability,
        title: "The updater asked the time service for the clock",
        explanation: "A judgement of the minimum version needs the clock, and atomos-update asked \
                      the time service whether it is set: the check of the minimum \
                      (atomos-update-floor.service), where the version that runs is of an earlier \
                      day than the minimum the TPM holds, the one verdict the clock decides, \
                      following it two minutes at most; the raise's condition \
                      (atomos-update-raise.service), five -- each its first answer alone where \
                      nothing the machine reaches can set its clock. At the info level the clock \
                      is synchronised; at the warning or notice level it is not, and the version \
                      stays below the minimum, or the raise is skipped on this pass; at the error \
                      level the time service would not say, the clock is taken as not set, and at \
                      the alert level the raise's unit fails on it, or the check heard the \
                      service say the clock is synchronised where the kernel marks it \
                      unsynchronised or would not say how it marks it, and does not believe it: \
                      the version stays below the minimum. The entry says how the asking ended, \
                      both answers where they disagreed.",
        remedy: "At the info level nothing. Otherwise see `atomos-time status`, which says \
                 why the clock is not set; the check is judged again once it is, and the \
                 raise runs again once the clock is synchronised.",
        finding: None,
    };

    /// A unit handed the program a word for the clock it does not know.
    CLOCK_WORD_UNKNOWN = {
        id: "update-clock-word-unknown",
        message_id: 0xd8a7_e0da_f683_4d76_bd77_2b8d_4853_f1ba,
        kind: Operational,
        category: Reliability,
        title: "The updater was told of a clock it does not know",
        explanation: "A unit of the minimum version started atomos-update with a word for \
                      whether something can set the machine's clock that is neither \
                      `settable` nor `unsettable`, which the image's module writes from the \
                      configuration; the program did nothing and ended with 2, so that a \
                      unit that would wait, or warn, as the machine does not is never run. \
                      The entry names the word and what was asked.",
        remedy: "The image and the program are of different builds: install the machine's \
                 image again.",
        finding: None,
    };

    /// The raise of the minimum to the version that runs is held back by
    /// the clock.
    RAISE_OUTSTANDING = {
        id: "minimum-raise-outstanding",
        message_id: 0x298c_5b73_0d9b_4ac7_a390_1f8b_0233_ff57,
        kind: Operational,
        category: Security,
        title: "The raise of the minimum version waits for the clock",
        explanation: "The version that runs is marked good and of a later day than the \
                      minimum version the TPM holds, and the clock is not set by a source \
                      that proved who it is: nothing raises the minimum before it is. Said \
                      after each pass of atomos-update-raise.service that leaves it so, and \
                      no longer once the clock is set or the minimum raised. The entry says \
                      what makes it happen: the clock as it comes, or, where nothing the \
                      machine reaches can set its clock, a time server in the \
                      configuration.",
        remedy: "Where something can set the clock, see `atomos-time status`; the raise \
                 runs once it is set. Where nothing can, give the configuration a time \
                 server the machine has a way to (`time.servers`) and build its image \
                 again.",
        finding: None,
    };

    /// The velocity brake's metrics were not answered to the end.
    BRAKE_METRICS_NOT_SERVED = {
        id: "brake-metrics-not-served",
        message_id: 0x8cb6_a2a0_e39e_40e0_bb0c_dd80_31d6_bb32,
        kind: Operational,
        category: Security,
        title: "The velocity brake's metrics were not answered",
        explanation: "atomos-brake-metrics@.service, started for a connection to the brake's \
                      socket, could not read the call or write its answer to the end: the \
                      reader went, or sent what is no call of io.systemd.Metrics. The \
                      ledger is read and never written here. The entry says what failed.",
        remedy: "Nothing where the reader was stopped; otherwise see the reader of the \
                 metrics, atomos-node, which asks every minute.",
        finding: None,
    };

    /// A push is refused while another publication is under way on the
    /// machine.
    PUSH_UNDER_WAY = {
        id: "push-refused-under-way",
        message_id: 0xa30b_f844_2e4e_4dae_ac13_0491_f58b_c60f,
        kind: Operational,
        category: Reliability,
        title: "A push is refused while another is under way",
        explanation: "An admitted administrator connected to the receiver while a \
                      publication another began was under way on the machine, which takes \
                      one at a time under its one lock: nothing was read or written of it, \
                      and the administrator is told to ask again once it has ended. The \
                      entry names the administrator, the peer and who began the one under \
                      way.",
        remedy: "Nothing: push again once the publication under way has ended. Where it \
                 never ends, see the receiver's instance that holds the lock.",
        finding: None,
    };

    /// Where the admission or the rejoin stands could not be written for the
    /// report.
    QUORUM_STANDING_NOT_WRITTEN = {
        id: "update-quorum-standing-not-written",
        message_id: 0x548c_1298_98eb_4f8f_8cb8_1c54_5dc7_85a8,
        kind: Operational,
        category: Reliability,
        title: "Where the admission or the rejoin stands could not be written",
        explanation: "The file in the updater's runtime directory that says how the admission of \
                      a restart or the rejoin of this server stands, which the machine's report \
                      reads, could not be replaced. The restart and the rejoin go on; the report \
                      says nothing of them until the next write. The entry names the file and \
                      what the system said.",
        remedy: "See why the runtime directory could not be written: a full or read-only /run \
                 points to the machine, not the cluster.",
        finding: None,
    };

    /// A restart a cluster's quorum did not admit.
    RESTART_NOT_ADMITTED = {
        id: "update-restart-not-admitted",
        message_id: 0xf383_d379_ff64_42e0_bbec_d1ec_a2dd_6fec,
        kind: Operational,
        category: Reliability,
        title: "A restart was not admitted by the cluster's quorum",
        explanation: "A server of a cluster was to start again, and it did not: the reasons to \
                      start it again could not be read, its cluster's etcd could not be asked, \
                      or the cluster's turn was not had within its bound, because another server \
                      held it or the quorum would not survive this one going. The machine runs \
                      on as it is; the version written waits for its start. The entry says why \
                      and what to do.",
        remedy: "Do what the entry says: see the cluster's other servers and its etcd, or, where \
                 an administrator accepts the risk, say so by the word on the cluster's quorum.",
        finding: None,
    };

    /// A restart an administrator let go ahead without the cluster's turn.
    QUORUM_RISKED = {
        id: "update-quorum-risked",
        message_id: 0x1b4c_9dcf_1eb2_47c8_ae29_b269_81e0_f06f,
        kind: Operational,
        category: Reliability,
        title: "A restart went ahead with the cluster's quorum at risk",
        explanation: "An administrator's word risked the cluster's quorum: this server starts \
                      again without waiting for its turn. The entry says whether the cluster's \
                      turn was taken, not free, or not asked for.",
        remedy: "Nothing where the risk was meant; otherwise see that the cluster's other \
                 servers keep its quorum while this one is away.",
        finding: None,
    };

    /// A restart waits for the cluster's turn.
    RESTART_WAITS = {
        id: "update-restart-waits",
        message_id: 0xd070_d0ed_dd23_4a6f_8400_50d5_ae65_7d32,
        kind: Information,
        category: Build,
        title: "A restart waits for the cluster's turn",
        explanation: "A server of a cluster that is to start again waits for the cluster's turn, \
                      which one server holds at a time, and for its quorum to survive its going. \
                      The entry says what it waits for.",
        remedy: "Nothing: the restart follows once the turn is had, within its bound.",
        finding: None,
    };

    /// A restart the cluster's quorum admitted.
    RESTART_ADMITTED = {
        id: "update-restart-admitted",
        message_id: 0xa41e_e4e4_b930_4f71_ab95_e061_86bf_1e86,
        kind: Information,
        category: Build,
        title: "A restart is admitted by the cluster's quorum",
        explanation: "A server of a cluster holds the cluster's turn and starts again: its going \
                      leaves the quorum whole. The entry says how it was admitted.",
        remedy: "Nothing: the entry marks the admission.",
        finding: None,
    };

    /// The cluster's turn a restart had taken was not given back.
    TURN_NOT_GIVEN_BACK = {
        id: "update-turn-not-given-back",
        message_id: 0xa292_0a2e_37bf_42f5_a734_8a63_661c_d883,
        kind: Operational,
        category: Reliability,
        title: "The cluster's turn was not given back",
        explanation: "A restart that was not admitted could not give back the cluster's turn it \
                      had taken. The turn lapses with its lease, and another server waits for it \
                      until then. The entry says what etcd answered.",
        remedy: "Nothing: the lease ends the turn. Where servers wait long, see the cluster's \
                 etcd.",
        finding: None,
    };

    /// The renewal of the cluster's turn waits for etcd.
    TURN_RENEWAL_WAITS = {
        id: "update-turn-renewal-waits",
        message_id: 0xc3df_04c0_5fa6_4f32_aa4b_b425_70cd_e69e,
        kind: Information,
        category: Build,
        title: "The renewal of the cluster's turn waits",
        explanation: "This server started again and puts the cluster's turn it holds under a \
                      lease of its own; it waits for its etcd to answer. The entry says what it \
                      waits for.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The cluster's turn renewed under this server's own lease.
    TURN_RENEWED = {
        id: "update-turn-renewed",
        message_id: 0xd475_038a_c9d3_499b_9ff1_96d0_66e5_7100,
        kind: Information,
        category: Build,
        title: "The cluster's turn is renewed",
        explanation: "This server started again, and the cluster's turn it holds is under a \
                      lease of its own until it is back in the cluster.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The cluster's turn could not be renewed.
    TURN_NOT_RENEWED = {
        id: "update-turn-not-renewed",
        message_id: 0x9518_8e53_0bd3_4807_a6ef_9906_ef93_0966,
        kind: Operational,
        category: Reliability,
        title: "The cluster's turn was not renewed",
        explanation: "This server started again and could not put the cluster's turn under a \
                      lease of its own: its etcd had no client or did not answer. The turn \
                      lapses with the lease it had, and another server may take it before this \
                      one is back in the cluster. The entry says why.",
        remedy: "See the cluster's etcd on this server.",
        finding: None,
    };

    /// The server waits to be back in its cluster.
    REJOIN_WAITS = {
        id: "update-rejoin-waits",
        message_id: 0x4b47_f7e1_b4b7_40d2_b0fe_477c_6b81_2414,
        kind: Information,
        category: Build,
        title: "The server waits to be back in the cluster",
        explanation: "This server started again and waits for its member to be back in the \
                      cluster and the others to keep the quorum. The entry says what it waits \
                      for.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The server is back in its cluster, the turn given back.
    REJOINED = {
        id: "update-rejoined",
        message_id: 0x14b9_86d5_79ba_4085_8c34_efcd_d932_226d,
        kind: Information,
        category: Build,
        title: "The server is back in the cluster",
        explanation: "This server is back in the cluster with the quorum whole, and the \
                      cluster's turn it held is given back: another server may start again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The cluster's quorum was not whole after this server started again.
    REJOIN_SHORT = {
        id: "update-rejoin-short",
        message_id: 0xe8e7_9595_4bbd_43e0_a224_949b_9234_da8b,
        kind: Operational,
        category: Reliability,
        title: "The cluster's quorum was not whole after a restart",
        explanation: "This server started again, and its cluster was not whole within the bound: \
                      its etcd had no client, its member was not back, or the others did not \
                      keep the quorum. A cluster that starts from cold is not whole until its \
                      other servers start too. The turn lapses with its lease. The entry says \
                      why.",
        remedy: "Where the cluster's other servers run, see this server's etcd member and its \
                 k3s.",
        finding: None,
    };

    /// The administrator's word on the cluster's quorum is not had.
    ON_QUORUM_WORD_UNREAD = {
        id: "update-on-quorum-word-unread",
        message_id: 0x4396_504b_bb16_4226_a0dc_e5a0_86a9_8686,
        kind: Operational,
        category: Reliability,
        title: "The administrator's word on the cluster's quorum is not had",
        explanation: "The word an administrator leaves on whether a restart may risk the \
                      cluster's quorum was empty, unknown or could not be read. The restart is \
                      admitted by the quorum, as it is without a word. The entry says which.",
        remedy: "Nothing where no word was meant; otherwise push it again.",
        finding: None,
    };

    /// The days to keep the brake's ledger for were refused.
    BRAKE_KEEP_DAYS_REFUSED = {
        id: "update-brake-keep-days-refused",
        message_id: 0x7512_fe4b_d726_4898_b385_29e3_ab9f_495c,
        kind: Operational,
        category: Security,
        title: "The days to keep the brake's ledger for are no number of days",
        explanation: "atomos-update's brake keep was started with a number of days that is no \
                      whole number from 1 to 3650, and kept nothing: the ledger stays as it \
                      was. The entry says what it was given.",
        remedy: "The unit that keeps the ledger takes the days from the configuration's \
                 retention: install the machine's image again where they disagree.",
        finding: None,
    };

    /// The brake's ledger was kept for its days.
    BRAKE_LEDGER_KEPT = {
        id: "update-brake-ledger-kept",
        message_id: 0xf39a_2577_75ac_40c7_9dc8_664f_6fbc_7830,
        kind: Operational,
        category: Security,
        title: "The velocity brake's ledger is kept for its days",
        explanation: "The velocity brake's ledger on the ESP was kept for the days the \
                      configuration's retention says: every entry older by an authenticated \
                      time was taken away. The entry says the days and how many entries it held \
                      before and holds now. It is said only for a round that changed the \
                      ledger -- appended to it or took entries away --, so that a machine at \
                      rest writes no line for it every hour.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Entries past their days by an unauthenticated clock are kept.
    BRAKE_LEDGER_UNAUTHENTICATED_KEPT = {
        id: "update-brake-ledger-unauthenticated-kept",
        message_id: 0x000c_c781_f253_41df_8eab_1cdb_cc45_f909,
        kind: Operational,
        category: Security,
        title: "Entries of the brake's ledger past their days are kept",
        explanation: "Entries of the velocity brake's ledger are past their days by the wall \
                      clock, which no authenticated time set, and are kept: on a machine whose \
                      clock nothing can set the ESP keeps the brake's evidence without end; on \
                      another they are taken away once an authenticated time says they are old. \
                      The entry says how many.",
        remedy: "Where the machine can set its clock, let it reach its time servers.",
        finding: None,
    };

    /// The brake's ledger could not be kept for its days.
    BRAKE_LEDGER_NOT_KEPT = {
        id: "update-brake-ledger-not-kept",
        message_id: 0x5a84_1e67_0794_4c0f_87dc_d262_93bc_35db,
        kind: Operational,
        category: Security,
        title: "The velocity brake's ledger could not be kept",
        explanation: "The ledger of the velocity brake on the ESP could not be kept for its days: \
                      the ESP's lock or the brake's clock could not be had; or, at the alert \
                      level, the time service said the clock is synchronised where the kernel \
                      marks it unsynchronised or would not say how it marks it, and what would be \
                      taken away for good is not taken by a clock not believed. At the alert \
                      level the ESP has no room left for the velocity brake's ledger, its one \
                      bound: no evidence is taken away for room, and no act passes until room is \
                      made. The ledger stays as it was until the next round. The entry says why, \
                      both answers where they disagreed.",
        remedy: "See why the ESP or the TPM's clock could not be had. Where the service and \
                 the kernel disagree, the kernel's flag is the one the steerer \
                 (atomos-time-steer.service) alone clears: see both units' entries, and do \
                 not trust the service's word until they agree.",
        finding: None,
    };

    /// The boot's check of the version's networks was asked wrongly.
    UPDATE_NETWORKS_MISASKED = {
        id: "update-networks-misasked",
        message_id: 0xf729_5932_2ec1_4389_a661_10ee_28d6_416c,
        kind: Operational,
        category: Build,
        title: "The boot's check of the version's networks was asked wrongly",
        explanation: "The boot's check of the version's own administration \
                      and update networks is asked by its unit with each \
                      network and its profile's uuid, `<network>:<uuid>`, \
                      apart by commas. It was asked with none, or with \
                      words that are no such pair -- the entry says which \
                      --, and checked nothing.",
        remedy: "The unit is written by the build from the machine's \
                 configuration: where it asks wrongly, report the entry \
                 with the configuration's networks.",
        finding: None,
    };

    /// NetworkManager could not be asked for the version's networks, and the boot's check fails.
    UPDATE_NETWORKS_UNASKED = {
        id: "update-networks-unasked",
        message_id: 0x53e8_4ba9_2c7b_465c_9d05_52d5_ccb6_058e,
        kind: Operational,
        category: Reliability,
        title: "NetworkManager could not be asked for the version's networks, and the boot's \
                check fails",
        explanation: "The boot's check of the version's own networks asks \
                      NetworkManager on the system bus of each network's \
                      profile and device. The bus or NetworkManager could \
                      not be asked -- the entry says what failed --, so the \
                      check fails, and a version on trial falls back.",
        remedy: "Read NetworkManager's entries and the bus's just before \
                 this one: a NetworkManager that did not start is the \
                 version's fault, as the check judges it.",
        finding: None,
    };

    /// A network of the version is brought up on its card.
    UPDATE_NETWORK_UP = {
        id: "update-network-up",
        message_id: 0xef90_bfbd_72ba_4b07_8b11_2197_46a8_c752,
        kind: Information,
        category: Build,
        title: "A network of the version is brought up on its card",
        explanation: "The boot's check of the version's own networks found NetworkManager \
                      finished bringing up the network's profile on its card.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A network of the version is being brought up on its card, not
    /// finished within the check's patience.
    UPDATE_NETWORK_COMING_UP = {
        id: "update-network-coming-up",
        message_id: 0x82be_6715_9fb6_4d3a_82f6_d2d3_93bb_9e75,
        kind: Operational,
        category: Reliability,
        title: "A network of the version is being brought up on its card",
        explanation: "The boot's check of the version's own networks found NetworkManager \
                      bringing up the network's profile on its card, not finished within the \
                      check's patience -- the entry says the state NetworkManager says --: \
                      waiting for an answer on the network, no fault of the version's.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A network of the version is not brought up, a fault of the version or its configuration.
    UPDATE_NETWORK_FAULTED = {
        id: "update-network-faulted",
        message_id: 0xb5c5_1284_d4d6_4a03_bcc6_6405_92c1_c1fe,
        kind: Operational,
        category: Reliability,
        title: "A network of the version is not brought up, a fault of the version or its \
                configuration",
        explanation: "The boot's check of the version's own networks found \
                      that NetworkManager does not bring up the network as \
                      the version should: no profile of it loaded, its \
                      profile failed for a reason of the configuration's, a \
                      wired card with its link never brought up, or the \
                      card left alone -- the entry says which. The check \
                      fails, and a version on trial falls back.",
        remedy: "Read the entry's reason against the machine's \
                 configuration of the network, and NetworkManager's entries \
                 of the card; mend the configuration and roll out again.",
        finding: None,
    };

    /// A network the machine is administered or updated on has no card here.
    UPDATE_NETWORK_ABSENT = {
        id: "update-network-absent",
        message_id: 0x4d60_410c_8a07_4bcd_9a2b_9f97_8bf3_0c31,
        kind: Operational,
        category: Reliability,
        title: "A network the machine is administered or updated on has no card here",
        explanation: "The boot's check of the version's own networks found \
                      that NetworkManager knows no device for the network \
                      within the check's patience: a fault of the machine's \
                      hardware or its wiring, which no restart mends and no \
                      other version would. The version is not faulted for \
                      it, and it is said at the critical level (decision \
                      0086).",
        remedy: "See that the card is in the machine and seen by the \
                 kernel, or that the configuration names the card the \
                 machine has.",
        finding: None,
    };

    /// A network of the version is not up for a reason of the network's.
    UPDATE_NETWORK_UNREACHED = {
        id: "update-network-unreached",
        message_id: 0x5a87_a81a_65df_4ff3_8ba2_9cc1_3a3a_abd8,
        kind: Operational,
        category: Reliability,
        title: "A network of the version is not up for a reason of the network's",
        explanation: "The boot's check of the version's own networks found \
                      the network's card without a link -- its cable out, \
                      the other end off, or no access point of it in range \
                      --, or NetworkManager not bringing it up for a reason \
                      of the network's and asking again: the entry says \
                      which. No fault of the version's.",
        remedy: "See to the cable, the other end or the access point.",
        finding: None,
    };

    /// The boot's check fails: NetworkManager does not bring up the version's networks.
    UPDATE_NETWORKS_CHECK_FAILED = {
        id: "update-networks-check-failed",
        message_id: 0x708e_0466_79d8_43db_b267_7cc4_b118_0e89,
        kind: Operational,
        category: Reliability,
        title: "The boot's check fails: NetworkManager does not bring up the version's networks",
        explanation: "The boot's check of the version's own networks ends \
                      failed, naming the networks NetworkManager does not \
                      bring up as this version should; their entries before \
                      this one say why. A version on trial falls back.",
        remedy: "Read the networks' entries before this one, and mend the \
                 configuration they name.",
        finding: None,
    };

    /// What was read of the TPM's minimum and record could not be left for
    /// the units after.
    FLOOR_NOT_LEFT = {
        id: "floor-not-left",
        message_id: 0xb0fe_7641_7c0e_4fe3_a1aa_4b86_b818_8c2c,
        kind: Operational,
        category: Reliability,
        title: "What was read of the minimum version could not be handed on",
        explanation: "`atomos-update floor read` reads the minimum version's counter and the \
                      record of the last version marked good from the TPM, and leaves what it \
                      read for the units after it, which reach no TPM. That could not be \
                      written, as the entry says: the start's check of the version against \
                      the minimum fails.",
        remedy: "Mend what the entry names -- the room or the permissions of the \
                 directory it names -- and start the machine again.",
        finding: None,
    };

    /// The minimum version was not raised to the version that runs.
    MINIMUM_NOT_RAISED = {
        id: "minimum-not-raised",
        message_id: 0xc5de_9f4a_9ef4_4ba8_8bc3_0b40_9f7d_3ebb,
        kind: Operational,
        category: Security,
        title: "The minimum version was not raised",
        explanation: "The version that runs is marked good, and the minimum version the TPM \
                      holds was to be raised to its day, but was not: the version could not \
                      be read, the TPM could not be opened, or it refused or was busy. The \
                      entry says which. An earlier version is still taken until a start \
                      raises it.",
        remedy: "Nothing, where the TPM was busy: the next start marked good raises it. \
                 Where the TPM refuses, its response code is in the entry: see the \
                 TPM's own entries of this start.",
        finding: None,
    };

    /// The velocity brake's ledger asks nothing of its anchor in the TPM, as
    /// it does not read.
    BRAKE_ANCHOR_UNASKED = {
        id: "brake-anchor-unasked",
        message_id: 0x7053_b23d_9217_4014_be1b_ca1f_2278_2a49,
        kind: Operational,
        category: Security,
        title: "The brake's ledger asks nothing of its anchor",
        explanation: "Before each writer's pass the velocity brake keeps its ledger's anchor \
                      in the TPM as the ledger asks. The ledger did not read, as the entry \
                      says, so it asks nothing: the pass puts the ledger aside and begins it \
                      anew.",
        remedy: "Nothing; where it comes at every pass, read the entries of the brake's \
                 ledger before it.",
        finding: None,
    };

    /// The velocity brake's ledger anchor in the TPM was begun or raised as
    /// its ledger asked.
    BRAKE_ANCHOR_KEPT = {
        id: "brake-anchor-kept",
        message_id: 0x7162_7554_7073_40a9_9659_fc08_f33e_67af,
        kind: Operational,
        category: Security,
        title: "The brake's anchor in the TPM is kept as its ledger asks",
        explanation: "The velocity brake's ledger asked its anchor in the TPM to be begun or \
                      raised, and it was. The entry says what was read before and what was \
                      asked.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The TPM refused the velocity brake's ledger anchor.
    BRAKE_ANCHOR_REFUSED = {
        id: "brake-anchor-refused",
        message_id: 0xc1c7_af66_dce5_457c_8214_4078_8fa9_56d2,
        kind: Operational,
        category: Security,
        title: "The TPM refused the brake's anchor",
        explanation: "The velocity brake's ledger anchor in the TPM could not be read, begun \
                      or raised: the TPM refused or was busy, as the entry says with its \
                      response code. The pass keeps its ledger's last anchor.",
        remedy: "Nothing, where the TPM was busy: the next pass asks again. Where it \
                 refuses at every pass, see the TPM's own entries.",
        finding: None,
    };

    /// What was read of the velocity brake's anchor could not be handed to
    /// the writer's pass.
    BRAKE_ANCHOR_NOT_LEFT = {
        id: "brake-anchor-not-left",
        message_id: 0x6648_a820_9351_4986_a1a4_b89d_c8b1_6091,
        kind: Operational,
        category: Security,
        title: "The brake's anchor could not be handed to its pass",
        explanation: "What an earlier run left of the velocity brake's anchor could not be \
                      taken away, or what was read of it now could not be left for the \
                      writer's pass, which reaches no TPM, as the entry says.",
        remedy: "Mend what the entry names -- the room or the permissions of the \
                 directory it names.",
        finding: None,
    };

    /// The version that runs is on trial and its boot did not complete:
    /// the unit that waits for the restart's moment ends at once.
    RESTART_AT_ONCE = {
        id: "update-restart-at-once",
        message_id: 0xd256_43c6_5255_49fb_bf94_dd94_3ec0_d17d,
        kind: Operational,
        category: Reliability,
        title: "The machine starts again at once, its trial not complete",
        explanation: "The unit that decides when the machine starts again found the trial's \
                      reason: the version that runs is on trial and its boot did not \
                      complete. It waits for no person, inhibitor or deadline, and the \
                      machine starts again into the next try or the version before.",
        remedy: "Read the entries of this boot: the failed unit says why the boot did not \
                 complete.",
        finding: None,
    };

    /// No reason to start the machine again is left while a run waits for
    /// the restart's moment: a later push's writer took it away.
    RESTART_REASONS_GONE = {
        id: "update-restart-reasons-gone",
        message_id: 0x285a_1853_367d_46e1_b8dd_36af_f3f9_9bf5,
        kind: Information,
        category: Build,
        title: "The restart waits for the version a push writes",
        explanation: "While the unit that decides when the machine starts again waited, the \
                      reasons in /run/atomos-update-restart were taken away: a later push's \
                      writer took them as it began to overwrite the version written. The \
                      unit waits for the reason that writer leaves, keeping the deadline of \
                      the oldest version not yet run and the warning said (M9.63).",
        remedy: "Nothing: the push under way says how it ends. Where it fails, the \
                 version that runs stays, and the next push writes the version again.",
        finding: None,
    };

    /// The reasons changed while a run waited for the restart's moment: it
    /// decides anew.
    RESTART_DECIDED_ANEW = {
        id: "update-restart-decided-anew",
        message_id: 0x0572_40da_40b3_4f7c_9cd4_2c2c_7aa4_c039,
        kind: Information,
        category: Build,
        title: "The restart is decided anew for the version written now",
        explanation: "The reasons in /run/atomos-update-restart changed while the unit that \
                      decides when the machine starts again waited: a later push wrote \
                      another version. It decides anew by what they say now, by the \
                      deadline of the oldest version not yet run and the warning already \
                      said, which a later version never moves later (M9.63).",
        remedy: "Nothing.",
        finding: None,
    };

    /// The restart's moment could not be decided.
    RESTART_UNDECIDED = {
        id: "update-restart-undecided",
        message_id: 0xdafe_cc55_c171_4a7c_ae26_79fa_50fe_cc10,
        kind: Operational,
        category: Reliability,
        title: "When the machine starts again could not be decided",
        explanation: "The unit that decides when the machine starts again into a version \
                      written could not read what it decides by -- the reasons in \
                      /run/atomos-update-restart or the update's settings -- or logind \
                      failed it on the system bus. It started nothing, and systemd \
                      starts it again a minute later, then at growing pauses up to 16 \
                      minutes, while a reason is left. The entry says what failed.",
        remedy: "Mend what the entry names. Where logind or the bus failed for a moment, \
                 nothing: the next run reads anew, and a person in front of the machine is \
                 warned anew.",
        finding: None,
    };

    /// The restart's wait could not mark that it waits.
    RESTART_UNMARKED = {
        id: "update-restart-unmarked",
        message_id: 0x782f_c03d_e70a_4939_a409_1563_79db_77f5,
        kind: Operational,
        category: Reliability,
        title: "The restart's wait could not mark that it waits",
        explanation: "The unit that waits for the moment the machine starts again into a \
                      version written marks that it waits in its own runtime directory, \
                      /run/atomos-update-waiting, which the machine's report reads: a \
                      version written whose restart nothing waits for is said so there, \
                      and atomos publish stops at it. It could not leave the mark, so the \
                      report says that nothing waits, with this entry among the unit's last \
                      words, while it waits all the same. The entry says what failed.",
        remedy: "Mend what the entry names; the next start of the unit marks anew.",
        finding: None,
    };

    /// The machine starts again now into the version written.
    RESTART_COMES = {
        id: "update-restart-comes",
        message_id: 0x2e78_edf4_09c7_4e1c_acf9_ca4e_4d1b_e829,
        kind: Information,
        category: Build,
        title: "The machine starts again into the version written",
        explanation: "The moment the machine starts again into the version written has come: \
                      a person's warning ran out, or nobody was in front of it, and no block \
                      inhibitor held it; or the deadline of a version marked \
                      security-critical came, when every inhibitor is overridden. The entry \
                      says which (M9.63).",
        remedy: "Nothing.",
        finding: None,
    };

    /// A person in front of the machine is warned of the restart.
    RESTART_WARNED = {
        id: "update-restart-warned",
        message_id: 0xb8a5_07fc_f702_461f_b0aa_850a_6a26_c633,
        kind: Information,
        category: Build,
        title: "The machine starts again in a quarter of an hour",
        explanation: "A version is written and a person is in front of the machine, a \
                      session of theirs at its seat -- a login from afar is nobody there: \
                      the machine starts again into it no sooner than 15 minutes of waking \
                      time from now. A block inhibitor on shutdown -- an unsaved document, \
                      work that writes -- holds it as long as it is held; for a version \
                      marked security-critical until its deadline, and none after it \
                      (M9.63).",
        remedy: "Save what is open. To hold the restart, an app takes a logind block \
                 inhibitor on shutdown; nothing holds it past a deadline the entry names.",
        finding: None,
    };

    /// The restart waits for its moment.
    RESTART_AWAITED = {
        id: "update-restart-awaited",
        message_id: 0xf7fd_3e83_bdb3_4a6a_a0d9_5c95_4f49_61f1,
        kind: Information,
        category: Build,
        title: "The machine starts again into the version written later",
        explanation: "A version is written, and the machine starts again into it at the \
                      moment the entry names at the earliest: at its deadline, or as the \
                      warning or an inhibitor allows (M9.63). Each moment is said once.",
        remedy: "Nothing. To run the version sooner, start the machine again by hand.",
        finding: None,
    };

    /// The TPM's clock was not read for the velocity brake's pass.
    BRAKE_CLOCK_UNREAD = {
        id: "brake-clock-unread",
        message_id: 0xb274_4477_d112_4d7a_9c5a_8d27_1d52_a5db,
        kind: Operational,
        category: Security,
        title: "The TPM's clock was not read for the brake",
        explanation: "Before each writer's pass the velocity brake reads the TPM's clock, one \
                      of the three clocks its windows are counted by. The TPM did not answer, \
                      as the entry says with its response code: the pass is judged by the \
                      boot's clock and by a wall clock NTS set, and holds its acts longer, \
                      never shorter.",
        remedy: "Nothing, where the TPM was busy: the next pass asks again. Where it does \
                 not answer at every pass, see the TPM's own entries.",
        finding: None,
    };

    /// What was read of the boot and the TPM's clock could not be handed
    /// to the writer's pass.
    BRAKE_CLOCK_NOT_LEFT = {
        id: "brake-clock-not-left",
        message_id: 0x38d9_ab12_0543_4ead_93cc_d749_f641_4909,
        kind: Operational,
        category: Security,
        title: "The brake's clocks could not be handed to its pass",
        explanation: "The unit that reads the boot and the TPM's clock for the velocity \
                      brake was handed no boot's identifier, or what it read could not be \
                      left for the writer's pass, which reaches no TPM, as the entry says: \
                      the unit fails, and with it the pass's start.",
        remedy: "Mend what the entry names -- the unit's `ATOMOS_BOOT`, or the room or \
                 the permissions of the directory it names.",
        finding: None,
    };

    /// The boot loader is told to start an entry other than the newest
    /// version: no version is written while it is.
    HELD_BACK_PINNED = {
        id: "update-held-back-pinned",
        message_id: 0xe9ef_8d63_eb1c_4c22_8dad_d45f_9ffe_8c2d,
        kind: Operational,
        category: Security,
        title: "The boot loader is told to start an entry other than the newest version",
        explanation: "The firmware's variable LoaderEntryOneShot or LoaderEntryDefault, or \
                      `default` in loader.conf on the ESP, tells systemd-boot to start an \
                      entry by its name rather than the newest version by itself. A version \
                      written would not be started, or not kept, so the writer writes none \
                      while it does, and atomos never lifts it by itself: a pin is a \
                      person's choice (decision 0067). Whoever stands at the machine at \
                      power-on can set one -- the menu's key d writes LoaderEntryDefault -- \
                      and whoever holds the disk can write loader.conf; so it is said at every \
                      start and every pass of the writer while it stands. The entry says \
                      which, what it names and the version that runs.",
        remedy: "Where it was set on purpose, nothing: the machine stays on the version that \
                 runs. Where it was not, lift it as the entry says -- `bootctl set-default \
                 ''`, `bootctl set-oneshot ''`, or the `default` line taken out of \
                 loader.conf -- and the next pass writes the newest version.",
        finding: None,
    };

    /// A version did not start here three times, and is never written
    /// again.
    HELD_BACK_OUT_OF_TRIES = {
        id: "update-held-back-out-of-tries",
        message_id: 0xba57_3f25_d433_4c8d_8608_9f76_ddfd_3cd9,
        kind: Operational,
        category: Reliability,
        title: "A version that did not start here is not written again",
        explanation: "The system entry of the version the entry names is on the ESP with no \
                      try left: \
                      it did not complete a start three times, and the machine went back to \
                      the version before it. It is never written again; the machine stays on \
                      the version that runs until a newer one is published. Said at every \
                      start and every pass of the writer while its system entry is there.",
        remedy: "Read in the journal of its starts why it did not complete one, mend that, and \
                 publish a newer version.",
        finding: None,
    };

    /// A line of the ESP's list of versions not taken again names a
    /// version.
    HELD_BACK_REFUSED = {
        id: "update-held-back-refused",
        message_id: 0x60e4_4456_7236_4c0c_a553_fe46_37ac_fafe,
        kind: Operational,
        category: Security,
        title: "A version on the list of versions not taken again is never written",
        explanation: "The ESP's list EFI/ATOMOS/update-refused names the version the entry \
                      says, and the writer never writes a version it names. The writer adds a \
                      line where a write's bytes were not what the version was signed as; \
                      but the list is plain text on the ESP, which nothing signs, so whoever \
                      held the disk can add one, and a line naming a version to come keeps \
                      that version from ever being written. Each line is said, at every start \
                      and every pass of the writer -- as many as the writer keeps, sixteen, \
                      the first; a longer list, which the writer never writes, is said once \
                      as such, and the rest of it is not read.",
        remedy: "Where the journal holds the write of that version that left the line, \
                 publish a newer version. Where it holds none, the line was written by \
                 someone else: take it out of the list.",
        finding: None,
    };

    /// The version that runs is of an earlier day than its floor.
    HELD_BACK_BELOW_FLOOR = {
        id: "update-held-back-below-floor",
        message_id: 0x61c2_6f1a_ffcd_4f0a_ad54_bda2_d0ff_84c4,
        kind: Operational,
        category: Security,
        title: "The version that runs is below this machine's floor",
        explanation: "The version that runs is of an earlier day than the minimum version the \
                      TPM holds, or than the last version the TPM records marked good, or, \
                      where neither holds, older than the days a version's own moment admits \
                      it in (decisions 0078 and 0094): a version marked good was gone back \
                      from, started from the boot loader's menu or from an ESP changed. One \
                      on trial falls back; one marked good before runs on, its unit of the \
                      minimum failed. The holes a newer version mended are open while it \
                      runs. Said at every start and every pass of the writer, and in the \
                      answer to a push.",
        remedy: "Start the newest version marked good, or publish a newer version: once it is \
                 written and marked good, the state is gone.",
        finding: None,
    };

    /// The version that runs -- its inputs' newest moment -- is past the
    /// days a release is signed for.
    HELD_BACK_EXPIRED = {
        id: "update-held-back-expired",
        message_id: 0x0587_777b_0474_4d33_8c29_27fb_9611_cdca,
        kind: Operational,
        category: Security,
        title: "The version that runs is built from inputs older than a release's days",
        explanation: "The version that runs is the newest moment of the inputs it was built \
                      from, and that moment is more than thirty days -- as many as a release \
                      is signed for -- before today, by the clock its keeper set: no newer \
                      inputs were locked for this machine, or no version built from them runs \
                      here. Signed releases expire so that withholding updates cannot hold a \
                      device on an old image unnoticed, and the device reports an expired \
                      release (Q-383). Said at every start and every pass of the writer while \
                      it holds; it fails no claim, so that the publication that cures it is \
                      never refused for it.",
        remedy: "Lock newer inputs (`atomos lock update`) and publish the version built from \
                 them; where one is published, read the entries of the writer's passes for \
                 why it was not taken.",
        finding: None,
    };

    /// The boot loader started an entry whose name says another version
    /// than the one that runs.
    HELD_BACK_MISNAMED = {
        id: "update-held-back-misnamed",
        message_id: 0x9dc7_2474_1ef1_4a75_b7ec_a0be_2c27_7b8d,
        kind: Operational,
        category: Security,
        title: "The boot loader started an entry under another version's name",
        explanation: "systemd-boot says it started an entry (LoaderEntrySelected) whose name \
                      is another version's entry's, or begins as one's and is none exactly, \
                      while the version that runs, as its verified root says it, is another: \
                      an entry was put on the ESP under a name the writer never gives it. \
                      systemd-boot starts the newest name first, so it would start that entry \
                      before any version written, and no version is written while it stands. \
                      Said at every start and every pass of the writer.",
        remedy: "Take the file of that name off the ESP: the version marked good under its \
                 own name starts at the next start, and the next pass writes.",
        finding: None,
    };

    /// The version that runs is older than a version marked good on the
    /// ESP: chosen at the boot loader's menu.
    HELD_BACK_CHOSEN_OLDER = {
        id: "update-held-back-chosen-older",
        message_id: 0x2e06_7cbe_fe77_43c3_89f5_a427_ccfa_ad71,
        kind: Operational,
        category: Security,
        title: "An older version chosen at the menu runs, and no update is written over the newer",
        explanation: "The version that runs is older than a version marked good on the ESP: a \
                      person started an older entry at the boot loader's menu, a choice that \
                      start's alone. A version written now would go into the free slot, which \
                      holds the newest version marked good, and take it away; so nothing is \
                      written while the older version runs, and the update waits. The \
                      machine starts the newest version marked good at its next start, \
                      whatever its cause, and the next pass after it writes a version newer \
                      than that one. Nothing here starts the machine again. Where a pin \
                      holds, the pin is said instead: the next start is its entry's.",
        remedy: "Restart the machine when nobody's work is in the way; a choice that is to \
                 hold is `bootctl set-default`, which the writer honours as a pin.",
        finding: None,
    };

    /// What holds the machine back from its updates could not be read.
    HELD_BACK_UNREAD = {
        id: "update-held-back-unread",
        message_id: 0xd412_6902_3d0c_47cd_a937_0326_1191_47e5,
        kind: Operational,
        category: Reliability,
        title: "What holds this machine back from its updates could not be read",
        explanation: "atomos-update held-back reads the version that runs, the ESP and the \
                      firmware's variables to say what holds the machine back from its \
                      updates, and one of them did not read, as the entry says: nothing is \
                      said of the rest.",
        remedy: "Mend what the entry names; the writer refuses a push on the same fault.",
        finding: None,
    };
}
