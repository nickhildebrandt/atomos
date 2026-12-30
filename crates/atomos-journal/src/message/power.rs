// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-power, the power service: the machine's knobs it
//! found, the kept profile it could not read or keep, each row of a profile
//! written and each setting the hardware did not take, the firmware's own
//! switch of its platform profile followed, the low battery's hold of
//! power-saver, the empty battery's hold and the power-off asked of systemd
//! with its answer, the calls and connections of its socket refused or
//! ended, and its start refused, its failure and its stop.

use super::Message;
use super::declaration::messages;

messages! {
    /// The program was started with arguments, which it takes none of but
    /// `--version`.
    POWER_ARGUMENTS_REFUSED = Message {
        id: 0x35a1_828d_8830_cfbb_a9ad_2339_2b73_a6df,
        name: "power-arguments-refused",
        subject: "The power service was started with arguments it does not take",
        explanation: "atomos-power takes no argument but --version, and was started with \
                      others; it did nothing and ended. The entry says the arguments it \
                      was given.",
        remedy: "Start it without arguments, as its unit does. Where the unit of atomos's \
                 started it so, the image and the program are of different builds: \
                 install the machine's image again.",
        finding: None,
    };

    /// What the machine offers, found once at the start.
    POWER_MACHINE_FOUND = Message {
        id: 0x2d4c_fbeb_d447_9646_c028_72fe_5ad1_3282,
        name: "power-machine-found",
        subject: "The power service found what the machine offers",
        explanation: "At its start the power service read the machine's knobs: the \
                      entry says how many frequency policies it has and their driver, \
                      how many processors take an energy bias, the platform profile's \
                      choices where the firmware has one, and the power profiles the \
                      machine offers -- only those whose row changes something.",
        remedy: "Nothing. A machine that offers fewer profiles than expected lacks the \
                 knobs, or their driver: see the kernel's drivers for its processor and \
                 firmware.",
        finding: None,
    };

    /// The profile the person chose last could not be read.
    POWER_PROFILE_UNREADABLE = Message {
        id: 0xd07c_1a25_7c03_e7c8_4131_5f08_f0ea_e9a9,
        name: "power-profile-unreadable",
        subject: "The power profile chosen last could not be read",
        explanation: "The file under /var/lib/atomos-power that keeps the profile the \
                      person chose last could not be read, and the service takes \
                      balanced instead. The entry says the file and what the system \
                      said.",
        remedy: "See why the file cannot be read -- its permissions, the state \
                 directory's disk -- and choose the profile again, which writes it anew.",
        finding: None,
    };

    /// The file of the profile kept names no profile.
    POWER_PROFILE_UNKNOWN = Message {
        id: 0x30dd_3e24_0e91_9c06_dff7_6b1b_d792_f68a,
        name: "power-profile-unknown",
        subject: "The power profile kept names no profile",
        explanation: "The file under /var/lib/atomos-power that keeps the profile the \
                      person chose last was read but names none of power-saver, balanced \
                      and performance, and the service takes balanced instead. The entry \
                      says the file and what it could not take.",
        remedy: "Choose the profile again, which writes the file anew; nothing but the \
                 service writes it.",
        finding: None,
    };

    /// The profile a person chose could not be kept for the next start.
    POWER_PROFILE_UNKEPT = Message {
        id: 0x30a8_fdab_c39d_5c09_4e6b_3749_e558_da93,
        name: "power-profile-unkept",
        subject: "The power profile chosen could not be kept",
        explanation: "A person chose a power profile, which is in force, but the service \
                      could not write it to the file under /var/lib/atomos-power that \
                      keeps it across restarts and boots. The entry says the profile, the \
                      file and what the system said.",
        remedy: "See why the state directory cannot be written -- a full or read-only \
                 disk -- and choose the profile again once it can.",
        finding: None,
    };

    /// A power supply under sysfs was passed over.
    POWER_SUPPLY_UNREAD = Message {
        id: 0xeb4a_cc63_6820_f7f1_879e_9263_1003_2a9c,
        name: "power-supply-unread",
        subject: "A power supply could not be read",
        explanation: "The service reads every power supply the kernel lists under \
                      /sys/class/power_supply to tell mains from battery and the \
                      battery's charge, and passed one over: its file could not be read \
                      or not understood. The entry names the supply and why. The service \
                      decides without it.",
        remedy: "Where it is the machine's battery or mains adapter, see its driver in \
                 the kernel's log; a supply of a peripheral can be left as it is.",
        finding: None,
    };

    /// The low battery's hold of power-saver placed.
    POWER_LOW_BATTERY_HELD = Message {
        id: 0x74ff_9119_9805_b4e4_2e23_2984_4e08_8518,
        name: "power-low-battery-held",
        subject: "Power-saver is held while the battery is low",
        explanation: "The machine runs on its battery at 20 % or less, and the service \
                      holds power-saver until it runs on mains again; a person's choice \
                      meanwhile is obeyed. The entry says the supply as it was read.",
        remedy: "Connect power, or nothing: the hold ends by itself on mains.",
        finding: None,
    };

    /// The low battery's hold of power-saver ended.
    POWER_LOW_BATTERY_RELEASED = Message {
        id: 0xfa3e_9de7_f922_3e86_f497_8096_5268_cbb5,
        name: "power-low-battery-released",
        subject: "The low battery's hold of power-saver ended",
        explanation: "The machine runs on mains again, and the hold of power-saver the low \
                      battery placed ended: the profile chosen or held is in force again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The empty battery's hold begun: the machine is powered off after it.
    POWER_EMPTY_BATTERY_HELD = Message {
        id: 0x34ea_6492_180d_09dd_c9de_2765_fd6d_7189,
        name: "power-empty-battery-held",
        subject: "The battery is empty and the machine is powered off soon",
        explanation: "The machine runs on its battery at 2 % or less, and the service \
                      powers it off once that has lasted the hold the entry says, \
                      counted while the machine is awake, unless power is connected \
                      first. The entry says the supply as it was read and the hold.",
        remedy: "Connect power at once, or save the work: the power-off is orderly, but \
                 what is not saved is lost.",
        finding: None,
    };

    /// The empty battery's hold begun again, after the machine woke from a
    /// sleep with the battery still empty.
    POWER_EMPTY_BATTERY_HELD_AFTER_WAKE = Message {
        id: 0x1bf5_3f9d_d0e8_291a_9cbb_0e14_cac4_112c,
        name: "power-empty-battery-held-after-wake",
        subject: "The machine woke with an empty battery and is powered off soon",
        explanation: "The machine woke from a sleep while the empty battery's hold ran, \
                      the battery still at 2 % or less: the hold begins again, counted \
                      awake, and the machine is powered off once it has lasted the hold \
                      the entry says unless power is connected first. The entry says \
                      the supply as it was read and the hold.",
        remedy: "Connect power at once, or save the work: the power-off is orderly, but \
                 what is not saved is lost.",
        finding: None,
    };

    /// The empty battery's power-off called off before it was asked.
    POWER_POWEROFF_CALLED_OFF = Message {
        id: 0x0d92_5ef0_fd1a_fd69_db7c_ab9b_3047_7254,
        name: "power-poweroff-called-off",
        subject: "The empty battery's power-off was called off",
        explanation: "During the empty battery's hold, power was connected or the battery \
                      read more than empty, and the machine is not powered off. The \
                      entry says the supply as it was read.",
        remedy: "Nothing; where the battery reads empty and then not in turn, see its \
                 health.",
        finding: None,
    };

    /// The empty battery's power-off called off after it was asked: one
    /// systemd began goes on.
    POWER_POWEROFF_ASKED_NO_MORE = Message {
        id: 0x4735_a116_92d8_7b84_c678_5776_b68b_4c4d,
        name: "power-poweroff-asked-no-more",
        subject: "The empty battery's power-off is asked no more",
        explanation: "The power-off had been asked of systemd when power was connected or \
                      the battery read more than empty: the service asks it no more, but \
                      a power-off systemd has begun goes on. The entry says the supply as \
                      it was read.",
        remedy: "Nothing; start the machine again once it is off.",
        finding: None,
    };

    /// The empty battery's hold is over: the machine is powered off now.
    POWER_POWEROFF_NOW = Message {
        id: 0xebdc_870b_1770_2079_051a_562d_3a0a_67b1,
        name: "power-poweroff-now",
        subject: "The battery is empty and the machine is powered off now",
        explanation: "The empty battery's hold is over without power connected, and the \
                      service asks systemd to power the machine off, whether anyone is \
                      signed in or not. The entry says the supply as it was read.",
        remedy: "Connect power before starting the machine again.",
        finding: None,
    };

    /// systemd took the power-off the service asked.
    POWER_POWEROFF_TAKEN = Message {
        id: 0xc096_0343_e30f_aa37_1035_61f9_98eb_fa5d,
        name: "power-poweroff-taken",
        subject: "systemd took the empty battery's power-off",
        explanation: "systemd's manager started poweroff.target at the service's call over \
                      the system bus. The entry says the job it started, by its object's \
                      path.",
        remedy: "Nothing.",
        finding: None,
    };

    /// systemd's manager refused or could not be reached for the power-off.
    POWER_POWEROFF_REFUSED = Message {
        id: 0x2c9d_6bee_0c10_53d2_c7b2_5c6c_5c01_c103,
        name: "power-poweroff-refused",
        subject: "The machine could not be powered off at an empty battery",
        explanation: "The service asked systemd's manager over the system bus to power \
                      the machine off, and the bus could not be reached, the manager did \
                      not start poweroff.target or answered with no job. It asks again \
                      after the pause the entry says while the battery stays empty; the \
                      same answer again is not said again. The entry says what failed.",
        remedy: "Connect power at once. Then see the system bus and systemd's journal \
                 for why the power-off was refused.",
        finding: None,
    };

    /// The system bus did not answer the power-off within its bound.
    POWER_POWEROFF_UNANSWERED = Message {
        id: 0x565f_45ac_e591_fb24_9480_6446_7858_49a9,
        name: "power-poweroff-unanswered",
        subject: "The system bus does not answer the empty battery's power-off",
        explanation: "The service asked systemd's manager over the system bus to power \
                      the machine off, and the bus or the manager did not answer within \
                      the call's own bound: while it hangs no orderly power-off comes, and \
                      the battery runs out. It asks again after the pause the entry says \
                      while the battery stays empty. The entry says the bus's address and \
                      the bound.",
        remedy: "Connect power at once, or save the work and shut the machine down by \
                 hand. Then see why the system bus hangs.",
        finding: None,
    };

    /// The firmware switched its platform profile to a choice no power
    /// profile stands for.
    POWER_PLATFORM_SWITCH_UNMATCHED = Message {
        id: 0xa89f_8eda_bbe6_478b_3937_0da5_2d42_3e8c,
        name: "power-platform-switch-unmatched",
        subject: "The firmware switched to a platform profile of no power profile",
        explanation: "The firmware switched its platform profile, as a maker's key does, \
                      to a choice that none of power-saver, balanced and performance \
                      stands for: the profile in force stays. The entry says the choice.",
        remedy: "Nothing; a power profile chosen sets the firmware's platform profile to \
                 its own again.",
        finding: None,
    };

    /// The firmware switched its platform profile, and the profile it stands
    /// for is chosen.
    POWER_PLATFORM_SWITCH_FOLLOWED = Message {
        id: 0x3126_18fc_7379_ec6c_bcc2_df80_1be2_0046,
        name: "power-platform-switch-followed",
        subject: "The firmware's switch of its platform profile was followed",
        explanation: "The firmware switched its platform profile, as a maker's key does, \
                      and the service takes it as the person's choice of the power profile \
                      it stands for, as power-profiles-daemon does: every hold ends. The \
                      entry says the firmware's choice and the profile chosen.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The firmware switched its platform profile, and the profile it stands
    /// for could not be chosen.
    POWER_PLATFORM_SWITCH_REFUSED = Message {
        id: 0xdc05_d150_7968_1be0_1b98_f305_10b6_84c5,
        name: "power-platform-switch-refused",
        subject: "The firmware's switch of its platform profile was not followed",
        explanation: "The firmware switched its platform profile, as a maker's key does, \
                      to a choice that stands for a power profile the machine does not \
                      offer: the profile in force stays. The entry says the choice and \
                      why it was refused.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The firmware's platform profile cannot be waited for.
    POWER_PLATFORM_UNWATCHED = Message {
        id: 0x8aec_6f5a_03b2_7537_b571_c110_6be4_8b5a,
        name: "power-platform-unwatched",
        subject: "The firmware's platform profile cannot be waited for",
        explanation: "The kernel marks the platform profile's file when the firmware \
                      switches it, and the service could not wait for that mark: it reads \
                      the file at each wakeup alone, so that a switch is followed late. \
                      The entry says what the kernel said.",
        remedy: "Nothing at once: a switch is followed at the next wakeup. See the \
                 firmware's driver in the kernel's log.",
        finding: None,
    };

    /// A profile's row was written.
    POWER_ROW_WRITTEN = Message {
        id: 0x0771_c3fe_4c0d_448b_0463_026f_bf7f_d76a,
        name: "power-row-written",
        subject: "A power profile's settings were written",
        explanation: "The service wrote the row of the profile in force to the machine's \
                      knobs -- frequency governor, energy preference and bias, boost, \
                      lowest frequency, platform profile -- and read each back. The entry \
                      says the profile, the supply and how many settings read back as \
                      written; each that did not follows as an entry of its own. It is \
                      said again only where other settings than the last time did not \
                      read back.",
        remedy: "Nothing where every setting read back.",
        finding: None,
    };

    /// The machine's own settings were written back.
    POWER_OWN_SETTINGS_BACK = Message {
        id: 0x1825_7f3d_c789_33d3_e42d_3283_0596_f597,
        name: "power-own-settings-back",
        subject: "The machine's own power settings were written back",
        explanation: "The machine runs on mains, no profile is kept and no program holds \
                      one: the service wrote back the settings the machine had at its \
                      start, the kernel's and the firmware's defaults, and read each back. \
                      The entry says how many settings read back as written; each that \
                      did not follows as an entry of its own.",
        remedy: "Nothing where every setting read back.",
        finding: None,
    };

    /// A setting of a row did not read back as written.
    POWER_SETTING_UNMET = Message {
        id: 0x707d_9fe5_e3fb_b4e8_40b6_9aa6_8ecd_fa1c,
        name: "power-setting-unmet",
        subject: "A power setting did not read back as written",
        explanation: "The service wrote a setting of the row in force and the hardware did \
                      not take it: it could not be written, or reads another value. The \
                      entry names the setting's file under /sys, the value written, and \
                      what it reads or what the system said. The service writes it again \
                      after a second, then twice as long each time, up to an hour.",
        remedy: "Where it stays, see the kernel's log for the knob's driver; the \
                 service's state lists the setting as unmet meanwhile.",
        finding: None,
    };

    /// A call on the socket that wants no reply was refused.
    POWER_CALL_REFUSED = Message {
        id: 0x7f79_87bb_7c8f_f98b_9a70_6ea6_fc22_5f02,
        name: "power-call-refused",
        subject: "A call on the power service's socket was refused",
        explanation: "A caller sent a call that wants no reply, and the service could not \
                      take it: an unknown method or a parameter it does not understand. \
                      A call that wants a reply is told why instead. The entry says the \
                      caller's uid and why.",
        remedy: "See which program of that user calls the service, and whether it was \
                 built for another version of its interface.",
        finding: None,
    };

    /// A caller was refused a change of the profile.
    POWER_CHANGE_REFUSED = Message {
        id: 0x51ed_026b_85fa_b542_fa0d_1fa3_6b0e_5911,
        name: "power-change-refused",
        subject: "A change of the power profile was refused",
        explanation: "A caller asked to choose or hold a power profile, and is neither \
                      root nor the person in front of the machine, in the foreground \
                      session of a seat: it may read the state, and not change it. The \
                      entry says the caller's uid and why it was refused.",
        remedy: "Nothing, where the caller was not to change it; otherwise change it \
                 from the session at the machine.",
        finding: None,
    };

    /// A connection could not be taken into the serving loop.
    POWER_CONNECTION_UNSERVED = Message {
        id: 0xf220_1911_dd71_f623_ca57_1ca4_de18_7e93,
        name: "power-connection-unserved",
        subject: "A connection to the power service could not be served",
        explanation: "A connection was accepted on the service's socket and could not be \
                      served: it could not be waited for, or the kernel could not say who \
                      made it. It is closed. The entry says why.",
        remedy: "Where it recurs, see whether the service ran out of descriptors.",
        finding: None,
    };

    /// A connection was ended by the service.
    POWER_CONNECTION_ENDED = Message {
        id: 0x0807_434a_a5e9_126b_be14_917d_676e_ce87,
        name: "power-connection-ended",
        subject: "The power service ended a connection",
        explanation: "The service ended a connection to its socket: its peer sent what is \
                      no call, its socket failed, or as a subscriber it fell more than \
                      the queue's bound behind. A hold the connection placed ends with \
                      it. The entry says the caller's uid and why.",
        remedy: "See which program of that user calls the service; a subscriber cut off \
                 may subscribe again.",
        finding: None,
    };

    /// The kernel's announcements could not be listened to.
    POWER_KERNEL_UNREACHABLE = Message {
        id: 0x95e9_4406_35dc_269c_465f_4052_8aa7_9f73,
        name: "power-kernel-unreachable",
        subject: "The power service could not listen to the kernel",
        explanation: "The service could not listen to the kernel's announcements of power \
                      supplies or make a timer of the boot clock, and ends with failure; \
                      the boot's row is written all the same. The entry says what the \
                      kernel said.",
        remedy: "See the unit's confinement and the kernel's log; systemd starts the \
                 service again.",
        finding: None,
    };

    /// The socket systemd hands the service could not be taken.
    POWER_SOCKET_REFUSED = Message {
        id: 0xbac6_881e_168f_9c55_11dc_54c7_8013_4738,
        name: "power-socket-refused",
        subject: "The power service could not take its socket",
        explanation: "systemd hands the service its socket as its standard input, and \
                      what it was handed could not be taken or is no Unix stream socket \
                      that listens. It ends with failure; the boot's row is written all \
                      the same. The entry says what it was handed.",
        remedy: "Start the service by its socket unit, atomos-power.socket, as the image \
                 does; never by hand.",
        finding: None,
    };

    /// The serving loop could not be made.
    POWER_SERVING_NOT_STARTED = Message {
        id: 0x6a8f_baab_4b61_63ca_20b5_65a8_ce60_acad,
        name: "power-serving-not-started",
        subject: "The power service's loop could not be made",
        explanation: "The service could not make the loop it serves its socket and waits \
                      on the kernel by, and ends with failure; the boot's row is written \
                      all the same. The entry says what the system said.",
        remedy: "See the kernel's log and the unit's confinement; systemd starts the \
                 service again.",
        finding: None,
    };

    /// The service cannot go on.
    POWER_FAILED = Message {
        id: 0x756a_7778_2cfe_5faf_c1ed_8543_d092_fe8c,
        name: "power-failed",
        subject: "The power service cannot go on",
        explanation: "While it served, the kernel's announcements ended or failed, its \
                      socket failed or its loop did, and the service ends with failure. \
                      The entry says what failed.",
        remedy: "Nothing at once: systemd starts the service again. Where it recurs, see \
                 the kernel's log.",
        finding: None,
    };

    /// The service stops, as systemd asked.
    POWER_STOPPING = Message {
        id: 0xf3ae_5247_904e_eabb_e396_523c_f1a4_125e,
        name: "power-stopping",
        subject: "The power service stops, as it was asked",
        explanation: "The power service was asked to stop by the signal the entry names, \
                      as systemd sends it when the unit is stopped or the machine shuts \
                      down, and stops cleanly. Its socket stays with systemd, and the \
                      next call starts it again.",
        remedy: "Nothing.",
        finding: None,
    };
}
