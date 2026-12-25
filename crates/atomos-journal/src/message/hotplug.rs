// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-hotplug, which admits the devices plugged in.

use super::declaration::messages;

messages! {
    /// `atomos-hotplug open` opened every gate, as the service could not
    /// run.
    USB_GATES_OPENED = {
        id: "usb-gates-opened",
        message_id: 0x249e_c0a3_222a_4268_867f_befd_a531_6eca,
        kind: Operational,
        category: Security,
        title: "Every USB device is admitted, as the USB service could not run",
        explanation: "The service that decides which USB device gets a driver, and when, \
                      failed to start again and again, and systemd ran \
                      `atomos-hotplug open` in its place: every USB device, plugged in \
                      now or later, gets its driver, also while the machine is locked, \
                      until the machine starts again. No device ended the service. \
                      Where a switch of the kernel refused to open, the entry says so, \
                      and the devices behind it get no driver.",
        remedy: "Read the entries of atomos-hotplug before this one, which say why the \
                 service could not run, and mend that; start the machine again to have \
                 the service decide once more. Until then, plug in nothing you do not \
                 trust while the machine is locked.",
        finding: None,
    };

    /// `atomos-hotplug open` opened nothing: a device may have ended the
    /// service.
    USB_GATES_KEPT = {
        id: "usb-gates-kept",
        message_id: 0xe015_dc27_3eb1_4504_9805_d44a_ed2e_bdd3,
        kind: Operational,
        category: Security,
        title: "No new USB device is admitted, as one may have ended the USB service",
        explanation: "The service that decides which USB device gets a driver could not \
                      run, and the mark it writes before it lets a driver near a device \
                      was found -- or the marks could not be read -- so a device may have \
                      ended it. `atomos-hotplug open` therefore opens no gate: no USB \
                      device new to the machine gets a driver until the machine starts \
                      again, so that a device that ends the service on purpose gains \
                      nothing by it. The entry names the mark.",
        remedy: "Unplug the USB devices plugged in last, and start the machine again; \
                 if the service ends once more, report the device to atomos.",
        finding: None,
    };

    /// The service started and found the mark of a device it was admitting
    /// when it last ended.
    USB_DEVICE_ENDED_THE_SERVICE = {
        id: "usb-device-ended-the-service",
        message_id: 0xe54e_b57c_9fe2_4b44_9ae2_278f_02e5_0408,
        kind: Operational,
        category: Security,
        title: "A USB device ended the USB service, and is refused",
        explanation: "The service that decides which USB device gets a driver ended \
                      while it admitted the USB device whose mark the entry names: the \
                      device's driver, or the device itself, took the service down. The \
                      device is refused until the machine starts again, and never decided \
                      again before.",
        remedy: "Unplug the device and do not use it on this machine; report it to \
                 atomos if it is one you trust.",
        finding: None,
    };

    /// The kernel's announcements of its devices cannot be listened to, or
    /// were no longer read: the service ends.
    USB_ANNOUNCEMENTS_UNHEARD = {
        id: "usb-announcements-unheard",
        message_id: 0x0dd5_6acf_2eca_42f4_bc33_c6c9_ffee_e83d,
        kind: Operational,
        category: Security,
        title: "The kernel's announcements of its devices cannot be heard",
        explanation: "The service hears that a USB device came by the kernel's \
                      announcements (a netlink socket of uevents), which the kernel \
                      refused, or which failed while they were read, as the entry says. \
                      Without them it cannot decide a device as it comes, so it ended; \
                      systemd starts it again, and opens every gate where it cannot.",
        remedy: "Read the error the entry names: a kernel without netlink's uevents, or a \
                 unit that keeps the service from them, cannot run it.",
        finding: None,
    };

    /// The running kernel's release could not be read, so its modules are
    /// not found.
    KERNEL_RELEASE_UNKNOWN = {
        id: "usb-kernel-release-unknown",
        message_id: 0x1f91_0cfc_9f71_423f_aeff_633a_c96b_069e,
        kind: Operational,
        category: Reliability,
        title: "The running kernel's release is not known",
        explanation: "The service finds the kernel's modules and their tables by the \
                      running kernel's release, which the kernel answers by uname(2), and it \
                      answered none, or one that names no directory. \
                      No driver is loaded for a device plugged in, and the service ends.",
        remedy: "Nothing on the machine mends it: the release is the running kernel's own \
                 word. Report it as a defect of the machine's, with the entry.",
        finding: None,
    };

    /// The kernel's tables of its modules are not of their form.
    MODULE_TABLES_UNFORMED = {
        id: "usb-module-tables-unformed",
        message_id: 0x458e_870a_2bcf_4bbe_a5e8_1ada_ac0e_059c,
        kind: Operational,
        category: Reliability,
        title: "The kernel's tables of its modules are not read",
        explanation: "The service reads the running kernel's tables of its modules \
                      (modules.alias and its siblings, in the directory the entry names) \
                      to know which driver would take an interface, and one of them could \
                      not be read or is not of the form the kernel writes; the entry says \
                      which, and why. No driver counts as one of a family, so \
                      a keyboard, mouse or screen plugged in while the machine is locked \
                      is held until it is unlocked.",
        remedy: "Install the kernel's modules again, or update the machine, so that its \
                 tables are whole.",
        finding: None,
    };

    /// The service's runtime directory cannot be used: it does not start.
    USB_RUNTIME_DIRECTORY_UNUSABLE = {
        id: "usb-runtime-directory-unusable",
        message_id: 0x9468_0b1e_5b78_456f_8952_b959_b6b1_8d3b,
        kind: Operational,
        category: Reliability,
        title: "The USB service cannot use its runtime directory",
        explanation: "The service keeps the marks of the devices that ended it, what came \
                      while the machine was locked and what was there at the lock in its \
                      runtime directory, which the entry names, and could not make or \
                      read it. Without it, it cannot refuse a device that ended it, so it \
                      does not start; systemd starts it again, and opens every gate where \
                      it cannot.",
        remedy: "See what is wrong with /run/atomos-hotplug -- the file system full, or \
                 something else in its place -- and mend that.",
        finding: None,
    };

    /// What the service remembers of the lock in its runtime directory
    /// could not be read, written or removed.
    USB_MEMORY_NOT_KEPT = {
        id: "usb-memory-not-kept",
        message_id: 0x923e_e1b8_8e72_47cc_9c78_7b52_b9f5_b416,
        kind: Operational,
        category: Security,
        title: "The USB service could not keep what it remembers of the lock",
        explanation: "The service keeps in its runtime directory what was there when the \
                      machine was locked and what came while it was locked, so that a \
                      restart forgets none of it; one of these could not be read, written \
                      or removed. The entry says which, and what follows: a restart that \
                      may forget a device, or what was there at the lock held while the \
                      lock lasts. Where it is of one device, ATOMOS_USB_NAME names it. \
                      The service goes on.",
        remedy: "See what is wrong with /run/atomos-hotplug -- the file system full, or \
                 its permissions changed -- and mend that; a device held meanwhile is \
                 decided again once it is plugged in again.",
        finding: None,
    };

    /// The mark that refuses a device should its driver end the service
    /// could not be written: the device is held.
    USB_MARK_NOT_WRITTEN = {
        id: "usb-mark-not-written",
        message_id: 0x713a_2ce2_c851_4796_8344_3883_f9cf_86cd,
        kind: Operational,
        category: Security,
        title: "A USB device is held, as its mark could not be written",
        explanation: "Before a device is admitted the service writes its mark in its \
                      runtime directory, so that a device whose driver ends the service \
                      is refused once it starts again. The mark of the device \
                      ATOMOS_USB_NAME names could not be written, so the device is held \
                      rather than admitted unguarded. The service goes on.",
        remedy: "See what is wrong with /run/atomos-hotplug -- the file system full, or \
                 its permissions changed -- and mend that; the device is decided again \
                 once it is plugged in again.",
        finding: None,
    };

    /// The mark of a device decided could not be removed: it is refused
    /// once the service starts again.
    USB_MARK_NOT_REMOVED = {
        id: "usb-mark-not-removed",
        message_id: 0xcd9c_197b_96af_4ea5_a5a9_d4a1_dfb7_9a14,
        kind: Operational,
        category: Security,
        title: "A USB device's mark could not be removed",
        explanation: "The device ATOMOS_USB_NAME names was decided, and the mark the service \
                      wrote before it could not be removed: should the service start again \
                      before the mark is gone, it takes the device as one that ended it and \
                      refuses it. The service goes on.",
        remedy: "See what is wrong with /run/atomos-hotplug -- its permissions changed, or \
                 the file system read-only -- and mend that; a device refused by a stale \
                 mark is admitted again once the machine starts again.",
        finding: None,
    };

    /// The latch on the session's lock, kept by a run before, could not be
    /// read.
    PRESENCE_LATCH_UNREADABLE = {
        id: "usb-presence-latch-unreadable",
        message_id: 0xab2c_a438_f598_4bd9_9ee2_c00f_9c19_24e2,
        kind: Operational,
        category: Security,
        title: "The latch on the session's lock could not be read",
        explanation: "The USB service keeps a latch on what logind said of the person's lock \
                      in its runtime directory, so that a restart does not forget a lock it \
                      heard, and could not read it as it started, for the reason the entry \
                      gives. As the latch may have held a lock, the person's session counts \
                      as locked until its lock is shown and taken away.",
        remedy: "See what is wrong with /run/atomos-hotplug/presence and mend that; \
                 locking and unlocking the session sets the latch right.",
        finding: None,
    };

    /// The latch on the session's lock could not be kept.
    PRESENCE_LATCH_NOT_KEPT = {
        id: "usb-presence-latch-not-kept",
        message_id: 0x92c3_4d2e_43e0_4cdf_a5a9_4e9f_d89f_bfe4,
        kind: Operational,
        category: Security,
        title: "The latch on the session's lock could not be kept",
        explanation: "The USB service keeps a latch on what logind said of the person's lock \
                      in its runtime directory, so that a restart does not forget a lock it \
                      heard, and could not write it, for the reason the entry gives: a \
                      restart of the service now would forget a lock it heard. It is said \
                      once, until the latch is kept again.",
        remedy: "See what is wrong with /run/atomos-hotplug/presence -- the file system \
                 full, or something else in its place -- and mend that.",
        finding: None,
    };

    /// logind lets nothing delay the sleep.
    SLEEP_DELAY_REFUSED = {
        id: "usb-sleep-delay-refused",
        message_id: 0xd937_156e_5506_4425_a592_8076_92da_2e51,
        kind: Operational,
        category: Security,
        title: "logind refused the USB service a delay of the sleep",
        explanation: "Before the machine sleeps, the service remembers which devices are \
                      plugged in, so that one that comes back as the machine wakes is \
                      admitted as what was there; it asks logind for a `delay` inhibitor \
                      of sleep to have the time, and logind refused it, or answered in a \
                      form systemd's logind does not. A device that comes back as the \
                      machine wakes may then be held as new. It is said once, until \
                      logind gives one.",
        remedy: "See whether a policy or another logind keeps the service from \
                 inhibiting sleep; a device held after a wake works once the person \
                 unlocks.",
        finding: None,
    };

    /// The service holds its own program and libraries in memory.
    USB_OWN_FILES_HELD = {
        id: "usb-own-files-held",
        message_id: 0xb36e_bc1e_a753_42f0_b178_5be6_e061_2e7f,
        kind: Information,
        category: Build,
        title: "The USB service holds its own files in memory",
        explanation: "Where a person sits at the machine, logind waits for the \
                      service's delay of the sleep before the machine sleeps, so the \
                      service holds its own program and libraries in memory, locked, \
                      for as long as it serves: the round it runs then reads none of \
                      them from a disk that sleeps (decision 0400). The entry says how \
                      many files and how much memory they hold.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A file of the service's own could not be held in memory.
    USB_OWN_FILE_UNHELD = {
        id: "usb-own-file-unheld",
        message_id: 0x2cc1_4718_a12c_43bc_b37d_a777_13b3_288c,
        kind: Operational,
        category: Reliability,
        title: "A file of the USB service's own is not held in memory",
        explanation: "The service could not open, map or lock one of its own program's \
                      files or libraries; the entry names it and why. The round before \
                      the machine sleeps may then wait for a disk that sleeps.",
        remedy: "Where the lock was refused, the unit's bound of locked memory is too \
                 small: report it.",
        finding: None,
    };

    /// Signals of logind's were lost to a full connection.
    LOGIND_SIGNALS_LOST = {
        id: "usb-logind-signals-lost",
        message_id: 0x38b3_0ab9_effc_499d_80fd_4694_a537_954b,
        kind: Operational,
        category: Security,
        title: "Signals of logind's were lost",
        explanation: "logind's signals of the session's lock and the machine's sleep came \
                      faster than the USB service read them, and the bus dropped as many \
                      as ATOMOS_SIGNALS_LOST counts. As a lost one may have been a lock, \
                      the person's session counts as locked until its lock is shown and \
                      taken away.",
        remedy: "Nothing, unless it recurs: then see what keeps the service from \
                 running, or what floods the system bus.",
        finding: None,
    };

    /// logind cannot be reached: nobody counts as present.
    LOGIND_UNREACHABLE = {
        id: "usb-logind-unreachable",
        message_id: 0x719d_451d_4e68_4e08_a61f_1f80_ec14_eb05,
        kind: Operational,
        category: Security,
        title: "logind cannot be reached, so nobody counts as present",
        explanation: "The USB service asks logind whether a person is at the seat, and \
                      could not reach it on the system bus, for the reason the entry \
                      gives. Until it can, the machine counts as locked: a new USB device \
                      gets no driver unless it is a hub, an input device or what was \
                      there. The service asks again every two seconds.",
        remedy: "See why the system bus or systemd-logind is not running, and mend that; \
                 the service finds logind by itself once it is there.",
        finding: None,
    };

    /// logind can no longer be heard: nobody counts as present.
    LOGIND_LOST = {
        id: "usb-logind-lost",
        message_id: 0x3519_f2c0_54d3_4106_a4da_7bf5_4cd8_7c08,
        kind: Operational,
        category: Security,
        title: "logind can no longer be heard, so nobody counts as present",
        explanation: "The USB service heard logind, and its connection failed, or logind \
                      answered in a form systemd's logind does not, as the entry says. \
                      Until logind is reached again, the machine counts as locked: a new \
                      USB device gets no driver unless it is a hub, an input device or \
                      what was there.",
        remedy: "See why the system bus or systemd-logind stopped, and mend that; the \
                 service reaches logind again by itself.",
        finding: None,
    };

    /// A USB controller's interfaces could not be held: the round
    /// configures nothing.
    USB_CONTROLLER_NOT_HELD = {
        id: "usb-controller-not-held",
        message_id: 0x9dbb_cbf8_0c33_4a30_8ab1_c271_b3dd_b130,
        kind: Operational,
        category: Security,
        title: "A USB controller's interfaces could not be held",
        explanation: "Before a device is configured, the service makes its controller \
                      hold each new interface until it is decided \
                      (interface_authorized_default), and the kernel refused that, as the \
                      entry says. An interface of a device configured then would get its \
                      driver at once, so no device is configured in that round; the \
                      service tries again at the next.",
        remedy: "See whether the kernel lacks USB interface authorisation, or whether \
                 something else writes the controller's switches, and mend that.",
        finding: None,
    };

    /// The service saw the machine locked or unlocked.
    USB_STATE_SEEN = {
        id: "usb-state-seen",
        message_id: 0x9264_b9b2_9060_4076_880b_753f_feba_f7e3,
        kind: Operational,
        category: Security,
        title: "The USB service sees the machine locked or unlocked",
        explanation: "The service decides each USB device by whether the machine is \
                      locked -- nobody present at its seat, or a machine without one -- or \
                      unlocked, and saw that change, or saw it first. ATOMOS_USB_STATE says \
                      which: `locked` or `unlocked`.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A USB device could not be configured.
    USB_DEVICE_NOT_CONFIGURED = {
        id: "usb-device-not-configured",
        message_id: 0xc3b1_6403_d7b2_4148_bf1f_925e_9d8f_72ae,
        kind: Operational,
        category: Reliability,
        title: "A USB device could not be configured",
        explanation: "The service allows each USB device the configuration it asks for, so \
                      that its interfaces are made and decided, and the kernel refused it \
                      for the device ATOMOS_USB_NAME names, for the reason the entry \
                      gives. None of \
                      the device's interfaces is made, and the device does not work; the \
                      service tries again at its next round.",
        remedy: "Plug the device in again, or into another port; one that keeps failing \
                 asks for more current than the port gives, or is faulty.",
        finding: None,
    };

    /// A USB interface decided admitted could not be.
    USB_INTERFACE_NOT_ADMITTED = {
        id: "usb-interface-not-admitted",
        message_id: 0xabd9_d9e6_6a7f_4035_bc22_56b5_5d0c_3a1d,
        kind: Operational,
        category: Security,
        title: "A USB interface could not be admitted",
        explanation: "The service decided to admit the USB interface ATOMOS_USB_NAME names, and \
                      the kernel refused to let a driver take it, for the reason the entry \
                      gives. The interface stays without its driver; the service tries \
                      again at its next round.",
        remedy: "Plug the device in again; if it keeps failing, read the kernel's own \
                 entries about it.",
        finding: None,
    };

    /// A USB interface was admitted: it gets its driver.
    USB_ADMITTED = {
        id: "usb-admitted",
        message_id: 0xebc1_38bc_4bfb_4d04_8c35_3c24_6d79_2243,
        kind: Operational,
        category: Security,
        title: "A USB device's interface gets its driver",
        explanation: "The service admitted the USB interface ATOMOS_USB_NAME names while \
                      the machine was as ATOMOS_USB_STATE says: everything while it is \
                      unlocked; while it is locked, a hub, a keyboard, mouse or screen no \
                      driver of another kind would take, what is fixed in the machine and \
                      what was there at the lock. The entry says which. It is said once \
                      for as long as the verdict stands.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A USB interface was held: it gets no driver for now.
    USB_HELD = {
        id: "usb-held",
        message_id: 0x7765_f3fa_80c9_4695_8983_b33b_719e_a05a,
        kind: Operational,
        category: Security,
        title: "A USB device's interface is held without its driver",
        explanation: "The service held the USB interface ATOMOS_USB_NAME names while the \
                      machine was as ATOMOS_USB_STATE says: a device new while the machine \
                      is locked gets no driver until it is unlocked, one that came while \
                      it was locked waits for the person's answer once it is, and the \
                      other interfaces of a device one of whose interfaces is refused are \
                      held with it. The entry says which. It is said once for as long as \
                      the verdict stands.",
        remedy: "Unlock the machine to admit a new device; to admit one that came while \
                 it was locked, answer the question the desktop asks.",
        finding: None,
    };

    /// A USB device or interface was refused.
    USB_REFUSED = {
        id: "usb-refused",
        message_id: 0xd24b_fa28_e513_4038_8bd5_ab9f_7c3c_7a71,
        kind: Operational,
        category: Security,
        title: "A USB device or interface is refused",
        explanation: "The service refused the USB device or interface ATOMOS_USB_NAME names \
                      while the machine was as ATOMOS_USB_STATE says: it says it is a hub \
                      or an input device while a driver of another kind would take it -- \
                      the way a device poses as a keyboard to type into a locked machine \
                      -- or it ended the service before. It is said once for as long as \
                      the verdict stands.",
        remedy: "Unplug the device: it is not what it says it is, or it is faulty. If \
                 you trust it, report it to atomos.",
        finding: None,
    };

    /// The service, or the unit that opens the gates, runs without the
    /// Landlock domain it lays on itself.
    USB_SERVICE_UNCONFINED = {
        id: "usb-service-unconfined",
        message_id: 0xdb64_9b1c_317b_4de8_a8f9_530b_263b_f57a,
        kind: Operational,
        category: Security,
        title: "The USB service runs without the confinement it lays on itself",
        explanation: "atomos-hotplug narrows where it may write, before its first round, to \
                      the USB controllers it finds, the bus's probe and its own runtime \
                      directory, by a Landlock domain (decision 0310), and the kernel \
                      refused a step of it, which the entry names. It goes on all the same, \
                      its writes bounded by its unit alone: below every device of the \
                      machine's in /sys/devices, not below the USB controllers alone.",
        remedy: "Start the machine with a kernel that speaks Landlock's sixth version, as \
                 every atomos image's does; report it to atomos if it does.",
        finding: None,
    };

    /// The service could not make systemd's stop readable.
    USB_SERVICE_STOP_UNHEARD = {
        id: "usb-service-stop-unheard",
        message_id: 0x6378_f133_19fc_45d4_a756_5366_b5a1_516d,
        kind: Operational,
        category: Security,
        title: "The USB service cannot hear systemd ask it to stop",
        explanation: "atomos-hotplug runs as the first process of a PID namespace of its \
                      own, which no signal reaches that it has no handler for, and reads \
                      systemd's SIGTERM from a descriptor; the kernel refused to block the \
                      signal or to make the descriptor. It ended at once, and systemd \
                      starts it again.",
        remedy: "Read the entry's cause; report it to atomos.",
        finding: None,
    };

    /// A USB controller came that the service's domain does not reach: it
    /// ends, to be started again around it.
    USB_CONTROLLER_OUTGROWN = {
        id: "usb-controller-outgrown",
        message_id: 0x12cc_6428_abf1_4cc7_b808_c824_abd2_ac30,
        kind: Operational,
        category: Security,
        title: "A USB controller came beyond the USB service's reach, which starts again",
        explanation: "The USB controller the entry names -- a dock's, or one whose driver \
                      loaded after the service started -- lies outside the Landlock domain \
                      the service laid at its start, which can be narrowed and never \
                      widened. The service ends, and its unit starts it again at once \
                      around the controllers there are then; nothing below the controller \
                      is configured meanwhile. Its mark is left among the devices', so that \
                      controllers that come again and again end the service for good with \
                      every gate kept shut.",
        remedy: "Nothing, where it is said once as a dock is plugged in. Said again and \
                 again, unplug the dock or the device whose controller comes and goes.",
        finding: None,
    };

    /// The mark of a controller that ended the service could not be
    /// written.
    USB_CONTROLLER_MARK_NOT_KEPT = {
        id: "usb-controller-mark-not-kept",
        message_id: 0xc550_4785_4b23_488c_bfb2_2872_23ce_e9b4,
        kind: Operational,
        category: Security,
        title: "That a USB controller ended the USB service cannot be kept",
        explanation: "The service ended for a USB controller that came beyond its reach, and \
                      could not write the mark that says so in its runtime directory, for \
                      the cause the entry names. Without it, controllers that come again \
                      and again could end the service for good with no mark found, and the \
                      unit that opens the gates would open every one.",
        remedy: "Read the entry's cause and mend the runtime directory; unplug the dock \
                 that came last until then.",
        finding: None,
    };

    /// A controller that ended an earlier run is reached by this one.
    USB_CONTROLLER_REACHED = {
        id: "usb-controller-reached",
        message_id: 0x3dd4_e110_f3aa_450d_a265_c564_5908_b8e4,
        kind: Operational,
        category: Security,
        title: "A USB controller that ended the USB service is reached now",
        explanation: "A run before this one ended for the USB controller the entry names, \
                      which came beyond its reach; this run's domain reaches it, and its \
                      mark is removed, so that a later failure of the service for another \
                      cause opens the gates as it would have.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The mark of a controller this run reaches could not be removed.
    USB_CONTROLLER_MARK_NOT_REMOVED = {
        id: "usb-controller-mark-not-removed",
        message_id: 0x617a_b9b1_9ef1_44c2_be55_90c7_c6fc_5493,
        kind: Operational,
        category: Security,
        title: "The mark of a USB controller the USB service reaches cannot be removed",
        explanation: "A run before this one ended for the USB controller the entry names, \
                      which this run reaches; its mark could not be removed, for the cause \
                      the entry names, and stays: should the service fail for good for \
                      another cause, the unit that opens the gates finds it and opens none.",
        remedy: "Read the entry's cause and mend the runtime directory.",
        finding: None,
    };
}
