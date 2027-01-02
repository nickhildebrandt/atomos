// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-hotplug, which admits the devices plugged in
//! and mounts a person's media.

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

    /// A person's medium was mounted for them.
    MEDIA_MOUNTED = {
        id: "media-mounted",
        message_id: 0x0118_d8d6_bd58_4e50_b3fc_3d29_4f25_2df9,
        kind: Information,
        category: Build,
        title: "A person's medium is mounted",
        explanation: "The media service mounted a volume of a stick, a card or a disk for the \
                      person present at the seat, below /run/media/<person>/, by the kernel's \
                      own driver for its file system and with nosuid, nodev, noexec and \
                      nosymfollow; NTFS, UDF and ISO 9660 read-only. The entry names the volume, \
                      its file system and where it is mounted.",
        remedy: "Nothing to do: the medium is in Files' sidebar. It is unmounted, what was \
                 written to it synced, when the session it was mounted in ends; Files' own \
                 unmount and eject come with roadmap M22.759.",
        finding: None,
    };

    /// A medium holds a file system atomos does not mount.
    MEDIA_NOT_MOUNTED = {
        id: "media-not-mounted",
        message_id: 0x6d16_456b_46f1_4a2c_be9d_3741_edc2_2c9a,
        kind: Operational,
        category: Reliability,
        title: "A medium holds a file system atomos does not mount",
        explanation: "A volume of a person's medium holds a file system that is not among those \
                      atomos mounts for people -- FAT, exFAT, ext2 to ext4, Btrfs, XFS, NTFS \
                      (read-only), UDF and ISO 9660 -- or holds none, so the kernel is never \
                      handed it. The entry names the volume and its type as udev's libblkid \
                      found it.",
        remedy: "Read the medium on a machine that reads its file system, or copy what it holds \
                 to a medium formatted as exFAT.",
        finding: None,
    };

    /// A volume could not be mounted.
    MEDIA_MOUNT_FAILED = {
        id: "media-mount-failed",
        message_id: 0xf7f1_da56_304e_43de_9668_c342_104f_9582,
        kind: Operational,
        category: Reliability,
        title: "A medium could not be mounted",
        explanation: "The media service could not mount a volume of a person's medium: its \
                      directory below /run/media could not be made, the device was not the one \
                      udev announced, or the kernel refused the file system -- a damaged one, an \
                      NTFS volume Windows left hibernated or unclean, which atomos never mounts \
                      by force. The entry says which, with the kernel's answer.",
        remedy: "Take the medium out and put it in again; if it is refused again, check it on \
                 the machine that wrote it, and for NTFS shut Windows down fully.",
        finding: None,
    };

    /// A mount of a person's medium was taken down.
    MEDIA_UNMOUNTED = {
        id: "media-unmounted",
        message_id: 0xbd10_f6ff_4c20_4140_93a6_e1e0_b1c9_1d07,
        kind: Information,
        category: Build,
        title: "A medium is unmounted",
        explanation: "The media service unmounted a volume it had mounted for a person -- on \
                      their request, because they logged out, or because the medium was taken \
                      out -- and the kernel wrote what it held first, unless the medium was \
                      taken out before. The entry names the volume and why.",
        remedy: "Nothing to do, unless the medium was taken out while mounted: then what was \
                 being written to it may be lost; put it in again and check its files.",
        finding: None,
    };

    /// A mount could not be taken down.
    MEDIA_UNMOUNT_FAILED = {
        id: "media-unmount-failed",
        message_id: 0x0403_a631_8ba6_4d14_995b_19e9_ef46_9187,
        kind: Operational,
        category: Reliability,
        title: "A medium could not be unmounted",
        explanation: "The media service could not unmount a volume it had mounted for a person: \
                      a program still has a file on it open (the kernel's answer is 'Device or \
                      resource busy'). The mount stays as it was.",
        remedy: "Close the programs that use files on the medium, then unmount it again; do not \
                 take it out until it is unmounted.",
        finding: None,
    };

    /// A drive could not be let go.
    MEDIA_EJECT_FAILED = {
        id: "media-eject-failed",
        message_id: 0xc736_2f3f_9ab5_434c_a85c_d7d0_a531_ed44,
        kind: Operational,
        category: Reliability,
        title: "A drive could not be ejected",
        explanation: "The media service unmounted every volume of a drive the person ejected, \
                      but the kernel refused to let the drive go or to turn its port off. Its \
                      volumes are unmounted all the same, and what was written to them is on the \
                      medium.",
        remedy: "The medium can be taken out: its volumes are unmounted.",
        finding: None,
    };

    /// A request of the media service was refused.
    MEDIA_REQUEST_REFUSED = {
        id: "media-request-refused",
        message_id: 0xbc1f_e2a1_9072_41bb_a46d_c872_8bb4_df8c,
        kind: Operational,
        category: Security,
        title: "A request to mount, unmount or eject was refused",
        explanation: "The media service refused a request to mount, unmount or eject: the caller \
                      was not the person present at the seat, unlocked, or asked for a volume \
                      that is not theirs, not known, holds a file system atomos does not mount, \
                      or whose medium is in an act -- formatted, repaired, resized, moved, \
                      restored or erased -- or one was interrupted. The entry names the \
                      caller's account and why.",
        remedy: "A person mounts, unmounts and ejects their own media while their session is the \
                 seat's active one and unlocked; nothing else may.",
        finding: None,
    };

    /// The media service cannot serve on the system bus.
    MEDIA_BUS_UNUSABLE = {
        id: "media-bus-unusable",
        message_id: 0xdd43_0ebb_3c94_4d47_8721_5e7c_0dee_ad78,
        kind: Operational,
        category: Reliability,
        title: "The media service cannot serve on the system bus",
        explanation: "The media service could not reach the system bus or own its name there, or \
                      its connection failed, so no request to mount, unmount or eject is \
                      answered and Files lists no medium that is not mounted. Media plugged in \
                      while a person is present are still mounted, as long as the service runs.",
        remedy: "Read the entries before this one; systemd starts the service again.",
        finding: None,
    };

    /// The media service's mounter cannot serve.
    MEDIA_MOUNTER_UNUSABLE = {
        id: "media-mounter-unusable",
        message_id: 0x1b5f_ddd9_12f7_4e40_acc9_e4b3_7e7f_0628,
        kind: Operational,
        category: Reliability,
        title: "The media service's mounter cannot serve",
        explanation: "The mounter, the part of the media service that mounts and unmounts \
                      people's media, was not handed its socket by systemd, or the socket \
                      failed, so it ended: no medium is mounted, unmounted or ejected until \
                      systemd starts it again on the next request.",
        remedy: "Read the entries before this one; systemd starts the mounter again when the \
                 media service asks it.",
        finding: None,
    };

    /// The media service cannot keep the USB ports it marked.
    MEDIA_MARKS_NOT_KEPT = {
        id: "media-marks-not-kept",
        message_id: 0xccd6_77ee_921b_41eb_adda_ce64_3887_db90,
        kind: Operational,
        category: Reliability,
        title: "The USB ports marked while nobody was present could not be kept",
        explanation: "The media service remembers each USB port something came to while nobody \
                      was present, so that no medium that comes there later is mounted by \
                      itself until the person mounts one there, and keeps them in its runtime \
                      directory, so that a restart forgets none. It could not write them, for \
                      the reason the entry gives: the service holds them while it runs, and a \
                      restart of it now would forget them.",
        remedy: "See what is wrong with /run/atomos-media/absent -- the file system full, or \
                 something else in its place -- and mend that.",
        finding: None,
    };
}
