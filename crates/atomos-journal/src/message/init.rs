// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos-init` as a program of the started system
//! (`atomos_init::boot::as_a_program`): asked one word by the unit that
//! runs it, it puts every console on the screen, says whether the SSH host
//! key made at a start may be sealed to the TPM and puts the sealed key on
//! the ESP, and says why a sealed key did not open (decision 0065, roadmap
//! M4.276). It says its entries on its standard error, as text, which
//! journald takes from the stream its unit hands it and shows on the
//! console as well. As the machine's first process it says what it does in
//! the kernel's log, before any journal runs, which no message names but
//! one: a partition on another disk carrying the GUID of the machine's ESP
//! ([`INIT_ESP_GUID_ON_ANOTHER_DISK`]), whose line names its message at its
//! head after the program's name, `atomos-init: [esp-guid-on-another-disk]
//! ...`, as journald's reader of the kernel's log takes the name before the
//! colon for the program (`SYSLOG_IDENTIFIER`) and the rest for its text,
//! which `atomos_journal::identity` reads the message's name from
//! (decision 0256 as amended 2026-12-27).

use super::declaration::messages;

messages! {
    /// Every console was put on the screen of a machine whose kernel line
    /// keeps them off it, for the unit a failure starts.
    INIT_CONSOLES_ON_THE_SCREEN = {
        id: "init-consoles-on-the-screen",
        message_id: 0x172f_b495_b28d_1d3a_b5d0_6b49_d6c5_2864,
        kind: Operational,
        category: Reliability,
        title: "Every console is on the screen",
        explanation: "A unit that a failure starts asked atomos-init to put \
                      every console on the screen of a machine whose kernel \
                      line keeps them off it (decision 0269), so that what \
                      follows is seen by whoever stands in front of the \
                      machine; or the entry says why that failed, as the \
                      kernel answered.",
        remedy: "Where it failed, read the kernel's answer: the failure's \
                 own entries are in the journal all the same.",
        finding: None,
    };

    /// atomos-init was asked as a program of the started system with no
    /// word of its own.
    INIT_ASKED_WRONGLY = {
        id: "init-asked-wrongly",
        message_id: 0x5334_524a_90fd_3c34_33a0_aca1_5412_6185,
        kind: Operational,
        category: Reliability,
        title: "atomos-init was asked something it does not do",
        explanation: "As a program of the started system atomos-init is \
                      asked one of its words alone; it was asked none of \
                      them, or more, and did nothing. The entry names the \
                      words it takes.",
        remedy: "A unit of atomos's runs it with one word; one that runs it \
                 otherwise was not written by atomos. Read which unit ran it \
                 in the entry's fields.",
        finding: None,
    };

    /// A key made at this start may be sealed: PCR 12 holds noughts.
    INIT_SSH_HOST_KEY_SEALING_ALLOWED = {
        id: "ssh-host-key-sealing-allowed",
        message_id: 0x01ef_727b_968c_b938_65e3_4107_e03e_1814,
        kind: Information,
        category: Build,
        title: "The SSH host key made at this start may be sealed",
        explanation: "PCR 12 holds noughts: nothing configured this boot \
                      from outside its image, so a key sealed to the TPM now \
                      opens at every later start of the machine (decision \
                      0065).",
        remedy: "Nothing.",
        finding: None,
    };

    /// The SSH host key made at this start was not sealed, and is not
    /// served.
    INIT_SSH_HOST_KEY_NOT_SEALED = {
        id: "ssh-host-key-not-sealed",
        message_id: 0x3ca1_9f2f_c7ef_6bd5_39b4_65db_a1c1_ed77,
        kind: Operational,
        category: Security,
        title: "The SSH host key made at this start was not sealed",
        explanation: "A start that found no sealed SSH host key on the ESP \
                      made one, and it was not sealed to the TPM and put on \
                      the ESP: the machine has no TPM, the boot was \
                      configured from outside its image, the version is on \
                      trial, a sealed key is on the ESP already, the \
                      installation's mark that a key is to be made is not \
                      there, or the sealing did not end. The entry says \
                      which. A key is \
                      served only once it is sealed, so this start offers no \
                      SSH, and no identity a client saw is lost.",
        remedy: "Do as the entry says of its cause: switch the TPM on, or \
                 start without a command line from outside the image. A \
                 version on trial needs nothing: without SSH its trial is \
                 not passed and the machine falls back, and the next start \
                 that is no version's on trial seals its key and serves \
                 it.",
        finding: None,
    };

    /// The SSH host key made at this start is sealed on the ESP.
    INIT_SSH_HOST_KEY_SEALED = {
        id: "ssh-host-key-sealed",
        message_id: 0x1766_a34b_11f0_fc77_30ca_1a75_174a_a6dc,
        kind: Operational,
        category: Security,
        title: "The machine's SSH host key is sealed to its TPM",
        explanation: "The SSH host key made at the installation's first \
                      start -- which found no sealed key on the ESP, and the \
                      mark every disk atomos installs carries -- is sealed to \
                      its TPM and kept on the ESP, its record beside it: its \
                      public half and the state it is sealed in. The mark is \
                      taken away, so that no later start makes a key. The \
                      entry names the public half, which a client is shown \
                      and `ssh-keygen -l` gives the fingerprint of. Every \
                      later start opens it, and no start replaces it.",
        remedy: "Compare the key with the one a client is shown on its \
                 first connection, and admit it to the project (`atomos \
                 ssh admit`).",
        finding: None,
    };

    /// A key was made where a record lay without its sealed key: the
    /// identity a client knew is gone.
    INIT_SSH_HOST_KEY_MADE_ANEW = {
        id: "ssh-host-key-made-anew",
        message_id: 0xea34_6373_0bd7_4f7e_d594_4f0c_9a4b_65ea,
        kind: Operational,
        category: Security,
        title: "The first SSH host key is sealed where a record named another",
        explanation: "The installation's mark that a key is to be made and \
                      no sealed SSH host key were on the ESP at this start, \
                      but the record of another key lay at its place: the \
                      sealing of the installation's first start was cut \
                      between its record and its key, and that key was never \
                      served -- or someone who held the disk, the ESP being \
                      unsigned, took the machine's key away and put the mark \
                      back. The key made at this start is sealed. The entry \
                      names the key the record named, where it reads, and \
                      the new one (roadmap M4.276, D-20261227-1526-11: \
                      nothing is made silently).",
        remedy: "Where the machine served the key the record named, find \
                 out who held its disk. Then admit the new key to the \
                 project (`atomos ssh admit`), so that clients trust it.",
        finding: None,
    };

    /// The sealed SSH host key did not open at this start: kept, and no
    /// SSH offered.
    INIT_SSH_HOST_KEY_UNOPENED = {
        id: "ssh-host-key-unopened",
        message_id: 0x562d_838e_bae7_a9bb_108c_b5a7_2b82_9327,
        kind: Operational,
        category: Security,
        title: "The machine's SSH host key did not open, and is kept",
        explanation: "The SSH host key sealed on the ESP did not open at this \
                      start. It is kept as it is, and no key is made in its \
                      place: a changed identity said by nobody is what an \
                      attack looks like (roadmap M4.276). So this start \
                      offers no SSH. The entry says why, as far as the \
                      machine can read it -- no TPM, the file refused as \
                      damaged or sealed otherwise than atomos seals, another \
                      TPM or this one cleared, another Secure Boot state, a \
                      boot configured from outside its image, or none of \
                      those -- and the kept key's public half, where its \
                      record says it.",
        remedy: "Do the next step the entry names, which follows from \
                 the cause. Where the state the key was sealed in can come \
                 back -- the TPM switched on or put back, Secure Boot's \
                 state, the version that sealed it, the file put back where \
                 a copy of it is kept -- the start after it serves the \
                 machine's key again. Where it cannot -- the TPM cleared or \
                 gone, db, dbx or the firmware updated -- no start makes \
                 another key while this one is kept: installing the machine \
                 anew makes one, to be admitted to the project (`atomos ssh \
                 admit`); never roll dbx back, which lets revoked boot \
                 programs in again.",
        finding: None,
    };

    /// A partition on another disk carries the GUID of the ESP the machine
    /// started from: named beside the machine's own, and never mounted,
    /// read or written.
    INIT_ESP_GUID_ON_ANOTHER_DISK = {
        id: "esp-guid-on-another-disk",
        message_id: 0x3276_340e_e3c1_d234_3b43_8077_3fc5_7491,
        kind: Operational,
        category: Security,
        title: "Another disk carries the GUID of the machine's ESP",
        explanation: "At this start atomos-init found the GUID of the ESP \
                      the firmware started from on a partition of another \
                      disk than the one the verified system is on, as well \
                      as on the machine's own. The GUID is no secret: the \
                      firmware's variable is anyone's to read. The machine \
                      runs with the ESP of the disk its verified slot is on, \
                      and the other partition, which the entry names beside \
                      it, is never mounted, read or written (decision 0067, \
                      amended 2026-12-31). It is a copy of the machine's \
                      disk, or a disk made to pass for it.",
        remedy: "Find the disk the entry names and take it away, or find \
                 out who put it there: a copy of the machine's disk left \
                 at its ports, or a disk made to be taken for its own. \
                 The runtime catalogue's `esp-carried-twice` judges the \
                 machine by it.",
        finding: None,
    };
}
