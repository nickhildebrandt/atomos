// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos-init` as a program of the started system
//! (`atomos_init::boot::as_a_program`): asked one word by the unit that
//! runs it, it puts every console on the screen, says whether the SSH host
//! key made at a start may be sealed to the TPM and puts the sealed key on
//! the ESP, and says why a sealed key did not open (decision 0065, roadmap
//! M4.276). It says its entries on its standard error, as text, which
//! journald takes from the stream its unit hands it and shows on the
//! console as well. As the machine's first process it says what it does in
//! the kernel's log, before any journal runs, which no message names.

use super::Message;
use super::declaration::messages;

messages! {
    /// Every console was put on the screen of a machine whose kernel line
    /// keeps them off it, for the unit a failure starts.
    INIT_CONSOLES_ON_THE_SCREEN = Message {
        id: 0x172f_b495_b28d_1d3a_b5d0_6b49_d6c5_2864,
        name: "init-consoles-on-the-screen",
        subject: "Every console is on the screen",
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
    INIT_ASKED_WRONGLY = Message {
        id: 0x5334_524a_90fd_3c34_33a0_aca1_5412_6185,
        name: "init-asked-wrongly",
        subject: "atomos-init was asked something it does not do",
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
    INIT_SSH_HOST_KEY_SEALING_ALLOWED = Message {
        id: 0x01ef_727b_968c_b938_65e3_4107_e03e_1814,
        name: "ssh-host-key-sealing-allowed",
        subject: "The SSH host key made at this start may be sealed",
        explanation: "PCR 12 holds noughts: nothing configured this boot \
                      from outside its image, so a key sealed to the TPM now \
                      opens at every later start of the machine (decision \
                      0065).",
        remedy: "Nothing.",
        finding: None,
    };

    /// The SSH host key made at this start was not sealed; it is served
    /// until the machine stops.
    INIT_SSH_HOST_KEY_NOT_SEALED = Message {
        id: 0x3ca1_9f2f_c7ef_6bd5_39b4_65db_a1c1_ed77,
        name: "ssh-host-key-not-sealed",
        subject: "The SSH host key made at this start was not sealed",
        explanation: "A start that had no sealed SSH host key to open made \
                      one, and it was not sealed to the TPM and put on the \
                      ESP: the machine has no TPM, PCR 12 could not be read, \
                      the boot was configured from outside its image, PID 1 \
                      handed a sealed key on at this start, or the sealing \
                      did not end. The entry says which. The key made at \
                      this start is served until the machine stops, and the \
                      next start makes another: a client is shown a new \
                      identity after every start until one seals.",
        remedy: "Do as the entry says of its cause: switch the TPM on, or \
                 start without a command line, add-on or credential from \
                 outside the image. The next start that seals a key keeps \
                 it.",
        finding: None,
    };

    /// The SSH host key made at this start is sealed on the ESP.
    INIT_SSH_HOST_KEY_SEALED = Message {
        id: 0x1766_a34b_11f0_fc77_30ca_1a75_174a_a6dc,
        name: "ssh-host-key-sealed",
        subject: "The machine's SSH host key is sealed to its TPM",
        explanation: "The SSH host key made at this start is sealed to the \
                      TPM and kept on the ESP, and every later start opens \
                      it. Where a sealed key that PID 1 refused lay there, \
                      the new key replaced it. The first key replaced is set \
                      aside at EFI/atomos/ssh/host.old and never written \
                      over, and the entry names where.",
        remedy: "Nothing, where this start was the machine's first. Where the \
                 entry says a sealed key was set aside, a client that knew \
                 the machine is shown another identity: find out who put the \
                 refused file on the ESP, and take host.old away once the \
                 change is known to be real.",
        finding: None,
    };

    /// The sealed SSH host key did not open at this start: kept, and no
    /// SSH offered.
    INIT_SSH_HOST_KEY_UNOPENED = Message {
        id: 0x562d_838e_bae7_a9bb_108c_b5a7_2b82_9327,
        name: "ssh-host-key-unopened",
        subject: "The machine's SSH host key did not open, and is kept",
        explanation: "The SSH host key sealed on the ESP did not open at this \
                      start. It is kept as it is, and no key is made in its \
                      place: a changed identity said by nobody is what an \
                      attack looks like (roadmap M4.276). So this start \
                      offers no SSH. The entry says why, as far as the \
                      machine can read it -- no TPM, the file refused as \
                      damaged or sealed otherwise than atomos seals, another \
                      TPM or this one cleared, another Secure Boot state, a \
                      boot configured from outside its image, or none of \
                      those -- and the kept key's fingerprint, where its \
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
}
