// SPDX-License-Identifier: Apache-2.0

//! The messages of `atomos-disk-self-test` (roadmap M7.92): the self-test
//! of each disk atomos holds whole, started by its timers, and every disk
//! it leaves alone with why.

use super::Message;
use super::declaration::messages;

messages! {
    /// A run whose arguments name no kind of self-test.
    DISK_SELF_TEST_NOT_ASKED = Message {
        id: 0x3919_6313_5b7a_417d_9d4d_3a12_d569_a56f,
        name: "disk-self-test-not-asked",
        subject: "The disks' self-test was asked for no kind of test",
        explanation: "atomos-disk-self-test takes one word, `short` or `extended`, the \
                      kind of self-test its timer starts. It was given other arguments, \
                      which the entry names, and looked for no disk.",
        remedy: "The unit that ran it is atomos's own: report the entry.",
        finding: None,
    };

    /// A disk that does not answer as its standard says, left alone.
    DISK_SELF_TEST_DISK_IN_DOUBT = Message {
        id: 0x40a0_8d03_e16d_4eba_86e2_54aa_dc73_22d1,
        name: "disk-self-test-disk-in-doubt",
        subject: "A disk was in doubt and is not tested",
        explanation: "A disk atomos holds whole did not answer as its standard says -- \
                      its partition table, its command set, its power state or its \
                      self-test data, as the entry names -- so it was handed no self-test: in \
                      doubt, no test. The entry names the disk's kind and its kernel's \
                      name, never its serial.",
        remedy: "Where it lasts, look at the disk's cable or bridge, and at the kernel's \
                 own entries of it; a disk behind a USB bridge may not pass its commands \
                 through.",
        finding: None,
    };

    /// A disk atomos shares with another system, not tested.
    DISK_SELF_TEST_DISK_SHARED = Message {
        id: 0xd404_fd01_b2d0_4932_87b4_f9af_639a_2747,
        name: "disk-self-test-disk-shared",
        subject: "A disk atomos shares with another system is not tested",
        explanation: "The disk holds atomos beside another system's partitions, so it is \
                      not atomos's whole and is handed no self-test: the other system may \
                      be testing or using it.",
        remedy: "Nothing. Test the disk from the system it is shared with.",
        finding: None,
    };

    /// A held disk that could not be opened or told apart.
    DISK_SELF_TEST_DISK_UNREACHED = Message {
        id: 0x08ee_dc1d_3ac2_4386_b44c_e41e_d68f_40bb,
        name: "disk-self-test-disk-unreached",
        subject: "A disk atomos holds could not be reached for its self-test",
        explanation: "A disk atomos holds whole could not be opened, or its command set \
                      could not be told, so it is not tested in this turn. The entry says \
                      why.",
        remedy: "Where it lasts, see why in the entry: a permission refused points to the \
                 unit's confinement, a disk gone to its cable.",
        finding: None,
    };

    /// A disk asleep or testing already, whose test waits.
    DISK_SELF_TEST_WAITS = Message {
        id: 0x544e_147a_6aad_42dd_b166_2b59_f1d1_ed85,
        name: "disk-self-test-waits",
        subject: "A disk's self-test waits for its next turn",
        explanation: "The disk is in standby, which no command wakes, or is running a \
                      self-test already, which is never cut short: the self-test asked \
                      waits for the next turn of its timer.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A disk that cannot test itself.
    DISK_SELF_TEST_UNSUPPORTED = Message {
        id: 0x5d67_4099_8cc5_4aef_9eba_f65a_4921_cda2,
        name: "disk-self-test-unsupported",
        subject: "A disk cannot test itself",
        explanation: "The disk, or its NVMe controller, says it has no self-test, so it \
                      is not tested. Its health is read by its other figures alone.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A disk's self-test started.
    DISK_SELF_TEST_STARTED = Message {
        id: 0xce74_12f0_6b13_489a_bc75_e80a_9dba_b909,
        name: "disk-self-test-started",
        subject: "A disk was given its self-test",
        explanation: "The disk was handed the self-test its timer asks, which it runs in \
                      its background; its outcome is read at the next turn.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A disk that refused its self-test, or was not handed it.
    DISK_SELF_TEST_REFUSED = Message {
        id: 0xce38_c646_5e9d_472b_b75c_b16c_4d8b_ade1,
        name: "disk-self-test-refused",
        subject: "A disk refused its self-test",
        explanation: "The disk refused the self-test command, or the kernel did not hand \
                      it over; the entry names the disk and what it answered. It is not \
                      tested in this turn.",
        remedy: "Where it lasts, report the entry with the disk's model: the disk may not \
                 take the command as its standard says.",
        finding: None,
    };

    /// A disk whose last self-test failed.
    DISK_SELF_TEST_LAST_FAILED = Message {
        id: 0xe6f9_f159_91a1_4f04_8227_b5ef_ef33_776a,
        name: "disk-self-test-last-failed",
        subject: "A disk failed its last self-test",
        explanation: "The disk says its last self-test failed: it found a fault in its \
                      own medium or electronics. The run fails, so that its unit says so \
                      too, and the new test is started all the same.",
        remedy: "Replace the disk. Its pool keeps its data while the other members hold \
                 it: replace it before another fails.",
        finding: None,
    };

    /// A run that found no disk atomos holds whole.
    DISK_SELF_TEST_NO_DISK_HELD = Message {
        id: 0xd474_3c6f_8cb5_4f1f_8b7d_9e30_f083_fe47,
        name: "disk-self-test-no-disk-held",
        subject: "No disk is held whole, so none is tested",
        explanation: "atomos holds no disk whole on this machine -- a hypervisor's disks, \
                      or disks shared with another system --, so no self-test is started.",
        remedy: "Nothing.",
        finding: None,
    };
}
