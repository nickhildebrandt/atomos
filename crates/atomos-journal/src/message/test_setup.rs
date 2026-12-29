// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-test-setup, `atomos test`'s stand-in for atomos
//! Setup, laid in a test machine's layer alone and in no image that ships:
//! at the machine's first start it installs the device's vault -- the
//! device's own key made, kept on each ESP and escrowed -- and on a machine
//! that takes updates it defines atomos's NV indices in the TPM as Setup
//! does; a claim's breaker runs it to lower, write back, take away and put
//! back what those indices hold. It says its entries on its standard error,
//! as text, which journald takes from the stream its unit hands it and
//! shows on the console as well.

use super::declaration::messages;

messages! {
    /// What keeps the device's key -- the TPM's seal, or the key wrap --
    /// was written on a place of an ESP.
    TEST_SETUP_KEPT_WRITTEN = {
        id: "test-setup-kept-written",
        message_id: 0xd0a9_c9b5_d975_4fd5_8acc_5189_9905_2e26,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup kept the device's key on an ESP",
        explanation: "At a test machine's first start, the stand-in for atomos \
                      Setup made the device's own key and wrote what keeps it \
                      on one of the places it was named on an ESP: the key \
                      sealed under the TPM's moment of the next start, or \
                      wrapped under the key the vault's passphrase gives. The \
                      entry says which, and the place.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What keeps the device's key could not be written on a place of an
    /// ESP: the place is left without it.
    TEST_SETUP_KEPT_UNWRITTEN = {
        id: "test-setup-kept-unwritten",
        message_id: 0x0aa6_6cf8_6d3b_4b12_b7ad_796a_a97a_5513,
        kind: Operational,
        category: Test,
        title: "The test's stand-in for Setup could not keep the device's key on an ESP",
        explanation: "At a test machine's first start, the stand-in for atomos \
                      Setup could not write what keeps the device's key on one \
                      of the places it was named on an ESP; the entry says \
                      which place and why. The other places hold it, and a \
                      start from the ESP without it does not open the vault \
                      from there.",
        remedy: "Read the cause. A place on an ESP the test machine does not \
                 have, or one full or read-only, is the test's: see the test \
                 image's layer and its disks.",
        finding: None,
    };

    /// The image carries no recovery key: the device's key is escrowed
    /// nowhere.
    TEST_SETUP_ESCROWED_NOWHERE = {
        id: "test-setup-escrowed-nowhere",
        message_id: 0xcfda_4944_4e79_4239_a419_8abd_e989_1a66,
        kind: Operational,
        category: Test,
        title: "The test's stand-in for Setup escrowed the device's key nowhere",
        explanation: "The test image carries no recovery key of the project's, \
                      so the stand-in for atomos Setup escrowed the device's \
                      own key to nobody: it is lost with the TPM that seals it, \
                      or the disk that holds its key wrap. The entry names \
                      where the recovery key was looked for.",
        remedy: "Nothing, for a test that builds its image without a recovery \
                 key. Otherwise give the project a recovery key and build the \
                 test image again.",
        finding: None,
    };

    /// The firmware of the TPM that seals measured its debug mode into
    /// PCR 7: the seal binds that state.
    TEST_SETUP_FIRMWARE_DEBUG_MODE = {
        id: "test-setup-firmware-debug-mode",
        message_id: 0x4ab7_e281_f8f0_4c32_a196_c5f3_c24b_737e,
        kind: Operational,
        category: Security,
        title: "The test's stand-in for Setup sealed to a PCR 7 recording the firmware's debug mode",
        explanation: "The firmware's event log, held to the PCR 7 the TPM holds, \
                      shows that the firmware measured its debug mode into PCR 7 \
                      (\"UEFI Debug Mode\", TCG PC Client Platform Firmware \
                      Profile section 3.3.4.8): its debugger could change what \
                      the firmware ran. The stand-in for atomos Setup sealed the \
                      device's key all the same, to that PCR 7, which the next \
                      start measures alike. The entry names the event.",
        remedy: "Turn the firmware's debugger off in its setup and install the \
                 test machine again, unless the test is of a firmware that is \
                 debugged.",
        finding: None,
    };

    /// The firmware's event log says nothing of the firmware's debug mode
    /// in the PCR 7 the seal binds.
    TEST_SETUP_FIRMWARE_UNJUDGED = {
        id: "test-setup-firmware-unjudged",
        message_id: 0x660a_5c0d_b627_4f17_80c4_c1a8_4fe2_f87d,
        kind: Operational,
        category: Test,
        title: "The test's stand-in for Setup could not judge the firmware's event log",
        explanation: "Before it sealed the device's key, the stand-in for atomos \
                      Setup read the firmware's event log of the TPM to learn \
                      whether the firmware measured its debug mode into PCR 7, \
                      and the log could not be read, is no event log, is not \
                      the record of the PCR 7 the TPM holds, or its PCR 7 is \
                      not believed for what it says: an event whose type its \
                      digest does not bind, an SPDM event of no variable of \
                      devdb, or the firmware's measurement error, the \
                      separator's error form by which a firmware says it \
                      could not measure. It sealed all the same; \
                      whether the seal binds a debugged firmware is not known. \
                      The entry says why.",
        remedy: "Read the cause. A log that is not the record of PCR 7 means \
                 that something extended PCR 7 without the firmware recording \
                 it, and an event not believed that the log says one thing \
                 where the firmware measured another: see the test machine's \
                 firmware and what it started. The firmware's measurement \
                 error means that it could not measure what it started: see \
                 the firmware's own record of the start, and repair or update \
                 the firmware.",
        finding: None,
    };

    /// The device's own key was made; its fingerprint is said, never the
    /// key.
    TEST_SETUP_KEY_MADE = {
        id: "test-setup-key-made",
        message_id: 0x51ef_cb43_6d35_483b_a813_3463_f71c_aa13,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup made the device's own key",
        explanation: "At a test machine's first start, the stand-in for atomos \
                      Setup made the device's own key from the kernel's \
                      generator and the TPM's, and wrapped the vault's master \
                      key under it. The entry names the key's fingerprint, by \
                      which a test compares two installations of one image; \
                      the key itself is never said.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The machine record was begun on the ESPs that keep the device's key,
    /// the vault's files in it.
    TEST_SETUP_MACHINE_RECORD_WRITTEN = {
        id: "test-setup-machine-record-written",
        message_id: 0x197b_1350_086e_4d5f_a4ac_481c_b2ac_fc74,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup began the machine record",
        explanation: "At a test machine's first start, the stand-in for atomos \
                      Setup put the vault's files -- what keeps the device's \
                      key, its master wrap and its escrow -- into the ESP's \
                      machine record, two copies outside the FAT tree on each \
                      ESP that keeps the key, and began the record's counter \
                      in the TPM (decision 0304). The entry names each ESP and \
                      the copy it took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The machine record was not begun, or not on an ESP: the vault opens
    /// from the files the ESP's tree keeps.
    TEST_SETUP_MACHINE_RECORD_UNWRITTEN = {
        id: "test-setup-machine-record-unwritten",
        message_id: 0x2a9d_b676_0e48_439d_be02_55a5_d4cf_a23e,
        kind: Operational,
        category: Test,
        title: "The test's stand-in for Setup did not begin the machine record on an ESP",
        explanation: "At a test machine's first start, the stand-in for atomos \
                      Setup did not put the vault's files into the ESP's \
                      machine record, on every ESP or on the one the entry \
                      names, and says why: no ESP found as a partition, the \
                      record's counter not defined in the TPM, or a disk that \
                      did not take its copy. The installation stands: the \
                      ESP's tree keeps the vault's files too, and the vault \
                      opens from there.",
        remedy: "Read the cause. A test machine whose TPM holds no NV index of \
                 atomos's -- one that takes no updates -- begins no record; \
                 any other cause is a fault of the record's writer to report.",
        finding: None,
    };

    /// The device's vault is installed, as atomos Setup installs it: the
    /// line after which a test lets the machine start again.
    TEST_SETUP_INSTALLED = {
        id: "test-setup-installed",
        message_id: 0xd8f3_c774_391f_4216_a04f_b941_05e0_8ff2,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup installed the device's vault",
        explanation: "The stand-in for atomos Setup installed the device's \
                      vault at a test machine's first start, as Setup's \
                      installation does: its key made, kept on the ESP and \
                      escrowed to the project's recovery key where the image \
                      carries one. The machine then starts again, and every start \
                      after opens the vault by the seal or the key wrap; the \
                      test waits for this entry before it lets that start \
                      begin.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The TPM holds an index at the handle of one of atomos's: the machine
    /// is installed already, and no index is defined again.
    TEST_SETUP_INDICES_FOUND = {
        id: "test-setup-indices-found",
        message_id: 0x4e9d_7ce1_3813_4279_a2c8_bb69_5806_2fc1,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup found an NV index of atomos's defined",
        explanation: "The stand-in for atomos Setup was to define atomos's NV \
                      indices in the TPM, and found an index at the handle of \
                      one of them, which the entry names: the machine is \
                      installed already. Setup installs once, and nothing at \
                      run time defines an index, so it defined none.",
        remedy: "Nothing, at every start after the first. Where the test \
                 expected the indices defined anew, clear the test machine's \
                 TPM first.",
        finding: None,
    };

    /// atomos's NV indices were defined as Setup defines them.
    TEST_SETUP_INDICES_DEFINED = {
        id: "test-setup-indices-defined",
        message_id: 0x6137_a2da_7ea0_4826_b2be_5fa4_6f09_cafa,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup defined atomos's NV indices",
        explanation: "On a test machine that takes updates, the stand-in for \
                      atomos Setup defined atomos's NV indices in the TPM \
                      through the one call Setup makes: the minimum counted to \
                      the installed version's day, and the record of the last \
                      version marked good written with it. The entry names \
                      both counts, and whether it finished a definition cut \
                      off before its end.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The record of the last version marked good is not written: nothing
    /// was lowered.
    TEST_SETUP_RECORD_UNWRITTEN = {
        id: "test-setup-record-unwritten",
        message_id: 0x6250_347a_78d7_48ff_8ffd_be11_2660_b714,
        kind: Operational,
        category: Test,
        title: "The test's stand-in for Setup found the last good version's record unwritten",
        explanation: "A claim's breaker asked the stand-in for atomos Setup to \
                      lower the record of the last version marked good, and \
                      the record is defined but not written: nothing was kept \
                      and nothing lowered.",
        remedy: "Nothing: the breaker's run says what the claim answered.",
        finding: None,
    };

    /// The record of the last version marked good was lowered by one.
    TEST_SETUP_RECORD_LOWERED = {
        id: "test-setup-record-lowered",
        message_id: 0x4f8b_6e7a_c491_40e0_9952_4535_50e9_a8ca,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup lowered the record of the last good version",
        explanation: "A claim's breaker asked the stand-in for atomos Setup to \
                      lower the record of the last version marked good: what it \
                      held was kept in the file the breaker named, and the \
                      record written one lower under its write policy, as a \
                      start of atomos's writes it. The entry names both \
                      counts.",
        remedy: "Nothing: the breaker writes the count back once the claim is \
                 asked.",
        finding: None,
    };

    /// The count a lowering kept was written back into the record.
    TEST_SETUP_RECORD_RESTORED = {
        id: "test-setup-record-restored",
        message_id: 0xb82d_c23c_4fe9_4646_b05c_aff1_dc48_efd5,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup wrote the record of the last good version back",
        explanation: "A claim's breaker asked the stand-in for atomos Setup to \
                      write back the count it kept when it lowered the record \
                      of the last version marked good, and it was written \
                      under the record's write policy. The entry names the \
                      count.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Another program's index was defined at the handle of one of atomos's.
    TEST_SETUP_FOREIGN_INDEX = {
        id: "test-setup-foreign-index",
        message_id: 0xd33a_e398_0c65_4d2f_85a8_c766_f2c7_39b2,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup set another program's index in atomos's place",
        explanation: "A claim's breaker asked the stand-in for atomos Setup to \
                      take one of atomos's NV indices away and define another \
                      program's index of another shape at its handle, as a \
                      program not of atomos's might. What atomos's held was kept \
                      in the file the breaker named. The entry names the index \
                      taken away.",
        remedy: "Nothing: the breaker puts atomos's index back once the claim \
                 is asked.",
        finding: None,
    };

    /// The index of atomos's that another program's took the place of was
    /// defined again.
    TEST_SETUP_INDEX_RESTORED = {
        id: "test-setup-index-restored",
        message_id: 0xcfec_0cba_78b0_4163_9a93_4ed6_b757_c385,
        kind: Information,
        category: Build,
        title: "The test's stand-in for Setup defined an index of atomos's again",
        explanation: "A claim's breaker asked the stand-in for atomos Setup to \
                      take away the other program's index it had set, found it \
                      there as it was set, and defined atomos's index at its \
                      handle again as Setup defines it, written with the count \
                      it held. The entry names the index.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The stand-in did not do what it was asked, and ended with failure.
    TEST_SETUP_FAILED = {
        id: "test-setup-failed",
        message_id: 0xe3e4_25a4_28fb_4d36_be02_3d82_60f2_3160,
        kind: Operational,
        category: Test,
        title: "The test's stand-in for Setup failed",
        explanation: "The stand-in for atomos Setup ended with status 1 without \
                      doing what it was asked: its words were not a way it is \
                      run, a file it was named could not be read or written, \
                      the image's unlock key, vault or recovery key did not \
                      read, or the TPM refused. The entry says which, with \
                      every cause under it. Where it was installing the \
                      device's vault, the machine does not start again \
                      installed.",
        remedy: "Read the cause. Words or files that do not fit are a fault \
                 of the test's layer, which writes the stand-in's unit; a TPM \
                 that refuses is the test machine's: see its software TPM's \
                 state.",
        finding: None,
    };
}

/// The start of the text of a [`TEST_SETUP_INSTALLED`] entry, as the
/// journal's stream writes it -- what a test finds the line by --: the one
/// reader of its identifier beside the place that says it, declared with it
/// (C-WARNINGS-2).
#[must_use]
pub fn installed_said() -> String {
    format!("[{}] ", TEST_SETUP_INSTALLED.id)
}
