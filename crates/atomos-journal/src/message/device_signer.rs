// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-device-signer, the one program of an image that
//! uses a key in the TPM (roadmap M4.69): started by systemd for its socket,
//! it judges each caller by its pidfd and unit against the image's
//! admissions, does the typed operation asked, and says who asked for what
//! and what came of it. It says its entries on its standard error, as text,
//! which journald takes from the stream its unit hands it.

use super::declaration::messages;

messages! {
    /// The device signer could not start serving, or could no longer wait
    /// for its callers, and ended.
    DEVICE_SIGNER_NOT_SERVING = {
        id: "device-signer-not-serving",
        message_id: 0xa5fa_6eb2_b853_4b10_91dc_a9b1_4fd8_6965,
        kind: Operational,
        category: Reliability,
        title: "The device signer could not serve, and ended",
        explanation: "The device signer, the one program that uses the keys the \
                      TPM keeps for the machine, ended with status 1: the image's \
                      admissions -- which unit may ask for which operation -- \
                      could not be read, the socket systemd hands it was not \
                      there, or the socket could not be waited on. The entry \
                      says which, with every cause under it. Until it serves, \
                      every program that asks it for a signature is refused, \
                      among them the journal's anchor.",
        remedy: "An admissions file that does not read, or a socket that is not \
                 handed on, is a fault of the image as built: install the \
                 image again from its build, and report it where it persists. \
                 systemd starts the signer again at the next caller.",
        finding: None,
    };

    /// A caller was refused before anything was done for it.
    DEVICE_SIGNER_CALLER_REFUSED = {
        id: "device-signer-caller-refused",
        message_id: 0x5127_3b33_5f27_4ef6_8478_33b1_e62b_02a5,
        kind: Operational,
        category: Security,
        title: "A caller of the device signer was refused",
        explanation: "A process connected to the device signer and was refused \
                      before the TPM was asked anything: who it is could not be \
                      told from its process and unit, its unit is admitted to no \
                      operation, it sent no request in time, or it asked for an \
                      operation its unit is not admitted to. The entry names the \
                      unit and the process where they are known, and why. The \
                      caller is told the same; a refusal it could not be told is \
                      said as `device-signer-answer-lost` instead.",
        remedy: "Where the caller is a unit of the image that should be served, \
                 the image's admissions and its units disagree, a fault of the \
                 version: report it. Where it is not, nothing: the refusal is \
                 the signer's work.",
        finding: None,
    };

    /// An operation asked of the device signer was done.
    DEVICE_SIGNER_OPERATION_DONE = {
        id: "device-signer-operation-done",
        message_id: 0x1523_b93c_1896_456d_9284_352c_b78e_a7fd,
        kind: Operational,
        category: Security,
        title: "The device signer did an operation for a caller",
        explanation: "A unit admitted to an operation asked the device signer for \
                      it, and it was done with the key the TPM keeps: the entry \
                      names the unit, its process and the operation, once the \
                      answer was given. Every use of the machine's keys is said \
                      this way, or as `device-signer-answer-lost` where its answer \
                      could not be given, so that the journal holds who used them \
                      and when.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An admitted operation could not be done.
    DEVICE_SIGNER_OPERATION_REFUSED = {
        id: "device-signer-operation-refused",
        message_id: 0x44c8_294c_d009_48df_8b9b_4bc4_83e4_f587,
        kind: Operational,
        category: Security,
        title: "The device signer could not do an admitted operation",
        explanation: "A unit admitted to an operation asked the device signer for \
                      it, and it could not be done: the TPM refused or could not \
                      be reached, the key it needs is not there, or what the \
                      operation reads of the machine could not be read. The entry \
                      names the unit, the operation and why; the caller is told \
                      the same.",
        remedy: "Read the cause. A TPM that cannot be reached, or a key that is \
                 not there, is the machine's: see `atomos doctor`. Any other \
                 cause is a defect of atomos: report it with the entry.",
        finding: None,
    };

    /// An answer of the device signer's did not reach its caller.
    DEVICE_SIGNER_ANSWER_LOST = {
        id: "device-signer-answer-lost",
        message_id: 0x0afa_4781_4d1e_4d88_9975_05ab_ddb9_a0fe,
        kind: Operational,
        category: Security,
        title: "An answer of the device signer's did not reach its caller",
        explanation: "The device signer answered a caller -- with what an \
                      operation the TPM did gave, or with a refusal -- and the \
                      answer could not be written: the caller had gone, or took \
                      nothing within the signer's patience, or the answer was no \
                      record of the protocol. The entry names the caller, the \
                      operation and what came of it, and why the answer was not \
                      given; an operation is said done only where its answer \
                      was. Nothing of the lost answer stays: a key it made is \
                      kept by no one, and a caller that asks again is answered \
                      anew.",
        remedy: "Where the caller is a unit of the image, read its own entries: \
                 it ended, or was stopped, before its answer came. Where it \
                 gave up waiting, the machine was too busy for the TPM's work: \
                 report it with both entries. An answer that was no record of \
                 the protocol is a defect of atomos: report it with the entry.",
        finding: None,
    };
}
