// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-backup-endpoint: the backup's endpoint, which a
//! hub pulls a machine's backups through and a machine fetches its own back
//! through, and the client of it the backup's programs reach it with --
//! who was refused, what was sent, and what failed.

use super::declaration::messages;

messages! {
    /// The endpoint could not serve a connection for a fault of the
    /// machine's own.
    ENDPOINT_FAILED = {
        id: "backup-endpoint-failed",
        message_id: 0x259d_d619_7f7a_4339_ad5d_5488_cea8_3ab6,
        kind: Operational,
        category: Reliability,
        title: "The backup's endpoint could not serve a connection",
        explanation: "The endpoint could not serve a connection for a fault of the \
                      machine's: its settings, its key, its connection, ZFS did not \
                      answer, or ZFS failed a send once it began -- an I/O error or a \
                      checksum of the pool's. The entry says which, and what was said. The \
                      hub's pull, or the machine's fetch, fails until it is mended.",
        remedy: "Where the settings or the key do not read, build the machine's image \
                 again; where ZFS did not answer, see `atomos doctor` for the pool.",
        finding: None,
    };

    /// A connection was refused before any request was read.
    CONNECTION_REFUSED = {
        id: "backup-endpoint-connection-refused",
        message_id: 0x5026_fdcc_0445_41f9_9102_f713_f412_82f2,
        kind: Operational,
        category: Security,
        title: "A connection to the backup's endpoint was refused",
        explanation: "A client reached the backup's endpoint and was refused before it was \
                      read: it showed no certificate a key the endpoint admits issued, for \
                      this machine, now -- or it came from an address other than the one \
                      its key is admitted from, or its machine's own share of the \
                      endpoint's connections was held whole by connections of its own. The \
                      entry says from where, and why.",
        remedy: "Nothing, where it was a stranger. Where it was the hub or a machine of the \
                 project: build both machines' images from the same project, and check \
                 that their clocks agree. Where its share was held, look at that machine: \
                 a pull or a fetch asks one connection at a time and a list beside it, and \
                 more at once is a machine that does what the project did not ask.",
        finding: None,
    };

    /// An admitted client's request was refused.
    REQUEST_REFUSED = {
        id: "backup-endpoint-request-refused",
        message_id: 0x1cd6_8add_6bfd_4222_a675_2dff_6dde_4f25,
        kind: Operational,
        category: Security,
        title: "The backup's endpoint refused a request",
        explanation: "A client the endpoint admits asked for what it does not answer: a \
                      line of no request, a dataset outside its scope, a snapshot or a \
                      bookmark it does not hold. The entry's text says who asked and what \
                      kind of request it refused; what was asked and the words it was \
                      refused in are its fields ATOMOS_BACKUP_ASKED and \
                      ATOMOS_BACKUP_REFUSAL.",
        remedy: "Nothing, where the next pull or fetch goes on. Where it is said again, the \
                 two machines are of different builds: build both images again.",
        finding: None,
    };

    /// An admitted client was given what it asked for.
    REQUEST_ANSWERED = {
        id: "backup-endpoint-request-answered",
        message_id: 0x5755_7564_34e0_4d03_bba2_9036_6868_25ed,
        kind: Information,
        category: Build,
        title: "The backup's endpoint answered a request",
        explanation: "A client the endpoint admits was given what it asked for, whole: the \
                      list, or a snapshot's raw stream, held while it was sent and let go \
                      after. The entry says who asked; what it asked, a peer's words, is in \
                      its field ATOMOS_BACKUP_ASKED.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A send ended before the whole stream was written.
    SEND_CUT_SHORT = {
        id: "backup-endpoint-send-cut-short",
        message_id: 0xfca1_6168_0fb1_43a0_8fcd_7c33_e848_0089,
        kind: Operational,
        category: Reliability,
        title: "A send of the backup's endpoint ended before it was whole",
        explanation: "The endpoint began a snapshot's raw stream, or a list, and it ended \
                      before it was whole: the client went, or the connection was cut. Its \
                      hold was let go. The entry says to whom, and what was said; what was \
                      asked, a peer's words, is in its field ATOMOS_BACKUP_ASKED. A send ZFS failed is said as the endpoint failing instead.",
        remedy: "Nothing, where the next pull or fetch goes on: it asks for the same step \
                 again. Where it is said again, see the network between the two machines.",
        finding: None,
    };

    /// A program of the backup's could not reach an endpoint.
    ASK_FAILED = {
        id: "backup-endpoint-ask-failed",
        message_id: 0x1aaa_754c_8346_4bf4_90b9_1381_b212_af02,
        kind: Operational,
        category: Reliability,
        title: "A backup's endpoint could not be asked",
        explanation: "A program of the backup's -- the hub's pull, or a machine's fetch -- \
                      could not ask the other machine's endpoint, or what it was given \
                      ended before it was whole: no settings or key of its own, no answer \
                      at the address, another key answered than the one the image names, \
                      a refusal in the handshake, or a connection cut. The entry says which \
                      machine, and what was said.",
        remedy: "Where the other machine is off or unreached, nothing: the next run asks \
                 again. Where another key answered, or the handshake was refused, build \
                 both machines' images from the same project.",
        finding: None,
    };

    /// An endpoint refused what a program of the backup's asked.
    ASK_REFUSED = {
        id: "backup-endpoint-ask-refused",
        message_id: 0x2be1_bb75_1e42_4f40_9e6b_6f74_92fc_ecca,
        kind: Operational,
        category: Reliability,
        title: "A backup's endpoint refused what was asked",
        explanation: "The other machine's endpoint admitted a program of the backup's and \
                      refused its request. The entry's text says which machine; what was \
                      asked and the other machine's words are its fields \
                      ATOMOS_BACKUP_ASKED and ATOMOS_BACKUP_REFUSAL.",
        remedy: "Read its words: a dataset outside the scope, or a snapshot the other \
                 machine no longer holds, is taken up by the next run.",
        finding: None,
    };
}
