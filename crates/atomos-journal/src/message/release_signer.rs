// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-release-signer, the program on the owner's
//! signing computer that signs a release with the one release key (decision
//! 0115 as amended 2026-12-28, D-20261227-1526-9): its unit takes the
//! request the owner carried into its exchange directory, signs the
//! release's list of sums and its checks or refuses them, and leaves the
//! answer for him to carry back. It is never shipped in an image. It says
//! its entries on its standard error, which journald takes from the stream
//! its unit hands it.

use super::declaration::messages;

messages! {
    /// The release key could not be opened for a signing.
    RELEASE_SIGNER_KEY_UNOPENED = {
        id: "release-signer-key-unopened",
        message_id: 0xf181_ad2e_b585_44af_ba17_b07f_21c8_e906,
        kind: Operational,
        category: Security,
        title: "The release signer could not open the release key",
        explanation: "The release signer was asked to sign, and the release key \
                      could not be opened: the program did not run as its unit, \
                      which loads the key as its credential for it alone, or the \
                      key file breaks the key's rule -- not a regular file of \
                      root's that no other account may open, or not a key of the \
                      form. Nothing was signed, and the request stays in the \
                      exchange directory. The entry says which, with every cause \
                      under it.",
        remedy: "Start the signer by its unit, atomos-release-sign.service, and \
                 hold the key file to its rule as docs/releases.md says; then \
                 move the request in again.",
        finding: None,
    };

    /// No request was there to sign.
    RELEASE_SIGNER_NOTHING_ASKED = {
        id: "release-signer-nothing-asked",
        message_id: 0x6e90_e169_f638_4c1c_9126_41d6_a84d_14eb,
        kind: Information,
        category: Build,
        title: "The release signer found no request to sign",
        explanation: "The release signer was started and its exchange directory \
                      held no request the owner had moved in whole: nothing was \
                      signed or answered.",
        remedy: "Carry the request the publishing builder wrote into the \
                 exchange directory, moved in whole as docs/releases.md says.",
        finding: None,
    };

    /// A release was signed.
    RELEASE_SIGNER_SIGNED = {
        id: "release-signer-signed",
        message_id: 0xd5c4_76fc_f804_44ff_89ca_a1d9_5349_978b,
        kind: Information,
        category: Build,
        title: "The release signer signed a release",
        explanation: "The release signer took the request, checked the release's \
                      statement against its commit and its list of sums, wrote \
                      CHECKS.txt and signed the list and the checks with the \
                      release key. The entry names the commit. Every use of the \
                      release key is said this way.",
        remedy: "Carry the answer back to the publishing builder, which verifies \
                 it and lays the release out.",
        finding: None,
    };

    /// A request was refused, and the refusal answered.
    RELEASE_SIGNER_REQUEST_REFUSED = {
        id: "release-signer-request-refused",
        message_id: 0x08e5_1d6a_be46_43cb_a27a_ede1_d33e_e023,
        kind: Operational,
        category: Security,
        title: "The release signer refused a request",
        explanation: "The release signer took a request and refused it unsigned: \
                      it is of no kind the signer signs, it names no commit, its \
                      statement does not attest the commit and the list it \
                      carries, a file of it is out of its form, or the key did \
                      not sign it. The refusal is the answer the owner carries \
                      back; the entry says why.",
        remedy: "Read the cause. A request the publishing builder wrote is \
                 refused only where it was changed on its way: carry a new \
                 request from the builder.",
        finding: None,
    };

    /// The exchange directory could not be read or written.
    RELEASE_SIGNER_UNANSWERED = {
        id: "release-signer-unanswered",
        message_id: 0x9230_87f9_a798_4284_8a04_f8f5_4add_de7c,
        kind: Operational,
        category: Reliability,
        title: "The release signer could not answer a request",
        explanation: "The release signer could not read the request, or write or \
                      hand over its answer, in its exchange directory: a file \
                      could not be read, written, moved or removed. The request \
                      is taken up again at its next start; the entry names the \
                      file and why.",
        remedy: "Read the cause: the exchange directory belongs to the group \
                 atomos-release, and a request carried in is made writable to \
                 the group, as docs/releases.md says.",
        finding: None,
    };

    /// The release key's public half could not be said.
    RELEASE_SIGNER_PUBLIC_HALF_UNSAID = {
        id: "release-signer-public-half-unsaid",
        message_id: 0x2ad7_5cb8_ab34_4cec_9176_5f79_2b74_45db,
        kind: Operational,
        category: Reliability,
        title: "The release signer could not say the release key's public half",
        explanation: "The release signer was asked for the release key's public \
                      half, for the repository's docs/release-key.pem, and could \
                      not say it: the key could not be opened as its unit opens \
                      it, or its public half could not be written out. The entry \
                      says why.",
        remedy: "Run it with the key's credential as the signer's unit has it, \
                 as docs/releases.md says, with room on its standard output.",
        finding: None,
    };

    /// An answer was verified.
    RELEASE_SIGNER_ANSWER_VERIFIED = {
        id: "release-signer-answer-verified",
        message_id: 0x5049_acef_a93f_422f_841c_2bdd_47d5_f875,
        kind: Information,
        category: Build,
        title: "The release signer verified an answer",
        explanation: "An answer the owner carried back signs the release asked \
                      about with the release key: both signatures verify with its \
                      public half, and every file is the one the build holds. The \
                      entry names the commit and the key's fingerprint.",
        remedy: "Nothing: the lane lays the release out.",
        finding: None,
    };

    /// An answer was rejected.
    RELEASE_SIGNER_ANSWER_REJECTED = {
        id: "release-signer-answer-rejected",
        message_id: 0x5f91_3578_f600_4914_bd3a_23b9_3c05_091f,
        kind: Operational,
        category: Security,
        title: "The release signer rejected an answer",
        explanation: "An answer the owner carried back does not sign the release \
                      asked about with the release key: a signature does not \
                      verify with its public half, it answers another commit, or \
                      a file of it is not the build's. Nothing is laid out; the \
                      entry says why.",
        remedy: "Remove the answer, and carry the request to the signing \
                 computer again.",
        finding: None,
    };

    /// The public half an answer is verified with could not be read.
    RELEASE_SIGNER_PUBLIC_HALF_UNREAD = {
        id: "release-signer-public-half-unread",
        message_id: 0xdf9a_5bfd_927a_4197_bc50_2ee4_c6be_9dae,
        kind: Operational,
        category: Reliability,
        title: "The release signer could not read the public half it verifies with",
        explanation: "An answer was to be verified, and the release key's public \
                      half, the repository's docs/release-key.pem, could not be \
                      read or is no public half of a composite key: nothing was \
                      checked, and the answer is kept, no verdict on it.",
        remedy: "Restore docs/release-key.pem from the repository at the commit \
                 released, and run the lane again.",
        finding: None,
    };
}
