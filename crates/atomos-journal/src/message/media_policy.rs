// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-media-policy, atomos's sound session policy on
//! PipeWire's daemon (decision 0332, D-20261229-1411): its start and end,
//! each sound card and camera it takes or lets go of, each microphone it
//! closes while the person's session is away from the screen and opens
//! again, what it could not do with the daemon, and the person's choices it
//! could not read or keep.

use super::declaration::messages;

messages! {
    /// The policy could not start.
    MEDIA_POLICY_NOT_STARTED = {
        id: "media-policy-not-started",
        message_id: 0x7897_66d9_c981_4aa1_833f_b42c_d474_0d4e,
        kind: Operational,
        category: Reliability,
        title: "The sound policy could not start",
        explanation: "atomos-media-policy is started by the system's service \
                      manager in the person's session, as the person, with a \
                      state directory, and takes no argument but --version. It \
                      ended at once, for the reason the entry says: it was \
                      given an argument, its unit named no state directory or \
                      no runtime directory of the person's, \
                      PipeWire's daemon of the person did not answer on its \
                      socket, or the system bus, the kernel's announcements of \
                      devices or SPA's support plugin could not be reached. No \
                      program plays or records sound until it runs.",
        remedy: "Where a person started it by hand, nothing: it is started with \
                 the session. Otherwise read the cause: PipeWire's daemon not \
                 running is said by its own unit's entries; anything else is a \
                 fault of the version: report it.",
        finding: None,
    };

    /// The policy stopped: its daemon, its bus or its loop failed.
    MEDIA_POLICY_ENDED = {
        id: "media-policy-ended",
        message_id: 0xa16c_1afe_eca7_44f5_8613_2591_0b28_5dfd,
        kind: Operational,
        category: Reliability,
        title: "The sound policy ended",
        explanation: "The sound policy lost PipeWire's daemon, the system bus or \
                      a descriptor it waits on -- the entry says which, with \
                      the cause -- and ended with a failure. Its cards' nodes \
                      went with it, so sound stopped; the service manager starts \
                      it again, and it takes the cards and links every stream \
                      again by itself.",
        remedy: "Nothing, where it was started again: sound comes back by \
                 itself. Where it ends again and again, read the cause; a \
                 daemon that ended is said by its own unit's entries.",
        finding: None,
    };

    /// A card was taken: its nodes are made.
    MEDIA_POLICY_CARD_TAKEN = {
        id: "media-policy-card-taken",
        message_id: 0x33d5_5407_ba28_4b50_bda5_b111_2d45_2844,
        kind: Information,
        category: Build,
        title: "The sound policy took a sound card",
        explanation: "A sound card the kernel announced, or one there at the \
                      start, was opened through ALSA's plugin of PipeWire's \
                      and shown to the daemon, as the person's session is the \
                      one at its seat's screen: the entry names the card and \
                      says what it is called to a person.",
        remedy: "Nothing: it is said for whoever follows the machine's sound.",
        finding: None,
    };

    /// A card was let go of: unplugged, or its access taken.
    MEDIA_POLICY_CARD_LEFT = {
        id: "media-policy-card-left",
        message_id: 0x708a_fc3f_7bd8_4112_b3f8_7d3c_5322_f350,
        kind: Information,
        category: Build,
        title: "The sound policy let go of a sound card",
        explanation: "A sound card's nodes were taken away and the card closed: \
                      it was unplugged, or logind gave it to another seat's \
                      session while the person's was at its screen. The entry \
                      says which; streams that played on it move to the \
                      default sink that is left.",
        remedy: "Nothing: it is said for whoever follows the machine's sound.",
        finding: None,
    };

    /// A card's node that records was taken away as the session left the
    /// screen.
    MEDIA_POLICY_CAPTURE_CLOSED = {
        id: "media-policy-capture-closed",
        message_id: 0x7fbd_115c_da02_4298_b122_a82f_d70d_a1f8,
        kind: Information,
        category: Build,
        title: "The sound policy closed a microphone while the session is away",
        explanation: "The person's session is no longer the one at its seat's \
                      screen: the sound policy took away the node of a sound \
                      card's that records, which closes the card's capture \
                      device, took every stream that records off what it \
                      recorded, and opens no capture device and no camera of \
                      the person's until the session is back, so that nobody \
                      records the room for a session that is not there. What \
                      plays plays on. The entry names the node.",
        remedy: "Nothing: the microphone comes back with the session.",
        finding: None,
    };

    /// A card's node that records was made again as the session came back.
    MEDIA_POLICY_CAPTURE_OPENED = {
        id: "media-policy-capture-opened",
        message_id: 0xaace_8442_28a1_482d_93d2_26ed_7877_d89b,
        kind: Information,
        category: Build,
        title: "The sound policy opened a microphone again",
        explanation: "The person's session is the one at its seat's screen \
                      again: the sound policy made the node of a sound card's \
                      that records anew, which it had taken away while the \
                      session was away, and links the streams that record to \
                      it again. The entry names the node.",
        remedy: "Nothing: it is said for whoever follows the machine's sound.",
        finding: None,
    };

    /// A card could not be taken.
    MEDIA_POLICY_CARD_NOT_TAKEN = {
        id: "media-policy-card-not-taken",
        message_id: 0x083a_d4b9_46c0_45ce_ab8e_0646_88c4_369b,
        kind: Operational,
        category: Reliability,
        title: "The sound policy could not take a sound card",
        explanation: "A sound card is there, but ALSA's plugin could not open \
                      it, the daemon refused its device or one of its nodes, \
                      or every name its node may have is taken -- the entry \
                      says which, with the cause. The card plays nothing until \
                      it is plugged in again or the policy starts again.",
        remedy: "Read the cause. A card the plugin cannot open is often held by \
                 a program that opened /dev/snd itself, which no program of \
                 atomos does; anything else is a fault of the version: report \
                 it.",
        finding: None,
    };

    /// A camera was taken: its node is made.
    MEDIA_POLICY_CAMERA_TAKEN = {
        id: "media-policy-camera-taken",
        message_id: 0xc5ba_5940_fe9d_43f4_bc0b_b2b5_7211_6be9,
        kind: Information,
        category: Build,
        title: "The sound policy took a camera",
        explanation: "A video device the kernel announced, or one there at the \
                      start, which udev says captures pictures, was made a node \
                      of PipeWire's V4L2 source in the daemon, as the person's \
                      session is the one at its seat's screen and may open it: \
                      the entry names the node and its device file. Programs \
                      reach the camera through the camera portal from now on.",
        remedy: "Nothing: it is said for whoever follows the machine's cameras.",
        finding: None,
    };

    /// A camera was let go of: unplugged, its access withdrawn, or the
    /// session left the screen.
    MEDIA_POLICY_CAMERA_LEFT = {
        id: "media-policy-camera-left",
        message_id: 0xa5f5_299c_45ad_465a_a460_4e11_e1ea_1679,
        kind: Information,
        category: Build,
        title: "The sound policy let go of a camera",
        explanation: "A camera's node was taken away from the daemon: the camera \
                      was unplugged, the person may no longer open its device \
                      file, or the person's session is no longer the one at \
                      its seat's screen, so that the session there may take \
                      it. The entry says which; a program that showed its \
                      pictures sees the camera go.",
        remedy: "Nothing: it is said for whoever follows the machine's cameras.",
        finding: None,
    };

    /// A camera could not be taken.
    MEDIA_POLICY_CAMERA_NOT_TAKEN = {
        id: "media-policy-camera-not-taken",
        message_id: 0x2e00_9dc0_9ac6_4e97_9e8f_8de8_157d_f3bd,
        kind: Operational,
        category: Reliability,
        title: "The sound policy could not take a camera",
        explanation: "A camera is there and the person may open it, but the \
                      daemon refused its node -- its V4L2 plugin could not open \
                      or identify the device -- or every name its node may have \
                      is taken: the entry says which, with the cause. The \
                      camera shows nothing until it is plugged in again or the \
                      policy starts again.",
        remedy: "Read the cause. A device the plugin cannot open is often one \
                 udev has not finished with, which plugging it in again \
                 settles; anything else is a fault of the version: report it.",
        finding: None,
    };

    /// The daemon refused what the policy asked of the graph.
    MEDIA_POLICY_REFUSED = {
        id: "media-policy-refused",
        message_id: 0x5e13_79d7_52c5_4aad_be77_d7ff_93b1_bf33,
        kind: Operational,
        category: Reliability,
        title: "PipeWire's daemon refused what the sound policy asked",
        explanation: "The sound policy asked the daemon to link a stream, take \
                      a link down, suspend a node, set a card's profile or \
                      route, or write a default, and the daemon refused it or \
                      did not answer in time: the entry says what, and why. \
                      The policy goes on; the stream or default concerned may \
                      stay where it was until the graph changes again.",
        remedy: "Read the cause. A node or port that went meanwhile is no fault; \
                 anything else is a fault of the version: report it.",
        finding: None,
    };

    /// A row of the person's choices was passed over.
    MEDIA_POLICY_CHOICE_PASSED = {
        id: "media-policy-choice-passed",
        message_id: 0xa15d_d8cd_17db_403a_a515_c7bc_0f24_bbf7,
        kind: Operational,
        category: Reliability,
        title: "A sound choice of the person's was passed over",
        explanation: "The sound policy keeps the person's sound choices -- each \
                      card's profile and routes, their volumes, each kind of \
                      stream's volumes and the default sink and source -- in \
                      choices.tsv of its state directory, which it writes \
                      whole. A line of it is none of the rows it writes: the \
                      entry says which line, and why. The line is passed over, \
                      the rest is kept, and the line is gone once the file is \
                      written again.",
        remedy: "Nothing, where the file was edited by hand: the choice is made \
                 again in the Settings. Otherwise it was written by another \
                 version, a fault of that version: report it.",
        finding: None,
    };

    /// The person's choices could not be read or written.
    MEDIA_POLICY_CHOICES_NOT_KEPT = {
        id: "media-policy-choices-not-kept",
        message_id: 0x674d_4a04_f89d_46a4_bc6c_4737_11ea_7961,
        kind: Operational,
        category: Reliability,
        title: "The person's sound choices could not be read or kept",
        explanation: "The sound policy could not read choices.tsv of its state \
                      directory at its start, or could not write it after a \
                      choice -- the entry says which, with the cause. Sound \
                      plays on; choices made meanwhile are kept in memory and \
                      written with the next one, and are lost if the policy \
                      ends first.",
        remedy: "Read the cause: a full disk is made room on; anything else is a \
                 fault of the version: report it.",
        finding: None,
    };
}
