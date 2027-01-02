// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-time, the time service (decisions 0207 and 0295):
//! its synchronising process, its steerer, its server, its wait for the
//! clock and the journal's retention it runs.

use super::declaration::messages;

messages! {
    /// The steerer stepped the clock: one of the records the journal's
    /// retention dates the journal by.
    CLOCK_STEPPED = {
        id: "clock-stepped",
        message_id: 0x72f3_4bad_6339_4be6_bb7d_e465_6310_e479,
        kind: Operational,
        category: Build,
        title: "The clock was stepped",
        explanation: "The time service's steerer stepped the machine's clock, \
                      as the synchronising process asked: once, before the \
                      clock is first set since the machine booted -- from then \
                      on it is slewed and never stepped (decision 0207). \
                      ATOMOS_STEP_NANOSECONDS holds the step, forward where \
                      positive. Every entry written before it in the same boot \
                      was stamped by the clock as it was, off by the step; the \
                      journal's retention reads this record, found by its \
                      identifier in the steerer's unit alone, to date those \
                      entries by the clock as set (decision 0295).",
        remedy: "Nothing: a machine whose clock started wrong -- a dead \
                 battery, a clock raised only to its image's date -- is set \
                 right so. A step of days on every boot says the machine \
                 keeps no time while it is off.",
        finding: None,
    };

    /// The steerer told the kernel the clock's status: one of the records
    /// the journal's retention dates the journal by.
    CLOCK_STATUS_SET = {
        id: "clock-status-set",
        message_id: 0xc00c_c450_1fdd_4392_9ad6_8dcd_51fa_dcdc,
        kind: Operational,
        category: Build,
        title: "The clock's status was set",
        explanation: "The time service's steerer told the kernel the clock's \
                      status, as the synchronising process decided it: \
                      synchronised -- with a leap second to insert or delete \
                      at the end of the day, or none -- or unsynchronised. It \
                      is said where the status is another than the one said \
                      before. ATOMOS_CLOCK_STATUS holds it: synchronised, \
                      synchronised-leap-insert, synchronised-leap-delete or \
                      unsynchronised. The first synchronised status of a boot \
                      sets its clock as a step does, and the journal's \
                      retention reads it, found by its identifier in the \
                      steerer's unit alone, to date the boot's entries \
                      (decision 0295).",
        remedy: "Nothing. A clock said unsynchronised again and again lost \
                 the servers that agree on the time: the synchronising \
                 process's entries say why.",
        finding: None,
    };

    /// The steerer raised the clock to the time saved before the machine
    /// last stopped.
    CLOCK_RAISED = {
        id: "clock-raised",
        message_id: 0x8e2f_a890_f82d_4b31_9ae2_500a_c319_ea8f,
        kind: Operational,
        category: Build,
        title: "The clock was raised to the time saved or vouched for",
        explanation: "The clock was behind the time the time service saved \
                      while it ran last (systemd-timesyncd's clock file), or \
                      behind the latest time the machine vouches for, kept in \
                      the TPM, by a second or more, and the steerer raised it \
                      to the later of the two before any server was asked, as \
                      systemd-timesyncd does as it starts. The entry says the \
                      time and how far the clock moved.",
        remedy: "Nothing: the machine's clock did not keep time while it was \
                 off, and the next step sets it right.",
        finding: None,
    };

    /// The steerer refused a step: the clock was set already, or the step
    /// lands outside the image's dates.
    CLOCK_STEP_REFUSED = {
        id: "clock-step-refused",
        message_id: 0xfe34_73f1_7814_4655_a98e_e89d_dc38_d1ff,
        kind: Operational,
        category: Security,
        title: "A step of the clock was refused",
        explanation: "The steerer refused to step the clock, and says why: \
                      the clock was set since the machine booted, and is slewed \
                      from then on, never stepped; or the step would land \
                      before the image's date or after its horizon; or the \
                      kernel refused it. The steerer's entry and the \
                      synchronising process's each say it, the one that \
                      refused and the one that asked.",
        remedy: "A step refused after the clock was set is the steerer \
                 holding its bound (decision 0207), and its servers' time \
                 is slewed toward instead; read the synchronising process's \
                 entries before it for which servers moved. A step outside \
                 the image's dates says the servers' time is not this \
                 image's: check them, and the image's age.",
        finding: None,
    };

    /// The steerer refused another change of the clock than a step.
    CLOCK_CHANGE_REFUSED = {
        id: "clock-change-refused",
        message_id: 0x8593_9d64_997b_4c02_bb7c_7f5c_6e6a_f1f8,
        kind: Operational,
        category: Security,
        title: "A change of the clock was refused",
        explanation: "The steerer refused a change of the clock other than a \
                      step -- a frequency correction, an error estimate, a \
                      status, a raise to the time saved -- as outside its \
                      bounds, or the kernel refused it, and says which and why. \
                      The steerer's entry and the synchronising process's each \
                      say it.",
        remedy: "Nothing, where it stays one: the controller's next word \
                 asks again. Where it repeats, the controller asks for what \
                 the bounds never allow: report it with the entries around.",
        finding: None,
    };

    /// A request to the steerer could not be read or its reply sent.
    STEERING_REQUEST_FAILED = {
        id: "steering-request-failed",
        message_id: 0xb644_9f08_fa1a_4d86_8968_6ebc_10c2_2030,
        kind: Operational,
        category: Reliability,
        title: "A request to the steerer could not be read or answered",
        explanation: "The steerer could not read a request on a connection \
                      from the synchronising process, read one that is no \
                      request, or could not send its reply, and let the \
                      connection go; the synchronising process connects again \
                      for its next request.",
        remedy: "Nothing, where it stays one: the synchronising process was \
                 stopped while it asked. Where it repeats, the two speak \
                 different versions: check that both run from the same \
                 image.",
        finding: None,
    };

    /// A connection to the steerer from another than its socket's owner
    /// was closed unanswered.
    STEERING_PEER_REFUSED = {
        id: "steering-peer-refused",
        message_id: 0x7861_a699_ef37_482c_9f5f_7d1b_4a0a_3c6a,
        kind: Operational,
        category: Security,
        title: "A connection to the steerer from another user was refused",
        explanation: "A process of another user than the one systemd gave \
                      the steerer's socket to -- the synchronising process's \
                      account -- connected to it, and was closed unanswered: \
                      only that account may ask the clock to be changed. The \
                      entry names the user.",
        remedy: "Find which process of that user connected, and why: no \
                 program of atomos does.",
        finding: None,
    };

    /// A change of the clock was sent to the steerer and no answer came:
    /// it may have been made.
    STEERER_UNANSWERED = {
        id: "steerer-unanswered",
        message_id: 0xb2b3_cbad_9143_45d2_9d37_db3b_e087_c339,
        kind: Operational,
        category: Reliability,
        title: "The steerer did not answer a change of the clock",
        explanation: "The synchronising process sent the steerer a change of \
                      the clock and heard no answer, so that the change may \
                      have been made. The process treats it as made for all \
                      it knows, measures the clock afresh and tells the \
                      kernel the clock is unsynchronised.",
        remedy: "See whether atomos-time-steer.service runs and what it \
                 said: systemctl status atomos-time-steer.service.",
        finding: None,
    };

    /// A change of the clock could not be asked of the steerer: it was not
    /// made.
    STEERER_NOT_ASKED = {
        id: "steerer-not-asked",
        message_id: 0x18bd_4ecf_86cd_4bc8_8658_e872_0b16_8606,
        kind: Operational,
        category: Reliability,
        title: "A change of the clock could not be asked of the steerer",
        explanation: "The synchronising process could not ask the steerer \
                      for a change of the clock -- the steerer's socket is \
                      not there, or it closed a new connection before the \
                      request was sent -- so the change was not made. The \
                      process asks again on a new connection when it next \
                      changes the clock.",
        remedy: "See whether atomos-time-steer.service runs and what it \
                 said: systemctl status atomos-time-steer.service. It \
                 starts once a boot (decision 0207); where it ended, the \
                 clock is not steered until the machine starts again.",
        finding: None,
    };

    /// The time service's configuration could not be read.
    TIME_CONFIGURATION_UNREADABLE = {
        id: "time-configuration-unreadable",
        message_id: 0x16e6_b9e5_4abb_4028_abdf_d022_4859_7fc4,
        kind: Operational,
        category: Reliability,
        title: "The time service's configuration could not be read",
        explanation: "The time service could not read its configuration, \
                      /etc/atomos/time.yaml, or the Public Suffix List its \
                      servers' operators are told by, or found one of them \
                      not as it reads it; the role that read it did not start, \
                      or `atomos-time check` refused the file. The entry says \
                      which file and why.",
        remedy: "The build writes both files: a machine whose files are not \
                 as its build wrote them was changed beside it. Build the \
                 image again, or put the files back as the image holds \
                 them.",
        finding: None,
    };

    /// `atomos-time check` read the configuration as the service reads it.
    TIME_CONFIGURATION_CHECKED = {
        id: "time-configuration-checked",
        message_id: 0xf886_a158_2cbc_4994_92a7_55bc_ce06_ad00,
        kind: Information,
        category: Build,
        title: "The time service's configuration was checked",
        explanation: "`atomos-time check` read the configuration as the \
                      service reads it, and found it readable. The entry says \
                      its servers, of how many operators, the quorum of them \
                      that must agree, whether the hypervisor's clock is read, \
                      and the dates outside which no clock is set.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A role of the time service could not start.
    TIME_SERVICE_NOT_STARTED = {
        id: "time-service-not-started",
        message_id: 0x08e1_fdcb_36cb_4d46_af7b_5396_1c99_42ca,
        kind: Operational,
        category: Reliability,
        title: "A part of the time service could not start",
        explanation: "A process of the time service could not begin its \
                      work, and its unit failed: the steerer without the \
                      socket systemd hands it, or its owner; the synchronising \
                      process without its TLS client or its word to stop; the \
                      server without its sockets, its certificate and key, or \
                      its cookies' first key. The entry says which and why.",
        remedy: "Read the unit's own entries and systemd's around it: a \
                 socket or a credential systemd did not hand is the unit's or \
                 the keyring's matter (systemctl status). The unit is started \
                 again where it restarts on failure.",
        finding: None,
    };

    /// A role of the time service ended on a failure.
    TIME_SERVICE_ENDED = {
        id: "time-service-ended",
        message_id: 0x3a55_066c_8ed5_4557_98eb_3363_8f17_f3fa,
        kind: Operational,
        category: Reliability,
        title: "A part of the time service ended on a failure",
        explanation: "The steerer could take no connection on its socket any \
                      more, or one of the server's sockets failed, and the \
                      process ended with a failure. The entry says which \
                      socket and why.",
        remedy: "systemd starts the server again (Restart=on-failure). The \
                 steerer starts once a boot and no more (decision 0207): \
                 the clock is not steered again until the machine starts \
                 again, or an administrator lifts the limit with \
                 systemctl reset-failed atomos-time-steer.service. Where it \
                 repeats, read what the entry says of the socket.",
        finding: None,
    };

    /// The synchronising process began keeping the clock.
    TIME_SYNCHRONISATION_STARTED = {
        id: "time-synchronisation-started",
        message_id: 0xb27d_e748_0b21_4a12_b21e_7149_b946_a96b,
        kind: Information,
        category: Build,
        title: "The clock is kept from its servers",
        explanation: "The synchronising process started: it keeps the clock \
                      from the servers its configuration names, and from the \
                      hypervisor's clock where it says so. The entry says how \
                      many servers, and how many of their operators must agree \
                      before the clock is set.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The clock was found set before the synchronising process started.
    CLOCK_FOUND_SET = {
        id: "clock-found-set",
        message_id: 0x43da_4663_cf51_48e0_9cff_5545_590a_db19,
        kind: Information,
        category: Build,
        title: "The clock was set before the time service started",
        explanation: "The synchronising process found the clock set as it \
                      started -- by the kernel's mark, or by the marker an \
                      earlier process of this boot left -- so that it slews \
                      the clock and never asks for a step.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Keys were agreed with a time server over NTS.
    NTS_KEYS_AGREED = {
        id: "nts-keys-agreed",
        message_id: 0x0212_82d7_4ac3_4177_a0c2_6f63_f1ff_1186,
        kind: Operational,
        category: Security,
        title: "Keys were agreed with a time server",
        explanation: "The synchronising process agreed keys with a time \
                      server by NTS's key exchange (RFC 8915) and asks it the \
                      time from now on. ATOMOS_TIME_SERVER names the server; \
                      the entry says how many cookies it handed and the \
                      address the time is asked at.",
        remedy: "Nothing.",
        finding: None,
    };

    /// No keys could be agreed with a time server.
    NTS_KEYS_NOT_AGREED = {
        id: "nts-keys-not-agreed",
        message_id: 0xea6f_1eae_b5bf_43fa_8490_e106_af6a_6fa4,
        kind: Operational,
        category: Security,
        title: "No keys could be agreed with a time server",
        explanation: "The synchronising process could not agree keys with a \
                      time server: its name did not resolve, no address \
                      answered, or the key exchange failed -- its certificate \
                      among the reasons. It asks again after 4 s, doubling to \
                      1024 s. ATOMOS_TIME_SERVER names the server; the entry \
                      says when it is asked again and why.",
        remedy: "Where one server stays so, see that the machine reaches it \
                 on port 4460 and that its certificate is current; `atomos-time \
                 status` says what every server last said. While a quorum of \
                 operators agrees, the clock is kept all the same. Where the \
                 entry names the latest time the machine vouches for and every \
                 server's certificate seems to have ended, that time lies ahead \
                 of the true one (decision 0207): as root, `atomos-time vouched \
                 forget`, and the machine started again.",
        finding: None,
    };

    /// Keys are agreed with a time server again, its certificate judged by
    /// the clock set since.
    NTS_KEYS_AGREED_AGAIN = {
        id: "nts-keys-agreed-again",
        message_id: 0x2b48_ad8e_272b_4f25_9ebc_4932_76fb_bdbb,
        kind: Operational,
        category: Security,
        title: "Keys are agreed with a time server again",
        explanation: "The clock was set after keys were agreed with a time \
                      server while it was not, so that its certificate was \
                      judged by the image's dates alone: they are agreed \
                      again, its certificate judged by the clock as set \
                      (decision 0207). ATOMOS_TIME_SERVER names the server.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A time server's certificate was judged while the clock is not set.
    SERVER_CERTIFICATE_PROVISIONAL = {
        id: "server-certificate-provisional",
        message_id: 0x9304_20a1_0aaf_49de_842d_aed6_3315_4b36,
        kind: Operational,
        category: Security,
        title: "A time server's certificate was judged before the clock is set",
        explanation: "Keys were agreed with a time server while the clock is \
                      not set, so that its certificate could be judged only by \
                      the image's dates: its time is counted only where it \
                      falls within the certificate's validity, which the entry \
                      says in seconds since 1970, and keys are agreed again \
                      once the clock is set (decision 0207). ATOMOS_TIME_SERVER \
                      names the server.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A time server's certificate ended before the clock as it reads, and
    /// was taken while the clock is not set.
    SERVER_CERTIFICATE_LAPSED = {
        id: "server-certificate-lapsed",
        message_id: 0xd2b3_5e85_1d78_435c_b45d_6201_cac5_c9c4,
        kind: Operational,
        category: Security,
        title: "A time server's certificate ended before the clock's time",
        explanation: "A time server's certificate ended after the image's \
                      date and before the clock as it reads. Taken while the \
                      clock is not set -- the clock may be ahead -- its time is \
                      counted only before the certificate's end, which the \
                      entry says, and only where a second operator agrees; keys \
                      are agreed again once the clock is set (decision 0207, \
                      narrowed 2026-12-22). ATOMOS_TIME_SERVER names the \
                      server.",
        remedy: "Where the clock is right, the server's certificate has \
                 expired: its operator renews it. Where the clock is ahead, \
                 nothing: the servers that agree set it back.",
        finding: None,
    };

    /// A project's resolver over TLS presents a certificate that ends
    /// within thirty days, or an issuing intermediate that does.
    PROJECT_RESOLVER_CERTIFICATE_ENDING = {
        id: "project-resolver-certificate-ending",
        message_id: 0x942c_e925_9ea5_4873_b7b8_4835_e033_2d46,
        kind: Operational,
        category: Security,
        title: "A project's resolver presents a certificate that ends within thirty days",
        explanation: "The synchronising process looks once a day at each of \
                      the project's resolvers this machine asks every name of \
                      over TLS -- the handshake alone -- and its router's \
                      certificate, or the router's issuing intermediate above \
                      it, ends within thirty days: the router was not updated \
                      for two months, and its intermediate lasts ninety days \
                      from its last image (decision 0392). The entry names the \
                      resolver, its address and both days; it is said every \
                      day until the router is updated.",
        remedy: "Update the router before the earlier day: build it where the \
                 project's vault is, which issues another intermediate, and \
                 deliver the update. After that day this machine is answered \
                 no name over TLS until the router is updated.",
        finding: None,
    };

    /// A project's resolver over TLS presents a certificate that ended, or
    /// closes before its handshake with the one its last good look saw
    /// ended.
    PROJECT_RESOLVER_CERTIFICATE_ENDED = {
        id: "project-resolver-certificate-ended",
        message_id: 0x0709_4519_df49_4d7d_ac7c_e0d0_ef29_2ea7,
        kind: Operational,
        category: Security,
        title: "A project's resolver presents a certificate that ended",
        explanation: "A project's resolver this machine asks every name of \
                      over TLS presents a certificate that ended -- its own, or \
                      its router's issuing intermediate, which ends ninety days \
                      after the router's last image (decision 0392) -- or \
                      closes before its handshake, as a router's front does \
                      once its certificate is out of its time, and the \
                      certificate this machine's last good look saw ended. No \
                      name is answered over TLS, and none is asked in the \
                      clear instead (D-20261224-0545): it is why every name \
                      fails. Said once a day, by the daily look or by a key \
                      exchange whose server's name could not be asked; the \
                      entry names the resolver and the day it ended.",
        remedy: "Update the router: build it where the project's vault is, \
                 which issues another intermediate, and deliver the update -- \
                 by a medium where the site is cut off. Names are answered \
                 again from its next start.",
        finding: None,
    };

    /// A project's resolver over TLS closes before its handshake: not
    /// answered, which claims no day of its certificate.
    PROJECT_RESOLVER_UNANSWERED = {
        id: "project-resolver-unanswered",
        message_id: 0x4c5e_708c_3b11_4e36_9b47_bc15_3ed7_519f,
        kind: Operational,
        category: Reliability,
        title: "A project's resolver answers no handshake",
        explanation: "A project's resolver this machine asks every name of \
                      over TLS takes the connection and closes it before its \
                      handshake. That says nothing of its certificate's days: \
                      a router whose vault is still shut answers so as well \
                      as one whose front's certificate is out of its time. \
                      No name is answered by it now; the names are asked of \
                      it again when the network or the router comes back. An \
                      ended certificate is said only of one this machine saw \
                      in its time (project-resolver-certificate-ended). Said \
                      once a day.",
        remedy: "See the router's own journal, which says why its front \
                 serves no certificate. Where the router was not updated for \
                 ninety days, update it -- by a medium where the site is cut \
                 off.",
        finding: None,
    };

    /// A time server refused this client.
    TIME_SERVER_REFUSED_CLIENT = {
        id: "time-server-refused-client",
        message_id: 0xec3e_00c3_672a_452d_b005_bbc0_d596_d06d,
        kind: Operational,
        category: Reliability,
        title: "A time server refused this machine",
        explanation: "A time server answered this machine with an \
                      authenticated refusal (a kiss-o'-death, RFC 5905 section \
                      7.4): it is left alone for an hour, and asked for keys \
                      again then. ATOMOS_TIME_SERVER names the server.",
        remedy: "A server that refuses again and again does not serve this \
                 machine: name another in the configuration.",
        finding: None,
    };

    /// A time server follows this machine: a timing loop.
    TIME_SERVER_LOOP = {
        id: "time-server-loop",
        message_id: 0x88a4_c80a_5397_420b_b3d9_b68b_88bb_c0b1,
        kind: Operational,
        category: Reliability,
        title: "A time server takes its time from this machine",
        explanation: "A time server's answer says it follows this machine's \
                      clock (RFC 5905 section 7.3, a timing loop): its time is \
                      not taken while that lasts. It is said once as it \
                      begins. ATOMOS_TIME_SERVER names the server.",
        remedy: "Name the server only one way round: a machine this one \
                 serves is no server of its own.",
        finding: None,
    };

    /// A time server's answer, sealed and answering the request out, was
    /// not taken.
    TIME_ANSWER_NOT_TAKEN = {
        id: "time-answer-not-taken",
        message_id: 0xacee_bab2_67cd_45b7_9243_1552_cf83_666d,
        kind: Operational,
        category: Reliability,
        title: "A time server's answer was not taken",
        explanation: "A time server answered this machine's request, sealed \
                      under the session's key, with no time to take: a \
                      transmit timestamp of nought, which RFC 5905 appendix \
                      A.5.1 takes for no time at all. The answer reaches \
                      nothing, and the server is not counted as reached by \
                      it. It is said once as it begins, and again after an \
                      answer of the server's is taken. ATOMOS_TIME_SERVER \
                      names the server; the entry says why.",
        remedy: "Nothing, where the server answers with a time again. A \
                 server that keeps answering so keeps no time: name another \
                 in the configuration.",
        finding: None,
    };

    /// No request could be made of a time server: its session was given up.
    TIME_REQUEST_FAILED = {
        id: "time-request-failed",
        message_id: 0x4c8b_aa55_c926_4f93_b21d_33f7_048d_5424,
        kind: Operational,
        category: Reliability,
        title: "No request could be made of a time server",
        explanation: "The synchronising process could not seal a request to \
                      a time server, or draw its randomness, and gave the \
                      session up: keys are agreed with the server anew, as \
                      every fault of a session is mended. ATOMOS_TIME_SERVER \
                      names the server; the entry says why.",
        remedy: "Nothing, where it stays one. Where it repeats, the \
                 machine's randomness or its cryptography fails: report it \
                 with the entry.",
        finding: None,
    };

    /// The servers' sockets could not be waited on.
    TIME_SOCKETS_UNPOLLED = {
        id: "time-sockets-unpolled",
        message_id: 0x867f_06c5_53c2_4a76_b200_f27c_6a6d_9fd5,
        kind: Operational,
        category: Reliability,
        title: "The time servers' sockets could not be waited on",
        explanation: "The synchronising process could not wait on its \
                      servers' sockets (poll(2)): the kernel had no memory for \
                      it. The next round waits again.",
        remedy: "Nothing, where it stays one; where it repeats, the machine \
                 is out of memory.",
        finding: None,
    };

    /// The hypervisor's clock is not there or could not be read.
    HYPERVISOR_CLOCK_UNREAD = {
        id: "hypervisor-clock-unread",
        message_id: 0x854a_f625_0b28_4a45_a327_5c6a_3cf3_6da3,
        kind: Operational,
        category: Reliability,
        title: "The hypervisor's clock could not be read",
        explanation: "The configuration says this machine reads its \
                      hypervisor's clock (the PTP device KVM offers), and it \
                      was not there once udev had ten seconds to name it, or it \
                      could not be read. It is said once for each reason; the \
                      entry says whether the servers keep the clock meanwhile, \
                      or nothing does.",
        remedy: "Where the hypervisor offers no such clock, build the image \
                 without it; where it does, load its driver (ptp_kvm). Where \
                 nothing else keeps the clock, it is not set.",
        finding: None,
    };

    /// The hypervisor's clock is awaited: the kernel has not named it yet.
    HYPERVISOR_CLOCK_AWAITED = {
        id: "hypervisor-clock-awaited",
        message_id: 0x5c4d_cf05_9cb6_49c6_a06d_35ef_70c6_40d1,
        kind: Information,
        category: Build,
        title: "The hypervisor's clock is awaited",
        explanation: "On a virtual machine the time service reads the \
                      hypervisor's clock (KVM's PTP clock) once the kernel and \
                      udev name it. It is not named yet, for the reason the \
                      entry says, and the service waits for it, said once as \
                      the wait begins; meanwhile the configured servers set \
                      the clock, where there are any.",
        remedy: "Nothing, where the clock is named soon after the boot. A wait \
                 that never ends is a fault of the image's kernel or udev rules.",
        finding: None,
    };

    /// A server's last request had no answer taken: it is asked again.
    SERVER_SILENT = {
        id: "time-server-silent",
        message_id: 0xb488_eaed_f9b5_438b_952e_e958_f5a6_59ac,
        kind: Operational,
        category: Reliability,
        title: "A time server's last request had no answer",
        explanation: "The time service asked the server the entry names and \
                      took no answer of its to the last request by the time the \
                      next was due: lost on its way either way, too late, or \
                      not the server's. Said once as the server's silence \
                      begins, so that a clock set a poll later says why; the \
                      server is asked again.",
        remedy: "Nothing, where the server answers again. A server silent for \
                 long is unreachable or refuses this machine: see the network \
                 between them.",
        finding: None,
    };

    /// The synchronising process could not serve its interface.
    TIME_INTERFACE_UNSERVED = {
        id: "time-interface-unserved",
        message_id: 0x08b4_fafa_e22e_4b2a_82fd_dabb_9037_6d8c,
        kind: Operational,
        category: Reliability,
        title: "The time service's interface could not be served",
        explanation: "The synchronising process could not serve its \
                      interface, de.ts13.atomos.Time, on the socket systemd \
                      handed it (atomos-time.socket), or its loop of \
                      connections failed: no program learns how the clock \
                      stands from it until the service is started again -- a \
                      waiter for the clock, the updater's check of the \
                      minimum version and the server of the clock each say \
                      that the time service did not answer, never that the \
                      clock is set. The entry says why.",
        remedy: "See whether atomos-time.socket stands and hands its \
                 socket to atomos-time.service (`systemctl status \
                 atomos-time.socket`).",
        finding: None,
    };

    /// The synchronising process could not keep its own memory of the boot.
    TIME_MEMORY_UNWRITTEN = {
        id: "time-memory-unwritten",
        message_id: 0xbb6a_c6f7_4588_43bb_9e5b_5710_76ef_71b2,
        kind: Operational,
        category: Reliability,
        title: "The time service could not keep what it remembers of the boot",
        explanation: "The synchronising process could not write what it keeps \
                      in its runtime directory, /run/atomos-time, for a process \
                      of its own started again in the same boot: the marker \
                      that the clock was set, or this boot's last trusted \
                      moment and whether the clock jumped. No other program \
                      reads either -- they ask the interface. A process started \
                      again finds what was there before. The entry says which \
                      file and why.",
        remedy: "Nothing, where it stays one; where it repeats, see why its \
                 runtime directory takes no file.",
        finding: None,
    };

    /// A connection to the time service's interface was ended.
    TIME_INTERFACE_CONNECTION_ENDED = {
        id: "time-interface-connection-ended",
        message_id: 0x357a_d94b_dfdf_4281_b8c7_fb9e_31c6_02f1,
        kind: Operational,
        category: Reliability,
        title: "A connection to the time service's interface was ended",
        explanation: "The time service ended a connection to its interface, \
                      de.ts13.atomos.Time, other than by its peer's hanging \
                      up: the connection failed, its peer sent what is no \
                      call or a message too long, or it watched the clock \
                      and was more replies behind than the service holds -- \
                      a watcher is cut off, never waited for. The entry says \
                      which user's connection and why.",
        remedy: "Nothing, where it stays one; where one user's connections \
                 end again and again, see what that program asks.",
        finding: None,
    };

    /// The time service would not say how the clock stands.
    TIME_STATUS_UNREADABLE = {
        id: "time-status-unreadable",
        message_id: 0x1f33_8b30_31be_4e97_b37d_a360_d445_bdf0,
        kind: Operational,
        category: Reliability,
        title: "The time service's status could not be read",
        explanation: "The time service's interface, de.ts13.atomos.Time at \
                      /run/atomos-time, could not be reached, gave no answer \
                      within its bound, or answered with what is no \
                      synchronisation: `atomos-time status`, `atomos-time \
                      trusted` and `atomos-time wait` say so at the error \
                      level and fail, never taking the clock for set; the \
                      server, at the warning level, answers with the leap \
                      indicator's alarm, so that no client takes its time, \
                      until the service says how the clock stands again -- \
                      said at most once a minute, ATOMOS_PASSED_OVER counting \
                      those passed over since.",
        remedy: "See whether atomos-time.socket and atomos-time.service \
                 run: systemd starts the service at the first connection.",
        finding: None,
    };

    /// The time service's socket went away under a waiter with no bound.
    TIME_SERVICE_AWAY = {
        id: "time-service-away",
        message_id: 0xbb21_2880_94d1_4072_98a3_03e4_f8b2_6124,
        kind: Operational,
        category: Reliability,
        title: "The time service's socket is away, and is waited for",
        explanation: "`atomos-time wait`, with no bound -- what reaches \
                      atomos-time-synchronised.target -- found the time \
                      service's socket not there or refusing: its socket unit \
                      stopped. It waits for the socket's directory to change, \
                      each wait bounded, rather than end and be started \
                      again, and says once that the socket is back.",
        remedy: "Nothing, where the socket comes back; otherwise start \
                 atomos-time.socket.",
        finding: None,
    };

    /// The time service's socket came back under a waiter with no bound.
    TIME_SERVICE_BACK = {
        id: "time-service-back",
        message_id: 0xcfa8_f263_66d4_423c_a2ca_006c_e02f_7235,
        kind: Operational,
        category: Reliability,
        title: "The time service's socket is back",
        explanation: "`atomos-time wait`, with no bound, found the time \
                      service's socket taking connections again, after it \
                      said that it was away, and asks it again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The steerer's floor as it starts: the image's date, or the latest
    /// time the machine vouches for, read from the TPM.
    CLOCK_FLOOR_HELD = {
        id: "clock-floor-held",
        message_id: 0x8c4e_404b_044b_4271_ae63_8cf6_5d74_cc84,
        kind: Information,
        category: Build,
        title: "The clock's floor was taken",
        explanation: "The time service's steerer started and took the floor \
                      no step or raise of the clock lands below this boot: \
                      the image's date, or the latest time the machine \
                      vouches for -- the time its clock read once it was set \
                      by servers that met the quorum, kept in the TPM \
                      (decision 0207). Certificates the synchronising process \
                      judges before the clock is set are judged by it too, so \
                      that a key of a time server retired before it sets no \
                      clock back.",
        remedy: "Nothing. Where the floor lies ahead of the true time -- an \
                 operator's fault set the clock ahead and it was kept -- \
                 every step to the true time is refused: as root, \
                 `atomos-time vouched forget`, and the machine started again.",
        finding: None,
    };

    /// The steerer started, and read what was granted this boot before it
    /// -- nothing, or what a steerer before it kept.
    CLOCK_GRANTS_HELD = {
        id: "clock-grants-held",
        message_id: 0x2300_c6bf_cdb7_4e03_a4e3_183f_6f54_1239,
        kind: Information,
        category: Build,
        title: "The steerer read what was granted this boot",
        explanation: "The time service's steerer started and read its record \
                      of what it granted this boot, kept under /run before \
                      each grant takes effect (decision 0207): nothing yet, \
                      at the boot's first start, or -- started again after a \
                      crash -- the clock set or raised, which stays granted, \
                      so that no step or raise is made twice in a boot.",
        remedy: "Nothing. A start again is the unit's restart after a \
                 failure; the failure before it is in the journal.",
        finding: None,
    };

    /// The steerer could not read or keep its record of what it granted
    /// this boot.
    CLOCK_GRANTS_UNKEPT = {
        id: "clock-grants-unkept",
        message_id: 0xdcec_55eb_de29_4fc8_a25a_02ef_1a04_0dc6,
        kind: Operational,
        category: Reliability,
        title: "The steerer's record of its grants could not be kept",
        explanation: "The time service's steerer could not write its record \
                      of what it granted this boot, so it grants no step, \
                      raise or synchronised clock until it can; or the record \
                      could not be read whole, so every grant of the boot is \
                      taken as made -- a crash must be no way to a second \
                      one (decision 0207).",
        remedy: "See whether /run/atomos-time-steer is there and writable by the \
                 steerer's account. The clock is set again at the next boot.",
        finding: None,
    };

    /// The steerer kept the time in the TPM as the latest the machine
    /// vouches for.
    TIME_VOUCHED = {
        id: "time-vouched",
        message_id: 0x08da_f42f_a2d5_428f_924e_80ae_d644_95e7,
        kind: Information,
        category: Build,
        title: "The time was kept as the latest the machine vouches for",
        explanation: "The clock is set by servers that met the quorum, the \
                      kernel marks it synchronised and it stayed so an hour \
                      without a break, and the steerer wrote the time it \
                      reads into the TPM's record (decision 0207): no \
                      step of an unset clock lands before it from the next \
                      boot on. It is written once a day at most.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The latest time the machine vouches for could not be read, was not
    /// taken, was refused, or could not be kept.
    VOUCHED_TIME_FAILED = {
        id: "vouched-time-failed",
        message_id: 0xee7a_cd85_f822_4fab_9907_4496_f560_69f1,
        kind: Operational,
        category: Reliability,
        title: "The latest time the machine vouches for could not be read or kept",
        explanation: "The time service's steerer could not read the TPM's \
                      record of the latest time the machine vouches for as it \
                      started -- no TPM answered, the record is missing or \
                      another's -- so that the image's date alone bounds the \
                      clock this boot; or the record holds a time past the \
                      image's horizon, which is not taken; or the steerer, \
                      asked to keep the time, refused it -- the clock not set \
                      since the boot or not marked synchronised, its time \
                      before the floor or past the horizon, the kernel's \
                      clock or mark unread -- or the TPM did not keep it, which is \
                      tried again a day later (decision 0207). The entry says \
                      which, and why.",
        remedy: "A record missing is laid by installing the machine with \
                 atomos Setup. A time past the horizon, or one ahead of the \
                 true time, is forgotten as root by `atomos-time vouched \
                 forget`. A TPM that does not keep it: see what the entry \
                 says it answered.",
        finding: None,
    };

    /// Root forgot the latest time the machine vouches for.
    VOUCHED_TIME_FORGOTTEN = {
        id: "vouched-time-forgotten",
        message_id: 0xaf74_bca9_4f69_49cc_bee5_893f_7828_03c0,
        kind: Operational,
        category: Reliability,
        title: "The latest time the machine vouches for was forgotten",
        explanation: "`atomos-time vouched forget` wrote nought into the \
                      TPM's record of the latest time the machine vouches \
                      for: from the next boot on the image's date alone \
                      bounds the clock, until it is set and kept anew \
                      (decision 0207). The entry says what it held.",
        remedy: "Nothing, where a time kept ahead of the true one was \
                 forgotten on purpose. Otherwise see who ran it: the floor \
                 that keeps a retired server's key from setting the clock \
                 back is the image's date until the clock is kept again.",
        finding: None,
    };

    /// The NTS server's own certificate is revoked.
    TIME_SERVER_CERTIFICATE_REVOKED = {
        id: "time-server-certificate-revoked",
        message_id: 0xeb45_2398_7661_4cf1_bdb8_e22c_889c_cf4e,
        kind: Operational,
        category: Security,
        title: "The NTS server's own certificate is revoked",
        explanation: "The time service's NTS server judges its own \
                      certificate as its clients judge it -- by the machine's \
                      revocation list and the project's register -- when it \
                      starts and at each new list or table, and says when it \
                      is found revoked, with who said so and as of when \
                      (decision 0415 item 5). It goes on serving it: refusing \
                      would take the time from every client at once, and its \
                      clients refuse it by themselves. The alert stands until \
                      time-server-certificate-standing says otherwise.",
        remedy: "The certificate is replaced: the project's authority \
                 issues the server a new one, or, for a certificate a public \
                 authority issued, its renewal is run. Its clients agree no \
                 keys with the server until then.",
        finding: None,
    };

    /// The NTS server's own certificate stands again.
    TIME_SERVER_CERTIFICATE_STANDING = {
        id: "time-server-certificate-standing",
        message_id: 0x8926_529f_6111_4c4c_983a_66c7_e4f3_688b,
        kind: Information,
        category: Build,
        title: "The NTS server's own certificate stands again",
        explanation: "The time service's NTS server, which had said its own \
                      certificate revoked or not to be asked of the revocation \
                      list, finds it standing again at a new list or table: \
                      not revoked, or not known to be (decision 0415 item 5). \
                      It ends what time-server-certificate-revoked and \
                      time-server-certificate-unfollowed said.",
        remedy: "Nothing: this is the end of the earlier alert.",
        finding: None,
    };

    /// The NTS server cannot follow its own certificate's standing.
    TIME_SERVER_CERTIFICATE_UNFOLLOWED = {
        id: "time-server-certificate-unfollowed",
        message_id: 0x5212_cd93_6b29_44db_b56c_7ee2_7d66_89f6,
        kind: Operational,
        category: Security,
        title: "The NTS server cannot follow its own certificate's standing",
        explanation: "The time service's NTS server could not watch the \
                      revocation list's directory or the register's table's, \
                      its wait for a change of them failed, or its own \
                      chain could not be asked of the list: it serves on, \
                      and its own certificate's standing is not known. The \
                      entry says why.",
        remedy: "See whether /var/lib/atomos/revocation and \
                 /var/lib/atomos/standing are there: the image lays them, the \
                 revocation list's fetcher writes into the first, and the \
                 register's answers into the second.",
        finding: None,
    };

    /// The time the clock was saved at could not be read or saved.
    SAVED_TIME_FAILED = {
        id: "saved-time-failed",
        message_id: 0xdbd1_5d80_3ab2_4000_9636_40c1_6fe1_d9a3,
        kind: Operational,
        category: Reliability,
        title: "The time saved for the next boot could not be read or saved",
        explanation: "The time service could not read the time it saved \
                      while it ran last (systemd-timesyncd's clock file), so \
                      that the clock is not raised to it, or could not save \
                      the time while the clock is synchronised, so that the \
                      next boot raises the clock to an earlier one. A failure \
                      to save is said once, not each time the save is tried \
                      again while it lasts.",
        remedy: "See why /var/lib/systemd/timesync/clock cannot be read or \
                 written: it is a file the service owns.",
        finding: None,
    };

    /// The clock file was found with a mode other than the one the time
    /// service makes it with.
    SAVED_TIME_MODE_DEPARTED = {
        id: "saved-time-mode-departed",
        message_id: 0x2705_b3e1_d9d8_47ab_8ffb_f048_d000_9a55,
        kind: Operational,
        category: Reliability,
        title: "The clock file has a mode the time service does not give it",
        explanation: "The time service makes the file it saves the time in \
                      (systemd-timesyncd's clock file) readable by every \
                      account, 0644, once, as it makes it. It found the file \
                      with another mode: another hand changed it. The mode \
                      is never set back -- a state is set once, where it \
                      arises -- and the time is saved in the file all the \
                      same. Said once a run.",
        remedy: "See who changed the mode of /var/lib/systemd/timesync/clock; \
                 where nothing should have, remove the file, and the service \
                 makes it again as it saves the time.",
        finding: None,
    };

    /// `atomos-time wait` found the clock synchronised.
    CLOCK_SYNCHRONISED = {
        id: "clock-synchronised",
        message_id: 0x1100_841e_c1ab_4ed8_9736_4bf6_3d96_401e,
        kind: Information,
        category: Build,
        title: "The clock is synchronised",
        explanation: "`atomos-time wait` heard the time service say the clock \
                      is synchronised -- set from sources that met the quorum \
                      and kept since, which the kernel says too, within a \
                      second -- and how exactly, which the entry says: what \
                      waits for the time (time-sync.target, \
                      atomos-time-synchronised.target) goes on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// `atomos-time wait` ended without the clock synchronised.
    CLOCK_NOT_SYNCHRONISED = {
        id: "clock-not-synchronised",
        message_id: 0x2d51_8e51_4d92_441a_93b0_cc21_3e9c_f7c2,
        kind: Operational,
        category: Reliability,
        title: "The clock is not synchronised yet",
        explanation: "`atomos-time wait` ended without the clock \
                      synchronised: its time was up before the servers' quorum \
                      agreed, or nothing this machine reaches can set the \
                      clock -- no server to ask and no hypervisor's clock. It \
                      ends with its own status, never taken for synchronised. \
                      It is what the time service said over its interface; a \
                      service that did not answer is a failure of its own \
                      (time-status-unreadable).",
        remedy: "`atomos-time status` says what every source said. Let the \
                 machine reach its time servers, or name some.",
        finding: None,
    };

    /// The kernel would not say how the clock stands.
    CLOCK_STATE_UNREADABLE = {
        id: "clock-state-unreadable",
        message_id: 0xa550_a859_37d4_4ec0_ac0d_426f_1180_3068,
        kind: Operational,
        category: Reliability,
        title: "The kernel would not say how the clock stands",
        explanation: "The kernel refused to say whether the clock is \
                      synchronised, or the time (adjtimex(2), \
                      clock_gettime(2)), and the run that asked ended with a \
                      failure: the journal's retention, which then removes \
                      nothing.",
        remedy: "Report it: the kernel answers these on every machine \
                 atomos runs on, so a refusal is a fault of the unit's \
                 sandbox or of the kernel.",
        finding: None,
    };

    /// The clock's changes could not be watched.
    CLOCK_CHANGES_UNWATCHED = {
        id: "clock-changes-unwatched",
        message_id: 0x5db0_a645_ead4_4a9a_875a_b70b_b2d0_749d,
        kind: Operational,
        category: Reliability,
        title: "The clock's changes could not be waited for",
        explanation: "`atomos-time wait`, with no bound, found the time \
                      service's socket away and could not watch its directory \
                      for its return, and ended with a failure rather than \
                      poll.",
        remedy: "Report it, with the error the entry says.",
        finding: None,
    };

    /// The journal's retention removed a file past its days.
    JOURNAL_FILE_REMOVED = {
        id: "journal-file-removed",
        message_id: 0x8df5_c043_400e_43ca_a21a_a564_ad6b_2cd0,
        kind: Operational,
        category: Reliability,
        title: "A file of the journal past its days was removed",
        explanation: "The journal's retention removed an archived file of the \
                      journal whose newest entry was written longer ago than \
                      the security evidence is kept (retention.security_evidence), \
                      dated by the clock as the time service set it (decision \
                      0295). The entry names the file, the moment its newest \
                      entry was written and how that was told: as stamped, or \
                      moved by the step its boot's clock took, or bounded by a \
                      later record of the time service's.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A file of the journal past its days could not be removed.
    JOURNAL_FILE_NOT_REMOVED = {
        id: "journal-file-not-removed",
        message_id: 0x3500_0ad2_0da4_45ba_ac6f_9fb7_c6af_18f7,
        kind: Operational,
        category: Reliability,
        title: "A file of the journal past its days could not be removed",
        explanation: "The journal's retention found an archived file past \
                      its days and could not remove it; the run fails. The \
                      entry names the file and why.",
        remedy: "See why the file cannot be removed: the retention runs as \
                 root, with the journal's directories alone writable.",
        finding: None,
    };

    /// Files of the journal past their days by their stamps are kept.
    JOURNAL_FILES_HELD = {
        id: "journal-files-held",
        message_id: 0x58aa_b82b_5549_4c90_9657_7a3a_c492_94fb,
        kind: Operational,
        category: Reliability,
        title: "Files of the journal past their days are kept",
        explanation: "Files of the journal whose stamps say they are older \
                      than the security evidence is kept were not removed, as \
                      nothing dates them yet by the clock as set: the clock is \
                      not set, their boots' clocks were never recorded set and \
                      no later record follows them, they could not be read, or \
                      journald has not archived them. The run ends with its \
                      own status (4). The entry names each file, the room \
                      they take and journald's own bound on it, why and what \
                      to do.",
        remedy: "What the entry says to do. journald's own share of the disk \
                 removes the oldest of its files once all of them fill it, so \
                 the files kept never fill the disk.",
        finding: None,
    };

    /// The journal's retention kept the journal for its days: its verdict.
    JOURNAL_KEPT = {
        id: "journal-kept",
        message_id: 0x7bfb_c52f_7c00_4572_8e47_2dee_6be1_d031,
        kind: Information,
        category: Build,
        title: "The journal is kept for its days",
        explanation: "The journal's retention read every directory the \
                      journal must be in and every file of it, judged them by \
                      the clock as the time service set it (decision 0295), \
                      removed every archived file past the days the security \
                      evidence is kept (retention.security_evidence) and held \
                      none, the clock not stepped in between. It says so last, \
                      and only then: the run's own verdict, which the claim \
                      journal:keep reads from the run's lines -- a run cut \
                      short, which systemd may record as a success, never \
                      says it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The journal's retention removes nothing in this run.
    JOURNAL_RETENTION_DEFERRED = {
        id: "journal-retention-deferred",
        message_id: 0x3a56_f0e2_ca3a_4a6a_864c_8449_4d06_0798,
        kind: Information,
        category: Build,
        title: "The journal is not judged by the clock in this run",
        explanation: "The journal's retention judged no file, or no more \
                      files, in this run: the clock is not set yet, or it was \
                      stepped since the run read it, which the entry says by \
                      how much. The next run of its timer judges the journal \
                      by the clock as it is then.",
        remedy: "Nothing.",
        finding: None,
    };

    /// How the clock of the boot that writes the journal was set.
    RUNNING_BOOT_CLOCK_SET = {
        id: "running-boot-clock-set",
        message_id: 0x1a84_c795_cfad_4a5e_97e6_6e77_4c4a_1ca0,
        kind: Information,
        category: Build,
        title: "The running boot's clock was set by the time service",
        explanation: "The journal's retention found the time service's \
                      record that set the clock of the boot that writes the \
                      journal: a step, or the clock found right and said \
                      synchronised. The entry names the boot, the step in \
                      nanoseconds where there was one, and when it was \
                      recorded.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The clock of the boot that writes the journal is not recorded set,
    /// or the boot could not be named.
    RUNNING_BOOT_UNDATED = {
        id: "running-boot-undated",
        message_id: 0xdb95_1272_26c8_4696_a0d5_fe63_a9a4_b95b,
        kind: Operational,
        category: Reliability,
        title: "The running boot's clock is not recorded set",
        explanation: "The journal's retention found no record of the time \
                      service that set the clock of the boot that writes the \
                      journal, at the notice level: its files wait for it. Or, \
                      at the warning level, it could not name that boot -- no \
                      active system.journal was read -- and a file of a boot \
                      never recorded set is then dated only by a record that \
                      follows it.",
        remedy: "Nothing at the notice level, until the clock is set. At \
                 the warning level, see why journald's active file could \
                 not be read.",
        finding: None,
    };

    /// A file or directory of the journal could not be read.
    JOURNAL_UNREAD = {
        id: "journal-unread",
        message_id: 0x4da7_dc41_821e_411f_bc4c_825c_836e_7aec,
        kind: Operational,
        category: Reliability,
        title: "A part of the journal could not be read",
        explanation: "The journal's retention could not list a directory of \
                      the journal, could not read a file of it, or did not \
                      find this machine's journal where it must be. A file \
                      not read is kept, never dated by the moment its name \
                      says; a damaged one is dated only by a later record of \
                      the time service's. The entry says which and why.",
        remedy: "A damaged file is journald's to set aside; one that cannot \
                 be opened, see its permissions. A directory that is not \
                 there, see whether the pool the journal is kept on is \
                 imported.",
        finding: None,
    };

    /// The machine's ID could not be read, which names its journal.
    MACHINE_ID_UNREADABLE = {
        id: "machine-id-unreadable",
        message_id: 0xc191_de43_4561_47b8_b14b_2ce5_4f65_3987,
        kind: Operational,
        category: Reliability,
        title: "The machine's ID could not be read",
        explanation: "The journal's retention could not read /etc/machine-id, \
                      which names the directory of this machine's journal, and \
                      judged nothing.",
        remedy: "Every machine has its ID from its first boot: see why the \
                 file cannot be read.",
        finding: None,
    };

    /// The NTS and NTP server began serving.
    TIME_SERVING_STARTED = {
        id: "time-serving-started",
        message_id: 0x3be0_9c6e_8b5c_47b1_a2a0_ee99_1ad0_e241,
        kind: Information,
        category: Build,
        title: "The clock is served to the networks",
        explanation: "The time service's server answers NTP, over NTS and \
                      plain, or agrees NTS keys, on the address the entry \
                      names; its last such entry says the record it answers \
                      from, the clock's precision and the key its cookies are \
                      sealed under. A machine without a certificate answers \
                      NTP plain, and NTS with the negative acknowledgement \
                      alone.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The server dropped a datagram that is no NTP request.
    NTP_DATAGRAM_DROPPED = {
        id: "ntp-datagram-dropped",
        message_id: 0xd96c_bfab_88e0_4475_a44c_0887_61ae_89fd,
        kind: Operational,
        category: Security,
        title: "A datagram that is no NTP request was dropped",
        explanation: "The server received a datagram on NTP's port that is \
                      no request it answers, and dropped it unanswered. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Nothing: what the network sends is its own.",
        finding: None,
    };

    /// The server answered a request over NTS with the negative
    /// acknowledgement.
    NTS_REQUEST_REFUSED = {
        id: "nts-request-refused",
        message_id: 0x7795_d04a_0188_4930_b953_b2f8_16f9_8d8b,
        kind: Operational,
        category: Security,
        title: "A request over NTS was refused",
        explanation: "The server answered a request over NTS with NTS's \
                      negative acknowledgement (NTSN, RFC 8915 section 5.7): \
                      its cookie does not open under the server's keys -- it \
                      was sealed under a key forgotten since, or by another \
                      server -- or its seal does not. The client agrees keys \
                      anew. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Nothing: a client whose cookies outlived the server's keys \
                 agrees new ones by itself.",
        finding: None,
    };

    /// A key exchange came to no keys.
    NTS_KEY_EXCHANGE_REFUSED = {
        id: "nts-key-exchange-refused",
        message_id: 0xad6e_ee15_cdbb_404c_8a1c_f6d3_b2e7_a929,
        kind: Operational,
        category: Security,
        title: "An NTS key exchange was refused or failed",
        explanation: "A client's NTS key exchange with the server came to no \
                      keys: its TLS handshake failed, it asked no ntske/1, its \
                      request is none the server answers with keys, or it \
                      closed before its request ended. The entry names the \
                      client and why. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Nothing, where it is a client's own: a client that fails \
                 every time speaks no NTS this server takes.",
        finding: None,
    };

    /// A key exchange was closed at once: the server was busy, or no
    /// thread could be made for it.
    NTS_KEY_EXCHANGE_TURNED_AWAY = {
        id: "nts-key-exchange-turned-away",
        message_id: 0xbc1b_5671_db9a_4667_bec8_436d_4b57_1fa8,
        kind: Operational,
        category: Security,
        title: "An NTS key exchange was closed at once",
        explanation: "The server closed a client's key exchange as it came: \
                      32 ran already, or 4 of the client's address, or no \
                      thread could be made for it. The entry names the client \
                      and which. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Where it lasts, many clients agree keys at once, or one \
                 address holds its connections open: see which in the \
                 firewall's counters.",
        finding: None,
    };

    /// The server could not accept a key exchange's connection.
    NTS_CONNECTION_NOT_ACCEPTED = {
        id: "nts-connection-not-accepted",
        message_id: 0x76b1_a065_b918_402a_b81d_fa10_5fa4_e180,
        kind: Operational,
        category: Reliability,
        title: "A connection for an NTS key exchange could not be accepted",
        explanation: "The server could not accept a connection on its key \
                      exchange's socket. Where the process or the machine ran \
                      out of descriptors or memory, it waits a tenth of a \
                      second before it accepts again; any other failure is the \
                      connection's own. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Where it lasts, see what holds the server's descriptors or \
                 the machine's memory.",
        finding: None,
    };

    /// The server could not send an answer.
    NTP_ANSWER_UNSENT = {
        id: "ntp-answer-unsent",
        message_id: 0x47fa_323b_7d78_43e3_97db_937b_adee_5f96,
        kind: Operational,
        category: Reliability,
        title: "An answer to an NTP request could not be sent",
        explanation: "The server could not send its answer to a client's \
                      request, and the client asks again. The entry names the \
                      client and why. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Nothing, where it stays one; where it lasts, see the \
                 firewall and the route to the clients.",
        finding: None,
    };

    /// The cookies' keys were turned over.
    NTS_COOKIE_KEYS_ROTATED = {
        id: "nts-cookie-keys-rotated",
        message_id: 0x70f1_ed1b_1c29_4590_9a4c_ac16_365c_e83a,
        kind: Operational,
        category: Security,
        title: "The keys NTS cookies are sealed under were turned over",
        explanation: "The server made a new key to seal its NTS cookies \
                      under, as it does every day, and forgot its oldest: a \
                      cookie sealed under the key forgotten is refused, and its \
                      client agrees keys anew. ATOMOS_COOKIE_KEY names the new \
                      key by its number, ATOMOS_COOKIE_KEY_FORGOTTEN the one \
                      forgotten, where one was.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The cookies' keys could not be turned over.
    NTS_COOKIE_KEYS_NOT_ROTATED = {
        id: "nts-cookie-keys-not-rotated",
        message_id: 0xbb2a_d760_caab_45e3_b8d5_8fa8_3064_c6fb,
        kind: Operational,
        category: Security,
        title: "The keys NTS cookies are sealed under could not be turned over",
        explanation: "The server could not make a new key to seal its NTS \
                      cookies under, and tries again in a minute; its cookies \
                      are sealed under the key before meanwhile. \
                      Said at most once a minute: ATOMOS_PASSED_OVER counts \
                      those passed over since, where there were any.",
        remedy: "Where it lasts, the machine's randomness fails: report it \
                 with the entry.",
        finding: None,
    };

    /// The steerer could not be numbered from the machine's accounts, and
    /// the journal was not judged.
    STEERER_ACCOUNT_UNREAD = {
        id: "steerer-account-unread",
        message_id: 0xeb09_b997_a31f_481a_ba71_94ef_ecb7_9003,
        kind: Operational,
        category: Reliability,
        title: "The steerer's account could not be read, and the journal was not judged",
        explanation: "The journal's retention dates the journal by the time \
                      service's steerer's records, which it knows by the \
                      number the machine's accounts (/etc/passwd) give the \
                      steerer (decision 0295). The accounts could not be read, \
                      named no steerer, or gave it another number than the one \
                      older boots' records were taken by; the entry says which, \
                      and nothing was removed.",
        remedy: "The steerer's account is the image's: install the image as \
                 its build made it, or give the account back the number its \
                 name leads to.",
        finding: None,
    };

    /// The kernel's routes could not be read, and a made route asks no
    /// server again before its wait.
    TIME_ROUTES_UNHEARD = {
        id: "time-routes-unheard",
        message_id: 0xa564_f419_75f9_45db_b474_459b_9577_c2c1,
        kind: Operational,
        category: Reliability,
        title: "The kernel's routes are heard no more, so servers wait their full waits",
        explanation: "The time service hears the routes the kernel makes, \
                      so that a server whose key exchange failed while the \
                      machine had no route is asked again as soon as one is \
                      made. The kernel's announcements could not be read -- \
                      the entry says what the kernel answered --, and the \
                      service stopped listening to them: a server is asked \
                      again after its wait alone, which may be minutes after \
                      the network came.",
        remedy: "Nothing is lost but the speed of the first synchronisation \
                 after a network comes. Where it lasts across restarts of \
                 the service, report the entry.",
        finding: None,
    };

    /// A route was made, and the servers waiting after a failed key
    /// exchange are asked again without their waits.
    TIME_SERVERS_ASKED_AGAIN = {
        id: "time-servers-asked-again",
        message_id: 0x608f_e72a_ce06_4943_9ea4_03df_edf6_2517,
        kind: Information,
        category: Build,
        title: "A route was made, and the servers waiting are asked again at once",
        explanation: "The kernel made a route, and every time server whose \
                      key exchange had failed -- most often for want of the \
                      route -- is asked again without the rest of its wait, \
                      its waits started over. The entry says how many.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The clock ran ahead of the time since this boot's last trusted
    /// moment by more than steering moves it.
    TIME_CLOCK_JUMPED = {
        id: "time-clock-jumped",
        message_id: 0x8960_4eb0_297a_4b2e_a244_abd1_821c_2ccd,
        kind: Operational,
        category: Security,
        title: "The clock jumped ahead in this boot",
        explanation: "The clock ran ahead of the time that passed since the time service \
                      last trusted it in this boot by more than its steering moves the \
                      clock: something set it ahead. Until the next boot nothing is \
                      destroyed by the clock -- a backup's thinning keeps every backup -- \
                      though what is dated may still take the time. The time service says \
                      it once, as it finds it; `atomos-time trusted` says it to each \
                      program that asks.",
        remedy: "Find what set the clock: the journal of this boot says each step the \
                 time service made, and a program or a person with CAP_SYS_TIME may \
                 have set it besides. The next boot trusts the time anew.",
        finding: None,
    };

    /// `atomos-time trusted` answered that no time is trusted.
    TIME_NOT_TRUSTED = {
        id: "time-not-trusted",
        message_id: 0x7b56_c15a_5a52_45da_b4e9_396b_4a83_13ba,
        kind: Operational,
        category: Reliability,
        title: "No time is trusted",
        explanation: "A program asked the time service for the trusted time -- the backup \
                      before it thins its backups or dates what it receives -- and none is \
                      trusted, as the entry says why: the clocks or the status record could \
                      not be read, the record's clock keeps no time, or the time service \
                      trusted no time in this boot yet. Nothing is destroyed by the clock.",
        remedy: "Nothing, where the time service has yet to synchronise: the next run \
                 thins. Where it never does, read the time service's entries of this boot.",
        finding: None,
    };
}

/// The identifier of [`JOURNAL_KEPT`], which the configuration's claim of
/// the journal's days reads the verdict's line by.
#[must_use]
pub fn journal_kept_id() -> &'static str {
    JOURNAL_KEPT.id
}
