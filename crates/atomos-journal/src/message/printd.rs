// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-printd, the print service (decision 0249): its
//! start and end, what keeps it from answering a request, how its
//! printers stand, and each job's way to its printer and its outcome. Its
//! serving loop's failures to accept are said as every program's are:
//! [`super::journal::CONNECTION_NOT_ACCEPTED`] and
//! [`super::journal::ACCEPTING_AGAIN`].

use super::declaration::messages;

messages! {
    /// The service could not start serving its socket.
    PRINT_SERVICE_NOT_STARTED = {
        id: "print-service-not-started",
        message_id: 0xd125_6620_aad8_481c_b9d4_387f_8366_858f,
        kind: Operational,
        category: Reliability,
        title: "The print service could not start",
        explanation: "atomos-printd is started by systemd for its socket, \
                      atomos-printd.socket, which it is handed as its standard \
                      input, with the state directory systemd makes for it, and \
                      takes no word of its own (a refused one is said as \
                      command-line-refused). It ended at once, for the reason \
                      the entry says: systemd's socket was not there, systemd \
                      named no state \
                      directory, or the directory of its jobs' documents could \
                      not be made there. No print job is taken until it starts.",
        remedy: "Where a person started it by hand, nothing: it is started by \
                 its socket. Otherwise read the cause; a unit that hands it no \
                 socket or no state directory is a fault of the version.",
        finding: None,
    };

    /// The service stopped serving: its socket shut down or could not be
    /// waited on.
    PRINT_SOCKET_LOST = {
        id: "print-socket-lost",
        message_id: 0xbb4d_847c_1222_44ea_a89a_5091_921a_ce3a,
        kind: Operational,
        category: Reliability,
        title: "The print service lost its socket",
        explanation: "The print service's socket was shut down, or the kernel \
                      refused to wait on it -- the entry says which, with the \
                      cause -- and the service ended with a failure. systemd \
                      starts it again at the next connection, as long as \
                      atomos-printd.socket listens.",
        remedy: "Nothing, where atomos-printd.socket was stopped on purpose. \
                 Otherwise see whether the socket unit is active, and start it \
                 again.",
        finding: None,
    };

    /// A connection was closed unanswered: too many are answered.
    PRINT_CONNECTION_TURNED_AWAY = {
        id: "print-connection-turned-away",
        message_id: 0x9ce5_5b1c_52f4_4ad3_b226_ffe9_3abc_8732,
        kind: Operational,
        category: Reliability,
        title: "A connection to the print service was turned away",
        explanation: "The print service answers at most 16 connections at once, \
                      and at most 8 of one account's or of all users no account \
                      names together, so that no program keeps the others from \
                      printing. A connection past one of these bounds, one \
                      whose user the kernel could not name, or one the machine \
                      could start no thread to answer, was answered 503 and \
                      closed; the entry says which.",
        remedy: "Nothing, where it happens now and then: the program asks again. \
                 Where one account's programs are turned away often, one of them \
                 holds its connections open: find it.",
        finding: None,
    };

    /// A request could not be answered for a failure of the service's own.
    PRINT_REQUEST_FAILED = {
        id: "print-request-failed",
        message_id: 0x336b_f6ce_47cc_4ee4_8a31_a7d0_8246_db85,
        kind: Operational,
        category: Reliability,
        title: "A print request could not be answered",
        explanation: "A request to the print service failed for a fault of the \
                      service's or the machine's, not the caller's: a job could \
                      not be given a UUID, its document could not be kept in \
                      the service's state directory, or the answer could not be \
                      written as IPP. The entry says which, with the cause; the \
                      caller was answered server-error-internal-error, or HTTP's \
                      500.",
        remedy: "Read the cause. A document not kept is most often a full disk \
                 under /var/lib/atomos-printd; an answer not written is a fault \
                 of the version: report it.",
        finding: None,
    };

    /// The device directory's printers or the print rights could not be
    /// read.
    PRINT_DIRECTORY_UNREAD = {
        id: "print-directory-unread",
        message_id: 0xc664_dc6d_cbce_40c6_9077_6095_5907_8106,
        kind: Operational,
        category: Reliability,
        title: "The print service's printers or rights could not be read",
        explanation: "The print service reads the printers the device directory \
                      hands the machine, /var/lib/atomos-printd/printers, and \
                      the print rights, /var/lib/atomos-printd/rights, whole at \
                      every request; the file the entry names could not be \
                      read, or a line of it did not read. No printer is served \
                      until it reads again, and every caller is told that the \
                      journal says why.",
        remedy: "Read the cause, and the file it names: a file that does not \
                 read was written by something that disagrees with the service, \
                 a fault of the version: report it.",
        finding: None,
    };

    /// A spooled document could not be removed.
    PRINT_DOCUMENT_NOT_REMOVED = {
        id: "print-document-not-removed",
        message_id: 0x6d44_8df8_fd86_41a3_ba16_27d3_cc54_67d1,
        kind: Operational,
        category: Reliability,
        title: "A print job's document could not be removed",
        explanation: "The print service keeps a job's document in \
                      /var/lib/atomos-printd/jobs until the job is over and \
                      removes it then, and removes every document a run before \
                      it left as it starts. A document could not be removed -- \
                      the entry names the job where it is one of this run's, \
                      and gives the cause: a person's document stays on the \
                      disk, readable by the service alone.",
        remedy: "Remove what is left in /var/lib/atomos-printd/jobs while the \
                 service is stopped, and see why it could not be: a file system \
                 mounted read-only, or something else in its place.",
        finding: None,
    };

    /// A printer showed another key than the one confirmed for it.
    PRINTER_KEY_CHANGED = {
        id: "printer-key-changed",
        message_id: 0x8bd1_23c3_5744_4b41_927a_a318_a8f0_993d,
        kind: Operational,
        category: Security,
        title: "A printer showed another key than the one confirmed for it",
        explanation: "The print service reaches a printer the configuration names \
                      over IPPS alone, by the fingerprint of the key written for \
                      it, and the printer the entry names showed the key it gives \
                      instead: another device answers at its address, or the \
                      printer was reset or given a new certificate. It is listed \
                      stopped, not accepting jobs, saying so, and nothing is \
                      printed to it until its key is confirmed again.",
        remedy: "Where the printer was reset or given a new certificate, compare \
                 its new key with the one its own panel shows and write its \
                 fingerprint in the configuration's hardcopy_devices. Otherwise \
                 find what answers at its address: something may be waiting for \
                 the documents printed there.",
        finding: None,
    };

    /// A printer's address is one the print service does not reach.
    PRINTER_ADDRESS_REFUSED = {
        id: "printer-address-refused",
        message_id: 0xa0e6_842e_64bf_4583_8085_b27a_2ed0_5b1a,
        kind: Operational,
        category: Reliability,
        title: "A printer is at an address the print service does not reach",
        explanation: "The print service reaches printers at addresses of the local \
                      networks alone -- never this machine's own, the internet's, or \
                      an IPv6 link-local one -- and the printer the entry names is \
                      at none of them, or its name led to none of them. It was not \
                      connected to, and no job is sent to it.",
        remedy: "Write the printer's address in the configuration's \
                 hardcopy_devices, an address of a network of the project, or \
                 see where its name leads in its network's zone.",
        finding: None,
    };

    /// A printer whose key no person has confirmed yet.
    PRINTER_KEY_NOT_CONFIRMED = {
        id: "printer-key-not-confirmed",
        message_id: 0x9b19_b388_150f_4dc3_95fd_d64e_e982_a322,
        kind: Operational,
        category: Security,
        title: "A printer's key is not confirmed",
        explanation: "The configuration names the printer the entry names without \
                      the fingerprint of its key, so the print service cannot \
                      tell it from another device at its address. It is listed as \
                      not confirmed, never connected to, and nothing is sent to it.",
        remedy: "Compare the printer's key with the one its own panel shows, and \
                 write its fingerprint, SHA256: and the digest, as the printer's \
                 fingerprint in the configuration's hardcopy_devices.",
        finding: None,
    };

    /// A printer for which no page can be written.
    PRINTER_UNPRINTABLE = {
        id: "printer-unprintable",
        message_id: 0x0ba7_4008_a5fc_4c7f_a326_3829_9d38_484a,
        kind: Operational,
        category: Reliability,
        title: "No page can be written for a printer",
        explanation: "atomos sends every job's pages as raster, PWG Raster or Apple \
                      Raster, in the types it writes, and the printer the entry \
                      names states neither form, or the raster forms only in types \
                      atomos does not write; the entry names what it states. It is \
                      listed saying so, and a job for it is refused.",
        remedy: "Nothing on the machine: atomos prints to driverless printers, \
                 IPP Everywhere and AirPrint, alone. See whether the printer's own \
                 settings offer IPP Everywhere, or print to another printer.",
        finding: None,
    };

    /// A job was taken by its printer.
    PRINT_JOB_TAKEN = {
        id: "print-job-taken",
        message_id: 0x42d7_1e81_ba0a_404b_be78_8c07_ded9_0c79,
        kind: Information,
        category: Build,
        title: "A print job was taken by its printer",
        explanation: "The print service sent a job to its printer, which took it: \
                      the job prints there, and the service follows it until the \
                      printer says it is over. The entry names the job, and the \
                      number the printer gave it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A job waits for its printer.
    PRINT_JOB_WAITING = {
        id: "print-job-waiting",
        message_id: 0x9423_6d5e_0c13_4783_b1b9_6d58_080d_e4a8,
        kind: Operational,
        category: Build,
        title: "A print job waits for its printer",
        explanation: "The print service could not send a job now: its printer \
                      did not answer, was busy or stopped, or said why not, as \
                      the entry quotes it. The job is sent again after a pause \
                      that grows, for as long as the service waits for a \
                      printer, and aborted then. A job the machine could start \
                      no thread to send waits until one is started for it: with \
                      its printer's next job, the service's next connection, or \
                      within a minute.",
        remedy: "Nothing, where the printer was off or busy. Where jobs for one \
                 printer wait often, see to the printer: on, on the network, \
                 with paper.",
        finding: None,
    };

    /// A job's printer's answer was lost: the printer is asked what it has
    /// of the job before anything more is sent to it.
    PRINT_JOB_UNANSWERED = {
        id: "print-job-unanswered",
        message_id: 0x7836_f31f_250e_4082_ae41_0d49_ac4b_12fe,
        kind: Operational,
        category: Reliability,
        title: "A print job's printer did not answer whether it took it",
        explanation: "The print service sent a job to its printer, and the \
                      printer's answer was lost: the connection broke, or the \
                      answer came late or cut short, after the job may have \
                      reached the printer. Nothing is sent to that printer \
                      again until it says what it has of the job: the job is \
                      followed where the printer has it, sent again only where \
                      the printer says it printed none of it, and held for its \
                      owner where the printer may have printed it.",
        remedy: "Nothing: the service asks the printer by itself. Where it \
                 happens often, see to the printer's network and power.",
        finding: None,
    };

    /// A job is sent again, its printer having said it printed none of the
    /// first sending.
    PRINT_JOB_SENT_AGAIN = {
        id: "print-job-sent-again",
        message_id: 0x96f5_73b8_50ca_4e79_aef0_389f_d332_7708,
        kind: Operational,
        category: Reliability,
        title: "A print job is sent again: its printer printed none of it",
        explanation: "A job's printer's answer was lost, and the printer said \
                      since that it printed none of the job: it ended the job \
                      before it began to print it, or held it waiting for a \
                      document it had not begun, which the service cancelled. \
                      The job is sent again, whole, as a new job; the entry \
                      names the printer's number of the first sending where it \
                      had one.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A job is held: its printer may have printed it, and cannot say.
    PRINT_JOB_HELD = {
        id: "print-job-held",
        message_id: 0xb483_a88f_ecdc_4180_acb0_e934_e6da_ff8b,
        kind: Operational,
        category: Reliability,
        title: "A print job is held: its printer may have printed it",
        explanation: "A job's printer's answer was lost, and the printer could \
                      not say since that it printed none of it: it ended the \
                      job after it began to print it, says not whether it \
                      began, knows no such job -- it may have printed it and \
                      forgotten it, or lost it with its power -- or could not \
                      be asked for as long as the service waits for a printer. \
                      The service does not send it a second time by guess: it \
                      holds the job, and its owner is told, to print it again \
                      (IPP's Release-Job) or to drop it (Cancel-Job). A job its \
                      owner leaves held as long as the service waits for a \
                      stopped printer, a day, is aborted, never sent again.",
        remedy: "Look at the printer's tray: where the job came out whole, drop \
                 it; otherwise print it again.",
        finding: None,
    };

    /// A job is over: its outcome, every job's (Q-366).
    PRINT_JOB_OVER = {
        id: "print-job-over",
        message_id: 0x54d8_7712_1256_4c3d_bc49_3ce9_26fd_c983,
        kind: Operational,
        category: Build,
        title: "A print job is over",
        explanation: "A print job ended: completed, cancelled, aborted, or no \
                      longer followed. Every job's end is said once, with the \
                      fields ATOMOS_PRINT_JOB, the job's number, \
                      ATOMOS_PRINT_JOB_UUID, ATOMOS_PRINT_USER, the account the \
                      kernel named for it, ATOMOS_PRINTER, ATOMOS_PRINT_FORMAT, \
                      ATOMOS_PRINT_IMPRESSIONS, the impressions its printer \
                      counted or unknown, ATOMOS_PRINT_STATE and \
                      ATOMOS_PRINT_REASON, why it ended; its text says the \
                      same, each value quoted where it holds a space.",
        remedy: "Nothing, where it completed or was cancelled. Where it was \
                 aborted, the reason says why: its printer's own words, or that \
                 it waited for its printer too long.",
        finding: None,
    };
}
