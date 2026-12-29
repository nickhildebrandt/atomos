// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-location, the location service (decision 0201):
//! its start and its end, the machine's offset, the lookups it makes, the
//! callers it refuses and the sessions it opens or refuses. Its serving
//! loop's failures to accept are said as every program's are:
//! [`super::journal::CONNECTION_NOT_ACCEPTED`] and
//! [`super::journal::ACCEPTING_AGAIN`]. No entry says where the machine is.

use super::declaration::messages;

messages! {
    /// The service could not start serving its socket.
    LOCATION_SERVICE_NOT_STARTED = {
        id: "location-service-not-started",
        message_id: 0xcd3c_535b_cebf_48b9_bcab_b4f8_933e_e1f1,
        kind: Operational,
        category: Reliability,
        title: "The location service could not start",
        explanation: "atomos-location is started by systemd for its socket, \
                      reads the settings the build wrote, /etc/atomos/location, \
                      the key of a lookup service that needs one from the \
                      credential systemd hands it, and keeps the machine's \
                      offset in its state directory; it takes no argument but \
                      --version. It ended at once, for the reason the entry \
                      says: it was given an argument, systemd handed it no \
                      socket, the settings could not be read, the key was not \
                      handed or is no key, or the offset could not be kept. No \
                      application is told where the machine is until it \
                      starts.",
        remedy: "Where a person started it by hand, nothing: it is started by \
                 its socket. Where the key is missing or refused, hand the \
                 project's key as the entry names it. Settings that do not \
                 read, or an offset that cannot be kept, are a fault of the \
                 image or of its disk: read the cause.",
        finding: None,
    };

    /// The service started, with what its settings told it.
    LOCATION_SERVICE_STARTED = {
        id: "location-service-started",
        message_id: 0x597b_902b_5aae_43fd_9dbc_2e54_170c_2cc8,
        kind: Information,
        category: Build,
        title: "The location service started",
        explanation: "atomos-location read its settings and serves its socket. \
                      The entry says what the settings told it: the lookup \
                      service it asks, and at which address, or that it looks \
                      nothing up; and which units of a person's session may \
                      call it, and what.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The machine's kept offset did not read, and a new one was drawn.
    LOCATION_OFFSET_DRAWN_AFRESH = {
        id: "location-offset-drawn-afresh",
        message_id: 0xc092_bbe7_74cd_47f2_98c5_2bf8_2ccd_db36,
        kind: Operational,
        category: Security,
        title: "The location service drew its offset afresh",
        explanation: "The location service coarsens the position it gives an \
                      application granted an approximate one by an offset of \
                      the machine's own, kept in its state directory and moved \
                      on each hour, so that averaging its answers finds no \
                      more than the grid. The offset kept did not read, for \
                      the reason the entry says, and a new one was drawn: an \
                      application that kept answers from before could average \
                      the two offsets' answers.",
        remedy: "Nothing, where the file was damaged once. Where it happens at \
                 every start, see that /var/lib/atomos-location can be written \
                 and keeps what is written.",
        finding: None,
    };

    /// The service's loop stopped before its idle time was over.
    LOCATION_SERVICE_STOPPED = {
        id: "location-service-stopped",
        message_id: 0xc006_14b0_4071_4f95_9c68_6330_37c5_1a62,
        kind: Operational,
        category: Reliability,
        title: "The location service stopped with a failure",
        explanation: "The location service serves until nobody asked for a \
                      minute. It stopped before, for the reason the entry \
                      says: the pipe its lookups wake it by or its socket \
                      could not be set up, the offset could not be moved on to \
                      the hour and kept, or the wait for its socket failed. \
                      Every session it held ended; systemd starts it again at \
                      the next connection.",
        remedy: "Where the offset could not be kept, see that \
                 /var/lib/atomos-location can be written. Otherwise read the \
                 cause, and report it where it stays.",
        finding: None,
    };

    /// A lookup was asked where no lookup service is set up.
    LOCATION_LOOKUP_WITHOUT_SERVICE = {
        id: "location-lookup-without-service",
        message_id: 0x1e50_837f_a6ec_49f5_a190_07b6_f925_8a37,
        kind: Operational,
        category: Reliability,
        title: "A lookup was asked of no lookup service",
        explanation: "The location service asks a lookup service only where \
                      the project chose one, and refuses every session where \
                      it chose none. A lookup was asked all the same, with no \
                      service to ask: it was taken as finding nothing, and the \
                      sessions waiting for it were given what else is known. \
                      This is a defect of atomos.",
        remedy: "Report the entry as a defect of atomos, with the settings in \
                 /etc/atomos/location.",
        finding: None,
    };

    /// A lookup of where the machine is failed.
    LOCATION_LOOKUP_FAILED = {
        id: "location-lookup-failed",
        message_id: 0x58eb_c8a0_c0d2_4502_b008_3a8c_4e5e_ae03,
        kind: Operational,
        category: Reliability,
        title: "A lookup of where the machine is failed",
        explanation: "The location service asked the lookup service the \
                      project chose where the access points around the \
                      machine, or its public address, are, and was given no \
                      answer, for the reason the entry says by the service's \
                      host -- never by what was asked. It asks the next way \
                      it has, and gives the sessions what else is known.",
        remedy: "Nothing, where the machine was offline. Where it stays, see \
                 that the host the entry names is reachable, and that the \
                 project's key, where the service needs one, is valid.",
        finding: None,
    };

    /// A caller that may not call was refused as it connected.
    LOCATION_CALLER_REFUSED = {
        id: "location-caller-refused",
        message_id: 0x5447_34e8_99ef_4e53_9e8b_ef92_ecb9_aa94,
        kind: Operational,
        category: Security,
        title: "A caller of the location service was refused",
        explanation: "Only a process of a logged-in person, in one of the \
                      units of that person's session the settings name as \
                      callers -- the location portal's and the shell's -- may \
                      call the location service. A connection of another was \
                      closed before a byte of it was read; the entry says why \
                      and how many were refused so far, and is said at the \
                      first refusal, the second, the fourth, the eighth and \
                      on, so that a caller that connects without end fills no \
                      journal.",
        remedy: "Nothing, where the entry names a program that is not to ask \
                 where the machine is. Where it names the portal or the shell \
                 of a person logged in, see that the settings name its unit: \
                 that is a fault of the image.",
        finding: None,
    };

    /// An application asks where the machine is: a session opened.
    LOCATION_SESSION_STARTED = {
        id: "location-session-started",
        message_id: 0x6247_4b01_1c10_4652_b7d0_c070_c2ea_9bbf,
        kind: Operational,
        category: Security,
        title: "An application asks where the machine is",
        explanation: "The location portal opened a session of the location \
                      service for the application the entry names, which its \
                      person granted the machine's position: the service \
                      gives it where the machine is, coarsened or exact as \
                      granted, for as long as the session lasts, and the shell \
                      shows that it is used.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A session was refused: nothing measures where the machine is.
    LOCATION_SESSION_UNMEASURED = {
        id: "location-session-unmeasured",
        message_id: 0x1b2c_44a9_3674_4b1a_ac8d_c76a_fa13_b69f,
        kind: Operational,
        category: Reliability,
        title: "An application was told that nothing measures the position",
        explanation: "An application the entry names asked where the machine \
                      is, and the project chose no lookup service, so that \
                      nothing can measure it: the session was refused, and \
                      the application was told that no source is available. \
                      The entry says how many were refused so far, and is said \
                      at the first refusal, the second, the fourth and on.",
        remedy: "Nothing, where the project means its machines to give no \
                 position. Otherwise choose a lookup service in the \
                 project's location.lookup.",
        finding: None,
    };
}
