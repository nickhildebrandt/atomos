// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-db, the library every service of atomos reaches
//! its PostgreSQL database by (roadmap M5.29). It is no program of its own:
//! its entries are said by the service that links it, which their
//! `SYSLOG_IDENTIFIER` and `_SYSTEMD_UNIT` name.

use super::declaration::messages;

messages! {
    /// The database server, or libpq on its behalf, sent a notice on a
    /// service's connection: a warning, a notice, or a line of information,
    /// never an error -- errors are the answer of the command that met them
    /// -- and never a line of debugging, which is a debug line of the
    /// journal's own (decision 0352).
    DATABASE_NOTICE = {
        id: "database-notice",
        message_id: 0xe5ea_8486_a05d_4b2f_a2c6_8b9a_0978_63f1,
        kind: Operational,
        category: Reliability,
        title: "The database sent a notice",
        explanation: "PostgreSQL sent a notice on one of the service's \
                      connections, or libpq said one about the connection: \
                      something that did not stop the command, such as a \
                      deprecated setting, a name cut to its length, or a \
                      warning a function raised. The entry's text names \
                      the notice by its SQLSTATE, as notice of SQLSTATE \
                      01000, or says notice of no SQLSTATE where it has \
                      none, as libpq's own notices have none; never the \
                      server's message, a peer's words, which the entry \
                      does not hold. ATOMOS_DATABASE_SEVERITY names its \
                      severity as the server does (WARNING, NOTICE, INFO \
                      or LOG) and ATOMOS_DATABASE_SQLSTATE its code, where \
                      it gives them. A notice of DEBUG is said as a debug \
                      line, at the detail of debug alone.",
        remedy: "Nothing, where the code is one the service's statements \
                 raise on purpose. A notice that recurs names by its code \
                 what the service's statements or its migrations should \
                 change: read the code in PostgreSQL's appendix of error \
                 codes.",
        finding: None,
    };
}
