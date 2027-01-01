// SPDX-License-Identifier: Apache-2.0

//! The messages every program says that finds an account by asking
//! systemd's user database through `atomos-user-database` (decision 0317):
//! the login daemon, the Network Manager, the polkit agent, the System
//! Monitor, the forecast service, the print service, the test daemon and
//! atomos's own authority.
//! Each says what it does meanwhile in the entry's text; the catalogue says
//! what the database is and how to mend it once.

use super::declaration::messages;

messages! {
    /// The user database did not answer a lookup: it could not be reached,
    /// was too late, answered an error or a reply that does not read.
    USER_DATABASE_NOT_ANSWERING = {
        id: "user-database-not-answering",
        message_id: 0x7489_f818_ec64_41a9_9f9e_eed3_f3d7_f834,
        kind: Operational,
        category: Reliability,
        title: "systemd's user database did not answer",
        explanation: "atomos's programs find who has an account by asking \
                      systemd's user database, at its multiplexer's socket \
                      /run/systemd/userdb/io.systemd.Multiplexer, which \
                      systemd-userdbd answers for every account the machine \
                      has: those of /etc/passwd and /etc/group and those \
                      systemd makes up for a service. A lookup was not \
                      answered within five seconds, the socket could not be \
                      reached, or it answered an error or a record that does \
                      not read; the entry says which. The program falls back \
                      to no file and guesses no account: the entry says what \
                      it does until the database answers again -- the login \
                      screen asks again and lets no password in, the System \
                      Monitor shows numbers, the print service refuses the \
                      caller every printer, the polkit agent refuses the \
                      request, the Network Manager grants no agent its scope, \
                      the forecast service does not start, the authority \
                      names no subject's user in its records. A program that \
                      keeps running says it once until the database has \
                      answered in between.",
        remedy: "See whether systemd-userdbd runs and answers: systemctl \
                 status systemd-userdbd.socket systemd-userdbd.service, and \
                 userdbctl user, which asks the same socket. A socket stopped \
                 or masked is started again with systemctl start \
                 systemd-userdbd.socket; a service of accounts that hangs is \
                 named in systemd-userdbd's own entries. Logging in by a key \
                 over SSH still works meanwhile.",
        finding: None,
    };

    /// Records the user database answered break systemd's rules of a
    /// record, and were left out.
    USER_RECORDS_REFUSED = {
        id: "user-records-refused",
        message_id: 0x1fde_3afd_b679_4dab_a6a7_4405_8ec9_c940,
        kind: Operational,
        category: Reliability,
        title: "Accounts of the user database were left out",
        explanation: "The program asked systemd's user database for several \
                      accounts, and one or more of the records it answered \
                      break the rules systemd holds a record to: a name that \
                      is empty, a number, or holds a colon, a slash, a \
                      control character or a space at either end; one of the \
                      two invalid numbers; a home that is no absolute, \
                      normalised path; a shell that is no file's name or \
                      normalised path; a path or a part of one too long. Each \
                      such record was left out, as if its account were not \
                      there, and every other record was taken, so that one \
                      odd account neither empties the login screen nor leaves \
                      every process unnamed. The entry says how many were \
                      left out and why the first was refused, naming its \
                      field and the rule it breaks, never its value: an \
                      account's name and home are the person's.",
        remedy: "Find the record whose field breaks the rule the entry \
                 names (userdbctl user shows every record) and mend it where \
                 it is kept: a line of /etc/passwd or /etc/group, a unit's \
                 DynamicUser= or User=, a home of systemd-homed's. The \
                 account is taken again at the program's next lookup.",
        finding: None,
    };
}
