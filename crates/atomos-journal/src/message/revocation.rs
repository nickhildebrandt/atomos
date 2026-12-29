// SPDX-License-Identifier: Apache-2.0

//! The messages of the revocation check (decision 0415): what every
//! program that verifies a TLS peer says once of the machine's revocation
//! list it judges by, through `atomos_revocation`'s source.

use super::declaration::messages;

messages! {
    /// The program judges chains of the public web by no list at all.
    REVOCATION_LIST_MISSING = {
        id: "revocation-list-missing",
        message_id: 0xb2f9_26a5_6ea3_49d3_ab2e_3fde_baf8_baa8,
        kind: Operational,
        category: Security,
        title: "No revocation list: certificates of the public web are taken unchecked",
        explanation: "The program met a certificate of the public web and found no \
                      revocation list to ask it of -- neither the machine's, which its \
                      fetcher writes, nor the one the image carries (decision 0415 item \
                      4). The certificate is taken, its revocation said not known: a \
                      missing list refuses nothing, so that the machine is never cut off \
                      from the server it would fetch a list from. The project's own \
                      certificates are judged by the register's table as before. Said \
                      once a program, and revocation-list-current says when it has one.",
        remedy: "See that /var/lib/atomos/revocation/list is there: the revocation \
                 list's fetcher writes it after its first fetch from the project's router \
                 or, outside a project, from Mozilla, and its own lines in the journal \
                 (`journalctl -t atomos-feeds`) say when it last fetched. An image that \
                 carries no list of its own is said by its build.",
        finding: None,
    };

    /// The program judges chains of the public web by a late list.
    REVOCATION_LIST_LATE = {
        id: "revocation-list-late",
        message_id: 0xa4cc_74a7_5967_4670_930a_deca_02d6_ac7c,
        kind: Operational,
        category: Security,
        title: "The revocation list is late: revocations since it are not known",
        explanation: "The revocation list the program judges certificates of the public \
                      web by was signed by Mozilla more than 36 hours ago: three of its \
                      publications missed (decision 0415 item 7). It is still used -- what \
                      it lists stays revoked -- and nothing is refused for its age; a \
                      certificate revoked since is not known to be. Said once a program, \
                      with the list's moment, and revocation-list-current says when a newer \
                      one is taken.",
        remedy: "See whether the machine reaches the server it fetches the list from -- \
                 the project's router, or Mozilla outside a project -- and what the \
                 fetcher's own lines in the journal (`journalctl -t atomos-feeds`) say of \
                 its fetch: a new list is taken by every program the moment it is written.",
        finding: None,
    };

    /// The program's list could not be read where it lies after its
    /// opening.
    REVOCATION_LIST_UNREADABLE = {
        id: "revocation-list-unreadable",
        message_id: 0x2bc3_5b70_9fa9_4983_9071_5fca_0eb0_5b79,
        kind: Operational,
        category: Security,
        title: "Revocation list unreadable: certificates of the public web taken unchecked",
        explanation: "The program keeps the revocation list's file open from its reading \
                      on and reads it in pieces, by position, for as long as it runs \
                      (decision 0415 item 5). A read of it failed, or the file changed in \
                      place since it was read -- cut short, or written over -- so that \
                      its parts no longer are the list that was checked. The program \
                      judges as it does with no list: a certificate of the public web is \
                      taken, its revocation said not known, and nothing is refused, so \
                      that the machine is never cut off from the server it fetches a new \
                      list from. What OneCRL lists stays revoked. Said once a program, \
                      and revocation-list-current says when a list reads again.",
        remedy: "See what writes /var/lib/atomos/revocation/list in place: the list's \
                 fetcher never does -- it renames a new list over the old -- so another \
                 program or a failing disk changed it. The next list the fetcher writes \
                 is taken by every program the moment it is renamed into place; its own \
                 lines in the journal (`journalctl -t atomos-feeds`) say when it last \
                 fetched.",
        finding: None,
    };

    /// A part of the revocation check did not read at a renewal.
    REVOCATION_PART_UNREAD = {
        id: "revocation-part-unread",
        message_id: 0xe773_319e_4175_4a01_a437_3f44_d197_511b,
        kind: Operational,
        category: Security,
        title: "A part of the revocation check did not read: the last that read answers",
        explanation: "The program reads the machine's revocation list, the register's \
                      table of standing and the project's root again at each change of \
                      their directories (decision 0415 items 5 and 6). One of them did not \
                      read -- a file that is no list, a table that does not hold, a \
                      directory in a file's place, or what the system answered --: the one \
                      read before it answers on, or, where none read, the program judges \
                      as it does without that part, refusing nothing for its want. Said \
                      once for each refusal, with the file and why.",
        remedy: "See the file the message names and why it did not read: the list and \
                 the table are written by their fetcher and the register alone, each \
                 renamed into place whole, so a part that does not read was written by \
                 another hand or cut short by a failing disk. The next part its writer \
                 renames into place is taken at once.",
        finding: None,
    };

    /// The source's renewal ended: no newer part is taken.
    REVOCATION_SOURCE_ENDED = {
        id: "revocation-source-ended",
        message_id: 0xb027_6a67_2525_45b3_bab1_89d4_c576_3502,
        kind: Operational,
        category: Security,
        title: "The revocation source stopped renewing: newer lists are not taken",
        explanation: "The program's revocation source waits on the directories of the \
                      revocation list and the register's table to take each new one \
                      (decision 0415 item 5). Its wait ended -- the kernel gave no inotify \
                      instance, or the wait failed --, so that the program judges by the \
                      parts it holds until it is started again: a list or a table written \
                      since is not taken, and the lists grow late.",
        remedy: "Restart the program the message names, and see why the wait ended: an \
                 inotify instance refused is the per-user limit \
                 (fs.inotify.max_user_instances) reached by other programs.",
        finding: None,
    };

    /// The program judges by a current list again.
    REVOCATION_LIST_CURRENT = {
        id: "revocation-list-current",
        message_id: 0xbce6_3bde_e013_4f43_a4b0_6ae0_db9c_ef17,
        kind: Information,
        category: Build,
        title: "The revocation list is current again",
        explanation: "The program, which had said its revocation list missing, late or \
                      unreadable, judges certificates of the public web by a list signed \
                      within the last 36 hours again (decision 0415 item 7). It ends what \
                      revocation-list-missing, revocation-list-late and \
                      revocation-list-unreadable said.",
        remedy: "Nothing: this is the end of the earlier warning.",
        finding: None,
    };
}
