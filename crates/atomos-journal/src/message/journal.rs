// SPDX-License-Identifier: Apache-2.0

//! The messages every program says through this crate or atomos-serving:
//! what the journal itself does with what a program says, and what a
//! serving loop met.

use super::declaration::messages;

messages! {
    /// A program left out entries of one line of its source, for their
    /// number: [`crate::limit`].
    ENTRIES_LEFT_OUT = {
        id: "entries-left-out",
        message_id: 0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10,
        kind: Operational,
        category: Reliability,
        title: "Entries left out for their number",
        explanation: "One line of the program's source said more entries within \
                      the interval than the journal takes from it, and the rest \
                      were left out, counted. The entry names the line, how many \
                      were left out and in how long. A program that says the same \
                      thing that often is usually caught in a loop: something it \
                      needs failing again at once, such as a permission refused \
                      or a peer that is not there.",
        remedy: "Read the entries of the same program just before this one: the \
                 first of the run says what failed. Mend that cause; the entries \
                 stop by themselves.",
        finding: None,
    };

    /// A sender that does not wait dropped the entries journald's full
    /// socket did not take, and counted them: a socket the program was
    /// handed ([`crate::System::on`]), its debug entries (decision 0352), or
    /// a thread that must never wait ([`crate::System::unwaiting`]).
    ENTRIES_DROPPED = {
        id: "entries-dropped",
        message_id: 0x9df2_db74_848d_49f1_b98f_238b_5180_b9e6,
        kind: Operational,
        category: Reliability,
        title: "Entries dropped at journald's full socket",
        explanation: "The program sends entries to journald without waiting, \
                      so that its work is never held up by the journal: every \
                      entry on a socket it was handed -- reading a network's \
                      frames, say --, its debug entries, or every entry of a \
                      thread whose deadline does not allow it to wait, such as \
                      the compositor's frame. For a while journald took none, \
                      its socket full, and the program dropped what it sent \
                      meanwhile, counted: ATOMOS_DROPPED says how many. journald \
                      was busy or restarting, or the program said more than \
                      journald writes in the time. An entry longer than the \
                      socket takes is not dropped but cut, and says so.",
        remedy: "Read journald's own entries (systemd-journald.service) of the \
                 same moment, and the program's entries before this one: what \
                 was dropped is not said again. Where it comes often, report \
                 it with those entries.",
        finding: None,
    };

    /// A program whose detail the image raises says so once, at debug, as
    /// its journal is made (decision 0352): its first entry in the
    /// diagnostic record, which the claim that the detail reaches every
    /// component reads.
    DETAIL_RAISED = {
        id: "detail-raised",
        message_id: 0x835d_4d3e_00c0_4f1d_887a_c290_16e8_7dec,
        kind: Information,
        category: Build,
        title: "The program says its debug entries",
        explanation: "The machine's image raises the detail of the component this \
                      program is part of (its diagnostics block), and the program \
                      says its debug entries into the diagnostic record until the \
                      day ATOMOS_DIAGNOSTICS_EXPIRES names, or for this run alone \
                      where systemd raised it after a failure and no day is \
                      named. Said once, as the program's journal is made.",
        remedy: "Nothing, while somebody looks for a fault on purpose. Once it is \
                 found, roll out the image without the diagnostics block.",
        finding: None,
    };

    /// A serving loop could not accept a connection, at the first, second,
    /// fourth failure in a row and on: `atomos_serving::accepting`.
    CONNECTION_NOT_ACCEPTED = {
        id: "connection-not-accepted",
        message_id: 0x16fd_6dc8_39b9_44b2_9e0d_cf10_9d8f_44ce,
        kind: Operational,
        category: Reliability,
        title: "A connection could not be accepted",
        explanation: "The program serves a socket and could not accept a \
                      connection on it, as many times in a row as the entry \
                      says. Each failure waits twice as long as the one before, \
                      up to a second, and a run is said at its first, second, \
                      fourth and eighth failure and on. At the error level the \
                      process or the machine has run out of something -- open \
                      files (EMFILE, ENFILE), memory or buffers -- and nothing \
                      but time or a person mends it; at the warning level a \
                      client went before its connection was taken.",
        remedy: "At the error level, see what holds the program's descriptors \
                 or the machine's memory, and mend that; the program goes on \
                 by itself, and says when it accepts again. At the warning \
                 level nothing, unless the entries go on.",
        finding: None,
    };

    /// A serving loop accepts again after a run of failures.
    ACCEPTING_AGAIN = {
        id: "accepting-again",
        message_id: 0x32a5_c580_d537_40aa_b558_6ea3_6548_716d,
        kind: Information,
        category: Build,
        title: "Connections are accepted again",
        explanation: "The program accepted a connection after a run of \
                      failures to accept, whose number the entry says: the run \
                      is over.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A serving loop's listening socket was shut for reading, or is no
    /// listening socket any more, and left the loop:
    /// `atomos_serving::accepting`.
    SOCKET_SHUT = {
        id: "socket-shut",
        message_id: 0xe026_3b0d_d803_40d4_b256_1ee8_0609_08fe,
        kind: Operational,
        category: Reliability,
        title: "A listening socket was shut, or listens no more, and accepts no more",
        explanation: "The program serves a socket that was shut for reading \
                      -- by the program's own code or by whoever holds the \
                      socket with it --, or that the kernel says is no \
                      listening socket any more -- the entry says which --, \
                      and accepts no connection on it any more: the socket \
                      left the program's loop. The program goes on with its \
                      other sources.",
        remedy: "Where nothing meant to shut the socket, restart the service \
                 the entry names, and report it with the entries before.",
        finding: None,
    };

    /// A serving loop closed a connection as it came, at the first, second,
    /// fourth in a row and on: `atomos_serving::Serving`.
    CONNECTION_CLOSED_AS_IT_CAME = {
        id: "connection-closed-as-it-came",
        message_id: 0xb101_4865_0c60_473a_bcb8_495b_e172_5b53,
        kind: Operational,
        category: Security,
        title: "A connection was closed as it came",
        explanation: "The program serves a socket and closed a connection as \
                      soon as it accepted it, as many times in a row as the \
                      entry says, and why: its peer could not be named, the \
                      service's rule refused it, or a cap of connections held \
                      at once -- in all or of the peer's user -- was full. A run \
                      is said at its first, second, fourth and eighth \
                      connection and on.",
        remedy: "Where a cap is full, see which user's programs hold the \
                 connections (`ss -xp`); a client that connects and never \
                 closes is the one to mend. Where the rule refused it, the \
                 entry names whom: a process of another user that reaches a \
                 socket of the person's was given a way into it -- find \
                 which, and take it away.",
        finding: None,
    };

    /// A serving loop held a connection again after a run it closed as they
    /// came: `atomos_serving::Serving`.
    HOLDING_AGAIN = {
        id: "holding-again",
        message_id: 0x4067_21fd_a1d6_469e_a075_28e9_63a2_ebc4,
        kind: Information,
        category: Build,
        title: "Connections are held again",
        explanation: "The program held a connection after a run of connections \
                      it closed as they came, whose number the entry says: the \
                      run is over.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A thread of atomos-reactor severed connections for a failure of
    /// theirs, at the first, second, fourth of a cause and on:
    /// `atomos_reactor`.
    CONNECTION_SEVERED = {
        id: "connection-severed",
        message_id: 0x071b_53b9_ffa6_7d95_4ec2_1f20_7a08_3236,
        kind: Operational,
        category: Reliability,
        title: "Connections were severed for a failure",
        explanation: "A thread of the program's server ended connections because \
                      a step of theirs failed: the kernel could not name their \
                      peer, their TLS session could not be begun or its \
                      handshake failed, reading or sending failed, \
                      the thread's event loop could not watch them, their sending \
                      could not be shut, or they hung up while they waited for \
                      memory. The entry names the cause, the error the kernel or \
                      TLS answered, and how many connections the thread severed \
                      for it so far; a cause is said at its first, second, \
                      fourth and eighth connection and on. Peers that go away \
                      mid-request are common on any network and end here too.",
        remedy: "A few are the network's and need nothing. Many of one cause \
                 point at it: handshakes that fail for clients that offer no \
                 protocol or cipher the server allows, reads and sends that fail \
                 for a network that drops connections, connections that wait \
                 for memory for a server whose buffers are too few for its \
                 load. The server's counts by cause say which.",
        finding: None,
    };

    /// A program refused its command line before it did anything, its
    /// refusal in GNU's words: `atomos_journal::Lines` under
    /// `atomos_output::invoked_with_refusals`.
    COMMAND_LINE_REFUSED = {
        id: "command-line-refused",
        message_id: 0x9e8d_ede6_9af5_4163_98ad_af8a_fc1f_7abc,
        kind: Operational,
        category: Reliability,
        title: "A program refused its command line",
        explanation: "A program of atomos reads its words by the tree its \
                      command line is declared as, before it does anything \
                      else. The words it was started with are not of that \
                      tree -- a word it does not know, an operand missing or \
                      one too many, a value that does not read -- and it ended \
                      with its usage status, 2, having done nothing. The entry \
                      says the refusal in GNU's words, and the pointer to \
                      --help after it. A program its unit starts is started \
                      with words of its own tree; a refusal there is a unit \
                      written by hand, or a fault of the version.",
        remedy: "Where a person started the program by hand, read its --help \
                 and start it as it says. Where its unit started it, compare \
                 the unit's start line with the program's --help: a unit of \
                 the image is a fault of the version, which an update or a \
                 rollback replaces; a unit changed by hand is a departure, to \
                 be taken back.",
        finding: None,
    };

    /// A program whose act ends as it says it is done said so, and systemd
    /// had not read it in time: `crate::notify::notify_heard`.
    ACT_DONE_UNHEARD = {
        id: "act-done-unheard",
        message_id: 0x5e6a_aed0_ff51_4680_bcd2_3b1c_bf21_95b6,
        kind: Operational,
        category: Reliability,
        title: "A program's act is done, and systemd did not hear it in time",
        explanation: "A program that tells systemd itself that its act is done, \
                      as the act ends, said so, and systemd had not read it \
                      within the time the entry names, or it could not be \
                      said, as the entry says. The program ends failed rather \
                      than end before its word was read, and its unit fails: \
                      where systemd had not read the word, the start fails \
                      and what requires it does not start; where it had read \
                      it and only closed the barrier late, the unit started, \
                      and fails after.",
        remedy: "Read systemd's own entries of the same moment: a manager \
                 that reads nothing for that long is stuck or starved. Start \
                 the machine again once it is mended.",
        finding: None,
    };
}

/// What a reader of an image's catalogue asks `journalctl --dump-catalog`
/// for to prove that atomos's catalogue reached it, and the line its stanza
/// says its subject in: [`ENTRIES_LEFT_OUT`]'s identifier, and `Subject: `
/// with its title. The one place a reader names the entry, so that the
/// journal's limit stays its one sayer (C-WARNINGS-2).
#[must_use]
pub fn entries_left_out_in_the_catalogue() -> (String, String) {
    (
        super::id(&ENTRIES_LEFT_OUT),
        format!("Subject: {}", ENTRIES_LEFT_OUT.title),
    )
}

#[cfg(test)]
mod tests {
    /// Requirement: a reader proves that atomos's catalogue reached an image
    /// by the identifier of the journal's limit and its stanza's subject
    /// line (C-WARNINGS-2). Technique: equivalence classes (the one entry).
    /// Oracle: the identifier and the title as the catalogue's page writes
    /// them.
    #[test]
    fn the_catalogue_is_proved_by_the_limit_s_identifier_and_subject() {
        assert_eq!(
            super::entries_left_out_in_the_catalogue(),
            (
                "fdace22a75b84508b6bb5001fb225e10".to_owned(),
                "Subject: Entries left out for their number".to_owned()
            )
        );
    }
}
