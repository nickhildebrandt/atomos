// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-newuidmap and atomos-newgidmap, newuidmap(1)'s
//! and newgidmap(1)'s interface on an atomos image (decision 0325 point
//! 7): a tool executes them by name, and they say only why a map was not
//! written, on their standard error, which the tool reads and shows.

use super::Message;
use super::declaration::messages;

messages! {
    /// A map newuidmap or newgidmap was asked for was not written.
    MAP_NOT_WRITTEN = Message {
        id: 0x518f_6362_3ea4_4cc0_8b20_7e96_d78b_404e,
        name: "map-not-written",
        subject: "A user namespace's map was not written",
        explanation: "newuidmap or newgidmap, which a rootless tool executes \
                      -- unshare --map-auto, a container tool --, asked the \
                      map service for the map of a user namespace of the \
                      person's and did not have it written: its arguments \
                      were not newuidmap(1)'s, the process could not be \
                      named, the service could not be reached, or the \
                      service refused the map for the reason the entry says. \
                      It ended with status 1, and the tool that executed it \
                      fails as it does where a map is refused.",
        remedy: "Where the arguments or the process are named, the tool \
                 asked wrongly. Where the service refused, the entry names \
                 why: another person's process or namespace, an id outside \
                 the person's range, a person with no range on this machine. \
                 Where the service could not be reached, the machine carries \
                 no person with subordinate ids, or its socket is stopped.",
        finding: None,
    };
}
