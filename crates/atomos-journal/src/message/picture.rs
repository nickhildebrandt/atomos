// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-picture, the programs' side of the decode helper
//! (decision 0247): the Image Viewer, the Settings and every program that
//! shows a picture a person's file holds.

use super::declaration::messages;

messages! {
    /// The decode helper showed a picture without a part of its file, and
    /// said why.
    PICTURE_PART_DROPPED = {
        id: "picture-part-dropped",
        message_id: 0x1a93_d27f_5cdd_483b_810d_8dfe_2a52_cba5,
        kind: Operational,
        category: Reliability,
        title: "A picture was shown without a part of its file",
        explanation: "The decode helper, which reads a picture a program \
                      must not trust inside its confinement, showed the \
                      picture without a part of its file it would not \
                      read, and said why; the entry names the picture's \
                      format and the reason, once for each picture a \
                      program opens. An ICC profile longer than a profile \
                      may be, or whose tag table asks more of its reading \
                      than a profile may, is dropped, and the picture is \
                      shown in sRGB, as every viewer shows a picture \
                      without a profile: its colours may be off, the rest \
                      of it is as the file holds it.",
        remedy: "Nothing needs doing for the machine. Where the colours \
                 matter, save the picture again from the program that made \
                 it with a profile of the usual size -- sRGB, Display P3, \
                 Adobe RGB or a press profile -- or none.",
        finding: None,
    };
}
