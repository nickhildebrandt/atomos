// SPDX-License-Identifier: GPL-3.0-or-later

//! A frame's decodes of its picture judged: one each, the gate of a decode
//! done twice that needs no clock (roadmap M0.504), on the count
//! `atomos_picture_loader::decode::counted` keeps.

/// Why a frame's count of decodes is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NotOnce {
    /// More than one: a decode done twice, which slows the helper and the
    /// same decode beside it alike, so that neither the overhead nor a
    /// shared machine's absolute figure sees it (measurement 0427, section
    /// 4).
    #[error(
        "{what} decoded its picture {decodes} times, not once: a decode done twice slows the \
         helper and the decode beside it alike, which neither the overhead nor a shared machine \
         sees (measurement 0427, section 4)"
    )]
    Repeated {
        /// What made the decodes.
        what: &'static str,
        /// How many.
        decodes: u64,
    },
    /// None: a count that does not reach its decoder.
    #[error("{what} made no decode that was counted: the count does not reach its decoder")]
    Uncounted {
        /// What was to make the decode.
        what: &'static str,
    },
}

/// The counts `counted` names -- each what made its decodes, and how many
/// -- judged: one decode each, said; or why not, of the first that is
/// another number.
pub(crate) fn judged(counted: &[(&'static str, u64)]) -> Result<String, NotOnce> {
    for &(what, decodes) in counted {
        match decodes {
            1 => {}
            0 => return Err(NotOnce::Uncounted { what }),
            decodes => return Err(NotOnce::Repeated { what, decodes }),
        }
    }
    let said: Vec<&str> = counted.iter().map(|&(what, _)| what).collect();
    Ok(format!(
        "one decode of its picture each: {}",
        said.join(", ")
    ))
}
