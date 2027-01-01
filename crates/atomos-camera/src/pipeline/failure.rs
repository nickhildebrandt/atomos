// SPDX-License-Identifier: GPL-3.0-or-later

//! Why a capture or the camera's stream failed, in words that name no
//! file of the person's.

atomos_error::error! {
    /// Why a capture or the camera's stream failed: an error of GStreamer's,
    /// whose message names the capture's file, or one the pipeline meets
    /// itself, in words of its own that name none (CONTRIBUTING §12d).
    #[derive(Debug)]
    pub enum Failure {
        /// GStreamer's error, its cause, which the kit's journal says by its
        /// code's name alone (`atomos_desktop_kit::journal::said`).
        #[error("an error of GStreamer's")]
        Foreign(#[source] glib::Error),
        /// A picture's camera was given up while the picture was written.
        #[error("the picture was cut off: its camera was given up before it was written")]
        CutOff,
        /// A video was stopped before its first frame reached its file.
        #[error("the video was stopped before its first frame")]
        Unbegun,
        /// A video's end did not reach its file within
        /// [`FINISHING`](super::FINISHING).
        #[error("the video's end did not reach its file in time")]
        Unfinished,
        /// A video's encoder was handed none of the frames its branch was
        /// offered (`untaken_bound`).
        #[error("the encoder was handed none of the {offered} frames offered it")]
        Untaken {
            /// The frames its branch let through.
            offered: u64,
        },
        /// The camera's stream ended: its node is gone.
        #[error("the camera's stream ended")]
        Ended,
        /// No frame came from the camera for its stall's bound, in whole
        /// seconds, rounded up ([`stall_bound`](super::stall_bound)).
        #[error("the camera's stream stopped: no frame came for {seconds} s")]
        Stalled {
            /// The bound, in seconds.
            seconds: u128,
        },
    }
}
