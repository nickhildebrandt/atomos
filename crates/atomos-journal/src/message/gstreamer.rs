// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-gstreamer, the one start of GStreamer the
//! programs that play, record or convert media make first in their `main`
//! -- the Camera, the Clocks, the Clocks' alarms and the Sound Recorder
//! (decision 0111 section 6). It is no program of its own: its entries are
//! said by the program that links it, which their `SYSLOG_IDENTIFIER`
//! names.

use super::declaration::messages;

messages! {
    /// GStreamer did not start: every use of it in the program fails, and
    /// says why.
    GSTREAMER_NOT_STARTED = {
        id: "gstreamer-not-started",
        message_id: 0x6a05_25d5_058d_44ad_9d26_ade4_8787_3f30,
        kind: Operational,
        category: Reliability,
        title: "GStreamer could not start",
        explanation: "The program starts GStreamer first in its main, before \
                      its window or any second thread, and the start failed for \
                      the reason the entry says, with every cause under it: \
                      its registry could not be read or written, or a plugin \
                      it loads failed. The program runs on; whatever it would \
                      play, record or convert fails and says so.",
        remedy: "Read the cause. A registry under the person's cache that does \
                 not read is removed and made again at the next start; a \
                 plugin missing from the image is a defect of atomos: report \
                 it with the entry.",
        finding: None,
    };
}
