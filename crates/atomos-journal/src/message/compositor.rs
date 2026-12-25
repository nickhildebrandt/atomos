// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-compositor, the desktop's display server.

use super::Message;
use super::declaration::messages;

messages! {
    /// An output of the compositor showed fewer than half the frames of its
    /// refresh for a second (roadmap M7.75): said once as such an episode
    /// begins, with its cause.
    FRAME_RATE_FELL = Message {
        id: 0xf983_4de1_e761_4ecc_b1c7_1c8a_2576_7664,
        name: "frame-rate-fell",
        subject: "An output showed fewer than half the frames of its refresh",
        explanation: "For a second, a monitor showed fewer than half as many new \
                      frames as it refreshes, while what it shows was changing: \
                      either what changed waited for the compositor, or a window \
                      that had drawn at least half the refresh a second before \
                      went on drawing, fewer. ATOMOS_OUTPUT names the monitor, \
                      ATOMOS_FRAMES_PRESENTED counts the frames it showed in that \
                      second and ATOMOS_FRAMES_WANTED the refreshes something \
                      waited at, ATOMOS_REFRESH_MILLIHERTZ is its refresh, and \
                      ATOMOS_CAUSE says why: gpu-reset (the GPU failed a frame: \
                      its driver reset the GPU or cancelled the work), \
                      mode-change (a monitor's mode or \
                      refresh was set anew), software-rendering (frames are drawn \
                      by the processor, for want of a graphics unit), gpu-drawing \
                      or processor-drawing (frames begun in time took longer than \
                      their chance allowed, mostly on the GPU or on the \
                      processor), late-start (the compositor began its frames too \
                      late, its loop busy elsewhere or not given the processor), \
                      display (frames drawn in time reached the screen late), or \
                      client (the window named by ATOMOS_APP_ID gave its frames \
                      slower while the compositor kept up). The entry is \
                      said once an episode begins; each output's frames-presented \
                      entry counts the episodes by cause and their time.",
        remedy: "Read the entries of the compositor and of the machine around \
                 it. For gpu-reset, the kernel's lines name the GPU's fault; for \
                 software-rendering, give the machine a graphics unit its image \
                 supports; for gpu-drawing, processor-drawing and late-start, \
                 see whether the machine was hot or busy at the time; for client, the \
                 application named is the one to look at.",
        finding: None,
    };

    /// An output's frames over a period (roadmap M7.75): what the compositor
    /// showed on it, every ten minutes and at the session's end.
    FRAMES_PRESENTED = Message {
        id: 0xae19_5c98_1e61_459a_82d9_563f_aedf_62cb,
        name: "frames-presented",
        subject: "The frames a monitor showed over a period",
        explanation: "The compositor counts the frames of each monitor and says \
                      them every ten minutes, at the session's end and when the \
                      monitor goes. ATOMOS_OUTPUT names the monitor and \
                      ATOMOS_PERIOD_US the length counted; ATOMOS_FRAMES_PRESENTED \
                      counts the new frames shown and ATOMOS_FRAMES_MISSED the \
                      refreshes at which something waited to be shown that a \
                      frame could have carried; ATOMOS_DRAW_P50_US and \
                      ATOMOS_DRAW_P99_US are percentiles of a frame's drawing, \
                      from its start until the GPU finished it, and \
                      ATOMOS_PRESENT_P50_US and ATOMOS_PRESENT_P99_US of the \
                      time from the change a frame shows -- a window's commit, \
                      an animation's step -- until it was light; ATOMOS_RENDERER \
                      says whether the GPU or the processor draws, and \
                      ATOMOS_REFRESH_MILLIHERTZ and ATOMOS_VARIABLE_REFRESH the \
                      monitor's refresh. ATOMOS_DROPS counts the frame-rate-fell \
                      episodes that began, each cause's in its own \
                      ATOMOS_DROPS_ field, and ATOMOS_DROPPED_US the time they \
                      lasted within the period. A monitor that showed nothing \
                      new -- a still picture -- says so with no frame.",
        remedy: "Nothing: it is a record. Where it counts drops, their \
                 frame-rate-fell entries say why.",
        finding: None,
    };
}
