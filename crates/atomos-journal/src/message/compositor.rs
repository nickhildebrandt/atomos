// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-compositor, the atomos Desktop's compositor --
//! the desktop's, the login screen's and a kiosk's -- and of its drawing
//! step, `atomos-compositor --drawing` (`atomos-drawing.service`): its start
//! and end, what it draws with, the monitors it shows, the screen it takes
//! and gives up, the session it starts and ends, its clients and its
//! privileged interfaces. Its serving loop's failures to accept are said as
//! every program's are: [`super::journal::CONNECTION_NOT_ACCEPTED`] and
//! [`super::journal::ACCEPTING_AGAIN`].

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// The compositor could not start, or stopped for a failure, and ended.
    COMPOSITOR_FAILED = {
        id: "compositor-failed",
        message_id: 0xdb1e_34c2_74fa_458d_9735_5945_934a_1089,
        kind: Operational,
        category: Reliability,
        title: "The compositor could not start or failed, and ended",
        explanation: "The compositor ended with a failure, for the reason the \
                      entry says with every cause: an argument it does not \
                      know, a runtime directory its unit did not name, a DRM \
                      device that could not be read or taken through logind, \
                      no keymap, no Wayland socket, a lock's record that could \
                      not be kept, or a failure of its screen while it served. \
                      Every client of it ends with it; a desktop's unit starts \
                      it again, a greeter's and a kiosk's as their units say.",
        remedy: "Where a person started it by hand, give it the arguments it \
                 names. Otherwise read the cause and the entries just before \
                 this one; a failure that comes again at every start is a \
                 defect of atomos or of the machine's graphics: report it with \
                 the entries of the boot.",
        finding: None,
    };

    /// The filter that keeps the consoles' requests from the compositor is
    /// in place.
    COMPOSITOR_CONSOLE_SWITCHES_FILTERED = {
        id: "compositor-console-switches-filtered",
        message_id: 0x93c3_3a47_72d2_45d7_8e4e_65be_e7e1_eaf4,
        kind: Operational,
        category: Security,
        title: "The compositor leaves switching the consoles to logind",
        explanation: "Before any thread or client, the compositor put itself \
                      under a filter of system calls that ends it on a request \
                      of the virtual console's own kind, VT_ACTIVATE among \
                      them: a console is switched by logind alone, which asks \
                      atomos's authority first (decision 0293).",
        remedy: "Nothing.",
        finding: None,
    };

    /// A failure in one client's request ends that client alone.
    COMPOSITOR_CLIENT_FAILURES_CONTAINED = {
        id: "compositor-client-failures-contained",
        message_id: 0xafd8_c133_9df1_4141_be29_344d_2ddc_47dc,
        kind: Information,
        category: Build,
        title: "A failure in serving one client ends that client alone",
        explanation: "The compositor was built to unwind, as the \
                      release-compositor profile builds it: where it fails in \
                      one client's request, it disconnects that client and \
                      serves every other on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The compositor was built to abort: a failure in one client's
    /// request ends it with every client.
    COMPOSITOR_BUILT_TO_ABORT = {
        id: "compositor-built-to-abort",
        message_id: 0x9672_a0fa_0562_47dc_817b_b070_1246_b8db,
        kind: Operational,
        category: Reliability,
        title: "A failure in serving one client ends the whole compositor",
        explanation: "The compositor was built to abort, not with the \
                      release-compositor profile that builds it to unwind: \
                      where it fails in one client's request, it ends, and \
                      every window of the session with it.",
        remedy: "An image builds the compositor with the release-compositor \
                 profile; this one was built otherwise. Build the image again \
                 as atomos builds it, and report the entry where it was.",
        finding: None,
    };

    /// Descriptors systemd handed back at the start could not be taken.
    COMPOSITOR_DESCRIPTORS_NOT_TAKEN = {
        id: "compositor-descriptors-not-taken",
        message_id: 0xdf8c_d734_b0bb_414a_9539_c68a_da16_b195,
        kind: Operational,
        category: Reliability,
        title: "Descriptors handed to the compositor could not be taken",
        explanation: "systemd handed the compositor descriptors its unit kept \
                      for it (LISTEN_FDS), and they could not be taken, for the \
                      reason the entry says. None of them was the record of \
                      the session's lock, so the compositor starts as at its \
                      session's first start, unlocked.",
        remedy: "Nothing, where the session was not locked. Report the entry \
                 as a defect of atomos: the compositor's unit hands it no \
                 descriptor but the lock's record.",
        finding: None,
    };

    /// systemd could not be told the compositor is ready or stops.
    COMPOSITOR_SYSTEMD_NOT_TOLD = {
        id: "compositor-systemd-not-told",
        message_id: 0xff2e_abaf_19da_42ea_8e10_5dc4_d585_a744,
        kind: Operational,
        category: Reliability,
        title: "systemd could not be told the compositor's state",
        explanation: "The compositor tells systemd when it is ready and when \
                      it stops, over the socket NOTIFY_SOCKET names. The \
                      message the entry names could not be sent, for the \
                      reason it says: systemd may take the compositor for not \
                      started, and stop it at its unit's timeout, or start \
                      the session's units late.",
        remedy: "Report the entry as a defect of atomos, with the entries of \
                 the compositor's unit around it.",
        finding: None,
    };

    /// The compositor serves its clients.
    COMPOSITOR_SERVING = {
        id: "compositor-serving",
        message_id: 0xabe8_9981_e831_4f77_8197_a220_ba32_fc76,
        kind: Information,
        category: Build,
        title: "The compositor serves",
        explanation: "The compositor is ready: it serves Wayland on the \
                      socket the entry names -- a desktop's on the first free \
                      wayland-N in its runtime directory, a kiosk's on \
                      wayland-0 open to its group, a greeter's on the one \
                      connection it made for the greeter -- on the monitors \
                      it names, with their modes. systemd is told it is ready \
                      right after.",
        remedy: "Nothing.",
        finding: None,
    };

    /// How a client's processor time is charged to it.
    COMPOSITOR_CLIENT_CHARGING = {
        id: "compositor-client-charging",
        message_id: 0x12cf_4684_9e77_43e5_8d7d_a958_282c_f901,
        kind: Information,
        category: Build,
        title: "How the compositor charges a client its processor time",
        explanation: "A client is disconnected where its requests take too \
                      much of the compositor's processor time. The time \
                      charged to it is what its requests used, the \
                      hypervisor's stolen time and memory stalls left out \
                      where the machine says them; the entry names what was \
                      read for each, or that it is not measured here.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What the compositor drew, as its run ends.
    COMPOSITOR_FRAME_STATISTICS = {
        id: "compositor-frame-statistics",
        message_id: 0xfd6a_526d_e47e_480e_a9b8_0daf_3404_9d0e,
        kind: Information,
        category: Build,
        title: "The compositor's frames over its run",
        explanation: "As it ends, the compositor says what it drew: how many \
                      frames it drew, found unchanged, showed and showed late, \
                      the time drawing took and the pixels drawn, and where \
                      the pointer was shown on its own plane, the time from \
                      the input to the screen.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An output of the compositor showed fewer than half the frames of its
    /// refresh for a second (roadmap M7.75): said once as such an episode
    /// begins, with its cause.
    FRAME_RATE_FELL = {
        id: "frame-rate-fell",
        message_id: 0xf983_4de1_e761_4ecc_b1c7_1c8a_2576_7664,
        kind: Operational,
        category: Reliability,
        title: "An output showed fewer than half the frames of its refresh",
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
                      by the processor, for want of a graphics unit), \
                      thermal-or-power (the GPU drawn on or a processor was held \
                      back for heat or for a limit of power: a reason the \
                      hardware held as the drop began, or one it counted since \
                      it was last asked), gpu-drawing \
                      or processor-drawing (frames begun in time took longer than \
                      their chance allowed, mostly on the GPU or on the \
                      processor), late-start (the compositor began its frames too \
                      late, its loop busy elsewhere or not given the processor), \
                      display (frames drawn in time reached the screen late), or \
                      client (the window named by ATOMOS_APP_ID gave its frames \
                      slower while the compositor kept up). Whatever the cause, \
                      ATOMOS_THROTTLE_REASONS names what held the hardware back, \
                      each part and the driver's reason, as card0/gt0:pl1 or \
                      core/0-1:thermal. The entry is \
                      said once an episode begins; each output's frames-presented \
                      entry counts the episodes by cause and their time.",
        remedy: "Read the entries of the compositor and of the machine around \
                 it. For gpu-reset, the kernel's lines name the GPU's fault; for \
                 software-rendering, give the machine a graphics unit its image \
                 supports; for thermal-or-power, the reasons named say whether \
                 heat or a limit of power held it back: let the machine breathe, \
                 clean its fans, or give it its power supply; for gpu-drawing, \
                 processor-drawing and late-start, \
                 see whether the machine was busy at the time; for client, the \
                 application named is the one to look at.",
        finding: None,
    };

    /// An output's frames over a period (roadmap M7.75): what the compositor
    /// showed on it, every ten minutes and at the session's end.
    FRAMES_PRESENTED = {
        id: "frames-presented",
        message_id: 0xae19_5c98_1e61_459a_82d9_563f_aedf_62cb,
        kind: Information,
        category: Build,
        title: "The frames a monitor showed over a period",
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

    /// The compositor's frames of an interval, each attributed to what wanted
    /// it (roadmap M22.426): the first message of debug priority, said only
    /// for an interval in which a frame was dispatched or a surface committed.
    FRAMES_ATTRIBUTED = {
        id: "frames-attributed",
        message_id: 0x996d_9470_1898_4783_ae23_9a1c_3580_746d,
        kind: Information,
        category: Build,
        title: "The compositor's frames, and whom they were for",
        explanation: "The compositor counted the frames its monitors drew, and \
                      those it found to change nothing, over an interval, and \
                      attributed each to what wanted it: a client's surface by \
                      its damage or by a frame callback it asked for, or the \
                      compositor's own pointer, animation or scene. \
                      ATOMOS_INTERVAL_US is the interval's length, \
                      ATOMOS_FRAMES_DRAWN and ATOMOS_FRAMES_UNCHANGED the \
                      frames, each ATOMOS_COMPOSITOR_ field the compositor's own \
                      frames of one cause, and each ATOMOS_FRAME_SOURCE one \
                      surface: the surface, whether it was seen, its commits and \
                      its frames by cause and outcome, and last its client by who \
                      named it -- role= and the role the compositor granted a part \
                      of the shell, app= and the id a sandbox gave an app, or \
                      claimed= and the id an app's own window claims, each name \
                      an app or a sandbox gave quoted whole. No \
                      title and nothing a client shows is said. A desktop at rest \
                      says none.",
        remedy: "Nothing while a person works at the machine. Where frames are \
                 drawn with nobody at it, the surface with the most frames is \
                 the one that draws: a client asking for a frame callback at \
                 every refresh without changing anything animates something \
                 nobody sees.",
        finding: None,
    };

    /// The compositor was asked to stop, and stops.
    COMPOSITOR_STOPPING = {
        id: "compositor-stopping",
        message_id: 0xaa2f_8407_f1e3_4deb_89e1_85df_2f51_b501,
        kind: Information,
        category: Build,
        title: "The compositor stops, as it was asked",
        explanation: "The compositor was asked to stop by the signal the \
                      entry names -- as systemd sends it when the session \
                      ends or the machine shuts down -- and stops cleanly: \
                      its content concealed behind the handover frame, the \
                      person's graphical session asked to end, and its \
                      clients waited for.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The drawing step decided what the machine draws with.
    COMPOSITOR_DRAWING_DECIDED = {
        id: "compositor-drawing-decided",
        message_id: 0xe24f_c679_301f_49fb_8888_b690_f2eb_2172,
        kind: Information,
        category: Build,
        title: "What the machine draws with was decided",
        explanation: "atomos-drawing.service decided whether the machine \
                      draws on its GPU -- the entry names the renderer and the \
                      render node it found it by -- or in software, and why, \
                      and wrote the environment the session's drawing units \
                      start with: none for the GPU, Mesa's software rasteriser \
                      and GTK's Cairo renderer otherwise. The compositor \
                      decides nothing: it draws on the card logind hands it.",
        remedy: "Nothing, where the machine has no GPU. Where it has one and \
                 draws in software, see why: a GPU Mesa has no driver for, or \
                 a render node that could not be opened.",
        finding: None,
    };

    /// The drawing step could not write the session's environment.
    COMPOSITOR_DRAWING_NOT_WRITTEN = {
        id: "compositor-drawing-not-written",
        message_id: 0x65f2_768e_7335_4a77_bced_4694_ec75_34ea,
        kind: Operational,
        category: Reliability,
        title: "The drawing units' environment could not be written",
        explanation: "atomos-drawing.service could not write the environment \
                      the session's drawing units start with to the file the \
                      entry names, for the reason it says, and failed: the \
                      session does not start until it is written.",
        remedy: "The file is in the unit's runtime directory, which systemd \
                 makes: report the entry as a defect of atomos.",
        finding: None,
    };

    /// The drawing step let go of the render node it held.
    COMPOSITOR_RENDER_NODE_RELEASED = {
        id: "compositor-render-node-released",
        message_id: 0x9415_3bb6_7057_4ec6_ac03_bff1_70cf_d77d,
        kind: Information,
        category: Build,
        title: "The drawing step let go of the render node",
        explanation: "atomos-drawing.service holds the render node it opened \
                      to decide what the machine draws with until the \
                      compositor has the card open, so that its close is not \
                      the device's last before then -- which would put the \
                      console's picture on the screen. It let go of it once \
                      the card the entry names was open, or held none, as it \
                      opened none.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The drawing step let go of the render node before the compositor
    /// had the card.
    COMPOSITOR_RENDER_NODE_RELEASED_EARLY = {
        id: "compositor-render-node-released-early",
        message_id: 0x83b6_257d_7764_4e70_be02_b991_8527_c735,
        kind: Operational,
        category: Reliability,
        title: "The drawing step let go of the render node too early",
        explanation: "atomos-drawing.service could not watch the opens of \
                      the card, for the reason the entry says, and let go of \
                      the render node at once: the console's picture may show \
                      on the screen until the session draws.",
        remedy: "Nothing for the session, which draws on. Report the entry as \
                 a defect of atomos.",
        finding: None,
    };

    /// The compositor draws otherwise than the drawing step found.
    COMPOSITOR_DRAWING_DIFFERS = {
        id: "compositor-drawing-differs",
        message_id: 0xe6d1_b96f_77a1_454e_ade3_129e_0a3a_c5f4,
        kind: Operational,
        category: Reliability,
        title: "The compositor draws otherwise than the session's units were started for",
        explanation: "atomos-drawing.service found the machine drawing on its \
                      GPU or in software, and started the shell's parts for \
                      that, but the renderer Mesa made for the compositor on \
                      the card it draws on is the other, as the entry says: a \
                      GPU that came or went between them. The parts draw as \
                      they were started until the next session, which starts \
                      both as the drawing step then finds it.",
        remedy: "Log out and in again, or start the machine again.",
        finding: None,
    };

    /// No GPU's card settled before the compositor took the screen.
    COMPOSITOR_CARD_NOT_SETTLED = {
        id: "compositor-card-not-settled",
        message_id: 0xdbc0_8c79_17ae_411d_af74_0d54_6dcd_9b2a,
        kind: Operational,
        category: Reliability,
        title: "No GPU's card settled before the compositor took the screen",
        explanation: "The compositor waited for the card the entry names, as \
                      the drawing step waits for it, for the boot's time at \
                      most, and no GPU's driver took it within that time: \
                      there was no card of the name, or only the firmware's \
                      framebuffer stood there. The compositor takes what \
                      logind hands over at that path, and draws there as Mesa \
                      answers on it, in software where it is the firmware's.",
        remedy: "Where the machine has a GPU, its driver came late or not at \
                 all: the kernel's log of the boot names it. Report the entry \
                 with that log where the GPU's driver is in the image.",
        finding: None,
    };

    /// A monitor connected to a second GPU is not shown.
    COMPOSITOR_MONITOR_ON_ANOTHER_GPU = {
        id: "compositor-monitor-on-another-gpu",
        message_id: 0xad3d_412e_2748_412d_b81b_c246_c763_3cbd,
        kind: Operational,
        category: Reliability,
        title: "A monitor connected to a second GPU is not shown",
        explanation: "The compositor draws and shows the screen on one GPU, \
                      the card logind handed it, and a monitor connected to \
                      another card -- a hybrid laptop's second GPU -- is not \
                      shown: the entry names the monitor's connector and its \
                      card. Drawing for a second GPU's monitors, as Mutter \
                      copies each frame for them, is roadmap M22.9. Said once \
                      as the screen is opened; a monitor plugged into another \
                      GPU later is not said.",
        remedy: "Connect the monitor to a port of the GPU the screen is shown \
                 on.",
        finding: None,
    };

    /// Whether a monitor is connected to a second GPU is not known.
    COMPOSITOR_OTHER_GPUS_NOT_READ = {
        id: "compositor-other-gpus-not-read",
        message_id: 0x8efb_15b6_ea3d_4d9d_a927_fcb1_4043_13b9,
        kind: Operational,
        category: Reliability,
        title: "Whether a monitor is on a second GPU is not known",
        explanation: "The compositor could not read the kernel's list of the \
                      DRM devices and their connectors in sysfs, for the \
                      reason the entry says, so it does not know whether a \
                      monitor is connected to a GPU other than the one it \
                      shows the screen on; such a monitor would not be shown.",
        remedy: "sysfs is the kernel's and always there on a machine: report \
                 the entry as a defect of atomos.",
        finding: None,
    };

    /// The compositor draws on a GPU's own driver.
    COMPOSITOR_DRAWS_ON_THE_GPU = {
        id: "compositor-draws-on-the-gpu",
        message_id: 0x9b46_257f_a9d6_44dc_aea6_4479_9095_ce78,
        kind: Information,
        category: Build,
        title: "The compositor draws on the GPU",
        explanation: "The compositor made its renderer on the card logind \
                      handed it -- or, started without a screen, on its \
                      surfaceless display --, and Mesa answered there with a \
                      GPU's own driver: the entry names the renderer and the \
                      node it draws on, in its text and, on a screen, in its \
                      fields ATOMOS_COMPOSITOR_RENDERER and \
                      ATOMOS_COMPOSITOR_NODE.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The compositor without a screen draws on a GPU, and tells its
    /// clients no render node: they draw in software beside it.
    COMPOSITOR_HEADLESS_NODE_NOT_TOLD = {
        id: "compositor-headless-node-not-told",
        message_id: 0xd97d_09a0_ecd2_4f17_8bcb_6013_b25f_a3b6,
        kind: Operational,
        category: Reliability,
        title: "The compositor without a screen tells its clients no GPU",
        explanation: "The compositor started without a screen draws on its \
                      surfaceless display with a GPU's own driver, but the \
                      display's EGL device named no render node its clients \
                      may be told -- none at all, or a file that is no DRM \
                      render node --, for the reason the entry says. Its \
                      clients are told no device, and draw in software beside \
                      a compositor that draws on the GPU.",
        remedy: "Read the cause the entry names. Where the machine's GPU has \
                 a render node under /dev/dri, report the entry with the \
                 GPU's name as a defect of atomos.",
        finding: None,
    };

    /// The compositor draws in software: every frame costs the processor.
    COMPOSITOR_DRAWS_IN_SOFTWARE = {
        id: "compositor-draws-in-software",
        message_id: 0x1b93_588e_c870_4686_81fc_d531_50ee_436b,
        kind: Operational,
        category: Reliability,
        title: "The compositor draws in software",
        explanation: "The renderer Mesa made for the compositor on the card \
                      logind handed it -- or, started without a screen, on \
                      its surfaceless display -- is one of Mesa's software \
                      rasterisers, as on a machine without a GPU: every frame \
                      costs the processor, and drawing is slower and takes \
                      more power than on a GPU. The entry names the renderer \
                      and the node, in its text and, on a screen, in its \
                      fields ATOMOS_COMPOSITOR_RENDERER and \
                      ATOMOS_COMPOSITOR_NODE; there the drawing step's \
                      compositor-drawing-decided says why.",
        remedy: "Nothing, where the machine has no GPU. Where it has one, \
                 read the drawing step's compositor-drawing-decided of the \
                 same boot: a GPU Mesa has no driver for, or a render node \
                 that could not be opened or drawn on, whose cause it names.",
        finding: None,
    };

    /// Clients may share buffers with the compositor by DMA-BUF.
    COMPOSITOR_DMABUF_SERVED = {
        id: "compositor-dmabuf-served",
        message_id: 0x9894_a5c8_8582_4cac_9f4f_7b4b_bd06_44ed,
        kind: Information,
        category: Build,
        title: "The compositor takes clients' buffers by DMA-BUF",
        explanation: "The compositor serves zwp_linux_dmabuf_v1 with every \
                      format and modifier its renderer imports, so that a \
                      client draws on the GPU into buffers the compositor \
                      shows without a copy. The entry names the protocol's \
                      version, how many formats and modifiers, and the DRM \
                      device clients are told to draw on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Clients cannot share buffers by DMA-BUF and draw into shared
    /// memory.
    COMPOSITOR_DMABUF_NOT_SERVED = {
        id: "compositor-dmabuf-not-served",
        message_id: 0x7291_a90b_5305_4ecf_8e44_b7ee_1189_258a,
        kind: Operational,
        category: Reliability,
        title: "Clients draw in software, into shared memory",
        explanation: "The compositor's renderer imports no DMA-BUF buffer, \
                      for the reason the entry says, so it serves no \
                      zwp_linux_dmabuf_v1: every client draws in software \
                      into shared memory, which costs the processor.",
        remedy: "Nothing, where the compositor draws in software. Otherwise \
                 report the entry with the compositor's drawing entries.",
        finding: None,
    };

    /// A monitor's frames are timed by their buffers' fences.
    COMPOSITOR_FRAMES_TIMED_BY_FENCES = {
        id: "compositor-frames-timed-by-fences",
        message_id: 0xd27b_ae78_d7bb_4025_b6a0_dc41_028a_3dfa,
        kind: Information,
        category: Build,
        title: "A monitor's frames are timed by their buffers' fences",
        explanation: "The compositor reads the fences of each frame's buffer \
                      on the monitor the entry names: the time the GPU takes \
                      to draw a frame is counted, and a frame shown before it \
                      was drawn is found.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A monitor's frames are timed by their commits alone.
    COMPOSITOR_FRAMES_TIMED_BY_COMMITS = {
        id: "compositor-frames-timed-by-commits",
        message_id: 0xcabe_6709_3ac2_43e1_97f2_963d_8e78_987e,
        kind: Operational,
        category: Reliability,
        title: "A monitor's frames are timed by their commits alone",
        explanation: "The fences of the frames' buffers on the monitor the \
                      entry names cannot be read -- a kernel without sync \
                      files -- so the time a GPU takes to draw a frame is not \
                      counted, and the frames are paced by their commits \
                      alone.",
        remedy: "Nothing for the session. A kernel of atomos has sync files: \
                 report the entry where it is one.",
        finding: None,
    };

    /// The keyboard's layout the compositor compiled.
    COMPOSITOR_KEYBOARD_LAYOUT = {
        id: "compositor-keyboard-layout",
        message_id: 0x7c53_a45d_ffde_447f_badf_d828_8886_cbc9,
        kind: Information,
        category: Build,
        title: "The keyboard's layout",
        explanation: "The compositor compiled the keyboard's layout the entry \
                      names -- the machine's, as /etc/default/keyboard says \
                      it, with the desktop's compose key -- and every client \
                      types with it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The machine's keyboard layout could not be used: another is.
    COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED = {
        id: "compositor-keyboard-layout-not-used",
        message_id: 0xc8cd_f11f_6b41_4edd_846f_99b5_397a_c820,
        kind: Operational,
        category: Reliability,
        title: "The machine's keyboard layout is not used",
        explanation: "The compositor types with the machine's layout, as \
                      /etc/default/keyboard names it. That file named none, \
                      could not be read, or named one XKB could not compile, \
                      for the reason the entry says, and the layout the entry \
                      names is used instead: keys may type other characters \
                      than their caps show.",
        remedy: "Set the machine's keyboard layout in its configuration to one \
                 XKB knows, and build and update the image.",
        finding: None,
    };

    /// The compose table of the keyboard's locale could not be read, and
    /// dead keys and the compose key compose nothing.
    COMPOSITOR_COMPOSE_TABLE_UNREAD = {
        id: "compositor-compose-table-unread",
        message_id: 0x594a_09f2_de6e_a811_6b21_b0d7_5c1b_ad63,
        kind: Operational,
        category: Reliability,
        title: "The compose table could not be read: dead keys and the compose key compose nothing",
        explanation: "The compositor reads the compose table of the \
                      keyboard's locale, by which a dead key or the compose \
                      key followed by others writes one character (an e after \
                      an acute accent writes the e that carries it). It could not be read -- \
                      the entry says the locale and why -- and the keyboard \
                      works on without it: every key writes what its layout \
                      says, and no sequence composes.",
        remedy: "Where the locale is the person's own, its compose table is \
                 part of the image's locales: read whether the image holds \
                 it. Where it is not, set the keyboard's locale to one the \
                 image holds.",
        finding: None,
    };

    /// The input devices' keys could not be read: the compose key is Menu.
    COMPOSITOR_COMPOSE_KEY_DEFAULTED = {
        id: "compositor-compose-key-defaulted",
        message_id: 0xbbdd_af89_7c16_4430_bca0_3190_1020_33ea,
        kind: Operational,
        category: Reliability,
        title: "The compose key is Menu, as the keyboards could not be read",
        explanation: "The compositor chooses the compose key by the keys the \
                      machine's keyboards have, read from the kernel's list of \
                      input devices. The list could not be read, for the \
                      reason the entry says, and the compose key is Menu, \
                      which a keyboard without that key cannot reach.",
        remedy: "Report the entry as a defect of atomos.",
        finding: None,
    };

    /// The compositor took an input device for its session: every device
    /// libinput added to the seat, each time it added one -- a device
    /// plugged in, made, or taken again as the session came back to the
    /// front. Its fields name the device as the kernel does: [`INPUT_NAME`]
    /// and [`INPUT_NODE`]. Once it is said, libinput has read the device's
    /// state and hears what it does from then on: the hardware test harness
    /// plays a virtual device only after this entry (decision 0263,
    /// amendment of 2026-12-26).
    INPUT_DEVICE_TAKEN = {
        id: "input-device-taken",
        message_id: 0x1918_cb86_9546_f147_2cfb_23c0_b4d8_73c7,
        kind: Information,
        category: Build,
        title: "An input device taken by the session",
        explanation: "The session's compositor took an input device -- a \
                      keyboard, a mouse, a touchpad -- from the seat, through \
                      logind and libinput, and reads it from now on. \
                      ATOMOS_INPUT_NAME is the device's name and \
                      ATOMOS_INPUT_NODE its event node, as the kernel names \
                      them. A device is taken each time it is added: plugged \
                      in, and again whenever the session comes back to the \
                      front of its seat.",
        remedy: "Nothing: it says what the session reads. Where a device does \
                 nothing in the session, this entry says whether the session \
                 was given it: with one, look at the device's settings; \
                 without, read logind's and the compositor's entries around \
                 the time it was plugged in, an entry of \
                 compositor-input-device-refused among them.",
        finding: None,
    };

    /// An input device of the seat could not be had.
    COMPOSITOR_INPUT_DEVICE_REFUSED = {
        id: "compositor-input-device-refused",
        message_id: 0x9b47_4616_eec8_4f0f_94fc_492f_0fb9_a576,
        kind: Operational,
        category: Reliability,
        title: "An input device could not be opened for the session",
        explanation: "The compositor asked logind to open the input device \
                      the entry names, and it was refused, for the reason it \
                      says: the session does not read that device.",
        remedy: "Nothing, where the session was away from the front then. \
                 Otherwise report the entry with logind's entries.",
        finding: None,
    };

    /// A device of the seat could not be given back to logind.
    COMPOSITOR_INPUT_DEVICE_NOT_GIVEN_BACK = {
        id: "compositor-input-device-not-given-back",
        message_id: 0xee53_f022_90e5_4b13_a73f_2f7f_6d1b_8434,
        kind: Operational,
        category: Reliability,
        title: "An input device could not be given back to logind",
        explanation: "libinput closed an input device -- it went, or the \
                      session let the seat go -- and logind refused to take \
                      it back: the entry names the device by its major and \
                      minor number, and logind's reason with every cause. \
                      The session goes on; logind takes every device of the \
                      session back as it ends.",
        remedy: "Nothing, where the device was unplugged. Otherwise read \
                 logind's entries about the session.",
        finding: None,
    };

    /// The input devices could not be let go as the session left the
    /// front.
    COMPOSITOR_INPUT_NOT_LET_GO = {
        id: "compositor-input-not-let-go",
        message_id: 0x812e_1d6c_db92_45ab_8048_aa9c_e820_8d49,
        kind: Operational,
        category: Reliability,
        title: "The input devices could not be let go",
        explanation: "The session left the front, or ends, and the thread \
                      that reads the input devices did not let them go: it \
                      failed, ended, or did not answer in time, as the entry \
                      says with every cause. logind takes the devices from \
                      the session all the same.",
        remedy: "Read the compositor's entries before this one for why its \
                 reading of the input devices failed.",
        finding: None,
    };

    /// The thread that reads the input devices failed in an answer that
    /// came too late to be waited for.
    COMPOSITOR_INPUT_READER_FAILED_LATE = {
        id: "compositor-input-reader-failed-late",
        message_id: 0xb070_e344_daa8_4d59_b477_94ce_8435_ca1a,
        kind: Operational,
        category: Reliability,
        title: "The input devices' thread failed in an answer that came late",
        explanation: "The compositor waits a bounded time for the thread \
                      that reads the input devices; an answer that came after \
                      the wait gave it up was a failure, which the entry says \
                      with every cause. The input devices may not have \
                      followed the session's last change -- leaving or coming \
                      to the front.",
        remedy: "Where input stops working, switch to another virtual \
                 terminal and back; report the entry with the compositor's \
                 entries before it.",
        finding: None,
    };

    /// Input waited past its queue's bound: events dropped or merged.
    COMPOSITOR_INPUT_DROPPED = {
        id: "compositor-input-dropped",
        message_id: 0x14b8_6b3f_67e5_4364_b3e5_8d22_daa3_e582,
        kind: Operational,
        category: Reliability,
        title: "Input events were dropped while the session took none",
        explanation: "The thread that reads the input devices keeps their \
                      events until the session takes them, up to a bound; \
                      past it, while the session's loop was busy elsewhere, \
                      pointer motions are merged and other events dropped. \
                      The entry says the bound, how many were dropped and how \
                      many motions merged. A key or button dropped as it was \
                      pressed is dropped as it is released too.",
        remedy: "Nothing, where it was once. Where it comes again, the \
                 compositor's loop is held: read its entries around it, and \
                 whether the machine was busy.",
        finding: None,
    };

    /// Input made before a change of the seat was held back.
    COMPOSITOR_INPUT_HELD_BACK = {
        id: "compositor-input-held-back",
        message_id: 0xd434_f663_3027_4e43_88ab_e5ce_f2eb_aef1,
        kind: Operational,
        category: Security,
        title: "Input made before a change of the seat was not handed on",
        explanation: "The session held back input events made before a \
                      change it had not yet followed -- the machine's sleep, \
                      the session leaving the front -- and read after it, \
                      rather than hand them to what is shown now: the entry \
                      counts them and names the change.",
        remedy: "Nothing: keys pressed as the lid closed or the screen was \
                 switched reach no window after it.",
        finding: None,
    };

    /// The keys read and handed on, counted for a test.
    COMPOSITOR_KEYS_COUNTED = {
        id: "compositor-keys-counted",
        message_id: 0x0969_fe92_2483_4142_8c7e_16f4_ffb7_9782,
        kind: Information,
        category: Build,
        title: "The keys read and handed on, counted for a test",
        explanation: "Where its command line asks for it (--count-keys), \
                      which a test image's drop-in alone gives, the \
                      compositor counts every press and release of a key it \
                      read from the seat's keyboards and every one it handed \
                      on to the client with the keyboard's focus since it \
                      started, and says both counts as fields of their own \
                      after each turn of its loop that changed them: how \
                      far the keys a test typed came. It never says which \
                      key, and no shipped unit asks for it.",
        remedy: "Nothing: it is a test's tool, and a compositor started \
                 without the argument says no count.",
        finding: None,
    };

    /// The session starts unlocked.
    COMPOSITOR_STARTS_UNLOCKED = {
        id: "compositor-starts-unlocked",
        message_id: 0x7ba3_c08f_aaf3_4988_8b24_2f13_bed4_6518,
        kind: Operational,
        category: Security,
        title: "The session starts unlocked",
        explanation: "A desktop's compositor starts its session unlocked: at \
                      the session's first start, or where the compositor \
                      before this one in the session left it unlocked, as the \
                      entry says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session starts locked, as the compositor before left it.
    COMPOSITOR_STARTS_LOCKED = {
        id: "compositor-starts-locked",
        message_id: 0x0f6f_c9f7_35c5_4d53_8d57_e3f1_08c7_6795,
        kind: Operational,
        category: Security,
        title: "The session starts locked",
        explanation: "The compositor before this one in the session ended \
                      with the session locked, or not known to be unlocked, \
                      and this one starts it locked, before any client is \
                      served or frame drawn: a crash never unlocks a session.",
        remedy: "Nothing; the person unlocks the session. Read the entries \
                 before this one for why the compositor before ended.",
        finding: None,
    };

    /// The session's lock is not kept across a restart.
    COMPOSITOR_LOCK_NOT_KEPT = {
        id: "compositor-lock-not-kept",
        message_id: 0xe27e_2f97_8f68_47a9_9eec_6050_1313_3a6c,
        kind: Operational,
        category: Security,
        title: "The session's lock is not kept across a restart",
        explanation: "A desktop's compositor keeps whether its session is \
                      locked in its unit's store of descriptors, so that a \
                      compositor started again after a crash starts locked. \
                      Its unit keeps no such store, or tells no service \
                      manager, as the entry says: a compositor started again \
                      in this session starts unlocked.",
        remedy: "Nothing, where the compositor was started by hand. \
                 Otherwise report the entry as a defect of atomos: the \
                 desktop's unit keeps the store.",
        finding: None,
    };

    /// The record of the session's lock could not be written.
    COMPOSITOR_LOCK_RECORD_NOT_WRITTEN = {
        id: "compositor-lock-record-not-written",
        message_id: 0x4cde_e3e9_bdb1_4b8c_9f43_b7b7_9a6d_8b5c,
        kind: Operational,
        category: Security,
        title: "The record of the session's lock could not be written",
        explanation: "The compositor writes whether its session is locked \
                      into the record its unit keeps, before a lock engages \
                      and once it is released. The write the entry names \
                      failed, for the reason it says: a compositor started \
                      again after a crash may start the session as it was \
                      before that change.",
        remedy: "Report the entry as a defect of atomos.",
        finding: None,
    };

    /// The session locked itself.
    COMPOSITOR_SCREEN_LOCKED = {
        id: "compositor-screen-locked",
        message_id: 0xc627_d490_acb2_4c58_86e3_b6ff_cb81_5d17,
        kind: Information,
        category: Build,
        title: "The screen locked",
        explanation: "The compositor locked the session itself, for the \
                      reason the entry says: logind asked, the machine is \
                      about to sleep, the person pressed Super+L, the \
                      compositor before this one left it locked, a lock \
                      client locked it -- the session then holds the lock as \
                      its own as well --, the person asked by a key to switch \
                      the virtual terminal, the session left the front of its \
                      seat, or an unlock came as the machine went to sleep or \
                      while the session was away from the front. From the \
                      next frame on nothing of the session is drawn and no \
                      client of it takes input; a sleep waits until a frame \
                      of the lock was shown on every monitor. Away from the \
                      front nothing of the session is drawn at all, and its \
                      first frame back in front is the lock's.",
        remedy: "Nothing; the person unlocks the session.",
        finding: None,
    };

    /// The session unlocked.
    COMPOSITOR_SCREEN_UNLOCKED = {
        id: "compositor-screen-unlocked",
        message_id: 0x5a8b_787c_ffa0_4cf9_ac5f_d809_dbbb_4498,
        kind: Information,
        category: Build,
        title: "The screen unlocked",
        explanation: "The person was authenticated, no lock screen's lock \
                      holds the session any more, and the compositor holds an \
                      inhibitor of sleep again, or logind refused one by its \
                      policy: the session is drawn and takes input again from \
                      the next frame on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session was asked to lock and has no lock.
    COMPOSITOR_SCREEN_NOT_LOCKED = {
        id: "compositor-screen-not-locked",
        message_id: 0xefca_f808_77ca_4230_baf9_b779_60a4_6863,
        kind: Operational,
        category: Security,
        title: "The screen was not locked: the session has no lock screen",
        explanation: "logind asked the session to lock, the machine is about \
                      to sleep or the person pressed Super+L, as the entry \
                      says, and the session has no lock screen: a kiosk's \
                      session is never locked, the login screen has no \
                      session to lock, and a desktop's screen cannot be \
                      locked in this version yet -- its image grants no unit \
                      the lock screen's role. The session is not locked, and \
                      says so once, the first time it is asked.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person was authenticated while a lock client's lock holds.
    COMPOSITOR_UNLOCK_WAITS = {
        id: "compositor-unlock-waits",
        message_id: 0x9aba_57b9_597e_4e5c_9593_5a90_aa7f_a314,
        kind: Information,
        category: Build,
        title: "The unlock waits for the lock screen's lock to let go",
        explanation: "The person was authenticated, and a lock client's lock \
                      still holds the session: the session stays locked, and \
                      logind is still told it is, until that lock unlocks. A \
                      lock taken meanwhile, or a sleep, gives the \
                      authentication up.",
        remedy: "Nothing; where the screen stays locked, the lock screen \
                 did not unlock its lock: read its entries around this one.",
        finding: None,
    };

    /// logind's word to unlock was refused.
    COMPOSITOR_UNLOCK_REFUSED = {
        id: "compositor-unlock-refused",
        message_id: 0x484f_e5b5_af9f_4e5f_9125_104f_e294_3ab6,
        kind: Operational,
        category: Security,
        title: "logind's word to unlock the session was refused",
        explanation: "logind asked the session to unlock (`loginctl \
                      unlock-session`, or a program calling \
                      `UnlockSession`), which logind lets every process of \
                      the person's ask without a password. Only the person's \
                      authentication unlocks the session: the compositor \
                      refused, and the session stays as it is.",
        remedy: "Nothing, where the person asked. Otherwise find the program \
                 that asked: the entries of logind around this one name it.",
        finding: None,
    };

    /// logind refused the compositor an inhibitor of sleep.
    COMPOSITOR_SLEEP_NOT_DELAYED = {
        id: "compositor-sleep-not-delayed",
        message_id: 0xc18d_b49a_f435_41b9_9b42_c566_f6cf_ba21,
        kind: Operational,
        category: Security,
        title: "The compositor cannot delay sleep until the screen is locked",
        explanation: "The compositor holds an inhibitor of sleep while its \
                      session is in front and not shown locked, so that the \
                      machine sleeps only once the lock is on the screen. \
                      logind refused it, for the reason the entry says: a \
                      machine that sleeps now may wake showing the session \
                      for a moment, and an unlock goes ahead without it. It \
                      is asked for again at the next change of the lock.",
        remedy: "Read logind's entries around this one; where its policy \
                 refuses the person `delay` inhibitors of sleep, report the \
                 entry as a defect of atomos.",
        finding: None,
    };

    /// logind refused to take whether the session is locked.
    COMPOSITOR_LOCKED_HINT_NOT_TOLD = {
        id: "compositor-locked-hint-not-told",
        message_id: 0x2a84_8e58_1652_413a_a93f_f575_1e96_fce4,
        kind: Operational,
        category: Security,
        title: "logind was not told whether the session is locked",
        explanation: "The compositor tells logind whether its session is \
                      shown locked (`SetLockedHint`), which every program \
                      asking logind reads. logind refused it, for the reason \
                      the entry says: until the next change, what logind \
                      says of the session's lock is not so.",
        remedy: "Read logind's entries around this one.",
        finding: None,
    };

    /// The state directory the compositor was handed is not the person's.
    COMPOSITOR_STATE_NOT_HERS = {
        id: "compositor-state-not-hers",
        message_id: 0x43c6_5aeb_dc19_4ab2_8abd_bed7_26bf_6a30,
        kind: Operational,
        category: Security,
        title: "The windows' state directory is not the person's own",
        explanation: "The compositor keeps each window's last layout in the \
                      person's state directory, which its unit hands it. The \
                      directory is not one the person owns, or no directory, \
                      for the reason the entry says -- it names no path, which \
                      lies in the person's home: it is neither read nor \
                      written, and no window's place is kept.",
        remedy: "Look at the state directory the compositor's unit hands it in the \
                 person's home: \
                 something that is not the person's own lies there, put by \
                 another account or a link. Remove it; the directory is made \
                 again at the next login.",
        finding: None,
    };

    /// The session's bus the compositor was handed is not the person's.
    COMPOSITOR_BUS_NOT_HERS = {
        id: "compositor-bus-not-hers",
        message_id: 0x3970_cda6_b62e_4c45_8742_a8a7_ae16_4669,
        kind: Operational,
        category: Security,
        title: "The session's bus handed to the compositor is not the person's",
        explanation: "The compositor's unit is handed the person's session \
                      bus. The socket bound there is not the person's own \
                      socket, for the reason the entry says: the compositor \
                      serves its privileged interfaces on no bus and, where \
                      it was to, starts no session's target, so none of the \
                      session's apps starts.",
        remedy: "Log out and in again. Where it stays, something put another \
                 socket in the person's runtime directory: report the entry \
                 with the session's entries.",
        finding: None,
    };

    /// The windows' layouts could not be read: the windows open as new.
    COMPOSITOR_LAYOUTS_NOT_READ = {
        id: "compositor-layouts-not-read",
        message_id: 0x6ca8_fcb6_a71d_4064_87d6_a2d5_371d_58c0,
        kind: Operational,
        category: Reliability,
        title: "The windows' last layouts could not be read",
        explanation: "The compositor gives each window back the place and \
                      size it last had, from a record in the person's state \
                      directory. The record the entry names could not be \
                      read, or was no record and was set aside, as it says: \
                      the windows open as new ones.",
        remedy: "Nothing; the record is written anew. A record set aside may \
                 be removed.",
        finding: None,
    };

    /// The windows' layouts could not be written: they are kept for the
    /// session alone.
    COMPOSITOR_LAYOUTS_NOT_WRITTEN = {
        id: "compositor-layouts-not-written",
        message_id: 0xfc95_98cc_8667_4876_9001_0d58_d698_13bc,
        kind: Operational,
        category: Reliability,
        title: "The windows' layouts could not be written",
        explanation: "The compositor writes each window's layout to a record \
                      in the person's state directory. It could not be \
                      written, for the reason the entry says: the layouts are \
                      kept for this session alone, and the windows open as \
                      new ones at the next.",
        remedy: "See that the person's home has room and is writable. The \
                 next write tries again.",
        finding: None,
    };

    /// The compositor's privileged interfaces are served.
    COMPOSITOR_INTERFACES_SERVED = {
        id: "compositor-interfaces-served",
        message_id: 0xbccf_4da0_e197_4074_9548_4017_3780_351b,
        kind: Information,
        category: Build,
        title: "The compositor's privileged interfaces are served",
        explanation: "The compositor owns its name on the session's bus, \
                      which the entry names, and answers there what only the \
                      desktop's own programs may ask: a screenshot, and the \
                      like.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The compositor's privileged interfaces are not served.
    COMPOSITOR_INTERFACES_NOT_SERVED = {
        id: "compositor-interfaces-not-served",
        message_id: 0x3708_b0db_efe8_48b5_b392_63c4_5a11_466c,
        kind: Operational,
        category: Reliability,
        title: "The compositor's privileged interfaces are not served",
        explanation: "The compositor serves no interface on the session's \
                      bus, for the reason the entry says: it is a greeter's, \
                      which answers its greeter alone; no bus was named, as \
                      for a compositor run outside a session; or its name \
                      could not be owned or its connection opened. What asks \
                      them -- a screenshot -- is not answered.",
        remedy: "Nothing, for a greeter's compositor or outside a session. \
                 Within a person's session, report the entry with the \
                 session's bus's entries.",
        finding: None,
    };

    /// The compositor's privileged interfaces stopped.
    COMPOSITOR_INTERFACES_STOPPED = {
        id: "compositor-interfaces-stopped",
        message_id: 0xe782_4b96_5d5d_4c4f_815a_04cd_1010_87c8,
        kind: Operational,
        category: Reliability,
        title: "The compositor's privileged interfaces stopped",
        explanation: "The connection the compositor served its interfaces on \
                      failed, for the reason the entry says, and is closed: \
                      the compositor serves on without them until it is \
                      started again.",
        remedy: "Where the session's bus ended, nothing. Otherwise log out \
                 and in again, and report the entry.",
        finding: None,
    };

    /// A screenshot was taken for a program that asked.
    COMPOSITOR_SCREENSHOT_TAKEN = {
        id: "compositor-screenshot-taken",
        message_id: 0xc9f2_7094_2a26_4e6d_8072_bcab_c0a8_d63f,
        kind: Operational,
        category: Security,
        title: "A screenshot was taken",
        explanation: "A program allowed to ask -- the screenshot portal, on \
                      the person's word -- asked for a picture of the screen, \
                      and was handed one. The entry names its size, the \
                      program's connection and how long it took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A screenshot asked for was not taken.
    COMPOSITOR_SCREENSHOT_NOT_TAKEN = {
        id: "compositor-screenshot-not-taken",
        message_id: 0xb53f_e1b4_7701_431f_a5f9_9d37_108b_2a84,
        kind: Operational,
        category: Security,
        title: "A screenshot was not taken",
        explanation: "A program asked for a picture of the screen and was \
                      handed none, for the reason the entry says: the screen \
                      could not be read, or the picture not handed over.",
        remedy: "Ask again. Where it stays, report the entry.",
        finding: None,
    };

    /// A program's mark of its surface as left out of captures was refused.
    COMPOSITOR_PROTECTION_REFUSED = {
        id: "compositor-protection-refused",
        message_id: 0xb949_4960_158b_4e11_8305_21bb_18e2_db1a,
        kind: Operational,
        category: Security,
        title: "A surface was not left out of captures",
        explanation: "A program asked the compositor to leave one of its \
                      surfaces out of every screenshot and screen cast, and \
                      had no reason to: no password or PIN field of its own \
                      had the keyboard there, and it plays none of the \
                      desktop's security roles. The surface is captured as \
                      before, and the program was told so. Said once of \
                      each connection of the program, whatever it asks \
                      after.",
        remedy: "Nothing, where the program has no secret to show. Where it \
                 showed a password a screenshot or a screen cast then held, \
                 report the entry against the program.",
        finding: None,
    };

    /// A program's mark of its surface as left out of captures was granted.
    COMPOSITOR_PROTECTION_GRANTED = {
        id: "compositor-protection-granted",
        message_id: 0xb245_e949_d0e8_4ebb_a16c_f90e_ef46_cae7,
        kind: Information,
        category: Build,
        title: "A surface is left out of captures",
        explanation: "A program asked the compositor to leave one of its \
                      surfaces out of every screenshot and screen cast, and \
                      had a reason to, which the entry names: a password or \
                      PIN field of its own had the keyboard there, or it \
                      plays one of the desktop's security roles. Captures \
                      show what lies beneath the surface until the program \
                      clears the mark, or the surface leaves the tree of \
                      surfaces it was marked in. Said once of each \
                      connection of the program, whatever it marks after.",
        remedy: "Nothing, where the program shows a secret. Where a \
                 program hides from captures what is no secret, report \
                 the entry against the program.",
        finding: None,
    };

    /// A call to the privileged interfaces was refused.
    COMPOSITOR_CALL_REFUSED = {
        id: "compositor-call-refused",
        message_id: 0x4698_58e3_cdf7_4f41_98c2_1f06_6538_f532,
        kind: Operational,
        category: Security,
        title: "A call to the compositor's privileged interfaces was refused",
        explanation: "A program called the compositor's privileged \
                      interfaces and was refused, for the reason the entry \
                      says: it is not one of the desktop's own programs, too \
                      many of its calls were waiting, or who it is could not \
                      be judged in time.",
        remedy: "Nothing, where the program has no business asking. Where \
                 one of the desktop's own programs is refused, report the \
                 entry.",
        finding: None,
    };

    /// A screen cast was started for a program that asked.
    COMPOSITOR_CAST_STARTED = {
        id: "compositor-cast-started",
        message_id: 0x19c5_1730_3b6f_447c_bd87_fa98_a02f_62a4,
        kind: Information,
        category: Build,
        title: "A screen cast was started",
        explanation: "A program allowed to ask -- the screen cast portal, on \
                      the person's word -- asked for a stream of a window, a \
                      monitor or an area of the screen, and was handed a \
                      node of the person's PipeWire that streams it. The \
                      entry names the node, the program's connection and how \
                      long it took.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A screen cast asked for was not started.
    COMPOSITOR_CAST_NOT_STARTED = {
        id: "compositor-cast-not-started",
        message_id: 0x965c_5b5d_c239_4878_8f20_19d8_bf88_60d9,
        kind: Operational,
        category: Reliability,
        title: "A screen cast was not started",
        explanation: "A program asked for a screen cast and was handed none, \
                      for the reason the entry says: what it named is not \
                      on the screen, the person's PipeWire could not be \
                      reached, or the stream did not reach its graph in time.",
        remedy: "Ask again. Where it stays, report the entry with the \
                 entries of the person's PipeWire.",
        finding: None,
    };

    /// A screen cast ended.
    COMPOSITOR_CAST_ENDED = {
        id: "compositor-cast-ended",
        message_id: 0xcb54_1737_8640_4f4a_9a2b_d8e1_23c4_7a51,
        kind: Information,
        category: Build,
        title: "A screen cast ended",
        explanation: "A screen cast the compositor streamed ended, for the \
                      reason the entry says: its program stopped it or left \
                      the session's bus, what it showed went from the screen, \
                      its stream ended in PipeWire, or the privileged \
                      interfaces stopped.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A screen cast's picture was lost.
    COMPOSITOR_CAST_PICTURE_LOST = {
        id: "compositor-cast-picture-lost",
        message_id: 0xfe1e_1311_0b5a_4181_8da2_81df_fb8f_1721,
        kind: Operational,
        category: Reliability,
        title: "A screen cast's picture could not be made",
        explanation: "The compositor could not draw a picture of what a \
                      screen cast shows, or could not read it back from the \
                      graphics card, for the reason the entry says: the cast \
                      goes on with the next picture, and its stream shows the \
                      last one made until then.",
        remedy: "Where it comes again, report the entry with the entries of \
                 the compositor's drawing.",
        finding: None,
    };

    /// The person's graphical session was started.
    COMPOSITOR_SESSION_STARTED = {
        id: "compositor-session-started",
        message_id: 0x12cc_fba1_8d73_4d6b_8243_3154_2272_3724,
        kind: Information,
        category: Build,
        title: "The person's graphical session starts",
        explanation: "Once it serves, a desktop's compositor asks the \
                      person's service manager to start the session's target \
                      the entry names, which starts the shell and the \
                      session's apps.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session ended before its target was started.
    COMPOSITOR_SESSION_START_ABANDONED = {
        id: "compositor-session-start-abandoned",
        message_id: 0x3801_f6ed_e59b_4964_975e_1f6d_fecb_7f07,
        kind: Information,
        category: Build,
        title: "The graphical session ended before it was started",
        explanation: "The compositor was asked to stop before the person's \
                      service manager was asked to start the session's target \
                      the entry names, which is not started.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person's graphical session could not be started.
    COMPOSITOR_SESSION_NOT_STARTED = {
        id: "compositor-session-not-started",
        message_id: 0xf500_e9f6_34ac_4def_8e37_f34a_adfb_043d,
        kind: Operational,
        category: Reliability,
        title: "The person's graphical session could not be started",
        explanation: "The compositor could not have the person's service \
                      manager start the session's target the entry names, \
                      for the reason it says -- the manager never came to the \
                      session's bus, or refused -- and none of the session's \
                      apps runs.",
        remedy: "Log out and in again. Where it stays, read the person's \
                 service manager's entries, and report them with this one.",
        finding: None,
    };

    /// The compositor waits for the person's service manager.
    COMPOSITOR_MANAGER_AWAITED = {
        id: "compositor-manager-awaited",
        message_id: 0x736c_36b0_dd09_41a2_8407_991c_5030_e9a6,
        kind: Information,
        category: Build,
        title: "The compositor waits for the person's service manager",
        explanation: "The person's service manager is not on the session's \
                      bus yet: the session's target the entry names starts \
                      once it is, for up to 90 seconds.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The compositor is not its session's display server.
    COMPOSITOR_NESTED = {
        id: "compositor-nested",
        message_id: 0x4ed4_2a01_a7dd_4bba_ade4_5912_be49_ab33,
        kind: Information,
        category: Build,
        title: "The compositor is nested in a session",
        explanation: "The compositor runs without its own seat -- headless, \
                      or started from a terminal in another session -- and is \
                      not its session's display server: it neither starts nor \
                      ends the person's graphical session.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person's graphical session ends.
    COMPOSITOR_SESSION_ENDING = {
        id: "compositor-session-ending",
        message_id: 0x169e_dcf8_cf00_4dbd_8afa_3ce4_79f1_1694,
        kind: Information,
        category: Build,
        title: "The person's graphical session ends",
        explanation: "As it stops, a desktop's compositor asked the person's \
                      service manager to stop the graphical session's target \
                      the entry names, and waits for its clients to leave.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person's graphical session could not be asked to end.
    COMPOSITOR_SESSION_END_NOT_ASKED = {
        id: "compositor-session-end-not-asked",
        message_id: 0x8c1d_6fb3_ab99_458b_baea_8732_ad2d_f246,
        kind: Operational,
        category: Reliability,
        title: "The person's graphical session could not be asked to end",
        explanation: "As it stops, the compositor could not ask the person's \
                      service manager to end the graphical session, for the \
                      reason the entry says: its clients end with the \
                      compositor, without saving what they were asked to.",
        remedy: "Nothing, where the session's bus ended first. Otherwise \
                 report the entry.",
        finding: None,
    };

    /// The person's service manager did not answer the session's end.
    COMPOSITOR_MANAGER_SILENT = {
        id: "compositor-manager-silent",
        message_id: 0x6623_3c57_6899_485b_a916_da9b_da60_fe63,
        kind: Operational,
        category: Reliability,
        title: "The person's service manager did not answer in time",
        explanation: "As it stops, the compositor asked the person's service \
                      manager to end the graphical session, and no answer came \
                      within the seconds the entry names: the compositor ends, \
                      and its clients with it.",
        remedy: "Read the person's service manager's entries: it was busy or \
                 stuck. Report them where it stays.",
        finding: None,
    };

    /// Every client left once the graphical session ended.
    COMPOSITOR_CLIENTS_LEFT = {
        id: "compositor-clients-left",
        message_id: 0x618c_836d_0fea_478a_8518_018b_6ad0_afdc,
        kind: Information,
        category: Build,
        title: "Every client left as the compositor stopped",
        explanation: "As it stops, the compositor asks the session manager \
                      to end the graphical session and waits for its \
                      clients to leave. The manager answered, and every one \
                      of them left: the entry names how many there were and \
                      within how many milliseconds of the question they had \
                      gone.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Clients still connected as the compositor ends.
    COMPOSITOR_CLIENTS_LEFT_CONNECTED = {
        id: "compositor-clients-left-connected",
        message_id: 0xea1f_af4f_18cd_48a5_91ce_11e9_8073_b731,
        kind: Operational,
        category: Reliability,
        title: "Clients were still connected as the compositor ended",
        explanation: "As it stops, the compositor waits for its clients to \
                      leave once the graphical session ends. The entry names \
                      how many of them were still connected when the wait was \
                      over: they end with the compositor, without saving what \
                      they were asked to.",
        remedy: "Nothing, where an app was asked something and waited. An app \
                 that never leaves is a defect of that app.",
        finding: None,
    };

    /// What the handover frame shows of the firmware's logo.
    COMPOSITOR_FIRMWARE_LOGO = {
        id: "compositor-firmware-logo",
        message_id: 0xbf7a_9101_f88e_42de_aaa9_1158_e17e_dd54,
        kind: Information,
        category: Build,
        title: "The handover frame's logo",
        explanation: "The compositor takes the screen through the handover \
                      frame, which shows the firmware's logo where the \
                      firmware drew it, as its BGRT describes it. The entry \
                      names the logo's size and place, or that the firmware \
                      describes none and the frame is black.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A picture of the compositor's own is not drawn.
    COMPOSITOR_IMAGE_NOT_DRAWN = {
        id: "compositor-image-not-drawn",
        message_id: 0x9855_de15_4a2a_45df_884d_6f63_3bab_c87f,
        kind: Operational,
        category: Reliability,
        title: "A picture of the compositor's own is not drawn",
        explanation: "A picture the compositor draws itself -- the \
                      firmware's logo, the pointer, the overview's close \
                      button, as the entry names it -- could not be read or \
                      uploaded to the GPU, for the reason it says, and is not \
                      drawn: the handover frame is black, or the pointer or \
                      the button is missing.",
        remedy: "Where the pointer's theme is missing, the image is damaged: \
                 update it. Otherwise report the entry with the compositor's \
                 drawing entries.",
        finding: None,
    };

    /// The content is revealed from the first frame: nothing to wait for.
    COMPOSITOR_REVEALED_WITHOUT_WAITING = {
        id: "compositor-revealed-without-waiting",
        message_id: 0x6d1f_9bc8_5c49_421a_8bad_45eb_3bdc_df79,
        kind: Information,
        category: Build,
        title: "The screen is revealed from its first frame",
        explanation: "The compositor starts no client of its own -- a \
                      kiosk's, whose program is no shell -- so nothing is \
                      coming that is worth a wait: the handover frame reveals \
                      the content from the first frame on.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A client drew: the content is revealed.
    COMPOSITOR_REVEALED_BY_A_CLIENT = {
        id: "compositor-revealed-by-a-client",
        message_id: 0xdab7_dbab_9b32_47f7_8636_5593_6bf6_a4eb,
        kind: Information,
        category: Build,
        title: "A client drew, and the screen is revealed",
        explanation: "The handover frame covered the content until a client \
                      drew -- the shell or the greeter -- and a frame now \
                      shows a client's surface: the content is revealed.",
        remedy: "Nothing.",
        finding: None,
    };

    /// No client drew in time: the content is revealed as it is.
    COMPOSITOR_REVEALED_AT_THE_DEADLINE = {
        id: "compositor-revealed-at-the-deadline",
        message_id: 0x46ad_13c4_d0d6_4026_a54f_c0c4_b9d3_0dc1,
        kind: Operational,
        category: Reliability,
        title: "No client drew in time, and the screen is revealed as it is",
        explanation: "The handover frame waits for the shell or the greeter \
                      to draw, at most the milliseconds the entry names from \
                      the first frame. None drew by then, and the content is \
                      revealed as it is: the background, without the top bar.",
        remedy: "Read the entries of the shell's parts or the greeter: one of \
                 them failed or started slowly.",
        finding: None,
    };

    /// How a passage of the handover frame is drawn.
    COMPOSITOR_PASSAGE_JUDGED = {
        id: "compositor-passage-judged",
        message_id: 0xbde8_a3b6_fe13_439c_bf32_374e_dc58_da92,
        kind: Information,
        category: Build,
        title: "How the handover frame's passage is drawn",
        explanation: "The handover frame reveals and conceals the content \
                      through a passage, which fades where the screen draws \
                      fast enough for it, and is drawn at once where it does \
                      not. The entry says which, and what the screen's pace \
                      was judged by.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The content was revealed through the passage.
    COMPOSITOR_CONTENT_REVEALED = {
        id: "compositor-content-revealed",
        message_id: 0x5308_2d63_0f37_4396_b5a1_1578_df67_c976,
        kind: Information,
        category: Build,
        title: "The content was revealed",
        explanation: "The handover frame's passage revealed the content: the \
                      entry names over how many milliseconds and in how many \
                      frames, two of which are a cut and three or more a \
                      fade.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The content was concealed through the passage.
    COMPOSITOR_CONTENT_CONCEALED = {
        id: "compositor-content-concealed",
        message_id: 0x4e7f_2058_56f0_47a2_b530_6678_baa0_1661,
        kind: Information,
        category: Build,
        title: "The content was concealed",
        explanation: "The handover frame's passage concealed the content as \
                      the compositor gives the screen up: the entry names over \
                      how many milliseconds and in how many frames, two of \
                      which are a cut and three or more a fade.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The content was not concealed in time: the screen is given up.
    COMPOSITOR_CONCEALED_LATE = {
        id: "compositor-concealed-late",
        message_id: 0x3a6e_842a_38ed_47c4_9abf_eb24_8cfe_2cce,
        kind: Operational,
        category: Security,
        title: "The screen was given up before its content was concealed",
        explanation: "As it stops, the compositor conceals its content behind \
                      the handover frame before it gives the screen up. The \
                      screen did not show it concealed within the \
                      milliseconds the entry names, and is given up as it is: \
                      the next holder of the screen may show a window of this \
                      session for a moment.",
        remedy: "Nothing, where the machine was busy. Where it comes again, \
                 report it with the compositor's frame entries.",
        finding: None,
    };

    /// The handover frame is left on the screen.
    COMPOSITOR_HANDOVER_FRAME_LEFT = {
        id: "compositor-handover-frame-left",
        message_id: 0xb3b6_6476_820e_49ac_9d4f_dd59_f12d_b629,
        kind: Operational,
        category: Reliability,
        title: "The handover frame is left on the screen",
        explanation: "As it ends, the compositor leaves the handover frame on \
                      the screen for its next holder -- the greeter's \
                      compositor, or the console -- so that nothing of this \
                      session shows in between.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The handover frame was not left on the screen: not asked, or
    /// refused.
    COMPOSITOR_HANDOVER_FRAME_NOT_LEFT = {
        id: "compositor-handover-frame-not-left",
        message_id: 0x6379_9331_d7f2_400b_9ec6_56fe_ca2d_f935,
        kind: Operational,
        category: Reliability,
        title: "The handover frame was not left on the screen",
        explanation: "As it ends, the compositor did not leave the handover \
                      frame on the screen, for the reason the entry says. At \
                      info, it did not ask: its session was not in front, \
                      the screen still showed content, or a head took no \
                      frame then -- an ordinary end. As a warning, the device \
                      refused what was asked of it: the kernel may show the \
                      console's picture before the next holder draws.",
        remedy: "Nothing at info. For a warning, report the entry with the \
                 machine's GPU and kernel.",
        finding: None,
    };

    /// The top bar was not shown in time: the windows are placed without
    /// its room.
    COMPOSITOR_BAR_LATE = {
        id: "compositor-bar-late",
        message_id: 0x33da_5875_68fc_4792_a5aa_08c2_4114_582e,
        kind: Operational,
        category: Reliability,
        title: "No top bar was shown in time",
        explanation: "A session that took its screen from the firmware holds \
                      an application's window until the top bar is shown, so \
                      that no window moves under a click as the bar comes. \
                      No bar was shown within the milliseconds the entry \
                      names, and the windows are placed without its room.",
        remedy: "Read the top bar's entries: it failed or started slowly.",
        finding: None,
    };

    /// The overview opened: whether its component's picture was ready, or
    /// how long the opening awaited it.
    COMPOSITOR_OVERVIEW_OPENED = {
        id: "compositor-overview-opened",
        message_id: 0x959e_0592_1ca4_4650_854e_d86c_d897_fa73,
        kind: Information,
        category: Build,
        title: "The overview opened",
        explanation: "The overview's search, dock and workspaces are drawn \
                      by a part of the shell that is held ready, drawn \
                      unseen, so that the overview opens with them in its \
                      first frame. Said at debug priority while the \
                      compositor's debug detail is on: whether the part's \
                      picture was ready as the overview was asked for, or \
                      how many microseconds the opening awaited its first \
                      picture.",
        remedy: "Nothing. An opening that awaited the part right after the \
                 session started, or after the part was started again, is \
                 expected; one that awaited it at any other time is a \
                 defect of the shell: report it.",
        finding: None,
    };

    /// The overview's component drew its first picture unseen.
    COMPOSITOR_OVERVIEW_READY = {
        id: "compositor-overview-ready",
        message_id: 0x11db_b7f5_1312_4867_9f1b_6979_3b1c_8e8b,
        kind: Information,
        category: Build,
        title: "The overview is held ready",
        explanation: "The part of the shell that draws the overview's \
                      search, dock and workspaces showed its first picture \
                      while the overview was left: it is drawn unseen and \
                      held ready, so that the overview opens with it in its \
                      first frame. Said at debug priority while the \
                      compositor's debug detail is on; the time from the \
                      part's connection to this entry is what its start \
                      cost.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The overview opened without its component's picture.
    COMPOSITOR_OVERVIEW_LATE = {
        id: "compositor-overview-late",
        message_id: 0x259f_2c3d_1065_4921_bdcd_fe12_53a6_a798,
        kind: Operational,
        category: Reliability,
        title: "The overview opened without its search and dock",
        explanation: "An opening of the overview awaits the part of the \
                      shell that draws its search, dock and workspaces until \
                      it shows its first picture, so that they come in one \
                      frame. The part showed none within the milliseconds \
                      the entry names, and the overview opened without it.",
        remedy: "Read the shell's overview's entries: it failed, hangs, or \
                 started slowly.",
        finding: None,
    };

    /// What was given as the overview opened was handed on to its
    /// component, or dropped.
    COMPOSITOR_OVERVIEW_HELD = {
        id: "compositor-overview-held",
        message_id: 0xc02f_dae0_6d8a_4b86_b433_948e_1c16_74ce,
        kind: Operational,
        category: Reliability,
        title: "What was typed and pressed as the overview opened",
        explanation: "From the opening of the overview by Super until a frame has read the \
                      picture of the part of the shell that draws the \
                      overview's search, dock and workspaces, the keys typed \
                      and the buttons pressed are held for it in their \
                      order, and handed on to it once that frame shows it: \
                      a key to its search, a press to what is under the \
                      pointer there. Said at debug priority, while the compositor's \
                      debug detail is on, as they are handed on: where they \
                      went, and whether presses were made where the part has \
                      no surface, which reach no one. Said as a notice or a \
                      warning where they were dropped, never handed on to \
                      another, and why -- the keyboard went to another first \
                      (a question, the lock screen, a menu, the windows as \
                      the overview was left, nobody while the session was \
                      away), no frame read the part's picture within the \
                      bound, its window went, or more was given than is \
                      held. No entry names a key or says how many were \
                      held, which could tell a password's length.",
        remedy: "Nothing, where the keyboard went to another first: what \
                 was typed for the overview is never given to anyone else. \
                 Otherwise read the shell's overview's entries, and those of \
                 the compositor's frames: the part failed, or started or \
                 drew slowly.",
        finding: None,
    };

    /// A monitor is shown.
    COMPOSITOR_MONITOR_SHOWN = {
        id: "compositor-monitor-shown",
        message_id: 0x58f3_c162_2ae1_4ae3_ae7c_2d8d_7f57_601d,
        kind: Information,
        category: Build,
        title: "A monitor is shown",
        explanation: "The compositor shows a monitor connected to the GPU: \
                      the entry names its connector, whether it is built in, \
                      its make and model, its mode and its scale.",
        remedy: "Nothing, where the picture is right. Where a monitor shows \
                 the wrong resolution or size, this entry says the mode and \
                 scale the compositor chose from its EDID: report it with \
                 the monitor's make and model.",
        finding: None,
    };

    /// A monitor connected is not shown.
    COMPOSITOR_MONITOR_NOT_SHOWN = {
        id: "compositor-monitor-not-shown",
        message_id: 0xf059_5998_e790_4eac_bc81_e06b_4f5a_30cb,
        kind: Operational,
        category: Reliability,
        title: "A monitor connected is not shown",
        explanation: "A monitor is connected and the compositor does not \
                      show it, for the reason the entry says: it lists no \
                      mode, no CRTC or plane of the GPU is free to drive it, \
                      or the GPU refused its mode.",
        remedy: "Connect the monitor to another port, or fewer monitors to \
                 the GPU. A monitor that lists no mode has a fault of its own \
                 or of its cable.",
        finding: None,
    };

    /// A monitor showed its first frame since its mode was set.
    COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET = {
        id: "compositor-first-frame-after-mode-set",
        message_id: 0xf616_a618_11ff_4021_8350_db59_cdb5_411c,
        kind: Information,
        category: Build,
        title: "A monitor showed its first frame since its mode was set",
        explanation: "A monitor whose mode the compositor set showed the \
                      first frame drawn for it: the entry names the monitor, \
                      how many milliseconds after the mode set's commit \
                      returned its page flip came, and how long that commit \
                      took. The first is how long the mode set showed a \
                      picture of its own, black on most devices, which the \
                      desktop's tests hold to their bound.",
        remedy: "Nothing: it is a record. A long time on a machine is worth \
                 reporting with the monitor and its GPU.",
        finding: None,
    };

    /// A monitor shows a client's buffer as it is, or composites again.
    COMPOSITOR_DIRECT_SCANOUT = {
        id: "compositor-direct-scanout",
        message_id: 0xa61d_9184_1864_4656_a4b6_213e_5085_2dc1,
        kind: Information,
        category: Build,
        title: "A monitor shows a client's buffer as it is, or composites again",
        explanation: "A client's buffer covered a monitor whole -- a video or \
                      a game full screen -- and the monitor shows it as it \
                      is, scanned out with no copy and the GPU idle; or it \
                      composites its frames again, because no client's buffer \
                      covers it any more, or one that does is refused for the \
                      reason the entry names: something drawn over it, the \
                      pointer drawn in the frame, a buffer the compositor \
                      copied, one turned, scaled or translucent, a format or \
                      modifier the monitor's plane does not scan out, or the \
                      GPU's refusal of the buffer. Each change is said once; \
                      the frame statistics count every frame.",
        remedy: "Nothing: it is a record. A video full screen that is \
                 refused every time for its format or the GPU's refusal is \
                 worth reporting with the monitor and its GPU.",
        finding: None,
    };

    /// No monitor can be shown.
    COMPOSITOR_NO_MONITOR_SHOWN = {
        id: "compositor-no-monitor-shown",
        message_id: 0x94f0_460b_e11c_47a3_a0b8_13ee_d682_43cc,
        kind: Operational,
        category: Reliability,
        title: "No monitor can be shown",
        explanation: "The compositor read the GPU's monitors again and found \
                      none it can show: the monitors shown last are kept.",
        remedy: "Connect a monitor, or see the entries before this one for \
                 why the connected ones are not shown.",
        finding: None,
    };

    /// A monitor's EDID could not be read.
    COMPOSITOR_EDID_NOT_READ = {
        id: "compositor-edid-not-read",
        message_id: 0x26de_7854_5249_416b_98ca_0790_bcc7_a802,
        kind: Operational,
        category: Reliability,
        title: "A monitor's EDID could not be read",
        explanation: "A monitor's EDID -- its make, model, size and modes -- \
                      could not be read, for the reason the entry says: the \
                      monitor is shown with what the kernel says of it, and \
                      may be given a scale that does not fit it.",
        remedy: "Nothing, where the monitor shows well. A monitor whose EDID \
                 never reads has a fault of its own or of its cable.",
        finding: None,
    };

    /// The monitors shown after a hot plug.
    COMPOSITOR_MONITORS_LAID_OUT = {
        id: "compositor-monitors-laid-out",
        message_id: 0xb5f5_eac8_db0f_4dcd_91f2_6461_fb62_bab8,
        kind: Information,
        category: Build,
        title: "The monitors shown changed",
        explanation: "A monitor was plugged in or out, and the compositor \
                      lays its windows out on the monitors the entry names.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A monitor is drawn on and told of to no client.
    COMPOSITOR_OUTPUT_NOT_TOLD = {
        id: "compositor-output-not-told",
        message_id: 0xb219_c2d7_6020_4061_93f8_cef7_c494_74a4,
        kind: Operational,
        category: Reliability,
        title: "A monitor is not told to the clients",
        explanation: "The compositor draws on the monitor the entry names, \
                      and could not describe it to the clients as a Wayland \
                      output, for the reason it says: no client can place a \
                      window there by its own choice.",
        remedy: "Report the entry with the monitor's make and model.",
        finding: None,
    };

    /// How the pointer is shown.
    COMPOSITOR_POINTER_PLANES = {
        id: "compositor-pointer-planes",
        message_id: 0x66c4_582c_d4e1_4234_88e3_043a_56dd_db41,
        kind: Information,
        category: Build,
        title: "How the pointer is shown",
        explanation: "The compositor shows the pointer on each monitor's \
                      cursor plane, where the GPU has one that fits it, so \
                      that it moves without a frame; or draws it into the \
                      frames, as the entry says and why.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The cursor planes were given up: the pointer is drawn into the
    /// frames.
    COMPOSITOR_POINTER_PLANES_GIVEN_UP = {
        id: "compositor-pointer-planes-given-up",
        message_id: 0xe21a_bf42_edd6_4a75_9670_e3ae_64c6_be80,
        kind: Operational,
        category: Reliability,
        title: "The pointer is drawn into the frames from now on",
        explanation: "The GPU refused the pointer on its cursor plane, for \
                      the reason the entry says, and the compositor gives the \
                      cursor planes up for the rest of the session: the \
                      pointer is drawn into the frames, and moves with them.",
        remedy: "Report the entry with the machine's GPU and kernel.",
        finding: None,
    };

    /// The screen failed in a way the compositor goes on without.
    COMPOSITOR_SCREEN_FAILURE = {
        id: "compositor-screen-failure",
        message_id: 0xb315_da69_dfa0_4484_bca8_cce1_08aa_b969,
        kind: Operational,
        category: Reliability,
        title: "The screen failed, and the compositor goes on",
        explanation: "The screen failed in what the entry names -- reading \
                      the monitors again, moving the pointer -- for the \
                      reason it says; the compositor serves on as it was.",
        remedy: "Where it comes again, report the entry with the machine's GPU \
                 and kernel.",
        finding: None,
    };

    /// A frame was shown wrongly by the GPU.
    COMPOSITOR_FRAME_FAULT = {
        id: "compositor-frame-fault",
        message_id: 0xf3b1_1744_785a_4fdd_b486_e4f3_1ffe_86f2,
        kind: Operational,
        category: Reliability,
        title: "A frame was shown before the GPU drew it",
        explanation: "A frame of the monitor the entry names was shown before \
                      the GPU finished drawing it, or though the GPU failed to \
                      draw it, as the entry says: the monitor may have shown a \
                      torn or wrong picture. It is said once a monitor until \
                      its frames are right again.",
        remedy: "Report the entry with the machine's GPU and kernel: the \
                 driver did not wait for the buffer's fences, or reset the \
                 GPU.",
        finding: None,
    };

    /// A frame waits for its page flip past its time.
    COMPOSITOR_FLIP_OVERDUE = {
        id: "compositor-flip-overdue",
        message_id: 0x4db6_12b9_a62b_4dad_8f92_0f83_90f5_6605,
        kind: Operational,
        category: Reliability,
        title: "A frame waits for its page flip",
        explanation: "A frame of the monitor the entry names has waited the \
                      milliseconds it names for its page flip: the GPU has not \
                      finished drawing it, or the display has not shown it. \
                      Nothing more is drawn there until it has.",
        remedy: "Where the monitor stays frozen, report the entry with the \
                 kernel's log: the GPU hung.",
        finding: None,
    };

    /// A frame was dropped: the screen is another session's.
    COMPOSITOR_FRAME_DROPPED = {
        id: "compositor-frame-dropped",
        message_id: 0xcad1_2301_5dd5_4933_8337_5c51_cdab_6af8,
        kind: Operational,
        category: Reliability,
        title: "A frame was dropped, as the screen is another session's",
        explanation: "The GPU refused a frame for want of its master, which \
                      logind gave another session before it told this one: \
                      the frame is dropped, and the session draws again once \
                      it is in front.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The check of every frame against it drawn whole was switched.
    COMPOSITOR_DAMAGE_CHECK = {
        id: "compositor-damage-check",
        message_id: 0x14d1_42a2_0afd_4854_8b7f_41dc_f275_16e9,
        kind: Information,
        category: Build,
        title: "The check of every frame was switched on or off",
        explanation: "The check of every frame drawn by its damage against \
                      it drawn whole was switched on or off, as the entry \
                      says: on at the compositor's start where its command \
                      line asks for it (--check-every-frame); no signal \
                      switches it while the compositor runs. While it is on, \
                      each frame is drawn twice.",
        remedy: "Nothing; it is a test's or a developer's tool, and a \
                 compositor started without the argument does not check.",
        finding: None,
    };

    /// A frame drawn by its damage differs from it drawn whole.
    COMPOSITOR_DAMAGE_DIFFERS = {
        id: "compositor-damage-differs",
        message_id: 0xe68f_274b_8805_4c73_9d6f_1410_a699_1b97,
        kind: Operational,
        category: Reliability,
        title: "A frame drawn by its damage was wrong",
        explanation: "The check of every frame found a frame drawn by its \
                      damage that differs from it drawn whole, in the pixels \
                      and the rectangle the entry names: the compositor drew \
                      too little, and the next frame is drawn whole.",
        remedy: "Report the entry as a defect of atomos, with what was on the \
                 screen.",
        finding: None,
    };

    /// The compositor's debug detail -- each frame's record and the
    /// diagnosis of clients' ends and of each frame -- was switched.
    COMPOSITOR_DIAGNOSIS = {
        id: "compositor-diagnosis",
        message_id: 0xc205_2509_f451_4264_8146_8791_7ab4_7dc5,
        kind: Information,
        category: Build,
        title: "The compositor's debug detail was switched on or off",
        explanation: "The compositor's debug detail was switched on or off, \
                      as the entry says: on at its start where its command \
                      line asks for it (--frame-records), off as it gives \
                      its screen up; no signal switches it while it runs. \
                      While it is on, each frame's record, each client whose \
                      connection ended, the surfaces showing a picture \
                      destroyed with it, every frame drawn -- its time, the \
                      pixels damaged and drawn, its elements -- and whom the \
                      frames are for are said at the debug level. None of it \
                      holds a window's title or anything a client drew.",
        remedy: "Nothing; it is a test's or a developer's tool, and a \
                 compositor started without the argument says none of it.",
        finding: None,
    };

    /// A client's connection ended, said while the diagnosis is on.
    COMPOSITOR_CLIENT_CONNECTION_ENDED = {
        id: "compositor-client-connection-ended",
        message_id: 0xdd3a_004a_781f_45a5_bbcd_144e_473f_2a1a,
        kind: Information,
        category: Build,
        title: "A client's connection ended",
        explanation: "While the diagnosis is on, the compositor says each \
                      client whose connection ended, by its process, as the \
                      entry names it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Surfaces showing a picture were destroyed, said while the diagnosis
    /// is on.
    COMPOSITOR_PICTURES_DESTROYED = {
        id: "compositor-pictures-destroyed",
        message_id: 0xaa8b_76d0_65ea_4ca7_8de5_90bc_8a12_c711,
        kind: Information,
        category: Build,
        title: "Surfaces showing a picture were destroyed",
        explanation: "While the diagnosis is on, the compositor says how many \
                      surfaces that showed a picture were destroyed as \
                      clients' connections ended: each damages the desktop, \
                      and the next frame's own entry follows.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A frame was drawn, said while the diagnosis is on.
    COMPOSITOR_FRAME_DIAGNOSED = {
        id: "compositor-frame-diagnosed",
        message_id: 0x1ac0_f991_39c5_43f6_b6c7_8e76_2f97_18cd,
        kind: Information,
        category: Build,
        title: "A frame was drawn",
        explanation: "While the diagnosis is on, the compositor says each \
                      frame it drew on the monitor the entry names: how long \
                      it took, the pixels damaged and drawn, and how many \
                      elements it held.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The records of frames settled, said while the debug detail is on.
    COMPOSITOR_FRAME_RECORDS = {
        id: "compositor-frame-records",
        message_id: 0xf5c0_99a7_f8b3_4bed_b99b_dcab_0418_c9dd,
        kind: Information,
        category: Build,
        title: "The records of the frames drawn",
        explanation: "While its debug detail is on, the compositor keeps the \
                      record of every frame it draws -- what waited for it, \
                      when its drawing began, when it was committed and \
                      shown, or that its showing was not reported -- and \
                      says the records kept, a line each, once enough are \
                      kept, as the detail is switched off and as the \
                      compositor ends. None is kept while the session is \
                      locked or a greeter holds the screen: the times \
                      between the keys of a password are a secret.",
        remedy: "Nothing: it is a record a test or a developer reads.",
        finding: None,
    };

    /// The attribution of frames to whom they are for was switched.
    COMPOSITOR_FRAME_ATTRIBUTION = {
        id: "compositor-frame-attribution",
        message_id: 0xb111_c52b_dc89_4e1a_a7d6_8b9f_a22a_f332,
        kind: Information,
        category: Build,
        title: "The attribution of frames was switched on or off",
        explanation: "The compositor's attribution of each frame to what \
                      wanted it -- a client's surface or the compositor's own \
                      pointer, animation or scene -- was switched on or off \
                      with its debug detail, as the entry says. While it is \
                      on, the frames of each interval in which something was \
                      drawn are said as frames-attributed entries; switched \
                      off, what it counted last is said first.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Every monitor is turned off for want of input.
    COMPOSITOR_SCREEN_OFF = {
        id: "compositor-screen-off",
        message_id: 0x291e_a8e6_d4c1_40f1_9c44_30b3_74e8_cb28,
        kind: Information,
        category: Build,
        title: "The screen is off for want of input",
        explanation: "A kiosk turns every monitor off after the seconds \
                      without input the entry names, as its configuration \
                      says.",
        remedy: "Nothing; any input turns it on.",
        finding: None,
    };

    /// Every monitor is turned on again.
    COMPOSITOR_SCREEN_ON = {
        id: "compositor-screen-on",
        message_id: 0x2dc7_34fb_aefc_4e31_afe5_e198_da14_6867,
        kind: Information,
        category: Build,
        title: "The screen is on again",
        explanation: "The monitors turned off for want of input are on again, \
                      for the reason the entry says: input woke them, or the \
                      session is in front again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The monitors could not be turned off.
    COMPOSITOR_SCREEN_NOT_OFF = {
        id: "compositor-screen-not-off",
        message_id: 0x5b39_8d16_8e4d_45b5_95c3_7291_58fb_67d7,
        kind: Operational,
        category: Reliability,
        title: "The screen could not be turned off",
        explanation: "The monitors were to be turned off for want of input, \
                      and the GPU refused, for the reason the entry says: \
                      they stay on, and it is tried again after the same time.",
        remedy: "Report the entry with the machine's GPU and kernel.",
        finding: None,
    };

    /// The session is in front again.
    COMPOSITOR_SESSION_IN_FRONT = {
        id: "compositor-session-in-front",
        message_id: 0xd932_d723_2cad_401f_9d2b_e460_bdae_c64a,
        kind: Information,
        category: Build,
        title: "The session is in front again",
        explanation: "logind gave the screen and the seat back to this \
                      session: the compositor draws again and reads the input \
                      devices.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The session is away from the front.
    COMPOSITOR_SESSION_AWAY = {
        id: "compositor-session-away",
        message_id: 0x12db_426a_b32a_419f_9892_bcb4_64b6_29cd,
        kind: Information,
        category: Build,
        title: "The session is away from the front",
        explanation: "Another session or the console has the screen and the \
                      seat, since logind switched to it or as this session \
                      started, as the entry says: the compositor draws nothing \
                      and reads no input until it is in front again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A switch of the virtual terminal was not made.
    COMPOSITOR_SWITCH_NOT_MADE = {
        id: "compositor-switch-not-made",
        message_id: 0xb7d5_3912_2ad9_4465_8400_f8a7_5095_edeb,
        kind: Operational,
        category: Reliability,
        title: "A switch of the virtual terminal was not made",
        explanation: "A switch to the virtual terminal the entry names was \
                      asked -- Ctrl+Alt+F1 to F12, or a kiosk's \
                      administrator's chord -- and logind did not make it, \
                      for the reason the entry says: the session has no seat, \
                      or logind or atomos's authority refused.",
        remedy: "Nothing, where the switch was not allowed. Otherwise read \
                 logind's entries.",
        finding: None,
    };

    /// logind accepted a switch, but the session stayed in front.
    COMPOSITOR_SWITCH_NOT_DONE = {
        id: "compositor-switch-not-done",
        message_id: 0x5d6e_7077_4b9a_4fda_a34e_d227_8cc2_34ab,
        kind: Operational,
        category: Reliability,
        title: "A switch of the virtual terminal was accepted but not done",
        explanation: "logind accepted a switch of the virtual terminal, and \
                      the session was still in front the milliseconds the \
                      entry names later: the compositor draws its screen \
                      again rather than leave it dark.",
        remedy: "Read logind's entries for why the switch was not done.",
        finding: None,
    };

    /// logind accepted a switch and had not said the session left the
    /// front; asked, it says the session is away.
    COMPOSITOR_SWITCH_LEFT_UNSAID = {
        id: "compositor-switch-left-unsaid",
        message_id: 0x7288_01e2_b296_49fd_8157_843e_bc95_2e6b,
        kind: Operational,
        category: Reliability,
        title: "logind did not say in time that the session left the front",
        explanation: "logind accepted a switch of the virtual terminal and \
                      did not say within the milliseconds the entry names \
                      that the session left the front; asked, it says the \
                      session is away, and the compositor leaves the front \
                      as if it had been told.",
        remedy: "Nothing, where it is rare. Where it comes at every switch, \
                 read logind's entries: its word was late or lost.",
        finding: None,
    };

    /// logind did not answer whether the session is in front.
    COMPOSITOR_LOGIND_UNANSWERED = {
        id: "compositor-logind-unanswered",
        message_id: 0x8878_c255_54d2_47d2_a93e_1dfe_5745_21d8,
        kind: Operational,
        category: Reliability,
        title: "logind did not answer whether the session is in front",
        explanation: "After a switch of the virtual terminal logind accepted \
                      and did not follow, the compositor asked logind whether \
                      the session is still in front, and it did not answer \
                      within its bound, as the entry says: logind is hung, \
                      not gone. Nothing is drawn on a guess -- the screen \
                      stays let go -- and logind is asked again after every \
                      wait until it answers, which is said once.",
        remedy: "Read logind's entries and the system's load at the time; \
                 where logind stays hung, restart it from another terminal.",
        finding: None,
    };

    /// logind answered again, after asks it left unanswered.
    COMPOSITOR_LOGIND_ANSWERED_AGAIN = {
        id: "compositor-logind-answered-again",
        message_id: 0x20e8_8700_ae2d_48d1_b180_e741_0668_a85d,
        kind: Information,
        category: Build,
        title: "logind answered again",
        explanation: "logind answered whether the session is in front after \
                      the number of asks the entry names went unanswered: the \
                      compositor follows its answer.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A client's connection could not be served.
    COMPOSITOR_CLIENT_NOT_SERVED = {
        id: "compositor-client-not-served",
        message_id: 0x359e_3a93_b306_48da_a087_cc78_1bb5_c196,
        kind: Operational,
        category: Reliability,
        title: "A client could not be served",
        explanation: "A client connected and the compositor could not serve \
                      it, for the reason the entry says: its connection is \
                      closed.",
        remedy: "Start the program again. Where it stays, report the entry.",
        finding: None,
    };

    /// A client's dispatch held the compositor past its part of the
    /// processor.
    COMPOSITOR_CLIENT_HELD = {
        id: "compositor-client-held",
        message_id: 0xd885_4747_380e_4afe_90ac_f30a_6526_fc5a,
        kind: Operational,
        category: Reliability,
        title: "A client held the compositor past its part of the processor",
        explanation: "A dispatch of a client's requests, or the clean-up \
                      after them, held the compositor's loop longer than a \
                      client is accounted for: the entry names the client's \
                      process where the kernel said it, the processor time \
                      its requests took and the clean-up took, and what the \
                      time went to, request by request. Its requests' time is \
                      charged to it; the clean-up's to no one.",
        remedy: "Nothing, where it is rare. An application named again and \
                 again sends more than it should: report it to its makers.",
        finding: None,
    };

    /// A client was disconnected for what it did.
    COMPOSITOR_CLIENT_DISCONNECTED = {
        id: "compositor-client-disconnected",
        message_id: 0x25a5_c778_2caf_4fc9_b1eb_c5a7_30bd_a3f6,
        kind: Operational,
        category: Security,
        title: "A client was disconnected for what it did",
        explanation: "The compositor disconnected the client the entry names, \
                      for the reason it says: the compositor failed in serving \
                      it, the requests of its holder -- its process, its \
                      sandboxed app's instance or its role -- kept the \
                      compositor longer than they may together, every \
                      connection of the holder disconnected with it, it held \
                      more objects than a client may, or it sent a request its \
                      protocol forbids and was ended with the protocol's \
                      error. Its windows are gone; every client of another \
                      holder goes on.",
        remedy: "Start the program again: the same process, app instance \
                 or shell part, connecting again within two seconds, is \
                 charged what it used before, and may be disconnected \
                 again. Where it comes again, report the entry \
                 against the program, or against atomos where the \
                 compositor failed.",
        finding: None,
    };

    /// A sandbox's socket was given up.
    COMPOSITOR_SANDBOX_SOCKET_LOST = {
        id: "compositor-sandbox-socket-lost",
        message_id: 0x7ab7_a741_c274_4776_b31d_9323_43a7_1cdf,
        kind: Operational,
        category: Reliability,
        title: "A sandboxed app's socket was given up",
        explanation: "A sandboxed app's own Wayland socket could not be \
                      listened on, for the reason the entry says, and is given \
                      up: the app the entry names connects to the compositor \
                      no more.",
        remedy: "Start the app again.",
        finding: None,
    };

    /// A client's buffer was refused.
    COMPOSITOR_BUFFER_REFUSED = {
        id: "compositor-buffer-refused",
        message_id: 0xa3e1_eb8a_2ea7_47ce_90ae_3bfd_8ab6_5e35,
        kind: Operational,
        category: Reliability,
        title: "A client's buffer was refused",
        explanation: "A client attached a buffer the compositor could not \
                      take or read -- a DMA-BUF it could not import, or a \
                      buffer it could not show -- for the reason the entry \
                      says: the surface keeps its last picture. A DMA-BUF \
                      that could not be imported is said once for its \
                      client, any other refusal once for each surface and \
                      reason.",
        remedy: "Report the entry against the program whose window shows \
                 nothing new.",
        finding: None,
    };

    /// A client's buffer was shown without its GPU's work waited for.
    COMPOSITOR_BUFFER_UNREADY = {
        id: "compositor-buffer-unready",
        message_id: 0x5c0e_7d2a_93b4_4f18_8a61_d4e2_07c9_b3f5,
        kind: Operational,
        category: Reliability,
        title: "A client's buffer was shown without its drawing waited for",
        explanation: "A client's frame waits until the GPU has finished \
                      drawing its buffer, so that the window keeps its last \
                      picture meanwhile and nothing half drawn is shown. For \
                      the client the entry names, that wait was given up for \
                      the reason it says: the kernel would not say when the \
                      drawing ends, or the GPU's drawing failed -- a GPU \
                      reset among the causes. Its frame was shown as it \
                      stood. Said once for each client.",
        remedy: "Nothing, where it happens once. Where the GPU's drawing \
                 failed, read the kernel's entries of the GPU before this \
                 one, and report them with this entry.",
        finding: None,
    };

    /// A window is not told to the shell.
    COMPOSITOR_WINDOW_NOT_TOLD = {
        id: "compositor-window-not-told",
        message_id: 0x2382_f9b5_f7b9_4608_bad6_2e10_bff6_27b3,
        kind: Operational,
        category: Reliability,
        title: "A window is not told to the shell",
        explanation: "The compositor tells the shell's parts every window, \
                      with its title and application. The window the entry \
                      names could not be told, for the reason it says: it is \
                      missing from the overview, the switcher or the dock.",
        remedy: "Report the entry against the program whose window it is.",
        finding: None,
    };

    /// A part of the shell is served as one.
    COMPOSITOR_SHELL_PART_SERVED = {
        id: "compositor-shell-part-served",
        message_id: 0xd9ed_7e9e_f70a_4bcd_8077_46db_6f2f_b6a7,
        kind: Operational,
        category: Reliability,
        title: "A part of the shell connected",
        explanation: "A client connected from a unit of the shell's own -- \
                      the top bar, the overview, the dock and the like, the \
                      clipboard history, or on the login screen the greeter \
                      -- and is served as that part, with what only it may \
                      do. The entry names the part, its process and its \
                      unit.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A client's unit could not be told: it is served as a public one.
    COMPOSITOR_CLIENT_UNIT_UNKNOWN = {
        id: "compositor-client-unit-unknown",
        message_id: 0xbd51_283c_8e93_44e5_b355_f46d_9a54_c378,
        kind: Operational,
        category: Reliability,
        title: "A client's unit could not be told",
        explanation: "The compositor tells a part of the shell by the unit \
                      its process runs in, which could not be read for a \
                      client that connected, for the reason the entry says: \
                      it is served as a public client. Where it was a part of \
                      the shell, that part does not work.",
        remedy: "Where a part of the shell is missing, log out and in again, \
                 and report the entry.",
        finding: None,
    };

    /// A greeter's compositor closed a connection that was not the
    /// greeter's.
    COMPOSITOR_CONNECTION_CLOSED_UNREAD = {
        id: "compositor-connection-closed-unread",
        message_id: 0xa8f1_4b04_78c1_4496_a0c3_46f4_5eba_1435,
        kind: Operational,
        category: Security,
        title: "The login screen's compositor closed a connection unread",
        explanation: "The compositor of the login screen serves the greeter's \
                      unit alone: a client that connected from any other \
                      unit, or whose unit could not be told, for the reason \
                      the entry then says, was closed before a byte of it \
                      was read.",
        remedy: "Nothing: no program but the greeter has anything to show on \
                 the login screen. Where the greeter itself is refused, its \
                 unit could not be told: report the entry.",
        finding: None,
    };

    /// A client did not answer a ping.
    COMPOSITOR_CLIENT_NOT_RESPONDING = {
        id: "compositor-client-not-responding",
        message_id: 0xae38_7cd7_d482_41df_805e_e104_358d_11a0,
        kind: Operational,
        category: Reliability,
        title: "A program does not respond",
        explanation: "The program the entry names did not answer the \
                      compositor's ping within the milliseconds it names. An \
                      application's window is shown as not responding, and \
                      the person may wait or end it; a kiosk's program is \
                      shown as it is; a privileged client is asked again at \
                      its next input.",
        remedy: "Wait for the program, or end it from its window. A program \
                 that often stops responding has a defect of its own.",
        finding: None,
    };

    /// A part of the shell did not answer and was ended.
    COMPOSITOR_SHELL_PART_ENDED = {
        id: "compositor-shell-part-ended",
        message_id: 0x3361_c56f_500c_4590_9167_a859_0476_e8ad,
        kind: Operational,
        category: Reliability,
        title: "A part of the shell did not respond and was ended",
        explanation: "The part of the shell the entry names did not answer \
                      the compositor's ping in time, and was ended through the \
                      pidfd its connection carries: its unit starts it again. \
                      The entry says how it was ended; at the error level, \
                      its process may be left running.",
        remedy: "Nothing, where it came back. Where it comes again, report \
                 the part's entries.",
        finding: None,
    };

    /// A client that did not answer answers again.
    COMPOSITOR_CLIENT_RESPONDING = {
        id: "compositor-client-responding",
        message_id: 0x8c38_c219_7c08_48b7_a7fe_8a7d_28e7_fcd3,
        kind: Information,
        category: Build,
        title: "A program responds again",
        explanation: "A program shown as not responding answered its ping, \
                      the milliseconds the entry names after it was sent: it \
                      is shown as responding again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person chose to wait for a program.
    COMPOSITOR_CLIENT_WAITED_FOR = {
        id: "compositor-client-waited-for",
        message_id: 0xa966_aaf5_1663_4ec3_9558_3f99_668d_6f68,
        kind: Information,
        category: Build,
        title: "The person waits for a program",
        explanation: "The person chose to wait for the program the entry \
                      names, which did not respond: it is asked again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person ended a program that did not respond.
    COMPOSITOR_CLIENT_ENDED = {
        id: "compositor-client-ended",
        message_id: 0xe8af_8f0d_2341_4ed3_8784_a51d_4990_a524,
        kind: Operational,
        category: Reliability,
        title: "The person ended a program that did not respond",
        explanation: "The person chose to end the program the entry names, \
                      which did not respond, and it was ended through the \
                      pidfd its connection carries. The entry says how; at \
                      the error level, its process may be left running.",
        remedy: "Nothing. Where its process was left running, end it from a \
                 terminal.",
        finding: None,
    };

    /// A popup's grab was refused.
    COMPOSITOR_GRAB_REFUSED = {
        id: "compositor-grab-refused",
        message_id: 0xb8b5_bd47_8205_47ad_aee5_1809_f43b_38b8,
        kind: Operational,
        category: Reliability,
        title: "A menu's grab was refused",
        explanation: "A client asked a grab for a popup -- a menu -- with an \
                      input event that does not allow one: the serial the \
                      entry names is not the last press of its client while \
                      it had the focus. The popup is dismissed, as Mutter \
                      dismisses it.",
        remedy: "Nothing, where no menu was opened. A menu that never opens \
                 is a defect of its program.",
        finding: None,
    };

    /// A drag was refused.
    COMPOSITOR_DRAG_REFUSED = {
        id: "compositor-drag-refused",
        message_id: 0xa28f_18fa_0cb7_4b04_984f_8e32_b3e1_292b,
        kind: Operational,
        category: Reliability,
        title: "A drag was refused",
        explanation: "A client asked to start a drag with an input event that \
                      does not allow one: the entry names the serial it named, \
                      the last press of a button, the buttons held and \
                      whether the pointer's grab is on its window.",
        remedy: "Nothing, where no drag was begun. A drag that never starts \
                 is a defect of its program.",
        finding: None,
    };

    /// A drag began.
    COMPOSITOR_DRAG_STARTED = {
        id: "compositor-drag-started",
        message_id: 0x2de8_74ee_6eaf_4f2e_ac6b_6b30_a1de_e7d3,
        kind: Information,
        category: Build,
        title: "A drag began",
        explanation: "A client began a drag and drop: the pointer carries it \
                      until it is let go.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A drag ended.
    COMPOSITOR_DRAG_ENDED = {
        id: "compositor-drag-ended",
        message_id: 0xa1ec_7eb9_c19d_4f64_9051_cd11_f5c9_c2f7,
        kind: Information,
        category: Build,
        title: "A drag ended",
        explanation: "A drag and drop ended, as the entry says: dropped, \
                      cancelled over no window or a target that took nothing \
                      of it, or ended as its source went.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An application's window was presented the first time.
    COMPOSITOR_WINDOW_FIRST_PRESENTED = {
        id: "compositor-window-first-presented",
        message_id: 0x77f7_0322_fd42_4052_b63d_17a8_a6c9_68a6,
        kind: Information,
        category: Build,
        title: "An application's window was shown the first time",
        explanation: "The frame that first showed an application's window was \
                      presented. The entry names the window's process, the \
                      application's ID, the presentation's time in \
                      microseconds of CLOCK_MONOTONIC and the processor time \
                      the process had spent by then: what an app's start is \
                      measured by.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The protected dialog's questions were given up.
    COMPOSITOR_QUESTIONS_GIVEN_UP = {
        id: "compositor-questions-given-up",
        message_id: 0xe303_be3b_8e9f_447f_829b_2827_9f82_3992,
        kind: Operational,
        category: Security,
        title: "The protected dialog's questions were given up",
        explanation: "The compositor's connection to the login daemon, on \
                      which the daemon hands it the protected dialog's \
                      questions of this session, failed for the reason the \
                      entry says, and the compositor gave it up: no question \
                      is shown in this session until it starts again.",
        remedy: "Read the login daemon's entries of the same time; report \
                 the entry where it stays.",
        finding: None,
    };

    /// A connection for a question of the protected dialog was refused.
    COMPOSITOR_QUESTION_REFUSED = {
        id: "compositor-question-refused",
        message_id: 0x0ee3_de78_17e9_4e67_950e_7315_99c1_8409,
        kind: Operational,
        category: Security,
        title: "A connection for a question was refused",
        explanation: "The login daemon handed the compositor a connection for \
                      the question the entry names, and the compositor \
                      refused it for the reason it says -- a session not in \
                      front, a question not of this session, or no \
                      descriptor left to receive it -- and told the daemon.",
        remedy: "Nothing, where the session was not in front. Where the \
                 compositor could open no more descriptors, read its \
                 entries of the same time.",
        finding: None,
    };

    /// A second client of the kiosk was refused.
    COMPOSITOR_KIOSK_CLIENT_REFUSED = {
        id: "compositor-kiosk-client-refused",
        message_id: 0x45ae_6d39_4f47_492b_846f_6052_b61c_5f35,
        kind: Operational,
        category: Security,
        title: "A second client of the kiosk was refused",
        explanation: "A kiosk's compositor serves one client at a time, its \
                      program. Another connected while the program is \
                      connected, and was refused.",
        remedy: "Nothing, where the kiosk's program shows. Otherwise see \
                 what else connects to the kiosk's socket.",
        finding: None,
    };

    /// The kiosk's program connected.
    COMPOSITOR_KIOSK_PROGRAM_CONNECTED = {
        id: "compositor-kiosk-program-connected",
        message_id: 0x566f_2d54_26e4_45f3_8d75_d745_c61c_5078,
        kind: Information,
        category: Build,
        title: "The kiosk's program connected",
        explanation: "The program of the kiosk's own unit connected to the \
                      kiosk's compositor, which shows it full screen on the \
                      primary monitor.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The kiosk's program left.
    COMPOSITOR_KIOSK_PROGRAM_LEFT = {
        id: "compositor-kiosk-program-left",
        message_id: 0xc794_9849_3254_4efd_8bea_2fd7_3d8f_6092,
        kind: Operational,
        category: Reliability,
        title: "The kiosk's program left",
        explanation: "The kiosk's program closed its connection: the screen \
                      shows the background until its unit starts it again \
                      and it connects.",
        remedy: "Nothing, where it comes back. Otherwise read the entries of \
                 the kiosk's program's unit.",
        finding: None,
    };

    /// The kiosk's program showed its first frame.
    COMPOSITOR_KIOSK_FIRST_FRAME = {
        id: "compositor-kiosk-first-frame",
        message_id: 0x29ff_0878_aab8_4d5f_a333_d411_ae5b_4562,
        kind: Information,
        category: Build,
        title: "The kiosk's program showed its first frame",
        explanation: "A frame of the primary monitor showed the kiosk's \
                      program's window the first time since it connected: the \
                      entry names how many milliseconds after.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A message of udev's about the card could not be read.
    COMPOSITOR_UEVENT_UNREAD = {
        id: "compositor-uevent-unread",
        message_id: 0xae76_7655_3151_4eeb_89c3_a3ac_7ec8_9eb6,
        kind: Operational,
        category: Reliability,
        title: "A message of udev's about the card could not be read",
        explanation: "A message root's udev sent about the graphics card does \
                      not read as the compositor reads udev's messages, for \
                      the reason the entry says: udev's form departs from the \
                      one the reader takes. The card's monitors are read again \
                      all the same, so nothing a hot plug changed is missed; \
                      each kind of refusal is said once.",
        remedy: "Report it as a fault of atomos, with the entry: a release of \
                 udev's changed its messages' form.",
        finding: None,
    };

    /// An application of the desktop did not answer for [`UNANSWERED`](super::desktop::UNANSWERED) or
    /// longer (roadmap M7.81; the desktop's rulebook, R16.4): said by the
    /// compositor of any client it waited for, from outside; an app of atomos's
    /// own says its main loop's stand from inside as [`MAIN_LOOP_DID_NOT_ANSWER`](super::desktop::MAIN_LOOP_DID_NOT_ANSWER).
    /// Under [`UNANSWERED_LONG`](super::desktop::UNANSWERED_LONG) it is a notice, from there on a warning.
    APP_DID_NOT_ANSWER = {
        id: "app-did-not-answer",
        message_id: 0x0dd7_789f_5e93_40a3_8930_a412_3a8c_a00b,
        kind: Operational,
        category: Reliability,
        title: "An application did not answer for a quarter of a second or longer",
        explanation: "An application kept the person waiting: for 250 ms or \
                      longer it did not take what it was given. Under 100 ms an \
                      answer feels instant; from 250 ms on a person sees the \
                      application hang (the thresholds Apple measures hangs by). \
                      The compositor says it of any client, atomos's or \
                      another's, that it pinged -- as it sent it a press of a \
                      key or a button or a frame of scrolling, configured a \
                      window of it the person laid out anew (maximised, \
                      restored, tiled or resized), asked it to close a window, \
                      or, a part of the shell, asked it to show -- and that \
                      answered late or not at all: ATOMOS_AWAITED names what \
                      it was asked for meanwhile (press, scroll, configure, \
                      close, show) and ATOMOS_VISIBLE whether a window of it \
                      was shown. ATOMOS_APP_ID names the application, unknown \
                      where no window of it gave an identifier (a part of the \
                      shell that hangs before it shows one), \
                      ATOMOS_UNANSWERED_MS how long it did not answer, and \
                      ATOMOS_ANSWERED whether it answered at last (yes) or the \
                      entry was said before it did (no). An entry is said as \
                      the quarter second passes, while it still hangs, so that \
                      it is there however the hang ends, another as it answers, \
                      and another as the client goes unanswered, its \
                      ATOMOS_ANSWERED no. An app of atomos's own says the same \
                      hang from inside as main-loop-did-not-answer, with what \
                      its main loop was doing. No entry holds a window's title \
                      or contents, or what was typed.",
        remedy: "Where it happens again, read the application's own \
                 main-loop-did-not-answer of the same time, where it says one: \
                 it names the work and the system call. Where it says none, the \
                 application is not atomos's: report the hang to its \
                 maintainers with the entry.",
        finding: None,
    };

    /// The session is observed by the test agent (the session road,
    /// D-20261227-1526-4).
    COMPOSITOR_OBSERVED = {
        id: "compositor-observed",
        message_id: 0x54be_e837_e7a3_4a98_a739_1a58_ddfa_e3aa,
        kind: Operational,
        category: Security,
        title: "The desktop's session is observed by the test agent",
        explanation: "The machine's test image declares its test daemon the \
                      session's test agent (the fitting `road`): the \
                      compositor tells what the session shows -- its windows, \
                      their first frames, the focus, the lock and whether it \
                      is idle -- over a read-only interface in its runtime \
                      directory, which the entry names, to that unit alone. \
                      No shipped image declares it.",
        remedy: "Nothing, on a test's machine. On any other machine a test \
                 image was laid where none belongs: report the entry.",
        finding: None,
    };

    /// The observation the test agent was declared for could not be
    /// served.
    COMPOSITOR_OBSERVATION_NOT_SERVED = {
        id: "compositor-observation-not-served",
        message_id: 0xeb50_09ba_28e4_4913_b65c_1a10_fe38_8577,
        kind: Operational,
        category: Reliability,
        title: "The session's observation could not be served",
        explanation: "The machine's test image declares the session's test \
                      agent, but the compositor could not bind the \
                      observation's socket in its runtime directory, for the \
                      reason the entry says with every cause: the session goes \
                      on, observed by nobody.",
        remedy: "Read the cause: a runtime directory that is gone or not the \
                 compositor's is a defect of the session's unit; report the \
                 entry with the boot's entries.",
        finding: None,
    };

    /// A connection to the observation was refused.
    COMPOSITOR_OBSERVER_REFUSED = {
        id: "compositor-observer-refused",
        message_id: 0x5d41_7723_b302_4497_8149_0056_a866_3c5e,
        kind: Operational,
        category: Security,
        title: "An observer of the session was refused",
        explanation: "A process connected to the session's observation that \
                      is not root, not of the test agent's unit, or one more \
                      than the observers served at once: its connection was \
                      closed before a byte of it was read, for the reason the \
                      entry says.",
        remedy: "Nothing: the session is observed by the test agent alone. \
                 Where the test agent itself is refused, its unit could not \
                 be told: report the entry.",
        finding: None,
    };

    /// An observer of the session ended its connection.
    COMPOSITOR_OBSERVER_GONE = {
        id: "compositor-observer-gone",
        message_id: 0x0a37_f7c2_e1e6_4fe5_9be2_38c4_4541_6acc,
        kind: Operational,
        category: Reliability,
        title: "An observer of the session is gone",
        explanation: "The observer the entry names by its process ended its \
                      connection, its connection failed, or it said what is \
                      no call of the interface: it is told nothing more.",
        remedy: "Nothing, where the test that observed ended. Otherwise read \
                 the reason the entry says.",
        finding: None,
    };

    /// An observer of the session was given up.
    COMPOSITOR_OBSERVER_GIVEN_UP = {
        id: "compositor-observer-given-up",
        message_id: 0x987d_7037_a4cf_4950_8c5f_d264_ba48_f9a5,
        kind: Operational,
        category: Reliability,
        title: "An observer of the session was given up",
        explanation: "The observer the entry names by its process left more \
                      of what it was told unread than the compositor holds, \
                      or its connection could not be written or watched: the \
                      compositor ended its connection rather than hold the \
                      session for it, for the reason the entry says.",
        remedy: "Nothing for the session. A test that observed it reads the \
                 end, and fails with it.",
        finding: None,
    };
}

/// The field of [`COMPOSITOR_DRAWS_ON_THE_GPU`] and
/// [`COMPOSITOR_DRAWS_IN_SOFTWARE`] that names the renderer the frames are
/// drawn with, as Mesa names it: what the hardware harness's driver and its
/// `renderer` claim read.
pub const RENDERER: FieldName = FieldName::new("ATOMOS_COMPOSITOR_RENDERER");

/// The field of the same entries that names the card the renderer draws
/// on, the one logind handed the compositor: `/dev/dri/card<n>`.
pub const NODE: FieldName = FieldName::new("ATOMOS_COMPOSITOR_NODE");

/// The field of [`COMPOSITOR_SERVING`] that names the Wayland socket its
/// clients connect to; none where it serves a greeter alone, on a
/// connection of its own.
pub const SOCKET: FieldName = FieldName::new("ATOMOS_COMPOSITOR_SOCKET");

/// The field of [`COMPOSITOR_SERVING`] that names a monitor it serves on,
/// as DRM names its connector: one for each.
pub const OUTPUT: FieldName = FieldName::new("ATOMOS_COMPOSITOR_OUTPUT");

/// The field of [`COMPOSITOR_SERVING`] that gives a monitor's size in
/// pixels, `1280x800`: one for each, in the order of [`OUTPUT`].
pub const OUTPUT_SIZE: FieldName = FieldName::new("ATOMOS_COMPOSITOR_OUTPUT_SIZE");

/// The field of [`COMPOSITOR_CLIENT_CHARGING`] that names the file the
/// processors' steal is read from; none where it is not measured.
pub const STEAL_FROM: FieldName = FieldName::new("ATOMOS_COMPOSITOR_STEAL_FROM");

/// The field of [`COMPOSITOR_CLIENT_CHARGING`] that names the control
/// group's `memory.pressure` its stalls are read from; none where they are
/// not measured.
pub const STALLS_FROM: FieldName = FieldName::new("ATOMOS_COMPOSITOR_STALLS_FROM");

/// The field of [`COMPOSITOR_CLIENT_DISCONNECTED`] that names the client's
/// process, where the compositor knew it.
pub const CLIENT_PID: FieldName = FieldName::new("ATOMOS_COMPOSITOR_CLIENT_PID");

/// The field of [`COMPOSITOR_CLIENT_DISCONNECTED`] that names the bound
/// the client passed, as a word: `failure`, `window` (its holder's),
/// `objects`, `backlog` or `protocol-error`.
pub const BOUND: FieldName = FieldName::new("ATOMOS_COMPOSITOR_BOUND");

/// The field of [`COMPOSITOR_SCREENSHOT_TAKEN`],
/// [`COMPOSITOR_CALL_REFUSED`], [`COMPOSITOR_CAST_STARTED`] and
/// [`COMPOSITOR_CAST_ENDED`] that names the caller on the bus, by its
/// unique name.
pub const CALLER: FieldName = FieldName::new("ATOMOS_COMPOSITOR_CALLER");

/// The field of [`COMPOSITOR_SCREENSHOT_TAKEN`] that gives the picture's
/// size in pixels, `640x400`.
pub const PICTURE_SIZE: FieldName = FieldName::new("ATOMOS_COMPOSITOR_PICTURE_SIZE");

/// The field of [`COMPOSITOR_CALL_REFUSED`] that says why, as a word: the
/// judgment's own (`atomos_compositor::interfaces::callers::Error::word`),
/// `busy` or `unjudged`.
pub const REFUSAL: FieldName = FieldName::new("ATOMOS_COMPOSITOR_REFUSAL");

/// The field of [`COMPOSITOR_CAST_STARTED`] that names the node of the
/// person's PipeWire the cast streams from, by its id in the graph.
pub const CAST_NODE: FieldName = FieldName::new("ATOMOS_COMPOSITOR_CAST_NODE");

/// The field of an [`INPUT_DEVICE_TAKEN`] entry that names the device, as
/// the kernel does (`EVIOCGNAME`); its name is decision 0263's, as amended
/// 2026-12-26.
pub const INPUT_NAME: FieldName = FieldName::new("ATOMOS_INPUT_NAME");

/// The field of an [`INPUT_DEVICE_TAKEN`] entry that is the device's event
/// node, `/dev/input/eventN`; its name is decision 0263's, as amended
/// 2026-12-26.
pub const INPUT_NODE: FieldName = FieldName::new("ATOMOS_INPUT_NODE");

/// The field of [`COMPOSITOR_KEYS_COUNTED`] that counts the presses and
/// releases of keys the compositor read from the seat's keyboards since it
/// started.
pub const KEYS_READ: FieldName = FieldName::new("ATOMOS_COMPOSITOR_KEYS_READ");

/// The field of [`COMPOSITOR_KEYS_COUNTED`] that counts the presses and
/// releases of keys the compositor handed on to the client with the
/// keyboard's focus since it started.
pub const KEYS_HANDED: FieldName = FieldName::new("ATOMOS_COMPOSITOR_KEYS_HANDED");

/// Whether an entry, by its fields as `field` gives them, is an
/// [`INPUT_DEVICE_TAKEN`] of the device `name` at `node`: the message's
/// identifier in `MESSAGE_ID`, the device's name in [`INPUT_NAME`] and its
/// node in [`INPUT_NODE`]. Read here, beside the message, so that the one
/// place that says it stays the one place its constant is used (C-WARNINGS-2):
/// the hardware test harness waits for the entry before it plays a device
/// (decision 0263, amendment of 2026-12-26).
#[must_use]
pub fn says_input_device_taken<'a>(
    field: impl Fn(&str) -> Option<&'a [u8]>,
    name: &str,
    node: &str,
) -> bool {
    field("MESSAGE_ID") == Some(super::id(&INPUT_DEVICE_TAKEN).as_bytes())
        && field(INPUT_NAME.word()) == Some(name.as_bytes())
        && field(INPUT_NODE.word()) == Some(node.as_bytes())
}

/// Whether an entry whose `MESSAGE_ID` is `id` is the compositor's word of
/// an opening of the overview: [`COMPOSITOR_OVERVIEW_OPENED`], or
/// [`COMPOSITOR_OVERVIEW_LATE`] where it opened late. Read here, beside the
/// messages, so that the one place that says each stays the one place its
/// constant is used (C-WARNINGS-2): the hardware test harness times the
/// overview's opening by it (decision 0263).
#[must_use]
pub fn says_overview_opened(id: &[u8]) -> bool {
    [&COMPOSITOR_OVERVIEW_OPENED, &COMPOSITOR_OVERVIEW_LATE]
        .into_iter()
        .any(|message| super::id(message).as_bytes() == id)
}

/// Whether an entry whose `MESSAGE_ID` is `id` is the compositor's word of
/// a window's first presentation ([`COMPOSITOR_WINDOW_FIRST_PRESENTED`]).
/// Read here, beside the message, so that the one place that says it stays
/// the one place its constant is used (C-WARNINGS-2): the hardware test
/// harness times an app's first window by it (decision 0263).
#[must_use]
pub fn says_window_first_presented(id: &[u8]) -> bool {
    super::id(&COMPOSITOR_WINDOW_FIRST_PRESENTED).as_bytes() == id
}

/// What the compositor said of where it draws, as a reader of the journal
/// tells it: in software ([`COMPOSITOR_DRAWS_IN_SOFTWARE`]) or on the GPU
/// ([`COMPOSITOR_DRAWS_ON_THE_GPU`]). Read here, beside the messages, so
/// that the one place that says each stays the one place its constant is
/// used (C-WARNINGS-2): the hardware test harness judges its renderer
/// claim by them (decision 0263).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drawing {
    /// The compositor draws with a software rasteriser.
    InSoftware,
    /// The compositor draws on the GPU.
    OnTheGpu,
}

impl Drawing {
    /// Every one, in the order a reader judges them.
    pub const ALL: [Self; 2] = [Self::InSoftware, Self::OnTheGpu];

    /// Its message.
    #[must_use]
    pub fn message(self) -> &'static atomos_catalogue::Entry {
        match self {
            Self::InSoftware => &COMPOSITOR_DRAWS_IN_SOFTWARE,
            Self::OnTheGpu => &COMPOSITOR_DRAWS_ON_THE_GPU,
        }
    }

    /// The one an entry is, by `is`, which tells whether the entry is an
    /// instance of a message; none for an entry of any other.
    #[must_use]
    pub fn said(is: impl Fn(&'static atomos_catalogue::Entry) -> bool) -> Option<Self> {
        Self::ALL.into_iter().find(|drawing| is(drawing.message()))
    }
}

/// Every field of the compositor's entries, each named once: what a reader
/// of the journal asks for by name.
pub const FIELDS: [FieldName; 17] = [
    RENDERER,
    NODE,
    SOCKET,
    OUTPUT,
    OUTPUT_SIZE,
    STEAL_FROM,
    STALLS_FROM,
    CLIENT_PID,
    BOUND,
    CALLER,
    PICTURE_SIZE,
    REFUSAL,
    CAST_NODE,
    INPUT_NAME,
    INPUT_NODE,
    KEYS_READ,
    KEYS_HANDED,
];

#[cfg(test)]
mod tests {
    use super::FIELDS;

    /// Requirement: every field of the compositor's entries is its own
    /// (decision 0256 §2), each named once, so that a reader asking for
    /// them by name reads each once. Oracle: the names written out -- the
    /// compositor's, and the two of an input device taken that decision
    /// 0263's amendment of 2026-12-26 names.
    #[test]
    fn every_field_is_the_compositor_s_and_named_once() {
        let fields = FIELDS;
        let mut names: Vec<&str> = fields.iter().map(super::FieldName::word).collect();
        assert!(
            names
                .iter()
                .all(|name| name.starts_with("ATOMOS_COMPOSITOR_")
                    || ["ATOMOS_INPUT_NAME", "ATOMOS_INPUT_NODE"].contains(name)),
            "{names:?}"
        );
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), fields.len());
    }

    /// Requirement: a reader tells where the compositor draws by the
    /// message an entry is an instance of, and by nothing else (C-WARNINGS-2:
    /// each message used at one place). Technique: equivalence partitioning,
    /// each of the two and an entry of another message. Oracle: the
    /// messages' identifiers.
    #[test]
    fn where_the_compositor_draws_is_told_by_the_message_alone() {
        use super::{COMPOSITOR_NESTED, Drawing};

        for drawing in Drawing::ALL {
            let id = drawing.message().id;
            assert_eq!(Drawing::said(|message| message.id == id), Some(drawing));
        }
        assert_eq!(
            Drawing::ALL.map(|drawing| drawing.message().id),
            [
                "compositor-draws-in-software",
                "compositor-draws-on-the-gpu"
            ]
        );
        assert_eq!(
            Drawing::said(|message| message.id == COMPOSITOR_NESTED.id),
            None
        );
    }

    /// Requirement: the hardware harness knows its device taken by the
    /// entry's identifier, the device's name and its node, each field held
    /// (decision 0263, amendment of 2026-12-26). Technique: equivalence
    /// partitioning, the entry, and each field of it otherwise. Oracle: the
    /// identifier and the field names as the catalogue's page writes them.
    #[test]
    fn a_device_taken_is_known_by_its_identifier_name_and_node() {
        let entry = [
            ("MESSAGE_ID", "1918cb869546f1472cfb23c0b4d873c7"),
            ("ATOMOS_INPUT_NAME", "touchpad"),
            ("ATOMOS_INPUT_NODE", "/dev/input/event21"),
        ];
        for (otherwise, expected) in [
            (None, true),
            (Some(0), false),
            (Some(1), false),
            (Some(2), false),
        ] {
            let field = |name: &str| {
                entry
                    .iter()
                    .enumerate()
                    .find(|(_, (field, _))| *field == name)
                    .map(|(at, (_, value))| {
                        if Some(at) == otherwise {
                            &b"other"[..]
                        } else {
                            value.as_bytes()
                        }
                    })
            };
            assert_eq!(
                super::says_input_device_taken(field, "touchpad", "/dev/input/event21"),
                expected,
                "{otherwise:?}"
            );
        }
    }
}
