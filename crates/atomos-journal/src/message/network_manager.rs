// SPDX-License-Identifier: Apache-2.0

//! The messages of the atomos Network Manager (research
//! atomos-network-manager, section 4.12; roadmap M21.3 and M21.4): one a
//! kind of decision its reconciler and its Varlink service make -- a
//! write, a refusal, a wait, a departure by another's hand, a finding, a
//! card not there, a model kept --, each said with the fields that place
//! it: `ATOMOS_NETWORK`, `ATOMOS_LINK`, `ATOMOS_GENERATION`,
//! `ATOMOS_PHASE`, `ATOMOS_CAUSE`, `ATOMOS_UID`, `ATOMOS_ENGINE` where the
//! decision has them (`atomos_network_manager::program`), never a sentence
//! or a secret: every field is a name of the plan, a number, a word of a
//! closed set or an address. An address a decision names -- the machine's
//! own, `ATOMOS_LOCAL_ADDRESS`; a route's destination,
//! `ATOMOS_DESTINATION`; its router, `ATOMOS_PEER_ADDRESS` -- is in its
//! field alone, written as personal, and never in the entry's text: one
//! learnt on another's network tells where the machine is (2027-01-01).
//! One entry says one decision; a transaction's are grouped by
//! `ATOMOS_GENERATION` (section 4.12, amended 2026-12-30).

use super::declaration::messages;

messages! {
    /// The Network Manager wrote to the kernel.
    NETWORK_MANAGER_WRITTEN = {
        id: "network-manager-written",
        message_id: 0xaf9a_9498_9c4d_4cc3_8561_ca17_3669_7c4f,
        kind: Information,
        category: Build,
        title: "The Network Manager wrote to the kernel",
        explanation: "The reconciler made one write the kernel took, in the phase the entry's \
                      field ATOMOS_PHASE names (create, protect, address, up, route; down and \
                      withdraw as what is on a link goes), about the link ATOMOS_LINK names where \
                      it is about one, on the network ATOMOS_NETWORK names where the link carries \
                      one, in the pass of the model's generation ATOMOS_GENERATION that \
                      ATOMOS_CAUSE started -- start, outside (a change of the kernel's), retry, \
                      verdict (an engine's, ATOMOS_ENGINE naming it, or a caller's, ATOMOS_UID \
                      naming it), request or profile (of the caller ATOMOS_UID names), expiry: a \
                      link made, set or brought up, an address, route or rule added or taken away, \
                      a bridge's filtering or link-local learning, a port's flags or VLANs, an \
                      offload, the regulatory domain or the radios' soft block. The entry's text \
                      says the write. A write made again because what it wrote was taken back is \
                      not said again: network-manager-written-again says how often, once.",
        remedy: "Nothing: the kernel is brought towards the network plan.",
        finding: None,
    };

    /// The Network Manager made a write again and again.
    NETWORK_MANAGER_WRITTEN_AGAIN = {
        id: "network-manager-written-again",
        message_id: 0xec4d_aa22_1314_4bcf_88fd_bd09_20a9_f304,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager made a write again and again",
        explanation: "The reconciler made a write it had made before again, because what it \
                      wrote was taken back -- by another, or by the kernel, which did not hold it \
                      -- and the write has held for a minute since it was last made. The entry's \
                      text says the write and how often it was made again; its fields are those \
                      of the last time, as network-manager-written has them. Each time it was \
                      made again is said once, here, not once each.",
        remedy: "Where it was made again often, find who takes it back: another program writing \
                 the same link, or a driver that does not keep the setting.",
        finding: None,
    };

    /// The kernel refused a write of the Network Manager.
    NETWORK_MANAGER_WRITE_REFUSED = {
        id: "network-manager-write-refused",
        message_id: 0x7aa9_d7a1_e0c9_4785_955f_924e_0cba_c9b7,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused a write of the Network Manager",
        explanation: "The kernel refused a write the reconciler asked of it, with its reason. \
                      Every later write about the same link is left for the rest of the pass -- \
                      above all its going up: a link whose protection, membership or address \
                      could not be written is never brought up. The pass does not converge, and \
                      is made again after a second, doubling to a minute.",
        remedy: "Read the kernel's reason. A refusal that lasts is a kernel or a driver that \
                 cannot hold what the plan asks: report it with the entry.",
        finding: None,
    };

    /// Another's object stands where the network plan has one.
    NETWORK_MANAGER_CONFLICT = {
        id: "network-manager-conflict",
        message_id: 0xb299_5ccf_7ad8_4def_8960_fb3e_cddf_b33b,
        kind: Operational,
        category: Reliability,
        title: "Another's object stands where the network plan has one",
        explanation: "The kernel holds, under the key of an object the plan intends, one the \
                      Network Manager did not make: a link of another kind under a declared \
                      name, a route or rule of another protocol, an address at another length, \
                      or an address another node holds too. It is left as it is, never made \
                      again or taken over.",
        remedy: "Find who made it, and take it away by hand if it is not wanted; the reconciler \
                 then writes the plan's.",
        finding: None,
    };

    /// The Network Manager waits for a link.
    NETWORK_MANAGER_WAITING = {
        id: "network-manager-waiting",
        message_id: 0x3287_971b_356e_4128_9594_37e8_d1d3_df0f,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager waits for a link",
        explanation: "Something the plan intends cannot be written yet, as the link it is on or \
                      in is not there as intended -- a master, a parent, a link not yet up. It \
                      is written as soon as the link is. The entry names what waits and for \
                      which link (ATOMOS_LINK).",
        remedy: "Nothing, unless the wait lasts: then read why its link is not there.",
        finding: None,
    };

    /// Something of the network plan is not there to write.
    NETWORK_MANAGER_ABSENT = {
        id: "network-manager-absent",
        message_id: 0xb87a_89d5_3be8_43db_8289_c4fc_2f5f_8111,
        kind: Operational,
        category: Reliability,
        title: "Something of the network plan is not there to write",
        explanation: "What the plan intends is on a card the hardware has not brought, or by a \
                      session's link its engine makes: it is not there to be written, and holds \
                      back neither convergence nor readiness.",
        remedy: "Nothing, unless the card or the session should be there.",
        finding: None,
    };

    /// The kernel cannot hold something as the network plan has it.
    NETWORK_MANAGER_FINDING = {
        id: "network-manager-finding",
        message_id: 0x1db7_8951_9a23_44c3_93a5_2ee4_84c2_10d9,
        kind: Operational,
        category: Reliability,
        title: "The kernel cannot hold something as the network plan has it",
        explanation: "The kernel cannot hold an object as planned and is not written for it \
                      again: an offload a driver cannot change or keeps, a country the \
                      regulatory core has not taken, a radio's soft block a driver refused, or \
                      no country named at all. Said once as it begins; it keeps nothing from \
                      being ready.",
        remedy: "Read the entry: a driver's limit is the hardware's; a country is the \
                 configuration's to name.",
        finding: None,
    };

    /// The kernel now holds what it could not.
    NETWORK_MANAGER_FINDING_ENDED = {
        id: "network-manager-finding-ended",
        message_id: 0x2831_5e42_f1e9_4ff0_8e8f_605c_498c_29c9,
        kind: Information,
        category: Build,
        title: "The kernel now holds what it could not",
        explanation: "What the Network Manager said the kernel could not hold as planned is held \
                      now, or no longer planned: the regulatory core took a country after the \
                      pass that asked, or the plan changed.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Another changed the network by hand.
    NETWORK_MANAGER_DEPARTED = {
        id: "network-manager-departed",
        message_id: 0x8dcd_6e09_921c_4cc1_9b60_70c1_6a9e_569f,
        kind: Operational,
        category: Security,
        title: "Another changed the network by hand",
        explanation: "An object the kernel held as planned was changed since by another -- an \
                      administrator's change by hand, which is allowed: a link's state, an \
                      address, a route, a rule, a setting, an offload, a bridge's filtering, a \
                      port's flags or VLANs. It is said once as it begins, with what it is to be \
                      and what it is, and left as it is until the service or the machine starts \
                      again, which writes the plan whole (the owner's decision \
                      D-20261223-0659-5). What departs with it and what waits for it is named in \
                      the same entry.",
        remedy: "Where the change was not meant, restart the Network Manager, or the machine: \
                 the plan is written again.",
        finding: None,
    };

    /// A change by hand to the network ended.
    NETWORK_MANAGER_DEPARTURE_ENDED = {
        id: "network-manager-departure-ended",
        message_id: 0x5465_e7ae_86e0_4c3e_88cc_d816_3e3f_77f7,
        kind: Information,
        category: Build,
        title: "A change by hand to the network ended",
        explanation: "A departure from the plan ended: the kernel holds the object as planned \
                      again by another's hand, the plan no longer holds it, or the kernel object \
                      it was on is gone and what takes its place is written as planned. The \
                      entry says which.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A card of the network plan is not there.
    NETWORK_MANAGER_CARD_MISSING = {
        id: "network-manager-card-missing",
        message_id: 0xd587_3b18_13a7_45f1_ac02_08cc_cb83_67ea,
        kind: Operational,
        category: Reliability,
        title: "A card of the network plan is not there",
        explanation: "The hardware has not brought a card the plan names, judged by what the \
                      hardware enumerated: absent, or not there yet -- a controller whose driver \
                      has made no link yet, or the card under a name udev has not given it yet, \
                      said at notice. Where an absent card carries a network the machine serves, \
                      the entry is critical: its clients have no network. Otherwise it is a \
                      notice. It is said again where its judgement changes. It holds back \
                      neither convergence nor readiness, and the card is made as the plan says \
                      the moment udev tells it came.",
        remedy: "Check the card and its cable; where the machine's hardware changed, the \
                 configuration's sockets are to be bound again.",
        finding: None,
    };

    /// A card of the network plan came.
    NETWORK_MANAGER_CARD_CAME = {
        id: "network-manager-card-came",
        message_id: 0xf726_983f_a7d8_4c68_b04a_8324_8628_1423,
        kind: Information,
        category: Build,
        title: "A card of the network plan came",
        explanation: "A card the Network Manager said was not there came, and is made as the \
                      plan says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The Network Manager could not read the kernel.
    NETWORK_MANAGER_KERNEL_UNREAD = {
        id: "network-manager-kernel-unread",
        message_id: 0xd2a8_2804_a91f_4371_bff3_aa81_4a3b_7fb1,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager could not read the kernel",
        explanation: "A look at the kernel's links, addresses, routes, rules, bridge VLANs or \
                      devices failed, or an answer could not be read; nothing was written on it. \
                      The look is made again after a second, doubling to a minute; the entry \
                      counts the answers that could not be read since the start.",
        remedy: "A look that keeps failing is a fault of the kernel or of the version: report it \
                 with the entry.",
        finding: None,
    };

    /// The Network Manager stopped keeping the network.
    NETWORK_MANAGER_STOPPED = {
        id: "network-manager-stopped",
        message_id: 0x35cf_950c_1498_4761_bee7_39dd_81dc_a740,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager stopped keeping the network",
        explanation: "What the service waits on -- the kernel's announcements, its sockets -- \
                      cannot be waited for any more, and the service ends with an error: the \
                      network stays as the kernel holds it, and systemd starts the service again \
                      by its unit.",
        remedy: "Read the cause; a service that ends again and again is a fault to report.",
        finding: None,
    };

    /// A way out keeps the kernel's congestion control.
    NETWORK_MANAGER_CONGESTION = {
        id: "network-manager-congestion",
        message_id: 0xdab3_bd82_b427_4af9_bd4d_027e_0375_e0f5,
        kind: Operational,
        category: Reliability,
        title: "A way out keeps the kernel's congestion control",
        explanation: "The ways out's default routes are to name the congestion control the \
                      network plan names, and the kernel refused it on a route -- it has not \
                      loaded its module and could not load it --: every route that names it is \
                      written with the kernel's default for the rest of the run. Said once.",
        remedy: "Nothing to do on the machine; a kernel of the image that cannot load the module \
                 is a fault of the version.",
        finding: None,
    };

    /// The network plan cannot be read.
    NETWORK_MANAGER_PLAN_UNREAD = {
        id: "network-manager-plan-unread",
        message_id: 0xb354_adf6_86e0_47af_b406_cc28_c6fd_eb65,
        kind: Operational,
        category: Reliability,
        title: "The network plan cannot be read",
        explanation: "The network plan the image carries cannot be read, or does not hold \
                      together; the service ends and writes nothing.",
        remedy: "A plan the build wrote that does not read is a fault of the version: report it, \
                 and fall back to the version before.",
        finding: None,
    };

    /// The Network Manager cannot draw a new lineage.
    NETWORK_MANAGER_LINEAGE = {
        id: "network-manager-lineage",
        message_id: 0xb618_fbcd_5bcd_4324_b9e1_5720_5df4_2181,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager cannot draw a new lineage",
        explanation: "A new lineage of the model -- the line its generations are numbered on, \
                      which subscribers read a break by -- cannot be drawn from the system's \
                      randomness. Where one was to follow another, the one numbered after it is \
                      taken, which subscribers read as a break all the same; at the start, the \
                      service ends.",
        remedy: "A system that gives no randomness is a fault to report.",
        finding: None,
    };

    /// The Network Manager took up its model across a restart.
    NETWORK_MANAGER_MODEL_TAKEN_UP = {
        id: "network-manager-model-taken-up",
        message_id: 0xa814_5078_2866_4d37_96e7_7795_daf1_4ee4,
        kind: Information,
        category: Build,
        title: "The Network Manager took up its model across a restart",
        explanation: "The model kept in systemd's file-descriptor store across a restart of the \
                      service was taken up at the generation and lineage the entry names: no \
                      lease, enforcement element or joined profile was lost.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A model kept across a restart was refused.
    NETWORK_MANAGER_MODEL_REFUSED = {
        id: "network-manager-model-refused",
        message_id: 0x232b_63d4_0a2f_4adc_98e1_6f6c_1fd1_828f,
        kind: Operational,
        category: Security,
        title: "A model kept across a restart was refused",
        explanation: "Of the models kept across the restart, one was refused or none could be \
                      taken up; where one was taken up beside a refused one, it goes on under a \
                      new lineage, so that subscribers read the break. The entry says why.",
        remedy: "Nothing on the machine; a model this program wrote that it refuses is a fault \
                 to report.",
        finding: None,
    };

    /// The Network Manager's model could not be kept for a restart.
    NETWORK_MANAGER_MODEL_NOT_KEPT = {
        id: "network-manager-model-not-kept",
        message_id: 0xf3b4_b9cf_61e9_4c06_b1a0_db71_4dc4_ed43,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager's model could not be kept for a restart",
        explanation: "The model of the generation the entry names could not be handed to \
                      systemd's file-descriptor store: a restart would take up the one kept \
                      before. The model goes on under a new lineage, so that subscribers read a \
                      break rather than trust what a restart would not keep.",
        remedy: "Read the cause; the store's limit is the unit's.",
        finding: None,
    };

    /// The Network Manager cannot reach the kernel.
    NETWORK_MANAGER_KERNEL_UNREACHABLE = {
        id: "network-manager-kernel-unreachable",
        message_id: 0x06b6_ad49_c297_4133_9820_ddf5_05cc_bf86,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager cannot reach the kernel",
        explanation: "A netlink socket the service needs -- route netlink, the device families, \
                      udev's events -- cannot be made; the service ends and writes nothing.",
        remedy: "A unit or a kernel that refuses the sockets is a fault of the version: report \
                 it.",
        finding: None,
    };

    /// Accounts the Network Manager grants scopes share a uid.
    NETWORK_MANAGER_SHARED_UID = {
        id: "network-manager-shared-uid",
        message_id: 0x9630_ca0f_17b3_4838_922c_346d_f710_5021,
        kind: Operational,
        category: Security,
        title: "Accounts the Network Manager grants scopes share a uid",
        explanation: "Accounts the Network Manager's scope table names share one uid, so no \
                      caller of that uid can be told apart: none of them is granted its scope \
                      over the Varlink interface.",
        remedy: "Give each account its own uid.",
        finding: None,
    };

    /// The Network Manager's Varlink socket cannot be bound.
    NETWORK_MANAGER_SOCKET_UNBOUND = {
        id: "network-manager-socket-unbound",
        message_id: 0xe489_2b43_6da3_480d_8ffd_2cd3_d2a3_fc5f,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager's Varlink socket cannot be bound",
        explanation: "The socket the model is served on cannot be bound; the service ends.",
        remedy: "Read the cause; a runtime directory the unit does not make is a fault of the \
                 version.",
        finding: None,
    };

    /// The firewall's policy table is not loaded.
    NETWORK_MANAGER_UNPROTECTED = {
        id: "network-manager-unprotected",
        message_id: 0x5e3f_6cd6_6d8b_4a2a_a90f_d90a_882f_5af4,
        kind: Operational,
        category: Security,
        title: "The firewall's policy table is not loaded",
        explanation: "The Network Manager writes the network only once the firewall's policy \
                      table is loaded in its namespace, and it is not: no link is brought up \
                      unprotected, and the service ends.",
        remedy: "Read why the firewall's unit did not load its tables; the network comes up once \
                 it does.",
        finding: None,
    };

    /// The persons' network profiles cannot be read.
    NETWORK_MANAGER_PROFILES_UNREAD = {
        id: "network-manager-profiles-unread",
        message_id: 0x5656_9a40_7a1e_4698_a2a5_da09_38a5_f396,
        kind: Operational,
        category: Reliability,
        title: "The persons' network profiles cannot be read",
        explanation: "The directory of the persons' network profiles in the Network Manager's \
                      kept place cannot be read, and none is taken: the persons join their \
                      networks anew.",
        remedy: "Read the cause; the place is the service's alone.",
        finding: None,
    };

    /// A person's network profile is not taken.
    NETWORK_MANAGER_PROFILE_REFUSED = {
        id: "network-manager-profile-refused",
        message_id: 0xb5c9_8e0a_076c_45d6_b3f4_fe78_a76c_f7aa,
        kind: Operational,
        category: Security,
        title: "A person's network profile is not taken",
        explanation: "A profile's file does not read, or the profile it holds touches what the \
                      plan declares: it is not taken, and the person joins its network anew.",
        remedy: "Nothing; the person makes the profile again.",
        finding: None,
    };

    /// A person's network profile cannot be kept.
    NETWORK_MANAGER_PROFILE_NOT_KEPT = {
        id: "network-manager-profile-not-kept",
        message_id: 0x28a4_ae01_cbd3_48f0_a4c0_4790_0eda_e935,
        kind: Operational,
        category: Reliability,
        title: "A person's network profile cannot be kept",
        explanation: "A profile a person made or changed is held, but cannot be written to the \
                      Network Manager's kept place: it lives in memory until the service stops.",
        remedy: "Read the cause: a full or read-only place loses the persons' profiles at the \
                 next start.",
        finding: None,
    };

    /// A checkpoint open as the service stopped was rolled back.
    NETWORK_MANAGER_CHECKPOINT_ROLLED_BACK = {
        id: "network-manager-checkpoint-rolled-back",
        message_id: 0x6d5b_fd64_b94c_446f_ac82_9f0c_ac10_6ec0,
        kind: Operational,
        category: Reliability,
        title: "A checkpoint open as the service stopped was rolled back",
        explanation: "A checkpoint of the persons' profiles was open as the service stopped; at \
                      the start it is rolled back: the links are joined as before it, the \
                      profiles as their directory keeps them.",
        remedy: "Nothing; the person makes the change again and confirms it.",
        finding: None,
    };

    /// The persons' network profiles changed.
    NETWORK_MANAGER_PROFILES_CHANGED = {
        id: "network-manager-profiles-changed",
        message_id: 0x7e57_ba0d_f27e_423a_bd3c_f112_5e10_5d57,
        kind: Information,
        category: Build,
        title: "The persons' network profiles changed",
        explanation: "What the persons' layer came to: a checkpoint confirmed or rolled back, a \
                      card that has a carrier joined by itself with its profile, a card gone and \
                      what was joined on it left.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The firewall's writer has not acknowledged a generation.
    NETWORK_MANAGER_BARRIER_UNACKNOWLEDGED = {
        id: "network-manager-barrier-unacknowledged",
        message_id: 0xadc2_6ce9_ab56_4b0e_8795_d266_5bde_353b,
        kind: Operational,
        category: Security,
        title: "The firewall's writer has not acknowledged a generation",
        explanation: "The firewall's writer did not acknowledge the generation of enforcement \
                      the Network Manager waits for within its wait. Where the transaction \
                      tightens, nothing is loosened and nothing new goes up until it does, and \
                      the wait doubles; where it loosens, the firewall stays tighter than \
                      intended.",
        remedy: "Read why the firewall's writer does not answer.",
        finding: None,
    };

    /// A link's engine ended.
    NETWORK_MANAGER_ENGINE_ENDED = {
        id: "network-manager-engine-ended",
        message_id: 0x281a_9f22_8a80_48a1_95ff_b8e2_411a_1535,
        kind: Information,
        category: Build,
        title: "A link's engine ended",
        explanation: "The engine of a link -- its DHCP client, its LLDP listener, or the \
                      dialler of a PPPoE line over it, which the entry's text names by its \
                      network -- ended or broke its interface, the link ATOMOS_LINK and the \
                      network on it ATOMOS_NETWORK; another is started after waits that grow \
                      from a second to a minute, and what it told is taken back until it tells \
                      again. A line's next engine takes up the session the kernel still \
                      carries, and dials anew where it carries none.",
        remedy: "Nothing, unless it ends again and again: then report it with the entry.",
        finding: None,
    };

    /// A link's engine serves again.
    NETWORK_MANAGER_ENGINE_SERVES = {
        id: "network-manager-engine-serves",
        message_id: 0x7606_31f4_5d47_4416_a8f6_e74f_bec7_ea7d,
        kind: Information,
        category: Build,
        title: "A link's engine serves again",
        explanation: "A link's engine that ended was started again and answers: the engine of \
                      the link ATOMOS_LINK, on the network ATOMOS_NETWORK, or of the PPPoE line \
                      over it the entry's text names.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A PPPoE line has a session.
    NETWORK_MANAGER_LINE_SESSION = {
        id: "network-manager-line-session",
        message_id: 0xc054_d9c1_447d_421c_b358_6668_9af1_c460,
        kind: Information,
        category: Build,
        title: "A PPPoE line has a session",
        explanation: "The engine of a PPPoE line, dialled over the link ATOMOS_LINK, was given \
                      a session by a concentrator, and the reconciler connected it to the \
                      line's unit in the kernel. The entry's text names the line by its \
                      network, the session's identifier and the concentrator's name.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A PPPoE line carries IPv4.
    NETWORK_MANAGER_LINE_IPV4 = {
        id: "network-manager-line-ipv4",
        message_id: 0xf637_d7a8_3fd7_49c6_82a8_f560_dc64_a822,
        kind: Information,
        category: Build,
        title: "A PPPoE line carries IPv4",
        explanation: "The session of a PPPoE line, dialled over the link ATOMOS_LINK, agreed \
                      on IPv4, and the line's unit passes it. The entry's text names the line \
                      by its network, never its address, the provider's, which tells where the \
                      line is. Its concentrator is offered first by each next engine of the \
                      line.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A PPPoE line's session ended.
    NETWORK_MANAGER_LINE_SESSION_ENDED = {
        id: "network-manager-line-session-ended",
        message_id: 0xf020_d978_18ea_4c2e_bea0_7bf9_0a09_80d2,
        kind: Operational,
        category: Reliability,
        title: "A PPPoE line's session ended",
        explanation: "The session of a PPPoE line, dialled over the link ATOMOS_LINK, ended -- \
                      asked to stop, ended by its concentrator, refused in discovery or in \
                      proving who it is, or no longer answered. The entry's text names the \
                      line by its network, why it ended, and when it is dialled again -- \
                      after a wait that grows while it keeps ending --, or that it is not, \
                      where its engine was asked to stop.",
        remedy: "Where it ends again and again, read why: an account or password the provider \
                 refuses, or a method of proving who it is the configuration does not admit.",
        finding: None,
    };

    /// A PPPoE line's engine noted what its concentrator does.
    NETWORK_MANAGER_LINE_NOTICE = {
        id: "network-manager-line-notice",
        message_id: 0xb928_f744_0701_4705_8442_66b5_d439_59f5,
        kind: Information,
        category: Build,
        title: "A PPPoE line's engine noted what its concentrator does",
        explanation: "The engine of a PPPoE line, dialled over the link ATOMOS_LINK, noted \
                      something its concentrator does that changes nothing of the session: a \
                      session left behind ended, a refusal in discovery, echoes rejected or \
                      unanswered, a larger payload not had, IPv6 offered and refused, or the \
                      concentrator's identification or time remaining. The entry's text names \
                      the line by its network and what was noted.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The kernel refused a step of a PPPoE line.
    NETWORK_MANAGER_LINE_STEP_REFUSED = {
        id: "network-manager-line-step-refused",
        message_id: 0x0f2b_2090_4005_4ada_a320_200e_6db9_38df,
        kind: Operational,
        category: Reliability,
        title: "The kernel refused a step of a PPPoE line",
        explanation: "The kernel refused a step the reconciler took for a PPPoE line dialled \
                      over the link ATOMOS_LINK -- connecting its session to its unit, the \
                      unit's MRU or MTU, passing or dropping IPv4, or closing its session -- \
                      with its reason. Where the line's engine told what asked for the step, \
                      the engine is ended, since the line would go on as if the kernel carried \
                      what it does not; the next takes up what the kernel still carries. The \
                      entry's text names the line by its network, the step and the reason.",
        remedy: "Read the kernel's reason. A refusal that lasts is a kernel without PPP or \
                 PPPoE, or a card that cannot carry the session: report it with the entry.",
        finding: None,
    };

    /// systemd's store did not take what a PPPoE line keeps.
    NETWORK_MANAGER_LINE_NOT_KEPT = {
        id: "network-manager-line-not-kept",
        message_id: 0xbbec_b23f_1867_4e3d_902f_2676_52bf_b031,
        kind: Operational,
        category: Reliability,
        title: "systemd's store did not take what a PPPoE line keeps",
        explanation: "The reconciler keeps a PPPoE line's unit, its session's socket and the \
                      record of its next engine's call in systemd's store of descriptors, so \
                      that a restart resumes the session without a dial; systemd did not take \
                      one of them, or did not let go of what is no line any more. The line \
                      goes on without it: a restart finds what was kept before, and dials anew \
                      where that is no session the kernel carries. ATOMOS_LINK names the link \
                      the line is dialled over, where it is one of the plan's; the entry's \
                      text names the line and the reason.",
        remedy: "Where it lasts, read whether the unit grants the store (FileDescriptorStoreMax=) \
                 and whether systemd's notification socket is reachable.",
        finding: None,
    };

    /// What a restart kept of a PPPoE line's session could not be read.
    NETWORK_MANAGER_LINE_RECORD_UNREAD = {
        id: "network-manager-line-record-unread",
        message_id: 0xa51e_a760_bb03_4dd6_8b00_abd8_8a20_6b32,
        kind: Operational,
        category: Reliability,
        title: "What a restart kept of a PPPoE line's session could not be read",
        explanation: "The record a restart found kept for a PPPoE line, dialled over the link \
                      ATOMOS_LINK, could not be read: the line's unit is taken up without the \
                      session the record named, and its next engine dials anew. The entry's \
                      text names the line by its network and why the record does not read.",
        remedy: "Nothing: the line is dialled anew. A record that never reads after a restart \
                 is a fault of the version to report.",
        finding: None,
    };

    /// A PPPoE line's kept unit could not be taken up.
    NETWORK_MANAGER_LINE_UNIT_MADE_ANEW = {
        id: "network-manager-line-unit-made-anew",
        message_id: 0x33ea_6538_bfb0_420f_b955_abbf_20a9_5c3a,
        kind: Operational,
        category: Reliability,
        title: "A PPPoE line's kept unit could not be taken up",
        explanation: "The unit a restart found kept for a PPPoE line, dialled over the link \
                      ATOMOS_LINK, could not be taken up by the kernel, with its reason: a new \
                      unit is made, and the line is dialled anew. The entry's text names the \
                      line by its network and the reason.",
        remedy: "Nothing: the line is dialled anew.",
        finding: None,
    };

    /// A PPPoE line was taken up as a restart kept it.
    NETWORK_MANAGER_LINE_TAKEN_UP = {
        id: "network-manager-line-taken-up",
        message_id: 0x4f57_d9e4_ecad_4d6d_8642_6ce8_55ad_56ff,
        kind: Information,
        category: Build,
        title: "A PPPoE line was taken up as a restart kept it",
        explanation: "A restart of the Network Manager found a PPPoE line's unit kept in \
                      systemd's store, and its session where the kernel still carries it, and \
                      took them up: the line's next engine, over the link ATOMOS_LINK, resumes \
                      the session in place of a dial. The entry's text names the line by its \
                      network, and the session's identifier where one was taken up.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What a restart kept of a line no longer planned was let go.
    NETWORK_MANAGER_LINE_LET_GO = {
        id: "network-manager-line-let-go",
        message_id: 0x0fc3_5873_d03e_4f1e_944f_1942_64da_325e,
        kind: Information,
        category: Build,
        title: "What a restart kept of a line no longer planned was let go",
        explanation: "A restart of the Network Manager found kept in systemd's store what is no \
                      PPPoE line of the network plan -- a line the plan no longer dials -- and \
                      let it go, taking it out of the store: the kernel ends its session as the \
                      last descriptor of it closes. The entry's text names what was kept.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A message of udev's of the cards cannot be read.
    NETWORK_MANAGER_CARD_EVENT_UNREAD = {
        id: "network-manager-card-event-unread",
        message_id: 0x5ee6_cac4_0562_4432_9d52_4fe7_3289_c987,
        kind: Operational,
        category: Reliability,
        title: "A message of udev's of the cards cannot be read",
        explanation: "A message of udev's about the network cards, from root, could not be read; \
                      the links are read again in its place, so nothing is missed. Said once a \
                      kind of refusal.",
        remedy: "Nothing, unless it repeats: a udev of the image that writes what the reader \
                 refuses is a fault of the version.",
        finding: None,
    };

    /// What the hardware enumerated cannot be read.
    NETWORK_MANAGER_ENUMERATION_UNREAD = {
        id: "network-manager-enumeration-unread",
        message_id: 0x31ee_a003_541a_45f0_acb2_5147_79e4_8e79,
        kind: Operational,
        category: Reliability,
        title: "What the hardware enumerated cannot be read",
        explanation: "A card of the plan is not there, and what the hardware enumerated -- its \
                      buses' network controllers and their drivers -- could not be read, so \
                      each card not there is judged absent (network-manager-card-missing) \
                      rather than coming.",
        remedy: "Nothing, unless it repeats: the Network Manager's view of the buses is a \
                 fault of the version.",
        finding: None,
    };

    /// A call to the Network Manager was refused.
    NETWORK_MANAGER_CALL_REFUSED = {
        id: "network-manager-call-refused",
        message_id: 0x4dba_0003_304a_4f75_8a9c_9e43_3c4e_443c,
        kind: Operational,
        category: Security,
        title: "A call to the Network Manager was refused",
        explanation: "A call over the Network Manager's Varlink interface that asks no answer \
                      was refused, with why: it does not read, or asks what its caller's scope \
                      does not grant.",
        remedy: "Nothing, unless the caller is one of the machine's own: then report it.",
        finding: None,
    };

    /// A connection to the Network Manager was refused.
    NETWORK_MANAGER_CONNECTION_REFUSED = {
        id: "network-manager-connection-refused",
        message_id: 0x7bc5_da22_35c3_403b_9549_7474_73cb_d837,
        kind: Operational,
        category: Security,
        title: "A connection to the Network Manager was refused",
        explanation: "A connection to the Network Manager's Varlink socket was refused: its \
                      caller could not be named, or holds as many connections as an account may.",
        remedy: "Nothing, unless the caller is one of the machine's own.",
        finding: None,
    };

    /// A connection to the Network Manager was ended.
    NETWORK_MANAGER_CONNECTION_ENDED = {
        id: "network-manager-connection-ended",
        message_id: 0x2fb7_a0fa_ec06_438f_8416_f7c8_108e_40d2,
        kind: Operational,
        category: Security,
        title: "A connection to the Network Manager was ended",
        explanation: "The Network Manager ended a caller's connection, with why: it asked past \
                      what it may, or broke the protocol.",
        remedy: "Nothing, unless the caller is one of the machine's own.",
        finding: None,
    };

    /// The Network Manager's Wi-Fi driver could not do what it was asked.
    NETWORK_MANAGER_WIFI = {
        id: "network-manager-wifi",
        message_id: 0xcbc6_3cf4_f99b_4bc6_97c2_450d_c35c_0e0d,
        kind: Operational,
        category: Reliability,
        title: "The Network Manager's Wi-Fi driver could not do what it was asked",
        explanation: "The Network Manager's driver of `wpa_supplicant` could not do what the \
                      service asked of a wireless card, or what the card's station told could \
                      not be taken; the entry says which.",
        remedy: "Read the cause; a station that does not answer is restarted by its unit.",
        finding: None,
    };

    /// A wireless card joined a network.
    NETWORK_MANAGER_WIFI_JOINED = {
        id: "network-manager-wifi-joined",
        message_id: 0xd037_3491_8ff2_44a1_99b0_aaf9_7d54_1efa,
        kind: Information,
        category: Build,
        title: "A wireless card joined a network",
        explanation: "The wireless card ATOMOS_LINK names joined a network: its keys are agreed, \
                      and traffic may flow. The entry says how the network is secured, never \
                      which network it is -- neither its name nor its access point's address, \
                      in its text or in any field: a network a card joined says where the \
                      machine, and the person with it, was (decision 0160).",
        remedy: "Nothing.",
        finding: None,
    };

    /// A wireless card moved to another access point of its network.
    NETWORK_MANAGER_WIFI_ROAMED = {
        id: "network-manager-wifi-roamed",
        message_id: 0x719b_66f5_8ecf_4db8_b3af_40f2_5b0a_1099,
        kind: Information,
        category: Build,
        title: "A wireless card moved to another access point of its network",
        explanation: "The wireless card ATOMOS_LINK names moved to another access point of the \
                      network it had joined, and kept its address there. Neither the network \
                      nor either access point is named (decision 0160).",
        remedy: "Nothing.",
        finding: None,
    };

    /// A wireless card lost its network.
    NETWORK_MANAGER_WIFI_LOST = {
        id: "network-manager-wifi-lost",
        message_id: 0x0870_8fa2_73de_488e_a937_b5db_c74a_5e2b,
        kind: Operational,
        category: Reliability,
        title: "A wireless card lost its network",
        explanation: "The wireless card ATOMOS_LINK names was disconnected from the network it \
                      had joined for longer than a short disconnection's grace: the network is \
                      lost, and looked for again. The network is not named (decision 0160).",
        remedy: "Where it recurs, move nearer to the network's access points, or ask whoever \
                 runs the network.",
        finding: None,
    };

    /// A wireless card's radio is off.
    NETWORK_MANAGER_WIFI_RADIO_OFF = {
        id: "network-manager-wifi-radio-off",
        message_id: 0xf54d_d580_fbb6_4cb8_b100_adb5_fa70_db71,
        kind: Operational,
        category: Reliability,
        title: "A wireless card's radio is off",
        explanation: "The radio of the wireless card ATOMOS_LINK names is switched off, by a \
                      key, a switch or a setting: it joins nothing until it is on again.",
        remedy: "Switch the radio on where the card is to join a network.",
        finding: None,
    };

    /// A network a wireless card is to join asks for a passphrase, and
    /// none is known.
    NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED = {
        id: "network-manager-wifi-passphrase-needed",
        message_id: 0x8f07_0589_3e87_49b4_8cad_c784_253e_3748,
        kind: Operational,
        category: Security,
        title: "A network a wireless card is to join asks for a passphrase, and none is known",
        explanation: "The network the wireless card ATOMOS_LINK names is to join asks for a \
                      passphrase, and its profile holds none: it is not joined until one is \
                      given. The network is not named (decision 0160).",
        remedy: "Give the network's passphrase.",
        finding: None,
    };

    /// A network a wireless card is to join refused its passphrase.
    NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED = {
        id: "network-manager-wifi-passphrase-refused",
        message_id: 0xe525_a8cd_baf7_44a5_aa44_c69e_d46a_ef52,
        kind: Operational,
        category: Security,
        title: "A network a wireless card is to join refused its passphrase",
        explanation: "The network the wireless card ATOMOS_LINK names is to join refused the \
                      passphrase its profile holds twice in a row: a new one is needed. It is \
                      tried again after a wait that doubles, until a new one is given. The \
                      network is not named (decision 0160).",
        remedy: "Give the network's passphrase anew.",
        finding: None,
    };

    /// A network a wireless card is to join cannot be joined as its
    /// profile asks.
    NETWORK_MANAGER_WIFI_UNJOINABLE = {
        id: "network-manager-wifi-unjoinable",
        message_id: 0x8518_716d_12dc_40b5_8ab8_fee8_f8c6_8597,
        kind: Operational,
        category: Reliability,
        title: "A network a wireless card is to join cannot be joined",
        explanation: "The network the wireless card ATOMOS_LINK names is to join cannot be \
                      joined as its profile asks, and the entry says why -- among the \
                      reasons, its security is one atomos refuses, it authenticates by IEEE \
                      802.1X, it offers no SAE where SAE alone joins it, it asks for no \
                      passphrase where its profile holds one, no access point of it is in range, \
                      or it was not joined within a minute of being asked. It is said once until \
                      the reason changes. The network is not named (decision 0160).",
        remedy: "Read the reason: a network that offers only what atomos refuses is to be \
                 secured anew by whoever runs it.",
        finding: None,
    };

    /// The Network Manager was started wrongly or cannot start.
    NETWORK_MANAGER_START_REFUSED = {
        id: "network-manager-start-refused",
        message_id: 0x04e8_c896_aa4d_44f6_8db7_1795_db2f_5063,
        kind: Operational,
        category: Security,
        title: "The Network Manager was started wrongly or cannot start",
        explanation: "The program was started with words none of its units starts it with, and \
                      ends; or what systemd handed it at its start cannot be taken, and it starts \
                      without the model a restart kept. The entry says which.",
        remedy: "Where a unit of the image started it so, the units and the program disagree: a \
                 fault of the version to report.",
        finding: None,
    };

    /// The resolver forgot what it learnt while a way out was gone.
    NETWORK_MANAGER_RESOLVER_TOLD = {
        id: "network-manager-resolver-told",
        message_id: 0x76a6_0af6_3f55_4034_988d_53a5_0587_f684,
        kind: Information,
        category: Build,
        title: "The resolver forgot what it learnt while a way out was gone",
        explanation: "A way out came up again -- its network configured once more, or given \
                      another network's lease -- and the Network Manager told the machine's \
                      resolver, over atomos's own client of Unbound's control socket, to forget \
                      what it learnt while the way was gone: the servers it counted out of \
                      reach, the requests still waiting, the failed and the unvalidated answers \
                      (decision 0313, roadmap M5.248). Unbound took every command. The entry's \
                      text names the ways out.",
        remedy: "Nothing: names are answered again as soon as the world answers.",
        finding: None,
    };

    /// The resolver refused, or did not answer, what a way out's return told it.
    NETWORK_MANAGER_RESOLVER_REFUSED = {
        id: "network-manager-resolver-refused",
        message_id: 0xec71_5488_b11c_4a95_8e94_5a84_5389_9e63,
        kind: Operational,
        category: Reliability,
        title: "The resolver refused, or did not answer, what a way out's return told it",
        explanation: "A way out came up again and the Network Manager told the machine's \
                      resolver to forget what it learnt while the way was gone, but Unbound \
                      refused one command -- the entry names it and Unbound's words -- or did not \
                      answer one within its bound, after which nothing more was told. What it \
                      kept, it forgets by its own timers: names may fail for up to the time \
                      REQ-UNBOUND-19 bounds.",
        remedy: "Where it refused a command, the resolver and the Network Manager disagree on \
                 Unbound's control protocol: a fault of the version to report. Where it did not \
                 answer, see whether Unbound runs and answers on its control socket.",
        finding: None,
    };
}
