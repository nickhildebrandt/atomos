// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-network-manager, the network manager (decision
//! 0121): what each pass over the kernel did and found, the cards and the
//! departures it met, what it keeps across a restart, the calls on its
//! socket, and its links' engines. No message carries a name a person asked
//! of DNS, the name of a wireless network (its SSID) or a passphrase, in
//! its text or a field of its own: they are what a person did, not how the
//! network stands.

use super::Message;
use super::declaration::messages;

messages! {
    // The service: src/program.rs, src/server.rs, src/transaction.rs,
    // src/hosting, src/profile/layer.rs.

    /// A pass wrote to the kernel, and the kernel took the write.
    WRITE_APPLIED = Message {
        id: 0xd3b6_07c6_c7e1_b4b6_52a6_8457_0101_ec1f,
        name: "network-manager-write-applied",
        subject: "The network manager changed the kernel's network as the plan says",
        explanation: "atomos-network-manager wrote one change to the kernel's links, \
                      addresses, routes, rules, offloads, regulatory domain or radio switches, \
                      to bring them to what the network plan and the facts it learnt intend, \
                      and the kernel took it. The entry says the write, such as making a bond \
                      or adding an address to a link.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// The kernel refused a write of a pass.
    WRITE_REFUSED = Message {
        id: 0xcb8f_dd4f_1b95_968e_8b70_7d93_133f_358c,
        name: "network-manager-write-refused",
        subject: "The kernel refused a write of the network manager",
        explanation: "atomos-network-manager asked the kernel for a change the network plan \
                      intends, and the kernel refused it: what depends on it is not made, and \
                      the pass is made again after a second, then ever later, a minute at \
                      most. Said once while the refusal lasts; the entry says the write and \
                      what the kernel said.",
        remedy: "See what the kernel said: a link of the plan's name of another kind, an \
                 address another holds, a module not loaded. Where the plan asks what the \
                 machine cannot do, mend the plan.",
        finding: None,
    };

    /// Something the plan intends cannot be made, as another holds it.
    CONFLICT = Message {
        id: 0x26ae_ef58_3d6e_bfe4_771e_124b_73e9_d133,
        name: "network-manager-conflict",
        subject: "What the network plan intends conflicts with what the kernel holds",
        explanation: "The kernel holds something another made where the network plan \
                      intends something of its own: a link of the plan's name of another kind, \
                      a route or a rule under the same key, an address at another length, or \
                      an address another node of the network holds too. The network manager \
                      leaves it as it is and does not make what the plan intends there. Said \
                      once while it lasts; the entry says what conflicts.",
        remedy: "Take away what another made, or mend the plan so that it intends \
                 something else; the network manager makes what the plan intends once the \
                 place is free.",
        finding: None,
    };

    /// Something the plan intends waits for a link to be there as
    /// intended.
    WAITING = Message {
        id: 0x2f57_8758_1b1b_a99f_06d0_9e89_4e29_5408,
        name: "network-manager-waiting",
        subject: "Part of the network plan waits for a link",
        explanation: "Something the network plan intends -- an address, a route, a member of \
                      a bond or bridge -- waits for the link it is on to be there as intended, \
                      and is made once it is. Said once while it waits; the entry says what \
                      waits and for what.",
        remedy: "Nothing, where the link comes by itself. Where it never does, see the \
                 entries said of that link.",
        finding: None,
    };

    /// Something the plan intends is not there to be written.
    NOT_THERE = Message {
        id: 0x4dba_c42f_b68e_97b1_834a_a555_6311_a636,
        name: "network-manager-not-there",
        subject: "Part of the network plan is not there to be made",
        explanation: "Something the network plan intends cannot be written, as the link it \
                      is on is not there. Every other part of the plan is made all the same, \
                      and this one once its link comes. Said once while it is not there; the \
                      entry says what.",
        remedy: "See whether the link is to come: a card plugged in later, a link another \
                 program makes.",
        finding: None,
    };

    /// A link's driver cannot change an offload, or keeps it though asked.
    OFFLOAD_KEPT = Message {
        id: 0x5b49_7362_d417_d437_b9d5_2445_96b2_69cb,
        name: "network-manager-offload-kept",
        subject: "A link's driver keeps an offload other than the plan asks",
        explanation: "The network plan asks for an offload of a link's card on or off, and \
                      the card's driver cannot change it, or kept it as it was though it said \
                      it can. The network manager does not ask again; what was asked of the \
                      offload is weakened, and nothing else is kept from being ready. Said \
                      once while it lasts; the entry names the link and the offload.",
        remedy: "Where the offload matters, use a card whose driver changes it, or mend \
                 the plan to ask what the driver does.",
        finding: None,
    };

    /// The radios' soft block stays apart from what was asked.
    RADIOS_UNSWITCHED = Message {
        id: 0x5ca8_4880_0d0e_c167_a518_419d_4d73_8cfc,
        name: "network-manager-radios-unswitched",
        subject: "A kind of radio stays blocked or let go against what was asked",
        explanation: "The network manager asked the kernel's radio switches (rfkill) to \
                      block the radios of a kind by software, or let them go, and their soft \
                      block stays as it was: a driver refused it. It is not asked again. Said \
                      once while it lasts; the entry says the radios and their block.",
        remedy: "See the driver of the radio's card; a radio that cannot be blocked by \
                 software is blocked by its hardware switch, where it has one.",
        finding: None,
    };

    /// The kernel does not hold the regulatory domain asked for.
    COUNTRY_NOT_HELD = Message {
        id: 0x2f90_5abd_fc99_296e_aefc_f839_771d_61c5,
        name: "network-manager-country-not-held",
        subject: "The kernel does not hold the regulatory domain the plan names",
        explanation: "The network manager asked the kernel for the regulatory domain of the \
                      country the network plan names, and the kernel holds another so far: \
                      its regulatory core takes a country in its own time, and one its \
                      database lacks, never. It is not asked again while the plan names it. \
                      The entry says the country asked for and the one held.",
        remedy: "Nothing, where an entry that it is no longer found follows. Where it \
                 lasts, see whether the kernel's regulatory database has the country.",
        finding: None,
    };

    /// The plan names no country, and the regulatory domain is left.
    COUNTRY_UNNAMED = Message {
        id: 0x08d2_8c76_3372_3b57_89c1_d2ab_dcec_8e66,
        name: "network-manager-country-unnamed",
        subject: "The network plan names no country for the radios",
        explanation: "The machine has the kernel's wireless core, and the network plan names \
                      no country: the kernel's regulatory domain is left as it is, which is \
                      the world's, the most restrictive, unless something else set it. The \
                      entry says the domain the kernel holds.",
        remedy: "Name the machine's country in the network plan, so that its radios use \
                 what the country allows.",
        finding: None,
    };

    /// A finding of the kernel's that was said is no longer found.
    FINDING_ENDED = Message {
        id: 0x1561_2640_c228_2bf3_0bac_d5c5_a1b1_dbf9,
        name: "network-manager-finding-ended",
        subject: "What the kernel could not hold as planned is no longer found",
        explanation: "Something said before as what the kernel cannot hold as the plan has \
                      it -- an offload, the radios' block, the regulatory domain -- is no \
                      longer found: the kernel holds it as planned now, or the plan no longer \
                      asks it. The entry repeats what was said as it began.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// Another changed what the kernel held as planned.
    DEPARTURE_BEGUN = Message {
        id: 0x1ca1_6a2f_83b4_b6f8_cb2b_044c_079a_d604,
        name: "network-manager-departure-begun",
        subject: "The network departs from the plan by another's hand",
        explanation: "Something the kernel held as the network plan has it was changed by \
                      another than the network manager -- by hand, or by another program. \
                      The network manager leaves it as it is and does not write it again until \
                      the service starts again; it keeps nothing from being ready. The entry \
                      says what departs, how, and what waits with it.",
        remedy: "Where the change was meant for a while, nothing. Otherwise undo it, or \
                 restart atomos-network-manager.service, which writes the plan again.",
        finding: None,
    };

    /// A departure from the plan by another's hand ended.
    DEPARTURE_ENDED = Message {
        id: 0x3b2e_7e91_f7ab_5a04_1ac1_fdb8_6e83_0343,
        name: "network-manager-departure-ended",
        subject: "The network no longer departs from the plan",
        explanation: "A departure from the network plan by another's hand ended: the kernel \
                      holds it as planned again, the plan no longer holds it, or the kernel \
                      object it was on is gone and what takes its place is written as planned. \
                      The entry says which.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// A card the plan declares, with a network the machine serves on it,
    /// is not there.
    CARD_MISSING_SERVED = Message {
        id: 0x5975_a360_0785_50b2_e052_8fb1_3c7e_f9fc,
        name: "network-manager-card-missing-served",
        subject: "A card that carries a network the machine serves is not there",
        explanation: "The network plan declares a card by its name, and a network the \
                      machine serves is on it, and the hardware brought no card of that name: \
                      what the machine serves there is not served. Every other link is made \
                      as declared; the card is made as declared once it comes. The entry names \
                      the card.",
        remedy: "See whether the card is plugged in and its driver loaded, and whether the \
                 plan names it as the kernel does.",
        finding: None,
    };

    /// A card the plan declares, carrying no network the machine serves,
    /// is not there.
    CARD_MISSING = Message {
        id: 0x03b4_6926_155e_a9a7_c4ee_7f08_3fe9_12dd,
        name: "network-manager-card-missing",
        subject: "A card the network plan declares is not there",
        explanation: "The network plan declares a card by its name, and the hardware brought \
                      no card of that name. No network the machine serves is on it; every \
                      other link is made as declared, and the card is made as declared once \
                      it comes. The entry names the card.",
        remedy: "Nothing, where the card is plugged in at times. Otherwise see whether its \
                 driver is loaded and the plan names it as the kernel does.",
        finding: None,
    };

    /// A card said not to be there came.
    CARD_CAME = Message {
        id: 0xcf27_f7b8_214d_b48f_f70a_a9a2_a504_2670,
        name: "network-manager-card-came",
        subject: "A card the network plan declares came",
        explanation: "A card said not to be there before came, and is made as the network \
                      plan declares it. The entry names the card.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// A write of the profiles' directory failed.
    PROFILE_UNSTORED = Message {
        id: 0xd76f_c6e9_162c_62f6_1de4_8832_a091_64e8,
        name: "network-manager-profile-unstored",
        subject: "A person's network profile could not be kept in its directory",
        explanation: "A person's network profile was changed, and its file in the profiles' \
                      directory could not be written or taken away: the change holds while \
                      the service runs, and is lost as it stops. The entry names the profile \
                      by the name its person gave it and its owner, and says what failed.",
        remedy: "See the directory /var/lib/atomos-network-manager/profiles and the disk \
                 it is on; the person makes the change again once it can be kept.",
        finding: None,
    };

    /// An engine of a link ended, and is started again after a wait.
    ENGINE_ENDED = Message {
        id: 0x30ad_ec26_bdd3_bb76_68a3_1f87_ce7f_b8b9,
        name: "network-manager-engine-ended",
        subject: "A link's engine ended, and is started again",
        explanation: "The engine that reads a link's neighbours ended, refused its call, \
                      broke its interface or could not be started; what it told of the \
                      link's neighbours is gone. Another is started after a second, then \
                      ever later, half a minute at most. Said once for a run of ends; the \
                      entry names the link and says why.",
        remedy: "Nothing, where an entry that it serves again follows. Where it does not, \
                 see the entries of atomos-network-manager-engine@.service at the same \
                 time.",
        finding: None,
    };

    /// An engine of a link serves again after a run of ends.
    ENGINE_SERVES_AGAIN = Message {
        id: 0x3c6f_5709_3d2b_8abc_6b35_1d40_c480_dbf8,
        name: "network-manager-engine-serves-again",
        subject: "A link's engine serves again",
        explanation: "The engine of a link that had ended answered its call: the link's \
                      neighbours are read again. The entry names the link.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// The kernel could not be read, and the pass is made again later.
    KERNEL_UNREADABLE = Message {
        id: 0x106f_5056_e665_6fca_5976_93b0_f14c_fa69,
        name: "network-manager-kernel-unreadable",
        subject: "The network manager could not read the kernel's network",
        explanation: "A pass of atomos-network-manager could not read the kernel's links, \
                      addresses, routes or rules, or the kernel refused a look: nothing is \
                      written on a look that failed, and the pass is made again after a \
                      second, then ever later, a minute at most. The entry says why, and \
                      counts the answers that could not be read since the start.",
        remedy: "Nothing, where it passes. Where it recurs, see what the kernel said, and \
                 report it to atomos with the entries.",
        finding: None,
    };

    /// The firewall's writer has not acknowledged a generation in time.
    FIREWALL_UNACKNOWLEDGED = Message {
        id: 0x46a3_c939_30f3_5a2f_a9d5_fad2_eef0_7af3,
        name: "network-manager-firewall-unacknowledged",
        subject: "The firewall's writer has not acknowledged a change in time",
        explanation: "The network manager publishes a change of the enforcement to the \
                      firewall's writer, and waits for it to acknowledge the generation that \
                      carries it. It has not, in time: where the change tightens, nothing is \
                      loosened and nothing new goes up until it does, and the wait is made \
                      again, ever longer; where it loosens, the firewall stays tighter than \
                      intended. The entry says the generation and the wait.",
        remedy: "See whether the firewall's writer runs, and its entries at the same \
                 time.",
        finding: None,
    };

    /// A checkpoint of a person's profiles was confirmed.
    CHECKPOINT_CONFIRMED = Message {
        id: 0xf5c9_1efa_2251_bf5c_6a08_92d0_57c1_5efb,
        name: "network-manager-checkpoint-confirmed",
        subject: "A checkpoint of the network profiles was confirmed",
        explanation: "A person confirmed the checkpoint they took before changing the \
                      network's profiles: what changed under it is kept. The entry says the \
                      checkpoint's number.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// A checkpoint of a person's profiles was rolled back.
    CHECKPOINT_ROLLED_BACK = Message {
        id: 0xc86e_f064_781e_5d80_358a_480e_0f7b_52aa,
        name: "network-manager-checkpoint-rolled-back",
        subject: "A checkpoint of the network profiles was rolled back",
        explanation: "The checkpoint taken before a change of the network's profiles was \
                      rolled back, as asked or as its time ran out unconfirmed: the profiles \
                      and what is joined are as they were before it. The entry says the \
                      checkpoint's number and why.",
        remedy: "Nothing, where it was asked. Where its time ran out, the change it guarded \
                 may have cut the person off: see what it was before making it again.",
        finding: None,
    };

    /// A card that had a profile joined on it is gone.
    PROFILE_LEFT_WITH_CARD = Message {
        id: 0x8c44_b359_46a5_f720_6321_855a_ca6c_14ee,
        name: "network-manager-profile-left-with-card",
        subject: "A card left, and what was joined on it is left",
        explanation: "A card the network plan does not declare, with a wired profile joined \
                      on it, is gone: the profile is left. The entry names the card.",
        remedy: "Nothing needs doing; it is joined again when the card comes back with a \
                 carrier.",
        finding: None,
    };

    /// A card with a carrier had a profile joined by itself.
    PROFILE_JOINED_BY_ITSELF = Message {
        id: 0xf284_468c_3da2_a452_14fc_f037_b24a_936b,
        name: "network-manager-profile-joined-by-itself",
        subject: "A card with a carrier had a profile joined by itself",
        explanation: "A card the network plan does not declare has a carrier and nothing \
                      joined on it, and a wired profile that joins it by itself -- a person's, \
                      or one made for the card -- is joined on it. The entry names the card, \
                      and the profile by the name its person gave it and its owner.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// The model could not be kept for a restart.
    MODEL_UNKEPT = Message {
        id: 0x4533_7fd7_d40d_9097_98e2_dcfd_faf9_ba1b,
        name: "network-manager-model-unkept",
        subject: "The network manager's model could not be kept for a restart",
        explanation: "atomos-network-manager keeps its model -- the leases learnt, the \
                      enforcement asked for -- in systemd's file descriptor store, so that a \
                      restart takes it up, and could not keep the last generation: a restart \
                      would take up an older one. The model goes on under a new lineage, so \
                      that its subscribers read a break. The entry says the generation and \
                      what failed.",
        remedy: "See what systemd said of the unit's file descriptor store at the same \
                 time.",
        finding: None,
    };

    /// No new lineage could be drawn, and the next was numbered.
    LINEAGE_NUMBERED = Message {
        id: 0x030d_cbbd_002e_82bc_7f77_baf4_20a3_5ad0,
        name: "network-manager-lineage-numbered",
        subject: "No new lineage could be drawn for the network manager's model",
        explanation: "The network manager draws a random lineage for its model where what a \
                      restart takes up may be behind what subscribers saw, and could not draw \
                      one: the one numbered after the old is taken, which subscribers read as \
                      a break all the same. The entry says the old lineage and what failed.",
        remedy: "See whether the kernel's random numbers are available, and report it to \
                 atomos with the entry where it recurs.",
        finding: None,
    };

    /// A call that asked for no reply was refused.
    CALL_REFUSED = Message {
        id: 0xa50f_c80e_e29d_f790_c1a8_81b7_5721_4a7d,
        name: "network-manager-call-refused",
        subject: "A call to the network manager that wants no reply was refused",
        explanation: "A caller of the network manager's socket made a call that asks for no \
                      reply, and it was refused: it names no method of the interface, or a \
                      parameter the method does not take. The caller is told nothing. The \
                      entry names the caller's account and the refusal.",
        remedy: "The caller and the network manager are of different builds, or the \
                 caller's program is at fault: see which program runs as that account.",
        finding: None,
    };

    /// A connection to the model's socket could not be taken.
    CONNECTION_UNTAKEN = Message {
        id: 0xc5f6_4a8e_899d_36d6_82cf_fc97_cc69_b51d,
        name: "network-manager-connection-untaken",
        subject: "A connection to the network manager could not be taken",
        explanation: "A connection to the network manager's socket was accepted, and could \
                      not be held: who connected could not be told, or the table of who may \
                      call does not admit them. It was ended at once. The entry says why.",
        remedy: "Where a program of atomos's was refused, the image and its table are of \
                 different builds: install the machine's image again.",
        finding: None,
    };

    /// A connection was ended at once, as its account holds its most.
    CONNECTION_REFUSED = Message {
        id: 0x463a_ae99_39d2_e529_1ecd_13b9_372b_e117,
        name: "network-manager-connection-refused",
        subject: "A connection to the network manager was refused, as its account holds its most",
        explanation: "An account holds so many connections to the network manager's socket \
                      at most, and the accounts without a row of its table so many together; \
                      one more came and was ended at once. The entry names the account and \
                      its bound.",
        remedy: "See which program of that account opens connections without ending \
                 them.",
        finding: None,
    };

    /// A connection to the model's socket was ended.
    CONNECTION_ENDED = Message {
        id: 0x29da_fda4_c0d3_53d8_c938_6542_fda6_98b6,
        name: "network-manager-connection-ended",
        subject: "The network manager ended a connection",
        explanation: "A connection to the network manager's socket failed, or its caller sent \
                      what the interface does not take -- a reply, a message too long, \
                      descriptors, too much ahead of its answers --, and it was ended. The \
                      entry names the caller's account and says why.",
        remedy: "Nothing, where the caller went away. Where it recurs, the caller's \
                 program is at fault: see which runs as that account.",
        finding: None,
    };

    /// A message on udev's group of the cards' events could not be read.
    CARD_EVENT_UNREADABLE = Message {
        id: 0xe8b7_ef40_2a7a_e554_bc25_18cf_03e3_1553,
        name: "network-manager-card-event-unreadable",
        subject: "An event of udev's about the network cards could not be read",
        explanation: "The network manager hears udev's events of the network cards, and one \
                      of root's could not be read: udev's form departs from what the reader \
                      takes. As it may have been a card's, the kernel's links are read again. \
                      Said once for each kind of refusal; the entry says it.",
        remedy: "udev and the network manager are of different builds: install the \
                 machine's image again, and report it to atomos with the entry where it \
                 recurs.",
        finding: None,
    };

    /// What the service waits on could not be waited for, and it ended.
    UNWAITABLE = Message {
        id: 0x3c3f_c61b_80ad_2d8b_db2c_b7a8_e183_8ac0,
        name: "network-manager-unwaitable",
        subject: "The network manager could not wait, and ended",
        explanation: "atomos-network-manager waits for the kernel's announcements and its \
                      socket's connections together, and one of them could not be waited \
                      for: it ended, and the network is no longer kept until it is started \
                      again. The entry says which and why.",
        remedy: "Restart atomos-network-manager.service where systemd does not. Where it \
                 recurs, report it to atomos with the entry.",
        finding: None,
    };

    /// The kernel's TCP congestion controls could not be read.
    CONGESTION_CONTROLS_UNREAD = Message {
        id: 0xa05d_cd7c_539b_900e_61c2_18e3_3416_64f5,
        name: "network-manager-congestion-controls-unread",
        subject: "The kernel's TCP congestion controls could not be read",
        explanation: "The network plan has a way out, whose default routes name a TCP \
                      congestion control, and the kernel's list of those it has could not be \
                      read: no route names one, and the ways out keep the kernel's default. \
                      The entry names the file and what failed.",
        remedy: "Nothing needs doing for the network to work; the ways out's traffic flows \
                 at the kernel's default. See why the kernel's file cannot be read.",
        finding: None,
    };

    /// The kernel lacks the congestion control the ways out use.
    CONGESTION_CONTROL_MISSING = Message {
        id: 0xb2d5_f17e_0593_686e_8b15_f7ee_b904_7871,
        name: "network-manager-congestion-control-missing",
        subject: "The kernel lacks the TCP congestion control of the ways out",
        explanation: "The network plan has a way out, whose default routes use a TCP \
                      congestion control the kernel has not among those it has, built in or \
                      loaded: the default routes keep the kernel's default. The entry names \
                      the control and those the kernel has.",
        remedy: "The image and its kernel are of different builds, or the control's module \
                 was not loaded before the service: install the machine's image again.",
        finding: None,
    };

    /// The network plan's file could not be read.
    PLAN_UNREAD = Message {
        id: 0x4b72_1361_6942_2d80_4405_21a5_8f17_06eb,
        name: "network-manager-plan-unread",
        subject: "The network plan could not be read",
        explanation: "atomos-network-manager reads the machine's network plan as it starts, \
                      and could not read its file: it did not start, and the network is not \
                      kept. The entry names the file and what failed.",
        remedy: "The plan is the image's: install the machine's image again, or see what \
                 keeps the file from being read.",
        finding: None,
    };

    /// The network plan's file holds no plan the service takes.
    PLAN_REFUSED = Message {
        id: 0x7be0_82d8_6afb_983a_91ce_c3b0_6365_dcbe,
        name: "network-manager-plan-refused",
        subject: "The network plan was refused",
        explanation: "atomos-network-manager read the machine's network plan as it started, \
                      and refused it: it is no plan of the form the service takes, or its \
                      links cannot be made in any order. It did not start, and the network is \
                      not kept. The entry says why.",
        remedy: "The plan is the image's: the image and the program are of different \
                 builds, or the plan was changed by hand. Install the machine's image again.",
        finding: None,
    };

    /// The model kept across a restart was taken up.
    MODEL_TAKEN_UP = Message {
        id: 0x1f4f_f81f_2af1_2e6f_0fe9_c1c6_7db6_b3ac,
        name: "network-manager-model-taken-up",
        subject: "The network manager took up the model it kept across its restart",
        explanation: "atomos-network-manager started again and took up the model it kept in \
                      systemd's file descriptor store: the leases learnt and the enforcement \
                      asked for go on. The entry says its generation and lineage.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// Another model kept across the restart was refused.
    MODEL_BESIDE_REFUSED = Message {
        id: 0xac25_48cd_24f1_a856_1f66_0bc7_80b5_21a1,
        name: "network-manager-model-beside-refused",
        subject: "A model kept across the restart was refused beside the one taken up",
        explanation: "atomos-network-manager took up a model kept across its restart, and \
                      refused another kept beside it, which may have been newer: what \
                      subscribers saw may be lost, so the model goes on under a new lineage, \
                      which they read as a break. The entry says the new lineage.",
        remedy: "Nothing, where it passes. Where it recurs, report it to atomos with the \
                 entries of the service's start.",
        finding: None,
    };

    /// The model kept across the restart was not taken up.
    MODEL_NOT_TAKEN_UP = Message {
        id: 0xcfb4_9cb0_df86_c3ab_c364_ca7b_a8ac_0d6d,
        name: "network-manager-model-not-taken-up",
        subject: "The network manager did not take up the model it kept",
        explanation: "atomos-network-manager started again and could not take up the model it \
                      kept across its restart: it starts from an empty model of a new \
                      lineage, and learns its leases again. The entry says why.",
        remedy: "Nothing, where the network comes back as the plan says. Where it recurs, \
                 report it to atomos with the entry.",
        finding: None,
    };

    /// No lineage could be drawn for the model, and the service ended.
    LINEAGE_UNDRAWN = Message {
        id: 0xfdda_15e0_67e8_e4a9_1a78_af9a_34d5_6dc8,
        name: "network-manager-lineage-undrawn",
        subject: "The network manager could not draw a lineage, and did not start",
        explanation: "atomos-network-manager draws a random lineage for a model it starts \
                      afresh, and could not: it did not start, and the network is not kept. \
                      The entry says what failed.",
        remedy: "See whether the kernel's random numbers are available, and report it to \
                 atomos with the entry.",
        finding: None,
    };

    /// The kernel could not be reached at the start.
    KERNEL_UNREACHABLE = Message {
        id: 0x4ec9_f434_9d26_d819_f355_0f3f_144d_6f79,
        name: "network-manager-kernel-unreachable",
        subject: "The network manager could not reach the kernel, and did not start",
        explanation: "atomos-network-manager opens its netlink sockets to the kernel, udev's \
                      group of the cards' events and the radio switches as it starts, and one \
                      could not be opened: it did not start, and the network is not kept. \
                      The entry says which and why.",
        remedy: "See the unit's limits on descriptors and its capabilities, and report it \
                 to atomos with the entry.",
        finding: None,
    };

    /// Accounts of the scope table share a uid.
    ACCOUNTS_SHARE_UID = Message {
        id: 0x9819_a24c_4424_10b2_3ae7_b6a8_23d7_1136,
        name: "network-manager-accounts-share-uid",
        subject: "Accounts the network manager grants a scope share a uid",
        explanation: "The network manager grants each account of its table its scope by the \
                      account's uid, and found accounts of the table that share one in \
                      /etc/passwd: none of them is granted its scope. The entry names the \
                      accounts and the uid.",
        remedy: "The accounts are the image's: install the machine's image again, and see \
                 who added an account under that uid.",
        finding: None,
    };

    /// The model's socket could not be bound.
    SOCKET_UNBOUND = Message {
        id: 0x23c7_90d8_9d53_ab8d_1cfe_3467_fa5c_34f2,
        name: "network-manager-socket-unbound",
        subject: "The network manager's socket could not be bound, and it did not start",
        explanation: "atomos-network-manager binds the socket its callers reach it on as it \
                      starts, and could not: it did not start, and the network is not kept. \
                      The entry names the socket and what failed.",
        remedy: "See the service's runtime directory, and whether another process holds \
                 the socket.",
        finding: None,
    };

    /// The firewall's policy table is not loaded, so no link is brought
    /// up.
    UNPROTECTED = Message {
        id: 0x2d96_19a5_8baa_d67f_13db_f8c7_fe65_f49c,
        name: "network-manager-unprotected",
        subject: "The firewall's policy is not loaded, and the network manager brings no link up",
        explanation: "atomos-network-manager brings a link up only where the firewall's \
                      policy table protects it, and found the table not loaded, dormant, or \
                      unreadable before its first write: it did not start, and no link is \
                      brought up. The entry says which.",
        remedy: "See why the firewall's policy was not loaded before the network manager \
                 started: the entries of the firewall's writer at the same time.",
        finding: None,
    };

    /// The persons' profiles' directory could not be read.
    PROFILES_UNREAD = Message {
        id: 0x7728_aff8_374e_1505_659f_6615_68ba_6179,
        name: "network-manager-profiles-unread",
        subject: "The persons' network profiles could not be read",
        explanation: "atomos-network-manager reads the persons' network profiles from their \
                      directory as it starts, and could not list it: no profile is taken, \
                      and the persons' own networks are not joined. The entry says what \
                      failed.",
        remedy: "See the directory /var/lib/atomos-network-manager/profiles and the disk \
                 it is on, and restart the service once it reads.",
        finding: None,
    };

    /// A kept profile was not taken, as the plan declares what it joins.
    PROFILE_REFUSED = Message {
        id: 0xbc8f_c764_c0e3_133e_d6a7_8eab_3e29_2380,
        name: "network-manager-profile-refused",
        subject: "A person's network profile is not taken, as the plan declares what it joins",
        explanation: "A profile kept in the persons' directory joins what the network plan \
                      declares -- a link, a wireless network, or a tunnel's address in a \
                      network of the plan's --, which the plan's alone is: it is not taken. \
                      The entry names the profile by the name its person gave it and its \
                      owner, and says what the plan declares, never a wireless network's \
                      name.",
        remedy: "Nothing, where the plan took the network over on purpose; the person's \
                 profile may be forgotten.",
        finding: None,
    };

    /// A kept profile's file could not be read.
    PROFILE_FILE_UNREAD = Message {
        id: 0x6316_a17a_fdb7_0bb8_32d7_5add_fd80_50f6,
        name: "network-manager-profile-file-unread",
        subject: "A person's network profile's file could not be read",
        explanation: "A file in the persons' profiles' directory could not be read, or holds \
                      no profile: it is not taken, and stays as it is. The entry names the \
                      file and says why, never what it holds.",
        remedy: "See the file; where it holds nothing of worth, take it away, and the \
                 person keeps the profile again.",
        finding: None,
    };

    /// A checkpoint open as the service stopped was rolled back at its
    /// start.
    CHECKPOINT_ROLLED_BACK_AT_START = Message {
        id: 0x7e27_1c21_7809_af30_51f1_38c4_202d_fc0b,
        name: "network-manager-checkpoint-rolled-back-at-start",
        subject: "A checkpoint open as the network manager stopped was rolled back",
        explanation: "A person had taken a checkpoint before changing the network's profiles, \
                      and the service stopped before it was confirmed: it is rolled back as \
                      the service starts, the links joined as before it and the profiles as \
                      their directory keeps them. The entry says the checkpoint's number.",
        remedy: "Nothing needs doing; the person makes the change again where it was \
                 meant.",
        finding: None,
    };

    // The links' engines and the start: src/engine/serve.rs, src/main.rs,
    // src/wifi/driver.rs.

    /// What systemd handed the program at its start could not be taken.
    HANDED_UNTAKEN = Message {
        id: 0xe25d_3055_19b4_f6c2_63e7_5bc3_8ce8_1287,
        name: "network-manager-handed-untaken",
        subject: "What systemd handed the network manager could not be taken",
        explanation: "atomos-network-manager could not take the descriptors systemd handed \
                      it at its start: the model of the network it kept across a restart, \
                      or a link's engine's connection. What it keeps is then not known: the \
                      reconciler goes on to serve the plan without what it kept, and an \
                      engine has no connection to serve. The entry says what the system \
                      said.",
        remedy: "Nothing, where the service goes on and its links stand as the plan says. \
                 Where it recurs, see the unit atomos-network-manager.service and what its \
                 file descriptor store holds.",
        finding: None,
    };

    /// The program was started with arguments that name none of its modes.
    ARGUMENTS_UNKNOWN = Message {
        id: 0xe057_b638_eb83_0562_7f8f_82d8_da86_6a1b,
        name: "network-manager-arguments-unknown",
        subject: "The network manager was started in no mode it has",
        explanation: "atomos-network-manager takes no argument as the reconciler, `engine` \
                      as a link's engine and `--version`, and was given others; it did \
                      nothing. The entry says the arguments it was given.",
        remedy: "Start it as the entry says. Where a unit of atomos's started it so, the \
                 image and the program are of different builds: install the machine's \
                 image again.",
        finding: None,
    };

    /// A link's engine was started with no connection, or more than one.
    ENGINE_CONNECTION_UNHANDED = Message {
        id: 0x45d9_da2b_7b22_712d_597a_aa54_01b0_e7ba,
        name: "network-manager-engine-connection-unhanded",
        subject: "A link's engine was started without its one connection",
        explanation: "A link's engine is started by systemd for each connection the \
                      network manager makes to the engines' socket, that connection handed \
                      to it as its one descriptor. This one was handed none, or more than \
                      one, and ended at once without serving a link.",
        remedy: "Nothing, where it was started by hand; an engine runs only as systemd \
                 starts it. Where atomos-network-manager-engine@.service started it, the \
                 unit and its socket are of different builds: install the machine's image \
                 again.",
        finding: None,
    };

    /// An engine's connection could not be put at the descriptor its
    /// filter knows.
    ENGINE_CONNECTION_UNPLACED = Message {
        id: 0x807d_2580_73f1_6fa9_8081_1469_5c82_d436,
        name: "network-manager-engine-connection-unplaced",
        subject: "A link's engine could not hold its connection where it serves it",
        explanation: "A link's engine serves its connection at the one descriptor its \
                      filter of system calls lets it send on, the number systemd handed it \
                      at, and could not put the connection back there. It ended without \
                      serving its link; the network manager starts another. The entry \
                      says the descriptor and what the system said.",
        remedy: "Where it recurs, see the entries of atomos-network-manager before it, \
                 and report it to atomos with them.",
        finding: None,
    };

    /// An engine's connection stood at another descriptor than its
    /// filter knows.
    ENGINE_CONNECTION_MISPLACED = Message {
        id: 0xaa0c_fad0_7f6d_359d_8a2c_74f2_8579_9431,
        name: "network-manager-engine-connection-misplaced",
        subject: "A link's engine was handed its connection at another descriptor",
        explanation: "A link's engine serves its connection only at the descriptor its \
                      filter of system calls lets it send on, and its connection stood at \
                      another: a reply there could not be sent. It ended without serving \
                      its link. The entry says both descriptors.",
        remedy: "Nothing, where it was started by hand. Where systemd started it, the \
                 engine's unit and its program are of different builds: install the \
                 machine's image again.",
        finding: None,
    };

    /// An engine had no call of the network manager's it could serve.
    ENGINE_UNSERVED = Message {
        id: 0x8c89_b6ad_a8fd_1429_66af_d3b4_a65b_9a4a,
        name: "network-manager-engine-unserved",
        subject: "A link's engine had no call it could serve",
        explanation: "A link's engine waits for the network manager's one call, which names \
                      the link it serves, and had none it could serve: a reply came in its \
                      place, the call was refused and the manager told why, none came in \
                      time, or the connection ended or failed first. It ended without \
                      reading its link. The entry says which.",
        remedy: "Nothing, where the network manager was stopped or restarted meanwhile: \
                 it starts another engine for each link it serves. Where it recurs, see \
                 the entries of atomos-network-manager at the same time.",
        finding: None,
    };

    /// A socket handed beside an engine's call could not be put at its
    /// slot.
    ENGINE_SLOT_UNPLACED = Message {
        id: 0x6d3e_e197_93cd_8573_60f8_9722_7a36_b9e8,
        name: "network-manager-engine-slot-unplaced",
        subject: "A link's engine could not place a socket it was handed",
        explanation: "The network manager hands a link's engine the link's sockets beside \
                      its call, each for a slot at the descriptor the engine's filter knows, \
                      and one could not be put there. The engine told the manager it \
                      refuses the call, and ended without reading its link. The entry says \
                      the slot and what the system said, such as too many files open.",
        remedy: "Where it recurs, see the limits of atomos-network-manager-engine@.service \
                 on descriptors, and report it to atomos with the entry.",
        finding: None,
    };

    /// An engine is confined and serves its link.
    ENGINE_SERVING = Message {
        id: 0x8a19_fe2f_9bcc_9200_7d06_b608_c5e2_06e4,
        name: "network-manager-engine-serving",
        subject: "A link's engine serves its link, confined",
        explanation: "A link's engine took the network manager's call, laid its every layer \
                      of confinement -- its limits and its filter of system calls -- and \
                      reads its link from here on: the neighbours the link's switches \
                      announce. The entry names the link.",
        remedy: "Nothing needs doing.",
        finding: None,
    };

    /// An engine's list of system calls could not be made, so it never
    /// ran.
    ENGINE_UNCONFINABLE = Message {
        id: 0x591a_2df6_6946_cb38_fd49_af4b_8ad9_819b,
        name: "network-manager-engine-unconfinable",
        subject: "A link's engine could not be confined, and does not run",
        explanation: "A link's engine reads frames anyone on its link can send, and runs \
                      only within its filter of system calls; the filter could not be made, \
                      so it ended before it read its link, and the link's neighbours are \
                      not known. The entry says why: the list does not read, it names a \
                      call the kernel does not know, or its restrictions were refused.",
        remedy: "The program and the kernel are of different builds: install the \
                 machine's image again, and report it to atomos with the entry where it \
                 recurs.",
        finding: None,
    };

    /// The network manager no longer reads what an engine answers.
    ENGINE_REPLIES_UNREAD = Message {
        id: 0x91d2_3a4a_2293_6fa3_bac5_6c6c_323d_5686,
        name: "network-manager-engine-replies-unread",
        subject: "A link's engine ended as its answers were no longer read",
        explanation: "A link's engine holds what it has not yet sent the network manager up \
                      to a bound, and more was waiting: the manager no longer reads it. The \
                      engine ended, so that a flood of frames on its link cannot make it \
                      hold ever more; the manager starts another.",
        remedy: "Where it recurs, see whether atomos-network-manager is busy or stopped \
                 at the same time, and report it to atomos with its entries.",
        finding: None,
    };

    /// An engine's connection to the network manager failed.
    ENGINE_CONNECTION_FAILED = Message {
        id: 0x367b_fe99_a638_f902_4159_3987_3d77_f860,
        name: "network-manager-engine-connection-failed",
        subject: "A link's engine lost its connection to the network manager",
        explanation: "The connection between a link's engine and the network manager \
                      failed while the engine sent or read, other than by the manager's \
                      ending it. The engine ended; the manager starts another. The entry \
                      says what failed.",
        remedy: "Where it recurs, report it to atomos with the entries of \
                 atomos-network-manager at the same time.",
        finding: None,
    };

    /// The network manager sent an engine a second message.
    ENGINE_SECOND_MESSAGE = Message {
        id: 0x5061_8ae5_914d_dba5_38a6_7717_22d9_1c4b,
        name: "network-manager-engine-second-message",
        subject: "A link's engine was sent a second message, and ended",
        explanation: "A link's engine answers one call on its connection, for as long as \
                      the connection lasts, and was sent another message on it, which it \
                      does not read. It ended; the network manager starts another.",
        remedy: "The network manager and its engines are of different builds: install \
                 the machine's image again.",
        finding: None,
    };

    /// An engine's wait for its connection and its link failed.
    ENGINE_WAIT_FAILED = Message {
        id: 0x876d_aaea_b0a7_3ebd_7602_34c9_ceec_6058,
        name: "network-manager-engine-wait-failed",
        subject: "A link's engine could not wait for its link",
        explanation: "A link's engine waits on its connection and its link's sockets \
                      together, and the wait failed. It ended; the network manager starts \
                      another. The entry says what the system said, such as no memory.",
        remedy: "Where it recurs, see the machine's memory, and report it to atomos with \
                 the entry.",
        finding: None,
    };

    /// A socket of an engine's link could not be read.
    ENGINE_SLOT_UNREAD = Message {
        id: 0x178f_b1f1_c918_6cc3_8ce3_96b3_954c_5a82,
        name: "network-manager-engine-slot-unread",
        subject: "A link's engine could not read one of its link's sockets",
        explanation: "A link's engine read a socket of its link and the system answered with \
                      an error, such as a card that went down, which answers so once. The \
                      engine goes on, and reads the socket again once it holds a frame. \
                      The entry says the slot and what the system said.",
        remedy: "Nothing, where the link went down meanwhile. Where it recurs while the \
                 link is up, report it to atomos with the entry.",
        finding: None,
    };

    /// More neighbours spoke on an engine's link than its table holds.
    ENGINE_NEIGHBOURS_OVERFLOWED = Message {
        id: 0x9634_fbfa_ae5d_ad6a_bd1b_cc8f_563e_2d96,
        name: "network-manager-engine-neighbours-overflowed",
        subject: "A link has more neighbours than its engine holds",
        explanation: "A link's engine holds a bounded count of neighbours, the stations \
                      that announce themselves by LLDP on its link, and one more spoke: \
                      its frames are passed over until a neighbour held leaves, so it is \
                      not shown. Said once for each engine; the entry says the bound.",
        remedy: "Nothing, where the link is a shared segment with many stations. Where it \
                 should have few, someone on the link sends frames of many made-up \
                 neighbours: see what is plugged into it.",
        finding: None,
    };

    /// An engine refused a neighbour's frame, the first of its kind.
    ENGINE_FRAME_REFUSED = Message {
        id: 0xbd94_d867_6a22_865a_5fae_5faa_236d_6671,
        name: "network-manager-engine-frame-refused",
        subject: "A link's engine refused a neighbour's frame",
        explanation: "A link's engine read an LLDP frame on its link that breaks IEEE \
                      802.1AB, and passed it over: it tells nothing of the frame's sender. \
                      Said for the first frame of each kind of fault an engine refuses, \
                      the later ones counted; the entry says the fault and, where it has \
                      one, the byte of the frame it lies at.",
        remedy: "Nothing, where the fault is one switch's on the link; see its firmware. \
                 Many kinds at once hint at someone sending made-up frames on the link.",
        finding: None,
    };

    /// A signal of `wpa_supplicant`'s could not be read and was passed
    /// over.
    SUPPLICANT_SIGNAL_PASSED_OVER = Message {
        id: 0x2a8d_6c76_3e91_0b29_0e2c_e328_3bc2_b6dc,
        name: "network-manager-supplicant-signal-passed-over",
        subject: "A signal of wpa_supplicant's was passed over",
        explanation: "The network manager drives each Wi-Fi card through wpa_supplicant on \
                      the system bus, and read a signal of it that does not carry what its \
                      interface says; it passed the signal over and goes on. The entry \
                      names the signal and what it lacks, never a network's name.",
        remedy: "wpa_supplicant and the network manager are of different builds: install \
                 the machine's image again. Where it recurs, report it to atomos with the \
                 entry.",
        finding: None,
    };

    /// A Wi-Fi card refused the private address it is to hold, so it is
    /// left unused.
    CARD_ADDRESS_NOT_PRIVATE = Message {
        id: 0x226f_134b_ad4e_b898_0289_ed1e_d466_0012,
        name: "network-manager-card-address-not-private",
        subject: "A Wi-Fi card cannot keep its address private, and is left unused",
        explanation: "The network manager gives each Wi-Fi card a random address to scan \
                      from and an address of each network's own to join it, so that the \
                      card's permanent address is never seen. The card refused the address \
                      twice, so it would scan or join under an address that tells who it \
                      is: it is left unused, and scans and joins nothing. The entry names \
                      the card and what the kernel said.",
        remedy: "See whether the card's driver lets its address be set; where it does \
                 not, use another card.",
        finding: None,
    };
}
