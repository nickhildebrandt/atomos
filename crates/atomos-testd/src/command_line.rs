// SPDX-License-Identifier: Apache-2.0

//! The test daemon's command line, `atomos-testd COMMAND`: its tree in
//! `atomos-arguments`' model, read before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and a refused command
//! line is said in GNU's words with the usage status, 2.
//!
//! A test image's unit starts it as `verify`, which answers the claims of
//! the expectations file and then serves its line; every other command is
//! the daemon run again -- by a prober inside a network's namespace, by
//! socat for one request, by a claim's script, by a breaker, by a QEMU
//! test -- as a server, a client, a flood or a reader of the journal. Each
//! is described in [`docs/boot/testd.md`](../../../docs/boot/testd.md).
//! Words handed on to another program -- `journalctl`'s, a command run
//! after a step -- stand after `--`, GNU's end of options.
//!
//! The kinds of the words are read where the tree reads them: an IPv4
//! address, a number and a frame in hexadecimal here, a closed list's word,
//! a scanner, a device's announcement and the others in [`crate::values`].

use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::str::FromStr;

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, Flag, FromArgument, Kind, Operand, Order, Program,
    Relation, SUCCESS, USAGE, Unreadable,
};

use crate::values::{
    Announcement, Exception, Flood, Layer, Listened, Method, Named, Parameters, ProcessId,
    Protocol, Served, Started, State, Within,
};

/// The test daemon's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What every command ends with: done, and every claim, answer or step
/// held; failed, something asked did not hold or could not be done; or its
/// command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Answers the claims the build derived from a test machine's configuration, a \
                  line each on its standard output, and then serves its line (verify); and is \
                  run again as each other command, by a prober in a network's namespace, by \
                  socat for one request, by a claim's script, a breaker or a test. It is in \
                  test images only; their unit atomos-testd.service starts it.",
    commands: &[
        &VERIFY,
        &SERVE_DHCP,
        &LISTEN,
        &SERVE_DNS,
        &SERVE_UPDATE,
        &SERVE_PROVIDER,
        &SERVE_PAGE,
        &ASK_TIME,
        &ASK_NTS,
        &SERVE_SCANNERS,
        &ASK_SCANNER,
        &ASK_SIGNER,
        &JOURNAL_CURSOR,
        &JOURNAL_SAYS,
        &HAND_JOURNAL,
        &READ_JOURNAL,
        &CONFINEMENT,
        &PAM_ASKS,
        &SERVICE_MANAGER,
        &SERVE_TIME,
        &XDP_STOPPED,
        &AUDIT_TLS,
        &AUDIT_SSH,
        &IDENTIFY_SSH,
        &HORIZON,
        &AIR,
        &TIME_CONNECTIONS,
        &SEND_SYN,
        &WATCH_SEGMENTS,
        &FLOOD_DISCOVERIES,
        &ANNOUNCE,
        &HEAR_REFLECTIONS,
        &FLOOD_ANNOUNCEMENTS,
        &READ_COST,
        &RESIDENT_PAGES,
        &ATTACH_PPP,
        &HOLD_THREADS,
        &HOLD_UNDUMPABLE,
        &FILL_MEMORY,
        &FLOOD_SYNS,
        &SYNS_IN_ITS_NAME,
        &INITIATIONS_IN_ITS_NAME,
        &MARK_UNSYNCHRONISED,
        &STEER_AHEAD,
        &ASK_PAGE,
        &ASK_HTTPS,
        &ASK_CERTIFICATE,
        &ASK_FROM_VLAN,
        &CARD_RETURNED,
        &XDP_CARRY,
        &GRANT_DEVICE,
        &VIEW_LOCAL_ZONE,
        &VIEW_LOCAL_DATA,
        &VIEW_LOCAL_ZONE_REMOVE,
        &FLUSH_INFRA,
        &LIST_AUTH_ZONES,
        &READ_CREDENTIALS,
        &HELD_BACK,
        &HOLD_KEY,
        &IO_URING,
        &LOAD_PROFILES,
        &MANAGER_OUT_OF_REACH,
        &MANAGER_REACHED,
        &MAPPING,
        &OPENED_BENEATH,
        &CONFINEMENT_WITHIN,
        &SET_KERNEL_SETTING,
        &DRAFT_WRITES,
        &TRACE_REST,
        &HOLD_ACCESSIBILITY_BUS,
        &XDP_UNCARRY,
        &UNLINK,
        &VXLAN,
        &WEIGHED,
        &WRITE_XOR_EXECUTE,
        &TAKE_MEMORY,
        &UNIT_WEIGHS,
        &OUT_OF_MEMORY,
        &ZEDLET_WEIGHS,
    ],
    exits: &EXITS,
    ..Command::named("atomos-testd", "Answer a test machine's claims")
};

/// An IPv4 address, as `ADDRESS`.
const fn address(name: &'static str) -> Argument {
    Argument::new(name, Kind::Text).read_as::<Parsed<Ipv4Addr>>()
}

/// A port, a number up to 65535.
const fn port(name: &'static str) -> Argument {
    Argument::new(name, Kind::Number).read_as::<u16>()
}

/// `verify [CLAIMS]`.
pub static VERIFY: Command = Command {
    description: "Reads the claims file -- /usr/lib/atomos/expectations where none is named -- \
                  answers each claim, a line each and a summary; breaks and mends what held \
                  where the boot asks it; probes another machine where it was handed one; and \
                  then serves the line protocol of docs/boot/testd.md on its standard input \
                  and output. Ends 0 where every claim, the breaking run and the probe held.",
    operands: &[Operand::new(
        Argument::new("CLAIMS", Kind::Path),
        Arity::Optional,
        "the claims file",
    )],
    exits: &EXITS,
    ..Command::named("verify", "Answer the claims, then serve the daemon's line")
};

/// `serve-dhcp DEVICE OWN ADDRESS PREFIX TAKEN [ROUTE]...`.
pub static SERVE_DHCP: Command = Command {
    description: "Serves DHCP on DEVICE from OWN, handing out ADDRESS with PREFIX, and writes \
                  the lease taken to TAKEN: the network a machine joins, or a breaker's rogue \
                  server. Where the first ROUTE word is a number, it hands the address out for \
                  that many seconds. Where ROUTE words follow -- classless, microsoft or \
                  classful, then each route's network -- it says those routes beside its router.",
    operands: &[
        Operand::new(
            Argument::new("DEVICE", Kind::Text),
            Arity::One,
            "the card it serves on",
        ),
        Operand::new(address("OWN"), Arity::One, "the server's own address"),
        Operand::new(address("ADDRESS"), Arity::One, "the address handed out"),
        Operand::new(
            Argument::new("PREFIX", Kind::Number).read_as::<u8>(),
            Arity::One,
            "the length of its network's prefix",
        ),
        Operand::new(
            Argument::new("TAKEN", Kind::Path),
            Arity::One,
            "the file the lease taken is written to",
        ),
        Operand::new(
            Argument::new("ROUTE", Kind::Text),
            Arity::Any,
            "how long a lease lasts, in seconds, where a number comes first; then the routes' \
             carrier and each route's network",
        ),
    ],
    exits: &EXITS,
    ..Command::named("serve-dhcp", "Serve DHCP on a card")
};

/// `listen --in-clear`.
pub static IN_CLEAR: Flag = Flag::long(
    "in-clear",
    "answer each TCP connection in plaintext before it is closed",
);

/// `listen [--in-clear] ADDRESS [PORT]...`.
pub static LISTEN: Command = Command {
    description: "Listens at ADDRESS on each PORT until stopped: a TCP connection taken and \
                  closed, a UDP datagram sent back.",
    flags: &[&IN_CLEAR],
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the address listened at"),
        Operand::new(
            Argument::new("PORT", Kind::Text).read_as::<Listened>(),
            Arity::Any,
            "a port, tcp/NUMBER or udp/NUMBER",
        ),
    ],
    exits: &EXITS,
    ..Command::named("listen", "Listen on ports")
};

/// `serve-dns --certificate`.
pub static CERTIFICATE: Flag =
    Flag::long("certificate", "answer over TLS too, with this certificate")
        .takes(Argument::new("FILE", Kind::Path));

/// `serve-dns --key`.
pub static KEY: Flag =
    Flag::long("key", "the certificate's private key").takes(Argument::new("FILE", Kind::Path));

/// `serve-dns [--certificate=FILE --key=FILE] ADDRESS ZONE`.
pub static SERVE_DNS: Command = Command {
    description: "Answers DNS at ADDRESS from the world's zone in ZONE, over UDP and TCP, and \
                  over TLS too where a certificate and its key are given: the world's resolver.",
    flags: &[&CERTIFICATE, &KEY],
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the address it answers at"),
        Operand::new(
            Argument::new("ZONE", Kind::Path),
            Arity::One,
            "the world's zone",
        ),
    ],
    relations: &[
        Relation::Requires(&CERTIFICATE, &KEY),
        Relation::Requires(&KEY, &CERTIFICATE),
    ],
    exits: &EXITS,
    ..Command::named("serve-dns", "Serve the world's resolver")
};

/// `serve-update AT DIRECTORY`.
pub static SERVE_UPDATE: Command = Command {
    description: "Serves the zone of the provider whose terms DIRECTORY holds over DNS over \
                  TLS at AT, an address and a port, taking its updates.",
    operands: &[
        Operand::new(
            Argument::new("AT", Kind::Text),
            Arity::One,
            "the address and port, ADDRESS:PORT",
        ),
        Operand::new(
            Argument::new("DIRECTORY", Kind::Path),
            Arity::One,
            "the provider's directory",
        ),
    ],
    exits: &EXITS,
    ..Command::named("serve-update", "Serve a provider's zone")
};

/// `serve-provider --address`.
pub static PROVIDER_ADDRESS: Flag = Flag::long(
    "address",
    "answer with the address the request came from wherever else it asks",
);

/// `serve-provider [--address] AT DIRECTORY`.
pub static SERVE_PROVIDER: Command = Command {
    description: "Serves the HTTPS of the provider whose terms DIRECTORY holds at AT, an \
                  address and a port, under the world's certificate and its key written beside \
                  the terms: dyndns2's update, and with --address the address a request came \
                  from.",
    flags: &[&PROVIDER_ADDRESS],
    operands: &[
        Operand::new(
            Argument::new("AT", Kind::Text),
            Arity::One,
            "the address and port, ADDRESS:PORT",
        ),
        Operand::new(
            Argument::new("DIRECTORY", Kind::Path),
            Arity::One,
            "the provider's directory",
        ),
    ],
    exits: &EXITS,
    ..Command::named("serve-provider", "Serve a provider's HTTPS")
};

/// `serve-page AT DIRECTORY`.
pub static SERVE_PAGE: Command = Command {
    description: "Serves the world's pages the file pages in DIRECTORY holds over HTTPS at AT, \
                  an address and a port, under the world's certificate and its key written \
                  beside them.",
    operands: &[
        Operand::new(
            Argument::new("AT", Kind::Text),
            Arity::One,
            "the address and port, ADDRESS:PORT",
        ),
        Operand::new(
            Argument::new("DIRECTORY", Kind::Path),
            Arity::One,
            "the directory of the world's pages",
        ),
    ],
    exits: &EXITS,
    ..Command::named("serve-page", "Serve the world's pages")
};

/// `ask-time ADDRESS`.
pub static ASK_TIME: Command = Command {
    description: "Asks the clock at ADDRESS for the time over NTP, as a client asks it.",
    operands: &[Operand::new(
        address("ADDRESS"),
        Arity::One,
        "the clock's address",
    )],
    exits: &EXITS,
    ..Command::named("ask-time", "Ask a clock for the time")
};

/// `ask-nts ADDRESS NAME PORT ROOTS`.
pub static ASK_NTS: Command = Command {
    description: "Asks the clock at ADDRESS over NTS for NAME, its keys agreed on PORT, \
                  trusting the roots ROOTS holds alone, and says what it answered.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the clock's address"),
        Operand::new(
            Argument::new("NAME", Kind::Text),
            Arity::One,
            "the name its certificate is for",
        ),
        Operand::new(port("PORT"), Arity::One, "the key exchange's port"),
        Operand::new(
            Argument::new("ROOTS", Kind::Path),
            Arity::One,
            "the roots trusted",
        ),
    ],
    exits: &EXITS,
    ..Command::named("ask-nts", "Ask a clock over NTS")
};

/// `serve-scanners CARD SCANNER...`.
pub static SERVE_SCANNERS: Command = Command {
    description: "Stands up each SCANNER on CARD, published by multicast DNS, and does the \
                  orders standard input gives -- move N ADDRESS/PREFIX, link up, link down -- \
                  until it ends.",
    operands: &[
        Operand::new(
            Argument::new("CARD", Kind::Text),
            Arity::One,
            "the card they stand on",
        ),
        Operand::new(
            Argument::new("SCANNER", Kind::Text).read_as::<Named>(),
            Arity::Some,
            "a scanner, ADDRESS/PREFIX, and :held after it for one whose pages are held",
        ),
    ],
    exits: &EXITS,
    ..Command::named("serve-scanners", "Stand up network scanners")
};

/// `ask-scanner --more`.
pub static MORE: Flag = Flag::long("more", "ask for every reply, not the first alone");

/// `ask-scanner --close-after`.
pub static CLOSE_AFTER: Flag =
    Flag::long("close-after", "close the connection after BYTES of a page")
        .takes(Argument::new("BYTES", Kind::Number).read_as::<usize>());

/// `ask-scanner [--more] [--close-after=BYTES] SOCKET METHOD [PARAMETERS]`.
pub static ASK_SCANNER: Command = Command {
    description: "Calls METHOD of the scan service at SOCKET as an app calls it, and says every \
                  reply on a line, each page read from its descriptor.",
    flags: &[&MORE, &CLOSE_AFTER],
    operands: &[
        Operand::new(
            Argument::new("SOCKET", Kind::Path),
            Arity::One,
            "the service's socket",
        ),
        Operand::new(
            Argument::new("METHOD", Kind::Text).read_as::<Method>(),
            Arity::One,
            "the method, by its own name",
        ),
        Operand::new(
            Argument::new("PARAMETERS", Kind::Text).read_as::<Parameters>(),
            Arity::Optional,
            "its parameters, a JSON object",
        ),
    ],
    exits: &EXITS,
    ..Command::named("ask-scanner", "Ask the scan service")
};

/// The file the attestation key `attesting` makes is kept in, and
/// `attest` reads.
const KEPT: Operand = Operand::new(
    Argument::new("KEPT", Kind::Path),
    Arity::One,
    "the kept key's file",
);

/// The file the name of the anchor key `early` has made is kept in, and
/// `late` reads.
const NAMED: Operand = Operand::new(
    Argument::new("NAMED", Kind::Path),
    Arity::One,
    "the anchor key's name's file",
);

/// `ask-signer early NAMED`.
pub static EARLY: Command = Command {
    description: "Has the journal's anchor key made, keeps its name in NAMED, and has this \
                  boot's start signed by it in the moment.",
    operands: &[NAMED],
    exits: &EXITS,
    ..Command::named("early", "Ask in the moment")
};

/// `ask-signer late NAMED`.
pub static LATE: Command = Command {
    description: "Checks the anchor key named in NAMED and asks for a signature once the \
                  moment has ended, which the TPM refuses.",
    operands: &[NAMED],
    exits: &EXITS,
    ..Command::named("late", "Ask after the moment")
};

/// `ask-signer attesting KEPT`.
pub static ATTESTING: Command = Command {
    description: "Has the attestation key made, as the installation alone may, keeps it in \
                  KEPT, and says its public area.",
    operands: &[KEPT],
    exits: &EXITS,
    ..Command::named("attesting", "Have the attestation key made")
};

/// `ask-signer attest KEPT`.
pub static ATTEST: Command = Command {
    description: "Asks for the attestation key's making, which is refused, then has PCR 7 and \
                  11 quoted by the key KEPT holds over fresh qualifying data, and says the \
                  quote, the firmware's event log, systemd's log of its measurements and the \
                  two PCRs.",
    operands: &[KEPT],
    exits: &EXITS,
    ..Command::named("attest", "Have PCR 7 and 11 quoted")
};

/// `ask-signer exporter DIRECTORY`.
pub static EXPORTER: Command = Command {
    description: "Hands the signer the two keys tpm2_create wrote in DIRECTORY to the \
                  checkpoint key's template, exportable and fixed, each to sign a checkpoint: \
                  the first is to be refused, the second to sign.",
    operands: &[Operand::new(
        Argument::new("DIRECTORY", Kind::Path),
        Arity::One,
        "the directory of the two keys",
    )],
    exits: &EXITS,
    ..Command::named("exporter", "Hand the signer keys made outside it")
};

/// `ask-signer stranger`.
pub static STRANGER: Command = Command {
    description: "Asks for a key as a unit admitted to nothing, which is refused.",
    exits: &EXITS,
    ..Command::named("stranger", "Ask as a unit admitted to nothing")
};

/// `ask-signer (early NAMED | attesting KEPT | late NAMED | attest KEPT |
/// exporter DIRECTORY | stranger)`.
pub static ASK_SIGNER: Command = Command {
    description: "Asks the device signer as one of the test's units asks it, each answer a \
                  line beginning SIGNER; ends 0 where each answer is the one expected.",
    commands: &[&EARLY, &ATTESTING, &LATE, &ATTEST, &EXPORTER, &STRANGER],
    exits: &EXITS,
    ..Command::named("ask-signer", "Ask the device signer")
};

/// `hand-journal`.
pub static HAND_JOURNAL: Command = Command {
    description: "Hands journald's forwarded entries, its standard input, to its standard \
                  output from the boot's first entry: the boot's journal before the first \
                  forwarded entry first, then the stream as it comes. The test image's copier \
                  of the journal to the harness runs it.",
    exits: &EXITS,
    ..Command::named(
        "hand-journal",
        "Hand the journal over from the boot's start",
    )
};

/// `journal-cursor`.
pub static JOURNAL_CURSOR: Command = Command {
    description: "Says the cursor of the journal's last entry, read whole, for a read of what \
                  comes after it.",
    exits: &EXITS,
    ..Command::named("journal-cursor", "Say where the journal ends")
};

/// `journal-says --within`.
pub static WITHIN: Flag = Flag::long(
    "within",
    "read again for SECONDS at most, a day at most; none where not given",
)
.takes(Argument::new("SECONDS", Kind::Number).read_as::<Within>());

/// `journal-says --contains`.
pub static CONTAINS: Flag = Flag::long(
    "contains",
    "a line that holds TEXT; each given, all of them",
)
.takes(Argument::new("TEXT", Kind::Text))
.repeated();

/// `journal-says --line`.
pub static LINE: Flag =
    Flag::long("line", "a line that is TEXT, whole").takes(Argument::new("TEXT", Kind::Text));

/// `journal-says [--within=SECONDS] (--contains=TEXT... | --line=TEXT) [--] [ARGUMENT]...`.
pub static JOURNAL_SAYS: Command = Command {
    description: "Holds where journalctl with the arguments prints the line, read again until \
                  it does: quiet where it does, saying what it read where it never did.",
    flags: &[&WITHIN, &CONTAINS, &LINE],
    operands: &[Operand::new(
        Argument::new("ARGUMENT", Kind::Text),
        Arity::Any,
        "an argument of journalctl's, after --",
    )],
    relations: &[
        Relation::Conflicts(&CONTAINS, &LINE),
        Relation::AtLeastOne(&[&CONTAINS, &LINE]),
    ],
    exits: &EXITS,
    ..Command::named("journal-says", "Wait for a line of the journal")
};

/// `pam-asks --service`.
pub static PAM_SERVICE: Flag = Flag::long(
    "service",
    "the PAM service whose stack is read, from the machine's own /etc/pam.d",
)
.takes(Argument::new("NAME", Kind::Text));

/// `pam-asks --account`.
pub static PAM_ACCOUNT: Flag = Flag::long("account", "the account the transaction is for")
    .takes(Argument::new("NAME", Kind::Text));

/// `pam-asks --service=NAME --account=NAME`.
pub static PAM_ASKS: Command = Command {
    description: "Asks PAM, as a program of the machine's asks it, to authenticate the account \
                  for the service -- the password read from standard input -- and then to \
                  check the account, and says each status on a line of its own.",
    flags: &[&PAM_SERVICE, &PAM_ACCOUNT],
    relations: &[
        Relation::AtLeastOne(&[&PAM_SERVICE]),
        Relation::AtLeastOne(&[&PAM_ACCOUNT]),
    ],
    exits: &EXITS,
    ..Command::named("pam-asks", "Ask PAM for an account's password")
};

/// `read-journal [--] [ARGUMENT]...`.
pub static READ_JOURNAL: Command = Command {
    description: "Prints what journalctl with the arguments prints, read whole -- or nothing, \
                  and fails, where every read left a journal file out.",
    operands: &[Operand::new(
        Argument::new("ARGUMENT", Kind::Text),
        Arity::Any,
        "an argument of journalctl's, after --",
    )],
    exits: &EXITS,
    ..Command::named("read-journal", "Read the journal whole")
};

/// `confinement LAYER`.
pub static CONFINEMENT: Command = Command {
    description: "Lays LAYER on itself as a helper's is laid, without privileges, and says what \
                  the kernel answered.",
    operands: &[Operand::new(
        Argument::choice::<Layer>("LAYER"),
        Arity::One,
        "the layer laid",
    )],
    exits: &EXITS,
    ..Command::named("confinement", "Lay a helper's confinement")
};

/// The name of a unit a question of the manager's names.
const NAME: Operand = Operand::new(Argument::new("NAME", Kind::Text), Arity::One, "the unit");

/// `service-manager unit NAME`.
pub static UNIT_QUESTION: Command = Command {
    description: "Says the unit's object, the Unit interface's properties and its service's or \
                  timer's own, as systemctl show writes them.",
    operands: &[NAME],
    exits: &EXITS,
    ..Command::named("unit", "Describe a unit")
};

/// `service-manager list STATE PATTERN`.
pub static LIST: Command = Command {
    description: "Says each unit in STATE whose name matches PATTERN, a line each.",
    operands: &[
        Operand::new(
            Argument::new("STATE", Kind::Text).read_as::<State>(),
            Arity::One,
            "an active state, as systemd names it",
        ),
        Operand::new(
            Argument::new("PATTERN", Kind::Text),
            Arity::One,
            "a pattern of the units' names",
        ),
    ],
    exits: &EXITS,
    ..Command::named("list", "List units in a state")
};

/// `service-manager start NAME`.
pub static START: Command = Command {
    description: "Starts the unit and waits for its job's end.",
    operands: &[NAME],
    exits: &EXITS,
    ..Command::named("start", "Start a unit")
};

/// `service-manager run NAME SECONDS`.
pub static RUN: Command = Command {
    description: "Starts the unit for a run of its own once no run of it is under way or queued, \
                  and names that run once it ended (InvocationID=), after a Waited= line for \
                  each run it waited out first; all within SECONDS, counted once the bus is \
                  reached. Fails as start does where the start's job ended otherwise than \
                  done.",
    operands: &[
        NAME,
        Operand::new(
            Argument::new("SECONDS", Kind::Number).read_as::<Within>(),
            Arity::One,
            "the most it may take, a day at most",
        ),
    ],
    exits: &EXITS,
    ..Command::named("run", "Start a unit for a run of its own")
};

/// `service-manager freeze NAME`.
pub static FREEZE: Command = Command {
    description: "Freezes the unit and says its freezer state after.",
    operands: &[NAME],
    exits: &EXITS,
    ..Command::named("freeze", "Freeze a unit")
};

/// `service-manager thaw NAME`.
pub static THAW: Command = Command {
    description: "Thaws the unit and says its freezer state after.",
    operands: &[NAME],
    exits: &EXITS,
    ..Command::named("thaw", "Thaw a unit")
};

/// `service-manager unit-of PID`.
pub static UNIT_OF: Command = Command {
    description: "Says the unit the process runs in, asked by its pidfd.",
    operands: &[Operand::new(
        Argument::new("PID", Kind::Number).read_as::<ProcessId>(),
        Arity::One,
        "the process",
    )],
    exits: &EXITS,
    ..Command::named("unit-of", "Name a process's unit")
};

/// `service-manager QUESTION`.
pub static SERVICE_MANAGER: Command = Command {
    description: "Asks systemd's manager on the system bus through atomos's one client of it, \
                  its answers written Name=value, as systemctl show writes them; a refusal is \
                  said by its type first.",
    commands: &[
        &UNIT_QUESTION,
        &LIST,
        &START,
        &RUN,
        &FREEZE,
        &THAW,
        &UNIT_OF,
    ],
    exits: &EXITS,
    ..Command::named("service-manager", "Ask systemd's manager")
};

/// `serve-time ADDRESS...`.
pub static SERVE_TIME: Command = Command {
    description: "Hands the world's time servers' requests at each ADDRESS, NTP's and NTS key \
                  exchange's, on to the servers once the world's clock was set.",
    operands: &[Operand::new(
        address("ADDRESS"),
        Arity::Some,
        "an address of a world's time server",
    )],
    exits: &EXITS,
    ..Command::named("serve-time", "Serve the world's time")
};

/// The name of [`XDP_STOPPED`]: the daemon started again by the ingress
/// claims, to make the runs of a frame in a process of its own.
pub const STOPPED_RUNS: &str = "xdp-stopped";

/// `xdp-stopped FRAME`.
pub static XDP_STOPPED: Command = Command {
    description: "Runs the ingress program on FRAME as standard input asks -- a line many or \
                  ones -- in a process the daemon stops and continues.",
    operands: &[Operand::new(
        Argument::new("FRAME", Kind::Text).read_as::<Hexadecimal>(),
        Arity::One,
        "the frame, in hexadecimal",
    )],
    exits: &EXITS,
    ..Command::named(STOPPED_RUNS, "Run the ingress program on a frame")
};

/// `audit-tls ADDRESS PORT NAME ROOT SERVED EXCEPTION`.
pub static AUDIT_TLS: Command = Command {
    description: "Says what the TLS server at ADDRESS and PORT shows a client for NAME, a \
                  finding a line, a classical client let in where EXCEPTION is excepted; ends 0 \
                  where there is none.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the server's address"),
        Operand::new(port("PORT"), Arity::One, "its port"),
        Operand::new(
            Argument::new("NAME", Kind::Text),
            Arity::One,
            "the name asked for",
        ),
        Operand::new(
            Argument::new("ROOT", Kind::Text),
            Arity::One,
            "the root trusted, or - for none",
        ),
        Operand::new(
            Argument::choice::<Served>("SERVED"),
            Arity::One,
            "how the server is met",
        ),
        Operand::new(
            Argument::choice::<Exception>("EXCEPTION"),
            Arity::One,
            "whether the project's declared exception lets a classical client in",
        ),
    ],
    exits: &EXITS,
    ..Command::named("audit-tls", "Audit a TLS server")
};

/// `audit-ssh ADDRESS PORT`.
pub static AUDIT_SSH: Command = Command {
    description: "Says what the SSH server at ADDRESS and PORT offers a client, a finding a \
                  line; ends 0 where there is none.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the server's address"),
        Operand::new(port("PORT"), Arity::One, "its port"),
    ],
    exits: &EXITS,
    ..Command::named("audit-ssh", "Audit an SSH server")
};

/// `identify-ssh ADDRESS PORT`.
pub static IDENTIFY_SSH: Command = Command {
    description: "Says the identification the SSH server at ADDRESS and PORT sends every \
                  client, where it names the software alone; where it names Debian or a \
                  package's revision as well, each a line, and ends 1.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the server's address"),
        Operand::new(port("PORT"), Arity::One, "its port"),
    ],
    exits: &EXITS,
    ..Command::named("identify-ssh", "Say how an SSH server identifies itself")
};

/// `horizon --at`.
pub static AT: Flag = Flag::long(
    "at",
    "from INSTANT, in seconds since the Unix epoch, not from now",
)
.takes(Argument::new("INSTANT", Kind::Text).read_as::<Parsed<i64>>());

/// `horizon [--at=INSTANT] HOST PORT NAME ROOTS SECONDS`.
pub static HORIZON: Command = Command {
    description: "Holds where the certificate the server at HOST and PORT serves for NAME, \
                  trusted by ROOTS, lasts SECONDS from now or the instant given, and prints its \
                  end in seconds since the Unix epoch; says why not where not.",
    flags: &[&AT],
    operands: &[
        Operand::new(
            Argument::new("HOST", Kind::Text),
            Arity::One,
            "the server's host",
        ),
        Operand::new(port("PORT"), Arity::One, "its port"),
        Operand::new(
            Argument::new("NAME", Kind::Text),
            Arity::One,
            "the name its certificate is for",
        ),
        Operand::new(
            Argument::new("ROOTS", Kind::Path),
            Arity::One,
            "the roots trusted",
        ),
        Operand::new(
            Argument::new("SECONDS", Kind::Number).read_as::<NonZeroU64>(),
            Arity::One,
            "how long the certificate is to last",
        ),
    ],
    exits: &EXITS,
    ..Command::named("horizon", "Hold a certificate to its horizon")
};

/// `air LIST`.
pub static AIR: Command = Command {
    description: "Stands up the access point of every WLAN LIST names, bridged to the prober's \
                  wire, and says where each is; a list that is not there names none.",
    operands: &[Operand::new(
        Argument::new("LIST", Kind::Path),
        Arity::One,
        "the list of access points",
    )],
    exits: &EXITS,
    ..Command::named("air", "Stand up access points")
};

/// `time-connections ADDRESS PORT`.
pub static TIME_CONNECTIONS: Command = Command {
    description: "Says how long a TCP connection to ADDRESS and PORT takes, in microseconds, \
                  the middle of several.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the address connected to"),
        Operand::new(port("PORT"), Arity::One, "its port"),
    ],
    exits: &EXITS,
    ..Command::named("time-connections", "Time connections")
};

/// `send-syn SOURCE SOURCE-PORT ADDRESS PORT`.
pub static SEND_SYN: Command = Command {
    description: "Sends one SYN from SOURCE and SOURCE-PORT, a source of its choosing, to \
                  ADDRESS and PORT.",
    operands: &[
        Operand::new(address("SOURCE"), Arity::One, "the source's address"),
        Operand::new(port("SOURCE-PORT"), Arity::One, "the source's port"),
        Operand::new(address("ADDRESS"), Arity::One, "the address sent to"),
        Operand::new(port("PORT"), Arity::One, "its port"),
    ],
    exits: &EXITS,
    ..Command::named("send-syn", "Send a forged SYN")
};

/// `watch-segments ADDRESS PORT [--] COMMAND...`.
pub static WATCH_SEGMENTS: Command = Command {
    description: "Runs COMMAND once it watches the wire, and says the first TCP segment that \
                  arrives for ADDRESS and PORT whole in hexadecimal, or none.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the address watched for"),
        Operand::new(port("PORT"), Arity::One, "its port"),
        Operand::new(
            Argument::new("COMMAND", Kind::Text),
            Arity::Some,
            "the command run and its arguments, after --",
        ),
    ],
    exits: &EXITS,
    ..Command::named("watch-segments", "Watch for what answers a segment")
};

/// `flood-discoveries MANNER`.
pub static FLOOD_DISCOVERIES: Command = Command {
    description: "Floods DHCP discoveries for made-up hardware addresses, sent in MANNER, while \
                  a client asks beside them, and says what answered.",
    operands: &[Operand::new(
        Argument::choice::<Flood>("MANNER"),
        Arity::One,
        "how the frames are sent",
    )],
    exits: &EXITS,
    ..Command::named("flood-discoveries", "Flood DHCP discoveries")
};

/// A device's announcement, as a command line names it.
const DEVICE: Argument = Argument::new("DEVICE", Kind::Text).read_as::<Announcement>();

/// The protocol announced or heard by.
const PROTOCOL: Operand = Operand::new(
    Argument::choice::<Protocol>("PROTOCOL"),
    Arity::One,
    "multicast DNS or SSDP",
);

/// `announce PROTOCOL OWN DEVICE...`.
pub static ANNOUNCE: Command = Command {
    description: "Announces each DEVICE from OWN by PROTOCOL, and by SSDP answers each search \
                  heard while they are there.",
    operands: &[
        PROTOCOL,
        Operand::new(address("OWN"), Arity::One, "the address it announces from"),
        Operand::new(
            DEVICE,
            Arity::Some,
            "a device, LABEL,PORT,ADDRESS and ,gateway after it for a gateway",
        ),
    ],
    exits: &EXITS,
    ..Command::named("announce", "Announce devices")
};

/// `hear-reflections PROTOCOL OWN MACHINE MILLISECONDS`.
pub static HEAR_REFLECTIONS: Command = Command {
    description: "Hears at OWN, for MILLISECONDS, every datagram the machine at MACHINE sends \
                  PROTOCOL's group, and says each.",
    operands: &[
        PROTOCOL,
        Operand::new(address("OWN"), Arity::One, "the address it hears at"),
        Operand::new(
            address("MACHINE"),
            Arity::One,
            "the machine's address there",
        ),
        Operand::new(
            Argument::new("MILLISECONDS", Kind::Number),
            Arity::One,
            "how long it hears",
        ),
    ],
    exits: &EXITS,
    ..Command::named("hear-reflections", "Hear what the reflector sends")
};

/// `flood-announcements OWN COUNT DEVICE`.
pub static FLOOD_ANNOUNCEMENTS: Command = Command {
    description: "Sends DEVICE's multicast DNS announcement from OWN COUNT times, and says how \
                  many were sent and over how long.",
    operands: &[
        Operand::new(address("OWN"), Arity::One, "the address it floods from"),
        Operand::new(
            Argument::new("COUNT", Kind::Number).read_as::<u32>(),
            Arity::One,
            "how many announcements",
        ),
        Operand::new(DEVICE, Arity::One, "the device, LABEL,PORT,ADDRESS"),
    ],
    exits: &EXITS,
    ..Command::named("flood-announcements", "Flood a device's announcements")
};

/// `read-cost UNDER READS SEED REPORT [START]...`.
pub static READ_COST: Command = Command {
    description: "Times what reading the files under UNDER costs, READS reads in an order SEED \
                  draws, and each START cold -- a program to its end, a service to its \
                  readiness, a window to its first frame -- and writes it to REPORT.",
    operands: &[
        Operand::new(
            Argument::new("UNDER", Kind::Path),
            Arity::One,
            "where the files read are",
        ),
        Operand::new(
            Argument::new("READS", Kind::Number).read_as::<NonZeroUsize>(),
            Arity::One,
            "how many reads",
        ),
        Operand::new(
            Argument::new("SEED", Kind::Number),
            Arity::One,
            "the seed of the order",
        ),
        Operand::new(
            Argument::new("REPORT", Kind::Path),
            Arity::One,
            "the report's file",
        ),
        Operand::new(
            Argument::new("START", Kind::Text).read_as::<Started>(),
            Arity::Any,
            "PROGRAM[,ARGUMENT]..., service:UNIT or window:PERSON:PROGRAM[,ARGUMENT]...",
        ),
    ],
    exits: &EXITS,
    ..Command::named("read-cost", "Time reading the system from its slot")
};

/// `resident-pages SNAPSHOT`.
pub static RESIDENT_PAGES: Command = Command {
    description: "Says which of the system's files under /usr and /etc are in memory, page by \
                  page: writes their counts to SNAPSHOT where it is not there yet, and where it \
                  is, says each file with more of its pages in memory than SNAPSHOT had, and \
                  how many files and pages grew.",
    operands: &[Operand::new(
        Argument::new("SNAPSHOT", Kind::Path),
        Arity::One,
        "the snapshot's file",
    )],
    exits: &EXITS,
    ..Command::named(
        "resident-pages",
        "Say which of the system's files are in memory",
    )
};

/// `attach-ppp CARD`.
pub static ATTACH_PPP: Command = Command {
    description: "Drives the kernel's PPP as a PPPoE client drives it on CARD, up, saying each \
                  step.",
    operands: &[Operand::new(
        Argument::new("CARD", Kind::Text),
        Arity::One,
        "the card a PPPoE session is connected on",
    )],
    exits: &EXITS,
    ..Command::named("attach-ppp", "Attach PPP to a session")
};

/// `hold-threads MOST`.
pub static HOLD_THREADS: Command = Command {
    description: "Holds threads, up to MOST, until stopped: the thread bomb's attack.",
    operands: &[Operand::new(
        Argument::new("MOST", Kind::Number).read_as::<usize>(),
        Arity::One,
        "how many threads at most",
    )],
    exits: &EXITS,
    ..Command::named("hold-threads", "Hold threads")
};

/// `hold-undumpable --own-namespace`.
pub static OWN_NAMESPACE: Flag = Flag::long(
    "own-namespace",
    "make a user namespace of its own after its exec first, as the document store does",
);

/// `hold-undumpable [--own-namespace]`.
pub static HOLD_UNDUMPABLE: Command = Command {
    description: "Makes itself undumpable, as a secret holder of class T does, says its process \
                  and its user namespace, and holds until stopped: the secret holder of the \
                  person's own of the QEMU test of a developer's workflows.",
    flags: &[&OWN_NAMESPACE],
    exits: &EXITS,
    ..Command::named("hold-undumpable", "Hold undumpable")
};

/// `fill-memory --held`.
pub static HELD: Flag = Flag::long(
    "held",
    "hold MEBIBYTES of its own memory and no more, until stopped: a service's working set \
     within its own bound, beside an attack",
)
.takes(Argument::new("MEBIBYTES", Kind::Number).read_as::<NonZeroUsize>());

/// `fill-memory [--held=MEBIBYTES | FILE]`.
pub static FILL_MEMORY: Command = Command {
    description: "Fills its own memory until stopped or killed -- as much as --held says and no \
                  more, where it is given -- or FILE, of a file system in memory, until the file \
                  system refuses it: the memory bombs' attacks. A file and --held together are \
                  refused.",
    flags: &[&HELD],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::Optional,
        "the file filled",
    )],
    exits: &EXITS,
    ..Command::named("fill-memory", "Fill memory")
};

/// `flood-syns OWN ADDRESS PORT CROWD`.
pub static FLOOD_SYNS: Command = Command {
    description: "Floods forged SYNs from OWN's network to ADDRESS and PORT while CROWD \
                  connections from one address begin at once beside them, and one after them, \
                  and says what the machine answered.",
    operands: &[
        Operand::new(address("OWN"), Arity::One, "the address it floods from"),
        Operand::new(address("ADDRESS"), Arity::One, "the address flooded"),
        Operand::new(port("PORT"), Arity::One, "its port"),
        Operand::new(
            Argument::new("CROWD", Kind::Number).read_as::<u32>(),
            Arity::One,
            "how many connections begin at once",
        ),
    ],
    exits: &EXITS,
    ..Command::named("flood-syns", "Flood forged SYNs")
};

/// `syns-in-its-name OWN ADDRESS PORT`.
pub static SYNS_IN_ITS_NAME: Command = Command {
    description: "Sends SYNs from OWN, this namespace's own address, to ADDRESS and PORT, each \
                  from a port of its own and none completed, while a client connects beside \
                  them, and says whether the client was answered, how many were sent and in \
                  how many microseconds.",
    operands: &[
        Operand::new(address("OWN"), Arity::One, "the address they are sent from"),
        Operand::new(address("ADDRESS"), Arity::One, "the address sent to"),
        Operand::new(port("PORT"), Arity::One, "its port"),
    ],
    exits: &EXITS,
    ..Command::named("syns-in-its-name", "Send SYNs in its own name")
};

/// `initiations-in-its-name ADDRESS PORT`.
pub static INITIATIONS_IN_ITS_NAME: Command = Command {
    description: "Sends WireGuard handshake initiations no key made to ADDRESS and PORT from a \
                  port of this namespace's own address, and says how many were sent and in how \
                  many microseconds.",
    operands: &[
        Operand::new(address("ADDRESS"), Arity::One, "the address sent to"),
        Operand::new(port("PORT"), Arity::One, "its port"),
    ],
    exits: &EXITS,
    ..Command::named(
        "initiations-in-its-name",
        "Send handshake initiations in its own name",
    )
};

/// `mark-unsynchronised`.
pub static MARK_UNSYNCHRONISED: Command = Command {
    description: "Marks the kernel's clock unsynchronised where it stands, never stepped: what \
                  a claim that needs the clock not set has the daemon do.",
    exits: &EXITS,
    ..Command::named("mark-unsynchronised", "Mark the clock unsynchronised")
};

/// `steer-ahead SECONDS`.
pub static STEER_AHEAD: Command = Command {
    description: "Asks the time service's steerer as a synchronising process taken over would \
                  ask it: the clock stepped the seconds ahead, marked synchronised, and its \
                  time kept at once, each request and the steerer's answer said on a line of \
                  its own on standard output; a steerer it cannot reach is its failure.",
    operands: &[Operand::new(
        Argument::new("SECONDS", Kind::Number),
        Arity::One,
        "how far ahead the clock is stepped, in seconds",
    )],
    exits: &EXITS,
    ..Command::named(
        "steer-ahead",
        "Ask the steerer as a taken-over synchroniser",
    )
};

/// The words of a command its tree does not yet declare word by word: each
/// as it stands, read by the command's own reader in the daemon.
const WORDS: &[Operand] = &[Operand::new(
    Argument::new("WORD", Kind::Text),
    Arity::Any,
    "a word the command reads itself",
)];

/// `NAME [WORD]...`: a command of the daemon's whose words its own reader
/// reads, declared by its name and what it does -- in POSIX's order, so
/// that a word of its own after the first is never read as an option of
/// the tree's. Each is a debt of declaring its words, with their kinds.
const fn reading_itself(
    name: &'static str,
    about: &'static str,
    description: &'static str,
) -> Command {
    Command {
        description,
        operands: WORDS,
        exits: &EXITS,
        order: Order::RequireOrder,
        ..Command::named(name, about)
    }
}

/// `ask-page WORD...`.
pub static ASK_PAGE: Command = reading_itself(
    "ask-page",
    "Read a page by curl and atomos's client",
    "Reads a page of the machine's by curl and again by atomos's one client, as the prober \
     asks it from a network, and says what each read.",
);

/// `ask-https WORD...`.
pub static ASK_HTTPS: Command = reading_itself(
    "ask-https",
    "Ask a page by the machine's own client",
    "Asks a page a project's test has this machine ask of another (a test's http with by) as \
     any client of the machine asks it -- HOST PORT TARGET SECONDS STATUS TEXT TURNED -- by \
     atomos's one client, its certificate trusted by the machine's store, and says whether it \
     was answered as the test asks.",
);

/// `ask-certificate --valid-for`.
pub static VALID_FOR: Flag = Flag::long(
    "valid-for",
    "hold the certificate to a horizon: valid SECONDS from now at least",
)
.takes(Argument::new("SECONDS", Kind::Number).read_as::<NonZeroU64>());

/// `ask-certificate --untrusted`.
pub static UNTRUSTED: Flag = Flag::long(
    "untrusted",
    "hold where the certificate is served and not trusted",
);

/// `ask-certificate [--valid-for=SECONDS] [--untrusted] HOST PORT SECONDS
/// ROOTS`.
pub static ASK_CERTIFICATE: Command = Command {
    description: "Asks the certificate a project's test has this machine ask of another (a \
                  test's tls with by) as any client of the machine asks it: served by HOST on \
                  PORT for the name HOST and trusted by ROOTS for it, by its subject \
                  alternative names alone -- or, untrusted, served and not trusted -- each \
                  command given SECONDS; says why not, where not.",
    flags: &[&VALID_FOR, &UNTRUSTED],
    operands: &[
        Operand::new(
            Argument::new("HOST", Kind::Text),
            Arity::One,
            "the server's name, as the machine's resolver answers it",
        ),
        Operand::new(port("PORT"), Arity::One, "its port"),
        Operand::new(
            Argument::new("SECONDS", Kind::Number).read_as::<NonZeroU64>(),
            Arity::One,
            "how long each command is given",
        ),
        Operand::new(
            Argument::new("ROOTS", Kind::Path),
            Arity::One,
            "the roots trusted",
        ),
    ],
    exits: &EXITS,
    ..Command::named(
        "ask-certificate",
        "Ask a certificate by the machine's own client",
    )
};

/// `ask-from-vlan WORD...`.
pub static ASK_FROM_VLAN: Command = reading_itself(
    "ask-from-vlan",
    "Ask DHCP tagged with a VLAN",
    "Sends a DHCP discovery and request tagged with a VLAN's id, as a host on the VLAN sends \
     them, from the card that carries the port's untagged network, and says what answered.",
);

/// `card-returned WORD...`.
pub static CARD_RETURNED: Command = reading_itself(
    "card-returned",
    "Take a bond's card off its bus and back",
    "Takes a card of a bond off its bus and has it found again, judged by its own unit -- \
     first while the kernel refuses the unit's run.",
);

/// `xdp-carry WORD...`.
pub static XDP_CARRY: Command = reading_itself(
    "xdp-carry",
    "Carry a VLAN in the live program",
    "Makes a VLAN the port does not carry one in the live ingress program's table.",
);

/// `grant-device WORD...`.
pub static GRANT_DEVICE: Command = reading_itself(
    "grant-device",
    "Grant a device to a container",
    "Grants a device to a container as KubeVirt's virt-handler grants a hotplugged volume.",
);

/// `hold-key WORD...`.
pub static HOLD_KEY: Command = reading_itself(
    "hold-key",
    "Hold a key on a keyboard of its own",
    "Holds a key on a virtual keyboard the session took until it is killed while the key is \
     down: what `abandon` on the daemon's line runs.",
);

/// `view-local-zone WORD...`.
pub static VIEW_LOCAL_ZONE: Command = reading_itself(
    "view-local-zone",
    "Set a zone in a view of the resolver",
    "Sets a zone in a network's view of the machine's resolver over Unbound's control socket, as \
     a breaker of a name the view answers asks.",
);

/// `view-local-data WORD...`.
pub static VIEW_LOCAL_DATA: Command = reading_itself(
    "view-local-data",
    "Give a name an address in a view of the resolver",
    "Gives a name an address in a zone a breaker set in a network's view of the machine's \
     resolver, over Unbound's control socket.",
);

/// `view-local-zone-remove WORD...`.
pub static VIEW_LOCAL_ZONE_REMOVE: Command = reading_itself(
    "view-local-zone-remove",
    "Take a zone of a view of the resolver away",
    "Takes a zone a breaker set in a network's view of the machine's resolver away again, over \
     Unbound's control socket.",
);

/// `flush-infra WORD...`.
pub static FLUSH_INFRA: Command = reading_itself(
    "flush-infra",
    "Have the resolver forget servers out of reach",
    "Has the machine's resolver forget the servers it found out of reach, over Unbound's control \
     socket, for the claim that nothing leaves in the clear.",
);

/// `list-auth-zones`.
pub static LIST_AUTH_ZONES: Command = reading_itself(
    "list-auth-zones",
    "List the resolver's authority zones",
    "Lists the authority zones of the machine's resolver, over Unbound's control socket, for the \
     claim that nothing leaves in the clear.",
);

/// `read-credentials WORD...`.
pub static READ_CREDENTIALS: Command = reading_itself(
    "read-credentials",
    "Read the credentials systemd handed this unit",
    "Reads the credentials systemd handed the unit it runs in by their names, never saying what \
     they hold.",
);

/// `held-back WORD...`.
pub static HELD_BACK: Command = reading_itself(
    "held-back",
    "Hold the ingress program back from Kea",
    "Holds the ingress program back from a network's Kea, which is seen to fall silent, and \
     releases it, which is seen to serve again.",
);

/// `io-uring WORD...`.
pub static IO_URING: Command = reading_itself(
    "io-uring",
    "Ask whether io_uring is refused",
    "Asks whether the kernel's switch refuses io_uring to a process, root's or one without \
     privileges.",
);

/// `load-profiles WORD...`.
pub static LOAD_PROFILES: Command = reading_itself(
    "load-profiles",
    "Load the services' AppArmor profiles",
    "Compiles the system services' AppArmor profiles by the parser a test laid and loads them \
     in complain mode, for their trace.",
);

/// `manager-out-of-reach WORD...`.
pub static MANAGER_OUT_OF_REACH: Command = reading_itself(
    "manager-out-of-reach",
    "Ask whether units are kept from the manager",
    "Asks, from inside each unit of root's that may open a local socket, whether it is kept \
     from systemd's manager.",
);

/// `manager-reached WORD...`.
pub static MANAGER_REACHED: Command = reading_itself(
    "manager-reached",
    "Say what a unit reaches of the manager",
    "Says what a unit reaches of systemd's manager, asked from inside it.",
);

/// `mapping WORD...`.
pub static MAPPING: Command = reading_itself(
    "mapping",
    "Ask how the machine's own files are mapped",
    "Asks whether the machine's own files are mapped as the user interface library maps them, \
     and a squashfs of a person's is read instead.",
);

/// `opened-beneath WORD...`.
pub static OPENED_BENEATH: Command = reading_itself(
    "opened-beneath",
    "Open a directory beneath another both ways",
    "Opens a directory beneath another by openat2 and name by name by openat, and says each \
     answer on a line of its own.",
);

/// `confinement-within WORD...`.
pub static CONFINEMENT_WITHIN: Command = reading_itself(
    "confinement-within",
    "Make an attack under a helper's layers",
    "Lays the layers named on itself as a helper lays them, makes the attack named and ends \
     with nought, the error's number or the filter's signal: the child confinement asks.",
);

/// `set-kernel-setting WORD...`.
pub static SET_KERNEL_SETTING: Command = reading_itself(
    "set-kernel-setting",
    "Give kernel settings a value",
    "Gives each kernel setting named NAME=VALUE its value in the namespace the daemon runs in, \
     as the prober sets one in a network's.",
);

/// `draft-writes WORD...`.
pub static DRAFT_WRITES: Command = reading_itself(
    "draft-writes",
    "Time keeping an app's draft",
    "Keeps a round's draft of an app in a store and writes how long it took to a report, for a \
     measurement.",
);

/// `trace-rest WORD...`.
pub static TRACE_REST: Command = reading_itself(
    "trace-rest",
    "Trace a rest of the desktop's",
    "Traces a rest of the desktop's through the kernel, its wakeups and its frames.",
);

/// `hold-accessibility-bus WORD...`.
pub static HOLD_ACCESSIBILITY_BUS: Command = reading_itself(
    "hold-accessibility-bus",
    "Hold the accessibility bus's name",
    "Holds the accessibility bus's name on the session bus its environment names, as a program \
     of the person's may, and says every call it is asked.",
);

/// `xdp-uncarry WORD...`.
pub static XDP_UNCARRY: Command = reading_itself(
    "xdp-uncarry",
    "Take a carried VLAN away",
    "Takes a VLAN made one in the live ingress program's table away again.",
);

/// `unlink WORD...`.
pub static UNLINK: Command = reading_itself(
    "unlink",
    "Take a device away",
    "Takes away the device whose socket no process holds.",
);

/// `vxlan WORD...`.
pub static VXLAN: Command = reading_itself(
    "vxlan",
    "Make a device no process holds",
    "Makes a VXLAN device whose socket no process holds: the breaker of sockets-attributed.",
);

/// `weighed WEIGHT PROGRAM [ARGUMENT]...`.
pub static WEIGHED: Command = reading_itself(
    "weighed",
    "Become a program at a weight",
    "Becomes the program it is given at the out-of-memory weight it is given: what the daemon \
     starts through itself.",
);

/// `write-xor-execute [control] WAY...`.
pub static WRITE_XOR_EXECUTE: Command = reading_itself(
    "write-xor-execute",
    "Ask whether what a unit wrote may be mapped executable",
    "Attempts each way past write-xor-execute it is given -- a System V segment, a file in a \
     place the unit writes, a memory file -- and says whether the kernel refused it or mapped \
     it, as each is held to answer.",
);

/// `take-memory WORD...`.
pub static TAKE_MEMORY: Command = reading_itself(
    "take-memory",
    "Take the machine's memory whole",
    "Takes memory no compressor shrinks, at a pace, until a decoy or a kept process ends or its \
     time runs out: the attack of exhaustion:out_of_memory.",
);

/// `unit-weighs WORD...`.
pub static UNIT_WEIGHS: Command = reading_itself(
    "unit-weighs",
    "Weigh a unit's processes for the kernel's killer",
    "Asks a unit's out-of-memory weight and policy of its manager and holds every process of its \
     group to the weight: what memory:protected and ssh's weight claims run.",
);

/// `out-of-memory WORD...`.
pub static OUT_OF_MEMORY: Command = reading_itself(
    "out-of-memory",
    "Run the machine out of memory beside a decoy",
    "Takes the machine's memory whole by root's hog beside a decoy and holds the protected list's \
     services to their runs: the attack of exhaustion:out_of_memory.",
);

/// `zedlet-weighs WORD...`.
pub static ZEDLET_WEIGHS: Command = reading_itself(
    "zedlet-weighs",
    "Weigh a script zed runs for a pool's event",
    "Lays a zedlet that writes its own out-of-memory weight, scrubs the pool for zed's event, and \
     holds the weight it wrote: what memory:protected_child runs.",
);

/// A value written as its type's [`FromStr`] reads it: an IPv4 address, a
/// signed number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed<T>(pub T);

impl<T: FromStr> FromArgument for Parsed<T>
where
    T::Err: std::error::Error + 'static,
{
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let text = word
            .to_str()
            .ok_or_else(|| Unreadable::because("not UTF-8"))?;
        text.parse()
            .map(Self)
            .map_err(|error: T::Err| Unreadable::because(atomos_error::said(&error)))
    }
}

/// Bytes written in hexadecimal: a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hexadecimal(pub Vec<u8>);

impl FromArgument for Hexadecimal {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        atomos_hexadecimal::decode::<Vec<u8>>(word.as_encoded_bytes())
            .map(Self)
            .map_err(|error| Unreadable::because(atomos_error::said(&error)))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::net::Ipv4Addr;

    use atomos_arguments::{FromArgument, Invocation, Unreadable, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, Hexadecimal, Parsed};

    /// The names of the commands `invocation` reaches, the root's left out.
    fn names(invocation: &Invocation) -> Vec<&'static str> {
        invocation
            .path
            .iter()
            .skip(1)
            .map(|command| command.name)
            .collect()
    }

    /// What the tree says to `words`: the commands reached, each operand
    /// as given; or the refusal, in GNU's words.
    fn read(words: &[&str]) -> Result<(Vec<&'static str>, Vec<String>), String> {
        started(&COMMAND_LINE, words)
            .map(|invocation| {
                (
                    names(&invocation),
                    invocation
                        .operands
                        .iter()
                        .map(|word| word.to_string_lossy().into_owned())
                        .collect(),
                )
            })
            .map_err(|why| why.to_string())
    }

    /// The refusal of `words`, after the words of [`started`]'s sentence.
    fn refused(words: &[&str]) -> String {
        let said = read(words).expect_err("the words are refused");
        said.split_once(" is refused by its tree: ")
            .map_or(said.clone(), |(_, why)| why.to_owned())
    }

    /// Verifies: REQ-ARG-6. Technique: partition -- an address's argument
    /// and a port's. Oracle: specification (each named as given, read as
    /// its type).
    #[test]
    fn an_address_and_a_port_are_arguments_of_their_names() {
        assert_eq!(super::address("OWN").name, "OWN");
        assert_eq!(super::port("SOURCE-PORT").name, "SOURCE-PORT");
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Every command's words as its starters write them, each with the
    /// commands the tree reaches with them.
    const REACHED: &[(&[&str], &[&str])] = &[
        (&["verify"], &["verify"]),
        (&["verify", "/usr/lib/atomos/expectations"], &["verify"]),
        (
            &["serve-dhcp", "wire", "10.0.0.1", "10.0.0.2", "24", "/run/l"],
            &["serve-dhcp"],
        ),
        (&["listen", "10.0.0.1", "tcp/22", "udp/53"], &["listen"]),
        (&["listen", "10.0.0.1"], &["listen"]),
        (
            &["listen", "--in-clear", "10.0.0.1", "tcp/443"],
            &["listen"],
        ),
        (&["listen", "10.0.0.1", "tcp/22", "lldp/lan"], &["listen"]),
        (&["serve-dns", "9.9.9.9", "/run/zone"], &["serve-dns"]),
        (
            &[
                "serve-dns",
                "--certificate=/run/c.pem",
                "--key",
                "/run/k.pem",
                "9.9.9.9",
                "/run/zone",
            ],
            &["serve-dns"],
        ),
        (
            &["serve-update", "10.0.0.1:853", "/run/provider"],
            &["serve-update"],
        ),
        (
            &["serve-provider", "10.0.0.1:443", "/run/p"],
            &["serve-provider"],
        ),
        (
            &["serve-provider", "--address", "10.0.0.1:443", "/run/p"],
            &["serve-provider"],
        ),
        (
            &["serve-page", "198.19.0.10:443", "/run/pages"],
            &["serve-page"],
        ),
        (&["ask-time", "10.0.0.1"], &["ask-time"]),
        (
            &["ask-nts", "192.0.2.1", "gw.home.arpa", "4460", "/run/r.pem"],
            &["ask-nts"],
        ),
        (
            &[
                "serve-scanners",
                "scan0",
                "10.231.0.11/24",
                "10.231.0.12/24:held",
            ],
            &["serve-scanners"],
        ),
        (
            &[
                "ask-scanner",
                "/s",
                "--more",
                "--close-after",
                "4096",
                "Scan",
                "{}",
            ],
            &["ask-scanner"],
        ),
        (&["ask-scanner", "/s", "ListScanners"], &["ask-scanner"]),
        (&["ask-signer", "early", "/run/k"], &["ask-signer", "early"]),
        (
            &["ask-signer", "attesting", "/run/a"],
            &["ask-signer", "attesting"],
        ),
        (&["ask-signer", "late", "/run/k"], &["ask-signer", "late"]),
        (
            &["ask-signer", "attest", "/run/a"],
            &["ask-signer", "attest"],
        ),
        (
            &["ask-signer", "exporter", "/run/e"],
            &["ask-signer", "exporter"],
        ),
        (&["ask-signer", "stranger"], &["ask-signer", "stranger"]),
        (&["journal-cursor"], &["journal-cursor"]),
        (&["hand-journal"], &["hand-journal"]),
        (
            &[
                "journal-says",
                "--within",
                "30",
                "--contains",
                "a",
                "--",
                "--boot",
            ],
            &["journal-says"],
        ),
        (&["read-journal", "--", "-k", "-b"], &["read-journal"]),
        (&["read-journal"], &["read-journal"]),
        (
            &["pam-asks", "--service=atomos-x", "--account", "ada"],
            &["pam-asks"],
        ),
        (&["confinement", "landlock"], &["confinement"]),
        (&["confinement", "seccomp"], &["confinement"]),
        (
            &["service-manager", "unit", "a.service"],
            &["service-manager", "unit"],
        ),
        (
            &["service-manager", "list", "active", "*.timer"],
            &["service-manager", "list"],
        ),
        (
            &["service-manager", "start", "a.service"],
            &["service-manager", "start"],
        ),
        (
            &["service-manager", "run", "a.service", "60"],
            &["service-manager", "run"],
        ),
        (
            &["service-manager", "freeze", "a.service"],
            &["service-manager", "freeze"],
        ),
        (
            &["service-manager", "thaw", "a.service"],
            &["service-manager", "thaw"],
        ),
        (
            &["service-manager", "unit-of", "1"],
            &["service-manager", "unit-of"],
        ),
        (&["serve-time", "10.0.0.1", "10.0.0.2"], &["serve-time"]),
        (&["xdp-stopped", "00ff"], &["xdp-stopped"]),
        (
            &["audit-tls", "10.0.0.1", "443", "gw", "-", "page", "strict"],
            &["audit-tls"],
        ),
        (&["audit-ssh", "10.0.0.1", "22"], &["audit-ssh"]),
        (&["identify-ssh", "10.0.0.1", "22"], &["identify-ssh"]),
        (
            &["horizon", "gw", "443", "gw", "/r", "60", "--at", "-5"],
            &["horizon"],
        ),
        (&["air", "/usr/lib/atomos/test-radios"], &["air"]),
        (
            &["time-connections", "10.0.0.1", "22"],
            &["time-connections"],
        ),
        (
            &["send-syn", "10.0.0.9", "4000", "10.0.0.1", "22"],
            &["send-syn"],
        ),
        (
            &["watch-segments", "10.0.0.9", "4000", "--", "send", "-x"],
            &["watch-segments"],
        ),
        (&["flood-discoveries", "made-up"], &["flood-discoveries"]),
        (
            &[
                "announce",
                "mdns",
                "10.40.0.2",
                "seen-1,tcp/80,10.40.0.2,gateway",
            ],
            &["announce"],
        ),
        (
            &["hear-reflections", "ssdp", "10.40.0.1", "10.40.0.2", "6000"],
            &["hear-reflections"],
        ),
        (
            &[
                "flood-announcements",
                "10.40.0.2",
                "200",
                "seen-1,tcp/80,10.40.0.2",
            ],
            &["flood-announcements"],
        ),
        (
            &["read-cost", "/usr", "10", "7", "/run/r", "/usr/bin/x,--y"],
            &["read-cost"],
        ),
        (
            &[
                "read-cost",
                "/usr",
                "10",
                "7",
                "/run/r",
                "service:a.service",
            ],
            &["read-cost"],
        ),
        (&["resident-pages", "/run/s"], &["resident-pages"]),
        (&["attach-ppp", "lo"], &["attach-ppp"]),
        (&["hold-threads", "20"], &["hold-threads"]),
        (&["hold-undumpable"], &["hold-undumpable"]),
        (
            &["hold-undumpable", "--own-namespace"],
            &["hold-undumpable"],
        ),
        (&["fill-memory"], &["fill-memory"]),
        (&["fill-memory", "/dev/shm/x"], &["fill-memory"]),
        (&["fill-memory", "--held", "64"], &["fill-memory"]),
        (
            &["flood-syns", "10.0.0.9", "10.0.0.1", "443", "20"],
            &["flood-syns"],
        ),
        (
            &["syns-in-its-name", "10.0.0.9", "10.0.0.1", "22"],
            &["syns-in-its-name"],
        ),
        (
            &["initiations-in-its-name", "10.0.0.1", "51820"],
            &["initiations-in-its-name"],
        ),
        (&["mark-unsynchronised"], &["mark-unsynchronised"]),
        (&["steer-ahead", "94608000"], &["steer-ahead"]),
        (
            &["ask-page", "10.0.0.1", "443", "/", "GET", "5"],
            &["ask-page"],
        ),
        (
            &["ask-https", "gw", "443", "/", "10", "200", "", "0"],
            &["ask-https"],
        ),
        (
            &[
                "ask-certificate",
                "--valid-for",
                "2592000",
                "--untrusted",
                "db.example",
                "443",
                "10",
                "/etc/ssl/certs/ca-certificates.crt",
            ],
            &["ask-certificate"],
        ),
        (&["ask-from-vlan", "wire", "7"], &["ask-from-vlan"]),
        (&["card-returned", "bond0"], &["card-returned"]),
        (&["xdp-carry", "7"], &["xdp-carry"]),
        (&["grant-device", "/dev/sdb", "-1"], &["grant-device"]),
        (
            &["view-local-zone", "private", "example.org.", "static"],
            &["view-local-zone"],
        ),
        (
            &[
                "view-local-data",
                "private",
                "host.example.org. A 192.0.2.1",
            ],
            &["view-local-data"],
        ),
        (
            &["view-local-zone-remove", "private", "example.org."],
            &["view-local-zone-remove"],
        ),
        (&["flush-infra", "all"], &["flush-infra"]),
        (&["list-auth-zones"], &["list-auth-zones"]),
        (&["read-credentials", "etcd-ca"], &["read-credentials"]),
        (&["held-back", "lan"], &["held-back"]),
        (&["hold-key", "capslock"], &["hold-key"]),
        (&["io-uring", "privileged"], &["io-uring"]),
        (&["load-profiles", "/run/p"], &["load-profiles"]),
        (&["manager-out-of-reach"], &["manager-out-of-reach"]),
        (&["manager-reached", "a.service"], &["manager-reached"]),
        (
            &["mapping", "/usr/share/fonts", "/run/systemd/volatile-root"],
            &["mapping"],
        ),
        (
            &["opened-beneath", "/home/ada", "Documents"],
            &["opened-beneath"],
        ),
        (
            &["confinement-within", "calls", "executable"],
            &["confinement-within"],
        ),
        (
            &["set-kernel-setting", "net.ipv4.ip_forward=1"],
            &["set-kernel-setting"],
        ),
        (
            &["draft-writes", "/run/d", "1", "4096", "/run/r"],
            &["draft-writes"],
        ),
        (&["trace-rest", "10"], &["trace-rest"]),
        (
            &["hold-accessibility-bus", "10"],
            &["hold-accessibility-bus"],
        ),
        (&["xdp-uncarry", "7"], &["xdp-uncarry"]),
        (&["unlink", "vx0"], &["unlink"]),
        (&["vxlan", "vx0", "42", "4789"], &["vxlan"]),
        (&["weighed", "0", "cat", "-A", "a file"], &["weighed"]),
        (
            &["write-xor-execute", "control", "segment"],
            &["write-xor-execute"],
        ),
        (&["weighed", "--", "-999", "cat"], &["weighed"]),
        (&["take-memory", "150", "512", "77", "1"], &["take-memory"]),
        (
            &["unit-weighs", "--said-alone", "ssh.service", "0"],
            &["unit-weighs"],
        ),
        (
            &[
                "out-of-memory",
                "150",
                "512",
                "-999",
                "64",
                "90",
                "--",
                "a.service",
            ],
            &["out-of-memory"],
        ),
        (
            &[
                "zedlet-weighs",
                "zfs-zed.service",
                "tank",
                "-1000",
                "/a",
                "/b",
            ],
            &["zedlet-weighs"],
        ),
    ];

    /// Verifies: REQ-ARG-17. Technique: partition -- every command, each
    /// with its operands and flags as its starters write them. Oracle:
    /// specification (docs/boot/testd.md, each command's words).
    #[test]
    fn every_command_is_reached_with_its_words() {
        for (words, reached) in REACHED {
            assert_eq!(
                read(words).map(|(names, _)| names),
                Ok(reached.to_vec()),
                "{words:?}"
            );
        }
        let every: Vec<&str> = COMMAND_LINE
            .root
            .commands
            .iter()
            .map(|command| command.name)
            .collect();
        for name in every {
            assert!(
                REACHED
                    .iter()
                    .any(|(words, _)| words.first() == Some(&name)),
                "{name} is never reached"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the words handed on
    /// to another program after `--`, dash words among them, and a value
    /// that is `--` itself. Oracle: specification (POSIX getopt: `--` ends
    /// the options; GNU's `getopt_long`: an option's argument is the next
    /// word, whatever it is).
    #[test]
    fn the_words_after_the_end_of_options_are_handed_on_whole() {
        assert_eq!(
            read(&["read-journal", "--", "-k", "-b", "-o", "cat", "--no-pager"]),
            Ok((
                vec!["read-journal"],
                ["-k", "-b", "-o", "cat", "--no-pager"]
                    .map(str::to_owned)
                    .to_vec()
            ))
        );
        let says = started(
            &COMMAND_LINE,
            &["journal-says", "--line", "--", "--", "--boot"],
        )
        .expect("the words are read");
        assert_eq!(
            says.value::<String>(&super::LINE),
            Ok(Some("--".to_owned()))
        );
        assert_eq!(says.operands, ["--boot"]);
        assert_eq!(
            read(&["watch-segments", "10.0.0.9", "4000", "--", "ip", "-n", "x"]),
            Ok((
                vec!["watch-segments"],
                ["10.0.0.9", "4000", "ip", "-n", "x"]
                    .map(str::to_owned)
                    .to_vec()
            ))
        );
    }

    /// One mistake of each kind the old reader refused, with the words the
    /// tree refuses it in.
    const MISTAKES: &[(&[&str], &str)] = &[
        (&[], "missing command"),
        (
            &["/usr/lib/atomos/expectations"],
            "unknown command '/usr/lib/atomos/expectations'",
        ),
        (&["serve-dhcp", "wire"], "missing own operand"),
        (&["ask-time", "10.0.0.1", "more"], "extra operand 'more'"),
        (
            &["ask-time", "ten"],
            "invalid argument 'ten' for 'ADDRESS': invalid IPv4 address syntax",
        ),
        (
            &["audit-ssh", "10.0.0.1", "65536"],
            "invalid argument '65536' for 'PORT': out of range",
        ),
        (
            &["hold-threads", "many"],
            "invalid argument 'many' for 'MOST': not a decimal number",
        ),
        (
            &["horizon", "gw", "443", "gw", "/r", "0"],
            "invalid argument '0' for 'SECONDS': out of range",
        ),
        (
            &["confinement", "apparmor"],
            "invalid argument 'apparmor' for 'LAYER'\nValid arguments are:\n  - \
             'landlock'\n  - 'seccomp'",
        ),
        (
            &["serve-scanners", "scan0", "10.231.0.11/33"],
            "invalid argument '10.231.0.11/33' for 'SCANNER': no ADDRESS/PREFIX, a prefix \
             of 32 at most, and :held or nothing",
        ),
        (
            &["announce", "mdns", "10.40.0.2", "seen-1"],
            "invalid argument 'seen-1' for 'DEVICE': no LABEL,PORT,ADDRESS and ,gateway \
             or nothing",
        ),
        (
            &["xdp-stopped", "0g"],
            "invalid argument '0g' for 'FRAME': the character at byte 1 is no hexadecimal digit",
        ),
        (
            &["ask-scanner", "/s", "List-Scanners"],
            "invalid argument 'List-Scanners' for 'METHOD': no method's name, letters and \
             digits",
        ),
        (
            &["ask-scanner", "/s", "Scan", "[]"],
            "invalid argument '[]' for 'PARAMETERS': no JSON object",
        ),
        (
            &["journal-says", "--within", "86401", "--line", "a"],
            "invalid argument '86401' for '--within': more than a day",
        ),
        (
            &["journal-says", "--line", "a", "--contains", "b"],
            "options '--contains' and '--line' are mutually exclusive",
        ),
        (
            &["journal-says", "--", "--boot"],
            "missing one of the options '--contains', '--line'",
        ),
        (
            &["journal-says", "--line", "a", "--boot"],
            "unrecognized option '--boot'",
        ),
        (
            &["serve-dns", "--certificate", "/c", "9.9.9.9", "/z"],
            "option '--certificate' requires '--key'",
        ),
        (
            &["service-manager", "stop", "a.service"],
            "unknown command 'stop'",
        ),
        (
            &["service-manager", "list", "awake", "*.timer"],
            "invalid argument 'awake' for 'STATE': no active state of systemd's",
        ),
        (
            &["service-manager", "unit-of", "0"],
            "invalid argument '0' for 'PID': no process",
        ),
        (
            &["service-manager", "run", "a.service"],
            "missing seconds operand",
        ),
        (
            &["service-manager", "run", "a.service", "soon"],
            "invalid argument 'soon' for 'SECONDS': not a decimal number",
        ),
        (
            &["service-manager", "run", "a.service", "86401"],
            "invalid argument '86401' for 'SECONDS': more than a day",
        ),
        (
            &["pam-asks", "--service=atomos-x"],
            "missing option '--account'",
        ),
        (&["pam-asks", "--account=ada"], "missing option '--service'"),
        (&["ask-signer", "early"], "missing named operand"),
        (&["ask-signer", "exporter"], "missing directory operand"),
        (&["mark-unsynchronised", "now"], "extra operand 'now'"),
        (&["resident-pages"], "missing snapshot operand"),
        (&["steer-ahead"], "missing seconds operand"),
        (
            &["audit-tls", "10.0.0.1", "443", "gw", "-", "page", "loose"],
            "invalid argument 'loose' for 'EXCEPTION'\nValid arguments are:\n  - \
             'excepted'\n  - 'strict'",
        ),
        (
            &["read-cost", "/usr", "0", "7", "/run/r"],
            "invalid argument '0' for 'READS': out of range",
        ),
    ];

    /// Verifies: REQ-ARG-17. Technique: partition -- one breaker of each
    /// kind the old reader refused: no command, an unknown one, a missing
    /// operand, an extra one, an address, a port, a number, a choice, a
    /// scanner, a device, a frame, a method and parameters that are none, a
    /// relation broken, and words for `journalctl` not after `--`. Oracle:
    /// specification (coreutils' and glibc's refusals, as
    /// `atomos-arguments` words them).
    #[test]
    fn each_kind_of_mistake_is_refused_in_gnu_s_words() {
        for (words, why) in MISTAKES {
            assert_eq!(refused(words), *why, "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-6. Technique: partition -- an address, a signed
    /// number, a word that is no UTF-8; hexadecimal and not. Oracle:
    /// specification (`FromStr` of each type; RFC 4648 section 8).
    #[test]
    fn a_parsed_value_and_a_frame_read_as_their_types_say() {
        assert_eq!(
            Parsed::<Ipv4Addr>::from_argument(OsStr::new("10.0.0.1")),
            Ok(Parsed(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!(
            Parsed::<i64>::from_argument(OsStr::new("-5")),
            Ok(Parsed(-5))
        );
        assert_eq!(
            Parsed::<i64>::from_argument(<OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(
                b"\xff"
            )),
            Err(Unreadable::because("not UTF-8"))
        );
        assert_eq!(
            Hexadecimal::from_argument(OsStr::new("00ff")),
            Ok(Hexadecimal(vec![0, 0xff]))
        );
        assert!(Hexadecimal::from_argument(OsStr::new("0")).is_err());
        assert_eq!(
            Hexadecimal::from_argument(OsStr::new("0g")),
            Err(Unreadable::because(
                "the character at byte 1 is no hexadecimal digit"
            ))
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every start of the daemon
    /// another crate's tests hold (a claim's script, a test image's unit, a
    /// QEMU test's guest), each crate's golden read where it lies. Oracle:
    /// specification (the tree).
    #[test]
    fn every_start_another_crate_holds_is_read_by_the_tree() {
        let held = atomos_testkit::command_line::unread_held(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(held.unread, Vec::<String>::new());
        assert_eq!(
            held.places,
            [
                "atomos-cli/read-cost",
                "atomos-cli/scanners",
                "atomos-cli/service-manager",
                "atomos-cli/signer",
                "atomos-config/attackers",
                "atomos-config/certificate",
                "atomos-config/confinement",
                "atomos-config/dhcp-breaker",
                "atomos-config/journal",
                "atomos-config/layers",
                "atomos-test-image/air",
                "atomos-test-image/verify",
                "atomos-testkit/ppp"
            ]
        );
    }
}
