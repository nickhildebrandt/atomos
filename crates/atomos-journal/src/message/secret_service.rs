// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-secret-service, a person's own Secret Service:
//! its start and end, the connections its socket refuses, a change it
//! could not keep, and its audit records -- every secret it handed out or
//! kept, every call of a program it does not serve, and every answer of
//! the Secret portal's back end, by the item's number in its collection or
//! the app and by the program that asked, never the item's label, a
//! person's content (CONTRIBUTING §12d), and never the secret -- said
//! whole however many there are (decision 0256 §3).

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// The provider could not start: its places, another start of it, its
    /// store or its key, the session bus, its name or its socket.
    SECRET_SERVICE_NOT_STARTED = {
        id: "secret-service-not-started",
        message_id: 0x0b85_bf25_be69_4f4f_8def_10e7_d7a6_313a,
        kind: Operational,
        category: Reliability,
        title: "The person's Secret Service could not start",
        explanation: "The provider of the person's secrets did not start, \
                      and no program of the session can keep or read a \
                      secret until it does. The entry says why: the session \
                      names no runtime or data directory, a directory of the \
                      provider's could not be made the person's, another \
                      start of the provider holds its runtime directory, its \
                      data and runtime directories are one, the store's key \
                      or the store could not be read, the session bus could \
                      not be reached, another program holds \
                      `org.freedesktop.secrets` on it, or the provider's \
                      socket could not be made.",
        remedy: "Mend what the entry names -- a full or read-only home, a \
                 key or store that is no longer the provider's, another \
                 keyring started in the session, another start of the \
                 provider still running (end it, or give a nested session \
                 a runtime directory of its own), a data directory \
                 (XDG_DATA_HOME) that leads to the runtime directory \
                 (XDG_RUNTIME_DIR: set them apart) -- and log in again; \
                 the person's service manager starts the provider with \
                 the session.",
        finding: None,
    };

    /// The person's store is gone and its key is there: lost, never made
    /// again empty.
    SECRET_STORE_LOST = {
        id: "secret-store-lost",
        message_id: 0xffc5_10f4_3743_41b6_ac8b_1c02_cf11_1eef,
        kind: Operational,
        category: Security,
        title: "The person's secret store is lost",
        explanation: "The key the person's secret store is sealed under is \
                      there, and the store is not: the store is written with \
                      its key at the person's first start, so what the person \
                      kept in it -- passwords, keys, tokens -- is lost, or \
                      was taken away. No store is made again, empty, in its \
                      place: the provider does not start, and no program of \
                      the session can keep or read a secret until the store \
                      is back.",
        remedy: "Put the store back from the person's backups, the file \
                 secrets beside its key in the provider's directory, and log \
                 in again.",
        finding: None,
    };

    /// The provider serves the person's secrets.
    SECRET_SERVICE_SERVING = {
        id: "secret-service-serving",
        message_id: 0x5b47_7ea4_6963_4d02_8667_2843_bea1_3922,
        kind: Operational,
        category: Security,
        title: "The person's Secret Service serves their secrets",
        explanation: "The provider opened the person's store with the \
                      session's key, took `org.freedesktop.secrets` on the \
                      session bus and listens on its own socket in the \
                      person's runtime directory. The entry says how many \
                      secrets in how many collections it serves.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The provider stopped serving: its session bus went away, or its
    /// loop could not wait.
    SECRET_SERVICE_ENDED = {
        id: "secret-service-ended",
        message_id: 0x86d2_2dd2_7212_4e8c_a794_2df4_6676_edfc,
        kind: Operational,
        category: Reliability,
        title: "The person's Secret Service stopped serving",
        explanation: "The provider ended: the session bus it served on went \
                      away, or its loop could not wait on the bus and its \
                      socket. No secret can be kept or read until it starts \
                      again. At the end of the person's session this is how \
                      it ends, the bus gone; at any other time the bus or \
                      the loop failed, which the entry says.",
        remedy: "Nothing, where the person logged out. Otherwise read the \
                 entries of the session bus before this one, which say why \
                 it went, and log in again.",
        finding: None,
    };

    /// A connection to the provider's socket did not authenticate as D-Bus
    /// asks.
    SECRET_SERVICE_CONNECTION_NOT_AUTHENTICATED = {
        id: "secret-service-connection-not-authenticated",
        message_id: 0x7677_af1c_9a96_4869_9342_b22f_71d3_31ac,
        kind: Operational,
        category: Security,
        title: "A connection to the Secret Service's socket did not authenticate",
        explanation: "A process of the person's connected to the provider's \
                      own socket and did not complete D-Bus's authentication \
                      in time, or said something else: it was let go, and \
                      nothing was handed out. The entry says what failed.",
        remedy: "Nothing, where it does not come again. Where it does, the \
                 program that connects speaks no D-Bus on the socket: \
                 report it to whoever made it.",
        finding: None,
    };

    /// A change a caller asked for could not be kept on disk, and was
    /// undone.
    SECRET_SERVICE_CHANGE_UNDONE = {
        id: "secret-service-change-undone",
        message_id: 0x6e11_1f0a_26af_44e1_a5a1_f265_7e9a_2788,
        kind: Operational,
        category: Reliability,
        title: "A change of the person's secrets could not be kept, and was undone",
        explanation: "A program asked the provider to change the person's \
                      store -- keep a secret, delete one, make a collection \
                      -- and the store could not be written on disk: the \
                      change was undone, the store again what the disk holds, \
                      and the program was answered that it failed. Nothing \
                      it was told of is lost. The entry names the program \
                      and what the file system said.",
        remedy: "Make room in the person's home, or mend what the file \
                 system said, and have the program keep its secret again.",
        finding: None,
    };

    /// An audit record: secrets were handed out to a program.
    SECRET_SERVICE_SECRET_GIVEN = {
        id: "secret-service-secret-given",
        message_id: 0xb92c_82de_4042_4b4e_a687_d6ac_7268_9436,
        kind: Operational,
        category: Security,
        title: "A secret of the person's was given to a program",
        explanation: "The provider handed a secret out of the person's store \
                      to the program the entry names, told by the unit its \
                      process runs in, on the connection it names. The entry \
                      names the item by its collection and its number there, \
                      as its object's path does, never by its label -- the \
                      person's words -- and never the secret; a program that \
                      asks for several at once has an entry for each. It is \
                      an audit record, said however often a program asks.",
        remedy: "Nothing, where the program is one the person keeps the \
                 secret for. Where it is not, it may read every secret of \
                 the person's: find it by its unit and take it away, then \
                 change the secrets it read.",
        finding: None,
    };

    /// An audit record: a secret was kept for a program.
    SECRET_SERVICE_SECRET_KEPT = {
        id: "secret-service-secret-kept",
        message_id: 0x3ac4_be18_9a27_48b9_accd_ff08_de85_b6cc,
        kind: Operational,
        category: Security,
        title: "A secret was kept for a program",
        explanation: "The provider kept a secret in the person's store -- a \
                      new item, or a new secret of one -- for the program \
                      the entry names, told by the unit its process runs in, \
                      on the connection it names, and kept it on disk before \
                      it answered. The entry names the item by its \
                      collection and its number there, as its object's path \
                      does, never by its label -- the person's words -- and \
                      never the secret. It is an \
                      audit record, said however often a program asks.",
        remedy: "Nothing, where the program is one the person keeps the \
                 secret for.",
        finding: None,
    };

    /// An audit record: the Secret portal's back end refused a caller that
    /// is not its front end.
    SECRET_SERVICE_PORTAL_REFUSED = {
        id: "secret-service-portal-refused",
        message_id: 0x864f_e051_5b3f_43d1_9be1_b665_f95b_2881,
        kind: Operational,
        category: Security,
        title: "The Secret portal's back end refused a program that is not its front end",
        explanation: "A program asked the provider's back end of the Secret \
                      portal for an app's secret, and is not the portal's \
                      front end, `atomos-portal.service`: it was refused, \
                      and given nothing. The entry names the program, told \
                      by the unit its process runs in, and its connection. \
                      It is an audit record, said however often it asks.",
        remedy: "Find the program by its unit: it asked for another app's \
                 secret past the portal, which no app has a reason to do.",
        finding: None,
    };

    /// An audit record: the provider refused a call of a process it does
    /// not serve.
    SECRET_SERVICE_CALLER_REFUSED = {
        id: "secret-service-caller-refused",
        message_id: 0xd919_219f_7d71_49e7_8bce_791c_7942_a7fc,
        kind: Operational,
        category: Security,
        title: "The person's Secret Service refused a program it does not serve",
        explanation: "A process called the provider on the session bus that \
                      is not the person's -- the bus named another user's, \
                      root's among them, or could not say whose it is --: \
                      the person's Secret Service serves the person alone, \
                      so the call was refused and given nothing. The entry \
                      says why and names its connection. It is an audit \
                      record, said however often it calls.",
        remedy: "Where the entry says the bus did not say who the process \
                 is -- it did not answer in time, or handed no pidfd --, \
                 the program asks again and is told at its next call: look \
                 at the session bus's load. Where it names another user, \
                 find the process by its connection: no program of another \
                 user has a reason to ask for the person's secrets.",
        finding: None,
    };

    /// An audit record: the Secret portal's back end made an app's secret.
    SECRET_SERVICE_PORTAL_SECRET_MADE = {
        id: "secret-service-portal-secret-made",
        message_id: 0xd075_c2d3_40ec_423e_ad88_939c_b49a_823a,
        kind: Operational,
        category: Security,
        title: "The Secret portal made an app's secret",
        explanation: "The portal's front end asked for the secret of the app \
                      the entry names, which had none: the provider made one \
                      at random and kept it in the person's store, to give \
                      that app alone from now on. It is an audit record.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An audit record: the Secret portal's back end handed an app its
    /// secret.
    SECRET_SERVICE_PORTAL_SECRET_HANDED = {
        id: "secret-service-portal-secret-handed",
        message_id: 0xe272_89ce_a8eb_4ff5_8b20_f3cd_8c5d_21c0,
        kind: Operational,
        category: Security,
        title: "The Secret portal handed an app its secret",
        explanation: "The provider wrote the secret of the app the entry \
                      names into the descriptor the portal's front end \
                      handed over, for that app to read. It is an audit \
                      record, said however often the app asks.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An audit record: an app's secret could not be written into the
    /// descriptor the portal handed over.
    SECRET_SERVICE_PORTAL_SECRET_NOT_HANDED = {
        id: "secret-service-portal-secret-not-handed",
        message_id: 0x2e47_9cc6_333d_4906_a56a_f1d3_930d_d741,
        kind: Operational,
        category: Security,
        title: "The Secret portal could not hand an app its secret",
        explanation: "The provider could not write the secret of the app the \
                      entry names into the descriptor the portal's front end \
                      handed over -- the app closed its end, or did not read \
                      in time -- and answered that it failed. The entry says \
                      what the descriptor said. It is an audit record.",
        remedy: "Nothing, where the app asks again. Where it never gets its \
                 secret, start the app again.",
        finding: None,
    };
}

/// The field of the audit records and of [`SECRET_SERVICE_PORTAL_REFUSED`]
/// that names the program that asked, told by the unit its process runs in
/// (`app.slice/app-org.example.App.service`); `outside` for a process
/// outside the person's service manager, `untold` for one that could not be
/// told, `unadmitted` for one the provider does not serve
/// ([`SECRET_SERVICE_CALLER_REFUSED`]), why being the entry's text's.
pub const PROGRAM: FieldName = FieldName::new("ATOMOS_SECRET_SERVICE_PROGRAM");

/// The field of the same entries that names the connection it asked on:
/// its unique name on the session bus (`:1.40`), which begins with a
/// colon, or its number on the provider's socket (`1`).
pub const CONNECTION: FieldName = FieldName::new("ATOMOS_SECRET_SERVICE_CONNECTION");

/// The field of [`SECRET_SERVICE_SECRET_GIVEN`] and
/// [`SECRET_SERVICE_SECRET_KEPT`] that names the item's collection.
pub const COLLECTION: FieldName = FieldName::new("ATOMOS_SECRET_SERVICE_COLLECTION");

/// The field of [`SECRET_SERVICE_SECRET_GIVEN`] and
/// [`SECRET_SERVICE_SECRET_KEPT`] that names the item by its number in its
/// collection, as its object's path does (`.../collection/login/3`) --
/// never by its label, which is the person's content (CONTRIBUTING §12d,
/// decision 0242), and never its secret.
pub const ITEM: FieldName = FieldName::new("ATOMOS_SECRET_SERVICE_ITEM");

/// The field of the Secret portal's records that names the app whose
/// secret it is, by its id.
pub const APP: FieldName = FieldName::new("ATOMOS_SECRET_SERVICE_APP");

/// Every field of the provider's entries, each named once: what a reader
/// of the journal asks for by name.
pub const FIELDS: [FieldName; 5] = [PROGRAM, CONNECTION, COLLECTION, ITEM, APP];

#[cfg(test)]
mod tests {
    use super::FIELDS;

    /// Requirement: every field of the provider's entries is its own
    /// (decision 0256 §2), each named once, so that a reader asking for
    /// them by name reads each once. Oracle: the names written out.
    #[test]
    fn every_field_is_the_secret_service_s_and_named_once() {
        let fields = FIELDS;
        let mut names: Vec<&str> = fields.iter().map(super::FieldName::word).collect();
        assert!(
            names
                .iter()
                .all(|name| name.starts_with("ATOMOS_SECRET_SERVICE_")),
            "{names:?}"
        );
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), fields.len());
    }
}
