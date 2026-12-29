// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-document-store, atomos's own document store
//! (decision 0334): its end, each app's view given, refused and ended, the
//! callers it could not tell, the files that did not answer, and each
//! document made, deleted and granted.

use super::declaration::messages;

messages! {
    /// The store could not serve, or its session bus failed, and it ended.
    DOCUMENT_STORE_ENDED = {
        id: "document-store-ended",
        message_id: 0xde63_89d8_9fe2_491b_84a1_8230_9ee8_58c8,
        kind: Operational,
        category: Reliability,
        title: "The document store ended",
        explanation: "atomos-document-store, the person's document store, \
                      ended with a failure, for the reason the entry says: \
                      nothing names the session's bus -- neither \
                      DBUS_SESSION_BUS_ADDRESS nor the socket bus in \
                      XDG_RUNTIME_DIR --, DBUS_SESSION_BUS_ADDRESS holds no \
                      UTF-8 text, XDG_RUNTIME_DIR is not set though the bus \
                      is named, the bus could not be reached, \
                      org.freedesktop.portal.Documents is held by another \
                      program or could not be taken, or the bus failed \
                      while it served. Until an app asks the bus for the \
                      store again, which starts it, no app is given a file \
                      through it.",
        remedy: "Where another program holds \
                 org.freedesktop.portal.Documents -- another document \
                 store, as xdg-document-portal -- end it: one store serves a \
                 session. Where the bus failed, read dbus-broker's entries \
                 just before this one.",
        finding: None,
    };

    /// An app's view ended: its file system was unmounted or failed.
    DOCUMENT_STORE_VIEW_ENDED = {
        id: "document-store-view-ended",
        message_id: 0xe214_d952_5779_4cba_ae1a_5b7e_9bbf_3011,
        kind: Operational,
        category: Reliability,
        title: "An app's view of its documents ended",
        explanation: "The view of the documents the app the entry names was \
                      given -- a file system the store serves to that app \
                      alone -- ended, for the reason the entry says: the \
                      app's sandbox ended and unmounted it, or its device \
                      failed. The app reaches none of its documents until \
                      its view is given again, as its next start asks.",
        remedy: "Nothing, where the app ended. Where it runs on, start it \
                 again.",
        finding: None,
    };

    /// The files a call handed did not say what they are by the deadline.
    DOCUMENT_STORE_FILES_UNANSWERED = {
        id: "document-store-files-unanswered",
        message_id: 0xaa66_db7a_9d91_49e7_bd82_3471_3176_7007,
        kind: Operational,
        category: Reliability,
        title: "A call's files did not answer in time",
        explanation: "An app handed the store files to make documents of, \
                      and their file system did not say what they are by \
                      the store's deadline: a network file system or a FUSE \
                      server that hangs. The call is refused, so that the \
                      store goes on answering every other caller, and the \
                      worker that asked is left waiting until the file \
                      system answers.",
        remedy: "See to the file system the app's files are on: a server \
                 that does not answer, or a network that is down.",
        finding: None,
    };

    /// A worker left waiting on a call's files ended.
    DOCUMENT_STORE_WORKER_ENDED = {
        id: "document-store-worker-ended",
        message_id: 0x99d4_b3eb_b342_40ac_bd29_bfb6_b29d_cd23,
        kind: Operational,
        category: Reliability,
        title: "A worker left waiting on a call's files ended",
        explanation: "A worker the store left waiting on the files of a call \
                      it had refused -- their file system did not answer in \
                      time -- ended after the time the entry says: the file \
                      system answered at last.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A caller could not be told, and its call was refused.
    DOCUMENT_STORE_CALLER_REFUSED = {
        id: "document-store-caller-refused",
        message_id: 0xa841_fc08_a869_4418_931a_ce3f_e896_e014,
        kind: Operational,
        category: Security,
        title: "A caller of the document store was refused",
        explanation: "The store tells each caller by the unit its process \
                      runs in, as the bus and the kernel say it (decisions \
                      0216 and 0227), and refused a call whose caller it \
                      could not tell, for the reason the entry says: the \
                      bus did not say who it is, it runs as root or another \
                      user than the person the store serves, where it runs \
                      could not be read, or it runs where apps run and as no \
                      app.",
        remedy: "Nothing, where a program not started as an app asked. \
                 Where an app was refused, start it again from the desktop, \
                 which starts it in its own unit.",
        finding: None,
    };

    /// A document was made.
    DOCUMENT_STORE_DOCUMENT_MADE = {
        id: "document-store-document-made",
        message_id: 0xe3a7_3a6d_6ae9_4ed9_be5f_89eb_c26c_52fb,
        kind: Operational,
        category: Security,
        title: "A document was made",
        explanation: "The caller the entry names handed the store a file, \
                      and the store made it a document, granted to the apps \
                      the entry names: they reach that file, and no other, \
                      through their views.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A document was deleted.
    DOCUMENT_STORE_DOCUMENT_DELETED = {
        id: "document-store-document-deleted",
        message_id: 0x889f_c3e6_a675_4007_b0bc_2d3f_83b7_8b00,
        kind: Operational,
        category: Security,
        title: "A document was deleted",
        explanation: "The caller the entry names deleted the document the \
                      entry names: no app reaches its file through the store \
                      any more. The person's file itself is left as it is.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An app was granted a document, or had it taken back.
    DOCUMENT_STORE_PERMISSIONS_CHANGED = {
        id: "document-store-permissions-changed",
        message_id: 0xc297_10e8_5401_403b_8119_2e4f_c9df_2f72,
        kind: Operational,
        category: Security,
        title: "What an app may do with a document changed",
        explanation: "The caller the entry names granted the app the entry \
                      names what the entry says on a document, or took it \
                      back; a permission taken back ends what the app reads \
                      or writes through it at once.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An app was given its view.
    DOCUMENT_STORE_VIEW_GIVEN = {
        id: "document-store-view-given",
        message_id: 0x46e1_bdf7_bdf6_4617_9606_c7d7_e740_a5fd,
        kind: Operational,
        category: Security,
        title: "An app was given its view of its documents",
        explanation: "The store mounted a file system of the app's alone, \
                      which holds the documents it was given and nothing \
                      else, and handed it to the app's sandbox detached, to \
                      be attached where the app reads its documents \
                      (decision 0334).",
        remedy: "Nothing.",
        finding: None,
    };

    /// An app's view could not be made.
    DOCUMENT_STORE_VIEW_NOT_GIVEN = {
        id: "document-store-view-not-given",
        message_id: 0x3f15_4665_a90a_46d9_a3f6_1f92_ec1f_11ae,
        kind: Operational,
        category: Reliability,
        title: "An app was given no view of its documents",
        explanation: "The store could not make the file system the app the \
                      entry names would see its documents in, for the \
                      reason the entry says: the kernel refused the store \
                      its user namespace or the mount, or FUSE is not \
                      there. The app reaches none of its documents.",
        remedy: "Where the kernel says FUSE is not there, load its module \
                 (fuse). Where user namespaces are refused, see that the \
                 image allows the person's services one.",
        finding: None,
    };

    /// An app's view sent a request the store could not read.
    DOCUMENT_STORE_REQUEST_UNREADABLE = {
        id: "document-store-request-unreadable",
        message_id: 0x0a3c_a7ad_74b2_4aff_870b_c492_7032_c43c,
        kind: Operational,
        category: Security,
        title: "An app's view sent a request that does not read",
        explanation: "The kernel handed the store a request from the view of \
                      the app the entry names that the store could not read \
                      as FUSE's protocol has it, for the reason the entry \
                      says. The request is answered with an error, and the \
                      view goes on.",
        remedy: "Report it, with the entry: the kernel speaks a form of \
                 FUSE the store does not read.",
        finding: None,
    };
}
