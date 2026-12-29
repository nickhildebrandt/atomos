// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's questions: the compositor's connection to the login
//! daemon as the session's leader, on which a connection the daemon makes
//! for a live question of this session is served in the Prompt role while
//! its cookie is live, and the daemon is told what only the compositor
//! knows of the session (`crate::questions`, roadmap M22.227).

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_event_loop::{Generic, LoopHandle, PostAction};
use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::compositor::{
    COMPOSITOR_QUESTION_REFUSED, COMPOSITOR_QUESTIONS_GIVEN_UP,
};
use atomos_wayland::access::ClientAccess;
use atomos_wayland_server::{ClientId, DisconnectReason};

use super::{Error, Screen, Session};
use crate::questions::{Cancel, Event as Question, Presence, Questions};

impl<S: Screen> Session<S> {
    /// Attends to the questions of the session `session` -- logind's name
    /// of it -- on `stream`, the compositor's connection to the login
    /// daemon as the session's leader: from now on, a connection the daemon
    /// makes for a live question of this session is served in the Prompt
    /// role while its cookie is live, and the daemon is told what only the
    /// compositor knows of the session (`crate::questions`).
    pub fn attend_questions(&mut self, stream: UnixStream, session: &str) {
        self.questions = Some(Questions::attend(stream, session));
        self.follow_questions();
    }

    /// The socket of the connection to the login daemon, where the session
    /// attends to its questions: what the loop watches ([`watch_questions`]).
    ///
    /// # Errors
    ///
    /// When it cannot be duplicated.
    pub fn questions_descriptor(&self) -> Option<Result<OwnedFd, io::Error>> {
        self.questions.as_ref().map(Questions::descriptor)
    }

    /// Reads what the login daemon said and acts on it: a question's
    /// connection served or refused, a question ended. Where the connection
    /// failed, or the daemon said what is not read, the connection is given
    /// up and every question ended with it: none is live without the
    /// daemon.
    pub fn read_questions(&mut self) {
        // Held apart while its events are acted on, and put back.
        let Some(mut questions) = self.questions.take() else {
            return;
        };
        let read = questions.events();
        match read {
            Ok(events) => {
                for event in events {
                    self.question(&mut questions, event);
                }
                self.questions = Some(questions);
            }
            Err(error) => {
                self.questions = Some(questions);
                self.said.push(Deferred::new(
                    Priority::Warning,
                    &COMPOSITOR_QUESTIONS_GIVEN_UP,
                    format!(
                        "the protected dialog's questions are given up: {}",
                        atomos_error::said(&error)
                    ),
                ));
                self.end_questions(None);
                self.questions = None;
            }
        }
        self.follow_questions();
    }

    /// Acts on one event of the login daemon's, read on `questions`.
    fn question(&mut self, questions: &mut Questions, event: Question) {
        match event {
            Question::Opened {
                cookie,
                session,
                kind,
                end,
            } => {
                // In front and not leaving: a background session shows no
                // question (decision 0293 rules 2 to 4).
                let front = self.in_front && self.switching.is_none();
                let admitted =
                    questions
                        .book()
                        .admits(questions.session(), front, &cookie, &session, kind);
                let kind = match admitted {
                    Ok(kind) => kind,
                    Err(refusal) => {
                        drop(end);
                        questions.tell_refused(&cookie);
                        self.said.push(Deferred::new(
                            Priority::Warning,
                            &COMPOSITOR_QUESTION_REFUSED,
                            format!(
                                "refused a connection of the question {cookie}: {}",
                                atomos_error::said(&refusal)
                            ),
                        ));
                        return;
                    }
                };
                let access = Arc::new(ClientAccess::shell(kind.role()));
                match self
                    .clients
                    .insert(&mut self.display.handle(), UnixStream::from(end), access)
                {
                    Ok(client) => questions.book_mut().serve(cookie, client.id()),
                    Err(error) => {
                        questions.tell_refused(&cookie);
                        self.client_refused(&error);
                    }
                }
            }
            Question::Ended(cookie) => {
                if let Some(client) = questions.book_mut().end(&cookie) {
                    self.end_prompt_client(&client);
                }
            }
            Question::Unreceived(cookie) => {
                // The compositor could open no more descriptors: this
                // question is lost, the daemon is heard on (R21-11).
                questions.tell_refused(&cookie);
                self.said.push(Deferred::new(
                    Priority::Warning,
                    &COMPOSITOR_QUESTION_REFUSED,
                    format!(
                        "refused a connection of the question {cookie}: its end could not be \
                         received, the compositor can open no more descriptors"
                    ),
                ));
            }
        }
    }

    /// Ends the connection of `client`, of the Prompt role: its windows are
    /// withdrawn at once, its objects go at the next dispatch.
    fn end_prompt_client(&mut self, client: &ClientId) {
        self.desktop.withdraw_prompt_client(client.clone());
        self.display
            .handle()
            .backend_handle()
            .kill_client(client, DisconnectReason::ConnectionClosed);
    }

    /// Ends every live question's connection, telling the daemon why where
    /// `cancel` names it and the connection is still there.
    fn end_questions(&mut self, cancel: Option<Cancel>) {
        let Some(questions) = &mut self.questions else {
            return;
        };
        let ended = questions.book_mut().end_all();
        for (cookie, client) in ended {
            if let (Some(cancel), Some(questions)) = (cancel, &mut self.questions) {
                questions.tell_cancelled(&cookie, cancel);
            }
            self.end_prompt_client(&client);
        }
    }

    /// What follows from the turn for the session's questions: the ending
    /// the desktop asked -- the session locked -- done; the questions whose
    /// dialog left forgotten; the daemon told the session's presence where
    /// it changed; and what is queued for it sent.
    pub(super) fn follow_questions(&mut self) {
        if let Some(cancel) = self.desktop.take_prompt_cancel() {
            self.end_questions(Some(cancel));
        }
        let Some(questions) = &mut self.questions else {
            return;
        };
        let display = self.display.handle();
        questions
            .book_mut()
            .forget_gone(|client| display.backend_handle().get_client_data(client).is_err());
        let presence = Presence {
            locked: self.desktop.is_locked(),
            front: self.in_front,
            focused: self.desktop.focused_client(),
        };
        let clients = &self.clients;
        questions.tell_presence(&presence, |client| clients.peer_pidfd(client)?.ok());
        if let Err(error) = questions.flush() {
            self.said.push(Deferred::new(
                Priority::Warning,
                &COMPOSITOR_QUESTIONS_GIVEN_UP,
                format!(
                    "the protected dialog's questions are given up: {}",
                    atomos_error::said(&error)
                ),
            ));
            self.end_questions(None);
            self.questions = None;
        }
    }
}

/// Adds the connection to the login daemon, where the session attends to
/// its questions ([`Session::attend_questions`]), to the loop of `handle`:
/// read when the daemon said something.
///
/// # Errors
///
/// When its descriptor cannot be duplicated, or the loop refuses it.
pub fn watch_questions<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &Session<S>,
) -> Result<(), Error> {
    let Some(descriptor) = session.questions_descriptor() else {
        return Ok(());
    };
    handle.insert_source(
        Generic::<_, std::convert::Infallible>::new(descriptor?),
        |_, session: &mut Session<S>| {
            session.read_questions();
            // A connection given up is read no more.
            Ok(if session.questions.is_some() {
                PostAction::Continue
            } else {
                PostAction::Remove
            })
        },
    )?;
    Ok(())
}
