// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen casts' streams (roadmap M22.81, decision 0219): each cast a
//! video node of the person's PipeWire, which the compositor produces
//! through atomos's own client of its native protocol
//! ([`atomos_pipewire::stream::Producer`]), on a thread of their own.
//!
//! **Its own thread.** Making a node asks the daemon and waits for its
//! answer, and the graph wakes a node at its own pace: none of it is the
//! compositor's thread's to wait for (rulebook R22.45). The compositor's
//! thread hands a cast's pictures over through its mailbox
//! ([`crate::capture::Mailbox`]), the newest alone, and asks streams made
//! and ended through a channel; the thread says what came of them through
//! another, and wakes the compositor's loop. Nothing the thread does holds
//! a frame of the screen.
//!
//! **One connection a stream.** Each stream is a client of its own, with
//! its node: a stream that fails -- its daemon gone, a consumer's buffers
//! the daemon named wrong -- ends alone, and so does its connection.
//!
//! **A slow consumer drops frames, never the desktop's.** A picture is
//! written into a buffer no consumer holds; where every buffer is held, it
//! is dropped ([`atomos_pipewire::stream::Producer::write_frame`]), and the
//! mailbox keeps the newest for the next.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use atomos_event_loop::{EventLoop, Generic, LoopHandle, Ping, PostAction, RegistrationToken};
use atomos_pipewire::client_node::ClientNodeEvent;
use atomos_pipewire::connection::{Connection, SOCKET};
use atomos_pipewire::param::VideoOffer;
use atomos_pipewire::pod::{Fraction, Text};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::Event;
use atomos_pipewire::stream::Producer;

use crate::capture::{Mailbox, Picture, Wake};

/// The longest the thread waits for each answer of the daemon's: a quarter
/// of what the caller waits for its call's, so that the connection and the
/// node, each an answer, are made within the half the interfaces leave a
/// stream to start in ([`crate::interfaces::JUDGED_WITHIN`]). A bound of
/// liveness alone: a daemon that answers is waited for, never timed.
pub const ANSWERED_WITHIN: Duration =
    Duration::from_secs(atomos_dbus::connection::REPLY_TIMEOUT.as_secs() / 4);

/// The most streams at once: each its client, its node and its buffers in
/// the daemon.
pub const MOST_STREAMS: usize = 16;

/// Why a stream was not made, or ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket bound in is not a socket of the person's own.
    #[error("the PipeWire socket bound in is not the person's own")]
    Unhanded(#[source] atomos_syscall::fs::Unfit),
    /// The directory the socket is in could not be opened.
    #[error("the PipeWire socket's directory could not be opened")]
    Directory(#[source] std::io::Error),
    /// The daemon could not be connected to.
    #[error("PipeWire could not be connected to")]
    Connection(#[source] atomos_pipewire::connection::Error),
    /// The stream's node could not be made.
    #[error("the stream's node could not be made")]
    Node(#[source] atomos_pipewire::stream::Error),
    /// The connection's socket could not be watched by the thread's loop.
    #[error("the connection's socket could not be watched")]
    Socket(#[source] std::io::Error),
    /// The loop took no more sources.
    #[error("the streams' loop took no more sources")]
    Loop(#[source] atomos_event_loop::Error),
    /// What the daemon sent could not be read.
    #[error("what PipeWire sent could not be read")]
    Received(#[source] atomos_pipewire::connection::Error),
    /// The node could not do what the daemon asked of it.
    #[error("the stream's node could not do what PipeWire asked")]
    Handled(#[source] atomos_pipewire::stream::Error),
    /// The daemon refused the stream.
    #[error("PipeWire refused the stream: {0}")]
    Refused(atomos_pipewire::protocol::Refusal),
    /// A cycle of the node failed.
    #[error("a cycle of the stream's node failed")]
    Cycle(#[source] atomos_pipewire::stream::Error),
}

/// What the compositor asks of the thread.
#[derive(Debug)]
pub enum Asked {
    /// A stream made for the cast `cast`: pictures of `width` by `height`
    /// pixels, at most `rate` a second, from `mailbox`.
    Start {
        /// The cast's number.
        cast: u64,
        /// The pictures' width, in pixels.
        width: u32,
        /// Their height.
        height: u32,
        /// The most a second, as a fraction: the primary output's refresh.
        rate: Fraction,
        /// Where they come from.
        mailbox: Arc<Mailbox>,
    },
}

/// What came of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// Its node is in the graph, by this global's id: what a consumer
    /// links to.
    Started {
        /// The cast's number.
        cast: u64,
        /// The node's global.
        node: u32,
    },
    /// It began streaming -- a consumer linked to its node, and the graph
    /// runs it -- or stopped: paused, or its last link gone. Only a cast
    /// that streams is drawn.
    Streaming {
        /// The cast's number.
        cast: u64,
        /// Whether it streams now.
        streaming: bool,
    },
    /// It ended, or was never made, for this reason.
    Ended {
        /// The cast's number.
        cast: u64,
        /// Why, said.
        why: String,
    },
}

/// The compositor's side of every stream: the asks it sends, what wakes
/// the thread for them and for the pictures, and what the thread told.
#[derive(Debug)]
pub struct Streams {
    /// The asks, until the streams end: dropped, the thread ends.
    asked: Option<mpsc::SyncSender<Asked>>,
    /// The casts whose streams are to end, kept apart from the asks so
    /// that no end is ever refused for want of room: each is a cast whose
    /// start the thread took, and so as bounded as the streams are.
    stops: Arc<Mutex<BTreeSet<u64>>>,
    /// What wakes the thread once something is asked.
    asking: Wake,
    told: mpsc::Receiver<Told>,
    /// What wakes the thread once a picture is put in a mailbox.
    pictures: Wake,
}

impl Streams {
    /// The thread of the streams, started: each a client of the daemon at
    /// the socket [`SOCKET`] in `directory`, each thing told through the
    /// channel [`Streams::take_told`] reads, and `woken` pinged where a
    /// loop is to be woken for it.
    ///
    /// # Errors
    ///
    /// When the thread or what wakes it cannot be made.
    pub fn start(directory: PathBuf, woken: Option<Ping>) -> Result<Self, std::io::Error> {
        let (asked, asks) = mpsc::sync_channel(2 * MOST_STREAMS);
        let asking = Wake::new()?;
        let pictures = Wake::new()?;
        let (tell, told) = mpsc::channel();
        let stops = Arc::new(Mutex::new(BTreeSet::new()));
        let handed = Handed {
            directory,
            asks,
            stops: Arc::clone(&stops),
            tell,
            woken,
        };
        let (asking_there, pictures_there) = (asking.clone(), pictures.clone());
        std::thread::Builder::new()
            .name(String::from("streams"))
            .spawn(move || {
                // A loop that cannot be made or fails makes no stream more:
                // each ask is then never answered, and its caller is
                // refused at its bound.
                let _ended = run(handed, &asking_there, &pictures_there);
            })?;
        Ok(Self {
            asked: Some(asked),
            stops,
            asking,
            told,
            pictures,
        })
    }

    /// What wakes the thread once a picture waits in a mailbox: each
    /// stream's mailbox is made with it.
    #[must_use]
    pub fn pictures(&self) -> Wake {
        self.pictures.clone()
    }

    /// Asks the thread `asked`. One it does not take -- the thread gone,
    /// or twice [`MOST_STREAMS`] asks waiting -- is never answered, and
    /// its caller is refused at its bound
    /// ([`crate::interfaces::JUDGED_WITHIN`]).
    pub fn ask(&self, asked: Asked) {
        let _taken = self.asked.as_ref().map(|sender| sender.try_send(asked));
        self.asking.wake();
    }

    /// Asks the thread to end the stream of `cast`, its node gone from the
    /// graph: never refused, whatever waits.
    pub fn stop(&self, cast: u64) {
        self.stops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(cast);
        self.asking.wake();
    }

    /// What the thread told since the last call, taken.
    #[must_use]
    pub fn take_told(&self) -> Vec<Told> {
        self.told.try_iter().collect()
    }
}

impl Drop for Streams {
    /// Ends the thread: its asks closed, and it woken to find so; each
    /// stream ends with it.
    fn drop(&mut self) {
        drop(self.asked.take());
        self.asking.wake();
    }
}

/// What the thread is handed by the compositor's side.
struct Handed {
    directory: PathBuf,
    asks: mpsc::Receiver<Asked>,
    stops: Arc<Mutex<BTreeSet<u64>>>,
    tell: mpsc::Sender<Told>,
    woken: Option<Ping>,
}

/// Runs the thread's loop with what it was `handed`, woken by `asking`
/// for the asks and by `pictures` for the pictures, until the
/// compositor's side is gone.
///
/// # Errors
///
/// Where the loop cannot be made, takes no source or fails.
fn run(handed: Handed, asking: &Wake, pictures: &Wake) -> Result<(), atomos_event_loop::Error> {
    let mut event_loop = EventLoop::<Thread>::new()?;
    let handle = event_loop.handle();
    let (asked_by, written_by) = (asking.clone(), pictures.clone());
    let asks = handle.insert_source(
        Generic::<_, Infallible>::new(asking.file()),
        move |_, thread: &mut Thread| {
            asked_by.take();
            Ok(thread.asks())
        },
    );
    asks?;
    let written = handle.insert_source(
        Generic::<_, Infallible>::new(pictures.file()),
        move |_, thread: &mut Thread| {
            written_by.take();
            thread.write_pictures();
            Ok(PostAction::Continue)
        },
    );
    written?;
    let Handed {
        directory,
        asks,
        stops,
        tell,
        woken,
    } = handed;
    let mut thread = Thread {
        directory,
        asks,
        stops,
        streams: BTreeMap::new(),
        tell,
        woken,
        running: true,
        handle,
    };
    while thread.running {
        event_loop.dispatch(None, &mut thread)?;
    }
    Ok(())
}

/// One stream on the thread: its connection, its node, where its
/// pictures come from, and the loop's sources of its socket and its
/// eventfd -- held by the thread and by each of its sources.
struct Stream {
    connection: Connection,
    producer: Producer,
    mailbox: Arc<Mailbox>,
    /// The newest picture, kept: a consumer linked after it was drawn is
    /// handed it, since a still window draws no other.
    newest: Option<Picture>,
    /// Whether the newest was written since it came or the format was
    /// chosen anew.
    written: bool,
    /// Whether the compositor was told its node.
    told: bool,
    /// Whether the compositor was told it streams.
    streaming: bool,
    socket: Option<RegistrationToken>,
    wake: Option<RegistrationToken>,
}

/// A stream, as the thread and its sources hold it.
type Shared = Rc<RefCell<Stream>>;

impl Stream {
    /// Takes in what came on its connection, the newest picture handed on
    /// where the stream now streams or its format was chosen anew; why it
    /// failed, which ends it.
    fn take_in(&mut self) -> Result<(), Error> {
        let format_before = self.producer.format();
        while let Some(event) = self
            .connection
            .receive(Duration::ZERO)
            .map_err(Error::Received)?
        {
            if let Some(event) = of_the_node(event)? {
                let handled = self
                    .producer
                    .handle(&mut self.connection, event, ANSWERED_WITHIN);
                handled.map_err(Error::Handled)?;
            }
        }
        self.written &= self.producer.format() == format_before;
        self.write_newest();
        Ok(())
    }

    /// Runs a cycle of its node, woken by the graph, and writes what waits
    /// into a buffer a consumer gave back; why it failed, which ends it.
    fn cycle(&mut self) -> Result<(), Error> {
        let cycled = self.producer.process();
        cycled.map_err(Error::Cycle)?;
        self.write_newest();
        Ok(())
    }

    /// Writes the newest picture where it is not yet and the stream takes
    /// it: streaming, of its size -- the one size it offers --, a buffer
    /// free; else it waits for the next cycle, which may free one, or for
    /// a picture that fits.
    fn write_newest(&mut self) {
        let format = self.producer.format();
        let fits = |picture: &&Picture| {
            format.as_ref().is_some_and(|format| {
                format.width == picture.width && format.height == picture.height
            })
        };
        let streaming = !self.written && self.producer.is_streaming();
        let Some(picture) = self.newest.as_ref().filter(|_| streaming).filter(fits) else {
            return;
        };
        self.written = self
            .producer
            .write_frame(|block, at, _stride| block.write(at, &picture.pixels))
            .unwrap_or(false);
    }
}

/// The node's own of `event`, none where it is the connection's; why the
/// stream ends where the daemon refused it.
fn of_the_node(event: Event) -> Result<Option<ClientNodeEvent>, Error> {
    match event {
        Event::ClientNode(event) => Ok(Some(event)),
        Event::Error(refusal) => Err(Error::Refused(refusal)),
        _ => Ok(None),
    }
}

/// The thread's state.
struct Thread {
    directory: PathBuf,
    asks: mpsc::Receiver<Asked>,
    stops: Arc<Mutex<BTreeSet<u64>>>,
    streams: BTreeMap<u64, Shared>,
    tell: mpsc::Sender<Told>,
    woken: Option<Ping>,
    running: bool,
    handle: LoopHandle<Thread>,
}

impl Thread {
    /// Tells the compositor `told`, and wakes it.
    fn tell(&self, told: Told) {
        // A compositor gone hears nothing; the thread ends with its asks.
        let _told = self.tell.send(told);
        self.woken.iter().for_each(Ping::ping);
    }

    /// Does what the compositor asked since the last time: whether the
    /// asks' eventfd stays a source -- not once the compositor's side is
    /// gone, which ends the thread and every stream with it.
    fn asks(&mut self) -> PostAction {
        // The asks and the stops are taken together, the stops held: a
        // stop taken is of a cast whose start was asked before it, and so
        // is among these asks or among those taken before -- none waits
        // for a start yet to come.
        let (asked, stops, kept) = {
            let mut stops = self.stops.lock().unwrap_or_else(PoisonError::into_inner);
            let mut asked = Vec::new();
            let kept = loop {
                match self.asks.try_recv() {
                    Ok(one) => asked.push(one),
                    Err(mpsc::TryRecvError::Empty) => break PostAction::Continue,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        self.running = false;
                        break PostAction::Remove;
                    }
                }
            };
            (asked, std::mem::take(&mut *stops), kept)
        };
        // The ends first: no more streams run at once than the interfaces
        // let casts ([`MOST_STREAMS`]), each start of theirs asked after
        // the stop of the cast it took the place of.
        let ended: Vec<Shared> = stops
            .iter()
            .filter_map(|cast| self.streams.remove(cast))
            .collect();
        for stream in &ended {
            self.end(stream);
        }
        asked
            .into_iter()
            .filter(|Asked::Start { cast, .. }| !stops.contains(cast))
            .for_each(|asked| self.asked(asked));
        kept
    }

    /// Does what the compositor asked.
    fn asked(&mut self, asked: Asked) {
        let Asked::Start {
            cast,
            width,
            height,
            rate,
            mailbox,
        } = asked;
        match self.made(cast, width, height, rate, mailbox) {
            // What came while the node was made waits read already, the
            // node's global among it: no socket says so again.
            // Its socket's source is not this one: where it failed, it is
            // removed with the stream.
            Ok(stream) => {
                let _kept = self.received(cast, &stream, |_: &mut Stream| ());
            }
            Err(error) => self.tell(Told::Ended {
                cast,
                why: atomos_error::said(&error),
            }),
        }
    }

    /// The stream of `cast` made, its node active and its socket a source
    /// of the thread's loop; why not.
    fn made(
        &mut self,
        cast: u64,
        width: u32,
        height: u32,
        rate: Fraction,
        mailbox: Arc<Mailbox>,
    ) -> Result<Shared, Error> {
        // Bound by systemd as root, following a link of the person's in its
        // place: the socket itself, and the person's -- the compositor's
        // user's -- or nothing is streamed.
        atomos_syscall::fs::handed(
            &self.directory.join(SOCKET),
            atomos_syscall::fs::FileType::Socket,
            atomos_syscall::process::geteuid(),
        )
        .map_err(Error::Unhanded)?;
        let directory = File::open(&self.directory).map_err(Error::Directory)?;
        let mut connection = Connection::open(
            directory.as_fd(),
            SOCKET,
            &properties(&[("application.name", "atomos-compositor")]),
            ANSWERED_WITHIN,
        )
        .map_err(Error::Connection)?;
        let producer = Producer::create(
            &mut connection,
            &properties(&[
                ("node.name", &format!("atomos-cast-{cast}")),
                ("node.description", "a screen cast of the compositor"),
                ("media.class", "Video/Source"),
                // PipeWire's role of a screen's pictures (`PW_KEY_MEDIA_ROLE`):
                // what tells a cast from a camera, whose class is the same.
                ("media.role", "Screen"),
                // Driven by the graph's driver where no consumer drives it.
                ("node.want-driver", "true"),
            ]),
            VideoOffer {
                width,
                height,
                most_rate: Some(rate),
            },
            ANSWERED_WITHIN,
        )
        .map_err(Error::Node)?;
        let socket: OwnedFd = connection
            .as_fd()
            .try_clone_to_owned()
            .map_err(Error::Socket)?;
        // A picture put before the stream was made, whose wake the thread
        // took while the stream was not yet among its own.
        let newest = mailbox.take();
        let stream = Rc::new(RefCell::new(Stream {
            connection,
            producer,
            mailbox,
            newest,
            written: false,
            told: false,
            streaming: false,
            socket: None,
            wake: None,
        }));
        let held = Rc::clone(&stream);
        let token = self
            .handle
            .insert_source(
                Generic::<_, Infallible>::new(socket),
                move |_, thread: &mut Self| {
                    // Its socket's source is this one, removed as it returns.
                    Ok(thread.received(cast, &held, |stream| stream.socket = None))
                },
            )
            .map_err(Error::Loop)?;
        stream.borrow_mut().socket = Some(token);
        self.streams.insert(cast, Rc::clone(&stream));
        Ok(stream)
    }

    /// Takes in what came on the connection of `cast`'s `stream`: whether
    /// its socket stays a source; `forget` lets go of the source that
    /// called, where it is removed as it returns.
    fn received(&mut self, cast: u64, stream: &Shared, forget: impl Fn(&mut Stream)) -> PostAction {
        let taken = stream.borrow_mut().take_in();
        let taken = taken.map(|()| {
            self.tell_started(cast, stream);
            self.tell_streaming(cast, stream);
            self.watch_wake(cast, stream);
        });
        self.went(cast, taken, forget)
    }

    /// Runs a cycle of `cast`'s `stream`, woken by the graph: whether its
    /// eventfd stays a source.
    fn cycle(&mut self, cast: u64, stream: &Shared) -> PostAction {
        let cycled = stream.borrow_mut().cycle();
        // Its eventfd's source is this one, removed as it returns.
        self.went(cast, cycled, |stream| stream.wake = None)
    }

    /// What came of the stream of `cast` by one of its sources: where it
    /// failed, it ends, the compositor is told why, and the source --
    /// which `forget` lets go of -- is removed.
    fn went(
        &mut self,
        cast: u64,
        came: Result<(), Error>,
        forget: impl Fn(&mut Stream),
    ) -> PostAction {
        let Err(error) = came else {
            return PostAction::Continue;
        };
        let ended: Vec<Shared> = self.streams.remove(&cast).into_iter().collect();
        for stream in &ended {
            forget(&mut stream.borrow_mut());
            self.end(stream);
        }
        self.tell(Told::Ended {
            cast,
            why: atomos_error::said(&error),
        });
        PostAction::Remove
    }

    /// Tells the compositor the node of `cast`'s `stream`, once its global
    /// is known.
    fn tell_started(&self, cast: u64, stream: &Shared) {
        let mut held = stream.borrow_mut();
        let node = held
            .connection
            .global_of(held.producer.node())
            .filter(|_| !held.told);
        held.told |= node.is_some();
        drop(held);
        if let Some(node) = node {
            self.tell(Told::Started { cast, node });
        }
    }

    /// Tells the compositor whether `cast`'s `stream` streams, where that
    /// changed since it was last told: what came on its connection -- a
    /// format, buffers, a start or a pause -- is what changes it.
    fn tell_streaming(&self, cast: u64, stream: &Shared) {
        let mut held = stream.borrow_mut();
        let streaming = held.producer.is_streaming();
        let changed = held.streaming != streaming;
        held.streaming = streaming;
        drop(held);
        if changed {
            self.tell(Told::Streaming { cast, streaming });
        }
    }

    /// Watches the eventfd the graph wakes `cast`'s node by, once the
    /// daemon gave it: each wake runs a cycle.
    fn watch_wake(&self, cast: u64, stream: &Shared) {
        let mut held = stream.borrow_mut();
        let wake = held
            .producer
            .wake()
            .filter(|_| held.wake.is_none())
            .and_then(|wake| wake.try_clone_to_owned().ok());
        let watched = wake.and_then(|wake| {
            let kept = Rc::clone(stream);
            self.handle
                .insert_source(
                    Generic::<_, Infallible>::new(wake),
                    move |_, thread: &mut Self| Ok(thread.cycle(cast, &kept)),
                )
                .ok()
        });
        held.wake = held.wake.take().or(watched);
    }

    /// Ends `stream`: its sources gone from the loop, its node and its
    /// connection dropped, which the daemon takes for its end once the
    /// last of its holders lets go of it.
    fn end(&self, stream: &Shared) {
        let mut held = stream.borrow_mut();
        for token in [held.socket.take(), held.wake.take()].into_iter().flatten() {
            // A source gone already is gone.
            let _removed = self.handle.remove(token);
        }
    }

    /// Hands every stream the newest picture of its mailbox.
    fn write_pictures(&self) {
        for stream in self.streams.values() {
            let mut held = stream.borrow_mut();
            let taken = held.mailbox.take();
            held.written &= taken.is_none();
            let kept = held.newest.take();
            held.newest = taken.or(kept);
            held.write_newest();
        }
    }
}

/// Properties of `pairs`, each key and value a protocol's string; a pair
/// that holds a zero is left out.
fn properties(pairs: &[(&str, &str)]) -> Properties {
    pairs
        .iter()
        .filter_map(|(key, value)| Some((Text::new(*key).ok()?, Text::new(*value).ok()?)))
        .fold(Properties::new(), |properties, (key, value)| {
            properties.with(key, value)
        })
}

#[cfg(test)]
mod tests {
    use atomos_pipewire::protocol::{Event, Refusal};

    use super::{Error, of_the_node};

    /// Verifies: REQ-COMPOSITOR-9. Technique: partition -- an event of the
    /// connection's, and a refusal of the daemon's. Oracle: specification
    /// (a refusal ends the stream, and says why).
    #[test]
    fn a_refusal_ends_the_stream_and_an_event_of_the_connection_s_is_none_of_the_node_s() {
        assert!(matches!(of_the_node(Event::RemoveId(3)), Ok(None)));
        let refusal = Refusal {
            id: 2,
            sequence: 1,
            result: -1,
            message: None,
        };
        let refused = of_the_node(Event::Error(refusal.clone()));
        assert!(
            matches!(&refused, Err(Error::Refused(kept)) if *kept == refusal),
            "{refused:?}"
        );
        assert_eq!(
            refused.map_err(|error| atomos_error::said(&error)).err(),
            Some("PipeWire refused the stream: error -1".to_owned())
        );
    }
}
