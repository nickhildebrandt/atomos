// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen casts of the interfaces: a cast judged as a picture is, its
//! stream through the test's PipeWire to a linked consumer, and each way a
//! cast ends or is refused.

#[path = "casting.rs"]
mod casting;

use super::*;

/// A stream of the output `output` asked for, the pointer left out.
fn record_output(output: &str) -> Message {
    call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_OUTPUT,
        vec![Value::String(output.to_owned()), Value::Boolean(false)],
    )
}

/// Verifies: REQ-COMPOSITOR-8, R22.35. Technique: partition -- a caller outside the units
/// allowed, and one in them. Oracle: specification (decision 0219: every
/// recording judged as a picture is).
#[test]
fn a_cast_is_judged_as_a_picture_is_and_refused_to_a_caller_outside_the_units_allowed() {
    let mut place = Place::in_unit(&OTHER);
    let answer = place.asked(&record_output("HEADLESS-1"));
    let (name, text) = refusal(&answer);
    assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
    assert!(text.contains("is admitted by none of the rules"), "{text}");
    assert_eq!(place.interfaces.casting(), 0);
    assert_eq!(place.world.session.desktop().casts().count(), 0);
    // Allowed, it is judged and runs: without a PipeWire to stream to, it
    // fails, and says so.
    let mut place = Place::in_unit(&ASKING);
    let answer = place.asked(&record_output("HEADLESS-1"));
    assert_eq!(
        refusal(&answer),
        (
            "org.freedesktop.DBus.Error.Failed".to_owned(),
            "the compositor has no PipeWire to stream to".to_owned()
        )
    );
    let said = place.said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].1, COMPOSITOR_CAST_NOT_STARTED.id, "{said:?}");
    assert!(
        said[0].2.starts_with("started no cast for :1.")
            && said[0]
                .2
                .ends_with(": the compositor has no PipeWire to stream to"),
        "{said:?}"
    );
    assert_eq!(place.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8, R22.35. Technique: error guessing. Oracle: specification --
/// `Stop` ends only a stream of the caller's, and needs no judgment.
#[test]
fn a_stop_of_a_node_the_caller_does_not_stream_is_refused_unjudged() {
    let mut place = Place::in_unit(&OTHER);
    let stop = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::STOP,
        vec![Value::Uint32(7)],
    );
    let (name, text) = refusal(&place.asked(&stop));
    assert_eq!(name, "org.freedesktop.DBus.Error.InvalidArgs");
    assert!(
        text.starts_with(":1.") && text.ends_with(" streams no node 7"),
        "{text}"
    );
    assert_eq!(place.interfaces.judging(), 0);
}

/// An entry said, as its priority, the name of its message and its text
/// ([`common::entry_named`]).
type NamedEntry = (Priority, &'static str, String);

/// The interfaces of a caller in a unit allowed, streaming to `daemon`,
/// served in a loop of their own beside the manager, with one window shown.
struct Casting {
    world: World,
    manager: Rc<RefCell<Manager>>,
    event_loop: EventLoop<Session<Headless>>,
    /// What the interfaces said.
    lines: Rc<RefCell<Vec<NamedEntry>>>,
    /// The window shown, and its number.
    window: common::world::Window,
    number: u32,
    /// The source that serves the manager in the loop.
    answering: RegistrationToken,
    /// What a caller was sent beside the answers it waited for, in order.
    heard: Vec<Message>,
    bus: Bus,
    /// The system's manager, which anchors the person's.
    _system: SystemManager,
    _directory: tempfile::TempDir,
}

impl Casting {
    /// The interfaces of a caller in a unit allowed, streaming to `daemon`.
    fn to(daemon: &Daemon) -> Self {
        // Every connection of the test's process is a caller in the unit.
        let Place {
            mut world,
            interfaces,
            client: _,
            manager,
            bus,
            system,
            directory,
        } = Place::in_unit(&ASKING);
        let interfaces = interfaces.with_pipewire(daemon.runtime().to_owned());
        let manager = Rc::new(RefCell::new(manager.expect("a manager")));
        let window = world.shown(64, 48, 0xffff_0000);
        let number = world
            .session
            .desktop()
            .windows()
            .iter()
            .find(|held| held.location.is_some())
            .map(|held| held.number.0)
            .expect("the window numbered");
        let event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
        session::watch_read_backs(&event_loop.handle(), &world.session).expect("watched");
        let answering = manager_in_the_loop(&event_loop.handle(), &manager);
        let lines = Rc::new(RefCell::new(Vec::new()));
        let heard = Rc::clone(&lines);
        interfaces::register(
            &event_loop.handle(),
            interfaces,
            move |entry: &Entry<'_>| {
                heard.borrow_mut().push(common::entry_named(entry));
            },
        )
        .expect("registered");
        Self {
            world,
            manager,
            event_loop,
            lines,
            window,
            number,
            answering,
            heard: Vec::new(),
            bus,
            _system: system,
            _directory: directory,
        }
    }

    /// Turns of the loop -- the interfaces, the read backs, the manager --
    /// each followed by an exchange of the world's client and the session's
    /// work due, its clock then moved on to its next deadline, until
    /// `done`, an answer's timeout at most, naming `what` and saying what
    /// the interfaces, the session and `daemon` said where it does not come.
    fn turns(&mut self, daemon: &Daemon, what: &str, mut done: impl FnMut(&mut World) -> bool) {
        // The session's clock follows the real one: the daemon and the
        // consumer run on it, and a stream's bounds are counted on it.
        let start = Instant::now();
        let base_us = self.world.now_us();
        let elapsed_us =
            |start: Instant| i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX);
        loop {
            // What the world's client sent first -- the loop does not watch
            // its socket, so a commit made before the turns would else wait
            // for a source of the loop to fire.
            self.world.reach(base_us + elapsed_us(start));
            self.world.pump();
            if done(&mut self.world) {
                break;
            }
            let left = PATIENCE.saturating_sub(start.elapsed());
            assert!(
                !left.is_zero(),
                "{what} did not come to pass; the interfaces said {:?}; the session said {:?}; \
                 each cast's pictures drawn: {:?}; the daemon said: {}",
                self.lines.borrow(),
                self.world.session.take_said(),
                self.world
                    .session
                    .desktop()
                    .casts()
                    .map(|(id, _)| (id, self.world.session.cast_pictures(id)))
                    .collect::<Vec<_>>(),
                daemon.log()
            );
            // Until the session's next deadline, or what a source brings.
            let due = self.world.session.deadline().map_or(left, |deadline_us| {
                let wait_us = deadline_us.saturating_sub(base_us + elapsed_us(start));
                Duration::from_micros(u64::try_from(wait_us).unwrap_or(0)).min(left)
            });
            self.event_loop
                .dispatch(Some(due), &mut self.world.session)
                .expect("a turn");
        }
    }

    /// What `child` writes to its output, gathered as the loop turns: each
    /// chunk read as its pipe is readable, until the pipe ends.
    fn hear(&self, child: &mut Child) -> Rc<RefCell<String>> {
        let output = OwnedFd::from(child.stdout.take().expect("its output piped"));
        let reader = File::from(output.try_clone().expect("a copy"));
        let heard = Rc::new(RefCell::new(String::new()));
        let kept = Rc::clone(&heard);
        self.event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(output),
                move |_, _: &mut Session<Headless>| {
                    let mut chunk = [0_u8; 4096];
                    match (&reader).read(&mut chunk) {
                        Ok(0) | Err(_) => Ok(PostAction::Remove),
                        Ok(read) => {
                            kept.borrow_mut()
                                .push_str(&String::from_utf8_lossy(&chunk[..read]));
                            Ok(PostAction::Continue)
                        }
                    }
                },
            )
            .expect("heard");
        heard
    }

    /// The answer to `serial` that `client` is sent, naming `what`: the
    /// loop woken while `client` has something to read.
    fn answer(
        &mut self,
        client: &mut Connection,
        serial: NonZeroU32,
        daemon: &Daemon,
        what: &str,
    ) -> Message {
        let socket = client.as_fd().try_clone_to_owned().expect("a copy");
        let heeding = self
            .event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                |_, _: &mut Session<Headless>| Ok(PostAction::Continue),
            )
            .expect("watched");
        let mut answer = None;
        let mut heard = Vec::new();
        self.turns(daemon, what, |_| {
            answer = answer
                .take()
                .or_else(|| answered_keeping(client, serial, &mut heard));
            answer.is_some()
        });
        self.heard.extend(heard);
        self.event_loop.handle().remove(heeding).expect("removed");
        answer.expect("an answer")
    }

    /// The signal of the compositor that `client`'s stream stopped -- the
    /// first among what it was sent beside its answers, or the next it is
    /// sent --: its node and its reason.
    fn stopped(&mut self, client: &mut Connection, daemon: &Daemon) -> (u32, String) {
        if let Some(index) = self
            .heard
            .iter()
            .position(|heard| stopped_of(heard).is_some())
        {
            let heard = self.heard.remove(index);
            return stopped_of(&heard).expect("a stop");
        }
        let socket = client.as_fd().try_clone_to_owned().expect("a copy");
        let heeding = self
            .event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                |_, _: &mut Session<Headless>| Ok(PostAction::Continue),
            )
            .expect("watched");
        let mut stopped = None;
        self.turns(daemon, "the stream's stop told", |_| {
            while stopped.is_none()
                && let Some(message) = client.receive(Duration::ZERO).expect("received")
            {
                stopped = stopped_of(&message);
            }
            stopped.is_some()
        });
        self.event_loop.handle().remove(heeding).expect("removed");
        stopped.expect("a stop")
    }

    /// A monitor of the bus, watching each `AddMatch` and `RemoveMatch`
    /// asked of it.
    fn monitor(&self) -> Connection {
        let mut monitor = self.caller();
        let rules = Array::new(
            Type::String,
            vec![
                "type='method_call',member='AddMatch'".into(),
                "type='method_call',member='RemoveMatch'".into(),
            ],
        )
        .expect("rules");
        let become_monitor = Message::method_call(BUS_PATH, "BecomeMonitor")
            .and_then(|call| call.with_interface(MONITORING))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![rules.into(), 0_u32.into()]))
            .expect("a call");
        monitor
            .call(&become_monitor, PATIENCE)
            .expect("a monitor of the bus");
        monitor
    }

    /// The calls of the rules `monitor` watched -- each its member and its
    /// rule -- that name `caller`, until `done` holds of them.
    fn matches_until(
        &mut self,
        monitor: &mut Connection,
        (caller, daemon): (&str, &Daemon),
        done: impl Fn(&[(String, String)]) -> bool,
    ) -> Vec<(String, String)> {
        let socket = monitor.as_fd().try_clone_to_owned().expect("a copy");
        let heeding = self
            .event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                |_, _: &mut Session<Headless>| Ok(PostAction::Continue),
            )
            .expect("watched");
        let mut asked = Vec::new();
        let named = format!("arg0='{caller}'");
        self.turns(daemon, "the rules asked of the bus", |_| {
            while let Some(message) = monitor.receive(Duration::ZERO).expect("received") {
                let member = message.member().map(ToString::to_string);
                if let (Some(member), Ok([Value::String(rule)])) = (member, message.body())
                    && rule.contains(&named)
                {
                    asked.push((member, rule.clone()));
                }
            }
            done(&asked)
        });
        self.event_loop.handle().remove(heeding).expect("removed");
        asked
    }

    /// A caller of its own on the bus, in the unit allowed.
    fn caller(&self) -> Connection {
        Connection::open(self.bus.address(), PATIENCE).expect("a caller")
    }

    /// The call that records the window.
    fn record(&self) -> Message {
        call(
            PATH,
            Some(screencast::INTERFACE),
            screencast::RECORD_WINDOW,
            vec![Value::Uint32(self.number), Value::Boolean(false)],
        )
    }

    /// The window recorded by `client`: the node its stream is.
    fn recorded_by(&mut self, client: &mut Connection, daemon: &Daemon) -> u32 {
        self.recorded(client, &self.record(), daemon)
    }

    /// What `call` records, recorded by `client`: the node its stream is.
    fn recorded(&mut self, client: &mut Connection, call: &Message, daemon: &Daemon) -> u32 {
        let serial = client.send(call, PATIENCE).expect("sent");
        let answer = self.answer(client, serial, daemon, "the node's answer");
        match answer.body() {
            Ok([Value::Uint32(node)]) => *node,
            other => panic!(
                "not a node: {other:?} {:?}; the daemon said: {}",
                answer.error_text(),
                daemon.log()
            ),
        }
    }
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9. Technique: scenario, end to end. Oracle:
/// specification (roadmap M22.81: a PipeWire of the test's own consuming
/// the stream) -- a window cast asked over the bus is a node of the
/// daemon, which a consumer linked to it -- another client of the daemon,
/// the testkit's viewer, the format, buffers and cycle negotiated between
/// them by the daemon -- is handed the window's pictures by, its new one as
/// it draws, until the caller stops it, and none drawn before a consumer
/// is linked (decision 0219, amended 2026-12-27: a cast draws only while
/// its node streams); the caller alone is told it stopped. The node is
/// known as a screen's pictures by what a manager of the graph reads of it
/// (decision 0219: what block 08-pipewireaccess restricts a cast by): a
/// video source of the role `Screen`, named as a cast.
#[test]
fn a_window_cast_streams_its_pictures_through_pipewire_to_a_linked_consumer_until_stopped() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let node = casting.recorded_by(&mut client, &daemon);
    // Linked to nobody yet: none of its pictures is drawn.
    let (cast, _) = casting
        .world
        .session
        .desktop()
        .casts()
        .next()
        .expect("the cast runs");
    assert_eq!(casting.world.session.cast_pictures(cast), Some(0));
    let manager = daemon.client(MANAGER, "atomos-test-manager");
    let global = manager
        .registry()
        .of(Interface::Node)
        .find(|global| global.id == node)
        .unwrap_or_else(|| {
            panic!(
                "node {node} among {:?}",
                manager.registry().iter().collect::<Vec<_>>()
            )
        });
    for (key, value) in [
        ("node.name", "atomos-cast-0"),
        ("media.class", "Video/Source"),
        ("media.role", "Screen"),
    ] {
        assert_eq!(global.properties.get(key), Some(&text(value)), "{key}");
    }
    // A consumer of its own, linked to the node as a session manager links
    // the portal's, served by the loop.
    let viewer = casting.view(&daemon, "atomos-test-consumer", 64, 48);
    casting.linked(&daemon, "atomos-cast-0", "atomos-test-consumer");
    let first = |frame: &Vec<u8>| frame.first_chunk::<4>().copied();
    casting.turns(&daemon, "the window's picture handed on", |_| {
        !viewer.borrow().received().is_empty()
    });
    let handed = first(&viewer.borrow().received()[0]);
    assert!(
        handed.is_some_and(|pixel| near(pixel, [0xff, 0, 0, 0xff])),
        "{handed:?}"
    );
    // The window draws anew: the consumer is handed its new picture.
    let buffer = casting.world.buffer(64, 48, 0xff00_ff00);
    casting.window.surface.attach(Some(&buffer), 0, 0);
    casting.window.surface.damage_buffer(0, 0, 64, 48);
    casting.window.surface.commit();
    casting.turns(&daemon, "the new picture handed on", |_| {
        viewer
            .borrow()
            .received()
            .last()
            .and_then(first)
            .is_some_and(|pixel| near(pixel, [0, 0xff, 0, 0xff]))
    });
    // Stopped by its caller: told so, answered, said, and gone from the
    // desktop. Another connection that asks for every signal of the
    // interface hears none.
    let mut bystander = casting.caller();
    let signals = MatchRule::new()
        .kind(Kind::Signal)
        .interface(screencast::INTERFACE.word())
        .expect("a rule");
    bystander.add_match(&signals, PATIENCE).expect("watched");
    let stop = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::STOP,
        vec![Value::Uint32(node)],
    );
    let serial = client.send(&stop, PATIENCE).expect("sent");
    let answer = casting.answer(&mut client, serial, &daemon, "the stop's answer");
    assert_eq!(answer.kind(), Kind::MethodReturn);
    // Told before its answer.
    assert_eq!(
        casting
            .heard
            .iter()
            .filter_map(stopped_of)
            .collect::<Vec<_>>(),
        [(node, "stopped".to_owned())]
    );
    let overheard = sent_before_now(&mut bystander);
    assert!(
        overheard.iter().all(|heard| stopped_of(heard).is_none()),
        "{overheard:?}"
    );
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
    let said = casting.lines.borrow();
    assert!(
        said.iter()
            .any(|(priority, message, line)| *priority == Priority::Info
                && *message == COMPOSITOR_CAST_STARTED.id
                && line.starts_with(&format!("started cast 0 as node {node} for :1."))),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|(_, message, line)| *message == COMPOSITOR_CAST_ENDED.id
                && line.starts_with("cast 0 of :1.")
                && line.ends_with(" stopped it")),
        "{said:?}"
    );
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9. Technique: error guessing
/// -- a consumer that keeps every buffer it is handed and gives none back,
/// as a consumer slower than the frames does. Oracle: specification
/// (decision 0219: nothing of a cast waits for its taker) -- the session
/// goes on presenting the window's frames and drawing the cast's pictures,
/// and the consumer is handed each buffer once, no more than it holds.
#[test]
fn a_consumer_that_holds_every_buffer_holds_neither_the_session_nor_the_cast_s_pictures() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let _node = casting.recorded_by(&mut client, &daemon);
    let viewer = casting.view(&daemon, "atomos-test-consumer", 64, 48);
    viewer.borrow_mut().hold();
    casting.linked(&daemon, "atomos-cast-0", "atomos-test-consumer");
    casting.turns(&daemon, "the window's picture handed on", |_| {
        !viewer.borrow().received().is_empty()
    });
    let (cast, _) = casting
        .world
        .session
        .desktop()
        .casts()
        .next()
        .expect("the cast runs");
    // The window draws anew, a frame at a time, and no buffer comes back:
    // each frame is presented, and a picture of the cast drawn for it.
    // More rounds than the most buffers a stream asks for (16, as Mutter).
    let rounds = 20;
    for (round, pixel) in [0xff00_ff00_u32, 0xff00_00ff]
        .into_iter()
        .cycle()
        .take(rounds)
        .enumerate()
    {
        let drawn = casting.world.session.cast_pictures(cast).expect("it runs");
        let frames = casting.world.told.done.len();
        let buffer = casting.world.buffer(64, 48, pixel);
        casting.window.surface.attach(Some(&buffer), 0, 0);
        casting.window.surface.damage_buffer(0, 0, 64, 48);
        let _frame = casting.window.surface.frame(&casting.world.handle(), ());
        casting.window.surface.commit();
        casting.turns(
            &daemon,
            &format!("frame {round} presented and the cast's picture of it drawn"),
            |world| {
                world.told.done.len() > frames
                    && world
                        .session
                        .cast_pictures(cast)
                        .is_some_and(|now| now > drawn)
            },
        );
    }
    let held = viewer.borrow();
    let buffers: std::collections::BTreeSet<u32> = held.taken().iter().copied().collect();
    assert_eq!(
        held.received().len(),
        buffers.len(),
        "a buffer it holds handed again: {:?}",
        held.taken()
    );
    let drawn = casting.world.session.cast_pictures(cast).expect("it runs");
    // Past every buffer it holds: the pictures went on once none was free.
    let held_buffers = u64::try_from(buffers.len()).expect("a count");
    assert!(
        drawn > u64::try_from(rounds).expect("a count") && drawn > held_buffers,
        "{drawn} pictures drawn, {held_buffers} buffers held"
    );
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a caller that
/// leaves the bus after its node was answered, and one that left before
/// its leaving was watched. Oracle: specification (decision 0219, amended
/// 2026-12-27: a stream ends once its caller leaves the bus).
#[test]
fn a_cast_ends_once_its_caller_leaves_the_bus_also_where_it_left_before_it_was_watched() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut caller = casting.caller();
    let node = casting.recorded_by(&mut caller, &daemon);
    let name = caller.unique_name().to_string();
    drop(caller);
    let left = format!("cast 0 of {name} ended: {name} left the bus");
    let lines = Rc::clone(&casting.lines);
    casting.turns(&daemon, "the cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == left)
    });
    assert_eq!(
        casting.world.session.desktop().casts().count(),
        0,
        "node {node}"
    );

    // A caller judged while it leaves: gone once the bus said who it is,
    // before the compositor read the manager's word and asked the bus to
    // say when it leaves.
    {
        let mut manager = casting.manager.borrow_mut();
        manager.answering = false;
        manager.asked.clear();
    }
    let mut caller = casting.caller();
    let name = caller.unique_name().to_string();
    let _serial = caller.send(&casting.record(), PATIENCE).expect("sent");
    let manager = Rc::clone(&casting.manager);
    casting.turns(&daemon, "the manager's question", |_| {
        !manager.borrow().asked.is_empty()
    });
    // Gone, as the bus says it, before the manager answers.
    let mut watching = casting.caller();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, &name))
        .expect("a rule");
    watching.add_match(&rule, PATIENCE).expect("watched");
    drop(caller);
    let start = Instant::now();
    let gone = std::iter::from_fn(|| {
        watching
            .receive(PATIENCE.saturating_sub(start.elapsed()))
            .expect("received")
    })
    .any(|message| {
        message.kind() == Kind::Signal
            && message.argument(0) == Some(Argument::Text(&name))
            && message.argument(2) == Some(Argument::Text(""))
    });
    assert!(gone, "{name} did not leave the bus");
    {
        // Its question answered, and the next as they come.
        let mut manager = manager.borrow_mut();
        let question = manager.asked.pop().expect("a question");
        let answer = manager.told(&question);
        let _serial = manager
            .connection
            .send(&answer, PATIENCE)
            .expect("answered");
        manager.answering = true;
    }
    let left = format!("cast 1 of {name} ended: {name} left the bus");
    casting.turns(&daemon, "the cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == left)
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a window
/// cast whose window goes, and an output's cast that runs as the
/// interfaces stop. Oracle: specification (decision 0219: a stream ends
/// with what it shows, and with the interfaces that started it) -- each
/// ends, said, the window's caller told it stopped as what it showed is
/// gone, and the desktop casts nothing more.
#[test]
fn a_cast_ends_once_what_it_shows_goes_and_every_cast_once_the_interfaces_stop() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let window = casting.recorded_by(&mut client, &daemon);
    let _output = casting.recorded(&mut client, &record_output("HEADLESS-1"), &daemon);
    assert_eq!(casting.world.session.desktop().casts().count(), 2);
    casting.window.surface.attach(None, 0, 0);
    casting.window.surface.commit();
    let gone = format!("cast 0 of {name} ended: what it showed is gone");
    let lines = Rc::clone(&casting.lines);
    casting.turns(&daemon, "the window cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == gone)
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 1);
    assert_eq!(
        casting.stopped(&mut client, &daemon),
        (window, "gone".to_owned())
    );
    // The bus stops; the manager, which ends with it, is no longer served.
    casting
        .event_loop
        .handle()
        .remove(casting.answering)
        .expect("removed");
    casting.bus.stop();
    let stopped = format!("cast 1 of {name} ended: the privileged interfaces stop");
    casting.turns(&daemon, "the output cast's end", |_| {
        lines.borrow().iter().any(|(_, _, line)| *line == stopped)
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-9. Technique: error guessing
/// -- the person's PipeWire ends while a cast streams to it, and a cast is
/// asked of it once it ended. Oracle: specification (decision 0219: a
/// stream that fails ends alone, said) -- the cast ends with its stream,
/// its caller told it failed, and the next is refused as failed, saying
/// why.
#[test]
fn a_cast_ends_once_its_pipewire_goes_and_one_asked_of_it_then_is_refused_as_failed() {
    let mut daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let node = casting.recorded(&mut client, &record_output("HEADLESS-1"), &daemon);
    daemon.stop();
    let ended = format!("cast 0 of {name} ended: ");
    let lines = Rc::clone(&casting.lines);
    casting.turns(&daemon, "the cast's end", |_| {
        lines
            .borrow()
            .iter()
            .any(|(_, _, line)| line.starts_with(&ended))
    });
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
    assert_eq!(
        casting.stopped(&mut client, &daemon),
        (node, "failed".to_owned())
    );
    let serial = client
        .send(&record_output("HEADLESS-1"), PATIENCE)
        .expect("sent");
    let answer = casting.answer(&mut client, serial, &daemon, "the refusal");
    let (error, text) = refusal(&answer);
    assert_eq!(error, "org.freedesktop.DBus.Error.Failed");
    assert!(
        text.starts_with("PipeWire could not be connected to"),
        "{text}"
    );
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-7. Technique:
/// state-transition -- an output's cast whose node was answered, as the
/// session locks. Oracle: specification (decision 0219, amended
/// 2026-12-27: a running cast ends as the session locks, the security
/// list's L13, and its caller alone is told by `Stopped` why) -- its
/// caller is told the node and `locked`, the end is said, and the desktop
/// casts nothing more.
#[test]
fn a_cast_ends_as_the_session_locks_and_its_caller_is_told_so() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let node = casting.recorded(&mut client, &record_output("HEADLESS-1"), &daemon);
    let mut locker = casting.world.shell(ShellRole::Lock);
    casting.world.as_guest(&mut locker, |world| {
        let _lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock");
    });
    assert_eq!(
        casting.stopped(&mut client, &daemon),
        (node, "locked".to_owned())
    );
    let ended = format!("cast 0 of {name} ended: the session locked");
    let said = casting.lines.borrow();
    assert!(said.iter().any(|(_, _, line)| *line == ended), "{said:?}");
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: state-transition -- a caller's
/// stream stopped by it, then a stream of it whose caller leaves the bus.
/// Oracle: specification (decision 0219, amended 2026-12-27: the rule that
/// watches a caller's leaving is taken off the bus once its last stream
/// ended) -- the compositor adds the rule as each stream starts, and takes
/// the same rule off as each ends, also where its caller left.
#[test]
fn the_rule_that_watches_a_caller_is_taken_off_the_bus_once_its_last_cast_ended() {
    let daemon = Daemon::started(Clients::Unrestricted);
    let mut casting = Casting::to(&daemon);
    let mut monitor = casting.monitor();
    let mut client = casting.caller();
    let name = client.unique_name().to_string();
    let node = casting.recorded_by(&mut client, &daemon);
    let stop = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::STOP,
        vec![Value::Uint32(node)],
    );
    let serial = client.send(&stop, PATIENCE).expect("sent");
    let answer = casting.answer(&mut client, serial, &daemon, "the stop's answer");
    assert_eq!(answer.kind(), Kind::MethodReturn);
    let stopped = casting.matches_until(&mut monitor, (&name, &daemon), |asked| asked.len() >= 2);
    let rule = stopped
        .first()
        .map(|(_, rule)| rule.clone())
        .expect("a rule");
    let watched_and_unwatched = [
        ("AddMatch".to_owned(), rule.clone()),
        ("RemoveMatch".to_owned(), rule),
    ];
    assert_eq!(stopped, watched_and_unwatched);
    // Recorded anew, then gone from the bus.
    let _node = casting.recorded_by(&mut client, &daemon);
    drop(client);
    let left = casting.matches_until(&mut monitor, (&name, &daemon), |asked| asked.len() >= 2);
    assert_eq!(left, watched_and_unwatched);
    assert_eq!(casting.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: boundary -- a stream whose node
/// is still not in the graph past the bound. Oracle: specification
/// ([`JUDGED_WITHIN`]: a call is answered within it) -- refused as failed,
/// saying how long its node was waited for, and the cast ends.
#[test]
fn a_cast_whose_node_is_not_in_the_graph_in_time_is_refused_as_failed() {
    let directory = atomos_testkit::shallow::directory("compositor-silent")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The person's socket, whose daemon never answers: listened on, never
    // accepted.
    let _silent = UnixListener::bind(directory.path().join(CLIENTS)).expect("a socket listened on");
    let mut place = Place::in_unit(&ASKING).with_pipewire(directory.path());
    let asked_us = place.world.now_us();
    let serial = place
        .client
        .send(&record_output("HEADLESS-1"), PATIENCE)
        .expect("sent");
    place.cast_started(asked_us);
    let answer = place.answer_at(serial, asked_us + judged_within_us() + 1);
    let micros = JUDGED_WITHIN.as_micros();
    assert_eq!(
        refusal(&answer),
        (
            "org.freedesktop.DBus.Error.Failed".to_owned(),
            format!(
                "its node was not in the graph {}.{:03} ms after it was asked for",
                micros / 1000,
                micros % 1000
            )
        )
    );
    assert_eq!(place.interfaces.casting(), 0);
    assert_eq!(place.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: error guessing -- a window by a
/// number no window has, and an area off the screen. Oracle: specification
/// (decision 0219: what names nothing on the screen is invalid) -- each is
/// refused as invalid, and no cast runs.
#[test]
fn a_cast_of_no_window_or_of_an_area_off_the_screen_is_refused_as_invalid() {
    let directory = atomos_testkit::shallow::directory("compositor-unasked")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut place = Place::in_unit(&ASKING).with_pipewire(directory.path());
    let window = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_WINDOW,
        vec![Value::Uint32(99), Value::Boolean(false)],
    );
    assert_eq!(
        refusal(&place.asked(&window)),
        (
            "org.freedesktop.DBus.Error.InvalidArgs".to_owned(),
            "no window is numbered 99".to_owned()
        )
    );
    let area = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_AREA,
        vec![
            Value::Int32(-20),
            Value::Int32(-20),
            Value::Uint32(10),
            Value::Uint32(10),
            Value::Boolean(false),
        ],
    );
    let (error, _) = refusal(&place.asked(&area));
    assert_eq!(error, "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(place.interfaces.casting(), 0);
    assert_eq!(place.world.session.desktop().casts().count(), 0);
}

/// Verifies: REQ-COMPOSITOR-8. Technique: error guessing -- a method the
/// interface does not have, and one of its methods with arguments of
/// another signature. Oracle: specification (the D-Bus specification's
/// standard errors) -- each refused unjudged, by its standard error.
#[test]
fn a_cast_method_the_interface_lacks_or_asked_amiss_is_answered_by_the_standard_errors() {
    let mut place = Place::in_unit(&ASKING);
    let lacking = call(
        PATH,
        Some(screencast::INTERFACE),
        "RecordEverything",
        Vec::new(),
    );
    let (error, _) = refusal(&place.asked(&lacking));
    assert_eq!(error, "org.freedesktop.DBus.Error.UnknownMethod");
    let amiss = call(
        PATH,
        Some(screencast::INTERFACE),
        screencast::RECORD_OUTPUT,
        vec![Value::Uint32(1)],
    );
    let (error, _) = refusal(&place.asked(&amiss));
    assert_eq!(error, "org.freedesktop.DBus.Error.InvalidArgs");
    assert_eq!(place.interfaces.judging(), 0);
}
