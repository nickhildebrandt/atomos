// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's press carried from the shell to the sender's window, the
//! whole way: the shell asks the compositor for a token for its press, hands
//! it to the daemon with the action it invokes, the daemon tells the
//! notification's sender the token right before the action, and the sender
//! activates its window with it -- which then has the keyboard. And an
//! action the desktop shell invokes without a token hands the app none,
//! not even the token of an earlier act.
//!
//! The compositor is `atomos-wayland`'s reference compositor (its `harness`
//! feature), which grants a token for its latest serial alone -- here the
//! press --, as the desktop's compositor grants an ordinary client one for
//! its press (decision 0116). The desktop's compositor grants the desktop
//! shell's components a token whenever they ask: that the desktop shell
//! asks only as the person presses is its own to keep (uiportshell4's token
//! step), and is not tested here; what is tested is the daemon's part, that
//! the token the desktop shell hands with an act is the one the app is
//! given, whole, and that no other is. The shell and the app are clients of the
//! compositor over socket pairs, pumped in one thread; the daemon's
//! messages are read back from the bytes the bus would carry.

mod common;

use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_notifications::caller::Caller;
use atomos_notifications::service::{self, Objects};
use atomos_notifications::store::Store;
use atomos_notifications_interface::{freedesktop, shell};
use atomos_wayland::access::{Access, ClientAccess};
use atomos_wayland::harness::Harness;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_token_v1::{
    self, XdgActivationTokenV1,
};
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1::XdgActivationV1;
use atomos_wayland_server::Display;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_pointer::{self, ButtonState, WlPointer};
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, WEnum, delegate_noop};

use common::carried;

/// The kernel's code of the left button.
const BTN_LEFT: u32 = 0x110;

/// Rounds of the pump: enough for a request, its answer, and a request
/// made in answer to that.
const ROUNDS: usize = 4;

/// The app's connection on the bus.
const APP: &str = ":1.5";

/// The shell's connection on the bus, the owner of its name.
const SHELL: &str = ":1.9";

/// What a client heard of the compositor.
#[derive(Debug, Default)]
struct Heard {
    /// Each global: its name, interface and version.
    globals: Vec<(u32, String, u32)>,
    /// The serial of each press of a button.
    presses: Vec<u32>,
    /// Each token the compositor answered.
    tokens: Vec<String>,
}

impl Dispatch<WlRegistry, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            heard.globals.push((name, interface, version));
        }
    }
}

impl Dispatch<WlPointer, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &WlPointer,
        event: wl_pointer::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_pointer::Event::Button {
            serial,
            state: WEnum::Value(ButtonState::Pressed),
            ..
        } = event
        {
            heard.presses.push(serial);
        }
    }
}

impl Dispatch<XdgActivationTokenV1, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &XdgActivationTokenV1,
        event: xdg_activation_token_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let xdg_activation_token_v1::Event::Done { token } = event;
        heard.tokens.push(token.as_str().to_owned());
    }
}

delegate_noop!(Heard: WlCompositor);
delegate_noop!(Heard: ignore WlSurface);
delegate_noop!(Heard: ignore WlSeat);
delegate_noop!(Heard: XdgActivationV1);

/// A client of the compositor, with what it binds.
struct Client {
    connection: Connection,
    queue: EventQueue<Heard>,
    heard: Heard,
    registry: WlRegistry,
}

impl Client {
    /// A client of `display` over a socket pair.
    fn connected(display: &mut Display<Harness>) -> Self {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let _ = display
            .handle()
            .insert_client(theirs, Arc::new(ClientAccess::new(Access::Public)))
            .expect("the client taken by the display");
        let connection = Connection::from_socket(ours).expect("the client connected");
        let queue = connection.new_event_queue();
        let registry = connection.display().get_registry(&queue.handle(), ());
        Self {
            connection,
            queue,
            heard: Heard::default(),
            registry,
        }
    }

    /// The global of `interface`, bound at version 1.
    fn bind<I>(&self, interface: &str) -> I
    where
        I: wayland_client::Proxy + 'static,
        Heard: Dispatch<I, ()>,
    {
        let name = self
            .heard
            .globals
            .iter()
            .find_map(|(name, offered, _)| (offered == interface).then_some(*name))
            .unwrap_or_else(|| panic!("no {interface} offered"));
        self.registry.bind(name, 1, &self.queue.handle(), ())
    }
}

/// The compositor, the app and the shell, each with what it holds.
struct World {
    display: Display<Harness>,
    harness: Harness,
    app: Client,
    shell: Client,
    seat: WlSeat,
    app_activation: XdgActivationV1,
    shell_activation: XdgActivationV1,
    app_window: WlSurface,
    shell_banner: WlSurface,
}

impl World {
    /// The compositor with the app's window and the shell's banner, the
    /// banner made last; the shell holding a pointer.
    fn new() -> Self {
        let mut display = Display::<Harness>::new(atomos_wayland::quota::IDS).expect("a display");
        let harness = Harness::new(&display.handle()).expect("the compositor");
        let app = Client::connected(&mut display);
        let shell = Client::connected(&mut display);
        let mut world = Self::pumped_apart(display, harness, app, shell);
        world.pump();
        world
    }

    /// The globals bound and the surfaces made, once the registries were
    /// heard.
    fn pumped_apart(
        mut display: Display<Harness>,
        mut harness: Harness,
        mut app: Client,
        mut shell: Client,
    ) -> Self {
        pump(&mut display, &mut harness, [&mut app, &mut shell]);
        let app_compositor: WlCompositor = app.bind("wl_compositor");
        let app_activation: XdgActivationV1 = app.bind("xdg_activation_v1");
        let app_window = app_compositor.create_surface(&app.queue.handle(), ());
        pump(&mut display, &mut harness, [&mut app, &mut shell]);
        let shell_compositor: WlCompositor = shell.bind("wl_compositor");
        let shell_activation: XdgActivationV1 = shell.bind("xdg_activation_v1");
        let seat: WlSeat = shell.bind("wl_seat");
        let _pointer = seat.get_pointer(&shell.queue.handle(), ());
        let shell_banner = shell_compositor.create_surface(&shell.queue.handle(), ());
        Self {
            display,
            harness,
            app,
            shell,
            seat,
            app_activation,
            shell_activation,
            app_window,
            shell_banner,
        }
    }

    fn pump(&mut self) {
        pump(
            &mut self.display,
            &mut self.harness,
            [&mut self.app, &mut self.shell],
        );
    }

    /// The compositor's own of the app's window and of the shell's banner:
    /// the first surface made and the last.
    fn on_server(&self) -> (ServerSurface, ServerSurface) {
        let surfaces = &self.harness.surfaces;
        assert_eq!(surfaces.len(), 2, "two surfaces made");
        (surfaces[0].clone(), surfaces[1].clone())
    }

    /// The person looks at the shell's banner: it has the keyboard and the
    /// pointer.
    fn banner_focused(&mut self) {
        let (_, banner) = self.on_server();
        self.harness.seat.set_keyboard_focus(Some(&banner));
        self.harness
            .seat
            .set_pointer_focus(Some((&banner, 1.0, 1.0)), 0);
        self.pump();
    }

    /// The shell asks the compositor for a token for the app, from its
    /// banner, for the person's `press`: the token answered.
    fn token(&mut self, press: u32) -> String {
        let request = self
            .shell_activation
            .get_activation_token(&self.shell.queue.handle(), ());
        request.set_serial(press, &self.seat);
        request.set_app_id(WireString::new("de.ts13.atomos.Mail").expect("no NUL"));
        request.set_surface(&self.shell_banner);
        request.commit();
        self.pump();
        request.destroy();
        let mut tokens = std::mem::take(&mut self.shell.heard.tokens);
        assert_eq!(tokens.len(), 1, "one token answered");
        tokens.remove(0)
    }

    /// The app hands `token` back with its window, asking it be shown.
    fn activated(&mut self, token: &str) {
        self.app_activation
            .activate(WireString::new(token).expect("no NUL"), &self.app_window);
        self.pump();
    }

    /// The surface that has the keyboard.
    fn keyboard(&self) -> Option<ServerSurface> {
        self.harness.seat.keyboard_focus()
    }
}

/// The display's clients' requests dispatched, what they were told
/// flushed, and each client's events read and dispatched, a few rounds.
fn pump<const N: usize>(
    display: &mut Display<Harness>,
    harness: &mut Harness,
    mut clients: [&mut Client; N],
) {
    for _ in 0..ROUNDS {
        for client in &clients {
            client
                .connection
                .flush()
                .expect("the client's requests sent");
        }
        display
            .dispatch_clients(harness)
            .expect("the display dispatched its clients");
        display.flush_clients().expect("the clients told");
        for client in &mut clients {
            if let Some(guard) = client.queue.prepare_read() {
                // Nothing to read is no failure.
                let _ = guard.read();
            }
            client
                .queue
                .dispatch_pending(&mut client.heard)
                .expect("the client's events dispatched");
        }
    }
}

/// The daemon's service answered in the test's own process, as the bus
/// hands it the app's and the desktop shell's calls: each answered by its
/// objects on one store, its messages as the bus carries them.
struct Served {
    objects: Objects,
    store: Store,
}

impl Served {
    /// The daemon holding `count` notifications of the app's, each with a
    /// default action, numbered from 1.
    fn holding(count: u32) -> Self {
        let mut daemon = Self {
            objects: Objects::new()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            store: Store::default(),
        };
        let strings = |items: &[&str]| -> Value {
            Array::new(
                Type::String,
                items.iter().map(|item| (*item).into()).collect(),
            )
            .expect("strings")
            .into()
        };
        for _ in 0..count {
            let notify = Message::method_call(freedesktop::PATH, freedesktop::NOTIFY.name())
                .and_then(|call| call.with_interface(freedesktop::NAME))
                .and_then(|call| call.with_sender(APP))
                .and_then(|call| {
                    call.with_body(vec![
                        "Mail".into(),
                        0_u32.into(),
                        "".into(),
                        "A reply".into(),
                        "".into(),
                        strings(&["default", "Open"]),
                        Array::dictionary(Type::String, Type::Variant, Vec::new())
                            .expect("no hints")
                            .into(),
                        Value::Int32(-1),
                    ])
                })
                .expect("a call");
            let _ = daemon.sent_for(&notify);
        }
        daemon
    }

    /// `call` answered: each message it sends, as the bus carries it.
    fn sent_for(&mut self, call: &Message) -> Vec<Message> {
        let call = carried(call);
        service::answer(
            &self.objects,
            &mut self.store,
            &call,
            Some(SHELL),
            || Ok(Caller::Host),
            1_000,
            "0",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .messages
        .iter()
        .map(carried)
        .collect()
    }

    /// The desktop shell's `Invoke` of notification `id`'s default action
    /// with `token`: what the daemon sends.
    fn invoked(&mut self, id: u32, token: &str) -> Vec<Message> {
        let invoke = Message::method_call(shell::PATH, shell::INVOKE.name())
            .and_then(|call| call.with_interface(shell::NAME))
            .and_then(|call| call.with_sender(SHELL))
            .and_then(|call| call.with_body(vec![id.into(), "".into(), token.into()]))
            .expect("a call");
        self.sent_for(&invoke)
    }
}

/// What the app hears of the specification's: each signal's member and
/// arguments, in order.
fn heard_by_the_app(messages: &[Message]) -> Vec<(String, Vec<Value>)> {
    messages
        .iter()
        .filter(|message| {
            message.kind() == Kind::Signal
                && message
                    .destination()
                    .is_some_and(|destination| destination == APP)
        })
        .map(|message| {
            (
                message.member().map_or_default(ToString::to_string),
                message.body().expect("a body").to_vec(),
            )
        })
        .collect()
}

#[test]
fn the_app_s_window_takes_the_keyboard_with_the_token_of_the_person_s_press() {
    let mut world = World::new();
    world.banner_focused();
    let (window, banner) = world.on_server();
    assert_eq!(world.keyboard(), Some(banner.clone()));
    // The person presses the banner: the shell hears the press.
    let press = world
        .harness
        .seat
        .pointer_button(0, BTN_LEFT, true)
        .expect("the shell told of the press");
    world.pump();
    assert_eq!(world.shell.heard.presses, [u32::from(press)]);
    let token = world.token(u32::from(press));
    // Through the daemon, to the app: the token, then the action.
    let heard = heard_by_the_app(&Served::holding(1).invoked(1, &token));
    assert_eq!(
        heard[..2],
        [
            (
                "ActivationToken".to_owned(),
                vec![Value::Uint32(1), Value::from(token.as_str())]
            ),
            (
                "ActionInvoked".to_owned(),
                vec![Value::Uint32(1), Value::from("default")]
            ),
        ]
    );
    let Value::String(handed) = &heard[0].1[1] else {
        panic!("no token: {heard:?}");
    };
    world.activated(handed);
    assert_eq!(world.keyboard(), Some(window));
}

#[test]
fn an_action_invoked_without_a_token_hands_the_app_none_not_even_an_earlier_one() {
    let mut world = World::new();
    world.banner_focused();
    let (window, banner) = world.on_server();
    let mut daemon = Served::holding(2);
    // The person presses the first notification's banner: its token goes
    // to the app, which takes the keyboard with it.
    let press = world
        .harness
        .seat
        .pointer_button(0, BTN_LEFT, true)
        .expect("the shell told of the press");
    world.pump();
    let token = world.token(u32::from(press));
    let first = heard_by_the_app(&daemon.invoked(1, &token));
    assert_eq!(
        first[0],
        (
            "ActivationToken".to_owned(),
            vec![Value::Uint32(1), Value::from(token.as_str())]
        )
    );
    world.activated(&token);
    assert_eq!(world.keyboard(), Some(window));
    // The person is back in the banner; the desktop shell invokes the
    // second notification's action with no token: the app hears the
    // action alone and its closing -- the daemon keeps no token of an
    // earlier act to hand on -- and its window has nothing to take the
    // keyboard back with.
    world.banner_focused();
    let second = heard_by_the_app(&daemon.invoked(2, ""));
    assert_eq!(
        second,
        [
            (
                "ActionInvoked".to_owned(),
                vec![Value::Uint32(2), Value::from("default")]
            ),
            (
                "NotificationClosed".to_owned(),
                vec![Value::Uint32(2), Value::Uint32(2)]
            ),
        ]
    );
    assert_eq!(world.keyboard(), Some(banner));
}
