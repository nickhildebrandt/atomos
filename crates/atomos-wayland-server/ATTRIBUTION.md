# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| wayland-backend | crates.io | 0.3.17 | 0.3.17 | MIT |
| wayland-server | crates.io | 0.31.14 | 0.31.14 | MIT |

This crate, the server's side of the Wayland protocol that the compositor
serves its clients by, is adopted from the server half of
**wayland-backend 0.3.17** (the `.crate` of SHA-256
`38a91b4eaddff87b1cd1074985e3713da4af2c49742d1b356b2c01670a67a078`) and
from **wayland-server 0.31.14** (the `.crate` of SHA-256
`0dde9c29be0f723a573977de51ee455bf3dfa03652730a74f9dd3b337e374d75`), both by
Elinor Berger and the wayland-rs contributors
(<https://github.com/Smithay/wayland-rs>), restructured and held to
atomos's standard, as roadmap row M22.5 and the owner's answers Q-596 and
Q-615 record. It is atomos code: held to every rule of atomos's own, not
offered back, and not kept compatible with either crate. Its upstreams are
watched all the same, as decision 0125 watches adopted code
(its manifest's `[package.metadata.atomos.origin]`, the upstream files
it follows hashed in `ci/adopted/wayland-backend.sha256` and
`ci/adopted/wayland-server.sha256`, stage 1's rule C-ORIGIN-1 holding the
three equal, and `cargo xtask adopted`): the code
follows wayland-backend 0.3.17 and wayland-server 0.31.14, read on
2026-12-26, and a later release that changes a file named below is a dated
work item until it is read.

The protocol's vocabulary -- `Message`, `Argument`, `Interface` and the
types beside them, `wayland_backend::protocol` -- is not adopted: it stays
wayland-backend's, the one vocabulary of the client's side, which
wayland-client still serves, and of this one, re-exported as
`atomos_wayland_server::protocol`.

## Licence

wayland-backend and wayland-server are licensed MIT. Their notice, word
for word from each crate's `LICENSE.txt` at that version:

    Copyright (c) 2015 Elinor Berger

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

The crate as a whole is atomos's, under the workspace's Apache-2.0; each
file that follows one of the upstream files says so in its header.

## The files followed

Each upstream file, and the atomos module that follows it.

Of wayland-backend 0.3.17:

- `src/rs/wire.rs` -> `wire`: the server's half -- a request read from its
  frame alone, as libwayland 1.23's `wl_connection_demarshal` reads it, and
  an event written.
- `src/rs/socket.rs` -> `connection`: one client's socket and its buffers,
  through atomos-syscall's `recvmsg` and `sendmsg`, every queue bounded.
- `src/rs/map.rs` -> `map`: a client's objects by their ids, with the id
  reserved while a request's handler makes or refuses its object.
- `src/rs/server_impl/client.rs` -> `client`: a client's next request
  judged in libwayland's order, and its events.
- `src/rs/server_impl/registry.rs` -> `registry`: the globals and the
  registries told of them. Two departures keep a global hidden from a
  client unnamed to it. A bind of a hidden global is refused first, byte
  for byte as a name no global has, whatever interface and version it
  names, where libwayland 1.23.1's `registry_bind` and upstream's
  `check_bind` judge the interface and the version before whether the
  client may see the global. A global disabled is told removed only to the
  clients that may see it, where upstream's `disable_global` tells every
  registry. Both are held by
  `display::tests::a_global_hidden_from_a_client_is_refused_byte_for_byte_as_one_that_does_not_exist`
  and
  `display::tests::a_global_disabled_is_told_removed_and_bound_until_removed_and_one_hidden_is_never_told`.
- `src/rs/server_impl/handle.rs` and `src/server_api.rs` -> `state`: the
  display's state and the handle its objects reach it by.
- `src/rs/server_impl/common_poll.rs` -> `display`: the dispatch of one
  client, and of all those ready.
- `src/rs/server_impl/mod.rs` and `src/types/server.rs` -> `id`: the ids of
  objects, clients and globals, and why a client went.
- `src/core_interfaces.rs` -> `core`: the tables of `wl_display`,
  `wl_registry` and `wl_callback`.

Of wayland-server 0.31.14:

- `src/display.rs` -> `display`: the display and its handle.
- `src/dispatch.rs` -> `dispatch`: `Dispatch`, `New`, `DataInit` and the
  data of an object.
- `src/global.rs` -> `global`: `GlobalDispatch` and a global's data.
- `src/lib.rs` and `src/client.rs` -> `resource`: `Resource`, `Weak` and
  `Client`.
- `src/socket.rs` -> `listening`: the listening socket and its lock.

Left out: wayland-backend's client half and its `sys` backend over
libwayland's C library, its debug printing, and the `unsafe impl Send` and
`Sync` of wayland-server's global data. The descriptor ledger (`ledger`),
the bounds (`bounds`), the refusal of a new object (`DataInit::refuse`),
the receipt (`Taken`) that makes a handler make or refuse each new
object, checked by the compiler, the one
epoll instance that names the clients ready, and the tests are atomos's
own.

## The upstream tests followed

wayland-backend's tests of its server half, each case and the test of this
crate's that covers what it asks (the `display` module's tests, or
the `wire` module's where said):

- `src/test/sync.rs` (`sync`): a sync answered and its callback deleted --
  `a_client_syncs_lists_the_globals_binds_one_and_makes_and_destroys_a_thing`.
  Its `test_bad_placeholder` and `test_bad_signature`, which expect a
  panic, are an event refused instead --
  `an_event_the_object_s_interface_does_not_have_is_refused_and_nothing_is_sent`.
- `src/test/protocol_error.rs` (`protocol_error`, `client_wrong_id`,
  `client_wrong_opcode`, `client_wrong_sender`,
  `protocol_error_in_request_without_object_init`,
  `protocol_version_check`) --
  `each_request_libwayland_refuses_ends_its_client_with_libwayland_s_code_and_what_was_wrong`,
  `a_thing_refused_ends_its_client_with_the_handler_s_error_and_another_goes_on`,
  `a_new_object_refused_at_its_bind_or_its_request_ends_its_client_with_the_handler_s_error`
  (`dispatch`),
  `a_request_newer_than_its_object_s_version_and_a_bind_past_the_global_s_are_refused`.
- `src/test/destructors.rs` (`destructor_request`, `destructor_cleanup`,
  `destructor_client_cleanup`) --
  `a_client_syncs_lists_the_globals_binds_one_and_makes_and_destroys_a_thing`,
  `a_client_that_hangs_up_has_its_objects_destroyed_at_the_next_clean_up`.
- `src/test/destroy_object.rs` (`destroy_global`, `destroy_twice`,
  `destroy_flush_destroy`, `destroy_then_message`) --
  `a_global_disabled_is_told_removed_and_bound_until_removed_and_one_hidden_is_never_told`,
  `the_handle_reaches_clients_objects_and_data_and_ends_a_client_said_so`,
  `an_object_made_and_destroyed_by_its_handler_at_once_is_as_any_destroyed`.
- `src/test/object_args.rs` (`create_objects`, `bad_interface`,
  `double_null`, `null_obj_followed_by_interface`,
  `new_id_null_and_non_null`) -- the null cases of
  `a_null_is_read_only_where_the_protocol_allows_one` (`wire`)
  and the interface cases of
  `each_request_libwayland_refuses_ends_its_client_with_libwayland_s_code_and_what_was_wrong`.
- `src/test/many_args.rs` (`many_args`) --
  `a_message_written_is_read_back_as_it_was_and_its_frame_whole`
  (`wire`), every kind of argument in every order.
- `src/test/server_created_objects.rs` (`server_created_object`) --
  `the_handle_reaches_clients_objects_and_data_and_ends_a_client_said_so`.

Each was written anew against this crate's interface; none is a copy.

## wayland-rs's integration tests, as a checklist

wayland-rs's `wayland-tests` crate drives wayland-server with a real
wayland-client over a socket pair (archreview-r29, item 4). It was read at
the commit wayland-backend 0.3.17 was published from, `72f7fe0d9e99`, and
is the same at wayland-server 0.31.14's, `05196740da57`: 23 files, 49
tests and two programs that run without the test harness. Read, never run
(CONTRIBUTING §5d rule 47: a suite of the kind is a checklist). Each case
that touches the server has the own test that covers it -- this crate's by
its module, `atomos-wayland`'s by its file under `tests/` -- or the reason
it does not apply.
Read on 2026-12-27.

- `wayland-tests/tests/backend_socket_out_limits.rs`
  (`backend_socket_out_limits`): 60 descriptors and 500 syncs sent between
  two flushes, past what a sender hands the kernel at once, each taken and
  each answered past 4,096 bytes of events --
  `atomos-wayland`'s `tests/descriptors.rs::pools_and_planes_count_together_and_one_past_the_bound_ends_its_client_alone`,
  `display::tests::a_client_that_reads_nothing_is_ended_past_the_outgoing_bound_and_one_that_reads_late_gets_all`
  and, for this side's own sending,
  `connection::tests::descriptors_go_out_no_more_at_once_than_a_peer_reads_each_beside_its_bytes`.
- `wayland-tests/tests/buffer_size.rs`:
  - `buffer_size`, 10,000 events to a client that does not read, which
    upstream's 4 KiB buffer ends: here the queue grows to
    `bounds::OUTGOING_BYTES`, and a client past it is ended --
    `display::tests::a_client_that_reads_nothing_is_ended_past_the_outgoing_bound_and_one_that_reads_late_gets_all`,
    `atomos-wayland`'s `tests/connections.rs::a_client_that_reads_nothing_is_ended_past_its_outgoing_bound_and_said_so`;
  - `buffer_size_increase`, `Display::set_default_max_buffer_size`: not
    here -- the bound is a constant of ST-7, and a burst under it arriving
    whole is the late reader's half of the same test;
  - `buffer_size_client`, requests past the socket's buffer read across
    many turns --
    `connection::tests::a_read_says_bytes_none_yet_and_the_end_and_takes_each_frame_once`,
    `wire::tests::a_frame_is_whole_only_once_its_length_word_s_bytes_are_there`.
- `wayland-tests/tests/protocol_errors.rs` (`client_receive_generic_error`),
  an error posted on a resource reaching its client with its code, object
  and words --
  `display::tests::a_thing_refused_ends_its_client_with_the_handler_s_error_and_another_goes_on`.
- `wayland-tests/tests/server_global_post_error.rs`
  (`global_init_post_error`), an error posted on the object a bind makes:
  here `DataInit::refuse` --
  `dispatch::tests::a_new_object_refused_at_its_bind_or_its_request_ends_its_client_with_the_handler_s_error`.
- `wayland-tests/tests/globals.rs`:
  - `simple_global` --
    `display::tests::a_client_syncs_lists_the_globals_binds_one_and_makes_and_destroys_a_thing`;
  - `dynamic_global`, `two_step_binding` and `wrong_global_id`, a global
    made after the registry told and bound, one removed told so and its
    name refused --
    `display::tests::a_global_disabled_is_told_removed_and_bound_until_removed_and_one_hidden_is_never_told`;
  - `wrong_global` and `wrong_global_version`, a bind naming another
    interface or past the global's version --
    `display::tests::a_request_newer_than_its_object_s_version_and_a_bind_past_the_global_s_are_refused`;
  - `multi_versions`, globals of one interface at several versions --
    `display::tests::globals_of_one_interface_at_several_versions_are_each_told_and_bound_by_their_own`;
  - `invalid_global_version`, a bind at version 0 --
    `display::tests::each_bind_libwayland_refuses_is_refused_on_the_registry_with_libwayland_s_code`;
  - `wrong_version_create_global`, a global past its interface's version,
    which upstream refuses by a panic and this crate tells and binds as
    made, its table holding (no panic in a library, CONTRIBUTING §6) --
    `display::tests::a_global_made_above_its_interface_s_version_is_bound_as_made_and_its_table_holds`.
- `wayland-tests/tests/destructors.rs`:
  - `resource_destructor_request` --
    `display::tests::a_client_syncs_lists_the_globals_binds_one_and_makes_and_destroys_a_thing`;
  - `resource_destructor_cleanup` and `client_destructor_cleanup`, the
    objects of a client that hung up destroyed --
    `display::tests::a_client_that_hangs_up_has_its_objects_destroyed_at_the_next_clean_up`,
    which holds the client's data told it was disconnected, closed, too.
- `wayland-tests/tests/server_resources.rs` (`resource_equals`,
  `resource_user_data`, `dead_resources`, `get_resource`) --
  `dispatch::tests::a_part_made_through_the_typed_layer_is_reached_by_its_client_and_references_until_destroyed`,
  `id::tests::the_null_object_is_of_no_client_and_two_of_one_client_are`,
  `id::tests::an_object_is_equal_to_itself_alone_and_says_where_it_is`,
  `display::tests::the_handle_reaches_clients_objects_and_data_and_ends_a_client_said_so`.
- `wayland-tests/tests/server_clients.rs`: `client_user_data` --
  `dispatch::tests::a_part_made_through_the_typed_layer_is_reached_by_its_client_and_references_until_destroyed`;
  `client_credentials`: not here -- `Client::get_credentials` is left out,
  and the compositor reads its peer by `SO_PEERCRED` as it serves a client
  (`atomos-wayland`'s `tests/connections.rs::a_process_at_its_bound_is_refused_while_another_process_is_served`).
- `wayland-tests/tests/server_created_object.rs`:
  - `data_offer` and `server_id_reuse`, an object the server makes at an id
    of its own range, freed and taken again --
    `map::tests::the_server_s_ids_are_its_own_and_reused_once_free`,
    `dispatch::tests::a_part_made_through_the_typed_layer_is_reached_by_its_client_and_references_until_destroyed`,
    `atomos-wayland`'s `tests/data_device.rs::the_client_given_the_focus_is_offered_the_clipboard_and_reads_it_from_the_source`;
  - `server_created_race`, `creation_destruction_race` and
    `creation_destruction_queue_dispatch_race`: the client's side -- it
    drops events for an object it destroyed while they were sent; the
    server sends them as to any object it holds.
- `wayland-tests/tests/server_global_filter.rs`: `global_filter` --
  `display::tests::a_global_disabled_is_told_removed_and_bound_until_removed_and_one_hidden_is_never_told`,
  `atomos-wayland`'s `tests/access.rs::each_access_is_shown_exactly_the_privileged_globals_its_role_has`;
  `global_filter_try_force` --
  `tests/access.rs::a_privileged_global_bound_by_a_guessed_name_ends_every_client_not_given_it`.
- `wayland-tests/tests/attach_to_surface.rs`: `attach_null` --
  `wire::tests::a_null_is_read_only_where_the_protocol_allows_one`;
  `attach_buffer` -- `atomos-wayland`'s
  `tests/shm.rs::a_buffer_that_fits_is_read_back_row_by_row` and
  `tests/surface.rs::a_commit_applies_the_buffer_its_damage_scale_transform_and_regions`.
- `wayland-tests/tests/xdg_shell_ping.rs` (`xdg_ping`) -- `atomos-wayland`'s
  `tests/shell.rs::a_ping_is_pending_until_the_pong_that_answers_it`.
- `wayland-tests/tests/send_sync.rs`: `send_sync_server`, the display, a
  resource and a client `Send` and `Sync` --
  `dispatch::tests::the_display_its_handle_a_client_and_a_resource_go_between_threads`;
  `send_sync_client`: the client's side.
- `wayland-tests/tests/destroyed_object.rs` (`destroyed_object_in_arg`):
  the client's side -- wayland-client refuses to send a request naming an
  object it destroyed, so nothing reaches the server; one naming an object
  the server does not hold is refused --
  `display::tests::each_request_libwayland_refuses_ends_its_client_with_libwayland_s_code_and_what_was_wrong`.
- The client's side alone, where the server is only the peer:
  `client_bad_requests.rs` (`constructor_dead`,
  `send_constructor_wrong_type`), `client_dispatch.rs` (`client_roundtrip`),
  `client_proxies.rs` (`proxy_equals`, `proxy_user_data`, `dead_proxies`,
  `dead_object_argument`), `client_globals_helpers.rs`
  (`client_global_helpers_init`, `client_global_helpers_dynamic`,
  `too_high_global_version`),
  `client_connect_to_env.rs` and `client_connect_to_socket.rs` (programs),
  `display_ptr.rs` (`client_objectid_display_ptr`, the C library's
  pointer). `skel.rs` (`skel`) is a template and checks nothing.

## Not taken

- `wayland-backend:src/client_api.rs` -- the client's side, which wayland-client still serves through wayland-backend itself (roadmap M22.132)
- `wayland-backend:src/debug.rs` -- its debug printing of messages; the display says what it refuses in its own words
- `wayland-backend:src/lib.rs` -- the crate's root, its features and re-exports; this crate's root is its own
- `wayland-backend:src/protocol.rs` -- the protocol's vocabulary, which stays wayland-backend's, one for the client's side and this one, re-exported as `atomos_wayland_server::protocol`
- `wayland-backend:src/sys/` -- the backend over libwayland's C library, which atomos does not link (desktop-quality ST-8)

## Files

- `wayland-backend:src/core_interfaces.rs` -> `src/core.rs` -- the tables of `wl_display`, `wl_registry` and `wl_callback`
- `wayland-backend:src/rs/map.rs` -> `src/map/mod.rs` -- a client's objects by their ids, the id reserved while a handler makes or refuses its object
- `wayland-backend:src/rs/server_impl/client.rs` -> `src/client/mod.rs` -- a client's next request judged in libwayland's order, and its events
- `wayland-backend:src/rs/server_impl/common_poll.rs` -> `src/display/mod.rs` -- the dispatch of one client at a time on the one epoll instance
- `wayland-backend:src/rs/server_impl/handle.rs` -> `src/state.rs` -- the display's state, its lock let go before a handler runs
- `wayland-backend:src/rs/server_impl/mod.rs` -> `src/id.rs` -- the ids of objects, clients and globals
- `wayland-backend:src/rs/server_impl/registry.rs` -> `src/registry.rs` -- the globals and the registries told of them
- `wayland-backend:src/rs/socket.rs` -> `src/connection/mod.rs` -- one client's socket and its buffers through atomos-syscall's `recvmsg` and `sendmsg`, every queue bounded
- `wayland-backend:src/rs/wire.rs` -> `src/wire/mod.rs` -- a request read from its frame alone, and an event written
- `wayland-backend:src/server_api.rs` -> `src/id.rs` -- why an id names nothing, and why a client went
- `wayland-backend:src/server_api.rs` -> `src/state.rs` -- the handle the display's objects reach it by
- `wayland-backend:src/types/server.rs` -> `src/id.rs` -- a global's description, an id that names nothing, and why a client went
- `wayland-backend:src/test/destroy_object.rs` -> `src/display/tests.rs` -- each case written anew against this crate's interface
- `wayland-backend:src/test/destructors.rs` -> `src/display/tests.rs` -- each case written anew against this crate's interface
- `wayland-backend:src/test/many_args.rs` -> `src/wire/tests.rs` -- each case written anew against this crate's interface
- `wayland-backend:src/test/object_args.rs` -> `src/display/tests.rs` -- its interface cases, written anew
- `wayland-backend:src/test/object_args.rs` -> `src/wire/tests.rs` -- its null cases, written anew
- `wayland-backend:src/test/protocol_error.rs` -> `src/dispatch/tests.rs` -- a new object refused, written anew
- `wayland-backend:src/test/protocol_error.rs` -> `src/display/tests.rs` -- each other case written anew against this crate's interface
- `wayland-backend:src/test/server_created_objects.rs` -> `src/display/tests.rs` -- each case written anew against this crate's interface
- `wayland-backend:src/test/sync.rs` -> `src/display/tests.rs` -- each case written anew against this crate's interface
- `wayland-server:src/client.rs` -> `src/resource.rs` -- `Client`
- `wayland-server:src/dispatch.rs` -> `src/dispatch/mod.rs` -- `Dispatch`, `New`, `DataInit` and the data of an object
- `wayland-server:src/display.rs` -> `src/display/mod.rs` -- the display and its handle
- `wayland-server:src/global.rs` -> `src/global.rs` -- `GlobalDispatch` and a global's data
- `wayland-server:src/lib.rs` -> `src/lib.rs` -- the crate's root
- `wayland-server:src/lib.rs` -> `src/resource.rs` -- `Resource` and `Weak`
- `wayland-server:src/socket.rs` -> `src/listening/mod.rs` -- the listening socket and its lock
- own -> `src/bounds.rs` -- the bounds of every queue
- own -> `src/client/tests.rs`
- own -> `src/connection/tests.rs`
- own -> `src/ledger/mod.rs` -- the one ledger of the descriptors clients sent
- own -> `src/ledger/tests.rs`
- own -> `src/listening/tests.rs`
- own -> `src/map/tests.rs`
- own -> `src/meter.rs` -- the caller's account of each handler the dispatch runs, the requests apart from the clean-up
