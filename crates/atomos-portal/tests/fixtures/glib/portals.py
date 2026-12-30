# SPDX-License-Identifier: Apache-2.0
"""What GLib's own portal back ends say of the portal on the session bus.

Debian's GLib, called through ctypes, in a process whose environment sets
GIO_USE_PORTALS=1 and names the test's bus: which implementation each of
GNetworkMonitor, GProxyResolver, GMemoryMonitor and GPowerProfileMonitor
takes, and what each says. The network's status comes from GLib's own call
to the portal, answered on GLib's main loop: the loop runs until GLib says
the status the test expects -- argv[2], available, and argv[3],
connectivity, as the portal answers them -- or argv[1] seconds passed.
It begins once its standard input gives a line: the test places the
process in its unit first, as the portal tells its callers by their unit.
Prints one JSON object.
"""

import ctypes
import json
import sys

GLIB = ctypes.CDLL("libglib-2.0.so.0")
GOBJECT = ctypes.CDLL("libgobject-2.0.so.0")
GIO = ctypes.CDLL("libgio-2.0.so.0")
P = ctypes.c_void_p


class GError(ctypes.Structure):
    _fields_ = [
        ("domain", ctypes.c_uint32),
        ("code", ctypes.c_int),
        ("message", ctypes.c_char_p),
    ]


ERROR = ctypes.POINTER(ctypes.POINTER(GError))


def function(library, name, result, *arguments):
    called = getattr(library, name)
    called.restype = result
    called.argtypes = list(arguments)
    return called


type_name = function(GOBJECT, "g_type_name_from_instance", ctypes.c_char_p, P)
connect = function(
    GOBJECT, "g_signal_connect_data", ctypes.c_ulong, P, ctypes.c_char_p, P, P, P, ctypes.c_int
)
network_default = function(GIO, "g_network_monitor_get_default", P)
available = function(GIO, "g_network_monitor_get_network_available", ctypes.c_int, P)
metered = function(GIO, "g_network_monitor_get_network_metered", ctypes.c_int, P)
connectivity = function(GIO, "g_network_monitor_get_connectivity", ctypes.c_int, P)
address = function(GIO, "g_network_address_new", P, ctypes.c_char_p, ctypes.c_uint16)
can_reach = function(GIO, "g_network_monitor_can_reach", ctypes.c_int, P, P, P, ERROR)
proxy_default = function(GIO, "g_proxy_resolver_get_default", P)
lookup = function(
    GIO, "g_proxy_resolver_lookup", ctypes.POINTER(ctypes.c_char_p), P, ctypes.c_char_p, P, ERROR
)
memory_default = function(GIO, "g_memory_monitor_dup_default", P)
power_default = function(GIO, "g_power_profile_monitor_dup_default", P)
power_saver = function(GIO, "g_power_profile_monitor_get_power_saver_enabled", ctypes.c_int, P)
loop_new = function(GLIB, "g_main_loop_new", P, P, ctypes.c_int)
loop_run = function(GLIB, "g_main_loop_run", None, P)
loop_quit = function(GLIB, "g_main_loop_quit", None, P)
SOURCE = ctypes.CFUNCTYPE(ctypes.c_int, P)
timeout_add = function(GLIB, "g_timeout_add_seconds", ctypes.c_uint, ctypes.c_uint, SOURCE, P)
CHANGED = ctypes.CFUNCTYPE(None, P, ctypes.c_int, P)
NOTIFIED = ctypes.CFUNCTYPE(None, P, P, P)


def failure(error):
    return None if not error else error.contents.message.decode()


# The test places this process in its unit, then gives a line.
sys.stdin.readline()
patience, wanted_available, wanted_connectivity = (
    int(sys.argv[1]),
    sys.argv[2] == "1",
    int(sys.argv[3]),
)
network = network_default()
loop = loop_new(None, 0)


def said(monitor):
    return bool(available(monitor)) == wanted_available and connectivity(
        monitor
    ) == wanted_connectivity


def heard(monitor, *_):
    if said(monitor):
        loop_quit(loop)


changed = CHANGED(heard)
notified = NOTIFIED(heard)
ended = SOURCE(lambda _: (loop_quit(loop), 0)[1])
connect(network, b"network-changed", ctypes.cast(changed, P), None, None, 0)
connect(network, b"notify::connectivity", ctypes.cast(notified, P), None, None, 0)
if not said(network):
    timeout_add(patience, ended, None)
    loop_run(loop)

error = ctypes.POINTER(GError)()
reached = can_reach(network, address(b"127.0.0.1", 9), None, ctypes.byref(error))
reach_failure = failure(error)

proxies = proxy_default()
error = ctypes.POINTER(GError)()
found = lookup(proxies, b"https://example.org/", None, ctypes.byref(error))
answers = []
if found:
    index = 0
    while found[index] is not None:
        answers.append(found[index].decode())
        index += 1

memory = memory_default()
power = power_default()
print(
    json.dumps(
        {
            "network": {
                "type": type_name(network).decode(),
                "available": bool(available(network)),
                "metered": bool(metered(network)),
                "connectivity": connectivity(network),
                "reaches loopback": bool(reached),
                "reach failure": reach_failure,
            },
            "proxy": {
                "type": type_name(proxies).decode(),
                "lookup": answers,
                "failure": failure(error),
            },
            "memory": {"type": type_name(memory).decode()},
            "power": {
                "type": type_name(power).decode(),
                "saver": bool(power_saver(power)),
            },
        }
    )
)
