/* SPDX-License-Identifier: Apache-2.0
 *
 * The SPA headers raw/ffi.rs is generated from, by bindgen, with the
 * allowlist in bindings.list (the command is in raw/ffi.rs's header):
 * Debian 13's libspa-0.2-dev, under /usr/include/spa-0.2 -- the plugin
 * interface the sound cards' plugins implement: a plugin's factories and
 * handles, the loop and the system its support plugin makes, a device
 * and its events, and the names and keys they are made by. SPA is
 * headers alone; nothing is linked (D-20261229-1411).
 */
#include <spa/monitor/device.h>
#include <spa/node/node.h>
#include <spa/param/param.h>
#include <spa/pod/pod.h>
#include <spa/support/loop.h>
#include <spa/support/plugin.h>
#include <spa/support/system.h>
#include <spa/utils/keys.h>
#include <spa/utils/names.h>
