# SPDX-License-Identifier: Apache-2.0
# Records gnome-keyring-daemon's answers to the Secret Service API as
# answers.txt beside it: run under a session bus of its own, gnome-keyring's
# login keyring unlocked in a scratch home (decision 0242):
#   HOME=$PWD/home XDG_DATA_HOME=$PWD/home/data XDG_RUNTIME_DIR=$PWD/home/run \
#   dbus-run-session -- sh -c 'echo -n recording | gnome-keyring-daemon --unlock \
#   --components=secrets >/dev/null; sleep 1; python3 -I make-fixtures.py'
# It prints the transcript as JSON; answers.txt holds each call's path, method
# and the reply's signature or the error's name. It needs python3-gi and
# python3-cryptography; the decryption it makes of the encrypted transfer is
# what proves the provider's reading of the algorithm against gnome-keyring's.
import os, sys, json, hashlib, hmac, secrets as rnd
from gi.repository import Gio, GLib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
NAME = "org.freedesktop.secrets"
out = []
def call(path, iface, member, args, sig=None):
    params = GLib.Variant(sig, args) if sig else None
    try:
        r = bus.call_sync(NAME, path, iface, member, params, None, 0, 5000, None)
        rec = {"path": path, "call": f"{iface}.{member}", "sig": sig, "reply": r.get_type_string(), "value": str(r)}
        out.append(rec); return r.unpack()
    except GLib.Error as e:
        name = Gio.DBusError.get_remote_error(e)
        out.append({"path": path, "call": f"{iface}.{member}", "sig": sig, "error": name, "text": Gio.DBusError.strip_remote_error(e) or e.message})
        return None
S = "/org/freedesktop/secrets"; SVC = "org.freedesktop.Secret.Service"; COL = "org.freedesktop.Secret.Collection"; ITEM = "org.freedesktop.Secret.Item"; PROPS = "org.freedesktop.DBus.Properties"
ALG = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
plain = call(S, SVC, "OpenSession", ("plain", GLib.Variant("s", "")), "(sv)")
call(S, SVC, "OpenSession", ("bogus", GLib.Variant("s", "")), "(sv)")
call(S, SVC, "OpenSession", (ALG, GLib.Variant("s", "x")), "(sv)")
call(S, SVC, "OpenSession", (ALG, GLib.Variant("ay", b"\x00")), "(sv)")
call(S, SVC, "OpenSession", (ALG, GLib.Variant("ay", b"\x01")), "(sv)")
call(S, SVC, "OpenSession", ("plain", GLib.Variant("ay", b"x")), "(sv)")
x = rnd.randbelow(P - 3) + 2
pub = pow(2, x, P)
dh = call(S, SVC, "OpenSession", (ALG, GLib.Variant("ay", pub.to_bytes(128, "big"))), "(sv)")
server = int.from_bytes(bytes(dh[0]), "big")
out.append({"note": "server public length", "value": len(bytes(dh[0]))})
shared = pow(server, x, P).to_bytes(128, "big")
prk = hmac.new(b"\0" * 32, shared, hashlib.sha256).digest()
key = hmac.new(prk, b"\x01", hashlib.sha256).digest()[:16]
call(S, SVC, "ReadAlias", ("default",), "(s)")
call(S, SVC, "ReadAlias", ("nothing",), "(s)")
call(S, SVC, "Unlock", ([S + "/collection/login"],), "(ao)")
call(S, PROPS, "GetAll", (SVC,), "(s)")
call(S, PROPS, "Get", (SVC, "Nothing"), "(ss)")
props = {"org.freedesktop.Secret.Item.Label": GLib.Variant("s", "A label"),
         "org.freedesktop.Secret.Item.Attributes": GLib.Variant("a{ss}", {"xdg:schema": "org.example.Test", "user": "ada"})}
sec = (plain[1], b"", b"the secret", "text/plain")
item = call(S + "/aliases/default", COL, "CreateItem", (props, sec, True), "(a{sv}(oayays)b)")
item2 = call(S + "/collection/login", COL, "CreateItem", (props, sec, True), "(a{sv}(oayays)b)")
item3 = call(S + "/collection/login", COL, "CreateItem", (props, sec, False), "(a{sv}(oayays)b)")
call(S + "/collection/login", COL, "CreateItem", ({}, (plain[1], b"", b"no label", "text/plain"), False), "(a{sv}(oayays)b)")
call(S + "/collection/login", COL, "CreateItem", (props, (plain[1], b"iv", b"x", "text/plain"), True), "(a{sv}(oayays)b)")
call(S + "/collection/login", COL, "CreateItem", (props, ("/org/freedesktop/secrets/session/nothing", b"", b"x", "text/plain"), True), "(a{sv}(oayays)b)")
call(S + "/collection/nothing", COL, "CreateItem", (props, sec, True), "(a{sv}(oayays)b)")
call(S, SVC, "SearchItems", ({"user": "ada"},), "(a{ss})")
call(S, SVC, "SearchItems", ({},), "(a{ss})")
call(S + "/collection/login", COL, "SearchItems", ({"user": "ada"},), "(a{ss})")
ip = item[0]
r = call(S, SVC, "GetSecrets", ([ip], dh[1]), "(aoo)")
if r:
    (sess, iv, ct, ctype) = r[0][ip]
    d = Cipher(algorithms.AES(key), modes.CBC(bytes(iv))).decryptor()
    pt = d.update(bytes(ct)) + d.finalize()
    u = padding.PKCS7(128).unpadder(); pt = u.update(pt) + u.finalize()
    out.append({"note": "dh decrypt", "value": pt.decode(), "iv": len(bytes(iv)), "ct": len(bytes(ct)), "ctype": ctype})
call(S, SVC, "GetSecrets", ([ip, S + "/collection/login/999"], plain[1]), "(aoo)")
call(S, SVC, "GetSecrets", ([ip], "/org/freedesktop/secrets/session/nothing"), "(aoo)")
call(ip, ITEM, "GetSecret", (plain[1],), "(o)")
call(ip, PROPS, "GetAll", (ITEM,), "(s)")
call(S + "/collection/login", PROPS, "GetAll", (COL,), "(s)")
call(ip, PROPS, "Set", (ITEM, "Label", GLib.Variant("s", "Relabelled")), "(ssv)")
call(ip, PROPS, "Set", (ITEM, "Created", GLib.Variant("t", 1)), "(ssv)")
call(ip, PROPS, "Set", (ITEM, "Attributes", GLib.Variant("a{ss}", {"user": "bob"})), "(ssv)")
call(ip, ITEM, "SetSecret", ((plain[1], b"", b"another", "text/plain"),), "((oayays))")
iv = rnd.token_bytes(16); e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor(); pd = padding.PKCS7(128).padder()
ct = e.update(pd.update(b"sent encrypted") + pd.finalize()) + e.finalize()
call(ip, ITEM, "SetSecret", ((dh[1], iv, ct, "text/plain"),), "((oayays))")
call(ip, ITEM, "GetSecret", (plain[1],), "(o)")
call(ip, ITEM, "SetSecret", ((dh[1], iv[:8], ct, "text/plain"),), "((oayays))")
call(ip, ITEM, "SetSecret", ((dh[1], iv, ct[:-1], "text/plain"),), "((oayays))")
call(S, SVC, "Lock", ([S + "/collection/login"],), "(ao)")
call(ip, ITEM, "GetSecret", (plain[1],), "(o)")
call(S, SVC, "Unlock", ([S + "/collection/login"],), "(ao)")
call(S, SVC, "CreateCollection", ({"org.freedesktop.Secret.Collection.Label": GLib.Variant("s", "Other")}, ""), "(a{sv}s)")
call(S, SVC, "SetAlias", ("other", S + "/collection/login"), "(so)")
call(S, SVC, "ReadAlias", ("other",), "(s)")
call(S, SVC, "SetAlias", ("other", "/"), "(so)")
call(S, SVC, "SetAlias", ("other", S + "/collection/nothing"), "(so)")
call(ip, ITEM, "Delete", (), None)
call(ip, ITEM, "GetSecret", (plain[1],), "(o)")
call(plain[1], "org.freedesktop.Secret.Session", "Close", (), None)
call(S + "/collection/login", COL, "CreateItem", (props, sec, True), "(a{sv}(oayays)b)")
call(S, "org.freedesktop.DBus.Peer", "Ping", (), None)
call(S, "org.freedesktop.DBus.Introspectable", "Introspect", (), None)
call(S, SVC, "Nothing", (), None)
call(S, "org.freedesktop.impl.portal.Secret", "RetrieveSecret", None, None)
json.dump(out, sys.stdout, indent=1)
