# SPDX-License-Identifier: Apache-2.0
#
# A dyndns2 provider on the loopback, for the namespace tests: it answers
# `good` to every update and writes each one down on standard error, over
# TLS with the certificate made for it. Arguments: the certificate and its
# key. It says `listening` once it does.
import http.server
import ssl
import sys


class Provider(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"good\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        sys.stderr.write(self.path + "\n")
        sys.stderr.flush()

    def log_message(self, *_):
        pass


server = http.server.HTTPServer(("127.0.0.1", 8053), Provider)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = context.wrap_socket(server.socket, server_side=True)
sys.stderr.write("listening\n")
sys.stderr.flush()
server.serve_forever()
