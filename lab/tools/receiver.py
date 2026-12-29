"""The GP surgery's system. Accepts a discharge summary and files it.
usage: receiver.py PORT OUTPUT_FILE [CERT KEY]   (with CERT and KEY it speaks HTTPS)"""
import http.server, ssl, sys
port, out = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        open(out, "wb").write(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200); self.end_headers(); self.wfile.write(b"Filed to patient record\n")
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", port), H)
if len(sys.argv) > 3:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(sys.argv[3], sys.argv[4]); s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
