"""The interceptor. Sits between hospital and surgery, copies every byte, and can alter them.
usage: relay.py LISTEN_PORT TARGET_PORT CAPTURE_FILE [--swap OLD NEW]   (OLD and NEW must be the same length)"""
import socket, sys, threading
lp, tp, cap = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
swap = (sys.argv[5].encode(), sys.argv[6].encode()) if "--swap" in sys.argv else None
def pump(a, b, log):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            if log:
                open(cap, "ab").write(d)
                if swap: d = d.replace(*swap)
            b.sendall(d)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", lp)); s.listen(5)
while True:
    c, _ = s.accept(); t = socket.create_connection(("127.0.0.1", tp))
    threading.Thread(target=pump, args=(c, t, True), daemon=True).start()
    threading.Thread(target=pump, args=(t, c, False), daemon=True).start()
