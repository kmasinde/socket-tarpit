"""End-to-end test of the tarpit gateway protecting a real backend.

A legitimate client is served by the backend through the gateway; an abusive
client is diverted mid-session into the tarpit and never reaches the backend.
"""
import socket
import threading
import time

import pytest

from socket_tarpit import Decoy, TarpitGateway, MultiSignalDetector

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "send_fds"),
    reason="socket.send_fds/recv_fds (SCM_RIGHTS) unavailable on this platform",
)


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _backend(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(50)
    while True:
        try:
            c, _ = s.accept()
        except OSError:
            return
        def serve(c):
            try:
                while True:                      # keep-alive: a persistent backend
                    req = c.recv(1024)
                    if not req:
                        break
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 28\r\n\r\n"
                              b"Hello from the real backend\n")
            except OSError:
                pass
            finally:
                c.close()
        threading.Thread(target=serve, args=(c,), daemon=True).start()


def _stack(tmp_path):
    ctrl = str(tmp_path / "gw.sock")
    bport = _free_port(); gport = _free_port()
    threading.Thread(target=_backend, args=(bport,), daemon=True).start()
    threading.Thread(target=Decoy(control_path=ctrl, interval=0.2).run, daemon=True).start()
    time.sleep(0.3)
    gw = TarpitGateway(("127.0.0.1", gport), ("127.0.0.1", bport),
                       ctrl, detector_factory=MultiSignalDetector)
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    time.sleep(0.3)
    return gport


def test_legitimate_client_reaches_backend(tmp_path):
    gport = _stack(tmp_path)
    c = socket.create_connection(("127.0.0.1", gport), timeout=3); c.settimeout(3)
    c.sendall(b"GET /home HTTP/1.0\r\n\r\n")
    reply = c.recv(256); c.close()
    assert b"real backend" in reply


def test_abusive_client_is_diverted_to_tarpit(tmp_path):
    gport = _stack(tmp_path)
    c = socket.create_connection(("127.0.0.1", gport), timeout=3); c.settimeout(2)
    backend_replies = trickle = 0
    for _ in range(14):
        try:
            c.sendall(b"GET /admin HTTP/1.0\r\n\r\n"); time.sleep(0.1)
            d = c.recv(64)
            if not d:
                break
            if d.startswith(b"HTTP/"):
                backend_replies += 1
            elif d == b".":
                trickle += 1
        except socket.timeout:
            pass
        except OSError:
            break
    c.close()
    assert trickle >= 1          # diverted into the tarpit
    assert backend_replies <= 3  # only a little leaked before the flag; no steady stream
