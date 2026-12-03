"""End-to-end tests of the socket handoff itself.

These spin up a real decoy and a real server on the loopback interface and
drive them with a live TCP client, asserting the thesis behaviour: once a
connection is flagged in tarpit mode it is handed to the decoy, which holds
it open and trickles bytes, and the production service stops answering it.
"""
import socket
import threading
import time

import pytest

from socket_tarpit import Decoy, TarpitServer, MultiSignalDetector, send_connection

# SCM_RIGHTS descriptor passing needs Python 3.9+ on a POSIX platform.
pytestmark = pytest.mark.skipif(
    not hasattr(socket, "send_fds"),
    reason="socket.send_fds/recv_fds (SCM_RIGHTS) unavailable on this platform",
)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_stack(tmp_path, mode):
    ctrl = str(tmp_path / "ctrl.sock")
    port = _free_port()
    if mode == "tarpit":
        threading.Thread(target=Decoy(control_path=ctrl, interval=0.2).run,
                         daemon=True).start()
        time.sleep(0.3)
    srv = TarpitServer(host="127.0.0.1", port=port,
                       detector_factory=MultiSignalDetector, mode=mode,
                       control_path=ctrl)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    return port


def _probe(port, n=14, payload=b"GET /admin\n", gap=0.1):
    """Send repetitive, paced requests (evasive-bot pattern) and tally what
    comes back: genuine 'OK:' replies vs tarpit '.' trickle bytes."""
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    s.settimeout(2)
    genuine = trickle = 0
    alive = True
    try:
        for _ in range(n):
            try:
                s.sendall(payload)
                time.sleep(gap)
                data = s.recv(64)
                if not data:
                    alive = False
                    break
                if data.startswith(b"OK:"):
                    genuine += 1
                elif data == b".":
                    trickle += 1
            except socket.timeout:
                pass          # stalled by the tarpit: no reply, but still open
            except OSError:
                alive = False
                break
    finally:
        s.close()
    return genuine, trickle, alive


def test_tarpit_handoff_takes_over_and_holds(tmp_path):
    port = _start_stack(tmp_path, "tarpit")
    genuine, trickle, alive = _probe(port)
    assert trickle >= 1          # the decoy took over and is trickling bytes
    assert genuine <= 3          # only a few leaked before the flag; no steady leak
    assert alive                 # the connection was never reset


def test_none_mode_leaks_everything(tmp_path):
    port = _start_stack(tmp_path, "none")
    genuine, trickle, alive = _probe(port)
    assert genuine >= 10         # detection runs but nothing changes
    assert trickle == 0
    assert alive


def test_block_mode_drops_the_connection(tmp_path):
    port = _start_stack(tmp_path, "block")
    genuine, trickle, alive = _probe(port)
    assert not alive             # flagged connection is closed -> observable signal


def test_send_connection_moves_the_same_socket(tmp_path):
    """Lower-level: a socketpair end passed over a control socket arrives at
    the receiver referring to the same connection (data written by the
    original peer is readable by the receiver)."""
    import os
    ctrl_path = str(tmp_path / "pass.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(ctrl_path)
    srv.listen(1)

    a, b = socket.socketpair()   # 'b' stands in for a live client connection
    a.sendall(b"hello-from-peer")

    received = {}

    def receiver():
        peer, _ = srv.accept()
        msg, fds, _fl, _ad = socket.recv_fds(peer, 1024, 1)
        peer.close()
        got = socket.socket(fileno=fds[0])
        received["data"] = got.recv(64)
        got.close()

    t = threading.Thread(target=receiver)
    t.start()
    time.sleep(0.1)
    send_connection(b, "peer", control_path=ctrl_path)  # hands off 'b', closes it
    t.join(timeout=3)

    srv.close()
    a.close()
    os.unlink(ctrl_path)
    assert received.get("data") == b"hello-from-peer"
