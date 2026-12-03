"""The protected service, with a pluggable detector and mitigation mode.

``TarpitServer`` generalises the proof-of-concept ``real_server`` and the
experiment ``mode_server`` into one component. It serves each connection in
its own thread, feeds every request to a detector, and, when a connection is
flagged, applies one of four mitigation modes:

    "none"        detection runs but nothing changes (keep answering).
    "block"       close the flagged connection immediately.
    "rate_limit"  keep answering, but slowly (delay each reply).
    "tarpit"      hand the connection off to the decoy via SCM_RIGHTS.

For ``"tarpit"`` a :class:`socket_tarpit.decoy.Decoy` must be running on the
same host, bound to ``control_path``.
"""
import logging
import socket
import threading
import time

from .detector import MultiSignalDetector
from .handoff import send_connection, CONTROL_SOCK_PATH

log = logging.getLogger("socket_tarpit.server")

MODES = ("none", "block", "rate_limit", "tarpit")


class TarpitServer:
    def __init__(self, host="0.0.0.0", port=9000, detector_factory=MultiSignalDetector,
                 mode="tarpit", control_path=CONTROL_SOCK_PATH, rate_limit_delay=1.2,
                 backlog=50):
        if mode not in MODES:
            raise ValueError("mode must be one of %r" % (MODES,))
        self.host = host
        self.port = port
        self.detector_factory = detector_factory
        self.mode = mode
        self.control_path = control_path
        self.rate_limit_delay = rate_limit_delay
        self.backlog = backlog

    def _handle(self, conn, addr):
        detector = self.detector_factory()
        flagged = False
        handed_off = False
        conn.settimeout(30)
        try:
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                if not flagged and detector.observe(time.time(), data):
                    flagged = True
                    log.warning("flagged %s in mode=%s", addr, self.mode)
                    if self.mode == "block":
                        conn.close()
                        return
                    if self.mode == "tarpit":
                        send_connection(conn, "%s:%s" % addr, self.control_path)
                        handed_off = True
                        return
                if flagged and self.mode == "rate_limit":
                    time.sleep(self.rate_limit_delay)
                conn.sendall(b"OK: " + data.strip() + b"\n")
        except (socket.timeout, OSError):
            pass
        finally:
            if not handed_off:
                try:
                    conn.close()
                except OSError:
                    pass

    def serve_forever(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(self.backlog)
        log.info("listening on %s:%d  mode=%s", self.host, self.port, self.mode)
        try:
            while True:
                conn, addr = srv.accept()
                threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()
        finally:
            srv.close()
