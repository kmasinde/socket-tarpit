"""A server-side gateway that protects an unmodified backend.

This is the deployment form of the socket-takeover tarpit. The gateway sits in
front of a real backend application (any TCP service - an HTTP API, a database
proxy, and so on) in the place a reverse proxy would occupy. For each client it:

  * opens a connection to the backend and proxies bytes both ways, so
    legitimate clients are served transparently;
  * feeds the client's requests to a per-connection detector; and
  * the moment a connection turns abusive, severs the backend side and hands
    that one live socket to the decoy via SCM_RIGHTS - the mid-session takeover
    - so the attacker is tarpitted while the backend never sees it again.

The backend needs no changes; only the gateway imports this package. For the
tarpit mode a :class:`socket_tarpit.decoy.Decoy` must run on the same host,
bound to ``control_path``.
"""
import logging
import socket
import threading
import time

from .detector import MultiSignalDetector
from .handoff import send_connection, CONTROL_SOCK_PATH

log = logging.getLogger("socket_tarpit.gateway")


def _pump(src, dst):
    """Forward bytes one way until the source closes."""
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass


class TarpitGateway:
    """Proxy legitimate traffic to ``backend``; divert abusive clients to the tarpit.

    Parameters
    ----------
    listen : tuple[str, int]
        Address the gateway accepts client connections on.
    backend : tuple[str, int]
        Address of the real backend application to proxy to.
    control_path : str
        Unix control socket of the decoy that receives diverted connections.
    detector_factory : callable
        Returns a fresh detector per connection (``observe``/``score``).
    """

    def __init__(self, listen, backend, control_path=CONTROL_SOCK_PATH,
                 detector_factory=MultiSignalDetector, backlog=128):
        self.listen = listen
        self.backend = backend
        self.control_path = control_path
        self.detector_factory = detector_factory
        self.backlog = backlog

    def _handle(self, client, addr):
        detector = self.detector_factory()
        label = "%s:%s" % addr
        try:
            backend = socket.create_connection(self.backend, timeout=5)
        except OSError:
            client.close()
            return
        threading.Thread(target=_pump, args=(backend, client), daemon=True).start()
        client.settimeout(120)
        diverted = False
        try:
            while True:
                data = client.recv(4096)
                if not data:
                    break
                if detector.observe(time.time(), data):
                    log.warning("flagged %s mid-session -> diverting to tarpit", label)
                    backend.close()
                    send_connection(client, label, self.control_path)
                    diverted = True
                    return
                backend.sendall(data)
        except OSError:
            pass
        finally:
            if not diverted:
                try: client.close()
                except OSError: pass
                try: backend.close()
                except OSError: pass

    def serve_forever(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(self.listen)
        srv.listen(self.backlog)
        log.info("gateway on %s:%d  ->  backend %s:%d", *self.listen, *self.backend)
        try:
            while True:
                client, addr = srv.accept()
                threading.Thread(target=self._handle, args=(client, addr), daemon=True).start()
        finally:
            srv.close()
