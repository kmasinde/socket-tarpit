"""The decoy -- receiver of handed-off connections, and the tarpit.

The decoy listens on a Unix domain control socket for descriptor handoffs.
Each received descriptor is a live, already-open TCP socket; the client
never sees a disconnect. Once taken over, the connection is put into a
tarpit: whatever the attacker already sent is drained once, and thereafter
a single byte is released at a fixed interval, indefinitely, reading nothing
further. The attacker is given neither a genuine reply (a leak) nor a reset
(a signal) -- only just enough to keep the connection alive and occupied.
"""
import logging
import os
import socket
import threading
import time

from .handoff import CONTROL_SOCK_PATH

log = logging.getLogger("socket_tarpit.decoy")


def tarpit(conn, label, interval=1.2):
    """Hold ``conn`` open, trickling one byte every ``interval`` seconds
    until the peer disconnects. Blocks until the connection ends."""
    log.warning("took over connection %s on fd=%d -> entering tarpit mode",
                label, conn.fileno())
    conn.settimeout(60)
    try:
        try:
            leftover = conn.recv(4096)
            if leftover:
                log.info("drained %d bytes already sent by %s", len(leftover), label)
        except OSError:
            pass
        while True:
            time.sleep(interval)
            try:
                conn.sendall(b".")
                log.info("trickled 1 byte to %s (connection still held open)", label)
            except OSError:
                break
    finally:
        conn.close()
        log.info("connection %s ended", label)


class Decoy:
    """Listens for handoffs and tarpits each diverted connection.

    Parameters
    ----------
    control_path : str
        Unix domain control socket to bind and receive handoffs on.
    interval : float
        Seconds between trickle bytes in the tarpit.
    """

    def __init__(self, control_path=CONTROL_SOCK_PATH, interval=1.2):
        self.control_path = control_path
        self.interval = interval

    def run(self):
        """Bind the control socket and serve handoffs forever."""
        try:
            os.unlink(self.control_path)
        except FileNotFoundError:
            pass
        ctrl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ctrl.bind(self.control_path)
        ctrl.listen(5)
        log.info("waiting for handoffs on %s", self.control_path)
        try:
            while True:
                peer, _ = ctrl.accept()
                try:
                    msg, fds, _flags, _addr = socket.recv_fds(peer, 1024, 1)
                finally:
                    peer.close()
                if not fds:
                    continue
                label = msg.decode(errors="replace")
                conn = socket.socket(fileno=fds[0])
                threading.Thread(
                    target=tarpit, args=(conn, label, self.interval), daemon=True
                ).start()
        finally:
            ctrl.close()
            try:
                os.unlink(self.control_path)
            except FileNotFoundError:
                pass
