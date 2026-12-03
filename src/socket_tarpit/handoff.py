"""The socket handoff itself -- SCM_RIGHTS descriptor passing.

A TCP connection lives in the kernel; a process only holds a file
descriptor to it. Over a Unix domain socket a process may pass one of its
open descriptors as ancillary data of type ``SCM_RIGHTS``; the kernel
duplicates the underlying open file description into the receiving process,
so both come to refer to the *same* kernel socket. The sender then closes
its own copy, leaving the receiver the sole owner. Because the kernel socket
is never closed or recreated, the remote client sees no reset and no
re-handshake.

This module provides the sending half; :mod:`socket_tarpit.decoy` provides
the receiving half.
"""
import socket

CONTROL_SOCK_PATH = "/tmp/handoff_control.sock"


def send_connection(conn, label, control_path=CONTROL_SOCK_PATH):
    """Pass a live connection's descriptor to the decoy, then release it.

    Parameters
    ----------
    conn : socket.socket
        The established client connection to hand off.
    label : str or bytes
        A short identifier carried alongside the descriptor (typically the
        peer's ``host:port``), for the decoy's logging.
    control_path : str
        Filesystem path of the decoy's Unix domain control socket.

    After this call the caller's ``conn`` is closed; the decoy process holds
    the only remaining reference to the kernel socket.
    """
    if isinstance(label, str):
        label = label.encode()
    ctrl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        ctrl.connect(control_path)
        socket.send_fds(ctrl, [label], [conn.fileno()])
    finally:
        ctrl.close()
        conn.close()  # drop our reference; the decoy now owns the socket
