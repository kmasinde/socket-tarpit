"""socket-tarpit -- a live socket-takeover tarpit.

Repurposes the zero-downtime deployment primitive (passing a live socket
between processes with SCM_RIGHTS) as a defensive deception: a flagged
connection is diverted, mid-session and without the client noticing, onto a
decoy that holds it in a tarpit.

Public API
----------
Detection:
    RateDetector          -- naive request-rate baseline.
    MultiSignalDetector   -- rate + timing-regularity + payload-repetition.

Handoff:
    send_connection(conn, label, control_path="/tmp/handoff_control.sock")
        Pass a live connection's descriptor to the decoy and release it.

Decoy:
    Decoy(control_path=..., interval=1.2)
        Receives handoffs and tarpits each diverted connection.
    tarpit(conn, label, interval=1.2)
        The tarpit loop for a single connection.

Server:
    TarpitServer(host, port, detector_factory, mode, control_path)
        The protected service with a pluggable detector and one of four
        mitigation modes: "none", "block", "rate_limit", "tarpit".
"""
from .detector import RateDetector, MultiSignalDetector
from .handoff import send_connection, CONTROL_SOCK_PATH
from .decoy import Decoy, tarpit
from .server import TarpitServer
from .gateway import TarpitGateway

__version__ = "0.1.0"

__all__ = [
    "RateDetector",
    "MultiSignalDetector",
    "send_connection",
    "CONTROL_SOCK_PATH",
    "Decoy",
    "tarpit",
    "TarpitServer",
    "TarpitGateway",
    "__version__",
]
