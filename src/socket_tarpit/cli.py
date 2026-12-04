"""Console entry points: ``socket-tarpit-server`` and ``socket-tarpit-decoy``."""
import argparse
import logging

from . import __version__
from .decoy import Decoy
from .detector import RateDetector, MultiSignalDetector
from .handoff import CONTROL_SOCK_PATH
from .server import TarpitServer, MODES
from .gateway import TarpitGateway


def _logging():
    logging.basicConfig(level=logging.INFO, format="[%(name)s] %(message)s")


def server_main(argv=None):
    ap = argparse.ArgumentParser(
        prog="socket-tarpit-server",
        description="Protected service that flags suspicious connections and "
                    "applies a mitigation mode (for 'tarpit', run socket-tarpit-decoy first).")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--mode", choices=MODES, default="tarpit")
    ap.add_argument("--detector", choices=["rate", "multi"], default="multi",
                    help="rate = naive rate baseline; multi = multi-signal (default)")
    ap.add_argument("--control", default=CONTROL_SOCK_PATH,
                    help="Unix control socket path for the tarpit handoff")
    ap.add_argument("--version", action="version", version="socket-tarpit %s" % __version__)
    a = ap.parse_args(argv)
    _logging()
    factory = RateDetector if a.detector == "rate" else MultiSignalDetector
    TarpitServer(host=a.host, port=a.port, detector_factory=factory,
                 mode=a.mode, control_path=a.control).serve_forever()


def decoy_main(argv=None):
    ap = argparse.ArgumentParser(
        prog="socket-tarpit-decoy",
        description="Decoy that receives handed-off connections and tarpits them.")
    ap.add_argument("--control", default=CONTROL_SOCK_PATH,
                    help="Unix control socket path to receive handoffs on")
    ap.add_argument("--interval", type=float, default=1.2,
                    help="seconds between trickle bytes")
    ap.add_argument("--version", action="version", version="socket-tarpit %s" % __version__)
    a = ap.parse_args(argv)
    _logging()
    Decoy(control_path=a.control, interval=a.interval).run()


def gateway_main(argv=None):
    ap = argparse.ArgumentParser(
        prog="socket-tarpit-gateway",
        description="Gateway that proxies legitimate traffic to a backend and diverts "
                    "abusive clients to the tarpit (run socket-tarpit-decoy first).")
    ap.add_argument("--listen", default="0.0.0.0:8080", help="host:port to accept clients on")
    ap.add_argument("--backend", default="127.0.0.1:9100", help="host:port of the real backend")
    ap.add_argument("--control", default=CONTROL_SOCK_PATH, help="decoy control socket path")
    ap.add_argument("--version", action="version", version="socket-tarpit %s" % __version__)
    a = ap.parse_args(argv)
    _logging()
    lh, lp = a.listen.rsplit(":", 1)
    bh, bp = a.backend.rsplit(":", 1)
    TarpitGateway((lh, int(lp)), (bh, int(bp)), a.control).serve_forever()
