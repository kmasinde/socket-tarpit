"""Tests mirroring the thesis E2 finding: a multi-signal detector flags an
evasive bot that a naive rate detector misses, with no false positives."""
from socket_tarpit import RateDetector, MultiSignalDetector


def _evasive_bot(detector, n=12, interval=0.45, payload=b"GET /admin"):
    """Paced, repetitive requests below the rate threshold."""
    t = 0.0
    flagged = False
    for _ in range(n):
        flagged = detector.observe(t, payload)
        t += interval
    return flagged


def _human(detector, intervals=(0.4, 1.3, 0.7, 2.1, 0.9, 1.6)):
    t = 0.0
    flagged = False
    for i, iv in enumerate(intervals):
        flagged = detector.observe(t, ("click %d" % i).encode())
        t += iv
    return flagged


def test_rate_detector_misses_evasive_bot():
    assert _evasive_bot(RateDetector()) is False


def test_multisignal_catches_evasive_bot():
    assert _evasive_bot(MultiSignalDetector()) is True


def test_no_false_positive_on_human():
    assert _human(MultiSignalDetector()) is False


def test_both_catch_fast_bot():
    for det in (RateDetector(), MultiSignalDetector()):
        t = 0.0
        flagged = False
        for _ in range(10):
            flagged = det.observe(t, b"x")
            t += 0.05
        assert flagged is True
