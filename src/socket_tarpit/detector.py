"""Pluggable per-connection suspicion scoring.

Two detectors are provided so they can be compared directly:

  RateDetector         -- fires purely on request count within a sliding
                          time window. Simple, but trivially evaded by an
                          attacker who paces requests below the threshold.

  MultiSignalDetector  -- combines three independent signals into a single
                          suspicion score in [0, 1]:
                            1. request rate
                            2. inter-arrival regularity (automated clients
                               pace requests with very low timing variance)
                            3. payload repetition (scanners resend identical
                               payloads)

Both expose the same interface, so the server and the offline evaluation
harness can use either interchangeably::

    observe(timestamp: float, payload: bytes) -> bool   # True once flagged
    score() -> float                                    # current suspicion
"""
import hashlib
import statistics
from collections import deque


class RateDetector:
    """Baseline: flag if more than ``threshold`` requests arrive within
    ``window`` seconds."""

    def __init__(self, threshold=5, window=2.0):
        self.threshold = threshold
        self.window = window
        self.timestamps = deque()
        self.flagged = False

    def observe(self, ts, payload):
        if self.flagged:
            return True
        self.timestamps.append(ts)
        while self.timestamps and ts - self.timestamps[0] > self.window:
            self.timestamps.popleft()
        if len(self.timestamps) > self.threshold:
            self.flagged = True
        return self.flagged

    def score(self):
        return min(1.0, len(self.timestamps) / (self.threshold + 1))


class MultiSignalDetector:
    """Weighted combination of rate, timing-regularity, and payload-
    repetition signals."""

    RATE_THRESHOLD = 5
    RATE_WINDOW = 2.0
    REGULARITY_LOOKBACK = 5
    SCORE_THRESHOLD = 0.6
    MIN_SAMPLES = 3

    W_RATE = 0.5
    W_TIMING = 0.3
    W_PAYLOAD = 0.2

    def __init__(self):
        self.timestamps = deque()
        self.all_timestamps = []
        self.payload_hashes = []
        self.flagged = False

    @staticmethod
    def _hash(payload):
        return hashlib.sha256(payload).hexdigest()

    def _rate_score(self):
        return min(1.0, len(self.timestamps) / (self.RATE_THRESHOLD + 1))

    def _timing_score(self):
        recent = self.all_timestamps[-self.REGULARITY_LOOKBACK:]
        if len(recent) < 3:
            return 0.0
        intervals = [b - a for a, b in zip(recent, recent[1:])]
        mean = statistics.mean(intervals)
        if mean <= 0:
            return 1.0  # near-simultaneous requests: maximally regular
        stdev = statistics.pstdev(intervals)
        cv = stdev / mean  # coefficient of variation
        # low CV (consistent pacing) -> high suspicion
        if cv <= 0.15:
            return 1.0
        if cv >= 0.6:
            return 0.0
        return 1.0 - (cv - 0.15) / (0.6 - 0.15)

    def _payload_score(self):
        if len(self.payload_hashes) < 2:
            return 0.0
        recent = self.payload_hashes[-10:]
        duplicates = len(recent) - len(set(recent))
        return min(1.0, duplicates / max(1, len(recent) - 1))

    def observe(self, ts, payload):
        if self.flagged:
            return True
        self.timestamps.append(ts)
        while self.timestamps and ts - self.timestamps[0] > self.RATE_WINDOW:
            self.timestamps.popleft()
        self.all_timestamps.append(ts)
        self.payload_hashes.append(self._hash(payload))

        s = (self.W_RATE * self._rate_score()
             + self.W_TIMING * self._timing_score()
             + self.W_PAYLOAD * self._payload_score())

        if len(self.all_timestamps) >= self.MIN_SAMPLES and s >= self.SCORE_THRESHOLD:
            self.flagged = True
        return self.flagged

    def score(self):
        return (self.W_RATE * self._rate_score()
                + self.W_TIMING * self._timing_score()
                + self.W_PAYLOAD * self._payload_score())
