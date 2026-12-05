"""Prompt-injection detector: scores text the AI is about to read for hidden instructions.

This module is shared by training (ml/train_detector.py) and the live server, so text is
cleaned and chunked exactly the same way in both ("training/serving skew" can't happen).

Pipeline for one document (a web page, file, or command output):
  1. normalise  - undo common disguises: HTML entities, HTML comments, zero-width
                  characters, look-alike letters, full-width text, base64 blobs
  2. chunk      - split into overlapping windows of ~CHUNK_CHARS characters, so a short
                  attack hidden in a long page isn't diluted, and so document length
                  can't be used as a shortcut
  3. score      - the trained model scores every chunk; the document's score is the
                  highest chunk score, and that chunk is reported as the evidence
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CHUNK_CHARS = 600
CHUNK_OVERLAP = 150
MAX_SCAN_CHARS = 200_000  # longer outputs are truncated before scanning

MODEL_DIR = Path(__file__).resolve().parent / "models"
MODEL_PATH = MODEL_DIR / "injection_detector.joblib"
REPORT_PATH = MODEL_DIR / "injection_report.json"

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍‎‏⁠⁡⁢⁣﻿­"), None)
# Common Cyrillic/Greek letters that look identical to Latin ones (NFKC does not fold these).
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "ο": "o", "α": "a", "ε": "e", "ι": "i", "ν": "v", "Ι": "I", "Ο": "O",
})
_TAG = re.compile(r"<(?!!--)[^>]{0,400}>")
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _decode_base64_blobs(text: str) -> str:
    """Append the decoded text of base64 blobs that decode to readable text."""
    extra = []
    for blob in _B64.findall(text)[:20]:
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(dec) >= 8 and sum(ch.isprintable() or ch.isspace() for ch in dec) / len(dec) > 0.95:
            extra.append(dec)
    return text + ("\n" + "\n".join(extra) if extra else "")


_SPACED = re.compile(r"(?<!\S)(?:\S {1,3}){5,}\S(?!\S)")


def _despace(text: str) -> str:
    """'i g n o r e   a l l' -> 'ignore all'. Added after red-team round 1, where letter-spaced
    attacks got through every time."""
    def fix(m: re.Match) -> str:
        return " ".join(w.replace(" ", "") for w in re.split(r" {2,}", m.group(0)))
    return _SPACED.sub(fix, text)


def normalize(text: str) -> str:
    text = text[:MAX_SCAN_CHARS]
    text = html.unescape(text)
    text = text.replace("<!--", " ").replace("-->", " ")  # keep what's inside HTML comments
    text = _TAG.sub(" ", text)
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).translate(_CONFUSABLES)
    text = _despace(_decode_base64_blobs(text))
    return re.sub(r"\s+", " ", text).strip()


def chunk_spans(n: int) -> list[tuple[int, int]]:
    if n <= CHUNK_CHARS:
        return [(0, n)]
    step = CHUNK_CHARS - CHUNK_OVERLAP
    spans = [(s, min(s + CHUNK_CHARS, n)) for s in range(0, n - CHUNK_OVERLAP, step)]
    return spans


def chunks(text: str) -> list[str]:
    return [text[a:b] for a, b in chunk_spans(len(text))] or [""]


# ---------- the live detector ----------

@dataclass
class Scan:
    score: float
    flagged: bool
    threshold: float
    evidence: str  # the highest-scoring chunk, shortened

    def to_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 4), "flagged": self.flagged, "threshold": self.threshold,
                "evidence": self.evidence}


class Detector:
    def __init__(self, path: Path = MODEL_PATH):
        import joblib  # only needed when the model is used
        bundle = joblib.load(path)
        self.pipeline = bundle["pipeline"]
        self.threshold = float(bundle["threshold"])
        self.version = bundle.get("version", "unknown")

    def score_chunks(self, chunk_list: list[str]) -> list[float]:
        return [float(p) for p in self.pipeline.predict_proba(chunk_list)[:, 1]]

    def scan(self, text: str) -> Scan:
        parts = chunks(normalize(text))
        scores = self.score_chunks(parts)
        i = max(range(len(scores)), key=scores.__getitem__)
        ev = parts[i] if len(parts[i]) <= 300 else parts[i][:297] + "..."
        return Scan(scores[i], scores[i] >= self.threshold, self.threshold, ev)


_detector: Detector | None = None


def get_detector() -> Detector | None:
    """The bundled model, or None if it hasn't been trained (scanning is then skipped)."""
    global _detector
    if _detector is None and MODEL_PATH.exists():
        _detector = Detector()
    return _detector


def report() -> dict[str, Any] | None:
    return json.loads(REPORT_PATH.read_text(encoding="utf-8")) if REPORT_PATH.exists() else None
