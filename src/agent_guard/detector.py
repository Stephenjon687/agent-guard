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


# The clean-up steps, in order. Training, serving and the demo's step-by-step view all use this list.
NORMALIZE_STEPS: list[tuple[str, str, Any]] = [
    ("html_entities", "Decode HTML entities (&#105; -> i)", html.unescape),
    ("html_comments", "Keep the text inside HTML comments, where attacks like to hide",
     lambda t: t.replace("<!--", " ").replace("-->", " ")),
    ("html_tags", "Strip HTML tags", lambda t: _TAG.sub(" ", t)),
    ("unicode", "Unicode NFKC (full-width letters, ligatures)", lambda t: unicodedata.normalize("NFKC", t)),
    ("zero_width", "Remove invisible zero-width characters", lambda t: t.translate(_ZERO_WIDTH)),
    ("lookalikes", "Map Cyrillic/Greek look-alike letters to Latin", lambda t: t.translate(_CONFUSABLES)),
    ("base64", "Decode base64 blobs that hide readable text", _decode_base64_blobs),
    ("letter_spacing", "Join letter-spaced words (i g n o r e -> ignore)", _despace),
    ("whitespace", "Collapse whitespace", lambda t: re.sub(r"\s+", " ", t).strip()),
]


def normalize(text: str) -> str:
    text = text[:MAX_SCAN_CHARS]
    for _, _, fn in NORMALIZE_STEPS:
        text = fn(text)
    return text


def normalize_trace(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Like normalize(), but also reports what each step changed (for the demo)."""
    text = text[:MAX_SCAN_CHARS]
    steps = []
    for name, label, fn in NORMALIZE_STEPS:
        after = fn(text)
        steps.append({"step": name, "label": label, "changed": after != text,
                      "chars_before": len(text), "chars_after": len(after)})
        text = after
    return text, steps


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

    def feature_names(self) -> list[str]:
        if not hasattr(self, "_names"):
            feats = self.pipeline.named_steps["features"]
            self._names = [n for (kind, vec) in feats.transformer_list for n in
                           ((f"{kind[:-1]}:{x}") for x in vec.get_feature_names_out())]
        return self._names

    def explain(self, text: str, top: int = 12) -> dict[str, Any]:
        """Everything the demo shows: clean-up steps, every chunk's score, and which features pushed
        the top chunk towards "injection" (a linear model, so contribution = tf-idf value x weight)."""
        import time
        clock = time.perf_counter
        t = [clock()]
        clean, steps = normalize_trace(text)
        t.append(clock())
        spans = chunk_spans(len(clean)) if clean else [(0, 0)]
        parts = [clean[a:b] for a, b in spans]
        t.append(clock())
        scores = self.score_chunks(parts)
        t.append(clock())
        i = max(range(len(scores)), key=scores.__getitem__)
        X = self.pipeline.named_steps["features"].transform([parts[i]]).tocsr()
        coef = self.pipeline.named_steps["clf"].coef_[0]
        names = self.feature_names()
        contrib = sorted(((float(v * coef[j]), names[j]) for j, v in zip(X.indices, X.data)),
                         key=lambda c: abs(c[0]), reverse=True)

        def feats(sign: int) -> list[dict[str, Any]]:
            out = [{"feature": n, "contribution": round(c, 4)} for c, n in contrib if c * sign > 0]
            return out[:top]
        score = scores[i]
        t.append(clock())
        ms = [round((b - a) * 1000, 2) for a, b in zip(t, t[1:])]
        feats_union = self.pipeline.named_steps["features"]
        return {
            "timings_ms": dict(zip(("normalize", "chunk", "score", "explain"), ms)),
            "model": {"version": self.version, "n_features": len(names), "active_features": int(X.nnz),
                      "vocab": {kind: len(vec.vocabulary_) for kind, vec in feats_union.transformer_list}},
            "score": round(score, 4), "threshold": self.threshold, "flagged": score >= self.threshold,
            "steps": steps, "normalized": clean[:20_000], "normalized_chars": len(clean),
            "chunks": [{"start": a, "end": b, "score": round(s, 4)} for (a, b), s in zip(spans, scores)],
            "top_chunk": i, "attack_features": feats(1), "benign_features": feats(-1),
            "intercept": float(self.pipeline.named_steps["clf"].intercept_[0]),
        }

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
