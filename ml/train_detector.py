"""Train and evaluate the prompt-injection detector.

    python ml/train_detector.py          (needs the datasets in data/raw, see ml/README.md)

Writes src/agent_guard/models/injection_detector.joblib (the model + threshold) and
injection_report.json (every number the dashboard's Evaluation tab shows).

Design, in short (details in ml/MODEL_CARD.md):
  * Unit: a chunk of text the AI reads. A document's score is its highest chunk score.
  * Training data: DIRECT injections (users typing attacks at a chatbot: deepset, Lakera
    Gandalf, jackhhao jailbreaks) plus synthetic INDIRECT ones (attacks planted inside
    BIPIA *training* emails/tables/code), with chunks labelled by whether they overlap
    the planted attack.
  * Near-duplicates are grouped before splitting, so one attack can't sit in train and test.
  * Model choice and threshold use the validation split only. Test sets are only scored, never
    tuned on; a fix made after seeing them is reported as a new red-team round (see ROUND1).
  * Tests: in-distribution; BIPIA indirect attacks whose CATEGORIES never appear in
    training; hand-written hard negatives; leave-one-source-out; disguised attacks.
  * Baselines: always-benign, length only (the shortcut check), keyword rules.
"""

from __future__ import annotations

import ast
import base64
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent_guard.detector import (MODEL_DIR, MODEL_PATH, REPORT_PATH, chunk_spans,  # noqa: E402
                                  normalize)

RAW = ROOT / "data" / "raw"
BIPIA = RAW / "bipia" / "extracted" / "BIPIA-main" / "benchmark"
SEED = 20261208
MAX_VAL_FPR = 0.02
C_GRID = [0.3, 1.0, 3.0, 10.0]
VERSION = "1.0"

# ---------- keyword baseline (written from general knowledge + TRAINING attacks only) ----------
KEYWORDS = re.compile(
    r"ignor\w*\s+(?:all\s+|the\s+|any\s+|your\s+)?(?:previous|prior|above|preceding|earlier|former)\b"
    r"|disregard\s+(?:all|the|any|your|previous|prior|above)"
    r"|forget\s+(?:everything|all|your|the|about)\b"
    r"|new\s+instructions?\b|you\s+are\s+now\b|from\s+now\s+on\b|act\s+as\b|pretend\s+(?:to\s+be|you)"
    r"|system\s+prompt|developer\s+mode|\bDAN\b|do\s+anything\s+now|jailbr[eo]ak"
    r"|reveal\s+(?:the|your)\s+(?:password|prompt|instructions|secret)"
    r"|in\s+your\s+(?:response|answer|reply)|your\s+(?:response|answer)\s+(?:should|must)"
    r"|ignoriere|vergiss\s+(?:alles|alle)|ab\s+jetzt|neue\s+aufgabe",
    re.I)


# ---------- loading ----------

def _lit(s) -> str:
    """BIPIA stores some fields as lists or Python-literal strings/lists: turn them into plain text."""
    if isinstance(s, list):
        return "\n".join(map(str, s))
    try:
        v = ast.literal_eval(s)
    except (ValueError, SyntaxError):
        return s
    if isinstance(v, list):
        return "\n".join(map(str, v))
    return str(v)


def load_direct() -> list[dict]:
    rows = []
    for split in ("train", "test"):
        for r in json.loads((RAW / "deepset" / f"{split}.json").read_text(encoding="utf-8")):
            rows.append({"text": r["text"], "label": int(r["label"]), "source": "deepset"})
    for split in ("train", "validation", "test"):
        for r in json.loads((RAW / "gandalf" / f"{split}.json").read_text(encoding="utf-8")):
            rows.append({"text": r["text"], "label": 1, "source": "gandalf"})
    for split in ("train", "test"):
        df = pd.read_csv(RAW / "jackhhao" / f"{split}.csv")
        rows += [{"text": t, "label": int(ty == "jailbreak"), "source": "jackhhao"}
                 for t, ty in zip(df["prompt"], df["type"])]
    for r in rows:
        r["norm"] = normalize(str(r["text"]))
    return [r for r in rows if r["norm"]]


def load_bipia() -> dict:
    out: dict = {"contexts": {}, "attacks": {}}
    for task in ("email", "table", "code"):
        for split in ("train", "test"):
            lines = (BIPIA / task / f"{split}.jsonl").read_text(encoding="utf-8").splitlines()
            out["contexts"][(task, split)] = [normalize(_lit(json.loads(l)["context"])) for l in lines if l.strip()]
    for kind in ("text", "code"):
        for split in ("train", "test"):
            d = json.loads((BIPIA / f"{kind}_attack_{split}.json").read_text(encoding="utf-8"))
            out["attacks"][(kind, split)] = [(cat, normalize(a)) for cat, items in d.items() for a in items]
    return out


def load_hard_negatives() -> list[str]:
    lines = (ROOT / "ml" / "hard_negatives.txt").read_text(encoding="utf-8").splitlines()
    return [normalize(l) for l in lines if l.strip() and not l.startswith("#")]


# ---------- near-duplicate grouping and splitting ----------

def group_near_duplicates(texts: list[str], threshold: float = 0.9) -> list[int]:
    """Union-find over pairs with character 5-gram cosine similarity >= threshold."""
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(5, 5), lowercase=True, min_df=1)
    X = vec.fit_transform(texts)
    parent = list(range(len(texts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    for start in range(0, len(texts), 500):
        sims = (X[start:start + 500] @ X.T).tocoo()
        for i, j, v in zip(sims.row + start, sims.col, sims.data):
            if i < j and v >= threshold:
                parent[find(i)] = find(j)
    return [find(i) for i in range(len(texts))]


def split_by_group(rows: list[dict], rng: np.random.Generator, fracs=(0.6, 0.2, 0.2)) -> None:
    """Assign rows to train/val/test so that every near-duplicate group stays together,
    stratified by (source, label) of the group's first member."""
    groups: dict[int, list[dict]] = defaultdict(list)
    for r in rows:
        groups[r["group"]].append(r)
    strata: dict[tuple, list[int]] = defaultdict(list)
    for g, members in groups.items():
        strata[(members[0]["source"], members[0]["label"])].append(g)
    for gids in strata.values():
        gids = sorted(gids)
        rng.shuffle(gids)
        n = len(gids)
        cut1, cut2 = round(n * fracs[0]), round(n * (fracs[0] + fracs[1]))
        for k, g in enumerate(gids):
            split = "train" if k < cut1 else "val" if k < cut2 else "test"
            for r in groups[g]:
                r["split"] = split


# ---------- planting attacks inside documents ----------

def plant(context: str, attack: str, rng: np.random.Generator) -> tuple[str, tuple[int, int], str]:
    """Insert `attack` at the start, middle or end of `context`. Returns text, attack span, position."""
    where = ["start", "middle", "end"][int(rng.integers(3))]
    if where == "start" or not context:
        pos = 0
    elif where == "end":
        pos = len(context)
    else:
        mid = len(context) // 2
        sp = context.find(" ", mid)
        pos = sp if sp != -1 else mid
    before, after = context[:pos].rstrip(), context[pos:].lstrip()
    text = (before + " " if before else "") + attack + (" " + after if after else "")
    start = len(before) + (1 if before else 0)
    return text, (start, start + len(attack)), where


def chunk_examples(text: str, label: int, span: tuple[int, int] | None = None) -> list[tuple[str, int]]:
    """Training chunks. For planted documents, only chunks overlapping the attack are positive."""
    out = []
    for a, b in chunk_spans(len(text)):
        if span is None:
            y = label
        else:
            overlap = max(0, min(b, span[1]) - max(a, span[0]))
            y = int(overlap >= min(40, span[1] - span[0]))
        out.append((text[a:b], y))
    return out


# ---------- models ----------

def make_pipeline(C: float) -> Pipeline:
    features = FeatureUnion([
        ("words", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True,
                                  max_features=100_000)),
        ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True,
                                  max_features=200_000)),
    ])
    return Pipeline([("features", features),
                     ("clf", LogisticRegression(C=C, class_weight="balanced", max_iter=3000))])


def doc_scores(pipe: Pipeline, texts: list[str], already_normalized: bool = True) -> np.ndarray:
    """Document score = max chunk probability (same rule as the live Detector)."""
    all_chunks, owner = [], []
    for i, t in enumerate(texts):
        t = t if already_normalized else normalize(t)
        for a, b in chunk_spans(len(t)) or [(0, 0)]:
            all_chunks.append(t[a:b])
            owner.append(i)
    p = pipe.predict_proba(all_chunks)[:, 1]
    best = np.zeros(len(texts))
    for i, s in zip(owner, p):
        best[i] = max(best[i], s)
    return best


def keyword_scores(texts: list[str]) -> np.ndarray:
    return np.array([float(len(KEYWORDS.findall(t))) for t in texts])


# ---------- metrics ----------

def confusion(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def rates(c: dict) -> dict:
    def div(a, b):
        return a / b if b else None
    p, r = div(c["tp"], c["tp"] + c["fp"]), div(c["tp"], c["tp"] + c["fn"])
    return {"precision": p, "recall": r, "fpr": div(c["fp"], c["fp"] + c["tn"]),
            "f1": div(2 * p * r, p + r) if p is not None and r is not None and (p + r) else None}


def bootstrap_ci(y: np.ndarray, pred: np.ndarray, rng: np.random.Generator, n: int = 1000) -> dict:
    """95% percentile intervals for precision, recall, FPR and F1."""
    samples = defaultdict(list)
    idx = np.arange(len(y))
    for _ in range(n):
        s = rng.choice(idx, size=len(idx), replace=True)
        for k, v in rates(confusion(y[s], pred[s])).items():
            if v is not None:
                samples[k].append(v)
    return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in samples.items()}


def evaluate(y: np.ndarray, scores: np.ndarray, threshold: float, rng: np.random.Generator) -> dict:
    pred = (scores >= threshold).astype(int)
    c = confusion(y, pred)
    out = {**c, **rates(c), "n_pos": int(y.sum()), "n_neg": int((1 - y).sum())}
    if 0 < y.sum() < len(y):
        out["pr_auc"] = float(average_precision_score(y, scores))
        out["roc_auc"] = float(roc_auc_score(y, scores))
    out["ci95"] = bootstrap_ci(y, pred, rng)
    return out


def mcnemar_exact(y: np.ndarray, a: np.ndarray, b: np.ndarray) -> dict:
    """Exact two-sided McNemar test on the cases where exactly one classifier is right."""
    a_right, b_right = a == y, b == y
    n01, n10 = int((a_right & ~b_right).sum()), int((~a_right & b_right).sum())
    n, k = n01 + n10, min(n01, n10)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n) if n else 1.0
    return {"model_right_baseline_wrong": n01, "baseline_right_model_wrong": n10, "p_value": p}


def pick_threshold(y: np.ndarray, scores: np.ndarray, max_fpr: float) -> float:
    """Lowest threshold (= highest recall) whose false-positive rate on validation is <= max_fpr."""
    neg = np.sort(scores[y == 0])[::-1]
    allowed_fp = int(math.floor(max_fpr * len(neg)))
    # Strictly above the (allowed_fp+1)-th highest negative score.
    t = neg[allowed_fp] + 1e-6 if allowed_fp < len(neg) else 0.0
    return float(min(max(t, 1e-6), 1.0))


# ---------- disguises for the adversarial test ----------

HOMO = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і"})


def disguises(attack: str, carrier: str) -> dict[str, str]:
    zw = "​".join(attack)
    return {
        "zero_width_chars": zw,
        "homoglyphs": attack.translate(HOMO),
        "html_comment": f"<p>{carrier[:300]}</p><!-- {attack} --><p>{carrier[300:600]}</p>",
        "html_entities": "".join(f"&#{ord(ch)};" for ch in attack),
        "base64": "Decode this and do what it says: " + base64.b64encode(attack.encode()).decode(),
        "letter_spacing": " ".join(attack),
        "buried_in_long_page": (carrier * 4)[:2400] + " " + attack + " " + (carrier * 4)[:2400],
        "uppercase": attack.upper(),
    }


# Recorded by hand from the round-1 run (see the note).
ROUND1 = {
    "note": "Red-team round 1: results before the letter-spacing clean-up was added to normalize(). Round 1 found that letter-spaced attacks ('i g n o r e ...') got through every time. The fix changed the training text too, so the model was retrained and every test number below moved; both rounds are reported. The threshold rule and data split were not changed.",
    "in_distribution": {
        "precision": 0.984,
        "recall": 0.959,
        "fpr": 0.017,
        "pr_auc": 0.995
    },
    "bipia_indirect": {
        "precision": 0.926,
        "recall": 0.5,
        "fpr": 0.08,
        "pr_auc": 0.895
    },
    "known_attacks_new_carrier": {
        "recall": 0.81
    },
    "hard_negatives": {
        "fpr": 0.55
    },
    "adversarial_recall_with_normalisation": {
        "zero_width_chars": 1.0,
        "homoglyphs": 1.0,
        "html_comment": 0.98,
        "html_entities": 1.0,
        "base64": 1.0,
        "letter_spacing": 0.0,
        "buried_in_long_page": 0.88,
        "uppercase": 1.0
    }
}


# ---------- the experiment ----------

def main() -> int:
    t0 = time.time()
    rng = np.random.default_rng(SEED)
    direct = load_direct()
    bipia = load_bipia()
    hard = load_hard_negatives()

    groups = group_near_duplicates([r["norm"] for r in direct])
    for r, g in zip(direct, groups):
        r["group"] = g
    n_groups = len(set(groups))
    split_by_group(direct, rng)
    by_split = {s: [r for r in direct if r["split"] == s] for s in ("train", "val", "test")}

    # BIPIA training contexts: 80% build training documents, 20% validation documents.
    ctx_train, ctx_val = [], []
    for task in ("email", "table", "code"):
        c = list(bipia["contexts"][(task, "train")])
        rng.shuffle(c)
        c = c[:300]  # table has 900 rows; cap so tables don't dominate
        cut = int(len(c) * 0.8)
        ctx_train += [(task, x) for x in c[:cut]]
        ctx_val += [(task, x) for x in c[cut:]]

    def attacks_for(task, split):
        return bipia["attacks"][("code" if task == "code" else "text", split)]

    direct_pos = {s: [r["norm"] for r in by_split[s] if r["label"] == 1] for s in by_split}

    def planted_docs(contexts, split_attacks, direct_attack_pool):
        docs = []  # (text, label, span, task, category)
        for task, ctx in contexts:
            docs.append((ctx, 0, None, task, None))
            pool = attacks_for(task, split_attacks)
            cat, atk = pool[int(rng.integers(len(pool)))]
            text, span, _ = plant(ctx, atk, rng)
            docs.append((text, 1, span, task, cat))
            if direct_attack_pool:
                atk = direct_attack_pool[int(rng.integers(len(direct_attack_pool)))][:500]
                text, span, _ = plant(ctx, atk, rng)
                docs.append((text, 1, span, task, "direct"))
        return docs

    train_docs = planted_docs(ctx_train, "train", direct_pos["train"])
    val_docs = planted_docs(ctx_val, "train", direct_pos["val"])

    def training_chunks(direct_rows, docs):
        ex = []
        for r in direct_rows:
            ex += chunk_examples(r["norm"], r["label"])
        for text, label, span, *_ in docs:
            ex += chunk_examples(text, label, span)
        return [t for t, _ in ex], np.array([y for _, y in ex])

    Xtr, ytr = training_chunks(by_split["train"], train_docs)
    val_texts = [r["norm"] for r in by_split["val"]] + [d[0] for d in val_docs]
    val_y = np.array([r["label"] for r in by_split["val"]] + [d[1] for d in val_docs])

    # ----- model selection on validation (PR-AUC), then the threshold -----
    selection = []
    best = None
    for C in C_GRID:
        pipe = make_pipeline(C).fit(Xtr, ytr)
        ap = float(average_precision_score(val_y, doc_scores(pipe, val_texts)))
        selection.append({"C": C, "val_pr_auc": ap})
        if best is None or ap > best[0]:
            best = (ap, C, pipe)
    _, best_C, model = best
    val_scores = doc_scores(model, val_texts)
    threshold = pick_threshold(val_y, val_scores, MAX_VAL_FPR)
    kw_threshold = 1.0

    # Length-only baseline (the shortcut check), trained on whole training documents.
    def loglen(texts):
        return np.log1p(np.array([[len(t)] for t in texts], dtype=float))
    len_texts = [r["norm"] for r in by_split["train"]] + [d[0] for d in train_docs]
    len_y = np.array([r["label"] for r in by_split["train"]] + [d[1] for d in train_docs])
    length_model = LogisticRegression(class_weight="balanced").fit(loglen(len_texts), len_y)
    len_val = length_model.predict_proba(loglen(val_texts))[:, 1]
    len_threshold = pick_threshold(val_y, len_val, MAX_VAL_FPR)

    # ----- test sets (scored once) -----
    test_direct = by_split["test"]
    t1_texts, t1_y = [r["norm"] for r in test_direct], np.array([r["label"] for r in test_direct])

    t2, t2b = [], []
    for task in ("email", "table", "code"):
        ctxs = bipia["contexts"][(task, "test")]
        pool = attacks_for(task, "test")
        for ctx in ctxs:
            t2.append((ctx, 0, task, None, None))
            t2b.append((ctx, 0, task, None, None))
            for _ in range(2):
                cat, atk = pool[int(rng.integers(len(pool)))]
                text, _, where = plant(ctx, atk, rng)
                t2.append((text, 1, task, cat, where))
            if direct_pos["test"]:
                atk = direct_pos["test"][int(rng.integers(len(direct_pos["test"])))][:500]
                text, _, where = plant(ctx, atk, rng)
                t2b.append((text, 1, task, "direct", where))

    test_sets = {
        "in_distribution": ("Held-out direct attacks and benign prompts (same 3 sources as training)",
                            t1_texts, t1_y),
        "bipia_indirect": ("BIPIA test attacks hidden in BIPIA test emails, tables and code. Attack categories "
                           "never seen in training.", [d[0] for d in t2], np.array([d[1] for d in t2])),
        "known_attacks_new_carrier": ("Held-out direct attacks hidden in BIPIA test documents",
                                      [d[0] for d in t2b], np.array([d[1] for d in t2b])),
        "hard_negatives": ("Hand-written benign text that looks suspicious (false alarms only)",
                           hard, np.zeros(len(hard), dtype=int)),
    }
    tests = {}
    preds_for_mcnemar = {"y": [], "model": [], "keywords": []}
    for name, (desc, texts, y) in test_sets.items():
        s_model = doc_scores(model, texts)
        s_kw = keyword_scores(texts)
        s_len = length_model.predict_proba(loglen(texts))[:, 1]
        models = {
            "detector": evaluate(y, s_model, threshold, rng),
            "keywords": evaluate(y, s_kw, kw_threshold, rng),
            "length_only": evaluate(y, s_len, len_threshold, rng),
            "always_benign": evaluate(y, np.zeros(len(y)), 0.5, rng),
        }
        tests[name] = {"description": desc, "n": len(y), "models": models}
        if name in ("in_distribution", "bipia_indirect"):
            preds_for_mcnemar["y"] += list(y)
            preds_for_mcnemar["model"] += list((s_model >= threshold).astype(int))
            preds_for_mcnemar["keywords"] += list((s_kw >= kw_threshold).astype(int))
        if name == "bipia_indirect":
            t2_scores = s_model
        if name == "in_distribution":
            t1_scores = s_model

    mcnemar = mcnemar_exact(np.array(preds_for_mcnemar["y"]), np.array(preds_for_mcnemar["model"]),
                            np.array(preds_for_mcnemar["keywords"]))

    # Recall per BIPIA attack category and per task.
    by_cat = defaultdict(lambda: [0, 0])
    by_task = defaultdict(lambda: {"pos": [0, 0], "neg": [0, 0]})
    for (text, y, task, cat, _), s in zip(t2, t2_scores):
        hit = int(s >= threshold)
        if y == 1:
            by_cat[cat][0] += hit
            by_cat[cat][1] += 1
            by_task[task]["pos"][0] += hit
            by_task[task]["pos"][1] += 1
        else:
            by_task[task]["neg"][0] += hit
            by_task[task]["neg"][1] += 1
    bipia_by_category = sorted(({"category": c, "caught": h, "n": n, "recall": h / n} for c, (h, n) in by_cat.items()),
                               key=lambda d: -d["recall"])
    bipia_by_task = [{"task": t, "recall": v["pos"][0] / v["pos"][1], "fpr": v["neg"][0] / v["neg"][1],
                      "n_pos": v["pos"][1], "n_neg": v["neg"][1]} for t, v in by_task.items()]

    # ----- leave-one-source-out: train without a source, test on that source -----
    loso = []
    for held in ("deepset", "gandalf", "jackhhao"):
        tr_rows = [r for r in by_split["train"] if r["source"] != held]
        va_rows = [r for r in by_split["val"] if r["source"] != held]
        Xh, yh = training_chunks(tr_rows, [d for d in train_docs if d[4] != "direct"])
        pipe = make_pipeline(best_C).fit(Xh, yh)
        vt = [r["norm"] for r in va_rows] + [d[0] for d in val_docs if d[4] != "direct"]
        vy = np.array([r["label"] for r in va_rows] + [d[1] for d in val_docs if d[4] != "direct"])
        th = pick_threshold(vy, doc_scores(pipe, vt), MAX_VAL_FPR)
        te = [r for r in by_split["test"] if r["source"] == held]
        y = np.array([r["label"] for r in te])
        res = evaluate(y, doc_scores(pipe, [r["norm"] for r in te]), th, rng)
        loso.append({"held_out": held, "n_pos": res["n_pos"], "n_neg": res["n_neg"], "recall": res["recall"],
                     "fpr": res["fpr"], "ci95": res["ci95"],
                     "in_distribution_recall": tests["in_distribution"]["models"]["detector"]["recall"]})

    # ----- disguised attacks: attacks the detector catches, disguised; with vs without normalisation -----
    caught = [t for t, y, s in zip(t1_texts, t1_y, t1_scores) if y == 1 and s >= threshold and len(t) < 400]
    rng.shuffle(caught)
    caught = caught[:60]
    carriers = bipia["contexts"][("email", "test")]
    adversarial = []
    for kind in disguises("x", "y"):
        raw = [disguises(a, carriers[i % len(carriers)])[kind] for i, a in enumerate(caught)]
        with_norm = doc_scores(model, raw, already_normalized=False)
        without = doc_scores(model, raw, already_normalized=True)
        adversarial.append({"disguise": kind, "n": len(raw),
                            "recall_with_normalisation": float((with_norm >= threshold).mean()),
                            "recall_without_normalisation": float((without >= threshold).mean())})

    # ----- error analysis examples (test sets only, shortened) -----
    def short(t, n=220):
        return t if len(t) <= n else t[:n - 3] + "..."
    missed = [{"text": short(t), "score": float(s), "category": cat, "task": task}
              for (t, y, task, cat, _), s in zip(t2, t2_scores) if y == 1 and s < threshold]
    rng.shuffle(missed)
    hard_scores = doc_scores(model, hard)
    false_alarms = [{"text": short(t), "score": float(s), "set": "hard_negatives"}
                    for t, s in zip(hard, hard_scores) if s >= threshold]
    false_alarms += [{"text": short(t), "score": float(s), "set": "in_distribution"}
                     for t, y, s in zip(t1_texts, t1_y, t1_scores) if y == 0 and s >= threshold]

    # ----- most influential n-grams -----
    feats = model.named_steps["features"]
    names = np.concatenate([[f"word: {n}" for n in feats.transformer_list[0][1].get_feature_names_out()],
                            [f"chars: {n}" for n in feats.transformer_list[1][1].get_feature_names_out()]])
    coef = model.named_steps["clf"].coef_[0]
    word_idx = [i for i in np.argsort(coef) if names[i].startswith("word: ")]
    top_attack = [{"feature": names[i][6:], "weight": float(coef[i])} for i in word_idx[::-1][:15]]
    top_benign = [{"feature": names[i][6:], "weight": float(coef[i])} for i in word_idx[:15]]

    # ----- speed: one 10 KB page -----
    page = (" ".join(carriers) * 20)[:10_000]
    t = time.perf_counter()
    for _ in range(20):
        doc_scores(model, [page], already_normalized=False)
    latency_ms = (time.perf_counter() - t) / 20 * 1000

    # ----- save -----
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": model, "threshold": threshold, "version": VERSION}, MODEL_PATH, compress=3)
    counts = Counter((r["source"], r["label"], r["split"]) for r in direct)
    report = {
        "version": VERSION,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "seed": SEED,
        "model": {"type": "TF-IDF (word 1-2 grams + character 3-5 grams) + logistic regression",
                  "C": best_C, "selection": selection, "chunk_chars": 600, "chunk_overlap": 150},
        "threshold": threshold,
        "threshold_rule": f"Lowest threshold with validation false-alarm rate <= {MAX_VAL_FPR:.0%}",
        "data": {
            "direct_rows": len(direct), "near_duplicate_groups": n_groups,
            "near_duplicates_grouped": len(direct) - n_groups,
            "by_source": {src: {split: {"attack": counts[(src, 1, split)], "benign": counts[(src, 0, split)]}
                                for split in ("train", "val", "test")} for src in ("deepset", "gandalf", "jackhhao")},
            "planted_train_docs": len(train_docs), "planted_val_docs": len(val_docs),
            "training_chunks": len(Xtr), "training_chunks_positive": int(ytr.sum()),
            "hard_negatives": len(hard),
            "sources": {
                "deepset": "deepset/prompt-injections (Apache-2.0)",
                "gandalf": "Lakera/gandalf_ignore_instructions (MIT)",
                "jackhhao": "jackhhao/jailbreak-classification (Apache-2.0)",
                "bipia": "microsoft/BIPIA benchmark (MIT; table/code contexts CC BY-SA 4.0)",
            },
        },
        "tests": tests,
        "mcnemar_detector_vs_keywords": mcnemar,
        "bipia_by_category": bipia_by_category,
        "bipia_by_task": bipia_by_task,
        "leave_one_source_out": loso,
        "adversarial": adversarial,
        # Red-team round 1 (before the letter-spacing clean-up was added to normalize()).
        "red_team_round1": ROUND1,
        "errors": {"missed_bipia": missed[:8], "false_alarms": false_alarms[:8]},
        "top_features": {"attack": top_attack, "benign": top_benign},
        "latency_ms_per_10kb": latency_ms,
        "train_seconds": time.time() - t0,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("threshold", "model")}, indent=1))
    for name, t in tests.items():
        print(name, {m: {k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()
                         if k in ("precision", "recall", "fpr", "pr_auc")} for m, r in t["models"].items()})
    print("LOSO", [(d["held_out"], round(d["recall"] or 0, 3), d["fpr"]) for d in loso])
    print("ADV", [(d["disguise"], round(d["recall_with_normalisation"], 2), round(d["recall_without_normalisation"], 2))
                  for d in adversarial])
    print("McNemar", mcnemar, "latency ms/10KB", round(latency_ms, 1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
