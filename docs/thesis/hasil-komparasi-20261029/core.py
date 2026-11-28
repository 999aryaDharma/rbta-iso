"""Shared machinery for the method-comparison study (5 required combos + 2 reference combos)."""
import sys, time, pickle
from datetime import timedelta
import numpy as np, pandas as pd
sys.path.insert(0, "/home/claude/work/repo"); sys.path.insert(0, "/home/claude/work/exp")
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from sklearn.metrics import silhouette_score
from src.runners.batch_runner import BatchResearchRunner
from src.evaluation.contextual_fixed_baseline import run_contextual_fixed_window_baseline
from src.evaluation.fixed_window_baseline import run_fixed_window_baseline
from src.features.extractor import SevenFeatureExtractor, FEATURE_COLUMNS
from src.config.domain import CRITICAL_MITRE_TACTICS
from src.model.threshold import compute_tukey_threshold
from src.model.decision import evaluate_decision

DT = timedelta(minutes=10)
AGG_LABEL = {"rbta": "RBTA (sesi + ETW)", "session": "Sesi statis (RBTA tanpa ETW)",
             "ctx": "Agregasi (kontekstual-tetap)", "time": "Fix time window (waktu saja)"}
COMBOS = {  # id: (aggregation, feature set, required?)
    "K1": ("rbta", "enr", True), "K2": ("ctx", "enr", True), "K3": ("ctx", "raw", True),
    "K4": ("time", "enr", True), "K5": ("time", "raw", True),
    "R1": ("session", "enr", False), "R2": ("rbta", "raw", False)}
ENR_COLS = list(FEATURE_COLUMNS)
RAW_COLS = ["rule_level", "rule_id", "rule_group", "agent_id", "mitre_tactic", "mitre_id", "has_srcip"]
RAW_CAT = ["rule_id", "rule_group", "agent_id", "mitre_tactic", "mitre_id"]


def aggregate(kind, alerts):
    if kind == "rbta":
        return BatchResearchRunner(DT, adaptive=True).run(alerts).meta_alerts
    if kind == "session":
        return BatchResearchRunner(DT, adaptive=False).run(alerts).meta_alerts
    if kind == "ctx":
        return run_contextual_fixed_window_baseline(alerts, DT).meta_alerts
    if kind == "time":
        return run_fixed_window_baseline(alerts, DT).meta_alerts
    raise ValueError(kind)


def enr_features(metas):
    d = SevenFeatureExtractor.extract_features_df(metas).copy()
    # same critical-tactic definition for every aggregation (baseline module used a different set)
    d["critical_mitre_tactic_present"] = [1.0 if any(t in CRITICAL_MITRE_TACTICS for t in m.mitre_tactics_unique) else 0.0 for m in metas]
    return d[ENR_COLS]


def representative(meta, lut):
    """Highest-level member alert, earliest on ties."""
    best = None
    for aid in meta.wazuh_alert_ids:
        a = lut[aid]
        if best is None or a.rule_level > best.rule_level or (a.rule_level == best.rule_level and a.timestamp < best.timestamp):
            best = a
    return best


def raw_table(metas, lut, mitre):
    rows = []
    for m in metas:
        a = representative(m, lut)
        rows.append({"rule_level": float(a.rule_level), "rule_id": a.rule_id, "rule_group": a.rule_group_primary,
                     "agent_id": a.agent_id, "mitre_tactic": a.mitre_tactics[0] if a.mitre_tactics else "none",
                     "mitre_id": (mitre.get(a.wazuh_alert_id, "none") or "none").split("|")[0],
                     "has_srcip": 1.0 if a.srcip else 0.0})
    return pd.DataFrame(rows)


def fit_freq(raw_ref):
    return {c: raw_ref[c].value_counts(normalize=True).to_dict() for c in RAW_CAT}


def encode_raw(raw, enc):
    d = raw.copy()
    for c in RAW_CAT:
        d[c] = d[c].map(enc[c]).fillna(0.0).astype(float)
    return d[RAW_COLS]


class Model:
    def __init__(self, Xref, Xcal, seed=42):
        self.sc = RobustScaler().fit(Xref)
        self.m = IsolationForest(n_estimators=200, contamination="auto", random_state=seed, n_jobs=-1).fit(self.sc.transform(Xref))
        rc = -self.m.score_samples(self.sc.transform(Xcal))
        self.lo, self.hi = float(rc.min()), float(rc.max())
        self.th = compute_tukey_threshold(list((rc - self.lo) / (self.hi - self.lo))).threshold

    def score(self, X):
        return (-self.m.score_samples(self.sc.transform(X)) - self.lo) / (self.hi - self.lo)


def decide(scores, th, metas):
    out = [evaluate_decision(float(s), th, int(m.max_severity), int(m.alert_count), int(len(m.mitre_tactics_unique))) for s, m in zip(scores, metas)]
    return np.array([o[0] for o in out]), np.array([o[2] for o in out])


def sil_perm(Xs, esc, n_perm=100, seed=42, subsample=None):
    Xs = np.asarray(Xs); lab = np.asarray(esc).astype(int)
    if subsample and len(lab) > subsample:
        idx = np.random.default_rng(seed).choice(len(lab), subsample, replace=False); Xs, lab = Xs[idx], lab[idx]
    if lab.sum() in (0, len(lab)):
        return {"observed": None, "n_eval": int(len(lab)), "n_escalate_eval": int(lab.sum())}
    obs = float(silhouette_score(Xs, lab))
    rng = np.random.default_rng(seed); null = []
    for _ in range(n_perm):
        null.append(float(silhouette_score(Xs, rng.permutation(lab))))
    null = np.array(null)
    return {"observed": obs, "null_mean": float(null.mean()), "null_sd": float(null.std()), "null_max": float(null.max()),
            "z": float((obs - null.mean()) / null.std()) if null.std() > 0 else None,
            "p": float((np.sum(null >= obs) + 1) / (len(null) + 1)), "n_eval": int(len(lab)), "n_escalate_eval": int(lab.sum())}


def timed(fn, *a, reps=1):
    ts = []; out = None
    for _ in range(reps):
        t = time.perf_counter(); out = fn(*a); ts.append(time.perf_counter() - t)
    return out, float(np.median(ts))


# ---------- exact, fast silhouette for a 2-group partition (reuses the all-pairs row sums) ----------
from sklearn.metrics import pairwise_distances_chunked, pairwise_distances


def row_sums(X):
    X = np.asarray(X, dtype=np.float64)
    return np.concatenate([c.sum(1) for c in pairwise_distances_chunked(X, working_memory=512)])


def fast_sil(X, lab, S_all):
    X = np.asarray(X, dtype=np.float64); lab = np.asarray(lab).astype(bool); n = len(lab); k = int(lab.sum())
    if k in (0, n):
        return None
    minor = lab if k <= n - k else ~lab
    km = int(minor.sum())
    Xm = X[minor]
    sumM = np.concatenate([pairwise_distances(X[i:i + 2048], Xm).sum(1) for i in range(0, n, 2048)])
    a = np.empty(n); b = np.empty(n)
    a[minor] = sumM[minor] / max(km - 1, 1); b[minor] = (S_all[minor] - sumM[minor]) / (n - km)
    a[~minor] = (S_all[~minor] - sumM[~minor]) / max(n - km - 1, 1); b[~minor] = sumM[~minor] / km
    s = (b - a) / np.maximum(np.maximum(a, b), 1e-300)
    if km == 1: s[minor] = 0.0
    if n - km == 1: s[~minor] = 0.0
    return float(s.mean())


def sil_perm_fast(X, esc, n_perm=100, seed=42, subsample=None):
    X = np.asarray(X, dtype=np.float64); lab = np.asarray(esc).astype(int)
    if subsample and len(lab) > subsample:
        idx = np.random.default_rng(seed).choice(len(lab), subsample, replace=False); X, lab = X[idx], lab[idx]
    if lab.sum() in (0, len(lab)):
        return {"observed": None, "n_eval": int(len(lab)), "n_escalate_eval": int(lab.sum())}, None
    S = row_sums(X); obs = fast_sil(X, lab, S)
    rng = np.random.default_rng(seed); null = np.array([fast_sil(X, rng.permutation(lab), S) for _ in range(n_perm)])
    return ({"observed": obs, "null_mean": float(null.mean()), "null_sd": float(null.std()), "null_max": float(null.max()),
             "z": float((obs - null.mean()) / null.std()) if null.std() > 0 else None,
             "p": float((np.sum(null >= obs) + 1) / (len(null) + 1)), "n_eval": int(len(lab)), "n_escalate_eval": int(lab.sum())}, (X, S))
