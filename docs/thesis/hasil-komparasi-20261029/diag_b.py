"""Diagnostik pergeseran data: kenapa eskalasi K1 naik dari 0,36/hari (test) ke 34,27/hari (validasi)."""
import json, gc
from collections import Counter
import numpy as np, pandas as pd
from core import *
from common import load

out = {}
X = {}; META = {}; VOL = {}
for p in ("ref", "cal", "test", "new"):
    A = load(f"/home/claude/work/exp/{p}.pkl")
    days = pd.Series([a.timestamp.date() for a in A])
    VOL[p] = {"alerts": len(A), "days": int(days.nunique()), "alerts_per_day_median": float(days.value_counts().median()),
              "agents": len({a.agent_id for a in A}), "rule_ids": len({a.rule_id for a in A}),
              "level_ge7_pct": round(100 * float(np.mean([a.rule_level >= 7 for a in A])), 2)}
    if p != "test":
        rules = Counter(a.rule_id for a in A)
        VOL[p]["top5_rule_share_pct"] = round(100 * sum(c for _, c in rules.most_common(5)) / len(A), 2)
        VOL[p]["top_rules"] = rules.most_common(5)
    M = aggregate("rbta", A)
    X[p] = enr_features(M)
    META[p] = [(m.max_severity, m.alert_count, len(m.mitre_tactics_unique), m.agent_name, m.rule_group_primary) for m in M]
    del A, M; gc.collect()
    print(p, VOL[p], flush=True)
out["volume"] = VOL
ref_rules = set(r for r, _ in VOL["ref"]["top_rules"])

class Mt:  # light meta for decide()
    def __init__(self, t): self.max_severity, self.alert_count, n, self.agent_name, self.rule_group_primary = t; self.mitre_tactics_unique = [0] * n

mdl = Model(X["ref"], X["cal"], 42)
drift = {}
for c in ENR_COLS:
    lo, hi = X["ref"][c].min(), X["ref"][c].max(); p99 = X["ref"][c].quantile(.99)
    drift[c] = {"ref_p50": float(X["ref"][c].median()), "ref_p99": float(p99), "ref_max": float(hi),
                "test_p50": float(X["test"][c].median()), "new_p50": float(X["new"][c].median()),
                "test_above_ref_p99_pct": round(100 * float((X["test"][c] > p99).mean()), 2),
                "new_above_ref_p99_pct": round(100 * float((X["new"][c] > p99).mean()), 2),
                "new_outside_ref_range_pct": round(100 * float(((X["new"][c] > hi) | (X["new"][c] < lo)).mean()), 2)}
out["feature_drift"] = drift
for p in ("test", "new"):
    s = mdl.score(X[p]); metas = [Mt(t) for t in META[p]]
    dec, esc = decide(s, mdl.th, metas)
    Xe = X[p][esc]
    above = {c: round(100 * float((Xe[c] > X["ref"][c].quantile(.99)).mean()), 1) for c in ENR_COLS}
    groups = Counter(t[4] for t, e in zip(META[p], esc) if e).most_common(5)
    agents = Counter(t[3] for t, e in zip(META[p], esc) if e)
    out[f"escalated_{p}"] = {"n": int(esc.sum()), "share_feature_above_ref_p99_pct": above,
                             "median_alert_count": float(np.median([t[1] for t, e in zip(META[p], esc) if e])) if esc.any() else None,
                             "top_groups": groups, "agents": len(agents), "top3_agent_share_pct": round(100 * sum(c for _, c in agents.most_common(3)) / max(esc.sum(), 1), 1),
                             "score_p50": float(np.median(s)), "share_score_ge_theta_pct": round(100 * float(np.mean(s >= mdl.th)), 2)}
    print(p, out[f"escalated_{p}"], flush=True)
out["theta"] = mdl.th
print(json.dumps(drift, indent=0), flush=True)
json.dump(out, open("diag_b.json", "w"), indent=1, default=str)
print("DONE", flush=True)
