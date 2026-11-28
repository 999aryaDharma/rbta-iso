"""Diagnostik AIT: kenapa fase tertentu lolos dari K1. Untuk tiap fase, cek level alertnya, grupnya,
dan skor tertinggi meta-alert RBTA yang memuat alert fase itu dibanding theta."""
import sys, json, pickle
from collections import Counter
import numpy as np, pandas as pd
sys.path.insert(0, "/home/claude/work/cmp")
from core import *
from common import F as FIELDS
from src.contracts.raw_alert import CanonicalRawAlert

LAB = pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/labels.csv")
SCEN = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
rows = []
ref_profile = {}
for sc in SCEN:
    d = pickle.load(open(f"{sc}.pkl", "rb"))
    A = [CanonicalRawAlert(**dict(zip(FIELDS, r)), metadata={}) for r in d["rows"]]
    lab = LAB[LAB.scenario == sc]; t_att = lab.start.min()
    ts = np.array([a.timestamp.timestamp() for a in A])
    benign = [a for a, t in zip(A, ts) if t < t_att]; r_end = int(len(benign) * .75)
    test = [a for a, t in zip(A, ts) if t >= t_att]
    M = {p: aggregate("rbta", L) for p, L in (("ref", benign[:r_end]), ("cal", benign[r_end:]), ("test", test))}
    X = {p: enr_features(M[p]) for p in M}
    mdl = Model(X["ref"], X["cal"], 42); s = mdl.score(X["test"])
    dec, esc = decide(s, mdl.th, M["test"])
    ref_profile[sc] = {"ref_metas": len(M["ref"]), "ref_level_ge10_pct": round(100 * float((X["ref"].max_severity >= 10).mean()), 2),
                       "ref_alert_count_log_p99": float(X["ref"].alert_count_log.quantile(.99)), "theta": mdl.th}
    owner = {}
    for i, m in enumerate(M["test"]):
        for aid in m.wazuh_alert_ids:
            owner[aid] = i
    tt = np.array([a.timestamp.timestamp() for a in test])
    for _, p in lab.iterrows():
        inside = [a for a, t in zip(test, tt) if p.start <= t <= p.end]
        if not inside:
            continue
        idx = sorted({owner[a.wazuh_alert_id] for a in inside})
        best = max(idx, key=lambda i: s[i])
        lv = Counter(a.rule_level for a in inside)
        grp = Counter(a.rule_group_primary for a in inside).most_common(2)
        rows.append({"scenario": sc, "phase": p.attack, "alerts": len(inside), "max_level": max(lv), "median_level": float(np.median([a.rule_level for a in inside])),
                     "top_groups": grp, "metas": len(idx), "best_score": round(float(s[best]), 3), "theta": round(mdl.th, 3),
                     "best_minus_theta": round(float(s[best] - mdl.th), 3), "any_escalated": bool(esc[idx].any()),
                     "best_meta_alerts": M["test"][best].alert_count, "best_meta_level": M["test"][best].max_severity,
                     "best_meta_decision": dec[best]})
    print(sc, ref_profile[sc], flush=True)
    del A, M, X, test, benign, owner
df = pd.DataFrame(rows)
df.to_csv("diag_ait_phases.csv", index=False)
print(df.groupby("phase").agg(n=("alerts", "size"), esc=("any_escalated", "sum"), med_alerts=("alerts", "median"), max_level=("max_level", "median"),
                              gap=("best_minus_theta", "median")).to_string())
print(df[~df.any_escalated][["scenario", "phase", "alerts", "max_level", "best_minus_theta", "best_meta_decision", "top_groups"]].to_string())
json.dump({"ref_profile": ref_profile, "rows": rows}, open("diag_ait.json", "w"), indent=1, default=str)
print("DONE")
