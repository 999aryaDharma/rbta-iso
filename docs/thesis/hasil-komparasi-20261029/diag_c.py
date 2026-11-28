"""Diagnostik lanjutan:
(1) dari mana ketidakstabilan theta K1 antar seed, dan apakah 1000 pohon menstabilkannya,
(2) sebaran kekritisan agen di referensi,
(3) apakah selisih recall sintetis K1 vs R1 lebih besar dari variasi seed, dan apakah meta-alert sintetisnya identik."""
import json, random, pickle
from collections import Counter
from datetime import timedelta
import numpy as np, pandas as pd
from core import *
from common import load
from src.contracts.raw_alert import CanonicalRawAlert
from sklearn.ensemble import IsolationForest
from src.model.threshold import compute_tukey_threshold

R, C, T = (load(f"/home/claude/work/exp/{k}.pkl") for k in ("ref", "cal", "test"))
out = {}
Mk = {kind: {p: aggregate(kind, A) for p, A in (("ref", R), ("cal", C), ("test", T))} for kind in ("rbta", "session")}
X = {kind: {p: enr_features(Mk[kind][p]) for p in Mk[kind]} for kind in Mk}

# (1) theta decomposition
rows = []
for trees in (200, 1000):
    for sd in range(20):
        sc = RobustScaler().fit(X["rbta"]["ref"])
        m = IsolationForest(n_estimators=trees, random_state=sd, n_jobs=-1).fit(sc.transform(X["rbta"]["ref"]))
        rc = -m.score_samples(sc.transform(X["rbta"]["cal"])); lo, hi = rc.min(), rc.max(); n = (rc - lo) / (hi - lo)
        th = compute_tukey_threshold(list(n)).threshold
        st = (-m.score_samples(sc.transform(X["rbta"]["test"])) - lo) / (hi - lo)
        _, e = decide(st, th, Mk["rbta"]["test"])
        q1, q3 = np.quantile(n, [.25, .75])
        rows.append({"trees": trees, "seed": sd, "cal_raw_min": float(lo), "cal_raw_max": float(hi), "q1": float(q1), "q3": float(q3), "theta": float(th),
                     "raw_theta": float(lo + th * (hi - lo)), "escalate": int(e.sum()),
                     "cal_share_at_q3_value_pct": round(100 * float(np.mean(np.isclose(n, q3, atol=1e-9))), 2)})
df = pd.DataFrame(rows)
out["theta_rows"] = rows
out["theta_summary"] = {str(t): {"theta_min": float(g.theta.min()), "theta_max": float(g.theta.max()), "theta_sd": float(g.theta.std()),
                                 "raw_theta_sd": float(g.raw_theta.std()), "cal_raw_max_sd": float(g.cal_raw_max.std()),
                                 "esc_min": int(g.escalate.min()), "esc_median": float(g.escalate.median()), "esc_max": int(g.escalate.max()),
                                 "spearman_theta_vs_esc": float(g.theta.corr(g.escalate, method="spearman"))} for t, g in df.groupby("trees")}
print(df.groupby("trees")[["theta", "raw_theta", "cal_raw_max", "q3", "escalate"]].describe().T.round(3).to_string(), flush=True)
print(out["theta_summary"], flush=True)

# (2) agent criticality distribution
out["agent_crit_ref_pct"] = {str(k): round(100 * v, 2) for k, v in X["rbta"]["ref"].agent_criticality.value_counts(normalize=True).sort_index().items()}
out["agent_crit_ref_level_ge7_pct"] = {str(k): round(100 * float((g.max_severity >= 7).mean()), 2) for k, g in X["rbta"]["ref"].groupby("agent_criticality")}
print(out["agent_crit_ref_pct"], out["agent_crit_ref_level_ge7_pct"], flush=True)

# (3) synthetic replay (same generator and seed as run_synth.py)
tmpl = {}
for a in R + C + T:
    tmpl.setdefault(a.rule_id, a)
agents = sorted({(a.agent_id, a.agent_name, a.agent_criticality) for a in T})
MULTI = {"S1_kompromi_ssh": [("5760", 10), ("5763", 1), ("5712", 1), ("5715", 1), ("5402", 1)],
         "S2_serangan_web": [("31104", 5), ("31164", 3), ("31153", 2), ("100103", 1)],
         "S3_dugaan_webshell": [("500554", 1), ("550", 1), ("554", 1)],
         "S4_bruteforce": [("5760", 6), ("2502", 1)]}
rule_set = sorted({a.rule_id for a in R + C + T if a.rule_level >= 7 and a.mitre_tactics})
SINGLE = {f"R_{rid}": [(rid, 5)] for rid in rule_set}
rng = random.Random(7); t0 = T[0].timestamp; span = (T[-1].timestamp - t0).total_seconds()
inj, truth = [], {}
def make(set_name, sid, steps, n_inst):
    for k in range(n_inst):
        ag = rng.choice(agents); start = t0 + timedelta(seconds=rng.uniform(600, span - 600)); off = 0.0; iid = f"{set_name}|{sid}|{k}"
        for rid, cnt in steps:
            tp = tmpl[rid]
            for _ in range(cnt):
                off += rng.uniform(2, 15); aid = f"syn{len(inj)}"
                inj.append(CanonicalRawAlert(wazuh_alert_id=aid, timestamp=start + timedelta(seconds=off), agent_id=ag[0], agent_name=ag[1],
                                             rule_group_primary=tp.rule_group_primary, rule_level=tp.rule_level, rule_id=rid,
                                             mitre_tactics=tp.mitre_tactics, srcip=tp.srcip, agent_criticality=ag[2], metadata={}))
                truth[aid] = iid
for sid, st in MULTI.items(): make("multi", sid, st, 25)
for sid, st in SINGLE.items(): make("single", sid, st, 5)
S = sorted(T + inj, key=lambda a: (a.timestamp, a.wazuh_alert_id))
syn = {}
for kind in ("rbta", "session"):
    metas = aggregate(kind, S); Xs = enr_features(metas)
    idx = [i for i, m in enumerate(metas) if any(a in truth for a in m.wazuh_alert_ids)]
    inst_of = {i: {truth[a] for a in metas[i].wazuh_alert_ids if a in truth} for i in idx}
    sig = {frozenset(metas[i].wazuh_alert_ids): tuple(Xs.iloc[i].round(6)) for i in idx}
    per_seed = []
    for sd in range(20):
        m = Model(X[kind]["ref"], X[kind]["cal"], sd); s = m.score(Xs.iloc[idx]); _, e = decide(s, m.th, [metas[i] for i in idx])
        hit = set().union(*[inst_of[i] for i, f in zip(idx, e) if f]) if e.any() else set()
        per_seed.append({"seed": sd, "theta": round(m.th, 4), "multi": sum(1 for h in hit if h.startswith("multi")), "single": sum(1 for h in hit if h.startswith("single"))})
    syn[kind] = {"per_seed": per_seed, "sig": sig}
    print(kind, [(p["multi"], p["single"]) for p in per_seed], flush=True)
same = set(syn["rbta"]["sig"]) & set(syn["session"]["sig"])
out["synth_seed"] = {k: {"per_seed": v["per_seed"],
                         "multi_min": min(p["multi"] for p in v["per_seed"]), "multi_median": float(np.median([p["multi"] for p in v["per_seed"]])),
                         "multi_max": max(p["multi"] for p in v["per_seed"]), "single_max": max(p["single"] for p in v["per_seed"]),
                         "synthetic_metas": len(v["sig"])} for k, v in syn.items()}
out["synth_seed"]["identical_synthetic_metas"] = len(same)
out["synth_seed"]["identical_with_same_features"] = sum(1 for k in same if syn["rbta"]["sig"][k] == syn["session"]["sig"][k])
pairs = [(a["multi"], b["multi"]) for a, b in zip(syn["rbta"]["per_seed"], syn["session"]["per_seed"])]
out["synth_seed"]["seeds_rbta_gt_session"] = sum(1 for a, b in pairs if a > b)
out["synth_seed"]["seeds_rbta_lt_session"] = sum(1 for a, b in pairs if a < b)
print({k: v for k, v in out["synth_seed"].items() if k not in ("rbta", "session")}, flush=True)
json.dump(out, open("diag_c.json", "w"), indent=1, default=str)
print("DONE", flush=True)
