"""Diagnostik 'mengapa' untuk partisi INSTIKI ref/cal/test (tanpa data validasi, supaya hemat memori)."""
import json, pickle, gc
from collections import Counter
import numpy as np, pandas as pd
from core import *
from common import load

P = {k: load(f"/home/claude/work/exp/{k}.pkl") for k in ("ref", "cal", "test")}
lut = {a.wazuh_alert_id: a for k in P for a in P[k]}
mitre = pickle.load(open("mitre_id.pkl", "rb"))
out = {}

M = {kind: {p: aggregate(kind, P[p]) for p in P} for kind in ("rbta", "session", "ctx", "time")}
X = {}
for kind in M:
    X[(kind, "enr")] = {p: enr_features(M[kind][p]) for p in P}
    raw = {p: raw_table(M[kind][p], lut, mitre) for p in P}
    enc = fit_freq(raw["ref"])
    X[(kind, "raw")] = {p: encode_raw(raw[p], enc) for p in P}
    X[(kind, "rawcat")] = raw

# ---- D2: vektor kembar dan ketidakstabilan seed (K1, K2, R1, R2)
ties = {}
for cid in ("K1", "K2", "R1", "R2", "K3"):
    kind, fs, _ = COMBOS[cid]
    Xt = X[(kind, fs)]["test"]; metas = M[kind]["test"]
    keys = [tuple(r) for r in Xt.round(6).values]
    cnt = Counter(keys)
    per_seed = []
    for sd in range(20):
        m = Model(X[(kind, fs)]["ref"], X[(kind, fs)]["cal"], sd)
        s = m.score(Xt); _, e = decide(s, m.th, metas)
        ek = Counter(k for k, f in zip(keys, e) if f)
        biggest = ek.most_common(1)[0][1] if ek else 0
        # margin: share of test metas whose score lies within +-0.02 of theta
        per_seed.append({"seed": sd, "theta": round(m.th, 4), "escalate": int(e.sum()), "unique_vectors_escalated": len(ek),
                         "largest_twin_block_escalated": int(biggest), "near_theta_pct": round(100 * float(np.mean(np.abs(s - m.th) < 0.02)), 2)})
    ties[cid] = {"test_metas": len(keys), "unique_vectors": len(cnt), "share_in_top10_vectors_pct": round(100 * sum(c for _, c in cnt.most_common(10)) / len(keys), 2),
                 "per_seed": per_seed}
    print(cid, ties[cid]["unique_vectors"], [(p["escalate"], p["unique_vectors_escalated"], p["largest_twin_block_escalated"]) for p in per_seed], flush=True)
out["ties"] = ties

# ---- D3: K3 fitur mentah, peran kategori langka/baru
kind = "ctx"
m3 = Model(X[(kind, "raw")]["ref"], X[(kind, "raw")]["cal"], 42)
s3 = m3.score(X[(kind, "raw")]["test"]); _, e3 = decide(s3, m3.th, M[kind]["test"])
Xr = X[(kind, "raw")]["test"]
rare = {}
for c in RAW_CAT:
    rare[c] = {"unseen_pct_all": round(100 * float((Xr[c] == 0).mean()), 2), "unseen_pct_escalated": round(100 * float((Xr[c][e3] == 0).mean()), 2),
               "rare_lt_0_1pct_all": round(100 * float((Xr[c] < 0.001).mean()), 2), "rare_lt_0_1pct_escalated": round(100 * float((Xr[c][e3] < 0.001).mean()), 2)}
anyrare = (Xr[RAW_CAT] < 0.001).any(axis=1)
out["k3_rarity"] = {"per_column": rare, "any_rare_all_pct": round(100 * float(anyrare.mean()), 2),
                    "any_rare_escalated_pct": round(100 * float(anyrare[e3].mean()), 2), "escalated": int(e3.sum()),
                    "theta": m3.th,
                    "spearman_score_vs_min_freq": float(pd.Series(s3).corr(Xr[RAW_CAT].min(axis=1), method="spearman"))}
# K2 on the same buckets: share of K3 escalations that K2 also flags as high level
m2 = Model(X[(kind, "enr")]["ref"], X[(kind, "enr")]["cal"], 42)
s2 = m2.score(X[(kind, "enr")]["test"])
lv = np.array([m.max_severity for m in M[kind]["test"]])
out["k3_rarity"]["k3_escalated_level_dist"] = {str(k): int(v) for k, v in Counter(lv[e3]).most_common()}
out["k3_rarity"]["k3_escalated_level_ge7_pct"] = round(100 * float((lv[e3] >= 7).mean()), 2)
print("K3", out["k3_rarity"], flush=True)

# ---- D4: fix time window, skor vs theta dan efek pencampuran
kind = "time"
m4 = Model(X[(kind, "enr")]["ref"], X[(kind, "enr")]["cal"], 42)
s4 = m4.score(X[(kind, "enr")]["test"]); rc = m4.score(X[(kind, "enr")]["cal"])
tm = M[kind]["test"]
out["k4"] = {"theta": m4.th, "test_score_max": float(s4.max()), "test_score_p99": float(np.quantile(s4, .99)),
             "cal_score_q1_q3": [float(np.quantile(rc, .25)), float(np.quantile(rc, .75))],
             "test_alert_count_median": float(np.median([m.alert_count for m in tm])),
             "rbta_alert_count_median": float(np.median([m.alert_count for m in M["rbta"]["test"]])),
             "feature_medians_time": X[(kind, "enr")]["test"].median().round(3).to_dict(),
             "feature_medians_rbta": X[("rbta", "enr")]["test"].median().round(3).to_dict(),
             "share_max_sev_ge7_time": round(100 * float(np.mean([m.max_severity >= 7 for m in tm])), 2),
             "share_max_sev_ge7_rbta": round(100 * float(np.mean([m.max_severity >= 7 for m in M["rbta"]["test"]])), 2)}
# where do K1 escalations land in the time-window buckets?
m1 = Model(X[("rbta", "enr")]["ref"], X[("rbta", "enr")]["cal"], 42)
s1 = m1.score(X[("rbta", "enr")]["test"]); _, e1 = decide(s1, m1.th, M["rbta"]["test"])
bucket_of = {}
for j, m in enumerate(tm):
    for a in m.wazuh_alert_ids:
        bucket_of[a] = j
land = []
for i in np.where(e1)[0]:
    m = M["rbta"]["test"][i]
    bs = Counter(bucket_of[a] for a in m.wazuh_alert_ids)
    j = bs.most_common(1)[0][0]; b = tm[j]
    agents = {lut[a].agent_id for a in b.wazuh_alert_ids}
    land.append({"k1_alerts": m.alert_count, "k1_score": round(float(s1[i]), 3), "k1_level": m.max_severity,
                 "buckets_spanned": len(bs), "bucket_alerts": b.alert_count, "bucket_agents": len(agents),
                 "own_share_pct": round(100 * bs[j] / b.alert_count, 1), "bucket_score": round(float(s4[j]), 3)})
out["k4"]["k1_escalations_in_time_buckets"] = land
print("K4", {k: v for k, v in out["k4"].items() if k != "k1_escalations_in_time_buckets"}, flush=True)
print(pd.DataFrame(land).describe().round(2).to_string(), flush=True)

# ---- D5: berapa meta-alert yang benar-benar diubah oleh ETW (RBTA vs sesi statis)
for p in ("ref", "test"):
    a = {frozenset(m.wazuh_alert_ids) for m in M["rbta"][p]}; b = {frozenset(m.wazuh_alert_ids) for m in M["session"][p]}
    same = len(a & b)
    alerts_changed = sum(len(s) for s in a - b)
    out.setdefault("etw", {})[p] = {"rbta_metas": len(a), "session_metas": len(b), "identical_metas": same,
                                    "identical_pct_of_rbta": round(100 * same / len(a), 2),
                                    "alerts_in_changed_rbta_metas_pct": round(100 * alerts_changed / len(P[p]), 2)}
# gap distribution within (agent, group) streams on test
g = {}
gaps = []
for a in P["test"]:
    k = (a.agent_id, a.rule_group_primary)
    if k in g:
        gaps.append((a.timestamp - g[k]).total_seconds())
    g[k] = a.timestamp
gaps = np.array(gaps)
out["etw"]["test_gap_share_pct"] = {"<1min": round(100 * float(np.mean(gaps < 60)), 2), "1-5min": round(100 * float(np.mean((gaps >= 60) & (gaps < 300))), 2),
                                    "5-15min": round(100 * float(np.mean((gaps >= 300) & (gaps < 900))), 2), ">=15min": round(100 * float(np.mean(gaps >= 900)), 2)}
# same-feature identical metas: do K1 and R1 differ in reference distribution?
out["etw"]["ref_feature_medians_rbta"] = X[("rbta", "enr")]["ref"].median().round(3).to_dict()
out["etw"]["ref_feature_medians_session"] = X[("session", "enr")]["ref"].median().round(3).to_dict()
out["etw"]["ref_alert_count_log_p90"] = {"rbta": float(X[("rbta", "enr")]["ref"].alert_count_log.quantile(.9)), "session": float(X[("session", "enr")]["ref"].alert_count_log.quantile(.9))}
print("ETW", out["etw"], flush=True)
json.dump(out, open("diag_a.json", "w"), indent=1, default=str)
print("DONE", flush=True)
