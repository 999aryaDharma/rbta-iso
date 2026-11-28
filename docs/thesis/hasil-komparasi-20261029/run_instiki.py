import json, time, pickle
import numpy as np, pandas as pd
from core import *
from common import load

P = {k: load(f"/home/claude/work/exp/{k}.pkl") for k in ("ref", "cal", "test", "new")}
lut = {a.wazuh_alert_id: a for k in P for a in P[k]}
mitre = pickle.load(open("mitre_id.pkl", "rb"))
NDAYS = {"test": 61, "new": 74}
out = {"n_alerts": {k: len(v) for k, v in P.items()}, "agg": {}, "combos": {}}

# ---- 1. aggregation (once per kind and partition) with runtime
M = {}
for kind in ("rbta", "session", "ctx", "time"):
    M[kind] = {}
    info = {}
    for part in ("ref", "cal", "test", "new"):
        metas, sec = timed(aggregate, kind, P[part], reps=3 if part == "test" else 1)
        M[kind][part] = metas
        info[part] = {"meta": len(metas), "arr": round(100 * (1 - len(metas) / len(P[part])), 2), "sec": round(sec, 2),
                      "alerts_per_ms": round(len(P[part]) / (sec * 1000), 1)}
        if kind == "time":
            info[part]["mixed_pct"] = round(100 * np.mean([m.agent_id == "baseline_mixed" or m.rule_group_primary == "baseline_mixed" for m in metas]), 2)
    out["agg"][kind] = info
    print(kind, info, flush=True)

# ---- 2. features (cached per aggregation & feature set)
F = {}; FT = {}
for kind in M:
    F[(kind, "enr")] = {}; F[(kind, "raw")] = {}
    for part in ("ref", "cal", "test", "new"):
        F[(kind, "enr")][part], t1 = timed(enr_features, M[kind][part])
        raw, t2 = timed(raw_table, M[kind][part], lut, mitre)
        F[(kind, "raw")][part] = raw
        if part == "test":
            FT[(kind, "enr")], FT[(kind, "raw")] = t1, t2
    enc = fit_freq(F[(kind, "raw")]["ref"])
    for part in ("ref", "cal", "test", "new"):
        F[(kind, "raw")][part] = encode_raw(F[(kind, "raw")][part], enc)
print("features done", flush=True)
import gc
from types import SimpleNamespace as NS
SLIM = {k: {p: [NS(max_severity=m.max_severity, alert_count=m.alert_count, mitre_tactics_unique=m.mitre_tactics_unique,
                   wazuh_alert_ids=m.wazuh_alert_ids, meta_id=m.meta_id, agent_name=m.agent_name,
                   rule_group_primary=m.rule_group_primary, start_time=m.start_time) for m in M[k][p]] for p in M[k]} for k in M}
del P, lut, M; gc.collect(); M = SLIM
import os
prev = json.load(open("instiki_results.json")) if os.path.exists("instiki_results.json") else {}
done = prev.get("combos", {})

scored = {}
for cid, (kind, fs, req) in COMBOS.items():
    X = F[(kind, fs)]
    if cid in done and "seed_stability" in done[cid]:
        out["combos"][cid] = done[cid]
        mdl = Model(X["ref"], X["cal"], 42); s = mdl.score(X["test"]); dec, esc = decide(s, mdl.th, M[kind]["test"]); metas = M[kind]["test"]
        scored[cid] = pd.DataFrame({"meta_id": [m.meta_id for m in metas], "agent": [m.agent_name for m in metas], "group": [m.rule_group_primary for m in metas],
                                    "alerts": [m.alert_count for m in metas], "max_sev": [m.max_severity for m in metas], "start": [m.start_time for m in metas],
                                    "score": s, "decision": dec, "escalate": esc})
        print(cid, "reused", flush=True); continue
    t0 = time.perf_counter()
    mdl = Model(X["ref"], X["cal"], 42); t_train = time.perf_counter() - t0
    r = {"aggregation": kind, "features": fs, "required": req, "theta": mdl.th,
         "runtime_sec": {"aggregate_test": out["agg"][kind]["test"]["sec"], "features_test": round(FT[(kind, fs)], 2), "train": round(t_train, 2)}}
    for part in ("test", "new"):
        metas = M[kind][part]
        t0 = time.perf_counter(); s = mdl.score(X[part]); dec, esc = decide(s, mdl.th, metas); t_sc = time.perf_counter() - t0
        r["runtime_sec"][f"score_{part}"] = round(t_sc, 2)
        cnt = pd.Series(dec).value_counts().to_dict()
        ids = set(i for m, e in zip(metas, esc) if e for i in m.wazuh_alert_ids)
        sil, _ = sil_perm_fast(mdl.sc.transform(X[part]), esc, n_perm=100, seed=42)
        r[part] = {"meta": len(metas), "escalate": int(esc.sum()), "escalate_pct": round(100 * esc.mean(), 2),
                   "escalate_per_day": round(esc.sum() / NDAYS[part], 2), "decisions": {k: int(v) for k, v in cnt.items()},
                   "escalated_raw_alerts": len(ids), "silhouette": sil}
        if part == "test":
            scored[cid] = pd.DataFrame({"meta_id": [m.meta_id for m in metas], "agent": [m.agent_name for m in metas],
                                        "group": [m.rule_group_primary for m in metas], "alerts": [m.alert_count for m in metas],
                                        "max_sev": [m.max_severity for m in metas], "start": [m.start_time for m in metas],
                                        "score": s, "decision": dec, "escalate": esc})
        print(cid, part, {k: v for k, v in r[part].items() if k != "decisions"}, flush=True)
    # ---- seed stability (20 seeds), silhouette observed only
    seeds = {"test": [], "new": []}; sil_s = []; votes = {"test": 0, "new": 0}
    Xs_t = mdl.sc.transform(X["test"]); S_t = row_sums(Xs_t)
    for sd in range(20):
        m2 = Model(X["ref"], X["cal"], sd)
        for part in ("test", "new"):
            _, e2 = decide(m2.score(X[part]), m2.th, M[kind][part]); seeds[part].append(int(e2.sum())); votes[part] = votes[part] + e2.astype(int)
            if part == "test":
                sil_s.append(fast_sil(Xs_t, e2, S_t) if 0 < e2.sum() < len(e2) else None)
    e42 = scored[cid].escalate.values
    cons_t = votes["test"] / 20 >= 0.5
    r["seed_stability"] = {"escalate_test": seeds["test"], "escalate_new": seeds["new"], "silhouette_test": sil_s,
                           "consensus20_test": int(cons_t.sum()), "consensus20_new": int((votes["new"] / 20 >= 0.5).sum()),
                           "consensus_in_seed42": int((cons_t & e42).sum())}
    out["combos"][cid] = r
    json.dump(out, open("instiki_results.json", "w"), indent=1, default=str)
    print(cid, "seed", r["seed_stability"]["consensus20_test"], np.median(seeds["test"]), flush=True)

# ---- cross-space silhouette: same partition evaluated in the other feature space
cross = {}
for a, b in (("K2", "K3"), ("K4", "K5"), ("K1", "R2")):
    kind = COMBOS[a][0]
    for part_src, space in ((a, COMBOS[b][1]), (b, COMBOS[a][1])):
        X = F[(kind, space)]; sc = RobustScaler().fit(X["ref"]); Xs = sc.transform(X["test"])
        res, _ = sil_perm_fast(Xs, scored[part_src].escalate.values, n_perm=100, seed=42)
        cross[f"{part_src}_partition_in_{space}_space"] = res
out["cross_space_silhouette"] = cross
json.dump(out, open("instiki_results.json", "w"), indent=1, default=str)
pickle.dump(scored, open("scored_test.pkl", "wb"))
print("DONE", flush=True)
