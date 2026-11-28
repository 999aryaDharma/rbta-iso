"""Diagnosis: mengapa K2 (jendela tetap berkonteks) mengeskalasi jauh lebih banyak daripada K1 pada dataset validasi."""
import json, collections
from datetime import timedelta
import numpy as np
from core import *
from common import load
P = {k: load(f"/home/claude/work/exp/{k}.pkl") for k in ("ref", "cal", "new")}
out = {}
GAP = timedelta(minutes=10)
for cid, kind in (("K1", "rbta"), ("K2", "ctx")):
    M = {p: aggregate(kind, P[p]) for p in P}
    X = {p: enr_features(M[p]) for p in M}
    mdl = Model(X["ref"], X["cal"], 42)
    s = mdl.score(X["new"]); dec, esc = decide(s, mdl.th, M["new"])
    metas = M["new"]
    bykey = collections.defaultdict(list)
    for i, m in enumerate(metas):
        bykey[(m.agent_id, m.rule_group_primary)].append(i)
    frag = np.zeros(len(metas), bool)
    for k, idx in bykey.items():
        idx.sort(key=lambda i: metas[i].start_time)
        for a, b in zip(idx, idx[1:]):
            if metas[b].start_time - metas[a].end_time <= GAP:
                frag[a] = True; frag[b] = True
    e = esc.astype(bool)
    ac = np.array([m.alert_count for m in metas]); sv = np.array([m.max_severity for m in metas])
    dur = np.array([(m.end_time - m.start_time).total_seconds() for m in metas])
    r = {"theta": mdl.th, "metas": len(metas), "escalated": int(e.sum()),
         "frag_all_pct": round(100 * frag.mean(), 2), "frag_escalated_pct": round(100 * frag[e].mean(), 2),
         "esc_alert_count_median": float(np.median(ac[e])), "all_alert_count_median": float(np.median(ac)),
         "esc_sev_ge7_pct": round(100 * (sv[e] >= 7).mean(), 2), "esc_duration_median_s": float(np.median(dur[e])),
         "esc_top_groups": collections.Counter(metas[i].rule_group_primary for i in np.where(e)[0]).most_common(6),
         "esc_top_agents": collections.Counter(metas[i].agent_name for i in np.where(e)[0]).most_common(6)}
    # meta K2 yang dieskalasi: apakah alertnya berada di meta K1 yang tidak dieskalasi?
    if cid == "K1":
        k1_alert_esc = {}
        for m, ee in zip(metas, e):
            for a in m.wazuh_alert_ids: k1_alert_esc[a] = bool(ee)
    else:
        n_in_k1_noesc = sum(1 for i in np.where(e)[0] if not any(k1_alert_esc.get(a, False) for a in metas[i].wazuh_alert_ids))
        r["esc_not_escalated_by_k1_pct"] = round(100 * n_in_k1_noesc / max(1, e.sum()), 2)
        # fragmen yang dieskalasi vs fragmen lain dari kunci yang sama
        r["esc_frag_count"] = int((frag & e).sum())
    out[cid] = r
    print(cid, {k: v for k, v in r.items()}, flush=True)
json.dump(out, open("/home/claude/work/cmp/diag_d.json", "w"), indent=1, default=str)
print("DONE")
