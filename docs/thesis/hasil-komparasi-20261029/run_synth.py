"""Uji B: data sintetis dari aturan Wazuh disisipkan ke partisi test INSTIKI, dinilai dengan model beku tiap kombinasi."""
import json, random, pickle
from collections import defaultdict
from datetime import timedelta
import numpy as np, pandas as pd
from core import *
from common import load
from src.contracts.raw_alert import CanonicalRawAlert

R, C, T = (load(f"/home/claude/work/exp/{k}.pkl") for k in ("ref", "cal", "test"))
mitre = pickle.load(open("mitre_id.pkl", "rb"))
tmpl = {}
for a in R + C + T:
    tmpl.setdefault(a.rule_id, a)
agents = sorted({(a.agent_id, a.agent_name, a.agent_criticality) for a in T})

MULTI = {"S1_kompromi_ssh": [("5760", 10), ("5763", 1), ("5712", 1), ("5715", 1), ("5402", 1)],
         "S2_serangan_web": [("31104", 5), ("31164", 3), ("31153", 2), ("100103", 1)],
         "S3_dugaan_webshell": [("500554", 1), ("550", 1), ("554", 1)],
         "S4_bruteforce": [("5760", 6), ("2502", 1)]}
# Set 2: setiap aturan Wazuh di data dengan level >= 7 dan pemetaan MITRE, dibuat burst 5 alert
rule_set = sorted({a.rule_id for a in R + C + T if a.rule_level >= 7 and a.mitre_tactics})
SINGLE = {f"R_{rid}": [(rid, 5)] for rid in rule_set}

rng = random.Random(7); t0 = T[0].timestamp; span = (T[-1].timestamp - t0).total_seconds()
inj, truth, inst_meta = [], {}, {}
def make(set_name, sid, steps, n_inst):
    for k in range(n_inst):
        ag = rng.choice(agents); start = t0 + timedelta(seconds=rng.uniform(600, span - 600)); off = 0.0; iid = f"{set_name}|{sid}|{k}"
        lv, tac = [], set()
        for rid, cnt in steps:
            tp = tmpl[rid]
            for _ in range(cnt):
                off += rng.uniform(2, 15); aid = f"syn{len(inj)}"
                inj.append(CanonicalRawAlert(wazuh_alert_id=aid, timestamp=start + timedelta(seconds=off), agent_id=ag[0], agent_name=ag[1],
                                             rule_group_primary=tp.rule_group_primary, rule_level=tp.rule_level, rule_id=rid,
                                             mitre_tactics=tp.mitre_tactics, srcip=tp.srcip, agent_criticality=ag[2], metadata={}))
                mitre[aid] = mitre.get(tp.wazuh_alert_id, "none"); truth[aid] = iid; lv.append(tp.rule_level); tac |= set(tp.mitre_tactics)
        inst_meta[iid] = {"max_level": max(lv), "tactics": tac, "agent_crit": ag[2], "n_alerts": sum(c for _, c in steps)}
for sid, st in MULTI.items(): make("multi", sid, st, 25)
for sid, st in SINGLE.items(): make("single", sid, st, 5)
S = sorted(T + inj, key=lambda a: (a.timestamp, a.wazuh_alert_id))
lut = {a.wazuh_alert_id: a for a in R + C + S}
print("rules in set 2:", len(rule_set), "instances", len(inst_meta), "synthetic alerts", len(inj), flush=True)

res = {"rule_set": rule_set, "n_instances": {"multi": 100, "single": 5 * len(rule_set)}, "combos": {}}
cache = {}
for cid, (kind, fs, req) in COMBOS.items():
    if kind not in cache:
        cache[kind] = {p: aggregate(kind, A) for p, A in (("ref", R), ("cal", C), ("test", S))}
    Mk = cache[kind]
    if fs == "enr":
        X = {p: enr_features(Mk[p]) for p in Mk}
    else:
        raw = {p: raw_table(Mk[p], lut, mitre) for p in Mk}; enc = fit_freq(raw["ref"]); X = {p: encode_raw(raw[p], enc) for p in raw}
    metas = Mk["test"]
    mdl = Model(X["ref"], X["cal"], 42); dec, esc = decide(mdl.score(X["test"]), mdl.th, metas)
    votes = np.zeros(len(metas))
    for sd in range(20):
        m2 = Model(X["ref"], X["cal"], sd); votes += decide(m2.score(X["test"]), m2.th, metas)[1]
    cons = votes / 20 >= 0.5
    per = defaultdict(lambda: {"esc": False, "cons": False, "not_suppressed": False, "metas": 0, "mixed": False, "masked_level": False,
                               "tactics_kept": set(), "syn_share": []})
    for i, m in enumerate(metas):
        syn = [a for a in m.wazuh_alert_ids if a in truth]
        if not syn: continue
        insts = {truth[a] for a in syn}
        for iid in insts:
            d = per[iid]; d["metas"] += 1
            d["esc"] |= bool(esc[i]); d["cons"] |= bool(cons[i]); d["not_suppressed"] |= dec[i] in ("CRITICAL", "SUSPICIOUS", "NOISE_HIGH")
            other = len(m.wazuh_alert_ids) - sum(1 for a in syn if truth[a] == iid)
            d["mixed"] |= other > 0
            d["masked_level"] |= m.max_severity > inst_meta[iid]["max_level"]
            d["tactics_kept"] |= set(m.mitre_tactics_unique)
            d["syn_share"].append(sum(1 for a in syn if truth[a] == iid) / len(m.wazuh_alert_ids))
    def summarize(keys):
        keys = list(keys); n = len(keys)
        return {"n": n, "escalated_seed42": int(sum(per[k]["esc"] for k in keys)), "escalated_consensus20": int(sum(per[k]["cons"] for k in keys)),
                "not_suppressed": int(sum(per[k]["not_suppressed"] for k in keys)),
                "mixed_with_other_alerts": int(sum(per[k]["mixed"] for k in keys)),
                "level_masked": int(sum(per[k]["masked_level"] for k in keys)),
                "tactics_fully_kept": int(sum(inst_meta[k]["tactics"] <= per[k]["tactics_kept"] for k in keys)),
                "mean_metas_per_instance": round(float(np.mean([per[k]["metas"] for k in keys])), 2),
                "median_own_share_pct": round(100 * float(np.median([np.mean(per[k]["syn_share"]) for k in keys])), 1)}
    multi_keys = [k for k in inst_meta if k.startswith("multi")]
    single_keys = [k for k in inst_meta if k.startswith("single")]
    r = {"theta": mdl.th, "escalate_total": int(esc.sum()),
         "multi": {sid: summarize(k for k in multi_keys if k.split("|")[1] == sid) for sid in MULTI},
         "multi_total": summarize(multi_keys), "single_total": summarize(single_keys),
         "single_by_crit": {str(c): summarize(k for k in single_keys if inst_meta[k]["agent_crit"] == c) for c in (1, 2, 3, 4)},
         "multi_by_crit": {str(c): summarize(k for k in multi_keys if inst_meta[k]["agent_crit"] == c) for c in (1, 2, 3, 4)},
         "single_per_rule": {sid: summarize(k for k in single_keys if k.split("|")[1] == sid)["escalated_seed42"] for sid in SINGLE}}
    res["combos"][cid] = r
    print(cid, r["multi_total"], r["single_total"], flush=True)
    json.dump(res, open("synth_results.json", "w"), indent=1, default=str)
print("DONE", flush=True)
