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


from src.config.domain import CRITICAL_MITRE_TACTICS
def guard(metas, rule):
    crit = lambda m: any(t in CRITICAL_MITRE_TACTICS for t in m.mitre_tactics_unique)
    if rule == "none": return np.zeros(len(metas), bool)
    if rule == "sev13": return np.array([m.max_severity >= 13 for m in metas])
    if rule == "crit10": return np.array([crit(m) and m.max_severity >= 10 for m in metas])
    return np.array([m.max_severity >= 13 or (crit(m) and m.max_severity >= 10) for m in metas])
out = {}
for cid in ("K1", "K2", "R1", "R2", "K3"):
    kind, fs, _ = COMBOS[cid]
    Mk = {p: aggregate(kind, A) for p, A in (("ref", R), ("cal", C), ("test", S), ("clean", T))}
    if fs == "enr":
        X = {p: enr_features(Mk[p]) for p in Mk}
    else:
        raw = {p: raw_table(Mk[p], lut if p != "clean" else lut, mitre) for p in Mk}; enc = fit_freq(raw["ref"]); X = {p: encode_raw(raw[p], enc) for p in raw}
    mdl = Model(X["ref"], X["cal"], 42)
    _, esc = decide(mdl.score(X["test"]), mdl.th, Mk["test"]); _, escc = decide(mdl.score(X["clean"]), mdl.th, Mk["clean"])
    r = {}
    for g in ("none", "sev13", "crit10", "both"):
        e = esc | guard(Mk["test"], g); ec = escc | guard(Mk["clean"], g)
        hit = set()
        for m, f in zip(Mk["test"], e):
            if f:
                hit |= {truth[a] for a in m.wazuh_alert_ids if a in truth}
        r[g] = {"multi": sum(1 for k in hit if k.startswith("multi")), "single": sum(1 for k in hit if k.startswith("single")),
                "clean_test_escalate": int(ec.sum())}
    out[cid] = r; print(cid, r, flush=True)
json.dump(out, open("synth_guardrail.json", "w"), indent=1)
print("DONE", flush=True)
