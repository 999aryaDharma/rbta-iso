"""Uji A: AIT-ADS (alert Wazuh dari testbed dengan serangan nyata dan label fase serangan).
Per skenario: model dilatih hanya pada periode sebelum serangan pertama (75% reference, 25% calibration),
lalu menilai seluruh periode sesudahnya (test)."""
import sys, json, pickle, time
from collections import defaultdict
from types import SimpleNamespace as NS
import numpy as np, pandas as pd
sys.path.insert(0, "/home/claude/work/cmp")
from core import *
from common import F as FIELDS
from src.contracts.raw_alert import CanonicalRawAlert

LAB = pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/labels.csv")
SCEN = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
COMB = {"K1": COMBOS["K1"], "R2": COMBOS["R2"], "K2": COMBOS["K2"]}
from src.config.domain import CRITICAL_MITRE_TACTICS
N_SEEDS = 0


def single_metas(alerts):  # no aggregation: every alert is its own unit
    return [NS(meta_id=i, wazuh_alert_ids=(a.wazuh_alert_id,), start_time=a.timestamp, end_time=a.timestamp, alert_count=1,
               max_severity=a.rule_level, mitre_tactics_unique=a.mitre_tactics, agent_name=a.agent_name, rule_group_primary=a.rule_group_primary)
            for i, a in enumerate(alerts)]


def agg(kind, alerts):
    return single_metas(alerts) if kind == "none" else aggregate(kind, alerts)


res = {"protocol": "per-scenario model; reference/calibration = alerts before first labelled attack (75/25 by count); test = rest",
       "scenarios": {}, "combos": {c: {"per_scenario": {}} for c in COMB}}
for sc in SCEN:
    d = pickle.load(open(f"{sc}.pkl", "rb"))
    A = [CanonicalRawAlert(**dict(zip(FIELDS, r)), metadata={}) for r in d["rows"]]; mitre = d["mitre"]
    lab = LAB[LAB.scenario == sc]
    t_att = lab.start.min()
    ts = np.array([a.timestamp.timestamp() for a in A])
    benign = [a for a, t in zip(A, ts) if t < t_att]
    nb = len(benign); r_end = int(nb * 0.75)
    parts = {"ref": benign[:r_end], "cal": benign[r_end:], "test": [a for a, t in zip(A, ts) if t >= t_att]}
    lut = {a.wazuh_alert_id: a for a in A}
    tt = np.array([a.timestamp.timestamp() for a in parts["test"]])
    test_days = (tt.max() - tt.min()) / 86400
    phases = []
    for _, p in lab.iterrows():
        inside = {a.wazuh_alert_id for a, t in zip(parts["test"], tt) if p.start <= t <= p.end}
        phases.append({"attack": p.attack, "start": p.start, "end": p.end, "alerts": inside})
    in_any = set().union(*[p["alerts"] for p in phases])
    res["scenarios"][sc] = {"alerts": len(A), "ref": len(parts["ref"]), "cal": len(parts["cal"]), "test": len(parts["test"]),
                            "test_days": round(test_days, 2), "phase_alerts": {p["attack"]: len(p["alerts"]) for p in phases},
                            "attack_alerts_total": len(in_any)}
    print(sc, res["scenarios"][sc], flush=True)
    cache = {}
    for cid, (kind, fs, req) in COMB.items():
        if kind not in cache:
            t0 = time.perf_counter(); cache[kind] = {p: agg(kind, parts[p]) for p in parts}; cache[kind + "_sec"] = time.perf_counter() - t0
        M = cache[kind]
        if fs == "enr":
            X = {p: enr_features(M[p]) for p in M}
        else:
            raw = {p: raw_table(M[p], lut, mitre) for p in M}; enc = fit_freq(raw["ref"]); X = {p: encode_raw(raw[p], enc) for p in raw}
        metas = M["test"]
        mdl = Model(X["ref"], X["cal"], 42); dec, esc = decide(mdl.score(X["test"]), mdl.th, metas)
        votes = np.zeros(len(metas))
        for sd in range(N_SEEDS):
            m2 = Model(X["ref"], X["cal"], sd); votes += decide(m2.score(X["test"]), m2.th, metas)[1]
        cons = esc
        st = np.array([m.start_time.timestamp() for m in metas]); en = np.array([getattr(m, "end_time", m.start_time).timestamp() for m in metas])
        def phase_hits(flag):
            out = {}
            for p in phases:
                if not p["alerts"]:
                    continue
                ov = flag & (st <= p["end"]) & (en >= p["start"])
                out[p["attack"]] = bool(ov.any())
            return out
        def precision(flag):
            if flag.sum() == 0:
                return None
            ov = np.zeros(len(metas), bool)
            for p in phases:
                ov |= (st <= p["end"]) & (en >= p["start"])
            return float((flag & ov).sum() / flag.sum())
        cov = lambda flag: len({i for m, f in zip(metas, flag) if f for i in m.wazuh_alert_ids} & in_any)
        mixed = sum(1 for m in metas if any(i in in_any for i in m.wazuh_alert_ids) and any(i not in in_any for i in m.wazuh_alert_ids))
        atk_units = sum(1 for m in metas if any(i in in_any for i in m.wazuh_alert_ids))
        sev10 = np.array([m.max_severity >= 10 for m in metas])
        crit = lambda m: any(t in CRITICAL_MITRE_TACTICS for t in m.mitre_tactics_unique)
        gboth = esc | np.array([m.max_severity >= 13 or (crit(m) and m.max_severity >= 10) for m in metas])
        res["combos"][cid]["per_scenario"][sc] = {
            "units": len(metas), "arr": round(100 * (1 - len(metas) / max(len(parts["test"]), 1)), 2), "theta": mdl.th,
            "escalate": int(esc.sum()), "escalate_per_day": round(esc.sum() / test_days, 2), "escalate_cons": int(cons.sum()),
            "phases_seed42": phase_hits(esc), "phases_cons": phase_hits(cons), "phases_guard": phase_hits(gboth), "escalate_guard": int(gboth.sum()), "precision_guard": precision(gboth), "phases_sev10": phase_hits(sev10),
            "precision_seed42": precision(esc), "precision_cons": precision(cons),
            "attack_alerts_covered_seed42": cov(esc), "attack_alerts_covered_cons": cov(cons),
            "attack_units": atk_units, "attack_units_mixed": mixed, "sev10_units": int(sev10.sum()),
            "aggregate_sec": round(cache[kind + "_sec"], 2)}
        r = res["combos"][cid]["per_scenario"][sc]
        print(sc, cid, {k: r[k] for k in ("units", "escalate", "escalate_cons", "precision_seed42")},
              sum(r["phases_seed42"].values()), "/", len(r["phases_seed42"]), flush=True)
    json.dump(res, open("ait_guard_results.json", "w"), indent=1, default=str)
    del A, lut, parts, cache
print("DONE", flush=True)
