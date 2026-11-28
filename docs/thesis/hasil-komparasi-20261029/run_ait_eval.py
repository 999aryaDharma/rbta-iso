"""Validasi eksternal AIT-ADS, satu protokol untuk semua kombinasi.
Per skenario: model dilatih hanya pada periode sebelum serangan pertama (75% reference, 25% calibration), dibekukan,
lalu menilai seluruh periode sesudahnya. Label = rentang waktu fase serangan dari labels.csv.

Metrik:
- insiden (fase) tertangkap: ada >= 1 meta-alert dieskalasi yang MEMUAT alert fase itu (versi ketat)
- presisi meta-alert: eskalasi yang memuat alert serangan / total eskalasi, dibanding tingkat dasar
- P/R/F1 tingkat alert: dihitung pada alert mentah di dalam meta-alert yang dieskalasi
- beban: eskalasi per hari, ARR, pencampuran meta-alert serangan dengan alert non-serangan
- stabilitas: fase tertangkap per seed (20 seed) dan konsensus (>= 50% seed)
"""
import sys, json, pickle, time
from types import SimpleNamespace as NS
import numpy as np, pandas as pd
sys.path.insert(0, "/home/claude/work/cmp")
from core import *
from common import F as FIELDS
from src.contracts.raw_alert import CanonicalRawAlert
from sklearn.ensemble import IsolationForest

LAB = pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/labels.csv")
SCEN = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
COMB = dict(COMBOS); COMB["N0"] = ("none", "raw", False); COMB["K1_1000"] = ("rbta", "enr", False)
N_SEEDS = 20


class Model1000(Model):
    def __init__(self, Xref, Xcal, seed=42):
        self.sc = RobustScaler().fit(Xref)
        self.m = IsolationForest(n_estimators=1000, random_state=seed, n_jobs=-1).fit(self.sc.transform(Xref))
        rc = -self.m.score_samples(self.sc.transform(Xcal)); self.lo, self.hi = float(rc.min()), float(rc.max())
        self.th = compute_tukey_threshold(list((rc - self.lo) / (self.hi - self.lo))).threshold


def single_metas(alerts):
    out = []
    for i, a in enumerate(alerts):
        out.append(NS(meta_id=i, wazuh_alert_ids=(a.wazuh_alert_id,), start_time=a.timestamp, end_time=a.timestamp, alert_count=1,
                      max_severity=a.rule_level, mitre_tactics_unique=a.mitre_tactics, agent_name=a.agent_name, agent_id=a.agent_id,
                      rule_group_primary=a.rule_group_primary))
    return out


def n0_features(alerts):  # 7 enrichment features computed on a single alert
    return pd.DataFrame({"max_severity": [float(a.rule_level) for a in alerts], "mitre_tactic_count": [float(len(a.mitre_tactics)) for a in alerts],
                         "critical_mitre_tactic_present": [1.0 if any(t in CRITICAL_MITRE_TACTICS for t in a.mitre_tactics) else 0.0 for a in alerts],
                         "alert_count_log": np.log1p(1.0), "rule_diversity_shannon": 0.0, "severity_dispersion": 0.0,
                         "agent_criticality": [float(a.agent_criticality) for a in alerts]})[ENR_COLS]


res = {"protocol": __doc__, "scenarios": {}, "combos": {c: {"per_scenario": {}} for c in COMB}}
for sc in SCEN:
    d = pickle.load(open(f"{sc}.pkl", "rb"))
    A = [CanonicalRawAlert(**dict(zip(FIELDS, r)), metadata={}) for r in d["rows"]]; mitre = d["mitre"]
    lab = LAB[LAB.scenario == sc]; t_att = lab.start.min()
    ts = np.array([a.timestamp.timestamp() for a in A])
    benign = [a for a, t in zip(A, ts) if t < t_att]; r_end = int(len(benign) * .75)
    parts = {"ref": benign[:r_end], "cal": benign[r_end:], "test": [a for a, t in zip(A, ts) if t >= t_att]}
    lut = {a.wazuh_alert_id: a for a in A}
    tt = np.array([a.timestamp.timestamp() for a in parts["test"]]); days = (tt.max() - tt.min()) / 86400
    phase_of = {}
    phases = []
    for _, p in lab.iterrows():
        ids = {a.wazuh_alert_id for a, t in zip(parts["test"], tt) if p.start <= t <= p.end}
        if ids:
            phases.append((p.attack, ids))
            for i in ids:
                phase_of.setdefault(i, set()).add(p.attack)
    atk = set(phase_of)
    res["scenarios"][sc] = {"test_alerts": len(parts["test"]), "attack_alerts": len(atk), "phases_with_alerts": len(phases),
                            "test_days": round(days, 3), "ref_alerts": len(parts["ref"]), "cal_alerts": len(parts["cal"])}
    print(sc, res["scenarios"][sc], flush=True)
    cache = {}
    for cid, (kind, fs, req) in COMB.items():
        if kind not in cache:
            t0 = time.perf_counter()
            cache[kind] = {p: (single_metas(parts[p]) if kind == "none" else aggregate(kind, parts[p])) for p in parts}
            cache[kind + "_sec"] = time.perf_counter() - t0
        M = cache[kind]
        if fs == "enr":
            X = {p: enr_features(M[p]) for p in M}
        else:
            raw = {p: raw_table(M[p], lut, mitre) for p in M}; enc = fit_freq(raw["ref"]); X = {p: encode_raw(raw[p], enc) for p in raw}
        metas = M["test"]
        has_atk = np.array([any(i in atk for i in m.wazuh_alert_ids) for m in metas])
        n_atk_in = np.array([sum(1 for i in m.wazuh_alert_ids if i in atk) for m in metas])
        n_all = np.array([len(m.wazuh_alert_ids) for m in metas])
        mixed = int(((n_atk_in > 0) & (n_atk_in < n_all)).sum())
        cls = Model1000 if cid == "K1_1000" else Model

        def evaluate(esc):
            caught = set()
            for m, f in zip(metas, esc):
                if f:
                    for i in m.wazuh_alert_ids:
                        caught |= phase_of.get(i, set())
            tp_alerts = int(n_atk_in[esc].sum()); esc_alerts = int(n_all[esc].sum())
            return {"escalate": int(esc.sum()), "phases_caught": sorted(caught), "esc_with_attack": int((esc & has_atk).sum()),
                    "esc_alerts": esc_alerts, "esc_attack_alerts": tp_alerts}

        mdl = cls(X["ref"], X["cal"], 42); _, esc42 = decide(mdl.score(X["test"]), mdl.th, metas)
        r42 = evaluate(esc42)
        votes = np.zeros(len(metas)); per_seed = []
        for sd in range(N_SEEDS):
            m2 = cls(X["ref"], X["cal"], sd); _, e = decide(m2.score(X["test"]), m2.th, metas); votes += e
            per_seed.append(len(evaluate(e)["phases_caught"]))
        rc = evaluate(votes / N_SEEDS >= 0.5)
        sev10 = evaluate(np.array([m.max_severity >= 10 for m in metas]))
        res["combos"][cid]["per_scenario"][sc] = {"units": len(metas), "attack_units": int(has_atk.sum()), "attack_units_mixed": mixed,
                                                  "theta": mdl.th, "seed42": r42, "consensus": rc, "phases_per_seed": per_seed,
                                                  "sev10": sev10, "aggregate_sec": round(cache[kind + "_sec"], 2)}
        print(sc, cid, len(metas), r42["escalate"], len(r42["phases_caught"]), "/", len(phases), "cons", len(rc["phases_caught"]), flush=True)
    json.dump(res, open("ait_eval.json", "w"), indent=1, default=str)
    del A, lut, parts, cache
print("DONE", flush=True)
