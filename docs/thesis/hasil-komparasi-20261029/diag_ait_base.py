"""Tingkat dasar (base rate) presisi AIT: berapa bagian SEMUA unit test yang waktunya beririsan dengan fase serangan.
Presisi eskalasi baru bermakna kalau lebih tinggi dari angka ini. Juga presisi ketat: eskalasi yang benar-benar memuat alert fase."""
import sys, json, pickle
import numpy as np, pandas as pd
sys.path.insert(0, "/home/claude/work/cmp")
from core import *
from common import F as FIELDS
from src.contracts.raw_alert import CanonicalRawAlert
from types import SimpleNamespace as NS

LAB = pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/labels.csv")
SCEN = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]
KINDS = {"K1": "rbta", "K2": "ctx", "K4": "time"}
agg_tot = {c: {"units": 0, "units_overlap": 0, "esc": 0, "esc_overlap": 0, "esc_contains_attack": 0} for c in KINDS}
per = {}
for sc in SCEN:
    d = pickle.load(open(f"{sc}.pkl", "rb"))
    A = [CanonicalRawAlert(**dict(zip(FIELDS, r)), metadata={}) for r in d["rows"]]
    lab = LAB[LAB.scenario == sc]; t_att = lab.start.min()
    ts = np.array([a.timestamp.timestamp() for a in A])
    benign = [a for a, t in zip(A, ts) if t < t_att]; r_end = int(len(benign) * .75)
    test = [a for a, t in zip(A, ts) if t >= t_att]; tt = np.array([a.timestamp.timestamp() for a in test])
    atk = set()
    for _, p in lab.iterrows():
        atk |= {a.wazuh_alert_id for a, t in zip(test, tt) if p.start <= t <= p.end}
    per[sc] = {"test_alerts_in_phase_pct": round(100 * len(atk) / len(test), 2)}
    for cid, kind in KINDS.items():
        M = {p: aggregate(kind, L) for p, L in (("ref", benign[:r_end]), ("cal", benign[r_end:]), ("test", test))}
        X = {p: enr_features(M[p]) for p in M}
        mdl = Model(X["ref"], X["cal"], 42); _, esc = decide(mdl.score(X["test"]), mdl.th, M["test"])
        st = np.array([m.start_time.timestamp() for m in M["test"]]); en = np.array([m.end_time.timestamp() for m in M["test"]])
        ov = np.zeros(len(st), bool)
        for _, p in lab.iterrows():
            ov |= (st <= p.end) & (en >= p.start)
        cont = np.array([any(i in atk for i in m.wazuh_alert_ids) for m in M["test"]])
        g = agg_tot[cid]; g["units"] += len(st); g["units_overlap"] += int(ov.sum()); g["esc"] += int(esc.sum())
        g["esc_overlap"] += int((esc & ov).sum()); g["esc_contains_attack"] += int((esc & cont).sum())
        per[sc][cid] = {"base_rate_overlap": round(float(ov.mean()), 3), "precision_overlap": round(float((esc & ov).sum() / esc.sum()), 3) if esc.any() else None,
                        "base_rate_contains": round(float(cont.mean()), 3), "precision_contains": round(float((esc & cont).sum() / esc.sum()), 3) if esc.any() else None}
        del M, X
    print(sc, per[sc], flush=True)
    del A, test, benign
for c, g in agg_tot.items():
    g["base_rate_overlap"] = round(g["units_overlap"] / g["units"], 3); g["precision_overlap"] = round(g["esc_overlap"] / g["esc"], 3)
    g["precision_contains"] = round(g["esc_contains_attack"] / g["esc"], 3)
print(agg_tot)
json.dump({"per_scenario": per, "pooled": agg_tot}, open("diag_ait_base.json", "w"), indent=1)
print("DONE")
