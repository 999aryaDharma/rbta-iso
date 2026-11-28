import json, numpy as np
from collections import Counter, defaultdict
d = json.load(open("ait_eval.json"))
S = d["scenarios"]; days = sum(s["test_days"] for s in S.values()); total_ph = sum(s["phases_with_alerts"] for s in S.values())
test_alerts = sum(s["test_alerts"] for s in S.values()); atk_alerts = sum(s["attack_alerts"] for s in S.values())
print("days", round(days, 2), "phases", total_ph, "test alerts", test_alerts, "attack alerts", atk_alerts)
out = {}
for c, r in d["combos"].items():
    P = r["per_scenario"]
    def agg(key):
        esc = sum(p[key]["escalate"] for p in P.values()); ewa = sum(p[key]["esc_with_attack"] for p in P.values())
        ea = sum(p[key]["esc_alerts"] for p in P.values()); eaa = sum(p[key]["esc_attack_alerts"] for p in P.values())
        ph = sum(len(p[key]["phases_caught"]) for p in P.values())
        prec_a = eaa / ea if ea else 0; rec_a = eaa / atk_alerts
        return {"escalate": esc, "per_day": round(esc / days, 2), "phases": ph, "phase_recall": round(ph / total_ph, 3),
                "precision_meta": round(ewa / esc, 3) if esc else None, "alert_precision": round(prec_a, 3), "alert_recall": round(rec_a, 3),
                "alert_f1": round(2 * prec_a * rec_a / (prec_a + rec_a), 3) if prec_a + rec_a else 0}
    units = sum(p["units"] for p in P.values()); au = sum(p["attack_units"] for p in P.values()); mx = sum(p["attack_units_mixed"] for p in P.values())
    seeds = np.array([p["phases_per_seed"] for p in P.values()]).sum(0)
    o = {"units": units, "arr": round(100 * (1 - units / test_alerts), 2), "base_rate": round(au / units, 3), "attack_units": au,
         "mixed_attack_units": mx, "mixed_pct": round(100 * mx / au, 1) if au else None,
         "seed42": agg("seed42"), "consensus": agg("consensus"), "sev10": agg("sev10"),
         "phases_seed_min": int(seeds.min()), "phases_seed_median": float(np.median(seeds)), "phases_seed_max": int(seeds.max()),
         "per_scenario_phases": {s: f'{len(p["seed42"]["phases_caught"])}/{S[s]["phases_with_alerts"]}' for s, p in P.items()},
         "theta": {s: round(p["theta"], 3) for s, p in P.items()},
         "by_phase": dict(Counter(ph for p in P.values() for ph in p["seed42"]["phases_caught"])),
         "by_phase_sev10": dict(Counter(ph for p in P.values() for ph in p["sev10"]["phases_caught"]))}
    o["lift"] = round(o["seed42"]["precision_meta"] / o["base_rate"], 2) if o["seed42"]["precision_meta"] else None
    out[c] = o
    s42 = o["seed42"]
    print(c, "units", units, "ARR", o["arr"], "| esc", s42["escalate"], s42["per_day"], "/day | phases", s42["phases"], "cons", o["consensus"]["phases"],
          "seeds", o["phases_seed_min"], o["phases_seed_median"], o["phases_seed_max"], "| prec", s42["precision_meta"], "base", o["base_rate"], "lift", o["lift"],
          "| alertP/R/F1", s42["alert_precision"], s42["alert_recall"], s42["alert_f1"], "| mixed", mx, "/", au, o["mixed_pct"], "| sev10", o["sev10"]["phases"], o["sev10"]["per_day"])
    print("    per scen", o["per_scenario_phases"], "theta", o["theta"])
ph_total = Counter()
for s, p in d["combos"]["K1"]["per_scenario"].items():
    pass
json.dump(out, open("ait_eval_summary.json", "w"), indent=1)
# phase type totals
import pandas as pd
LAB = pd.read_csv("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/labels.csv")
print({c: out[c]["by_phase"] for c in out})
print("sev10 on rbta", out["K1"]["by_phase_sev10"], "sev10 on N0", out["N0"]["by_phase_sev10"])
# union / overlap K1 vs sev10 and R2
def caught(c, key="seed42"):
    return {(s, ph) for s, p in d["combos"][c]["per_scenario"].items() for ph in p[key]["phases_caught"]}
k1, r2, n0, sv = caught("K1"), caught("R2"), caught("N0"), caught("K1", "sev10")
print("K1&sev10", len(k1 & sv), "K1-sev10", sorted(k1 - sv), "K1|sev10", len(k1 | sv), "R2>=K1", k1 <= r2, len(r2 - k1), "K1-N0", sorted(k1 - n0), "sev10 N0", len(caught("N0", "sev10")))
