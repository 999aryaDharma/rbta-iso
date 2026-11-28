"""Canonicalize every AIT-ADS Wazuh alert with the repo canonicalizer and store per scenario."""
import sys, zipfile, json, pickle, collections
sys.path.insert(0, "/home/claude/work/repo"); sys.path.insert(0, "/home/claude/work/exp")
from src.etl.wazuh_canonicalizer import canonicalize_wazuh_alert
from common import F

Z = zipfile.ZipFile("/mnt/user-data/uploads/rbta + iso/.test-tmp/claude/ait_ads.zip")
summary = {}
for sc in ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]:
    rows, mitre, rej, seen, dup = [], {}, collections.Counter(), set(), 0
    hosts = collections.Counter()
    with Z.open(f"{sc}_wazuh.json") as f:
        for line in f:
            e = json.loads(line)
            e["timestamp"] = e.pop("@timestamp")
            try:
                a = canonicalize_wazuh_alert(e)
            except Exception as x:
                rej[type(x).__name__] += 1; continue
            if a.wazuh_alert_id in seen:
                dup += 1; continue
            seen.add(a.wazuh_alert_id)
            rows.append(tuple(getattr(a, k) for k in F))
            mid = e.get("rule", {}).get("mitre", {}).get("id")
            if mid:
                mitre[a.wazuh_alert_id] = mid[0] if isinstance(mid, list) else mid
            hosts[a.agent_id] += 1
    rows.sort(key=lambda r: (r[1], r[0]))
    pickle.dump({"rows": rows, "mitre": mitre}, open(f"{sc}.pkl", "wb"))
    summary[sc] = {"alerts": len(rows), "rejected": dict(rej), "duplicates": dup, "agents": len(hosts),
                   "start": str(rows[0][1]), "end": str(rows[-1][1]), "mitre_alerts": len(mitre)}
    print(sc, summary[sc], flush=True)
json.dump(summary, open("ait_summary.json", "w"), indent=1)
