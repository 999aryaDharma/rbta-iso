"""Lean corpus loaders for the thesis research run (no change to repo src).

- Old corpus: preprocessed CSV (rbta_ready_all.csv, May 2025 - Apr 2026)
- New corpus: Wazuh Indexer JSONL export (Apr - Aug 2026)

Both paths go through the SAME repo canonicalizer (src.etl.wazuh_canonicalizer)
so rule_group_primary, agent_criticality, MITRE parsing and UTC normalization are
identical. Heavy metadata (full_log, data) is dropped after canonicalization to
keep memory bounded; it is not used by RBTA, features, or the model.
"""
import gzip, hashlib, json, sys
from collections import Counter
from pathlib import Path

import pandas as pd

from src.contracts.raw_alert import CanonicalRawAlert
from src.etl.wazuh_canonicalizer import canonicalize_wazuh_alert


def _lean(a: CanonicalRawAlert) -> CanonicalRawAlert:
    return CanonicalRawAlert(
        wazuh_alert_id=a.wazuh_alert_id, timestamp=a.timestamp, agent_id=a.agent_id,
        agent_name=a.agent_name, rule_group_primary=a.rule_group_primary,
        rule_level=a.rule_level, rule_id=a.rule_id, mitre_tactics=a.mitre_tactics,
        srcip=a.srcip, agent_criticality=a.agent_criticality, metadata={},
    )


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def load_old_csv(path):
    cols = ["wazuh_alert_id", "timestamp_utc", "agent_id", "agent_name", "rule_level",
            "rule_id", "srcip", "mitre_tactic", "rule_groups_all"]
    df = pd.read_csv(path, usecols=cols, dtype=str, keep_default_na=False, low_memory=False)
    alerts, rejects, seen, dup = [], Counter(), set(), 0
    for r in df.itertuples(index=False):
        try:
            groups = json.loads(r.rule_groups_all) if r.rule_groups_all else []
        except Exception:
            groups = [g.strip() for g in r.rule_groups_all.strip("[]").replace('"', "").split(",")]
        aid = r.agent_id.strip()
        if aid.isdigit():
            aid = aid.zfill(3)
        ev = {
            "id": r.wazuh_alert_id,
            "timestamp": r.timestamp_utc,
            "rule": {"id": r.rule_id, "level": r.rule_level, "groups": groups,
                     "mitre": {"tactic": r.mitre_tactic} if r.mitre_tactic else {}},
            "agent": {"id": aid, "name": r.agent_name},
            "data": {"srcip": r.srcip} if r.srcip else {},
        }
        try:
            a = canonicalize_wazuh_alert(ev)
        except Exception as exc:
            rejects[type(exc).__name__ + ":" + str(exc)[:60]] += 1
            continue
        if a.wazuh_alert_id in seen:
            dup += 1
            continue
        seen.add(a.wazuh_alert_id)
        alerts.append(_lean(a))
    alerts.sort(key=lambda a: (a.timestamp, a.wazuh_alert_id))
    prov = {"source": str(path), "sha256": sha256(path), "rows_read": len(df),
            "valid": len(alerts), "rejected": sum(rejects.values()), "duplicates_dropped": dup,
            "reject_reasons": dict(rejects.most_common(10))}
    return alerts, prov


def load_new_jsonl(directory):
    files = sorted(p for p in Path(directory).iterdir() if p.name.endswith(".jsonl.gz"))
    alerts, rejects, seen, dup, fprov = [], Counter(), set(), 0, []
    for p in files:
        n = 0
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    a = canonicalize_wazuh_alert(json.loads(line))
                except Exception as exc:
                    rejects[type(exc).__name__ + ":" + str(exc)[:60]] += 1
                    continue
                if a.wazuh_alert_id in seen:
                    dup += 1
                    continue
                seen.add(a.wazuh_alert_id)
                alerts.append(_lean(a))
                n += 1
        fprov.append({"name": p.name, "events": n, "sha256": sha256(p)})
    alerts.sort(key=lambda a: (a.timestamp, a.wazuh_alert_id))
    corpus_sha = hashlib.sha256(json.dumps(fprov, sort_keys=True).encode()).hexdigest()
    prov = {"source": str(directory), "file_count": len(files), "valid": len(alerts),
            "rejected": sum(rejects.values()), "duplicates_dropped": dup,
            "reject_reasons": dict(rejects.most_common(10)), "corpus_sha256": corpus_sha,
            "files": fprov}
    return alerts, prov
