# Komparasi metode (bimbingan 28 Oktober 2026)

Catatan penelitian untuk dosen pembimbing, bukan bagian naskah skripsi.

| Berkas | Isi |
|---|---|
| core.py | Agregasi (RBTA, sesi statis, kontekstual-tetap, fix window), fitur enrichment dan fitur asli, model, Silhouette cepat (eksak) |
| run_instiki.py -> instiki_results.json | 7 kombinasi di partisi test dan dataset validasi INSTIKI, 20 seed, runtime, Silhouette lintas ruang |
| run_synth.py -> synth_results.json, synth_single_rules.json | 100 kejadian multi-tahap + 165 burst dari 33 aturan Wazuh |
| run_synth_guard.py -> synth_guardrail.json | Aturan pengaman level >= 13 dan taktik kritis + level >= 10 |
| load_ait.py, run_ait.py, run_ait_guard.py -> ait_*.json | AIT-ADS (Zenodo 8263181), 8 skenario, model per skenario dari periode sebelum serangan |
| prep_mitre.py | Peta id alert ke teknik MITRE untuk fitur asli |

Kode memakai repo pada commit 16ab574. Path di skrip relatif terhadap root repositori. Data mentah ditaruh di folder data/ dan hasil antara di folder work/, keduanya tidak disertakan di git.
