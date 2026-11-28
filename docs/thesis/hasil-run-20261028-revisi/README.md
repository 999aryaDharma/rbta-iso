# Uji tambahan revisi skripsi (28 Oktober 2026)

Semua uji memakai commit 16ab5741233f, data yang sama dengan run 1 Okt 2026, dan model beku rbta-if-thesis-v1.

| Skrip | Isi | Hasil | Subbab |
|---|---|---|---|
| prep.py, common.py, loaders.py | Memuat dataset utama dan validasi lewat canonicalizer repo | ref/cal/test/new.pkl (tidak disertakan) | - |
| exp1.py | Ablasi agregasi: RBTA adaptif, sesi statis 5/10/15, kontekstual tumbling | exp1_ablation.json | 4.4.4, 4.6.1 |
| exp2a.py | Ketidakurutan alami (urutan ID Wazuh vs timestamp) | exp2a_natural_disorder.json | 4.7.1 |
| exp2b.py | Uji jitter kedatangan tidak berurutan, kapasitas 50/500 | exp2b_jitter.json | 4.7.1 |
| exp3.py | Latensi emisi dengan/tanpa flush_idle | exp3_latency.json | 4.7.2 |
| exp4.py | 10 seed dan varian fitur (tanpa F7, F2 alternatif) | exp4_if_variants.json | 4.7.3, 4.7.5 |
| exp5.py, exp6.py, diag.py | Diagnosis ketidakstabilan ambang (jumlah pohon, max_samples, pola unik) | exp5_*.json, exp6_*.json | 4.7.3 |
| exp7.py, exp8.py | Konsensus 50 dan 100 seed, test dan validasi | exp7_consensus.json, exp8_consensus100.json | 4.7.3 |
| exp9.py, exp10.py, exp10b.py | Skenario serangan sintetis dan aturan pengaman | exp9_*.json, exp10_*.json | 4.7.4 |
| (inline) | Biaya aturan pengaman di test dan validasi | exp11_guardrail_cost.json | 4.7.6 |
| figs.py | Gambar 4.7 (4 skenario) dan Gambar 4.15 | fig/ | - |

Path di skrip relatif terhadap root repositori. Data mentah ditaruh di folder data/ dan hasil antara di folder work/, keduanya tidak disertakan di git.
