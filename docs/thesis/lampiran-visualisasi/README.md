# Lampiran 2: Visualisasi Pendukung Hasil Bab IV

Skrip `make_figs.py` membuat 11 gambar untuk Lampiran 2 naskah skripsi (mulai v1.4.7).
Skrip hanya membaca berkas hasil eksekusi yang tersimpan, tanpa melatih ulang model dan tanpa data mentah.

    python docs/thesis/lampiran-visualisasi/make_figs.py

| Gambar | Isi | Sumber (relatif ke docs/thesis/) | Melengkapi |
|---|---|---|---|
| L2.1 | Alert, meta-alert, ARR per agen (test) | hasil-run-20261001/meta_alerts_scored.csv | Tabel 4.14 |
| L2.2 | ARR per rule group, 12 terbesar (test) | hasil-run-20261001/meta_alerts_scored.csv | Tabel 4.15 |
| L2.3 | Sebaran ukuran meta-alert (test dan validasi) | meta_alerts_scored.csv, new_meta_alerts_scored.csv | Tabel 4.12 |
| L2.4 | Sebaran tujuh fitur per kelompok keputusan (test) | hasil-run-20261001/meta_alerts_scored.csv | Tabel 4.19 |
| L2.5 | Skor anomali per agen dan ambang θ (test) | hasil-run-20261001/meta_alerts_scored.csv | Subbab 4.5 |
| L2.6 | Meta-alert harian per aksi (test) | hasil-run-20261001/meta_alerts_scored.csv | Tabel 4.22 |
| L2.7 | Sebaran kumulatif fitur, test vs validasi, statistik KS | meta_alerts_scored.csv, new_meta_alerts_scored.csv, new_validation_summary.json | Tabel 4.29 |
| L2.8 | Eskalasi dan digest per agen (validasi) | hasil-run-20261001/new_meta_alerts_scored.csv | Tabel 4.28 |
| L2.9 | Kelompok keputusan K1 vs K2 (INSTIKI) | hasil-komparasi-20261029/instiki_results.json | Subbab 4.8 |
| L2.10 | Skor terbaik fase dikurangi θ (AIT-ADS, K1) | hasil-komparasi-20261029/diag_ait_phases.csv | Subbab 4.9 |
| L2.11 | Eskalasi per hari per skenario, K1 vs K2 (AIT-ADS) | hasil-komparasi-20261029/ait_eval.json | Lampiran 3 |

`sumber_gambar.json` mencatat berkas sumber dan angka kunci setiap gambar.

Gambar L2.1 sampai L2.8 membaca `meta_alerts_scored.csv` dan `new_meta_alerts_scored.csv` di `hasil-run-20261001/`.
Kedua berkas itu tidak dipublikasikan karena berisi rincian log keamanan INSTIKI per meta-alert, dan dapat diminta kepada penulis.
Gambar L2.9 sampai L2.11 dapat dibuat ulang langsung dari berkas di repositori.
