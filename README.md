# Rule-Based Temporal Aggregation dan Isolation Forest untuk Mitigasi Alert Fatigue pada SIEM Wazuh

Repositori ini berisi kode, model yang dibekukan, dan artefak hasil eksekusi untuk skripsi berikut.

| | |
| --- | --- |
| Judul | Rule-Based Temporal Aggregation dan Isolation Forest untuk Mitigasi Alert Fatigue pada Log Keamanan SIEM Wazuh |
| Penulis | I Made Arya Dharma Wijaya Muliartha (NIM 2301010174) |
| Pembimbing | Ir. I Made Dwi Putra Asana, S.Kom., M.T. dan I Wayan Sudiarsa, S.T., M.Kom. |
| Institusi | Program Studi Informatika, Fakultas Teknologi dan Informatika, Institut Bisnis dan Teknologi Indonesia (INSTIKI), Denpasar |
| Tahun | 2026 |
| Branch penelitian | `prod/final-dashboard-demo` |

## Ringkasan

Wazuh di lingkungan Tim TIK INSTIKI menghasilkan alert dalam jumlah besar yang datang bergelombang. Volume harian biasanya sekitar seribu alert, tetapi pada satu jam tertentu pernah mencapai hampir 200 ribu alert. Kondisi ini membuat analis sulit memilah alert yang perlu ditindaklanjuti (alert fatigue).

Penelitian ini menyusun pipeline dua tahap. Tahap pertama, Rule-Based Temporal Aggregation (RBTA), menggabungkan alert dengan kunci `(agent_id, rule_group_primary)` ke dalam jendela sesi yang ditutup berdasarkan jarak antar-alert. Lebar jendela setiap agen disesuaikan dengan Elastic Time-Window. Hasilnya adalah meta-alert, yaitu unit triase yang tetap menyimpan identitas alert mentahnya. Tahap kedua memberi skor anomali pada tujuh fitur meta-alert dengan Isolation Forest, menetapkan ambang dengan Tukey IQR, lalu memetakan setiap meta-alert ke aksi `ESCALATE`, `DAILY_DIGEST`, atau `SUPPRESS` melalui Decision Matrix.

Metode diuji pada tiga sumber data, yaitu dataset utama INSTIKI, dataset validasi temporal INSTIKI dengan model yang dibekukan, dan AIT Alert Data Set (Landauer dkk., 2023) sebagai data berlabel dari lingkungan lain. Pembanding utamanya adalah jendela tetap berkonteks yang memakai kunci yang sama dengan RBTA.

## Pertanyaan Penelitian

1. Bagaimana merancang dan mengimplementasikan arsitektur agregasi RBTA untuk alert SIEM yang diproses berurutan waktu melalui replay dan dapat tiba tidak berurutan?
2. Bagaimana kinerja RBTA dalam mengelompokkan alert dari kejadian yang sama menjadi satu meta-alert?
3. Bagaimana kinerja Isolation Forest dalam memprioritaskan meta-alert berdasarkan tujuh fitur hasil agregasi RBTA?

## Metode

```text
alert Wazuh (JSONL / Indexer)
  -> standardisasi skema, timestamp UTC
  -> RBTA: bucket (agent_id, rule_group_primary), jendela sesi, Elastic Time-Window per agen,
     batas durasi 60 menit, penyangga pengurut ulang, idle flush
  -> meta-alert
  -> tujuh fitur meta-alert
  -> RobustScaler + Isolation Forest yang dibekukan (200 pohon)
  -> ambang Tukey (Q3 + 1,5 IQR) dan Decision Matrix
  -> ESCALATE / DAILY_DIGEST / SUPPRESS
```

Ketentuan metodologi yang dipegang dalam kode:

- Alert yang valid tidak pernah dibuang karena datang terlambat. Alert yang melewati penyangga digabung jika masih memenuhi syarat atau dijadikan meta-alert tunggal.
- Masukan model tepat tujuh fitur: `max_severity`, `mitre_tactic_count`, `critical_mitre_tactic_present`, `alert_count_log`, `rule_diversity_shannon`, `severity_dispersion`, dan `agent_criticality`.
- Isolation Forest dilatih tanpa label pada partisi reference. Ambang dan kalibrasi skor ditetapkan pada partisi calibration. Partisi test dan seluruh validasi dinilai dengan model yang dibekukan tanpa pelatihan ulang.
- Skor anomali bukan label serangan. Keputusan prioritas diambil oleh ambang dan Decision Matrix di luar model.

Spesifikasi lengkap ada di [`docs/research-spec/`](docs/research-spec/00-SOURCE-OF-TRUTH.md).

## Data

| Dataset | Periode | Ukuran | Peran |
| --- | --- | --- | --- |
| Dataset utama INSTIKI | 10 Mei 2025 sampai 1 April 2026 | 1.430.776 alert, 8 agen | Pelatihan, kalibrasi, dan pengujian dengan pembagian kronologis 60/20/20 |
| Dataset validasi INSTIKI | 2 April sampai 20 Agustus 2026 | 2.900.026 alert dari 131 berkas harian | Validasi temporal dengan model yang dibekukan |
| AIT Alert Data Set | Delapan skenario uji coba (2022) | 2.600.263 alert Wazuh, 68 fase serangan beralert | Validasi eksternal berlabel |

Data mentah INSTIKI tidak disertakan karena berisi log keamanan infrastruktur kampus. Identitas dataset validasi dicatat dengan hash SHA-256 gabungan `9c6c5dcd...3c8990` pada [`new_corpus_provenance.json`](docs/thesis/hasil-run-20261001/new_corpus_provenance.json). Berkas skor per meta-alert (`meta_alerts_scored.csv` dan `new_meta_alerts_scored.csv`) juga tidak dipublikasikan dan dapat diminta kepada penulis untuk keperluan verifikasi. AIT Alert Data Set tersedia secara terbuka di Zenodo (record 8263181).

## Hasil Utama

| Pengujian | Hasil |
| --- | --- |
| Agregasi pada partisi test | 286.156 alert menjadi 16.003 meta-alert (ARR 94,41%) tanpa mencampur agen atau rule group |
| Prioritisasi pada partisi test | 22 meta-alert dieskalasi (0,14%). Silhouette partisi prioritas 0,497, lebih tinggi daripada seluruh 100 partisi acak (p = 0,0099) |
| Validasi temporal | ARR 99,22%. Beban eskalasi 34,27 per hari, 2,4 kali lebih kecil daripada jendela tetap berkonteks (82,81 per hari) |
| AIT Alert Data Set | RBTA mendeteksi 37 dari 68 fase dengan 11,04 eskalasi per hari. Presisi meta-alert 29,2% terhadap presisi acak 8,8% (lift 3,32). Jendela tetap berkonteks mendeteksi 41 fase dengan 25,49 eskalasi per hari |
| Ketahanan dan latensi | Tidak ada alert yang hilang pada keterlambatan sampai 600 detik. Dengan idle flush, meta-alert yang dieskalasi keluar paling lambat 25,6 menit setelah alert terakhirnya |

ARR mengukur pengurangan jumlah unit triase, bukan akurasi deteksi. Silhouette hanya menunjukkan bahwa partisi prioritas tidak terbentuk secara acak.

## Keterbatasan

- Data INSTIKI tidak memiliki label serangan, sehingga precision, recall, FPR, dan FNR hanya diukur pada AIT Alert Data Set.
- Kunci RBTA belum dapat memisahkan alert serangan dari aktivitas biasa pada agen dan rule group yang sama. Pada AIT Alert Data Set, 20,1% meta-alert serangan masih tercampur, sedangkan pada jendela tetap berkonteks 8,6%.
- Manfaat Elastic Time-Window belum terbukti. Sebagian besar pengurangan unit triase berasal dari jendela sesi berkunci konteks.
- Fase serangan yang kecil dan berkeparahan rendah cenderung terlewat, dan ambang θ perlu dikalibrasi ulang ketika pola alert berubah.
- Seluruh pengujian memakai replay offline. Latensi ujung ke ujung pada integrasi langsung dengan Wazuh dan Telegram belum diukur.

Daftar lengkap ada pada Subbab Keterbatasan Penelitian di naskah skripsi dan [`docs/KNOWN-LIMITATIONS.md`](docs/KNOWN-LIMITATIONS.md).

## Reproduksi

| Komponen | Nilai |
| --- | --- |
| Commit kode yang dipakai eksekusi | `16ab5741233ff76e5d980f142971fea68e783c12` |
| Hash konfigurasi penelitian (SHA-256) | `85fec2ccde4114fe9da1b4c46a68919761de81a7578314751a2c36bf52044829` |
| Versi model / run | `rbta-if-thesis-v1` / `old_main` |
| `random_state` | 42 |

Artefak hasil eksekusi disimpan di `docs/thesis/`:

| Folder | Isi | Bagian naskah |
| --- | --- | --- |
| [`hasil-run-20261001/`](docs/thesis/hasil-run-20261001/) | Ringkasan JSON run utama dan validasi temporal, model yang dibekukan, skrip run | Subbab 4.1 sampai 4.6 |
| [`hasil-run-20261028-revisi/`](docs/thesis/hasil-run-20261028-revisi/) | Uji kedatangan tidak berurutan, latensi, dan varian fitur | Subbab 4.7 |
| [`hasil-komparasi-20261029/`](docs/thesis/hasil-komparasi-20261029/) | Perbandingan RBTA dengan jendela tetap berkonteks dan validasi AIT Alert Data Set | Subbab 4.4.4, 4.8, 4.9, Lampiran 3 |
| [`lampiran-visualisasi/`](docs/thesis/lampiran-visualisasi/) | Skrip dan gambar visualisasi pendukung | Lampiran 2 |

Skrip run utama dijalankan dari `docs/thesis/hasil-run-20261001/scripts/`:

```bash
python run_old.py      # pipeline penuh dataset utama
python run_new.py      # validasi temporal dengan model yang dibekukan
python old_extra.py    # statistik tambahan
python figures.py      # gambar Bab IV
```

Path di skrip relatif terhadap root repositori. Data mentah ditaruh di folder `data/` dan hasil antara di folder `work/`, keduanya tidak disertakan di git. Orkestrator penelitian di repositori ini juga dapat dijalankan langsung:

```bash
python main.py --input <file-atau-folder-jsonl> --delta-t auto --seed 42
```

Hasilnya ditulis ke `artifacts/research-runs/`. Opsi `--fixture` hanya menjalankan data sintetis untuk smoke test dan tidak dipakai untuk hasil penelitian.

## Struktur Repositori

| Path | Isi |
| --- | --- |
| `src/etl`, `src/ingestion` | Standardisasi alert Wazuh, klien Indexer dan custom API, checkpoint data historis |
| `src/rbta` | Mesin RBTA, keadaan jendela per agen, penyangga pengurut ulang |
| `src/features` | Ekstraksi tujuh fitur meta-alert |
| `src/model` | Pelatihan, registri artefak, pipeline skor, ambang Tukey, Decision Matrix |
| `src/evaluation` | ARR, sensitivitas Δt, ablasi, ketahanan noise, waktu eksekusi, Silhouette |
| `src/research` | Orkestrator penelitian end-to-end |
| `src/runtime`, `src/api` | Layanan live, penyimpanan keadaan (SQLite), bukti alert mentah, API FastAPI, dispatcher Telegram |
| `dashboard/` | Dashboard React, Vite, dan TypeScript |
| `tests/` | Uji unit dan integrasi backend |
| `deploy/` | Deployment produksi di CT Proxmox kampus dan compose lokal |
| `docs/` | Spesifikasi penelitian, runbook deployment, dan artefak skripsi |

## Menjalankan Secara Lokal

Backend (Windows, tanpa Docker):

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"

$env:RBTA_API_KEY = "<token-lokal>"
$env:RBTA_MODEL_VERSION = "rbta-if-v1"
$env:RBTA_MODEL_REGISTRY_DIR = "models"
$env:RBTA_REPLAY_DATA_DIR = "<folder export .jsonl Wazuh>"
$env:RBTA_PORT = "8010"
python -m src.api.server
```

Dashboard:

```powershell
Set-Location dashboard
npm ci
npm run dev -- --host 127.0.0.1
```

Dashboard tersedia di `http://127.0.0.1:5173/dashboard/`. Daftar variabel environment ada di [`.env.example`](.env.example) dan panduan lengkapnya di [`docs/deployment/NATIVE-LOCAL-RUNBOOK.md`](docs/deployment/NATIVE-LOCAL-RUNBOOK.md). Folder `models/` dan dataset tidak disertakan di git. Hanya berkas `.jsonl` dan `.jsonl.gz` yang dibaca dari `RBTA_REPLAY_DATA_DIR`.

Pengujian:

```powershell
python -m pytest -q
Set-Location dashboard
npm run lint
npm run typecheck
npm test
```

Deployment produksi berjalan sebagai satu container di CT Proxmox kampus dengan polling Wazuh Indexer dan notifikasi Telegram. Langkahnya ada di [`deploy/ct/README.md`](deploy/ct/README.md).

## Dokumentasi Lain

- [`docs/research-spec/`](docs/research-spec/00-SOURCE-OF-TRUTH.md): spesifikasi metodologi dan arsitektur
- [`docs/deployment/PROD-HARDENING-RUNBOOK.md`](docs/deployment/PROD-HARDENING-RUNBOOK.md): model skripsi di produksi, environment, dan tag rilis
- [`docs/deployment/LIVE-STATE-RECOVERY.md`](docs/deployment/LIVE-STATE-RECOVERY.md): pemulihan keadaan live dan replay
- [`docs/demo/SIDANG-RUNBOOK.md`](docs/demo/SIDANG-RUNBOOK.md): runbook demo sidang

## Sitasi

```bibtex
@thesis{muliartha2026rbta,
  author  = {{I Made Arya Dharma Wijaya Muliartha}},
  title   = {Rule-Based Temporal Aggregation dan Isolation Forest untuk Mitigasi Alert Fatigue pada Log Keamanan SIEM Wazuh},
  type    = {Skripsi},
  school  = {Institut Bisnis dan Teknologi Indonesia},
  address = {Denpasar},
  year    = {2026}
}
```

Dataset validasi eksternal:

- Landauer, M., Skopik, F., dan Wurzenberger, M. 2023. AIT Alert Data Set (Versi 1). Zenodo. https://doi.org/10.5281/zenodo.8263181
- Landauer, M., Skopik, F., dan Wurzenberger, M. 2024. Introducing a New Alert Data Set for Multi-Step Attack Analysis. Proceedings of the 17th Cyber Security Experimentation and Test Workshop (CSET '24), 41-53. https://doi.org/10.1145/3675741.3675748
