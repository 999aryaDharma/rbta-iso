# Catatan Sinkronisasi Naskah (Bab I–III) dengan Hasil Run 1 Okt 2026

Angka Bab IV–V diambil dari `old_main/research_summary.json` dan `new_validation_summary.json`. Beberapa bagian Bab I–III perlu disesuaikan agar konsisten:

1. **Jumlah data (3.2.1, 3.3.1):** naskah menulis 1.429.521 alert dan 328 hari. Run ini memakai 1.430.776 alert (semua lolos canonicalizer, 0 duplikat ID) dengan rentang 327 hari kalender. Statistik harian ikut berubah: rerata 4.375,5; median 1.339; Q1 995; Q3 2.919; θ 5.805; 44 hari di atas θ. Tabel 3.1 (10 hari tertinggi) juga sedikit berubah, misalnya 31-01-2026 = 199.890.
2. **Zona waktu puncak (3.3.1):** puncak 194.179 alert terjadi pada 31 Jan 2026 pukul 15:00 **UTC**, yaitu 23:00 WITA, bukan 15:00 WITA.
3. **Tabel 3.1 baris "04-03-2025":** seharusnya 04-03-2026 (2026-03-04).
4. **Evaluasi IF (3.3.6 skenario 4):** naskah menyebut model dijalankan "pada seluruh dataset". Implementasi memakai split kronologis 60/20/20 (reference/calibration/test), dan Silhouette dihitung pada test tanpa refit. Ubah agar sesuai.
5. **contamination="auto" (3.3.5):** jangan ditulis "mengestimasi proporsi anomali". Parameter ini hanya offset internal, sedangkan eskalasi ditentukan oleh Tukey + Decision Matrix.
6. **False Positive Gate:** gunakan `mitre_tactic_count`, bukan `mitre_hit_count`.
7. **Rumusan/tujuan:** teks masih menulis "tiga permasalahan" dan "tiga tujuan", padahal butirnya ada dua.
8. **Sistematika Bab IV (1.6):** masih menyebut "evaluasi ARR serta FPR terhadap benchmark Landauer". FPR tidak diukur karena tidak ada ground truth, jadi hapus FPR.
9. **3.2.1 / Bab III:** tambahkan korpus validasi (2 Apr–20 Agu 2026, 2.900.026 alert setelah 11.690 ID ganda dibuang) sebagai data validasi temporal eksternal.
10. **Pemetaan kekritisan aset:** agen baru `elsa`, `agent-test`, `test-n8n` belum ada di `src/config/domain.py` sehingga mendapat nilai bawaan 1. Kalau mau dipetakan, lakukan sebelum run final dan jalankan ulang. Ini perubahan metode, jadi catat di naskah.

Reproduksi: `run_old.py` → `run_new.py` → `old_extra.py` → `figures.py old|new` → `build_docx.py` (commit kode 16ab574, seed 42).
