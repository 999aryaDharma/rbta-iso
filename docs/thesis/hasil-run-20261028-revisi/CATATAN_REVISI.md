# Catatan Revisi Skripsi v1.1.1 ke v1.2

## Perubahan isi utama

1. **Ablasi agregasi diperbaiki (4.4.4, 4.6.1, Tabel 4.12, 4.25, Gambar 4.7).** Ditambah skenario jendela sesi statis. Sekitar 90% keunggulan RBTA atas jendela tetap berkonteks berasal dari jendela sesi (berbasis jarak antar-alert), sekitar 10% dari Elastic Time-Window. Klaim lama "manfaat ETW membesar saat aliran padat" dihapus.
2. **Subbab baru 4.7 Uji Ketahanan Tambahan** (Tabel 4.29 sampai 4.34, Gambar 4.15):
   - 4.7.1 Out-of-order: 0 alert hilang pada 18 kombinasi, identik sampai keterlambatan 60 detik.
   - 4.7.2 Latensi: dengan flush_idle, ESCALATE keluar paling lambat 25,6 menit. Tanpa flush bisa 6 hari.
   - 4.7.3 Stabilitas seed: urutan skor stabil, ambang tidak. Konsensus 50 seed = 17 meta-alert, semuanya termasuk 22 hasil asli.
   - 4.7.4 Skenario serangan sintetis: 78/100 tereskalasi, 96/100 dengan aturan pengaman (F3 = 1 dan max_severity ≥ 10). Semua yang terlewat ada di agen kritikalitas 2 dan 3.
   - 4.7.5 Varian fitur: F2 alternatif hampir tidak mengubah hasil. Tanpa F7 eskalasi melonjak ke 3.097, jadi F7 = konteks profil aset.
   - 4.7.6 Konfigurasi operasional yang disarankan.
3. **Tabel 3.7:** baris elsa dihapus (elsa tidak ada di config run, nilai bawaannya 1). Ditambah kalimat bahwa pemetaan tidak diubah setelah data validasi diterima.
4. **Bab II:** paragraf korelasi bawaan Wazuh (frequency/timeframe), istilah jendela sesi, klaim low-and-slow dibatasi, catatan pemetaan multi-taktik Wazuh, subbab 2.15.6 uji stabilitas dan skenario sintetis.
5. **Bab III:** mekanisme idle flush, alasan kapasitas penyangga 50, peran F7 tanpa arah, catatan F2, skenario keenam pada Tabel 3.11.
6. **Bab I:** bahasa disederhanakan, RM1 diselaraskan dengan batasan (replay), batasan 3 diperjelas, batasan 4 baru (agen uji coba), Manfaat 1 tidak lagi mengklaim "spesifikasi formal".
7. **Abstrak ID/EN, Pembahasan, Keterbatasan (13 sampai 16 baru), Simpulan, Saran** disesuaikan dengan hasil baru.
8. **Referensi:** Ongun dkk. (2021) dihapus (tidak relevan), sitasi Ban dkk. (2021) untuk RobustScaler dihapus, Wazuh (t.t.-b) Rules Syntax ditambah.
9. **Perbaikan kecil:** typo "DIKOSONGKA", kurung kurawal hilang di Kode 4.8, baris F3 di Tabel 4.19, nomor Tabel 4.29 sampai 4.32 lama menjadi 4.35 sampai 4.38.

## Yang perlu dicek sendiri

- Buka di Word, pilih **Yes** saat diminta update fields, lalu Ctrl+A, F9 agar Daftar Isi, Daftar Tabel, Daftar Gambar, dan nomor halaman ikut diperbarui.
- RM1 berubah redaksi ("diproses berurutan waktu melalui replay"). Konfirmasikan ke pembimbing karena RM sudah disetujui saat seminar proposal.
- Format penulis referensi Al-Alshehri Taher (2023) belum bisa saya verifikasi.
- Biodata: dua SD sama-sama tertulis mulai 2011.
- Agen uji (agent-test, test-n8n, DVWA) tidak dibuang dari data. Kalau ingin dibuang, seluruh angka validasi harus di-run ulang.

## Jawaban siap pakai untuk pertanyaan penguji

| Pertanyaan | Jawaban singkat | Bukti |
|---|---|---|
| Apa bukti RBTA tahan out-of-order? | 0 alert hilang pada 18 kombinasi keterlambatan, identik sampai 60 detik | Tabel 4.29 |
| ETW itu sebenarnya menyumbang apa? | Sekitar 10% pengurangan. Sumbangan utama dari jendela sesi | Tabel 4.12 |
| Kalau seed diganti, hasilnya berubah? | Urutan skor stabil (Spearman median 0,988). Ambang sensitif karena 565 pola unik. Konsensus 17 inti, semua termasuk 22 | Tabel 4.31, Gambar 4.15 |
| Bagaimana dengan false negative? | Tidak ada meta-alert sev ≥ 7 yang ditekan. Sintetis 78/100, 96/100 dengan pengaman | Tabel 4.32 |
| Kenapa aset kritis tidak diprioritaskan? | F7 bekerja sebagai konteks, bukan bobot. Diakui, dan diusulkan bobot di luar IF | 4.7.5, Saran |
| Kapan meta-alert sampai ke analis? | Paling lambat 25,6 menit dari sisi algoritma dengan idle flush | Tabel 4.30 |
| Kenapa tidak pakai korelasi Wazuh? | Korelasi Wazuh menambah alert, ditulis per pola, tanpa prioritas | 2.6 |
| IF lebih baik dari aturan sederhana? | Belum terbukti dengan Silhouette. Aturan sev ≥ 10 menangkap 100/100 tapi 43 eskalasi/hari, IF+pengaman 96/100 dengan 0,66/hari | Tabel 4.24, 4.32 |
