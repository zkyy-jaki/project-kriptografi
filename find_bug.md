1. Keamanan DB & Dongle: Set permission 0600 pada vault.db dan .
  securevault.key; jangan timpa keyfile dongle milik user lain (cek keyfile
  eksisting atau gunakan penamaan per-user untuk dongle virtual); ubah
  find_valid_dongle agar bisa memfilter berdasarkan user_id tertentu (bukan
  hanya dongle pertama); tambahkan AAD pada AESGCM di core/db.py.
  2. Stabilitas & Anti-Crash: Gunakan enkripsi/hashing berbasis
  chunk/streaming untuk file besar; bungkus operasi DB/JSON/file I/O dengan
  try/except yang tepat; lakukan atomic write (write ke temp file + os.
  replace) untuk chain.json dan .securevault.key; tangkap Argon2Error (bukan
  hanya VerifyMismatchError).
  3. Anti-Hang: Pindahkan operasi berat (Scrypt, Argon2, file I/O, mining,
  kamera, polling dongle) ke background thread; tambahkan timeout (misal 30
  detik) pada capture_faces() serta cv2.waitKey(1) setelah cv2.
  destroyAllWindows(); batasi panjang maksimum input & ukuran .securevault.
  key.
  4. Integritas Blockchain: Validasi struktur & aturan bisnis lengkap di
  blockchain.validate(), panggil validate() sebelum mutasi, dan pertimbangkan
  tanda tangan digital per-user jika ingin mencegah pemalsuan lokal.

di text aku input A 2000 charakter apknya crash, di batesin aja max berapa char yang bisa di handle

sama ui di bagian media pas biometrik verified nya hilangkan tampilan pathnya agar tampilan clear, lalu untuk design coba cek lagi agar tidak ai slop , untuk mode proyektor itu saya masih belum paham