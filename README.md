# SecureVault

Aplikasi workbench kriptografi lokal untuk proteksi teks, berkas, catatan database, steganografi gambar, autentikasi dua faktor berbasis dongle dan biometrik wajah, serta buku besar aset berbasis blockchain. Seluruh operasi kriptografi dan penyimpanan data berjalan secara lokal tanpa server eksternal.

---

## Ringkasan Arsitektur

SecureVault memisahkan logika antarmuka dari modul kriptografi sehingga **Web Workbench** (`web_app.py`) dan **Aplikasi Desktop** (`app.py`) berbagi implementasi inti serta penyimpanan lokal yang sama.

```
+-----------------------------------------------------------------------+
|  Lapis Antarmuka                                                      |
|  - Web Workbench (web/index.html, app.js, styles.css) via FastAPI     |
|  - Aplikasi Desktop (app.py) via CustomTkinter + background thread    |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|  Lapis Inti (core/)                                                   |
|  auth.py | dongle.py | biometric.py | text_crypto.py | file_crypto.py |
|  db.py   | stego.py  | blockchain.py| fs_utils.py                     |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|  Penyimpanan Lokal (data/)                                            |
|  - data/vault.db         (SQLite WAL, permission 0600)                |
|  - data/chain.json       (Buku besar blockchain, atomic write)        |
|  - data/virtual_dongle/  (Keyfile dongle virtual per-user, mode 0600) |
+-----------------------------------------------------------------------+
```

---

## Modul dan Spesifikasi Kriptografi

### 1. Autentikasi, Derivasi Kunci, dan Identitas (`core/auth.py`)
- **Password Hashing:** `Argon2id` (`argon2-cffi`) dengan *salt* otomatis untuk verifikasi kredensial login.
- **Derivasi Vault Key:** `Scrypt` (`N=2^15`, `r=8`, `p=1`, `length=32`) menurunkan `vault_key` langsung di RAM dari password dan `kdf_salt` 16-byte. `vault_key` tidak pernah ditulis ke disk maupun dikirim ke browser.
- **Kunci Tanda Tangan:** Setiap akun memiliki pasangan kunci `Ed25519`. Kunci privat (`sign_priv_enc`) disimpan terenkripsi dengan `AES-256-GCM` memakai `vault_key` dan AAD `users:{user_id}:sign_priv`.

### 2. Dongle dan Biometrik Wajah 2FA (`core/dongle.py`, `core/biometric.py`)
- **Pengikatan Kunci Hardware:** Dongle (flashdisk USB atau folder virtual `data/virtual_dongle/`) menyimpan token acak 32-byte di `.securevault.key` (USB fisik) atau `.securevault.<user_id>.key` (virtual).
- **Pemisahan Kunci HKDF-SHA256:** Token dongle diturunkan menjadi tiga kunci independen berdasarkan konteks `info`:
  - `sv-auth`: bukti keaslian dongle yang dicocokkan secara *constant-time* (`hmac.compare_digest`).
  - `sv-wrap`: membungkus `vault_key` dengan `AES-256-GCM` + AAD di tabel `dongles`.
  - `sv-face`: mengenkripsi model wajah di tabel `dongles`.
- **Biometrik Wajah:** Deteksi menggunakan OpenCV `Haar Cascade` (`haarcascade_frontalface_default.xml`), normalisasi `120x120` (*Gaussian blur* + `CLAHE`), dan pengenalan memakai `LBPH` (`radius=1`, `neighbors=8`, grid `8x8`). Tanpa dongle yang sah, model wajah tidak dapat didekripsi dan `vault_key` tetap terkunci.

### 3. Super Enkripsi Teks (`core/text_crypto.py`)
Pipeline tiga lapis yang memadukan cipher klasik dan modern dengan kunci turunan `Scrypt` (`N=2^14`, output `48` byte: `32 B` AES, `8 B` Vigenere, `8 B` Transposisi):
1. **Vigenere Byte:** Pergeseran per-byte dalam modulo `256`.
2. **Transposisi Kolom:** Permutasi posisi byte berdasarkan urutan nilai kunci 8-byte.
3. **AES-256-GCM:** Enkripsi terautentikasi dengan nonce 12-byte acak dan authentication tag 16-byte, dikemas sebagai token Base64 (`salt + nonce + ciphertext + tag`).
- Batas input: `1.000` karakter plaintext, `6.000` karakter token dekripsi, `256` karakter passphrase.

### 4. Enkripsi File Streaming (`core/file_crypto.py`)
- Menggunakan **ChaCha20-Poly1305** dengan kunci `Scrypt` (`N=2^15`, `length=32`).
- **Format `SVF2`:** Header 36-byte (`MAGIC "SVF2"` 4 B + `salt` 16 B + `base_nonce` 12 B + `chunk_size` 4 B), diikuti aliran blok `[ct_len(4B) + ciphertext]` per *chunk* `64 KiB`.
- Setiap *chunk* memakai nonce unik (`base_nonce XOR index`) dan AAD (`SVF2 + index + is_final`) untuk mencegah pemotongan file maupun penukaran urutan blok.
- Tetap mendukung dekripsi format lama `SVF1`.

### 5. Catatan Terenkripsi SQLite (`core/db.py`)
- Menggunakan SQLite mode `WAL` dengan pembatasan akses file `0600`.
- Kolom `title` (maks `200` karakter) dan `body` (maks `4.000` karakter) dienkripsi terpisah dengan `AES-256-GCM` dan nonce acak 12-byte.
- Menerapkan AAD spesifik per pengguna dan kolom (`notes:{user_id}:title` dan `notes:{user_id}:body`) untuk mencegah pemindahan ciphertext antar-kolom atau antar-akun.

### 6. Steganografi Gambar LSB (`core/stego.py`)
- Pesan teks dienkripsi terlebih dahulu menggunakan `text_crypto` sebelum disisipkan ke piksel gambar.
- Header `64 bit` (`MAGIC "SVST"` 4 B + panjang payload 4 B) beserta bit payload disisipkan ke *Least Significant Bit* (LSB) pada channel RGB.
- Output wajib disimpan sebagai **PNG (*lossless*)** agar bit pesan tidak rusak oleh kompresi *lossy*.

### 7. Buku Besar Aset Blockchain (`core/blockchain.py`)
- **Hashing Streaming:** Menghitung `SHA-256` file per *chunk* `64 KiB` tanpa memuat seluruh berkas ke memori.
- **Proof of Work:** Penambangan `nonce` hingga hash blok diawali `0000` (`DIFFICULTY = 4`).
- **Tanda Tangan Digital:** Setiap blok `REGISTER` dan `TRANSFER` ditandatangani dengan kunci privat `Ed25519` pelaku transaksi. `validate()` memverifikasi struktur, urutan indeks, hash blok, `prev_hash`, aturan kepemilikan, dan tanda tangan `Ed25519` sebelum mutasi.

### 8. Utilitas Penyimpanan Aman (`core/fs_utils.py`)
- Penulisan berkas kritis (`vault.db`, `chain.json`, dan keyfile dongle) dilakukan secara atomik (tulis ke file sementara, `fsync`, lalu `os.replace`) dan diberikan izin `0600` secara *best-effort*.

---

## Perbandingan Antarmuka

| Aspek | Web Workbench (`web_app.py`) | Aplikasi Desktop (`app.py`) |
| :--- | :--- | :--- |
| **Antarmuka** | Browser (`HTML/CSS/JS`) via FastAPI & Uvicorn | Native GUI (`CustomTkinter`) |
| **Fokus Penggunaan** | Visualisasi edukasi, inspeksi kriptografi, demo | Penggunaan lokal murni tanpa browser |
| **Akses Berkas** | Streaming upload/download HTTP (maks `100 MB`) | Dialog file disk langsung tanpa HTTP |
| **Kamera Biometrik** | Browser `MediaDevices` API + fallback OpenCV | Jendela OpenCV lokal (timeout `30` detik) |
| **Fitur Khusus** | Inspektor X-Ray, drag-and-drop, Raw BLOB, mode Teks Besar | *Background threading* (`run_bg`) anti-hang |
| **Kompatibilitas Data** | Berbagi `core/`, `vault.db`, `chain.json`, dan dongle | Berbagi `core/`, `vault.db`, `chain.json`, dan dongle |

---

## Instalasi dan Menjalankan Aplikasi

### Prasyarat
- Python `3.10+`
- Webcam (hanya diperlukan jika menguji pendaftaran dan login biometrik wajah)

### Langkah Instalasi

```powershell
# 1. Buat dan aktifkan virtual environment (disarankan)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Pasang seluruh dependensi
pip install -r requirements.txt
```

### Menjalankan Web Workbench

```powershell
python web_app.py
```

Server Uvicorn berjalan di `http://127.0.0.1:8000` dan browser akan terbuka otomatis. Untuk mematikan pembukaan browser otomatis, set `SV_NO_BROWSER=1`.

### Menjalankan Aplikasi Desktop

```powershell
python app.py
```

---

## Struktur Direktori

```
securevault/
├── app.py                  # Antarmuka desktop CustomTkinter
├── web_app.py              # Backend FastAPI dan bridge API ke core/
├── requirements.txt        # Daftar dependensi Python
├── core/
│   ├── auth.py             # Argon2id, Scrypt KDF, manajemen sesi & kunci Ed25519
│   ├── biometric.py        # Deteksi wajah Haar Cascade dan pengenalan LBPH
│   ├── blockchain.py       # Hash chain SHA-256, PoW, tanda tangan Ed25519, validasi
│   ├── db.py               # SQLite WAL + enkripsi kolom AES-256-GCM + AAD
│   ├── dongle.py           # USB / virtual dongle dan derivasi kunci HKDF-SHA256
│   ├── file_crypto.py      # Enkripsi file streaming ChaCha20-Poly1305 (SVF2/SVF1)
│   ├── fs_utils.py         # Atomic write dan pembatasan permission file
│   ├── stego.py            # Steganografi LSB-PNG dengan header SVST
│   ├── text_crypto.py      # Super enkripsi Vigenere -> Transposisi -> AES-256-GCM
│   └── haarcascade_frontalface_default.xml
├── web/
│   ├── index.html          # Struktur antarmuka Web Workbench & modal kamera
│   ├── app.js              # Logika frontend, X-Ray, drag-and-drop, kamera browser
│   └── styles.css          # Tema gelap, layout responsif, mode proyektor (Teks besar)
└── data/                   # Dibuat otomatis saat runtime (diabaikan oleh git)
    ├── vault.db
    ├── chain.json
    └── virtual_dongle/
```

---

## Konfigurasi Environment Variable

| Variabel | Default | Fungsi |
| :--- | :--- | :--- |
| `PORT` | `8000` | Port HTTP untuk server FastAPI pada `web_app.py` |
| `SV_NO_BROWSER` | unset | Set ke `1` agar `web_app.py` tidak membuka browser otomatis |
| `SV_FACE_THRESHOLD` | `85.0` | Ambang batas jarak LBPH (nilai lebih kecil berarti lebih ketat) |
| `SV_DONGLE_DIRS` | unset | Daftar direktori dongle tambahan untuk pengujian tanpa USB fisik |

---

## Ruang Lingkup dan Batasan Teknis

- **Buku Besar Lokal:** `chain.json` beroperasi sebagai ledger integritas di satu perangkat lokal, bukan jaringan P2P terdistribusi multi-node.
- **Simulasi Dongle:** Fitur *Dongle Virtual* menyimpan file kunci di `data/virtual_dongle/` sebagai pengganti flashdisk USB saat pengujian atau demonstrasi.
- **Sensitivitas Biometrik:** Performa LBPH pada OpenCV bergantung pada pencahayaan ruangan, sudut kamera, dan konsistensi posisi wajah saat perekaman maupun verifikasi.
- **Permission Berkas di Windows:** Penerapan permission `0600` via `os.chmod` berjalan penuh di sistem POSIX/Linux dan bersifat *best-effort* pada Windows atau partisi FAT32.
- **Batas Unggahan Web:** Web Workbench membatasi unggahan file hingga `100 MB` dan gambar steganografi hingga `20 MB`.
