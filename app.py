import copy
import os
import threading
from tkinter import filedialog, messagebox

import customtkinter as ctk
from cryptography.exceptions import InvalidTag

from core import auth, blockchain, db, dongle, file_crypto, stego, text_crypto

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def set_text(box, text, readonly=False):
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", text)
    if readonly:
        box.configure(state="disabled")


def run_bg(widget, fn, on_ok=None, on_err=None, busy_widgets=()):
    """Jalankan operasi berat di background thread agar UI Tkinter tidak hang."""
    for w in busy_widgets:
        try:
            w.configure(state="disabled")
        except Exception:
            pass

    def _restore():
        for w in busy_widgets:
            try:
                if w.winfo_exists():
                    w.configure(state="normal")
            except Exception:
                pass

    def _worker():
        try:
            res = fn()
        except Exception as exc:
            def _finish_err(e=exc):
                if not widget.winfo_exists():
                    return
                _restore()
                if on_err:
                    on_err(e)
            try:
                widget.after(0, _finish_err)
            except Exception:
                pass
            return

        def _finish_ok(r=res):
            if not widget.winfo_exists():
                return
            _restore()
            if on_ok:
                on_ok(r)
        try:
            widget.after(0, _finish_ok)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


# ======================================================== LOGIN ========================================================
class LoginFrame(ctk.CTkFrame):
    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self._job = None
        self._polling = False
        ctk.CTkLabel(self, text="SecureVault", font=("Arial", 28, "bold")).pack(pady=(40, 16))
        self.user = ctk.CTkEntry(self, placeholder_text="Username", width=280)
        self.user.pack(pady=6)
        self.pw = ctk.CTkEntry(self, placeholder_text="Password", show="*", width=280)
        self.pw.pack(pady=6)
        self.login_btn = ctk.CTkButton(self, text="Login", width=280, command=self.do_login)
        self.login_btn.pack(pady=(14, 6))
        self.reg_btn = ctk.CTkButton(self, text="Register", width=280, fg_color="gray30", command=self.do_register)
        self.reg_btn.pack()

        ctk.CTkLabel(self, text="— atau —", text_color="gray").pack(pady=(14, 4))
        self.dongle_lbl = ctk.CTkLabel(self, text="Dongle: mencari...", text_color="gray")
        self.dongle_lbl.pack()
        self._dongle_user_map = {}
        self.dongle_picker = ctk.CTkOptionMenu(self, values=["(tidak ada)"], width=280)
        self.vdongle_btn = ctk.CTkButton(self, text="Colok Dongle Virtual", width=280,
                                          fg_color="gray30", command=self.toggle_virtual_dongle)
        self.vdongle_btn.pack(pady=(6, 4))
        self.bio_btn = ctk.CTkButton(self, text="Login Biometrik (butuh dongle)", width=280,
                                     state="disabled", command=self.do_biometric)
        self.bio_btn.pack(pady=4)
        self.status = ctk.CTkLabel(self, text="", wraplength=480)
        self.status.pack(pady=10)
        self._poll()

    def toggle_virtual_dongle(self):
        dongle.set_virtual_plugged(not dongle.is_virtual_plugged())
        self._trigger_dongle_scan()

    def _apply_dongle_ui(self, found_list):
        if dongle.is_virtual_plugged():
            self.vdongle_btn.configure(text="Cabut Dongle Virtual", fg_color="#1f6aa5")
        else:
            self.vdongle_btn.configure(text="Colok Dongle Virtual", fg_color="gray30")

        if found_list:
            prev_choice = self.dongle_picker.get()
            self._dongle_user_map = {}
            labels = []
            for user, _tok, mount in found_list:
                kind = "Dongle Virtual" if dongle.is_virtual_mount(mount) else "USB Dongle"
                lbl = f"{user['username']} ({kind})"
                self._dongle_user_map[lbl] = user["id"]
                labels.append(lbl)

            if len(labels) > 1:
                self.dongle_picker.configure(values=labels)
                self.dongle_picker.set(prev_choice if prev_choice in labels else labels[0])
                if not self.dongle_picker.winfo_ismapped():
                    self.dongle_picker.pack(after=self.dongle_lbl, pady=(4, 2))
                self.dongle_lbl.configure(
                    text=f"{len(labels)} akun dongle terdeteksi — pilih akun:",
                    text_color="lightgreen",
                )
            else:
                if self.dongle_picker.winfo_ismapped():
                    self.dongle_picker.pack_forget()
                self.dongle_picker.configure(values=labels)
                self.dongle_picker.set(labels[0])
                self.dongle_lbl.configure(
                    text=f"Dongle terdeteksi: {labels[0]}",
                    text_color="lightgreen",
                )
            self.bio_btn.configure(state="normal")
        elif dongle.is_virtual_plugged():
            self._dongle_user_map = {}
            if self.dongle_picker.winfo_ismapped():
                self.dongle_picker.pack_forget()
            self.dongle_lbl.configure(
                text="Dongle Virtual tercolok (belum didaftarkan di tab Keamanan)",
                text_color="#f0c040",
            )
            self.bio_btn.configure(state="disabled")
        else:
            self._dongle_user_map = {}
            if self.dongle_picker.winfo_ismapped():
                self.dongle_picker.pack_forget()
            self.dongle_lbl.configure(text="Dongle tidak ditemukan", text_color="gray")
            self.bio_btn.configure(state="disabled")

    def _trigger_dongle_scan(self):
        if self._polling:
            return
        self._polling = True

        def _done(found_list):
            self._polling = False
            self._apply_dongle_ui(found_list)

        def _fail(_e):
            self._polling = False

        run_bg(self, dongle.list_valid_dongles, on_ok=_done, on_err=_fail)

    def _poll(self):
        try:
            if not self.winfo_exists():
                return
            self._trigger_dongle_scan()
        except Exception:
            pass
        finally:
            try:
                if self.winfo_exists():
                    self._job = self.after(2000, self._poll)
            except Exception:
                pass

    def destroy(self):
        if self._job:
            try:
                self.after_cancel(self._job)
            except Exception:
                pass
        super().destroy()

    def _err(self, msg):
        self.status.configure(text=msg, text_color="tomato")

    def do_login(self):
        username = self.user.get()
        password = self.pw.get()
        self.status.configure(text="Memverifikasi...", text_color="gray")

        def _task():
            session = auth.login(username, password)
            if db.get_dongle(session.user_id):
                found = dongle.find_valid_dongle(user_id=session.user_id)
                if not found:
                    raise ValueError(
                        "Akun ini terkunci dongle! Colokkan flashdisk dongle atau klik 'Colok Dongle Virtual'."
                    )
            return session

        def _ok(session):
            self.app.session = session
            self.app.show_main()

        run_bg(
            self,
            _task,
            on_ok=_ok,
            on_err=lambda e: self._err(str(e) or type(e).__name__),
            busy_widgets=(self.login_btn, self.reg_btn),
        )

    def do_register(self):
        username = self.user.get()
        password = self.pw.get()
        self.status.configure(text="Mendaftarkan akun...", text_color="gray")

        run_bg(
            self,
            lambda: auth.register(username, password),
            on_ok=lambda _: self.status.configure(text="Register berhasil, silakan login", text_color="lightgreen"),
            on_err=lambda e: self._err(str(e) or type(e).__name__),
            busy_widgets=(self.login_btn, self.reg_btn),
        )

    def do_biometric(self):
        selected_uid = self._dongle_user_map.get(self.dongle_picker.get())
        self.status.configure(text="Menghadap kamera...", text_color="gray")

        def _task():
            found = dongle.find_valid_dongle(user_id=selected_uid)
            if not found:
                raise ValueError("Dongle tidak valid / tidak ada")
            user, token = found
            rec = db.get_dongle(user["id"])
            if not rec or not rec["face_model"]:
                raise ValueError("Wajah belum didaftarkan (tab Keamanan setelah login)")
            try:
                from core import biometric
            except ImportError as e:
                raise ImportError("OpenCV belum terpasang (pip install opencv-contrib-python)") from e
            try:
                model = dongle.decrypt_blob(token, "face", rec["face_model"])
            except InvalidTag as e:
                raise ValueError("Biometrik gagal: token dongle tidak cocok dengan data tersimpan") from e
            ok, score = biometric.verify_face(model)
            if not ok:
                raise ValueError(
                    f"Wajah tidak cocok (jarak {score:.1f}, maks {biometric.CONF_THRESHOLD:.0f} - makin kecil makin mirip)"
                )
            try:
                vault_key = dongle.decrypt_blob(token, "wrap", rec["wrapped_key"])
            except InvalidTag as e:
                raise ValueError("Biometrik gagal: kunci vault tidak bisa dibuka dengan dongle ini") from e
            return auth.Session(user["id"], user["username"], vault_key)

        def _ok(session):
            self.app.session = session
            self.app.show_main()

        run_bg(
            self,
            _task,
            on_ok=_ok,
            on_err=lambda e: self._err(f"Biometrik gagal: {e or type(e).__name__}"),
            busy_widgets=(self.bio_btn, self.login_btn),
        )


# ======================================================== MAIN ========================================================
class MainFrame(ctk.CTkFrame):
    def __init__(self, app):
        super().__init__(app)
        self.app = app
        s = app.session
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x")
        ctk.CTkLabel(top, text=f"Halo, {s.username}", font=("Arial", 16, "bold")).pack(side="left")
        ctk.CTkButton(top, text="Logout", width=80, command=app.logout).pack(side="right")

        tabs = ctk.CTkTabview(self)
        tabs.pack(fill="both", expand=True, pady=10)
        self._text_tab(tabs.add("Teks"))
        self._file_tab(tabs.add("File"))
        self._notes_tab(tabs.add("Catatan (DB)"))
        self._image_tab(tabs.add("Gambar"))
        self._asset_tab(tabs.add("Aset"))
        self._security_tab(tabs.add("Keamanan"))

    # ---------------- Teks: super enkripsi ----------------
    def _text_tab(self, t):
        self.t_pass = ctk.CTkEntry(t, placeholder_text="Passphrase", show="*")
        self.t_pass.pack(fill="x", pady=4)
        self.t_counter = ctk.CTkLabel(
            t,
            text=f"0 / {text_crypto.MAX_PLAINTEXT_CHARS} karakter (enkripsi) · maks {text_crypto.MAX_TOKEN_CHARS} (token dekripsi)",
            text_color="gray",
            anchor="e",
        )
        self.t_counter.pack(fill="x")
        self.t_in = ctk.CTkTextbox(t, height=110, wrap="char")
        self.t_in.pack(fill="x", pady=4)
        self.t_in.bind("<KeyRelease>", self._update_text_counter)
        row = ctk.CTkFrame(t, fg_color="transparent")
        row.pack(pady=4)
        self.t_enc_btn = ctk.CTkButton(row, text="Enkripsi", command=lambda: self._run_text(text_crypto.encrypt_text, is_enc=True))
        self.t_enc_btn.pack(side="left", padx=4)
        self.t_dec_btn = ctk.CTkButton(row, text="Dekripsi", command=lambda: self._run_text(text_crypto.decrypt_text, is_enc=False))
        self.t_dec_btn.pack(side="left", padx=4)
        self.t_out = ctk.CTkTextbox(t, height=110, wrap="char")
        self.t_out.pack(fill="x", pady=4)
        self.t_status = ctk.CTkLabel(t, text="", text_color="gray")
        self.t_status.pack(pady=2)

    def _update_text_counter(self, _event=None):
        n = len(self.t_in.get("1.0", "end-1c"))
        over = n > text_crypto.MAX_PLAINTEXT_CHARS
        self.t_counter.configure(
            text=f"{n} / {text_crypto.MAX_PLAINTEXT_CHARS} karakter (enkripsi) · maks {text_crypto.MAX_TOKEN_CHARS} (token dekripsi)",
            text_color="tomato" if over else "gray",
        )

    def _run_text(self, fn, is_enc=True):
        passphrase = self.t_pass.get()
        if not passphrase:
            return messagebox.showwarning("Info", "Passphrase tidak boleh kosong.")
        raw_input = self.t_in.get("1.0", "end-1c").strip()
        if is_enc and len(raw_input) > text_crypto.MAX_PLAINTEXT_CHARS:
            return messagebox.showwarning(
                "Batas Karakter",
                f"Teks terlalu panjang ({len(raw_input)} karakter). Maksimal {text_crypto.MAX_PLAINTEXT_CHARS} karakter.",
            )
        if not is_enc and len(raw_input) > text_crypto.MAX_TOKEN_CHARS:
            return messagebox.showwarning(
                "Batas Karakter",
                f"Token terlalu panjang ({len(raw_input)} karakter). Maksimal {text_crypto.MAX_TOKEN_CHARS} karakter.",
            )
        self.t_status.configure(text="Memproses Scrypt & cipher...", text_color="gray")

        def _ok(res):
            set_text(self.t_out, res)
            self.t_status.configure(text="Selesai", text_color="lightgreen")

        def _err(e):
            self.t_status.configure(text="Gagal", text_color="tomato")
            msg = str(e) if isinstance(e, ValueError) else "Gagal. Passphrase salah atau data sudah diubah."
            messagebox.showerror("Error", msg)

        run_bg(
            self,
            lambda: fn(raw_input, passphrase),
            on_ok=_ok,
            on_err=_err,
            busy_widgets=(self.t_enc_btn, self.t_dec_btn),
        )

    # ---------------- File: ChaCha20-Poly1305 ----------------
    def _file_tab(self, t):
        self.f_pass = ctk.CTkEntry(t, placeholder_text="Passphrase", show="*")
        self.f_pass.pack(fill="x", pady=8)
        self.f_enc_btn = ctk.CTkButton(t, text="Pilih file lalu Enkripsi", command=self.enc_file)
        self.f_enc_btn.pack(pady=6)
        self.f_dec_btn = ctk.CTkButton(t, text="Pilih file .svf lalu Dekripsi", command=self.dec_file)
        self.f_dec_btn.pack(pady=6)
        self.f_status = ctk.CTkLabel(t, text="", wraplength=600)
        self.f_status.pack(pady=10)

    def enc_file(self):
        passphrase = self.f_pass.get()
        if not passphrase:
            return self.f_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        src = filedialog.askopenfilename()
        if not src:
            return
        dst = src + ".svf"
        self.f_status.configure(text="Mengenkripsi file (streaming)...", text_color="gray")
        run_bg(
            self,
            lambda: file_crypto.encrypt_file(src, dst, passphrase),
            on_ok=lambda _: self.f_status.configure(text=f"Tersimpan: {dst}", text_color="lightgreen"),
            on_err=lambda e: self.f_status.configure(text=f"Gagal: {e or type(e).__name__}", text_color="tomato"),
            busy_widgets=(self.f_enc_btn, self.f_dec_btn),
        )

    def dec_file(self):
        passphrase = self.f_pass.get()
        if not passphrase:
            return self.f_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        src = filedialog.askopenfilename(filetypes=[("SecureVault", "*.svf")])
        if not src:
            return
        default_name = os.path.basename(src)[:-4] if src.lower().endswith(".svf") else os.path.basename(src)
        dst = filedialog.asksaveasfilename(initialfile=default_name)
        if not dst:
            return
        self.f_status.configure(text="Mendekripsi file (streaming)...", text_color="gray")
        run_bg(
            self,
            lambda: file_crypto.decrypt_file(src, dst, passphrase),
            on_ok=lambda _: self.f_status.configure(text=f"Tersimpan: {dst}", text_color="lightgreen"),
            on_err=lambda _: self.f_status.configure(text="Gagal: passphrase salah atau file diubah", text_color="tomato"),
            busy_widgets=(self.f_enc_btn, self.f_dec_btn),
        )

    # ---------------- Catatan: enkripsi di database ----------------
    def _notes_tab(self, t):
        self.n_title = ctk.CTkEntry(t, placeholder_text=f"Judul (maks {db.MAX_NOTE_TITLE_CHARS} karakter)")
        self.n_title.pack(fill="x", pady=4)
        self.n_body = ctk.CTkTextbox(t, height=90, wrap="char")
        self.n_body.pack(fill="x", pady=4)
        ctk.CTkButton(t, text="Simpan (terenkripsi)", command=self.save_note).pack(pady=4)
        self.n_list = ctk.CTkTextbox(t, height=150, wrap="word")
        self.n_list.pack(fill="both", expand=True, pady=4)
        self.refresh_notes()

    def save_note(self):
        s = self.app.session
        title, body = self.n_title.get().strip(), self.n_body.get("1.0", "end-1c").strip()
        if not title:
            return messagebox.showwarning("Info", "Judul catatan tidak boleh kosong.")
        try:
            db.add_note(s.user_id, s.vault_key, title, body)
        except Exception as e:
            return messagebox.showerror("Error", str(e) or "Gagal menyimpan catatan")
        self.n_title.delete(0, "end")
        self.n_body.delete("1.0", "end")
        self.refresh_notes()

    def refresh_notes(self):
        s = self.app.session
        try:
            rows = db.list_notes(s.user_id, s.vault_key)
            text = "".join(f"[{c}] {ti}\n{b}\n\n" for _i, ti, b, c in rows)
            set_text(self.n_list, text, readonly=True)
        except Exception as e:
            set_text(self.n_list, f"Gagal membaca catatan: {e}", readonly=True)

    # ---------------- Gambar: steganografi LSB ----------------
    def _image_tab(self, t):
        self.i_pass = ctk.CTkEntry(t, placeholder_text="Passphrase", show="*")
        self.i_pass.pack(fill="x", pady=4)
        self.i_msg = ctk.CTkTextbox(t, height=120, wrap="char")
        self.i_msg.pack(fill="x", pady=4)
        self.i_hide_btn = ctk.CTkButton(t, text="Pilih gambar lalu Sembunyikan pesan", command=self.hide_msg)
        self.i_hide_btn.pack(pady=4)
        self.i_rev_btn = ctk.CTkButton(t, text="Pilih gambar lalu Ekstrak pesan", command=self.reveal_msg)
        self.i_rev_btn.pack(pady=4)
        self.i_status = ctk.CTkLabel(t, text="Output selalu PNG. Jangan kompres/kirim lewat JPEG atau WhatsApp (pesan hilang).",
                                     text_color="gray", wraplength=600)
        self.i_status.pack(pady=8)

    def hide_msg(self):
        passphrase = self.i_pass.get()
        if not passphrase:
            return self.i_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        msg = self.i_msg.get("1.0", "end-1c").strip()
        if len(msg) > text_crypto.MAX_PLAINTEXT_CHARS:
            return self.i_status.configure(
                text=f"Pesan terlalu panjang (maks {text_crypto.MAX_PLAINTEXT_CHARS} karakter)",
                text_color="tomato",
            )
        src = filedialog.askopenfilename(filetypes=[("Gambar", "*.png *.jpg *.jpeg *.bmp")])
        if not src:
            return
        dst = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG", "*.png")],
                                           initialfile="stego.png")
        if not dst:
            return
        self.i_status.configure(text="Menyisipkan pesan ke PNG...", text_color="gray")
        run_bg(
            self,
            lambda: stego.embed(src, dst, msg, passphrase),
            on_ok=lambda _: self.i_status.configure(text=f"Pesan tersembunyi di: {dst}", text_color="lightgreen"),
            on_err=lambda e: self.i_status.configure(text=f"Gagal: {e or type(e).__name__}", text_color="tomato"),
            busy_widgets=(self.i_hide_btn, self.i_rev_btn),
        )

    def reveal_msg(self):
        passphrase = self.i_pass.get()
        if not passphrase:
            return self.i_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        src = filedialog.askopenfilename(filetypes=[("PNG", "*.png")])
        if not src:
            return
        self.i_status.configure(text="Mengekstrak pesan dari PNG...", text_color="gray")

        def _ok(msg):
            set_text(self.i_msg, msg)
            self.i_status.configure(text="Pesan berhasil diekstrak", text_color="lightgreen")

        def _err(e):
            if isinstance(e, InvalidTag):
                self.i_status.configure(text="Gagal: passphrase salah atau gambar sudah diubah", text_color="tomato")
            else:
                self.i_status.configure(text=f"Gagal: {e or type(e).__name__}", text_color="tomato")

        run_bg(
            self,
            lambda: stego.extract(src, passphrase),
            on_ok=_ok,
            on_err=_err,
            busy_widgets=(self.i_hide_btn, self.i_rev_btn),
        )

    # ---------------- Aset: blockchain ----------------
    def _asset_tab(self, t):
        row = ctk.CTkFrame(t, fg_color="transparent")
        row.pack(fill="x", pady=4)
        self.a_name = ctk.CTkEntry(row, placeholder_text="Nama aset (opsional)", width=220)
        self.a_name.pack(side="left", padx=4)
        self.a_reg_btn = ctk.CTkButton(row, text="Pilih file & Daftarkan", command=self.reg_asset)
        self.a_reg_btn.pack(side="left", padx=4)
        self.a_chk_btn = ctk.CTkButton(row, text="Cek Aset", fg_color="gray30", command=self.check_asset)
        self.a_chk_btn.pack(side="left", padx=4)

        row2 = ctk.CTkFrame(t, fg_color="transparent")
        row2.pack(fill="x", pady=4)
        self.a_to = ctk.CTkEntry(row2, placeholder_text="Pemilik baru (username)", width=220)
        self.a_to.pack(side="left", padx=4)
        self.a_trf_btn = ctk.CTkButton(row2, text="Pilih file & Transfer", command=self.transfer_asset)
        self.a_trf_btn.pack(side="left", padx=4)

        row3 = ctk.CTkFrame(t, fg_color="transparent")
        row3.pack(fill="x", pady=4)
        ctk.CTkButton(row3, text="Validasi Chain", command=self.refresh_chain).pack(side="left", padx=4)
        ctk.CTkButton(row3, text="Simulasi Tampering", fg_color="firebrick", command=self.tamper_demo).pack(side="left", padx=4)
        self.a_status = ctk.CTkLabel(t, text="")
        self.a_status.pack(pady=2)
        self.a_list = ctk.CTkTextbox(t, height=200, wrap="word")
        self.a_list.pack(fill="both", expand=True, pady=4)
        self.refresh_chain()

    def refresh_chain(self):
        try:
            chain = blockchain.load()
            ok, msg = blockchain.validate(chain, pubkey_lookup=db.get_user_pubkey)
            self.a_status.configure(text=("✓ " if ok else "✗ ") + msg, text_color="lightgreen" if ok else "tomato")
            lines = []
            for b in chain:
                sig_tag = " [Ed25519]" if b.get("signature") else ""
                lines.append(
                    f"#{b['index']} [{b['action']}]{sig_tag} {b['asset_name']} | owner: {b['owner']}\n"
                    f"    hash: {b['hash'][:20]}...  prev: {b['prev_hash'][:12]}...  nonce: {b['nonce']}\n"
                )
            set_text(self.a_list, "\n".join(lines), readonly=True)
        except Exception as e:
            self.a_status.configure(text=f"✗ {e}", text_color="tomato")
            set_text(self.a_list, "", readonly=True)

    def reg_asset(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        name = self.a_name.get().strip() or os.path.basename(path)
        s = self.app.session
        self.a_status.configure(text="Menghitung SHA-256 & menambang block...", text_color="gray")

        def _task():
            asset_hash = blockchain.hash_file(path)
            sign_key, sign_pub = auth.ensure_signing_keys(s)
            blockchain.register_asset(
                blockchain.load(),
                name,
                s.username,
                asset_hash,
                sign_key=sign_key,
                sign_pub=sign_pub,
                pubkey_lookup=db.get_user_pubkey,
            )

        run_bg(
            self,
            _task,
            on_ok=lambda _: self.refresh_chain(),
            on_err=lambda e: messagebox.showerror("Error", str(e) or type(e).__name__),
            busy_widgets=(self.a_reg_btn, self.a_trf_btn, self.a_chk_btn),
        )

    def transfer_asset(self):
        path = filedialog.askopenfilename()
        to = self.a_to.get().strip()
        if not path or not to:
            return
        if not db.get_user(to):
            return messagebox.showerror("Error", "Username tujuan tidak ada")
        s = self.app.session
        self.a_status.configure(text="Menghitung SHA-256 & menambang block transfer...", text_color="gray")

        def _task():
            asset_hash = blockchain.hash_file(path)
            sign_key, sign_pub = auth.ensure_signing_keys(s)
            blockchain.transfer_asset(
                blockchain.load(),
                asset_hash,
                s.username,
                to,
                sign_key=sign_key,
                sign_pub=sign_pub,
                pubkey_lookup=db.get_user_pubkey,
            )

        run_bg(
            self,
            _task,
            on_ok=lambda _: self.refresh_chain(),
            on_err=lambda e: messagebox.showerror("Error", str(e) or type(e).__name__),
            busy_widgets=(self.a_reg_btn, self.a_trf_btn, self.a_chk_btn),
        )

    def check_asset(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        self.a_status.configure(text="Menghitung SHA-256 file...", text_color="gray")

        def _task():
            h = blockchain.hash_file(path)
            return blockchain.current_owner(blockchain.load(), h)

        def _ok(last):
            self.refresh_chain()
            if last:
                messagebox.showinfo(
                    "Aset terdaftar",
                    f"Nama: {last['asset_name']}\nPemilik sekarang: {last['owner']}\nFile asli & tidak diubah.",
                )
            else:
                messagebox.showwarning("Tidak ditemukan", "File ini tidak terdaftar (atau isinya sudah diubah).")

        run_bg(
            self,
            _task,
            on_ok=_ok,
            on_err=lambda e: messagebox.showerror("Error", str(e) or type(e).__name__),
            busy_widgets=(self.a_reg_btn, self.a_trf_btn, self.a_chk_btn),
        )

    def tamper_demo(self):
        try:
            chain = copy.deepcopy(blockchain.load())
        except Exception as e:
            return messagebox.showerror("Error", str(e))
        if len(chain) < 2:
            return messagebox.showinfo("Demo", "Daftarkan satu aset dulu.")
        chain[1]["owner"] = "hacker"
        ok, msg = blockchain.validate(chain, pubkey_lookup=db.get_user_pubkey)
        messagebox.showwarning(
            "Simulasi tampering (data asli tidak diubah)",
            f"Owner block #1 diubah jadi 'hacker'.\n\nHasil validasi: {msg}",
        )

    # ---------------- Keamanan: dongle + wajah ----------------
    def _security_tab(self, t):
        ctk.CTkLabel(t, text="Dongle (USB / Virtual) + wajah untuk login biometrik", font=("Arial", 14, "bold")).pack(pady=6)
        row = ctk.CTkFrame(t, fg_color="transparent")
        row.pack(pady=4)
        self._drive_map = {}
        self.drive_menu = ctk.CTkOptionMenu(row, values=["(tidak ada)"], width=260)
        self.drive_menu.pack(side="left", padx=4)
        ctk.CTkButton(row, text="Refresh", width=80, fg_color="gray30", command=self.refresh_drives).pack(side="left", padx=4)
        self.s_vdongle_btn = ctk.CTkButton(row, text="Colok Dongle Virtual", width=150,
                                            fg_color="gray30", command=self.toggle_virtual_dongle)
        self.s_vdongle_btn.pack(side="left", padx=4)
        self.s_enroll_dongle_btn = ctk.CTkButton(t, text="1. Daftarkan Dongle ini", command=self.enroll_dongle)
        self.s_enroll_dongle_btn.pack(pady=6)
        self.s_enroll_face_btn = ctk.CTkButton(t, text="2. Daftarkan Wajah (webcam)", command=self.enroll_face)
        self.s_enroll_face_btn.pack(pady=6)
        self.s_status = ctk.CTkLabel(t, text="", wraplength=600)
        self.s_status.pack(pady=10)
        self.refresh_drives()

    def toggle_virtual_dongle(self):
        plugged = dongle.set_virtual_plugged(not dongle.is_virtual_plugged())
        self.refresh_drives()
        if plugged:
            self._s("Dongle Virtual tercolok. Pilih 'Dongle Virtual' di dropdown lalu klik langkah 1.")
        else:
            self._s("Dongle Virtual dicabut.", False)

    def refresh_drives(self):
        if dongle.is_virtual_plugged():
            self.s_vdongle_btn.configure(text="Cabut Dongle Virtual", fg_color="#1f6aa5")
        else:
            self.s_vdongle_btn.configure(text="Colok Dongle Virtual", fg_color="gray30")

        self._drive_map = {}
        labels = []
        for path in dongle.list_removable():
            label = "Dongle Virtual" if dongle.is_virtual_mount(path) else path
            self._drive_map[label] = path
            labels.append(label)
        if not labels:
            labels = ["(tidak ada)"]
        self.drive_menu.configure(values=labels)
        self.drive_menu.set(labels[0])

    def _s(self, msg, ok=True):
        self.s_status.configure(text=msg, text_color="lightgreen" if ok else "tomato")

    def enroll_dongle(self):
        selected = self.drive_menu.get()
        mount = self._drive_map.get(selected, selected)
        if not os.path.isdir(mount):
            return self._s("Colok flashdisk atau aktifkan Dongle Virtual lalu klik Refresh", False)
        s = self.app.session
        self.s_status.configure(text="Mendaftarkan dongle...", text_color="gray")
        kind = "Dongle Virtual" if dongle.is_virtual_mount(mount) else "USB Dongle"
        run_bg(
            self,
            lambda: dongle.enroll(mount, s.user_id, s.username, s.vault_key),
            on_ok=lambda _: self._s(f"{kind} terdaftar. Wajah perlu didaftarkan ulang (langkah 2)."),
            on_err=lambda e: self._s(f"Gagal: {e or type(e).__name__}", False),
            busy_widgets=(self.s_enroll_dongle_btn, self.s_enroll_face_btn),
        )

    def enroll_face(self):
        s = self.app.session
        self.s_status.configure(text="Membuka kamera untuk rekam wajah (maks 30 detik)...", text_color="gray")

        def _task():
            found = dongle.find_valid_dongle(user_id=s.user_id)
            if not found:
                raise ValueError("Colok dongle milikmu (USB atau Virtual) dan daftarkan dulu (langkah 1)")
            try:
                from core import biometric
            except ImportError as e:
                raise ImportError("OpenCV belum terpasang (pip install opencv-contrib-python)") from e
            faces = biometric.capture_faces(30, hint="Gerakkan kepala sedikit (kiri/kanan)")
            model = biometric.train_model(faces)
            db.save_face(s.user_id, dongle.encrypt_blob(found[1], "face", model))

        run_bg(
            self,
            _task,
            on_ok=lambda _: self._s("Wajah terdaftar. Sekarang bisa login biometrik dari layar login."),
            on_err=lambda e: self._s(f"Gagal: {e or type(e).__name__}", False),
            busy_widgets=(self.s_enroll_dongle_btn, self.s_enroll_face_btn),
        )


# ======================================================== APP ========================================================
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SecureVault")
        self.geometry("760x640")
        db.init_db()
        self.session = None
        self.frame = None
        self.show_login()

    def _swap(self, cls):
        if self.frame:
            self.frame.destroy()
        self.frame = cls(self)
        self.frame.pack(fill="both", expand=True, padx=20, pady=20)

    def show_login(self): self._swap(LoginFrame)
    def show_main(self): self._swap(MainFrame)

    def logout(self):
        self.session = None
        self.show_login()


if __name__ == "__main__":
    App().mainloop()
