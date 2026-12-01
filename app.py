import copy
import os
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


# ======================================================== LOGIN ========================================================
class LoginFrame(ctk.CTkFrame):
    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self._job = None
        ctk.CTkLabel(self, text="SecureVault", font=("Arial", 28, "bold")).pack(pady=(40, 16))
        self.user = ctk.CTkEntry(self, placeholder_text="Username", width=280)
        self.user.pack(pady=6)
        self.pw = ctk.CTkEntry(self, placeholder_text="Password", show="*", width=280)
        self.pw.pack(pady=6)
        ctk.CTkButton(self, text="Login", width=280, command=self.do_login).pack(pady=(14, 6))
        ctk.CTkButton(self, text="Register", width=280, fg_color="gray30", command=self.do_register).pack()

        ctk.CTkLabel(self, text="— atau —", text_color="gray").pack(pady=(14, 4))
        self.dongle_lbl = ctk.CTkLabel(self, text="Dongle: mencari...", text_color="gray")
        self.dongle_lbl.pack()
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
        self._refresh_dongle_ui()

    def _refresh_dongle_ui(self):
        if dongle.is_virtual_plugged():
            self.vdongle_btn.configure(text="Cabut Dongle Virtual", fg_color="#1f6aa5")
        else:
            self.vdongle_btn.configure(text="Colok Dongle Virtual", fg_color="gray30")

        found = dongle.find_valid_dongle_detail()
        if found:
            user, _tok, mount = found
            kind = "Virtual" if dongle.is_virtual_mount(mount) else f"USB: {mount}"
            self.dongle_lbl.configure(
                text=f"Dongle terdeteksi: {user['username']} ({kind})",
                text_color="lightgreen",
            )
            self.bio_btn.configure(state="normal")
        elif dongle.is_virtual_plugged():
            self.dongle_lbl.configure(
                text="Dongle Virtual tercolok (belum didaftarkan di tab Keamanan)",
                text_color="#f0c040",
            )
            self.bio_btn.configure(state="disabled")
        else:
            self.dongle_lbl.configure(text="Dongle tidak ditemukan", text_color="gray")
            self.bio_btn.configure(state="disabled")

    def _poll(self):
        try:
            if not self.winfo_exists():
                return
            self._refresh_dongle_ui()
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
        try:
            self.status.configure(text="Memverifikasi...", text_color="gray")
            self.update_idletasks()
            session = auth.login(self.user.get(), self.pw.get())
            if db.get_dongle(session.user_id):
                found = dongle.find_valid_dongle()
                if not found or found[0]["id"] != session.user_id:
                    raise ValueError(
                        "Akun ini terkunci dongle! Colokkan flashdisk dongle atau klik 'Colok Dongle Virtual'."
                    )
            self.app.session = session
            self.app.show_main()
        except ValueError as e:
            self._err(str(e))

    def do_register(self):
        try:
            auth.register(self.user.get(), self.pw.get())
            self.status.configure(text="Register berhasil, silakan login", text_color="lightgreen")
        except ValueError as e:
            self._err(str(e))

    def do_biometric(self):
        found = dongle.find_valid_dongle()
        if not found:
            return self._err("Dongle tidak valid / tidak ada")
        user, token = found
        rec = db.get_dongle(user["id"])
        if not rec or not rec["face_model"]:
            return self._err("Wajah belum didaftarkan (tab Keamanan setelah login)")
        try:
            from core import biometric
            model = dongle.decrypt_blob(token, "face", rec["face_model"])
            self.status.configure(text="Menghadap kamera...", text_color="gray")
            self.update_idletasks()
            ok, score = biometric.verify_face(model)
        except ImportError:
            return self._err("OpenCV belum terpasang (pip install opencv-contrib-python)")
        except InvalidTag:
            return self._err("Biometrik gagal: token dongle tidak cocok dengan data tersimpan")
        except Exception as e:
            return self._err(f"Biometrik gagal: {e or type(e).__name__}")
        if not ok:
            return self._err(
                f"Wajah tidak cocok (jarak {score:.1f}, maks {biometric.CONF_THRESHOLD:.0f} - makin kecil makin mirip)"
            )
        try:
            vault_key = dongle.decrypt_blob(token, "wrap", rec["wrapped_key"])
        except InvalidTag:
            return self._err("Biometrik gagal: kunci vault tidak bisa dibuka dengan dongle ini")
        self.app.session = auth.Session(user["id"], user["username"], vault_key)
        self.app.show_main()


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
        self.t_in = ctk.CTkTextbox(t, height=110)
        self.t_in.pack(fill="x", pady=4)
        row = ctk.CTkFrame(t, fg_color="transparent")
        row.pack(pady=4)
        ctk.CTkButton(row, text="Enkripsi", command=lambda: self._run_text(text_crypto.encrypt_text)).pack(side="left", padx=4)
        ctk.CTkButton(row, text="Dekripsi", command=lambda: self._run_text(text_crypto.decrypt_text)).pack(side="left", padx=4)
        self.t_out = ctk.CTkTextbox(t, height=110)
        self.t_out.pack(fill="x", pady=4)

    def _run_text(self, fn):
        passphrase = self.t_pass.get()
        if not passphrase:
            return messagebox.showwarning("Info", "Passphrase tidak boleh kosong.")
        try:
            set_text(self.t_out, fn(self.t_in.get("1.0", "end").strip(), passphrase))
        except Exception:
            messagebox.showerror("Error", "Gagal. Passphrase salah atau data sudah diubah.")

    # ---------------- File: ChaCha20-Poly1305 ----------------
    def _file_tab(self, t):
        self.f_pass = ctk.CTkEntry(t, placeholder_text="Passphrase", show="*")
        self.f_pass.pack(fill="x", pady=8)
        ctk.CTkButton(t, text="Pilih file lalu Enkripsi", command=self.enc_file).pack(pady=6)
        ctk.CTkButton(t, text="Pilih file .svf lalu Dekripsi", command=self.dec_file).pack(pady=6)
        self.f_status = ctk.CTkLabel(t, text="")
        self.f_status.pack(pady=10)

    def enc_file(self):
        passphrase = self.f_pass.get()
        if not passphrase:
            return self.f_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        src = filedialog.askopenfilename()
        if not src:
            return
        try:
            file_crypto.encrypt_file(src, src + ".svf", passphrase)
            self.f_status.configure(text=f"Tersimpan: {src}.svf", text_color="lightgreen")
        except Exception as e:
            self.f_status.configure(text=f"Gagal: {e or type(e).__name__}", text_color="tomato")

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
        try:
            file_crypto.decrypt_file(src, dst, passphrase)
            self.f_status.configure(text=f"Tersimpan: {dst}", text_color="lightgreen")
        except Exception:
            self.f_status.configure(text="Gagal: passphrase salah atau file diubah", text_color="tomato")

    # ---------------- Catatan: enkripsi di database ----------------
    def _notes_tab(self, t):
        self.n_title = ctk.CTkEntry(t, placeholder_text="Judul")
        self.n_title.pack(fill="x", pady=4)
        self.n_body = ctk.CTkTextbox(t, height=90)
        self.n_body.pack(fill="x", pady=4)
        ctk.CTkButton(t, text="Simpan (terenkripsi)", command=self.save_note).pack(pady=4)
        self.n_list = ctk.CTkTextbox(t, height=150)
        self.n_list.pack(fill="both", expand=True, pady=4)
        self.refresh_notes()

    def save_note(self):
        s = self.app.session
        title, body = self.n_title.get().strip(), self.n_body.get("1.0", "end").strip()
        if not title:
            return messagebox.showwarning("Info", "Judul catatan tidak boleh kosong.")
        db.add_note(s.user_id, s.vault_key, title, body)
        self.n_title.delete(0, "end")
        self.n_body.delete("1.0", "end")
        self.refresh_notes()

    def refresh_notes(self):
        s = self.app.session
        text = "".join(f"[{c}] {ti}\n{b}\n\n" for _i, ti, b, c in db.list_notes(s.user_id, s.vault_key))
        set_text(self.n_list, text, readonly=True)

    # ---------------- Gambar: steganografi LSB ----------------
    def _image_tab(self, t):
        self.i_pass = ctk.CTkEntry(t, placeholder_text="Passphrase", show="*")
        self.i_pass.pack(fill="x", pady=4)
        self.i_msg = ctk.CTkTextbox(t, height=120)
        self.i_msg.pack(fill="x", pady=4)
        ctk.CTkButton(t, text="Pilih gambar lalu Sembunyikan pesan", command=self.hide_msg).pack(pady=4)
        ctk.CTkButton(t, text="Pilih gambar lalu Ekstrak pesan", command=self.reveal_msg).pack(pady=4)
        self.i_status = ctk.CTkLabel(t, text="Output selalu PNG. Jangan kompres/kirim lewat JPEG atau WhatsApp (pesan hilang).",
                                     text_color="gray", wraplength=600)
        self.i_status.pack(pady=8)

    def hide_msg(self):
        passphrase = self.i_pass.get()
        if not passphrase:
            return self.i_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        src = filedialog.askopenfilename(filetypes=[("Gambar", "*.png *.jpg *.jpeg *.bmp")])
        if not src:
            return
        dst = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG", "*.png")],
                                           initialfile="stego.png")
        if not dst:
            return
        try:
            stego.embed(src, dst, self.i_msg.get("1.0", "end").strip(), passphrase)
            self.i_status.configure(text=f"Pesan tersembunyi di: {dst}", text_color="lightgreen")
        except Exception as e:
            self.i_status.configure(text=f"Gagal: {e or type(e).__name__}", text_color="tomato")

    def reveal_msg(self):
        passphrase = self.i_pass.get()
        if not passphrase:
            return self.i_status.configure(text="Passphrase tidak boleh kosong", text_color="tomato")
        src = filedialog.askopenfilename(filetypes=[("PNG", "*.png")])
        if not src:
            return
        try:
            set_text(self.i_msg, stego.extract(src, passphrase))
            self.i_status.configure(text="Pesan berhasil diekstrak", text_color="lightgreen")
        except InvalidTag:
            self.i_status.configure(text="Gagal: passphrase salah atau gambar sudah diubah", text_color="tomato")
        except Exception as e:
            self.i_status.configure(text=f"Gagal: {e or type(e).__name__}", text_color="tomato")

    # ---------------- Aset: blockchain ----------------
    def _asset_tab(self, t):
        row = ctk.CTkFrame(t, fg_color="transparent")
        row.pack(fill="x", pady=4)
        self.a_name = ctk.CTkEntry(row, placeholder_text="Nama aset (opsional)", width=220)
        self.a_name.pack(side="left", padx=4)
        ctk.CTkButton(row, text="Pilih file & Daftarkan", command=self.reg_asset).pack(side="left", padx=4)
        ctk.CTkButton(row, text="Cek Aset", fg_color="gray30", command=self.check_asset).pack(side="left", padx=4)

        row2 = ctk.CTkFrame(t, fg_color="transparent")
        row2.pack(fill="x", pady=4)
        self.a_to = ctk.CTkEntry(row2, placeholder_text="Pemilik baru (username)", width=220)
        self.a_to.pack(side="left", padx=4)
        ctk.CTkButton(row2, text="Pilih file & Transfer", command=self.transfer_asset).pack(side="left", padx=4)

        row3 = ctk.CTkFrame(t, fg_color="transparent")
        row3.pack(fill="x", pady=4)
        ctk.CTkButton(row3, text="Validasi Chain", command=self.refresh_chain).pack(side="left", padx=4)
        ctk.CTkButton(row3, text="Simulasi Tampering", fg_color="firebrick", command=self.tamper_demo).pack(side="left", padx=4)
        self.a_status = ctk.CTkLabel(t, text="")
        self.a_status.pack(pady=2)
        self.a_list = ctk.CTkTextbox(t, height=200)
        self.a_list.pack(fill="both", expand=True, pady=4)
        self.refresh_chain()

    @staticmethod
    def _hash_file(path):
        with open(path, "rb") as f:
            return blockchain.hash_asset(f.read())

    def refresh_chain(self):
        chain = blockchain.load()
        ok, msg = blockchain.validate(chain)
        self.a_status.configure(text=("✓ " if ok else "✗ ") + msg, text_color="lightgreen" if ok else "tomato")
        lines = []
        for b in chain:
            lines.append(f"#{b['index']} [{b['action']}] {b['asset_name']} | owner: {b['owner']}\n"
                         f"    hash: {b['hash'][:20]}...  prev: {b['prev_hash'][:12]}...  nonce: {b['nonce']}\n")
        set_text(self.a_list, "\n".join(lines), readonly=True)

    def reg_asset(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            name = self.a_name.get().strip() or os.path.basename(path)
            blockchain.register_asset(blockchain.load(), name, self.app.session.username, self._hash_file(path))
            self.refresh_chain()
        except ValueError as e:
            messagebox.showerror("Error", str(e))

    def transfer_asset(self):
        path = filedialog.askopenfilename()
        to = self.a_to.get().strip()
        if not path or not to:
            return
        if not db.get_user(to):
            return messagebox.showerror("Error", "Username tujuan tidak ada")
        try:
            blockchain.transfer_asset(blockchain.load(), self._hash_file(path), self.app.session.username, to)
            self.refresh_chain()
        except ValueError as e:
            messagebox.showerror("Error", str(e))

    def check_asset(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        last = blockchain.current_owner(blockchain.load(), self._hash_file(path))
        if last:
            messagebox.showinfo("Aset terdaftar", f"Nama: {last['asset_name']}\nPemilik sekarang: {last['owner']}\nFile asli & tidak diubah.")
        else:
            messagebox.showwarning("Tidak ditemukan", "File ini tidak terdaftar (atau isinya sudah diubah).")

    def tamper_demo(self):
        chain = copy.deepcopy(blockchain.load())
        if len(chain) < 2:
            return messagebox.showinfo("Demo", "Daftarkan satu aset dulu.")
        chain[1]["owner"] = "hacker"
        ok, msg = blockchain.validate(chain)
        messagebox.showwarning("Simulasi tampering (data asli tidak diubah)",
                               f"Owner block #1 diubah jadi 'hacker'.\n\nHasil validasi: {msg}")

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
        ctk.CTkButton(t, text="1. Daftarkan Dongle ini", command=self.enroll_dongle).pack(pady=6)
        ctk.CTkButton(t, text="2. Daftarkan Wajah (webcam)", command=self.enroll_face).pack(pady=6)
        self.s_status = ctk.CTkLabel(t, text="", wraplength=600)
        self.s_status.pack(pady=10)
        self.refresh_drives()

    def toggle_virtual_dongle(self):
        plugged = dongle.set_virtual_plugged(not dongle.is_virtual_plugged())
        self.refresh_drives()
        if plugged:
            self._s("Dongle Virtual tercolok. Pilih 'Virtual Dongle' di dropdown lalu klik langkah 1.")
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
            label = f"Virtual Dongle ({os.path.basename(path)})" if dongle.is_virtual_mount(path) else path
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
        try:
            dongle.enroll(mount, s.user_id, s.username, s.vault_key)
            kind = "Dongle Virtual" if dongle.is_virtual_mount(mount) else f"Dongle di {mount}"
            self._s(f"{kind} terdaftar. Wajah perlu didaftarkan ulang (langkah 2).")
        except Exception as e:
            self._s(f"Gagal: {e or type(e).__name__}", False)

    def enroll_face(self):
        s = self.app.session
        found = dongle.find_valid_dongle()
        if not found or found[0]["id"] != s.user_id:
            return self._s("Colok dongle milikmu (USB atau Virtual) dan daftarkan dulu (langkah 1)", False)
        try:
            from core import biometric
            faces = biometric.capture_faces(30, hint="Gerakkan kepala sedikit (kiri/kanan)")
            model = biometric.train_model(faces)
            db.save_face(s.user_id, dongle.encrypt_blob(found[1], "face", model))
            self._s("Wajah terdaftar. Sekarang bisa login biometrik dari layar login.")
        except ImportError:
            self._s("OpenCV belum terpasang (pip install opencv-contrib-python)", False)
        except Exception as e:
            self._s(f"Gagal: {e or type(e).__name__}", False)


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
