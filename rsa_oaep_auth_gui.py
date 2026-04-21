import base64
import json
import os
import traceback
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import simpledialog

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from rsa_oaep_auth import (
    DirectoryService,
    encrypt_then_sign,
    generate_rsa_keypair,
    serialize_private_key_pem,
    serialize_public_key_pem,
    verify_then_decrypt,
)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("RSA-OAEP Authenticated Encryption (Encrypt-then-Sign)")
        self.minsize(820, 560)

        self.base_dir = tk.StringVar(value=str(Path.cwd()))
        self.status = tk.StringVar(value="Ready.")
        self._last_auto_out_file: str | None = None

        self._build_ui()
        self._refresh_user_lists()

    def _build_ui(self) -> None:
        root = ttk.Frame(self, padding=12)
        root.grid(row=0, column=0, sticky="nsew")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        # Base directory picker
        base = ttk.LabelFrame(root, text="Trusted directory service (storage folder)")
        base.grid(row=0, column=0, sticky="ew")
        base.columnconfigure(1, weight=1)

        ttk.Label(base, text="Base folder:").grid(row=0, column=0, sticky="w", padx=(10, 6), pady=8)
        ttk.Entry(base, textvariable=self.base_dir).grid(row=0, column=1, sticky="ew", padx=6, pady=8)
        ttk.Button(base, text="Browse…", command=self._browse_base_dir).grid(row=0, column=2, padx=(6, 10), pady=8)

        # Tabs
        nb = ttk.Notebook(root)
        nb.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        root.rowconfigure(1, weight=1)

        self._build_keys_tab(nb)
        self._build_encrypt_tab(nb)
        self._build_decrypt_tab(nb)

        # Status line
        status_bar = ttk.Frame(root)
        status_bar.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        status_bar.columnconfigure(0, weight=1)
        ttk.Label(status_bar, textvariable=self.status).grid(row=0, column=0, sticky="w")
        ttk.Button(status_bar, text="Refresh users", command=self._refresh_user_lists).grid(row=0, column=1, sticky="e", padx=(0, 8))
        ttk.Button(status_bar, text="Open storage folder", command=self._open_storage_folder).grid(row=0, column=2, sticky="e")

    def _build_keys_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="1) Generate Keys")

        tab.columnconfigure(1, weight=1)

        self.keys_user = tk.StringVar()
        self.keys_size = tk.StringVar(value="2048")
        self.keys_skip_private_store = tk.BooleanVar(value=False)

        ttk.Label(tab, text="User:").grid(row=0, column=0, sticky="w", pady=6)
        ttk.Entry(tab, textvariable=self.keys_user).grid(row=0, column=1, sticky="ew", pady=6)

        ttk.Label(tab, text="RSA key size:").grid(row=1, column=0, sticky="w", pady=6)
        ttk.Combobox(tab, textvariable=self.keys_size, values=["2048", "3072", "4096"], state="readonly", width=10).grid(
            row=1, column=1, sticky="w", pady=6
        )

        ttk.Checkbutton(
            tab,
            text="Do not store private keys (publish public keys only)",
            variable=self.keys_skip_private_store,
        ).grid(row=2, column=1, sticky="w", pady=6)

        ttk.Button(tab, text="Generate + Publish Keys", command=self._gen_keys).grid(row=3, column=1, sticky="e", pady=(12, 6))

        hint = (
            "This creates TWO RSA keypairs for the user:\n"
            "- encryption keypair: used to wrap AES keys via RSA-OAEP\n"
            "- signing keypair: used to sign bundles via RSA-PSS\n\n"
            "Public keys are published under directory/<user>/.\n"
            "Private keys are stored under private_keys/."
        )
        ttk.Label(tab, text=hint, justify="left").grid(row=4, column=0, columnspan=2, sticky="w", pady=(12, 0))

    def _build_encrypt_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="2) Encrypt + Sign")

        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(6, weight=1)

        self.enc_sender = tk.StringVar()
        self.enc_recipient = tk.StringVar()
        self.enc_out_file = tk.StringVar(value="")
        self.enc_sender_sign_priv_path = tk.StringVar()
        self.enc_skip_signing = tk.BooleanVar(value=False)
        self.enc_tamper_signature = tk.BooleanVar(value=False)

        ttk.Label(tab, text="Sender (signs):").grid(row=0, column=0, sticky="w", pady=6)
        self.enc_sender_box = ttk.Combobox(tab, textvariable=self.enc_sender, state="readonly")
        self.enc_sender_box.grid(row=0, column=1, sticky="ew", pady=6)
        self.enc_sender_box.bind("<<ComboboxSelected>>", lambda _e: self._on_sender_or_recipient_changed())

        ttk.Label(tab, text="Recipient (decrypts):").grid(row=1, column=0, sticky="w", pady=6)
        self.enc_recipient_box = ttk.Combobox(tab, textvariable=self.enc_recipient, state="readonly")
        self.enc_recipient_box.grid(row=1, column=1, sticky="ew", pady=6)
        self.enc_recipient_box.bind("<<ComboboxSelected>>", lambda _e: self._on_sender_or_recipient_changed())

        priv_row = ttk.Frame(tab)
        priv_row.grid(row=2, column=0, columnspan=2, sticky="ew", pady=6)
        priv_row.columnconfigure(1, weight=1)
        ttk.Checkbutton(
            priv_row,
            text="Unauthenticated (do not sign; verification should fail)",
            variable=self.enc_skip_signing,
            command=self._on_skip_signing_toggle,
        ).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(priv_row, text="Signing private key file (hidden):").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.enc_sign_priv_entry = ttk.Entry(priv_row, textvariable=self.enc_sender_sign_priv_path, show="*")
        self.enc_sign_priv_entry.grid(row=1, column=1, sticky="ew", padx=6, pady=(6, 0))
        self.enc_sign_priv_browse = ttk.Button(priv_row, text="Browse…", command=self._browse_sender_sign_priv_key)
        self.enc_sign_priv_browse.grid(row=1, column=2, pady=(6, 0))

        out_row = ttk.Frame(tab)
        out_row.grid(row=3, column=0, columnspan=2, sticky="ew", pady=6)
        out_row.columnconfigure(1, weight=1)
        ttk.Label(out_row, text="Output bundle JSON:").grid(row=0, column=0, sticky="w")
        ttk.Entry(out_row, textvariable=self.enc_out_file).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(out_row, text="Browse…", command=self._browse_out_file).grid(row=0, column=2)

        ttk.Checkbutton(tab, text="Tamper signature (simulate signature tampering)", variable=self.enc_tamper_signature).grid(
            row=4, column=1, sticky="w", pady=(4, 0)
        )

        ttk.Label(tab, text="Recipient encryption public key (from directory):").grid(row=6, column=0, sticky="nw", pady=6)
        self.enc_recipient_pub = tk.Text(tab, height=8, wrap="none", state="disabled")
        self.enc_recipient_pub.grid(row=6, column=1, sticky="nsew", pady=6)

        ttk.Label(tab, text="Message (ASCII, max 140 chars):").grid(row=7, column=0, sticky="nw", pady=6)
        self.enc_message = tk.Text(tab, height=6, wrap="word")
        self.enc_message.grid(row=7, column=1, sticky="nsew", pady=6)

        ttk.Button(tab, text="Encrypt + Sign", command=self._encrypt).grid(row=8, column=1, sticky="e", pady=(12, 0))
        self._on_skip_signing_toggle()

    def _build_decrypt_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="3) Verify + Decrypt")

        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(6, weight=1)

        self.dec_sender = tk.StringVar()
        self.dec_recipient = tk.StringVar()
        self.dec_in_file = tk.StringVar(value=str(Path.cwd() / "bundle.json"))
        self.dec_tamper_private_key = tk.BooleanVar(value=False)

        ttk.Label(tab, text="Expected sender (verifies):").grid(row=0, column=0, sticky="w", pady=6)
        self.dec_sender_box = ttk.Combobox(tab, textvariable=self.dec_sender, state="readonly")
        self.dec_sender_box.grid(row=0, column=1, sticky="ew", pady=6)
        self.dec_sender_box.bind("<<ComboboxSelected>>", lambda _e: self._update_sender_signing_public_key_display())

        ttk.Label(tab, text="Recipient (decrypts):").grid(row=1, column=0, sticky="w", pady=6)
        self.dec_recipient_box = ttk.Combobox(tab, textvariable=self.dec_recipient, state="readonly")
        self.dec_recipient_box.grid(row=1, column=1, sticky="ew", pady=6)

        in_row = ttk.Frame(tab)
        in_row.grid(row=2, column=0, columnspan=2, sticky="ew", pady=6)
        in_row.columnconfigure(1, weight=1)
        ttk.Label(in_row, text="Input bundle JSON:").grid(row=0, column=0, sticky="w")
        ttk.Entry(in_row, textvariable=self.dec_in_file).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(in_row, text="Browse…", command=self._browse_in_file).grid(row=0, column=2)

        ttk.Checkbutton(tab, text="Tamper recipient private key (simulate wrong key)", variable=self.dec_tamper_private_key).grid(
            row=4, column=1, sticky="w", pady=(4, 0)
        )

        ttk.Label(tab, text="Sender signature public key (from directory):").grid(row=5, column=0, sticky="nw", pady=6)
        self.dec_sender_pub = tk.Text(tab, height=8, wrap="none", state="disabled")
        self.dec_sender_pub.grid(row=5, column=1, sticky="nsew", pady=6)

        ttk.Label(tab, text="Decrypted message / error:").grid(row=6, column=0, sticky="nw", pady=6)
        self.dec_output = tk.Text(tab, height=6, wrap="word", state="disabled")
        self.dec_output.grid(row=6, column=1, sticky="nsew", pady=6)

        ttk.Button(tab, text="Verify + Decrypt", command=self._decrypt).grid(row=7, column=1, sticky="e", pady=(12, 0))

    def _ds(self) -> DirectoryService:
        return DirectoryService(Path(self.base_dir.get()).expanduser().resolve())

    def _list_users(self) -> list[str]:
        try:
            ds = self._ds()
            root = ds.directory_dir
            if not root.exists():
                return []
            users: list[str] = []
            for p in root.iterdir():
                if p.is_dir():
                    users.append(p.name)
            users.sort(key=str.casefold)
            return users
        except Exception:
            return []

    def _refresh_user_lists(self) -> None:
        users = self._list_users()

        boxes = [
            getattr(self, "enc_sender_box", None),
            getattr(self, "enc_recipient_box", None),
            getattr(self, "dec_sender_box", None),
            getattr(self, "dec_recipient_box", None),
        ]
        for box in boxes:
            if box is not None:
                box["values"] = users

        # Keep current selection if still present; otherwise clear it.
        for var in (self.enc_sender, self.enc_recipient, self.dec_sender, self.dec_recipient):
            cur = var.get().strip()
            if cur and cur not in users:
                var.set("")

        self.status.set(f"Loaded {len(users)} user(s) from directory service.")
        self._sync_sender_signing_priv_path()
        self._update_recipient_public_key_display()
        self._update_sender_signing_public_key_display()
        self._apply_auto_out_file()

    def _browse_base_dir(self) -> None:
        d = filedialog.askdirectory(title="Select base folder for directory service")
        if d:
            self.base_dir.set(d)
            self.status.set(f"Base folder set to: {d}")
            self._refresh_user_lists()

    def _browse_out_file(self) -> None:
        f = filedialog.asksaveasfilename(
            title="Save bundle JSON",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if f:
            self.enc_out_file.set(f)

    def _browse_in_file(self) -> None:
        f = filedialog.askopenfilename(
            title="Open bundle JSON",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if f:
            self.dec_in_file.set(f)

    def _browse_sender_sign_priv_key(self) -> None:
        f = filedialog.askopenfilename(
            title="Select sender signing private key (PEM)",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
        )
        if f:
            self.enc_sender_sign_priv_path.set(f)

    def _sync_sender_signing_priv_path(self) -> None:
        sender = self.enc_sender.get().strip()
        if not sender:
            return
        try:
            ds = self._ds()
            default_path = ds.private_dir / f"{sender}_sign_priv.pem"
            if not self.enc_sender_sign_priv_path.get().strip():
                self.enc_sender_sign_priv_path.set(str(default_path))
        except Exception:
            return

    def _auto_bundle_filename(self) -> str:
        sender = self.enc_sender.get().strip()
        recipient = self.enc_recipient.get().strip()
        if not sender or not recipient:
            return "bundle.json"
        safe = lambda s: "".join(ch for ch in s if ch.isalnum() or ch in ("-", "_"))
        return f"({safe(sender)})_({safe(recipient)}).json"

    def _apply_auto_out_file(self) -> None:
        name = self._auto_bundle_filename()
        target = str(Path.cwd() / name)
        cur = self.enc_out_file.get().strip()
        looks_like_just_a_folder = False
        if cur:
            try:
                looks_like_just_a_folder = Path(cur).exists() and Path(cur).is_dir()
            except Exception:
                looks_like_just_a_folder = False
            looks_like_just_a_folder = looks_like_just_a_folder or cur.endswith(os.sep) or cur.endswith("/") or cur.endswith("\\")

        if (not cur) or looks_like_just_a_folder or (self._last_auto_out_file is not None and cur == self._last_auto_out_file):
            self.enc_out_file.set(target)
            self._last_auto_out_file = target

    def _on_sender_or_recipient_changed(self) -> None:
        self._sync_sender_signing_priv_path()
        self._update_recipient_public_key_display()
        self._apply_auto_out_file()

    def _on_skip_signing_toggle(self) -> None:
        skip = self.enc_skip_signing.get()
        if skip:
            self.enc_sign_priv_entry.configure(state="disabled")
            self.enc_sign_priv_browse.configure(state="disabled")
            self.enc_sender_sign_priv_path.set("")
            self.enc_tamper_signature.set(False)
        else:
            self.enc_sign_priv_entry.configure(state="normal")
            self.enc_sign_priv_browse.configure(state="normal")
            self._sync_sender_signing_priv_path()

    def _set_text_readonly(self, widget: tk.Text, content: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def _load_rsa_private_key(self, pem_path: Path, *, purpose: str) -> rsa.RSAPrivateKey:
        pem = pem_path.read_bytes()
        try:
            loaded = serialization.load_pem_private_key(pem, password=None)
        except TypeError as e:
            # Common case: "Password was not given but private key is encrypted"
            msg = str(e)
            if "private key is encrypted" in msg.lower():
                pw = simpledialog.askstring(
                    "Private key password required",
                    f"The {purpose} private key is encrypted.\n\nEnter password for:\n{pem_path}",
                    show="*",
                    parent=self,
                )
                if pw is None:
                    raise ValueError("Password entry cancelled.") from e
                loaded = serialization.load_pem_private_key(pem, password=pw.encode("utf-8"))
            else:
                raise

        if not isinstance(loaded, rsa.RSAPrivateKey):
            raise ValueError(f"{purpose} private key is not an RSA private key.")
        return loaded

    def _update_recipient_public_key_display(self) -> None:
        recipient = self.enc_recipient.get().strip()
        if not hasattr(self, "enc_recipient_pub"):
            return
        if not recipient:
            self._set_text_readonly(self.enc_recipient_pub, "")
            return
        try:
            ds = self._ds()
            pem_path = ds.directory_dir / recipient / "enc_pub.pem"
            self._set_text_readonly(self.enc_recipient_pub, pem_path.read_text(encoding="utf-8"))
        except Exception as e:
            self._set_text_readonly(self.enc_recipient_pub, f"(unable to load)\n{e}")

    def _update_sender_signing_public_key_display(self) -> None:
        sender = self.dec_sender.get().strip()
        if not hasattr(self, "dec_sender_pub"):
            return
        if not sender:
            self._set_text_readonly(self.dec_sender_pub, "")
            return
        try:
            ds = self._ds()
            pem_path = ds.directory_dir / sender / "sign_pub.pem"
            self._set_text_readonly(self.dec_sender_pub, pem_path.read_text(encoding="utf-8"))
        except Exception as e:
            self._set_text_readonly(self.dec_sender_pub, f"(unable to load)\n{e}")

        f = filedialog.askopenfilename(
            title="Open bundle JSON",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if f:
            self.dec_in_file.set(f)

    def _open_storage_folder(self) -> None:
        try:
            base = Path(self.base_dir.get()).expanduser().resolve()
            base.mkdir(parents=True, exist_ok=True)
            try:
                base_str = str(base)
                import os

                os.startfile(base_str)  # type: ignore[attr-defined]
            except Exception:
                messagebox.showinfo("Storage folder", f"Storage folder:\n{base}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _gen_keys(self) -> None:
        user = self.keys_user.get().strip()
        if not user:
            messagebox.showerror("Missing field", "Please enter a user.")
            return

        try:
            key_size = int(self.keys_size.get())
        except ValueError:
            messagebox.showerror("Invalid key size", "Key size must be 2048, 3072, or 4096.")
            return

        try:
            ds = self._ds()
            enc_priv, enc_pub = generate_rsa_keypair(key_size=key_size)
            sign_priv, sign_pub = generate_rsa_keypair(key_size=key_size)

            if not self.keys_skip_private_store.get():
                ds.store_private_keys(
                    user,
                    serialize_private_key_pem(enc_priv, None),
                    serialize_private_key_pem(sign_priv, None),
                )
            ds.publish_public_keys(user, serialize_public_key_pem(enc_pub), serialize_public_key_pem(sign_pub))

            self.status.set(f"Generated keys for '{user}'.")
            self._refresh_user_lists()
            messagebox.showinfo(
                "Keys generated",
                f"Generated and published keys for '{user}'.\n\n"
                f"Public:  {ds.directory_dir / user}\n"
                f"Private: {ds.private_dir if not self.keys_skip_private_store.get() else '(not stored)'}",
            )
        except Exception as e:
            messagebox.showerror("Error generating keys", f"{e}\n\n{traceback.format_exc()}")

    def _encrypt(self) -> None:
        sender = self.enc_sender.get().strip()
        recipient = self.enc_recipient.get().strip()
        out_file = self.enc_out_file.get().strip()
        message = self.enc_message.get("1.0", "end").rstrip("\n")

        if not sender or not recipient or not out_file:
            messagebox.showerror("Missing field", "Please fill in sender, recipient, and output file.")
            return

        try:
            ds = self._ds()
            recipient_pub = ds.load_public_keys(recipient)

            if self.enc_skip_signing.get():
                # Create a deliberately unauthenticated bundle by signing with a random key.
                # Verification (using the directory public key) will fail, demonstrating "not authenticated".
                rand_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                sender_signing_priv = rand_priv
            else:
                custom_sign_priv_path = self.enc_sender_sign_priv_path.get().strip()
                if custom_sign_priv_path:
                    sender_signing_priv = self._load_rsa_private_key(Path(custom_sign_priv_path), purpose="sender signing")
                else:
                    sign_path = ds.private_dir / f"{sender}_sign_priv.pem"
                    sender_signing_priv = self._load_rsa_private_key(sign_path, purpose="sender signing")

            bundle = encrypt_then_sign(
                message_ascii=message,
                sender=sender,
                recipient=recipient,
                sender_signing_private=sender_signing_priv,
                recipient_encryption_public=recipient_pub.encryption_public_key,
            )

            if self.enc_tamper_signature.get():
                sig = base64.b64decode(bundle["signature"].encode("ascii"), validate=True)
                if sig:
                    tampered = bytes([sig[0] ^ 0x01]) + sig[1:]
                else:
                    tampered = b"\x01"
                bundle["signature"] = base64.b64encode(tampered).decode("ascii")

            Path(out_file).write_text(json.dumps(bundle, indent=2, sort_keys=True), encoding="utf-8")
            self.status.set(f"Encrypted + signed bundle written to: {out_file}")
            messagebox.showinfo("Success", f"Wrote bundle:\n{out_file}")
        except Exception as e:
            messagebox.showerror("Error encrypting", f"{e}\n\n{traceback.format_exc()}")

    def _decrypt(self) -> None:
        sender = self.dec_sender.get().strip()
        recipient = self.dec_recipient.get().strip()
        in_file = self.dec_in_file.get().strip()

        if not sender or not recipient or not in_file:
            messagebox.showerror("Missing field", "Please fill in sender, recipient, and input file.")
            return

        try:
            ds = self._ds()
            # Authenticity is checked against the directory's published signing public key.
            # If the sender signed with a different (external) key, this will fail.
            sender_pub = ds.load_public_keys(sender)
            dec_path = ds.private_dir / f"{recipient}_enc_priv.pem"
            recipient_enc_priv = self._load_rsa_private_key(dec_path, purpose="recipient decryption")

            bundle = json.loads(Path(in_file).read_text(encoding="utf-8"))
            if self.dec_tamper_private_key.get():
                recipient_enc_priv = rsa.generate_private_key(public_exponent=65537, key_size=recipient_enc_priv.key_size)

            message = verify_then_decrypt(
                bundle=bundle,
                expected_sender=sender,
                expected_recipient=recipient,
                sender_signing_public=sender_pub.signing_public_key,
                recipient_encryption_private=recipient_enc_priv,
            )

            self.dec_output.configure(state="normal")
            self.dec_output.delete("1.0", "end")
            self.dec_output.insert("1.0", message)
            self.dec_output.configure(state="disabled")

            self.status.set("Verified signature; decrypted message.")
            messagebox.showinfo("Success", "Verified signature and decrypted the message.")
        except Exception as e:
            err = f"{e}\n\n{traceback.format_exc()}"
            if hasattr(self, "dec_output"):
                self.dec_output.configure(state="normal")
                self.dec_output.delete("1.0", "end")
                self.dec_output.insert("1.0", err)
                self.dec_output.configure(state="disabled")
            messagebox.showerror("Error decrypting", err)


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()

