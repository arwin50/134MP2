import argparse
import base64
import json
import os
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data_b64: str) -> bytes:
    return base64.b64decode(data_b64.encode("ascii"), validate=True)


def _json_canonical_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _require_short_ascii_message(msg: str) -> bytes:
    try:
        raw = msg.encode("ascii")
    except UnicodeEncodeError as e:
        raise ValueError("Message must be ASCII.") from e
    if len(raw) > 140:
        raise ValueError("Message must be at most 140 ASCII characters.")
    return raw


@dataclass(frozen=True)
class UserPublicKeys:
    encryption_public_key: rsa.RSAPublicKey
    signing_public_key: rsa.RSAPublicKey


@dataclass(frozen=True)
class UserPrivateKeys:
    encryption_private_key: rsa.RSAPrivateKey
    signing_private_key: rsa.RSAPrivateKey


class DirectoryService:
    """
    Simple trusted directory service backed by the filesystem.

    - Public keys published to:  directory/<user>/enc_pub.pem and sign_pub.pem
    - Private keys stored at:    private_keys/<user>_enc_priv.pem and <user>_sign_priv.pem
    """

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.directory_dir = base_dir / "directory"
        self.private_dir = base_dir / "private_keys"
        self.directory_dir.mkdir(parents=True, exist_ok=True)
        self.private_dir.mkdir(parents=True, exist_ok=True)

    def _user_dir(self, user: str) -> Path:
        return self.directory_dir / user

    def publish_public_keys(self, user: str, enc_pub_pem: bytes, sign_pub_pem: bytes) -> None:
        udir = self._user_dir(user)
        udir.mkdir(parents=True, exist_ok=True)
        (udir / "enc_pub.pem").write_bytes(enc_pub_pem)
        (udir / "sign_pub.pem").write_bytes(sign_pub_pem)

    def load_public_keys(self, user: str) -> UserPublicKeys:
        udir = self._user_dir(user)
        enc_pem = (udir / "enc_pub.pem").read_bytes()
        sign_pem = (udir / "sign_pub.pem").read_bytes()

        enc_pub = serialization.load_pem_public_key(enc_pem)
        sign_pub = serialization.load_pem_public_key(sign_pem)
        if not isinstance(enc_pub, rsa.RSAPublicKey) or not isinstance(sign_pub, rsa.RSAPublicKey):
            raise ValueError("Directory contains non-RSA public keys (unsupported in this assignment).")
        return UserPublicKeys(encryption_public_key=enc_pub, signing_public_key=sign_pub)

    def store_private_keys(self, user: str, enc_priv_pem: bytes, sign_priv_pem: bytes) -> None:
        (self.private_dir / f"{user}_enc_priv.pem").write_bytes(enc_priv_pem)
        (self.private_dir / f"{user}_sign_priv.pem").write_bytes(sign_priv_pem)

    def load_private_keys(self, user: str, password: str | None = None) -> UserPrivateKeys:
        enc_pem = (self.private_dir / f"{user}_enc_priv.pem").read_bytes()
        sign_pem = (self.private_dir / f"{user}_sign_priv.pem").read_bytes()

        pw_bytes = None if password is None else password.encode("utf-8")
        enc_priv = serialization.load_pem_private_key(enc_pem, password=pw_bytes)
        sign_priv = serialization.load_pem_private_key(sign_pem, password=pw_bytes)
        if not isinstance(enc_priv, rsa.RSAPrivateKey) or not isinstance(sign_priv, rsa.RSAPrivateKey):
            raise ValueError("Private key store contains non-RSA keys (unsupported in this assignment).")
        return UserPrivateKeys(encryption_private_key=enc_priv, signing_private_key=sign_priv)


def generate_rsa_keypair(key_size: int = 2048) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return priv, priv.public_key()


def serialize_private_key_pem(priv: rsa.RSAPrivateKey, password: str | None) -> bytes:
    if password:
        enc = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        enc = serialization.NoEncryption()
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )


def serialize_public_key_pem(pub: rsa.RSAPublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def encrypt_then_sign(
    *,
    message_ascii: str,
    sender: str,
    recipient: str,
    sender_signing_private: rsa.RSAPrivateKey,
    recipient_encryption_public: rsa.RSAPublicKey,
) -> Dict[str, Any]:
    plaintext = _require_short_ascii_message(message_ascii)

    # RSA isn't meant for bulk plaintext; do a standard hybrid:
    # - Encrypt message with AES-GCM
    # - Encrypt (wrap) AES key with RSA-OAEP
    aes_key = secrets.token_bytes(32)  # AES-256
    nonce = secrets.token_bytes(12)
    aad = f"{sender}->{recipient}".encode("utf-8")
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

    wrapped_key = recipient_encryption_public.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    unsigned = {
        "v": 1,
        "scheme": "encrypt-then-sign",
        "kdf": None,
        "aead": "AES-256-GCM",
        "key_wrap": "RSA-OAEP-SHA256",
        "sig": "RSA-PSS-SHA256",
        "from": sender,
        "to": recipient,
        "aad": _b64e(aad),
        "wrapped_key": _b64e(wrapped_key),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }

    signature = sender_signing_private.sign(
        _json_canonical_bytes(unsigned),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    return {**unsigned, "signature": _b64e(signature)}


def verify_then_decrypt(
    *,
    bundle: Dict[str, Any],
    expected_sender: str,
    expected_recipient: str,
    sender_signing_public: rsa.RSAPublicKey,
    recipient_encryption_private: rsa.RSAPrivateKey,
) -> str:
    for k in ("v", "from", "to", "aad", "wrapped_key", "nonce", "ciphertext", "signature"):
        if k not in bundle:
            raise ValueError(f"Bundle missing required field: {k}")

    if bundle["from"] != expected_sender:
        raise ValueError("Sender mismatch.")
    if bundle["to"] != expected_recipient:
        raise ValueError("Recipient mismatch.")

    signature = _b64d(bundle["signature"])
    unsigned = dict(bundle)
    unsigned.pop("signature", None)

    try:
        sender_signing_public.verify(
            signature,
            _json_canonical_bytes(unsigned),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    except InvalidSignature as e:
        raise ValueError("Signature verification failed (message not authentic).") from e

    aad = _b64d(bundle["aad"])
    wrapped_key = _b64d(bundle["wrapped_key"])
    nonce = _b64d(bundle["nonce"])
    ciphertext = _b64d(bundle["ciphertext"])

    aes_key = recipient_encryption_private.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    return plaintext.decode("ascii")


def cmd_gen_keys(args: argparse.Namespace) -> int:
    ds = DirectoryService(Path(args.base_dir))
    enc_priv, enc_pub = generate_rsa_keypair(key_size=args.key_size)
    sign_priv, sign_pub = generate_rsa_keypair(key_size=args.key_size)

    enc_priv_pem = serialize_private_key_pem(enc_priv, args.password)
    sign_priv_pem = serialize_private_key_pem(sign_priv, args.password)
    enc_pub_pem = serialize_public_key_pem(enc_pub)
    sign_pub_pem = serialize_public_key_pem(sign_pub)

    ds.store_private_keys(args.user, enc_priv_pem, sign_priv_pem)
    ds.publish_public_keys(args.user, enc_pub_pem, sign_pub_pem)

    print(f"Generated and published keys for user '{args.user}'.")
    print(f"- Public keys:  {ds.directory_dir / args.user}")
    print(f"- Private keys: {ds.private_dir}")
    return 0


def cmd_show_pub(args: argparse.Namespace) -> int:
    ds = DirectoryService(Path(args.base_dir))
    udir = ds.directory_dir / args.user
    print((udir / "enc_pub.pem").read_text(encoding="utf-8"))
    print((udir / "sign_pub.pem").read_text(encoding="utf-8"))
    return 0


def cmd_encrypt(args: argparse.Namespace) -> int:
    ds = DirectoryService(Path(args.base_dir))
    sender_priv = ds.load_private_keys(args.sender, password=args.password)
    recipient_pub = ds.load_public_keys(args.recipient)

    bundle = encrypt_then_sign(
        message_ascii=args.message,
        sender=args.sender,
        recipient=args.recipient,
        sender_signing_private=sender_priv.signing_private_key,
        recipient_encryption_public=recipient_pub.encryption_public_key,
    )

    out_path = Path(args.out_file)
    out_path.write_text(json.dumps(bundle, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote bundle to {out_path}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    ds = DirectoryService(Path(args.base_dir))
    recipient_priv = ds.load_private_keys(args.recipient, password=args.password)
    sender_pub = ds.load_public_keys(args.sender)

    bundle = json.loads(Path(args.in_file).read_text(encoding="utf-8"))
    message = verify_then_decrypt(
        bundle=bundle,
        expected_sender=args.sender,
        expected_recipient=args.recipient,
        sender_signing_public=sender_pub.signing_public_key,
        recipient_encryption_private=recipient_priv.encryption_private_key,
    )
    print(message)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rsa_oaep_auth.py",
        description="RSA-OAEP encrypt-then-sign (authenticity) demo using a local trusted directory service.",
    )
    p.add_argument(
        "--base-dir",
        default=str(Path.cwd()),
        help="Base directory for key storage (default: current directory).",
    )

    sp = p.add_subparsers(dest="cmd", required=True)

    g = sp.add_parser("gen-keys", help="Generate separate encryption+signing keypairs for a user.")
    g.add_argument("--user", required=True)
    g.add_argument("--key-size", type=int, default=2048, choices=(2048, 3072, 4096))
    g.add_argument("--password", default=None, help="Encrypt private keys with this password (optional).")
    g.set_defaults(func=cmd_gen_keys)

    show = sp.add_parser("show-pub", help="Print a user's published public keys (PEM).")
    show.add_argument("--user", required=True)
    show.set_defaults(func=cmd_show_pub)

    e = sp.add_parser("encrypt", help="Encrypt-then-sign a short ASCII message into a JSON bundle.")
    e.add_argument("--sender", required=True, help="User sending the message (signs it).")
    e.add_argument("--recipient", required=True, help="User receiving the message (decrypts it).")
    e.add_argument("--message", required=True, help="ASCII message (<= 140 chars).")
    e.add_argument("--out-file", required=True, help="Where to write the JSON bundle.")
    e.add_argument("--password", default=None, help="Password for sender private keys (if set).")
    e.set_defaults(func=cmd_encrypt)

    d = sp.add_parser("decrypt", help="Verify-then-decrypt a JSON bundle and print the message.")
    d.add_argument("--sender", required=True, help="Expected sender (used to fetch signing public key).")
    d.add_argument("--recipient", required=True, help="Recipient (used to load decryption private key).")
    d.add_argument("--in-file", required=True, help="Path to JSON bundle.")
    d.add_argument("--password", default=None, help="Password for recipient private keys (if set).")
    d.set_defaults(func=cmd_decrypt)

    return p


def main(argv: list[str]) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
