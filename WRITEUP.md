# MP2 Writeup — RSA-OAEP Authenticated Encryption (Encrypt-then-Sign)

## Overview

This project implements **authenticated encryption** of short ASCII messages (≤ 140 characters) using the **encrypt-then-sign** scheme. It is built with Python and the `cryptography` library. Two interfaces are provided: a command-line tool (`rsa_oaep_auth.py`) and a graphical interface (`rsa_oaep_auth_gui.py`).

---

## Design Decisions

### Why not encrypt directly with RSA?

RSA is not designed to encrypt arbitrary-length plaintext. Instead, the program uses a standard **hybrid encryption** approach:

1. Generate a fresh random **AES-256** key for each message.
2. Encrypt the plaintext with **AES-256-GCM** (an AEAD cipher).
3. Encrypt (wrap) the AES key using **RSA-OAEP-SHA256** so only the intended recipient can recover it.

This lets RSA-OAEP handle key transport (where it excels) while AES-GCM handles the bulk data.

### Separate keypairs for encryption and signing

Each user has **two distinct RSA keypairs**:

| Keypair | Purpose | Algorithm |
|---|---|---|
| Encryption keypair | Wrap/unwrap the per-message AES key | RSA-OAEP-SHA256 |
| Signing keypair | Sign/verify the encrypted bundle | RSA-PSS-SHA256 |

Keeping these separate follows cryptographic best practice — reusing a single key for both encryption and signing can create subtle vulnerabilities.

### Encrypt-then-Sign

The signature is computed **over the already-encrypted bundle** (not over the plaintext). This means:

- The receiver can verify authenticity *before* doing any decryption work.
- The ciphertext, wrapped key, nonce, and all metadata are covered by the signature, so any tampering is detected.

### Trusted Directory Service

Public keys are published to a local folder acting as a **trusted directory service**:

```
<base-dir>/
  directory/
    <user>/
      enc_pub.pem      ← encryption public key (shared openly)
      sign_pub.pem     ← signing public key (shared openly)
  private_keys/
    <user>_enc_priv.pem   ← encryption private key (keep secret)
    <user>_sign_priv.pem  ← signing private key (keep secret)
```

During encryption the sender looks up the recipient's `enc_pub.pem`; during verification the recipient looks up the sender's `sign_pub.pem`. This simulates a real PKI directory without requiring a network server.

### Bundle Format

Each encrypted message is saved as a JSON file with the following fields:

```json
{
  "v": 1,
  "scheme": "encrypt-then-sign",
  "aead": "AES-256-GCM",
  "key_wrap": "RSA-OAEP-SHA256",
  "sig": "RSA-PSS-SHA256",
  "from": "<sender username>",
  "to": "<recipient username>",
  "aad": "<base64 of 'sender->recipient' used as AES-GCM AAD>",
  "wrapped_key": "<base64 RSA-OAEP-encrypted AES key>",
  "nonce": "<base64 AES-GCM nonce>",
  "ciphertext": "<base64 AES-GCM ciphertext+tag>",
  "signature": "<base64 RSA-PSS signature over all fields above>"
}
```

The signature covers the canonical JSON serialization of every field *except* `signature` itself (keys sorted, no extra whitespace), so even reordering fields would be caught.

---

## Installation

Requires Python 3.10+ and one third-party package:

```bash
pip install -r requirements.txt
```

`requirements.txt` contains:
```
cryptography>=42.0.0
```

---

## Usage — Graphical Interface (recommended)

```bash
python rsa_oaep_auth_gui.py
```

The GUI has three tabs that mirror the three steps below.

### Step 1 — Generate Keys (Tab 1)

1. Set the **Base folder** (top of the window). This is the root of the directory service. All users sharing the same folder can encrypt/decrypt with each other.
2. Go to **Tab 1 — Generate Keys**.
3. Enter a **username** and select an RSA key size (2048 / 3072 / 4096 bits).
4. Click **Generate + Publish Keys**.

Repeat for every user who will send or receive messages.

### Step 2 — Encrypt + Sign (Tab 2)

1. Select the **Sender** (the user whose signing private key will be used).
2. Select the **Recipient** (the user whose encryption public key will be used). Their public key is displayed for reference.
3. The output bundle filename is auto-filled as `(Sender)_(Recipient).json`. Change it if needed.
4. Type the message (ASCII, max 140 characters) in the message box.
5. Click **Encrypt + Sign**. A JSON bundle is written to disk.

**Demo options on this tab:**
- **Unauthenticated (do not sign)** — signs with a randomly generated key that does not match any directory entry, so the receiver's verify step will fail. Use this to demonstrate what happens when authentication fails.
- **Tamper signature** — flips one bit in the signature after signing. Verification will also fail.

### Step 3 — Verify + Decrypt (Tab 3)

1. Select the **Expected sender** (whose signing public key is fetched from the directory).
2. Select the **Recipient** (whose decryption private key is loaded from `private_keys/`).
3. Browse to the bundle JSON file.
4. Click **Verify + Decrypt**. The program first checks the signature; only if it passes does it decrypt and display the message.

**Demo option on this tab:**
- **Tamper recipient private key** — swaps in a freshly generated random key before decryption. The AES key unwrap will fail, demonstrating what happens with the wrong key.

---

## Usage — Command-Line Interface

### Generate keys for a user

```bash
python rsa_oaep_auth.py gen-keys --user alice
python rsa_oaep_auth.py gen-keys --user bob
```

Optional flags:
- `--key-size 3072` — use 3072-bit RSA (default: 2048)
- `--password secret` — encrypt private keys with a passphrase
- `--base-dir /path/to/dir` — use a custom base directory (default: current directory)

### Show a user's published public keys

```bash
python rsa_oaep_auth.py show-pub --user alice
```

### Encrypt and sign a message

```bash
python rsa_oaep_auth.py encrypt \
  --sender alice \
  --recipient bob \
  --message "Hello, Bob!" \
  --out-file bundle.json
```

This writes the authenticated-encryption bundle to `bundle.json`.

### Verify and decrypt a message

```bash
python rsa_oaep_auth.py decrypt \
  --sender alice \
  --recipient bob \
  --in-file bundle.json
```

This verifies Alice's signature first, then decrypts and prints the message.

---

## End-to-End Example (CLI)

```bash
# 1. Generate keys for two users
python rsa_oaep_auth.py gen-keys --user alice
python rsa_oaep_auth.py gen-keys --user bob

# 2. Alice sends an encrypted, signed message to Bob
python rsa_oaep_auth.py encrypt \
  --sender alice --recipient bob \
  --message "Meet me at the library at 3pm." \
  --out-file alice_to_bob.json

# 3. Bob verifies and decrypts it
python rsa_oaep_auth.py decrypt \
  --sender alice --recipient bob \
  --in-file alice_to_bob.json
# Output: Meet me at the library at 3pm.
```
