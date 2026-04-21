# RSA-OAEP Authenticated Encryption (Encrypt-then-Sign)

This project demonstrates authenticated encryption using **encrypt-then-sign** with **separate RSA keypairs**:

- **Encryption**: hybrid encryption (AES-256-GCM for the message, RSA-OAEP-SHA256 to wrap the AES key)
- **Authenticity**: RSA-PSS-SHA256 signature over the encrypted bundle
- **Directory service**: local filesystem folder that stores users' published public keys

## Install

```powershell
python -m pip install -r requirements.txt
```

## Run (GUI)

```powershell
python .\rsa_oaep_auth_gui.py
```

Notes:

- The GUI auto-suggests the bundle filename as `(Sender)_(Recipient).json`.
- The GUI can intentionally produce an **unauthenticated** bundle (by signing with a key that does not match the directory). In that case, verify/decrypt will report it as **not authentic**.

## Files created

- `directory/<user>/enc_pub.pem`: user's encryption public key
- `directory/<user>/sign_pub.pem`: user's signing public key
- `private_keys/<user>_enc_priv.pem`: user's encryption private key
- `private_keys/<user>_sign_priv.pem`: user's signing private key

## How the authenticated + encryption scheme works (AES + RSA-OAEP + signing)

Each encrypted message is saved as a JSON “bundle”. The bundle contains an AES-encrypted ciphertext plus the metadata needed to verify and decrypt it.

- **Confidentiality (encryption)**
  - A fresh random **AES-256 key** is generated per message.
  - The plaintext message is encrypted with **AES-GCM** (an AEAD mode) using a random nonce.
  - The AES key is then **wrapped** for the recipient using the recipient’s **RSA encryption public key** with **RSA-OAEP (SHA-256)**. Only the recipient (who has the matching RSA private key) can unwrap the AES key.

- **Authentication + integrity (signing)**
  - The sender signs the **entire unsigned bundle** (canonical JSON bytes of the bundle fields) using the sender’s **RSA signing private key** with **RSA-PSS (SHA-256)**.
  - The receiver verifies that signature using the sender’s **published signing public key** from the directory service. If verification fails, the message is treated as **not authentic** (it may be modified or forged).

- **Why this is “encrypt-then-sign”**
  - The signature is computed over the **encrypted** data (and its metadata), so the receiver first verifies the signature and only then decrypts.
