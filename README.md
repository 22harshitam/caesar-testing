# 🔐 SecureChat — E2E Encrypted Chat App
## CRP Project | Cryptography Tool: OpenSSL (Python `cryptography` library)

---

## 📋 Features
| Feature | Description |
|---|---|
| **RSA-2048 Key Exchange** | Each user gets unique RSA keypair on registration |
| **AES-256-CBC Encryption** | Every message encrypted with fresh AES session key |
| **Hybrid Cryptosystem** | RSA protects AES key — same as TLS 1.3 |
| **SHA-256 Hashing** | Passwords stored as hashes, never plaintext |
| **MITM Attack Demo** | Live simulation of attack with/without encryption |
| **DES vs AES Analysis** | Cryptanalysis comparison with real ciphertext |
| **Hash Comparison** | MD5 vs SHA-1 vs SHA-256 vs SHA-512 |

---

## 🚀 How to Run

### Step 1 — Install dependencies
```bash
pip install flask cryptography
```

### Step 2 — Run the app
```bash
python app.py
```

### Step 3 — Open browser
```
http://127.0.0.1:5000
```

---

## 👤 Demo Accounts (pre-loaded)
| Username | Password |
|---|---|
| Alice | alice123 |
| Bob | bob123 |

---

## 📄 Pages
1. `/login` — SHA-256 hashed password login
2. `/register` — Register with RSA key generation
3. `/chat` — E2E encrypted chat with live crypto flow panel
4. `/mitm_demo` — Man-in-the-Middle attack simulation
5. `/crypto_analysis` — DES vs AES + Hash comparison

---

## 🔧 Tech Stack
- **Backend:** Python 3 + Flask
- **Cryptography:** Python `cryptography` library (OpenSSL-backed)
  - `RSA-2048` — asymmetric key exchange
  - `AES-256-CBC` — symmetric message encryption
  - `SHA-256` — password hashing
  - `3DES` — DES simulation for cryptanalysis demo
- **Frontend:** HTML5 + CSS3 + Vanilla JavaScript

---

## 📚 OpenSSL Commands (Practical Study)

### Generate RSA key pair
```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

### Encrypt with AES-256
```bash
openssl enc -aes-256-cbc -in message.txt -out message.enc -k secretkey
```

### Decrypt
```bash
openssl enc -d -aes-256-cbc -in message.enc -out message.txt -k secretkey
```

### Hash a password
```bash
echo -n "admin123" | openssl dgst -sha256
```

### Encrypt with RSA public key
```bash
openssl rsautl -encrypt -inkey public.pem -pubin -in aeskey.bin -out aeskey.enc
```
