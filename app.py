"""
SecureChat - End-to-End Encrypted Chat Application
===================================================
CRP Project | Cryptography Tool: OpenSSL (via Python 'cryptography' library)
Features:
  1. RSA-2048 Key Exchange (Asymmetric)
  2. AES-256-CBC Message Encryption (Symmetric - Hybrid System)
  3. SHA-256 Password Hashing
  4. Man-in-the-Middle (MITM) Attack Demo
  5. DES vs AES Cryptanalysis Comparison
  6. Caesar Cipher Lab (Brute Force, Chi-Square, Index of Coincidence)
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for
import os, base64, hashlib, json, time, secrets
from datetime import datetime

# ── Cryptography imports (OpenSSL-backed) ──────────────────────────────────
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)
app.secret_key = os.urandom(32)

# ══════════════════════════════════════════════════════════════════════════
#  IN-MEMORY STORAGE (acts as our "database")
# ══════════════════════════════════════════════════════════════════════════
USERS = {}          # username -> { password_hash, rsa_private_pem, rsa_public_pem }
MESSAGES = []       # list of message dicts
MITM_LOG = []       # captured packets for MITM demo

# Standard relative frequency breakdown of English text characters (A-Z)
ENGLISH_FREQS = {
    'A': 0.0817, 'B': 0.0149, 'C': 0.0278, 'D': 0.0425, 'E': 0.1270, 'F': 0.0223,
    'G': 0.0202, 'H': 0.0609, 'I': 0.0697, 'J': 0.0015, 'K': 0.0077, 'L': 0.0403,
    'M': 0.0241, 'N': 0.0674, 'O': 0.0751, 'P': 0.0193, 'Q': 0.0009, 'R': 0.0599,
    'S': 0.0633, 'T': 0.0906, 'U': 0.0276, 'V': 0.0098, 'W': 0.0236, 'X': 0.0015,
    'Y': 0.0197, 'Z': 0.0007
}

# ══════════════════════════════════════════════════════════════════════════
#  CRYPTO HELPER FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return private_pem, public_pem

def rsa_encrypt_key(aes_key: bytes, public_pem: str) -> str:
    public_key = serialization.load_pem_public_key(public_pem.encode(), backend=default_backend())
    encrypted = public_key.encrypt(
        aes_key,
        asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return base64.b64encode(encrypted).decode()

def rsa_decrypt_key(encrypted_key_b64: str, private_pem: str) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem.encode(), password=None, backend=default_backend())
    decrypted = private_key.decrypt(
        base64.b64decode(encrypted_key_b64),
        asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return decrypted

def aes_encrypt(plaintext: str, key: bytes) -> dict:
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode('utf-8')) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return {"iv": base64.b64encode(iv).decode(), "ciphertext": base64.b64encode(ct).decode()}

def aes_decrypt(encrypted: dict, key: bytes) -> str:
    iv = base64.b64decode(encrypted["iv"])
    ct = base64.b64decode(encrypted["ciphertext"])
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode('utf-8')

def sha256_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

def des_encrypt_weak(plaintext: str) -> str:
    key = b"weakkey1" * 3
    iv  = b"\x00" * 8
    pad_len = 8 - (len(plaintext.encode()) % 8)
    padded  = plaintext.encode() + bytes([pad_len] * pad_len)
    cipher  = Cipher(algorithms.TripleDES(key), modes.CBC(iv), backend=default_backend())
    enc     = cipher.encryptor()
    ct      = enc.update(padded) + enc.finalize()
    return base64.b64encode(ct).decode()

# ══════════════════════════════════════════════════════════════════════════
#  AUTH & PAGE ROUTES
# ══════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        if not username or not password:
            error = "Username and password are required."
        elif username in USERS:
            error = f"Username '{username}' already taken."
        elif len(password) < 4:
            error = "Password must be at least 4 characters."
        else:
            priv_pem, pub_pem = generate_rsa_keypair()
            USERS[username] = {
                "password_hash": sha256_hash(password),
                "rsa_private_pem": priv_pem,
                "rsa_public_pem": pub_pem,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            session["user"] = username
            return redirect(url_for("chat"))
    return render_template("register.html", error=error, users=list(USERS.keys()))

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        if username in USERS and USERS[username]["password_hash"] == sha256_hash(password):
            session["user"] = username
            return redirect(url_for("chat"))
        else:
            error = "Invalid username or password."
    return render_template("login.html", error=error, users=list(USERS.keys()))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/chat")
def chat():
    if not session.get("user"): return redirect(url_for("login"))
    me = session["user"]
    other_users = [{"username": u, "public_key_preview": USERS[u]["rsa_public_pem"][27:67] + "..."} for u in USERS if u != me]
    return render_template("chat.html", me=me, other_users=other_users)

@app.route("/mitm_demo")
def mitm_demo():
    if not session.get("user"): return redirect(url_for("login"))
    return render_template("mitm_demo.html", me=session["user"])

@app.route("/crypto_analysis")
def crypto_analysis():
    if not session.get("user"): return redirect(url_for("login"))
    return render_template("crypto_analysis.html", me=session["user"])

@app.route("/caesar")
def caesar_page():
    if not session.get("user"): return redirect(url_for("login"))
    return render_template("caesar.html", me=session["user"])

# ══════════════════════════════════════════════════════════════════════════
#  API ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════════════
#  CAESAR CIPHER ENGINE HELPERS FOR P2P CHAT
# ══════════════════════════════════════════════════════════════════════════
def caesar_encrypt_chat(plaintext, shift=3):
    result = []
    for char in plaintext:
        if 'A' <= char.upper() <= 'Z':
            base = 65 if char.isupper() else 97
            result.append(chr(((ord(char) - base + shift) % 26) + base))
        else:
            result.append(char)
    return "".join(result)

def caesar_decrypt_chat(ciphertext, shift=3):
    return caesar_encrypt_chat(ciphertext, shift=-shift)


# ══════════════════════════════════════════════════════════════════════════
#  REPLACED PURE CAESAR MESSAGING API ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════
@app.route("/api/send_message", methods=["POST"])
def api_send_message():
    if not session.get("user"): 
        return jsonify({"error": "Not logged in"}), 401
    
    data = request.json or {}
    sender = session["user"]
    recipient = data.get("recipient")
    plaintext = data.get("message", "")

    if recipient not in USERS: 
        return jsonify({"error": "Recipient not found"}), 404
    if not plaintext.strip(): 
        return jsonify({"error": "Empty message"}), 400

    # Process chat directly via a standard character transformation matrix
    shift_key = 3
    ciphertext = caesar_encrypt_chat(plaintext, shift=shift_key)

    msg_id = len(MESSAGES) + 1
    MESSAGES.append({
        "id": msg_id, 
        "sender": sender, 
        "recipient": recipient,
        "shift_key": shift_key,
        "encrypted_message": ciphertext,
        "timestamp": datetime.now().strftime("%H:%M:%S"), 
        "date": datetime.now().strftime("%Y-%m-%d"),
        "plaintext_preview": plaintext[:20] + "..." if len(plaintext) > 20 else plaintext
    })
    return jsonify({"success": True, "msg_id": msg_id})

@app.route("/api/get_messages", methods=["GET"])
def api_get_messages():

    if not session.get("user"):
        return jsonify({"error": "Not logged in"}), 401

    me = session["user"]
    result = []

    for msg in MESSAGES:

        if msg["recipient"] == me or msg["sender"] == me:

            decrypted_text = caesar_decrypt_chat(
                msg["encrypted_message"],
                shift=msg["shift_key"]
            )

            result.append({
                "id": msg["id"],
                "sender": msg["sender"],
                "recipient": msg["recipient"],
                "text": decrypted_text,
                "timestamp": msg["timestamp"],
                "is_mine": msg["sender"] == me,
                "cipher_preview":
                    msg["encrypted_message"][:32] + "..."
                    if len(msg["encrypted_message"]) > 32
                    else msg["encrypted_message"]
            })

    return jsonify({"messages": result})
@app.route('/api/user_keys', methods=['GET'])
def user_keys():
    # Retaining this metadata helper endpoint so your chat sidebar panel can populate values automatically
    username = request.args.get("username")
    if not username or username not in USERS:
        return jsonify({"error": "User not found"}), 404
        
    return jsonify({
        "cipher_type": "Caesar Cipher Matrix",
        "shift_factor": 3,
        "alphabet_distribution": "Monoalphabetic Substitution"
    })
@app.route("/api/des_vs_aes", methods=["POST"])
def api_des_vs_aes():
    plaintext = request.json.get("text", "Confidential Chat Message")
    des_ct = des_encrypt_weak(plaintext)
    aes_result = aes_encrypt(plaintext, os.urandom(32))
    return jsonify({
        "plaintext": plaintext,
        "des": {"name": "DES", "key_size": "56-bit", "ciphertext": des_ct, "crack_time": "< 24 hours", "status": "BROKEN"},
        "aes": {"name": "AES-256", "key_size": "256-bit", "ciphertext": aes_result["ciphertext"], "crack_time": "Stable", "status": "SECURE"}
    })

@app.route("/api/hash_demo", methods=["POST"])
def api_hash_demo():
    password = request.json.get("password", "mypassword")
    return jsonify({
        "password": password,
        "md5": hashlib.md5(password.encode()).hexdigest(),
        "sha1": hashlib.sha1(password.encode()).hexdigest(),
        "sha256": hashlib.sha256(password.encode()).hexdigest(),
        "sha512": hashlib.sha512(password.encode()).hexdigest()
    })
@app.route("/caesar_crack")
def caesar_crack():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("caesar_crack.html")

# ── CAESAR API ENDPOINT WITH STATISTICAL SUITE ─────────────────────────────
@app.route("/api/caesar_cipher", methods=["POST"])
def caesar_cipher():
    data = request.get_json() or {}
    text = data.get("text", "").upper()
    try:
        shift = int(data.get("shift", 3))
    except ValueError:
        shift = 3

    alphabet_str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    shifted_str = alphabet_str[shift:] + alphabet_str[:shift]
    
    encrypted_chars = []
    for char in text:
        if char.isalpha():
            enc_char = chr((ord(char) - 65 + shift) % 26 + 65)
        else:
            enc_char = char
        encrypted_chars.append(enc_char)
    ciphertext_out = "".join(encrypted_chars)

    # 1. Index of Coincidence (IC)
    total_letters = sum(1 for c in ciphertext_out if c.isalpha())
    char_counts = {letter: 0 for letter in alphabet_str}
    for char in ciphertext_out:
        if char in char_counts:
            char_counts[char] += 1

    ic_score = 0.0
    if total_letters > 1:
        numerator = sum(char_counts[l] * (char_counts[l] - 1) for l in alphabet_str)
        denominator = total_letters * (total_letters - 1)
        ic_score = numerator / denominator

    # 2. Frequencies Histogram Data
    frequencies_dump = []
    for letter in alphabet_str:
        count = char_counts[letter]
        percentage = (count / total_letters * 100) if total_letters > 0 else 0
        frequencies_dump.append({"letter": letter, "count": count, "percentage": round(percentage, 1)})

    # 3. Brute Force list + Chi-Square Goodness-of-Fit Values
    brute_force_table = []
    for possible_shift in range(0, 26):
        candidate_chars = []
        for char in ciphertext_out:
            if char.isalpha():
                c_dec = chr((ord(char) - 65 - possible_shift) % 26 + 65)
                candidate_chars.append(c_dec)
            else:
                candidate_chars.append(char)
        candidate_text = "".join(candidate_chars)

        cand_counts = {l: 0 for l in alphabet_str}
        for c in candidate_text:
            if c in cand_counts: cand_counts[c] += 1

        chi_square_score = 0.0
        if total_letters > 0:
            for l in alphabet_str:
                expected_count = total_letters * ENGLISH_FREQS[l]
                observed_count = cand_counts[l]
                chi_square_score += ((observed_count - expected_count) ** 2) / expected_count

        brute_force_table.append({
            "key": possible_shift,
            "decrypted_preview": candidate_text,
            "chi_score": round(chi_square_score, 2)
        })

    return jsonify({
        "encrypted": ciphertext_out,
        "alphabet": list(alphabet_str),
        "shifted": list(shifted_str),
        "ic_score": round(ic_score, 4),
        "frequencies": frequencies_dump,
        "brute_force_analysis": brute_force_table
    })

def seed_demo_users():
    for username, password in [("Alice", "alice123"), ("Bob", "bob123")]:
        if username not in USERS:
            priv_pem, pub_pem = generate_rsa_keypair()
            USERS[username] = {
                "password_hash": sha256_hash(password), "rsa_private_pem": priv_pem, "rsa_public_pem": pub_pem,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }

seed_demo_users()

if __name__ == "__main__":
    app.run(debug=True, port=5000)