from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from key_utils import generate_rsa_keypair
from sign_verify import sign_bytes

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

app = Flask(__name__)

# ✅ REQUIRED for session (YOUR MAIN ERROR)
app.secret_key = "secret123"


# ---------------- HOME PAGE ----------------
@app.route("/")
def index():
    public_key = session.pop("public_key", None)
    private_key = session.pop("private_key", None)

    return render_template("index.html",
                           public_key=public_key,
                           private_key=private_key)


# ---------------- GENERATE RSA KEYS ----------------
@app.route("/generate_keys", methods=["POST"])
def generate_keys():
    priv, pub = generate_rsa_keypair()

    public_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    private_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()

    # ✅ Store temporarily
    session["public_key"] = public_pem
    session["private_key"] = private_pem

    # ✅ Redirect to home (IMPORTANT FIX)
    return redirect(url_for("index"))


# ---------------- SIGN TEXT ----------------
@app.route("/sign", methods=["POST"])
def sign():
    message = request.form.get("message")

    if not message:
        return jsonify({"error": "Message is empty"})

    key_file = request.files.get("private_key")

    if not key_file:
        return jsonify({"error": "Private key not uploaded"})

    key_data = key_file.read()

    private_key = serialization.load_pem_private_key(
        key_data,
        password=None
    )

    signature = sign_bytes(private_key, message.encode())

    return jsonify({
        "signature": signature.hex()
    })


# ---------------- SIGN FILE ----------------
@app.route("/sign-file", methods=["POST"])
def sign_file():
    file = request.files.get("data_file")

    if not file:
        return jsonify({"error": "No file uploaded"})

    key_file = request.files.get("private_key")

    if not key_file:
        return jsonify({"error": "Private key not uploaded"})

    key_data = key_file.read()

    private_key = serialization.load_pem_private_key(
        key_data,
        password=None
    )

    file_data = file.read()

    signature = sign_bytes(private_key, file_data)

    return jsonify({
        "signature": signature.hex()
    })


# ---------------- VERIFY TEXT ----------------
@app.route("/verify", methods=["POST"])
def verify():
    message = request.form.get("message")
    signature_hex = request.form.get("signature")

    if not message or not signature_hex:
        return jsonify({"valid": False})

    try:
        signature = bytes.fromhex(signature_hex)
    except:
        return jsonify({"valid": False})

    key_file = request.files.get("public_key")

    if not key_file:
        return jsonify({"valid": False})

    key_data = key_file.read()

    public_key = serialization.load_pem_public_key(key_data)

    try:
        public_key.verify(
            signature,
            message.encode(),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return jsonify({"valid": True})

    except Exception:
        return jsonify({"valid": False})


# ---------------- VERIFY FILE ----------------
@app.route("/verify-file", methods=["POST"])
def verify_file():
    file = request.files.get("file")
    signature_hex = request.form.get("signature")
    key_file = request.files.get("public_key")

    if not file or not signature_hex or not key_file:
        return jsonify({"valid": False})

    try:
        signature = bytes.fromhex(signature_hex)
    except:
        return jsonify({"valid": False})

    file_data = file.read()
    public_key = serialization.load_pem_public_key(key_file.read())

    try:
        public_key.verify(
            signature,
            file_data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return jsonify({"valid": True})

    except Exception:
        return jsonify({"valid": False})

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)


# ✅ REQUIRED FOR VERCEL
def handler(request):
    return app(request.environ, lambda *args: None)