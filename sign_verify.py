"""
sign_verify.py
A command-line utility to generate keys, sign and verify messages/files using RSA + SHA-256.

Usage examples (in terminal):
  python sign_verify.py genkeys --priv private.pem --pub public.pem --size 2048
  python sign_verify.py sign --priv private.pem --in message.txt --out signature.bin
  python sign_verify.py verify --pub public.pem --in message.txt --sig signature.bin
  python sign_verify.py sign-text --priv private.pem --text "hello" --out signature.bin
  python sign_verify.py verify-text --pub public.pem --text "hello" --sig signature.bin

"""

import argparse
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from key_utils import (
    generate_rsa_keypair,
    save_private_key_to_pem,
    save_public_key_to_pem,
    load_private_key_from_pem,
    load_public_key_from_pem,
)


def sign_bytes(private_key, data: bytes) -> bytes:
    """
    Sign bytes using RSA PKCS#1 v1.5 and SHA256. Returns signature bytes.
    """
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


def verify_bytes(public_key, data: bytes, signature: bytes) -> bool:
    """
    Verify signature. Returns True if valid, False otherwise.
    """
    try:
        public_key.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(description="RSA digital signature CLI (PKCS#1 v1.5 + SHA256)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # genkeys
    g = sub.add_parser("genkeys", help="Generate RSA keypair")
    g.add_argument("--priv", required=True, help="Private key output path (PEM)")
    g.add_argument("--pub", required=True, help="Public key output path (PEM)")
    g.add_argument("--size", type=int, default=2048, help="Key size (2048, 3072, 4096)")
    g.add_argument("--passphrase", help="(optional) passphrase to encrypt private key")

    # sign (file)
    s = sub.add_parser("sign", help="Sign a file")
    s.add_argument("--priv", required=True, help="Private key PEM")
    s.add_argument("--in", dest="infile", required=True, help="Input file to sign")
    s.add_argument("--out", required=True, help="Output signature file (binary)")

    # verify (file)
    v = sub.add_parser("verify", help="Verify a file signature")
    v.add_argument("--pub", required=True, help="Public key PEM")
    v.add_argument("--in", dest="infile", required=True, help="Input file to verify")
    v.add_argument("--sig", required=True, help="Signature file (binary)")

    # sign-text
    st = sub.add_parser("sign-text", help="Sign a short text string")
    st.add_argument("--priv", required=True, help="Private key PEM")
    st.add_argument("--text", required=True, help="Text to sign")
    st.add_argument("--out", required=True, help="Output signature file (binary)")

    # verify-text
    vt = sub.add_parser("verify-text", help="Verify a text string signature")
    vt.add_argument("--pub", required=True, help="Public key PEM")
    vt.add_argument("--text", required=True, help="Text to verify")
    vt.add_argument("--sig", required=True, help="Signature file (binary)")

    args = parser.parse_args()

    if args.cmd == "genkeys":
        priv, pub = generate_rsa_keypair(key_size=args.size)
        passphrase_bytes = args.passphrase.encode("utf-8") if args.passphrase else None
        save_private_key_to_pem(priv, args.priv, passphrase=passphrase_bytes)
        save_public_key_to_pem(pub, args.pub)
        print(f"Generated keys: private -> {args.priv}, public -> {args.pub}")

    elif args.cmd == "sign":
        private_key = load_private_key_from_pem(args.priv)
        with open(args.infile, "rb") as f:
            data = f.read()
        sig = sign_bytes(private_key, data)
        with open(args.out, "wb") as f:
            f.write(sig)
        # also write base64 version for easy copy/paste
        with open(args.out + ".b64", "w") as f:
            f.write(base64.b64encode(sig).decode("utf-8"))
        print(f"Signature written to {args.out} and base64 to {args.out}.b64")

    elif args.cmd == "verify":
        public_key = load_public_key_from_pem(args.pub)
        with open(args.infile, "rb") as f:
            data = f.read()
        with open(args.sig, "rb") as f:
            sig = f.read()
        ok = verify_bytes(public_key, data, sig)
        print("Signature valid." if ok else "Signature INVALID!")

    elif args.cmd == "sign-text":
        private_key = load_private_key_from_pem(args.priv)
        data = args.text.encode("utf-8")
        sig = sign_bytes(private_key, data)
        with open(args.out, "wb") as f:
            f.write(sig)
        with open(args.out + ".b64", "w") as f:
            f.write(base64.b64encode(sig).decode("utf-8"))
        print(f"Text signature written to {args.out} and base64 to {args.out}.b64")

    elif args.cmd == "verify-text":
        public_key = load_public_key_from_pem(args.pub)
        data = args.text.encode("utf-8")
        with open(args.sig, "rb") as f:
            sig = f.read()
        ok = verify_bytes(public_key, data, sig)
        print("Signature valid." if ok else "Signature INVALID!")


if __name__ == "__main__":
    main()
