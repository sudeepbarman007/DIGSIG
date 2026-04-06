"""
example_usage.py
Demonstration script: generate keys, sign a message, verify signature, and show a tamper test.
Run:
  python example_usage.py
"""

from key_utils import generate_rsa_keypair, save_private_key_to_pem, save_public_key_to_pem, load_public_key_from_pem
from sign_verify import sign_bytes, verify_bytes


def demo():
    # 1. Generate keys
    priv, pub = generate_rsa_keypair(2048)
    save_private_key_to_pem(priv, "demo_private.pem")
    save_public_key_to_pem(pub, "demo_public.pem")
    print("Saved demo_private.pem and demo_public.pem")

    # 2. Sign a message
    message = b"This is a test message for digital signature demo."
    signature = sign_bytes(priv, message)
    with open("demo_signature.bin", "wb") as f:
        f.write(signature)
    print("Signature saved to demo_signature.bin")

    # 3. Verify
    pub_loaded = load_public_key_from_pem("demo_public.pem")
    ok = verify_bytes(pub_loaded, message, signature)
    print("Verification result (should be True):", ok)

    # 4. Tamper test
    tampered = b"This is a tampered message."
    ok2 = verify_bytes(pub_loaded, tampered, signature)
    print("Verification on tampered message (should be False):", ok2)


if __name__ == "__main__":
    demo()
