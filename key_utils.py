"""
key_utils.py
Utilities to generate, save, load RSA keys using the `cryptography` package.
"""

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from typing import Tuple


def generate_rsa_keypair(key_size: int = 2048) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """
    Generate an RSA key pair.
    :param key_size: 2048 or 3072 recommended (4096 slower).
    :return: (private_key, public_key)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size
    )
    public_key = private_key.public_key()
    return private_key, public_key


def save_private_key_to_pem(private_key, filepath: str, passphrase: bytes = None):
    """
    Save private key to PEM. If passphrase provided, key is encrypted.
    :param private_key: RSAPrivateKey
    :param filepath: output file path
    :param passphrase: bytes password (e.g., b"mysecret") or None
    """
    if passphrase:
        enc_algo = serialization.BestAvailableEncryption(passphrase)
    else:
        enc_algo = serialization.NoEncryption()

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc_algo
    )
    with open(filepath, "wb") as f:
        f.write(pem)


def save_public_key_to_pem(public_key, filepath: str):
    """
    Save public key to PEM (SubjectPublicKeyInfo).
    """
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(filepath, "wb") as f:
        f.write(pem)


def load_private_key_from_pem(filepath: str, passphrase: bytes = None):
    """
    Load private key from PEM file. passphrase if the key is encrypted.
    """
    with open(filepath, "rb") as f:
        data = f.read()
    private_key = serialization.load_pem_private_key(data, password=passphrase)
    return private_key


def load_public_key_from_pem(filepath: str):
    """
    Load public key from PEM file.
    """
    with open(filepath, "rb") as f:
        data = f.read()
    public_key = serialization.load_pem_public_key(data)
    return public_key
