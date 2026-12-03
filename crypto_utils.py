# crypto_utils.py - the cryptography used by the server (and by Eve in the lab)
import base64

from cryptography.exceptions import InvalidSignature
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()

def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)

def cmac(key: bytes, data: bytes) -> bytes:
    """AES-CMAC: 16-byte seal."""
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()

def cmac_ok(key: bytes, data: bytes, tag: bytes) -> bool:
    c = CMAC(algorithms.AES(key))
    c.update(data)
    try:
        c.verify(tag)               # constant-time comparison
        return True
    except InvalidSignature:
        return False

def aes_gcm_encrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    """Return AES-GCM ciphertext with its 16-byte authentication tag appended."""
    return AESGCM(key).encrypt(nonce, data, aad)

def aes_gcm_decrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    """Verify the AES-GCM tag and return plaintext."""
    return AESGCM(key).decrypt(nonce, data, aad)

def argon2id(secret: bytes, salt: bytes) -> bytes:
    """Slow, memory-hard password hash (64 MB, 3 passes)."""
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4,
                    memory_cost=64 * 1024).derive(secret)
