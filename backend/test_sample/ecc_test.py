"""Q-SHIELD ML-KEM-768 + HKDF + AES-256-GCM validation."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# 1. ML-KEM-768 key generation
private_key = MLKEM768PrivateKey.generate()
public_key = private_key.public_key()

# 2. Encapsulation and decapsulation
secret1, kem_ciphertext = public_key.encapsulate()
secret2 = private_key.decapsulate(kem_ciphertext)

assert secret1 == secret2
print("ML-KEM-768 key generation: PASS")
print("ML-KEM encapsulation/decapsulation: PASS")
print("Shared-secret equality: PASS")

# 3. HKDF-SHA256 key derivation
salt = os.urandom(16)

key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=salt,
    info=b"Q-SHIELD ML-KEM-768 demo"
).derive(secret1)

print("HKDF-SHA256 key derivation: PASS")

# 4. AES-256-GCM authenticated encryption
aes = AESGCM(key)
nonce = os.urandom(12)
plaintext = b"Q-SHIELD post-quantum migration demonstration"
aad = b"Q-SHIELD metadata"

ciphertext = aes.encrypt(nonce, plaintext, aad)

# 5. Normal authenticated decryption
recovered = aes.decrypt(nonce, ciphertext, aad)

assert recovered == plaintext

print("AES-256-GCM authenticated encryption/decryption: PASS")
print("Plaintext integrity: PASS")

# 6. Tampering test
tampered = bytearray(ciphertext)
tampered[0] ^= 1

try:
    aes.decrypt(nonce, bytes(tampered), aad)
    raise AssertionError("Tampering was not detected")
except InvalidTag:
    print("AES-256-GCM tamper detection: PASS")

print("\nML-KEM ciphertext bytes:", len(kem_ciphertext))
print("AES-GCM ciphertext bytes:", len(ciphertext))
print("Recovered plaintext matches:", recovered == plaintext)
print("\nALL TESTS PASSED")