# Documentation only: RSA key_size=4096 must NOT be used for inventory inference.
from cryptography.hazmat.primitives.asymmetric import rsa
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
