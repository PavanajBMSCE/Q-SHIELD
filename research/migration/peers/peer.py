"""PyJWT (migrated) as a JOSE peer.  issue ALG KEY | verify ALG KEY TOKENFILE"""
import sys, jwt
op, alg, key = sys.argv[1:4]; k = open(key, "rb").read()
try:
    if op == "issue": print(jwt.encode({"sub": "peer"}, k, algorithm=alg), end="")
    else: print("VALID", jwt.decode(open(sys.argv[4]).read().strip(), k, algorithms=[alg])["sub"], end="")
except Exception as e: print("INVALID", type(e).__name__, e, end="")
