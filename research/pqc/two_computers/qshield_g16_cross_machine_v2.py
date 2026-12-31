
import os
import sys
import json
import socket
import base64
import hashlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


HOST = "192.168.0.214"
PORT = 48731
TIMEOUT = 30

MODES = (
    "normal",
    "empty",
    "unicode",
    "tamper_ciphertext",
    "tamper_aad",
    "tamper_key",
    "wrong_recipient",
)

NEGATIVE = {
    "tamper_ciphertext",
    "tamper_aad",
    "tamper_key",
    "wrong_recipient",
}


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(data):
    return base64.b64decode(data, validate=True)


def send_json(sock, data):
    sock.sendall((json.dumps(data) + "\n").encode("utf-8"))


def receive_json(reader):
    line = reader.readline()
    if not line:
        raise ConnectionError("Peer closed connection")
    return json.loads(line)


def derive_key(secret):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"QSHIELD-G16-AES256-GCM",
    ).derive(secret)


def expected_message(mode):
    if mode == "empty":
        return b""
    if mode == "unicode":
        return "Q-SHIELD LAN test \u2014 \u0928\u092e\u0938\u094d\u0924\u0947".encode("utf-8")
    return b"QSHIELD-G16-VALID-MESSAGE"


def make_packet(suite, mode, message, rsa_public, kem_public):
    nonce = os.urandom(12)
    aad = b"QSHIELD-G16-AAD"

    if suite == "RSA":
        recipient = rsa_public

        if mode == "wrong_recipient":
            recipient = rsa.generate_private_key(
                public_exponent=65537,
                key_size=3072,
            ).public_key()

        aes_key = os.urandom(32)

        wrapped = recipient.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        kem_ciphertext = b""

    else:
        recipient = kem_public

        if mode == "wrong_recipient":
            recipient = MLKEM768PrivateKey.generate().public_key()

        shared_secret, kem_ciphertext = recipient.encapsulate()
        aes_key = derive_key(shared_secret)
        wrapped = b""

    ciphertext = AESGCM(aes_key).encrypt(nonce, message, aad)

    if mode == "tamper_ciphertext":
        ciphertext = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])

    elif mode == "tamper_aad":
        aad = b"QSHIELD-G16-TAMPER"

    elif mode == "tamper_key":
        if suite == "RSA":
            wrapped = wrapped[:-1] + bytes([wrapped[-1] ^ 1])
        else:
            kem_ciphertext = (
                kem_ciphertext[:-1]
                + bytes([kem_ciphertext[-1] ^ 1])
            )

    return {
        "suite": suite,
        "mode": mode,
        "nonce": encode(nonce),
        "aad": encode(aad),
        "ciphertext": encode(ciphertext),
        "wrapped": encode(wrapped),
        "kem_ciphertext": encode(kem_ciphertext),
    }


def receiver():
    rsa_private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )
    kem_private = MLKEM768PrivateKey.generate()

    rsa_public_bytes = rsa_private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kem_public_bytes = kem_private.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    results = []
    address = None

    print("PC1 V2 receiver ready:", HOST, PORT, flush=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(1)

        conn, address = server.accept()

        with conn:
            reader = conn.makefile("r", encoding="utf-8")

            print("Connected sender:", address, flush=True)

            send_json(conn, {
                "rsa_public": encode(rsa_public_bytes),
                "kem_public": encode(kem_public_bytes),
                "rsa_fingerprint": hashlib.sha256(
                    rsa_public_bytes
                ).hexdigest(),
                "kem_fingerprint": hashlib.sha256(
                    kem_public_bytes
                ).hexdigest(),
            })

            while True:
                packet = receive_json(reader)

                if packet.get("action") == "finish":
                    break

                suite = packet.get("suite")
                mode = packet.get("mode")
                passed = False
                detail = ""

                try:
                    if suite not in ("RSA", "MLKEM768"):
                        raise ValueError("Unknown cryptographic suite")

                    if mode not in MODES:
                        raise ValueError("Unknown test mode")

                    nonce = decode(packet["nonce"])
                    aad = decode(packet["aad"])
                    ciphertext = decode(packet["ciphertext"])

                    if len(nonce) != 12:
                        raise ValueError("Invalid AES-GCM nonce length")

                    expected_rejection = False

                    if suite == "RSA":
                        try:
                            aes_key = rsa_private.decrypt(
                                decode(packet["wrapped"]),
                                padding.OAEP(
                                    mgf=padding.MGF1(
                                        algorithm=hashes.SHA256()
                                    ),
                                    algorithm=hashes.SHA256(),
                                    label=None,
                                ),
                            )
                        except ValueError:
                            if mode in ("tamper_key", "wrong_recipient"):
                                expected_rejection = True
                                detail = "RSA-OAEP rejected invalid wrapped key"
                            else:
                                raise

                    else:
                        shared_secret = kem_private.decapsulate(
                            decode(packet["kem_ciphertext"])
                        )
                        aes_key = derive_key(shared_secret)

                    if not expected_rejection:
                        try:
                            plaintext = AESGCM(aes_key).decrypt(
                                nonce,
                                ciphertext,
                                aad,
                            )
                        except InvalidTag:
                            if mode in NEGATIVE:
                                expected_rejection = True
                                detail = "AES-GCM authentication rejected packet"
                            else:
                                raise

                    if mode in NEGATIVE:
                        passed = expected_rejection

                        if not passed:
                            detail = "Negative test unexpectedly decrypted"

                    else:
                        passed = (
                            not expected_rejection
                            and plaintext == expected_message(mode)
                        )

                        if not passed:
                            detail = "Plaintext mismatch"

                except Exception as exc:
                    passed = False
                    detail = (
                        "Unexpected exception: "
                        + type(exc).__name__
                        + ": "
                        + str(exc)
                    )

                result = {
                    "suite": suite,
                    "case": mode,
                    "result": "PASS" if passed else "FAIL",
                    "detail": detail or "Expected behaviour verified",
                }

                results.append(result)
                send_json(conn, result)
                print(result, flush=True)

    evidence = {
        "experiment": "Q-SHIELD G1.6 Cross-Machine V2",
        "role": "receiver",
        "peer": str(address),
        "results": results,
        "passed": sum(x["result"] == "PASS" for x in results),
        "total": len(results),
    }

    path = os.path.join(
        os.path.expanduser("~"),
        "Desktop",
        "QSHIELD_G16_LAN",
        "pc1_receiver_evidence_v2.json",
    )

    with open(path, "w", encoding="utf-8") as file:
        json.dump(evidence, file, indent=2)

    print("Evidence saved:", path)
    print("TOTAL:", evidence["passed"], "/", evidence["total"])


def sender():
    results = []

    with socket.create_connection(
        (HOST, PORT),
        timeout=TIMEOUT,
    ) as sock:

        reader = sock.makefile("r", encoding="utf-8")
        print("Connected to PC1 V2")

        public = receive_json(reader)

        rsa_bytes = decode(public["rsa_public"])
        kem_bytes = decode(public["kem_public"])

        print("RSA fingerprint:", public["rsa_fingerprint"])
        print("ML-KEM fingerprint:", public["kem_fingerprint"])

        rsa_public = serialization.load_pem_public_key(rsa_bytes)
        kem_public = serialization.load_der_public_key(kem_bytes)

        cases = [
            (mode, expected_message(mode))
            for mode in MODES
        ]

        for suite in ("RSA", "MLKEM768"):
            for mode, message in cases:
                packet = make_packet(
                    suite,
                    mode,
                    message,
                    rsa_public,
                    kem_public,
                )

                send_json(sock, packet)
                result = receive_json(reader)
                results.append(result)
                print(result)

        send_json(sock, {"action": "finish"})

    evidence = {
        "experiment": "Q-SHIELD G1.6 Cross-Machine V2",
        "role": "sender",
        "receiver": HOST,
        "results": results,
        "passed": sum(x["result"] == "PASS" for x in results),
        "total": len(results),
    }

    path = os.path.join(
        os.path.expanduser("~"),
        "Desktop",
        "QSHIELD_G16_LAN",
        "pc2_sender_evidence_v2.json",
    )

    with open(path, "w", encoding="utf-8") as file:
        json.dump(evidence, file, indent=2)

    print("Evidence saved:", path)
    print("TOTAL:", evidence["passed"], "/", evidence["total"])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python qshield_g16_cross_machine_v2.py receiver|sender")
        sys.exit(1)

    if sys.argv[1] == "receiver":
        receiver()
    elif sys.argv[1] == "sender":
        sender()
    else:
        print("Invalid mode")
        sys.exit(1)
