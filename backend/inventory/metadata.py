"""Algorithm-family and parameter-set metadata used by Q-SHIELD inventory.

PQC records created from scanner detections are static references only. This
module deliberately does not infer successful runtime verification.
"""

import re

PQC_ALGORITHMS = {"ML-KEM", "ML-DSA", "SLH-DSA"}

INVENTORY_ALGORITHMS = {
    "RSA", "ECC", "AES", "DES",
    "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-3",
    "DH", "DSA", "MD2", "MD4", "RIPEMD", "RC2", "RC4", "RC5", "IDEA", "Blowfish", "CAST5",
    "Skipjack", "XOR", "ChaCha20", "Camellia", "SEED", "SM4", "ARIA", "KDF",
    *PQC_ALGORITHMS,
}


def extract_parameter_set(algorithm, evidence_lines):
    """Extract a parameter-set identifier from scanner evidence only."""
    evidence = "\n".join(
        str(item.get("detected_usage", ""))
        for item in (evidence_lines or [])
        if item.get("detected_usage")
    )

    if algorithm == "ML-KEM":
        match = re.search(
            r"(?<![A-Za-z0-9])ML[-_ ]?KEM[-_ ]?(512|768|1024)(?![0-9])",
            evidence,
            re.IGNORECASE,
        )
        return f"ML-KEM-{match.group(1)}" if match else "Unknown parameter set"

    if algorithm == "ML-DSA":
        match = re.search(
            r"(?<![A-Za-z0-9])ML[-_ ]?DSA[-_ ]?(44|65|87)(?![0-9])",
            evidence,
            re.IGNORECASE,
        )
        return f"ML-DSA-{match.group(1)}" if match else "Unknown parameter set"

    if algorithm == "SLH-DSA":
        match = re.search(
            r"(?<![A-Za-z0-9])SLH[-_ ]?DSA[-_ ]?(SHA2|SHAKE)[-_ ]?(128|192|256)[-_ ]?([SF])",
            evidence,
            re.IGNORECASE,
        )
        if match:
            return (
                f"SLH-DSA-{match.group(1).upper()}-"
                f"{match.group(2)}{match.group(3).lower()}"
            )
        return "Unknown parameter set"

    return None
