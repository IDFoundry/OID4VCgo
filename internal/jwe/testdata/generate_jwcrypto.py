"""Regenerate jwcrypto.json with Python and jwcrypto 1.6.3.

Run this file directly. Each run generates fresh ephemeral keys and IVs.
The checked-in ciphertexts run in the Go test suite without Python.
"""

import json
from pathlib import Path

from jwcrypto import jwe, jwk

# Bob's published test key from RFC 7518, Appendix C.
recipient = jwk.JWK(
    kty="EC",
    crv="P-256",
    x="weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ",
    y="e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck",
    d="VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw",
)
plaintext = '{"credential_issuer":"https://issuer.example","scope":"example_credential"}'
vectors = {}
for enc in ("A128GCM", "A192GCM", "A256GCM"):
    vectors[enc] = {}
    for mode in ("uncompressed", "DEF"):
        header = {"alg": "ECDH-ES", "enc": enc, "apu": "QWxpY2U", "apv": "Qm9i"}
        if mode == "DEF":
            header["zip"] = mode
        token = jwe.JWE(plaintext.encode(), protected=header, recipient=recipient.public())
        vectors[enc][mode] = token.serialize(compact=True)

fixture = {"recipient_d": recipient.d, "plaintext": plaintext, "vectors": vectors}
Path(__file__).with_name("jwcrypto.json").write_text(json.dumps(fixture, indent=2) + "\n")
