"""Small, dependency-free primitives for the *authorised* Silent Night CTF.

RC4 is obsolete and insecure; do not use it to protect real information.
"""


def xor_token(session: bytes, table: bytes) -> bytes:
    """Reconstruct the 23-byte depot token described by VerQueryValueW."""
    if not (1 <= len(session) <= 63):
        raise ValueError("DEPOT_SESSION must contain 1..63 bytes")
    if len(table) != 23:
        raise ValueError("Expected a 23-byte DLL table")
    return bytes(session[i % len(session)] ^ table[i] for i in range(23))


def rc4(data: bytes, key: bytes) -> bytes:
    """Symmetric RC4 encryption/decryption for historical challenge artefacts."""
    if not key:
        raise ValueError("RC4 key must not be empty")
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for value in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(value ^ s[(s[i] + s[j]) % 256])
    return bytes(out)
