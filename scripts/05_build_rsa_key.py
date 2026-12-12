"""Rebuild a TLS RSA private key from the weak public certificate in the
user-supplied Silent Night TryHackMe capture. Intended only for this lab.

Usage: python stage5_build_rsa_key.py capture.pcapng
Requires: pip install cryptography
"""
from pathlib import Path
from math import isqrt
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

capture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('capture.pcapng')
data = capture.read_bytes()
marker = bytes.fromhex('30 81 89 02 81 81 00')
offset = data.find(marker)
if offset < 0 or data.find(marker, offset + 1) >= 0:
    raise SystemExit('RSA public key marker missing or not unique.')
modulus_bytes = data[offset + len(marker): offset + len(marker) + 128]
n = int.from_bytes(modulus_bytes, 'big')
if data[offset + len(marker) + 128: offset + len(marker) + 133] != bytes.fromhex('02 03 01 00 01') or n.bit_length() != 1024:
    raise SystemExit('Unexpected RSA public key encoding.')
e = 65537

a = isqrt(n)
if a*a < n:
    a += 1
for iterations in range(100000):
    delta = a*a - n
    b = isqrt(delta)
    if b*b == delta:
        p, q = a-b, a+b
        break
    a += 1
else:
    raise SystemExit('No close factors found in 100000 iterations')
if p*q != n or p < 2 or q < 2:
    raise SystemExit('Invalid factorisation')
# RSA private-key exponents
d = pow(e, -1, (p-1)*(q-1))
private_numbers = rsa.RSAPrivateNumbers(
    p=p, q=q, d=d,
    dmp1=d%(p-1), dmq1=d%(q-1), iqmp=pow(q, -1, p),
    public_numbers=rsa.RSAPublicNumbers(e=e, n=n),
)
key = private_numbers.private_key()
if key.public_key().public_numbers() != rsa.RSAPublicNumbers(e=e, n=n):
    raise SystemExit('RSA key validation failed')
out = capture.with_name('silent-night-rsa.pem')
out.write_bytes(key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption(),
))
print(f'Fermat steps: {iterations}')
print(f'p*q == n: {p*q == n}')
print('Private RSA key verified against certificate public key: True')
print('Saved private key:', out.resolve())
