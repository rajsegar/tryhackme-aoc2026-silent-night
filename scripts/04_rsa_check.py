"""Inspect the public RSA key in the Silent Night CTF packet capture.

Uses the specific DER RSAPublicKey prefix present in the supplied lab capture.
No external Python packages required. Does not decrypt traffic.
"""
from pathlib import Path
from math import isqrt
import sys

pcap = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('capture.pcapng')
data = pcap.read_bytes()

# DER RSAPublicKey ::= SEQUENCE { INTEGER modulus, INTEGER publicExponent }
# Here the modulus is a 1024-bit INTEGER with a leading 00 sign byte.
marker = bytes.fromhex('30 81 89 02 81 81 00')
offset = data.find(marker)
if offset < 0 or data.find(marker, offset + 1) >= 0:
    raise SystemExit('Expected a unique RSA public-key DER marker; verify the PCAP.')
modulus_bytes = data[offset + len(marker): offset + len(marker) + 128]
n = int.from_bytes(modulus_bytes, 'big')
exponent_bytes = data[offset + len(marker) + 128:offset + len(marker) + 128 + 5]
if exponent_bytes != bytes.fromhex('02 03 01 00 01') or n.bit_length() != 1024:
    raise SystemExit('RSA layout validation failed; stop instead of guessing.')
e = 65537
print(f'Capture: {pcap}')
print(f'RSA modulus size: {n.bit_length()} bits')
print(f'Public exponent: {e}')
print(f'Public modulus n: {n:x}')

a = isqrt(n)
if a * a < n:
    a += 1
for steps in range(100000):
    b2 = a*a - n
    b = isqrt(b2)
    if b*b == b2:
        p, q = a-b, a+b
        print(f'Fermat steps: {steps}')
        print(f'p*q == n: {p*q == n}')
        print(f'p (hex): {p:x}')
        print(f'q (hex): {q:x}')
        break
    a += 1
else:
    print('No close-factor pair found within 100,000 iterations.')
