"""Purely synthetic Fermat factorisation demo, independent of challenge data."""
from math import isqrt
p, q = 101, 103
n = p * q
a = isqrt(n)
if a * a < n:
    a += 1
steps = 0
while True:
    difference = a * a - n
    b = isqrt(difference)
    if b * b == difference:
        print('n:', n, 'factors:', a - b, a + b, 'steps:', steps)
        assert (a-b)*(a+b) == n
        break
    a += 1
    steps += 1
