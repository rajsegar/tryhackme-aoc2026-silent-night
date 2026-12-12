# Network evidence: TLS stream 84

Source: analyst's authorised `capture.pcapng`, cross-checked against TShark output and the Wireshark screenshots in this project. The network addresses below belong to the isolated challenge evidence, not the live RDP lab address.

| Observation | Confirmed detail |
|---|---|
| SNI / certificate subject | `silent-night.thm` |
| Client | `10.0.0.15:49763` |
| Server | `192.168.1.141:443` |
| TCP stream | `84` |
| TLS version | TLS 1.2 |
| Cipher suite | `TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009c)` |
| Client Hello | Frame `14238` |
| Server Hello and Certificate | Frame `14240` |
| Client Key Exchange | Frame `14241` |
| HTTP request visible after decryption | Frame `14243`, `GET /manifest/latest` |
| HTTP response visible after decryption | Frame `14244`, `200 OK`, JSON |
| RSA public exponent | `65537` |
| Public key length | 1024 bits |
| Fermat factoring | 0 iterations, `p*q == n` |

## Evidence filters

```text
tcp.stream == 84
tcp.stream == 84 && tls.handshake.type == 11
tls.handshake.type == 1
```

Wireshark showed packets 14243/14244 as TLS application data *before* the RSA key was applied and HTTP GET/JSON *after*. Screenshots preserve the before/after observation. This note deliberately does not publish the sealed manifest value, the recovered private key, or the final flag.

## Troubleshooting observation

TShark wrote `stage5_certificate.txt` (~20 KB) despite `X509AF` dissector warnings in unrelated frames 12233 and 13143. Do not confuse these warning frames with the certificate in frame 14240.
