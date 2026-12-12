"""Offline RC4 decoding of the authorised Silent Night manifest.

Run after 02_reconstruct_token.py. Never commit local-secrets/depot-token.bin.
Usage: python scripts/06_decrypt_manifest.py --manifest examples/manifest.json
"""
import argparse
import json
from pathlib import Path
from crypto_utils import rc4


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, default=Path('examples/manifest.json'))
    parser.add_argument('--key-file', type=Path, default=Path('local-secrets/depot-token.bin'))
    args = parser.parse_args()
    record = json.loads(args.manifest.read_text(encoding='utf-8'))
    if record.get('cipher', '').lower() != 'rc4' or record.get('encoding', '').lower() != 'hex':
        parser.error('Expected cipher=rc4 and encoding=hex')
    if record.get('key', '').lower() != 'depot token':
        parser.error('Unexpected key descriptor: inspect the JSON before proceeding')
    key = args.key_file.read_bytes()
    if len(key) != 23:
        parser.error('Expected a 23-byte depot token')
    sealed = bytes.fromhex(record['sealed'])
    fragment = rc4(sealed, key)
    print('Encrypted bytes:', len(sealed))
    print('Decrypted bytes:', len(fragment))
    print('Second fragment (local-only):', fragment.decode('utf-8'))
    print('Complete flag (local-only):', (key + fragment).decode('utf-8'))


if __name__ == '__main__':
    main()
