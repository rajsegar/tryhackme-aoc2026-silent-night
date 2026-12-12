"""Reconstruct the depot token locally using YOUR memory-image evidence.

The session value is requested interactively so it is not placed in shell history.
The output is saved to local-secrets/, which this repo's .gitignore excludes.

Usage:
  python scripts/02_reconstruct_token.py --dll "C:\\path\\to\\suspicious_version.dll"
"""
import argparse
from getpass import getpass
from pathlib import Path
from crypto_utils import xor_token


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dll', type=Path, required=True, help='28,672-byte Volatility DLL dump')
    parser.add_argument('--table-offset', type=lambda s: int(s, 0), default=0x20B0,
                        help='File offset of the 23-byte table (default 0x20B0 for this lab)')
    parser.add_argument('--out', type=Path, default=Path('local-secrets/depot-token.bin'))
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if args.table_offset < 0 or args.table_offset + 23 > len(data):
        parser.error('Table offset is outside the DLL data')
    table = data[args.table_offset:args.table_offset + 23]
    session = getpass('DEPOT_SESSION (input hidden): ').encode('ascii')
    token = xor_token(session, table)
    print('Table length:', len(table))
    print('Token length:', len(token))
    print('Token (local-only):', repr(token))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(token)
    print('Saved token to:', args.out)
    print('IMPORTANT: do not commit local-secrets/ to GitHub.')


if __name__ == '__main__':
    main()
