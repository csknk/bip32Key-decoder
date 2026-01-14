#! /usr/bin/env python3
# decode.py
# author David Egan <csknk@protonmail.com>
#
# Uses bip32utils library to decode a BIP32Key
# --------------------------------------------------------------------------------------

import sys

from bip32utils import BIP32Key


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <arg>", file=sys.stderr)
        sys.exit(1)

    xKey = sys.argv[1]
    k = BIP32Key.fromExtendedKey(xKey)

    print("depth:", k.depth)
    print("child index:", k.index)
    print("chain code:", k.ChainCode().hex())
    print("pubkey:", k.PublicKey().hex())
    print("fingerprint", k.Fingerprint().hex())


if __name__ == "__main__":
    main()
