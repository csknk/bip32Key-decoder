# BIP32 Public Key Decoder

An extended public key (“xpub”) is a public key plus extra metadata that allows you to derive a whole branch of child public keys (and therefore addresses) without knowing any private keys.

- `xpub...`: extended public key (mainnet)
- `xprv...`: extended private key (mainnet)
- `tpub...` / `tprv...`: testnet equivalents

These are defined by [BIP32][bip32].

BIP32 allows many keys/addresses to be generated from one seed, organized as a tree:

- The seed/xprv is kept secure - for example in an offline hardware signing device.
- The xpub can be added to a watch-only wallet/server to generate addresses and monitor balances, without the ability to spend funds.

This small utility decodes extended public keys as defined by BIP32.

## Extended PUblic Key Serialization

BIP32 specifies an extended key serialization (then Base58Check-encodes it).

Extended public and private keys are serialized as follows:

- 4 bytes: version bytes
- 1 byte: depth: 0x00 for master nodes, 0x01 for level-1 derived keys
- 4 bytes: the fingerprint of the parent's key (`0x00000000` if master key)
- 4 bytes: child number
- 32 bytes: the chain code
- 33 bytes: the public key or private key data (serP(K) for public keys, 0x00 || ser256(k) for private keys)

## Version

The familiar xpub/xprv prefix comes from the version bytes used before Base58Check encoding. BIP32 lists the mainnet/testnet version constants as follows:

- `0x0488B21E`: Mainnet public key, resulting base58Check prefix: `xpub...`
- `0x0488ADE4`: Mainnet private, resulting base58Check prefix: `xprv...`
- `0x043587CF`: Testnet public, resulting base58Check prefix: `tpub...`
- `0x04358394`: Testnet private, resulting base58Check prefix: `trpv...`

## Child Number

The child number is the 4-byte big-endian encoding of the derivation index i that produced this key `(x_par / i)`, with `0x00000000` used only as a sentinel for the master key, not a real derivation.

`x_par / i` is BIP32 specific notation. It means the extended key obtained by applying the BIP-32 child-key-derivation function to parent extended key `x_par` with index `i`.

| Index i    | Meaning             | Bytes       |
| ---------- | ------------------- | ----------- |
| 0          | First normal child  | 00 00 00 00 |
| 1          | second normal child | 00 00 00 01 |
| 44         | BIP44 purpose       | 00 00 00 2c |
| 0x80000000 | hardened child 0'   | 80 00 00 00 |

## Derivation paths: how xpubs relate to BIP44/49/84

BIP32 defines the tree mechanics; other BIPs define conventions for where things live in the tree.

Common account-style paths:

- BIP44 (legacy P2PKH): m / 44' / coin_type' / account' / change / address_index
- BIP84 (native segwit P2WPKH): same structure but purpose 84'

Important: you’ll often export an account-level xpub (e.g., at .../account') so the receiver can derive all receiving/change addresses for that account.

[bip32]: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
