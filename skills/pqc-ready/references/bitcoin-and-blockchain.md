# Bitcoin and other blockchains

Snapshot 2026-12-05. Give facts and engineering options. Do not give
investment advice or predict prices. Proposal status changes; check it.

## Why blockchains are a special case

- Ownership is a signature. Bitcoin uses ECDSA and Schnorr over secp256k1;
  Ethereum uses ECDSA over secp256k1 for accounts and BLS12-381 for
  validators; Solana and many others use Ed25519. All are broken by Shor's
  algorithm.
- A broken signature scheme here means theft, not just impersonation, and
  there is no authority to reverse it.
- Public keys are permanent public data once revealed, so an attacker can
  target them at leisure.
- Hash functions (SHA-256, RIPEMD-160, Keccak) and proof-of-work are not the
  primary concern. Grover gives only a quadratic speedup.
- Upgrading requires network-wide consensus, and every holder has to move
  their own coins. Migration time (the "y" in Mosca's inequality) is long.

## Bitcoin exposure

A coin is at risk when its public key is visible on chain. That happens in
three ways:

1. **Early pay-to-public-key outputs** (2009 to 2010), which publish the key
   directly. Roughly 1.7 million BTC.
2. **Reused addresses**: once an address has been spent from, its public key
   is known, and anything still sitting there is exposed.
3. **Taproot (P2TR) outputs**, which place a public key in the output.

One 2026 estimate (Glassnode) put coins with an exposed public key at about
30 percent of supply, around 6 million BTC. Treat this as an estimate.

Coins in hashed address types that have never been spent from reveal only a
hash of the key. They become exposed briefly when spent (the key is revealed
in the mempool before confirmation), which matters only against a fast
quantum attacker.

## Proposals under discussion

- **BIP-360, Pay-to-Merkle-Root (P2MR):** a Taproot-like output type without
  the key-path spend, so no public key sits on chain at rest. Draft, not
  activated. It does not add post-quantum signatures by itself.
- **Post-quantum signature opcodes:** would need a separate soft fork.
  Candidates are SLH-DSA, ML-DSA and FN-DSA.
- **Size is the central cost.** A Schnorr signature is 64 bytes. Candidates
  range from about 666 bytes (FN-DSA-512) to 7,856 bytes (SLH-DSA-128s):
  roughly 10 to 120 times larger, with direct effects on block space and fees.
- **Unmigrated coins:** whether to freeze or otherwise restrict coins that
  never move to a quantum-safe output is an open and contentious debate,
  particularly for the early P2PK coins whose owners may be gone.

Arguments for moving early: migration is slow, exposed keys are a standing
target, and confidence matters. Arguments for caution: larger signatures
reduce throughput, the candidate schemes are young (and several share the
structured-lattice family), and a rushed consensus change is itself a risk.

## Practical guidance to give

For holders:

- Do not reuse addresses. Spend from an address once and move change to a
  fresh one.
- Prefer address types that do not expose the public key at rest while the
  ecosystem decides on a post-quantum path.
- Keep the ability to move funds: maintained wallet software, tested backups.
- Follow the status of BIP-360 and successor proposals rather than acting on
  headlines. There is no post-quantum address type to migrate to on Bitcoin
  mainnet at the time of this snapshot.

For builders (exchanges, custodians, wallets, protocols):

- Inventory key types and exposure across hot, warm and cold storage.
- The systems *around* the chain are ordinary infrastructure and can be fixed
  now: TLS to APIs, HSM and MPC communication channels, backup encryption,
  internal signing services, firmware signing for hardware wallets.
- Design key management and address derivation for agility: new signature
  schemes, larger keys and signatures, new address formats.
- For new chains or L2s, account abstraction or script-level signature
  flexibility makes a later switch far easier than a hard-coded scheme.
- Zero-knowledge systems built on pairings (Groth16, KZG commitments) are
  also quantum-vulnerable; hash-based proof systems (STARK-style) are not.
- Model larger transaction sizes in fee, storage and bandwidth planning.

## Sources

- https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- https://research.glassnode.com/measuring-bitcoins-quantum-exposed-supply/
- https://pqc101.com/#bitcoin
