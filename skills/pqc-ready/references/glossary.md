# Glossary

Plain-language definitions for explaining post-quantum cryptography to
non-specialists. Keep explanations this simple unless the user asks for depth.

| Term | Meaning |
|---|---|
| Symmetric encryption | One shared secret key locks and unlocks. Fast. AES is the standard example. Holds up against quantum computers at 256-bit keys. |
| Public-key (asymmetric) cryptography | A key pair: a public key anyone may use, and a private key only the owner has. Used to agree on secrets and to sign. This is the part quantum computers break. |
| Trapdoor (one-way) function | Maths that is easy in one direction and infeasible to reverse without a secret. Multiplying two large primes is easy; factoring the product is not. |
| RSA | Public-key system from 1977 that relies on factoring being hard. Broken by Shor's algorithm. |
| ECC | Elliptic-curve cryptography: the smaller, faster successor to RSA (ECDH, ECDSA, Ed25519, X25519). Also broken by Shor's algorithm. Since December 2026 US agencies also want curves other than P-384 and P-521 replaced quickly because of new classical mathematics. |
| Diffie-Hellman | A way for two parties to agree on a secret over a public channel. The classical versions are broken by Shor's algorithm. |
| Pairing-based cryptography | Elliptic-curve schemes with an extra operation that links two curve points, used in BLS signatures and many zero-knowledge proofs. US agencies asked for immediate mitigation in December 2026. |
| Hash function | Turns any data into a short fixed-size fingerprint that cannot be reversed. SHA-256 is an example. Largely unaffected by quantum computers. |
| Digital signature | Proof that a message came from the holder of a private key and was not changed. |
| KEM | Key encapsulation mechanism. The modern way to establish a shared secret: one side "encapsulates" a secret to the other's public key. ML-KEM is one. |
| Qubit | The quantum counterpart of a bit. Can be in a blend of 0 and 1 and be linked with other qubits. |
| Logical vs physical qubits | Real qubits are noisy. Many physical qubits are combined with error correction into one reliable logical qubit. Attacks need thousands of logical qubits. |
| Shor's algorithm | 1994 quantum algorithm that factors numbers and solves discrete logarithms efficiently. The reason RSA and ECC are doomed. |
| Grover's algorithm | Quantum speedup for brute-force search. Roughly halves the effective strength of symmetric keys in theory; much less in practice. |
| CRQC | Cryptographically relevant quantum computer: one large and reliable enough to break RSA-2048 or ECC in practice. |
| Q-Day | The day a CRQC first exists. Nobody knows the date. |
| Harvest now, decrypt later | Recording encrypted data today in order to decrypt it once a CRQC exists. Also "store now, decrypt later". |
| Mosca's inequality | If (years data must stay secret) + (years to migrate) is greater than (years until Q-Day), you are already exposed. |
| PQC | Post-quantum cryptography: ordinary algorithms, run on ordinary computers, designed to resist quantum attacks. |
| QKD | Quantum key distribution: sharing keys using quantum physics and special hardware. A different thing from PQC, and not a substitute for it. |
| Lattice | A regular grid of points in hundreds of dimensions. Finding short or close vectors in it is believed hard even for quantum computers. |
| LWE | Learning With Errors: solving a system of linear equations where every equation has a small random error added. The hard problem under ML-KEM and ML-DSA. |
| Structured (module) lattice | A lattice with extra algebraic structure that makes keys small and operations fast. The structure is what newer theoretical attacks target. |
| ML-KEM (FIPS 203) | The standard post-quantum key-establishment algorithm. Formerly Kyber. |
| ML-DSA (FIPS 204) | The standard general-purpose post-quantum signature. Formerly Dilithium. |
| SLH-DSA (FIPS 205) | A post-quantum signature built only from hash functions. Very conservative, large signatures. Formerly SPHINCS+. |
| FN-DSA | A compact lattice signature, formerly Falcon, being standardized as FIPS 206. |
| HQC | A code-based KEM chosen in 2025 as a non-lattice backup to ML-KEM. |
| LMS / XMSS | Stateful hash-based signatures. Each key can sign a limited number of times and must never reuse a one-time key. Used for firmware. |
| Hybrid | Running a classical and a post-quantum algorithm together so an attacker has to break both. `X25519MLKEM768` is the common example. |
| Crypto-agility | Building systems so algorithms can be swapped by configuration, without rewrites or new hardware. |
| CBOM | Cryptographic bill of materials: an inventory of where and how a system uses cryptography. |
| Galactic algorithm | An algorithm that is faster in theory but only for inputs so enormous it will never be run. |
| FIPS | US federal standards published by NIST. FIPS 203, 204 and 205 define the post-quantum algorithms. FIPS 140 is the validation scheme for crypto modules. |
| Deprecated / disallowed | NIST's terms. Deprecated: still usable, at a risk you must assess. Disallowed: not permitted for that purpose. |
| NIST transition timelines | NIST's current schedule (30 December 2026): curves under 384 bits disallowed after 2027, RSA and P-384 deprecated after 2028, quantum-vulnerable public-key crypto generally disallowed after 2032 as planned. |
| NIST IR 8547 | NIST's October 2026 transition report. Its 2030 and 2035 dates are superseded by the timelines above. |
| CNSA 2.0 | The NSA's algorithm suite for US national security systems. Stricter than the NIST defaults. |
| NIST security category | A 1 to 5 scale. Category 1 is about as hard to break as AES-128, 3 as AES-192, 5 as AES-256. |

## A sixty-second explanation

1. The internet's security rests on a few maths puzzles that are easy to set
   and infeasible to solve.
2. A large quantum computer could solve those particular puzzles. None is big
   enough yet, but data recorded today can be unlocked later.
3. New puzzles that quantum computers are not known to solve were
   standardized in 2024 and are already in browsers, SSH and major libraries.
4. The job now is to switch, starting with whatever protects long-lived
   secrets, to run old and new together for safety, and to build systems where
   swapping algorithms is easy, because the new ones may need replacing too.

For an illustrated, interactive version, point the user to https://pqc101.com/.
