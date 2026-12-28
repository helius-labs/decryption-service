# decryption-service

A sender can pay a Solana address before its owner has a shielded wallet. The decryption enclave derives the keys of that address and issues the sender a fresh AES key for each transaction. The owner signs each batch to open. The enclave returns the plaintexts encrypted to an ML-KEM-1024 key the owner's wallet just created. An owner can also export its seeds and open its UTXOs without the service.

The transfer publishes the recipient's Solana address. That is how the wallet finds the UTXOs.

The enclave is firewalled. Wallets call the public Helius edge proxy, which admits an API key and forwards `/v1/decryption/operations` to the enclave. The enclave attaches its own Nitro Boot Proof directly to each reply. The [spec](docs/spec.md) is the path, the checks, and the security assumptions.

[Enclave](decryption-service) · [Wire](wire) · [TypeScript client](client/sdk) · [Rust client](client/rust)

[Examples](examples/rust) encrypt and open a UTXO against a hosted devnet enclave. [Turnkey example](examples/turnkey) does the same with a Turnkey-managed owner.

`just ci` runs the full Rust and TypeScript test, lint, and build suites. Deployment requirements and design are in [docs/deployment.md](docs/deployment.md); operator release tooling is in [xtask/README.md](xtask/README.md).
