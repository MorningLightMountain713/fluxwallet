# Fluxwallet — Self-Sovereign Flux Wallet

**A hardened, privacy-capable command-line wallet for the Flux blockchain.**

## Strong Encryption at Rest

Your wallet file (`.fxwl`) is locked down with **AES-256-GCM** encryption, keyed by a master key derived through **Argon2id** (64MB memory-hard, 3 iterations) — the same KDF recommended by OWASP for password hashing. The master key architecture means changing your password rewrites only the header, not the entire file. Writes are atomic with fsync and directory sync — no half-written files after a crash or power loss.

## Hardware-Backed Key Storage

On headless Linux servers, fluxwallet stores your master encryption key directly in the **TPM 2.0** security chip via NV Index storage. No password prompts, no plaintext key files, no secrets in environment variables. The key never leaves the hardware. On macOS, it integrates with **Keychain**; on Linux desktops, **Secret Service/D-Bus**. Falls back gracefully when hardware isn't available.

## Secure Memory — Keys Never Linger

Private keys and mnemonics live in **libsodium-protected memory** with guard pages, mlock, and guaranteed zeroing immune to compiler dead-store elimination. Core dumps are disabled at process start. An atexit handler and signal traps ensure cleanup even on SIGTERM/SIGKILL. When libsodium isn't available, fluxwallet falls back to mlock + manual wipe.

## 2-of-2 Multisig with SSP Key

Pair with the **SSP Key** mobile app for true 2-of-2 co-signing. Neither device alone can spend funds. Transaction requests route through the SSP Relay with Bitcoin-format recoverable signature authentication. The pairing flow uses QR codes — no private keys ever cross the network. Built on BIP48 derivation with P2SH redeem scripts and BIP67 canonical key ordering.

## Shielded Transactions (Sapling)

Send and receive with **Sapling zero-knowledge proofs** — amount and sender hidden behind cryptographic commitments. Powered by a native Rust FFI extension. Supports shielded sends, deshielding (z->t), encrypted memos, and per-transaction diversified addresses for unlinkable payments.

## Full Key Sovereignty

- **BIP39** 24-word mnemonics (256-bit entropy by default)
- **BIP32/BIP44/BIP48** hierarchical deterministic derivation
- **FluxID** identity — a Bitcoin-derived address for FluxOS authentication and message signing, without exposing your wallet password
- Import/export WIF, xpub, compressed pubkeys
- Bitcoin-compatible message signing and verification with recoverable ECDSA signatures

## Built for Automation

Every CLI command accepts `--json` for clean, parseable output with a consistent `{"ok": true, "data": {...}}` / `{"ok": false, "error": "..."}` envelope. Pipe wallet passwords via stdin, use `--key-file` for non-interactive unlocking, or let the TPM/keychain handle it silently. Designed for scripts, CI pipelines, and MCP tool integrations.

## No Legacy Baggage

Flat encrypted file format replaces SQLite — simpler, faster, easier to back up (it's one file). Built-in migration from legacy SQLite databases preserves all wallets, keys, and transaction history. Python 3.13+, fully typed, zero `type: ignore` comments.
