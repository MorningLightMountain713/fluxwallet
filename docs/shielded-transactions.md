# Shielded Transactions on Flux

## How Sapling Shielded Transactions Work

Flux supports Sapling shielded transactions — the same zero-knowledge proof system used by Zcash. Shielded transactions hide the sender, receiver, and amount on-chain using zk-SNARK proofs.

### Key Concepts

- **Transparent address** (`t1...`): Like Bitcoin — amounts and addresses visible on-chain
- **Shielded address** (`za1...`): Amounts and recipients are encrypted. Only the holder of the viewing key can see them.
- **Note**: A shielded "coin" — contains a value, randomness, and recipient address, encrypted on-chain
- **Commitment**: A hash of a note, published on-chain. Proves the note exists without revealing its contents.
- **Nullifier**: A unique tag published when spending a note. Prevents double-spending but can't be linked to the original commitment.
- **Witness**: A Merkle authentication path proving a note's commitment exists in the global tree

## Alice Sends Shielded FLUX to Bob

### Setup

Alice and Bob each create a wallet:

```
fluxwallet wallet create alice
fluxwallet wallet create bob
```

Each wallet automatically gets:
- A transparent receive address (`t1...`)
- A shielded receive address (`za1...`)
- A Sapling spending key (private, stays local)
- A viewing key (derived from the spending key)

Bob shares his z-receive address with Alice: `za1bob...`

### Step 1 — Alice Shields Her FLUX

Alice has 100 FLUX in her transparent address. She moves 50 FLUX into the shielded pool:

```
fluxwallet shielded shield alice 5000000000
```

What happens:
- Her transparent UTXO is spent
- An encrypted note worth 50 FLUX is created to her own z-address
- On-chain: everyone can see 50 FLUX left a transparent address, but where it went is just an opaque commitment blob

Alice syncs to discover her new note:

```
fluxwallet shielded sync alice --up-to 2450000
fluxwallet shielded balance alice
# Balance: 50.00000000 FLUX
```

Her wallet trial-decrypts the commitment she just created, finds the note, and stores it.

### Step 2 — Alice Sends to Bob

```
fluxwallet shielded send alice za1bob... 3000000000
```

What Alice's wallet does:

1. **Selects** her 50 FLUX note
2. **Gets the Merkle witness** — a proof that her note's commitment is in the global tree
3. **Generates a zk-SNARK proof**: "I know a valid note in this tree and I have authority to spend it" — without revealing which note
4. **Creates a nullifier** — a unique tag derived from her note, published on-chain to prevent double-spend. Cannot be linked back to the original commitment.
5. **Creates two new encrypted notes**:
   - 30 FLUX to Bob's z-address — encrypted so only Bob can read it
   - ~20 FLUX change back to Alice (minus fee) — encrypted so only Alice can read it
6. **Broadcasts** the transaction

What appears on-chain:
- One nullifier (can't tell it's Alice's note being spent)
- Two new commitments (can't tell the amounts or recipients)
- A proof that the math checks out (miners verify this)
- Zero identifying information

### Step 3 — Bob Receives the Funds

Bob doesn't know Alice sent him anything until he syncs:

```
fluxwallet shielded sync bob --up-to 2450000
fluxwallet shielded balance bob
# Balance: 30.00000000 FLUX
```

What Bob's wallet does:

1. **Downloads ALL new commitments** from the explorer — not just his. Downloading selectively would reveal which are his.
2. **Trial-decrypts** each one with his incoming viewing key
3. The 30 FLUX note from Alice **decrypts successfully** — Bob's wallet now knows the amount, randomness, and can compute the nullifier for future spending
4. The other commitment (Alice's change) **fails to decrypt** — it's not Bob's, skipped
5. **Stores** the note in his encrypted wallet file

### Step 4 — Bob Spends or Deshields

Bob can now:

**Send shielded (z-to-z)** — fully private:
```
fluxwallet shielded send bob za1charlie... 1500000000
```

**Deshield (z-to-t)** — move back to transparent:
```
fluxwallet shielded deshield bob t1bobTransparent... 3000000000
```

## What an Observer Sees on the Blockchain

| Transaction | Visible | Hidden |
|-------------|---------|--------|
| Alice shields (t→z) | 50 FLUX left `t1alice...` | Where it went |
| Alice→Bob (z→z) | A nullifier + two commitments + valid proof | Sender, receiver, amount, which note was spent |
| Bob deshields (z→t) | 30 FLUX appeared at `t1bob...` | Where it came from |

An observer can see FLUX entering and leaving the shielded pool, but everything inside is opaque. They cannot link Alice's shield to Bob's deshield.

## CLI Reference

```
fluxwallet shielded address <wallet>           Show current z-receive address
fluxwallet shielded new-address <wallet>       Generate a new diversified z-address
fluxwallet shielded balance <wallet>           Show shielded balance
fluxwallet shielded sync <wallet> --up-to N    Scan blockchain for shielded notes
fluxwallet shielded shield <wallet> <amount>   Move transparent → shielded (t→z)
fluxwallet shielded send <wallet> <za1...> <amount>  Send shielded → shielded (z→z)
fluxwallet shielded deshield <wallet> <t1...> <amount>  Move shielded → transparent (z→t)
fluxwallet key new <wallet> --shielded         Generate new z-receive address
fluxwallet key new <wallet> --shielded --change  Generate new z-change address
```

## Security Model

- **Explorer never learns which notes are yours** — downloads ALL commitments in bulk, trial-decrypts locally
- **Spending key never leaves the wallet** — zk-SNARK proofs generated locally via the Rust extension
- **Proving parameters are public** — same ~50MB files every Zcash/Flux node uses, downloaded at build time and bundled in the wheel
- **Tree built locally** — from public commitment data, can be verified against block header `hashFinalSaplingRoot`
- **Notes persisted encrypted** — stored in the wallet's encrypted flat file alongside transparent keys
