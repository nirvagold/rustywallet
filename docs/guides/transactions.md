# Transaction Building Guide

`rustywallet-tx` builds, selects coins for, signs, and serializes Bitcoin transactions with **Branch-and-Bound coin selection**, **RBF**, **CPFP**, **transaction batching**, **BIP143 SegWit**, **BIP341 Taproot key/script-path**, **MuSig2**, **FROST**, and **Silent Payment** support — cross-validated against `bitcoin 0.32`.

## 1. Build & Sign a P2WPKH Transaction

```rust
use rustywallet_keys::prelude::PrivateKey;
use rustywallet_tx::prelude::*;

let private_key = PrivateKey::random();
let pubkey_hash = hash160(&private_key.public_key().to_compressed());
let my_script = build_p2wpkh_script(&pubkey_hash);

let utxo = Utxo {
    txid: [0x11; 32],
    vout: 0,
    value: 100_000,
    script_pubkey: my_script.clone(),
    address: "bc1q...".to_string(),
};

let unsigned = TxBuilder::new()
    .add_input(utxo.clone())
    .add_output(50_000, my_script)
    .set_fee_rate(10) // 10 sat/vB
    .build()?;

println!("Estimated fee: {} sats", unsigned.fee());

let mut tx = unsigned.tx;
sign_p2wpkh(&mut tx, 0, utxo.value, &private_key)?;

// Hex ready for ElectrumClient::broadcast or MempoolClient::broadcast
let raw_hex = tx.to_hex();
```

For P2PKH inputs, call `sign_p2pkh(&mut tx, index, &script_pubkey, &private_key)?`. For multiple inputs, call `sign_all(&mut tx, &utxo_info)?`.

## 2. Coin Selection (Greedy, Branch-and-Bound & Random)

```rust
use rustywallet_tx::{select_coins, select_coins_bnb, select_coins_random, Utxo};

let target = 60_000;
let fee_rate = 10; // sat/vB

// Optimal changeless Branch-and-Bound (with automatic fallback)
let (bnb_selected, bnb_total) = select_coins_bnb(&utxos, target, fee_rate)?;

// Largest-first greedy selection
let (greedy_selected, greedy_total) = select_coins(&utxos, target, fee_rate)?;

// Privacy-friendly random selection
let (rand_selected, rand_total) = select_coins_random(&utxos, target, fee_rate)?;
```

Or delegate selection directly inside `TxBuilder`:

```rust
let unsigned = TxBuilder::new()
    .add_output(60_000, recipient_script)
    .set_fee_rate(10)
    .set_change_address("bc1q...")
    .build_with_coin_selection(&utxos)?;
```

## 3. Fee Estimation & Dust Thresholds

```rust
use rustywallet_tx::{calculate_fee, estimate_fee, estimate_vsize, is_dust};

let vsize = estimate_vsize(0, 2, 2);        // (p2pkh_inputs, p2wpkh_inputs, outputs)
let fee = calculate_fee(vsize, 15);         // 15 sat/vB
let quick_fee = estimate_fee(2, 2, 15);     // P2WPKH shortcut

assert!(is_dust(200, true));   // P2WPKH dust limit: 294 sats
assert!(is_dust(500, false));  // P2PKH dust limit: 546 sats
```

## 4. RBF, CPFP & Transaction Batching

### Replace-By-Fee (BIP125)

```rust
use rustywallet_tx::{bump_fee, create_replacement_with_fee, enable_rbf, is_rbf_enabled};

enable_rbf(&mut tx);
assert!(is_rbf_enabled(&tx));

// Increase fee by reducing change output at index 1
bump_fee(&mut tx, 1_500, 1)?;
```

### Child-Pays-For-Parent (CPFP)

```rust
use rustywallet_tx::{effective_fee_rate, required_child_fee, CpfpBuilder};

let child_tx = CpfpBuilder::new()
    .parent(parent_txid, 0, 50_000)
    .parent_fee(200)
    .parent_vsize(140)
    .destination(my_script)
    .target_rate(25) // target 25 sat/vB combined package rate
    .build()?;
```

### Batch Payouts & UTXO Consolidation

```rust
use rustywallet_tx::{consolidate, BatchBuilder};

let batch_tx = BatchBuilder::new()
    .add_utxos(utxos.clone())
    .pay(25_000, recipient1_script)
    .pay(40_000, recipient2_script)
    .fee_rate(8)
    .change_to(my_change_script)
    .build()?;

let consolidated = consolidate(&utxos, my_destination_script, 3)?;
```

## 5. Taproot Signing (`P2TR` Key-Path & Script-Path)

`rustywallet-tx` supports full BIP341 signing with all sighash flags:
- `sign_p2tr_key_path(&mut tx, input_index, &prevouts, &private_key)`
- `sign_p2tr_key_path_with_sighash(&mut tx, input_index, &prevouts, &private_key, sighash_type)`
- `sign_p2tr_script_path(...)`
- `create_musig2_session` / `sign_musig2` / `finalize_musig2`
- `sign_frost` / `finalize_frost`
- `create_silent_payment_outputs`

## 6. Live Proofs

See [`examples/rustywallet-testnet-demo`](../../examples/rustywallet-testnet-demo) for a complete Bitcoin Testnet4 sweep (build -> sign -> broadcast -> confirm) and [`examples/rustywallet-live-demo`](../../examples/rustywallet-live-demo) for live mainnet UTXO coin selection and `bitcoin 0.32` cross-validation.
