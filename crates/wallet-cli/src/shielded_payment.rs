use super::*;

use monario_chain::transactions::{TransactionContext, TransactionVerifier};
use monario_node::pq_pool::{Verifier, prove};
use monario_wallet::pq_shielded::{DepositFunding, PqShieldedRecipient};

// Bound subset search independently of wallet size. Never round a payout.
fn exact(notes: &[(u32, u64)], required: u64) -> Option<Vec<u32>> {
    if let Some(&(position, _)) = notes.iter().find(|(_, amount)| *amount == required) {
        return Some(vec![position]);
    }
    // Prefix entries precede both suffix positions, so no note can be reused.
    let notes = &notes[..notes.len().min(128)];
    let mut prefix = BTreeMap::<u64, Vec<u32>>::new();
    for (i, &(position, value)) in notes.iter().enumerate() {
        let Some(rest) = required.checked_sub(value) else {
            continue;
        };
        if let Some(left) = prefix.get(&rest) {
            let mut result = left.clone();
            result.push(position);
            return Some(result);
        }
        for &(other, amount) in &notes[i + 1..] {
            if let Some(left) = rest
                .checked_sub(amount)
                .and_then(|target| prefix.get(&target))
            {
                let mut result = left.clone();
                result.extend([position, other]);
                return Some(result);
            }
        }
        prefix.insert(value, vec![position]);
        for &(other, amount) in &notes[..i] {
            if amount < rest {
                prefix
                    .entry(value + amount)
                    .or_insert_with(|| vec![other, position]);
            }
        }
    }
    None
}

pub(super) fn send(
    store: &mut WalletStore,
    account: u32,
    options: &balance::Options,
    p: PqPaymentOptions,
) -> Result<PqPaymentOutput, Error> {
    let profile = options.profile;
    let network = store.checkpoint().map_err(storage)?.network;
    if network == Network::Main || p.amount_atoms == 0 || p.fee_atoms == 0 {
        return Err(Error::Arguments);
    }
    let required = p
        .amount_atoms
        .checked_add(p.fee_atoms)
        .ok_or(Error::Arguments)?;
    let source = balance::open_profile(
        options,
        monario_node::cli::manifest::Consensus::PqTestnetShieldedV5,
        Verifier::shielded(profile).map_err(|_| Error::Scan)?,
    )?;
    let recipient = PqShieldedRecipient::decode(&p.recipient, network, profile).ok();
    if recipient.is_none() {
        monario_address::pq::PqAddress::decode(&p.recipient, network, profile)
            .map_err(|_| Error::Arguments)?;
        if !p.private_funds {
            return transparent_payment(store, account, options, p, &source, true);
        }
    }
    let chain = source.chain().map_err(|_| Error::Scan)?;
    let next = chain.height().checked_add(1).ok_or(Error::Scan)?;
    if p.expiry_height <= next
        || p.expiry_height - next > 100
        || (p.private_funds && p.fee_atoms != 1)
    {
        return Err(Error::Arguments);
    }
    let (scanner, _, _, _) =
        balance::prepare_profile(store, account, options, &source, true, true)?;
    let history = scanner.pool_history(&source).map_err(|_| Error::Scan)?;
    let reserved: BTreeSet<_> = store
        .reservations()
        .map_err(storage)?
        .values()
        .flat_map(|r| r.inputs.iter().copied())
        .collect();
    let seed = store.expose_seed().map_err(storage)?;
    let sender = seed
        .pq_shielded_testnet_outgoing_key(network, profile, account)
        .map_err(|_| Error::Transaction)?;
    let (bytes, change, reservation) = if p.private_funds {
        let progress = store
            .account_progress()
            .map_err(storage)?
            .get(&account)
            .copied()
            .unwrap_or_default();
        let mut notes = Vec::new();
        let mut claims = BTreeMap::new();
        for (scope, count) in [
            (
                Scope::External,
                progress.pq_external.max(options.external.into()),
            ),
            (
                Scope::Internal,
                progress.pq_internal.max(options.internal.into()),
            ),
        ] {
            if count > 10_000 {
                return Err(Error::Scan);
            }
            for index in 0..count as u32 {
                let key = seed
                    .pq_shielded_testnet_key(network, profile, account, scope, index)
                    .map_err(|_| Error::Transaction)?;

                for (position, note) in history.recover(&key).map_err(|_| Error::Scan)? {
                    let claim = Input::Private {
                        nullifier: key.nullifier(&note, position).map_err(|_| Error::Scan)?,
                    };
                    if !reserved.contains(&claim) {
                        notes.push((position, note.amount()));
                        claims.insert(position, (claim, scope, index));
                    }
                }
            }
        }
        // Avoid resolving equal-value ties by deterministic receiver order.
        // Keep the bounded withdrawal candidate set stable across retries.
        let limit = if recipient.is_some() {
            notes.len()
        } else {
            notes.len().min(128)
        };
        for i in (1..limit).rev() {
            let random = getrandom::u64().map_err(|_| Error::Transaction)?;
            notes.swap(i, (random % (i + 1) as u64) as usize);
        }
        let (positions, change) = if recipient.is_some() {
            notes
                .iter()
                .filter(|(_, v)| *v > required)
                .min_by_key(|(_, v)| *v)
                .map(|&(pos, value)| (vec![pos], value - required))
        } else {
            exact(&notes, required).map(|positions| (positions, 0))
        }
        .ok_or(Error::Transaction)?;
        let mut inputs = Vec::new();
        let mut keys = Vec::new();
        for pos in &positions {
            let (claim, scope, index) = claims[pos];
            inputs.push(claim);
            keys.push(
                seed.pq_shielded_testnet_key(network, profile, account, scope, index)
                    .map_err(|_| Error::Transaction)?,
            );
        }
        let key = &keys[0];
        let proof = if let Some(recipient) = recipient {
            let index = store
                .next_pq_address(account, Scope::Internal, profile)
                .map_err(storage)?
                .index;
            let address = store
                .expose_seed()
                .map_err(storage)?
                .pq_shielded_testnet_key(network, profile, account, Scope::Internal, index)
                .and_then(|k| k.shielded_address())
                .map_err(|_| Error::Transaction)?;
            let receiver = PqShieldedRecipient::decode(&address, network, profile)
                .map_err(|_| Error::Transaction)?;
            history.send_private(
                key,
                positions[0],
                &sender,
                [(&recipient, p.amount_atoms), (&receiver, change)],
                |req| prove("--export-bridge", req),
            )
        } else if positions.len() == 1 {
            history.withdraw_note(key, positions[0], &p.recipient, |req| {
                prove("--export-exit", req)
            })
        } else {
            let selection = keys.iter().zip(positions).collect::<Vec<_>>();
            history.withdraw_notes(&selection, &p.recipient, |req| prove("--prove-batch", req))
        }
        .map_err(|_| Error::Transaction)?;
        // Pool spends are bound to the parent, with no height expiry. Hold claims indefinitely.
        let reservation = store
            .reserve_inputs(profile, chain.tip(), u64::MAX, inputs)
            .map_err(storage)?;
        (proof, change, reservation)
    } else {
        let recipient = recipient.ok_or(Error::Arguments)?;
        let maturity = source.coinbase_maturity().map_err(|_| Error::Scan)?;
        let owned = scanner
            .unspent_coins(&source)
            .map_err(|_| Error::Scan)?
            .values()
            .filter(|o| {
                o.account == account
                    && o.coin.value.atoms() > required
                    && (history.tip() != [0; 32]
                        || (o.coin.coinbase && o.coin.created_height == 1 && o.outpoint.index == 0))
                    && (!o.coin.coinbase || next.saturating_sub(o.coin.created_height) >= maturity)
                    && !reserved.contains(&Input::Transparent {
                        transaction: o.outpoint.transaction,
                        index: o.outpoint.index,
                    })
            })
            .min_by_key(|o| o.coin.value.atoms())
            .ok_or(Error::Transaction)?;
        let key = seed
            .pq_testnet_key(network, profile, account, owned.scope, owned.index)
            .map_err(|_| Error::Transaction)?;
        let index = store
            .next_pq_address(account, Scope::Internal, profile)
            .map_err(storage)?
            .index;
        let change = store
            .expose_seed()
            .map_err(storage)?
            .pq_testnet_key(network, profile, account, Scope::Internal, index)
            .map_err(|_| Error::Transaction)?;
        let OutPoint { transaction, index } = owned.outpoint;
        let value = owned.coin.value.atoms();
        let reservation = store
            .reserve_inputs(
                profile,
                chain.tip(),
                p.expiry_height,
                vec![Input::Transparent { transaction, index }],
            )
            .map_err(storage)?;
        let bytes = history
            .deposit(
                DepositFunding {
                    key: &key,
                    change: &change,
                    transaction,
                    index,
                    value,
                    fee: p.fee_atoms,
                    expiry: p.expiry_height,
                },
                &sender,
                &recipient,
                p.amount_atoms,
                |req| prove("--prove-deposit", req),
            )
            .map_err(|_| Error::Transaction)?;
        (bytes, value - required, reservation)
    };
    let id = chain
        .verifier()
        .verify(
            &bytes,
            TransactionContext {
                height: next,
                median_time_past: chain.median_time_past(),
                state: chain.ledger(),
            },
        )
        .map_err(|_| Error::Transaction)?
        .id;
    let checkpoint = store
        .bind_reservation(reservation, id, &bytes)
        .map_err(storage)?;
    let local_submission = p.destination.publish(store, profile, reservation)?;
    Ok(PqPaymentOutput {
        checkpoint: receipt(checkpoint, store.recovery_required().map_err(storage)?),
        validation_profile: hex(&profile),
        validated_tip: hex(&chain.tip()),
        height: chain.height().to_string(),
        reservation: hex(&reservation),
        transaction_id: hex(&id),
        expiry_height: if p.private_funds { 0 } else { p.expiry_height },
        fee_atoms: p.fee_atoms.to_string(),
        change_atoms: change.to_string(),
        transaction_hex: hex(&bytes),
        local_submission,
        broadcast: false,
    })
}

#[test]
fn pq_exact_notes_respects_limit_and_never_reuses_a_note() {
    let notes = [(0, 7), (1, 2), (2, 4), (3, 3), (4, 1)];
    assert_eq!(exact(&notes, 6), Some(vec![1, 2]));
    assert_eq!(exact(&notes, 16), Some(vec![0, 1, 2, 3]));
    assert_eq!(exact(&notes, 17), None);
    assert_eq!(exact(&[(1, 5)], 10), None);
    assert_eq!(
        exact(&[(0, u64::MAX), (1, 2), (2, 2), (3, 2)], 6),
        Some(vec![1, 2, 3])
    );
    assert_eq!(
        exact(&[(0, 1), (1, 1), (2, 1), (3, 1)], 4),
        Some(vec![0, 1, 2, 3])
    );
}
