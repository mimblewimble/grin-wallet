// Copyright 2021 The Grin Developers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Generic implementation of owner API functions

use strum::IntoEnumIterator;

use crate::api_impl::owner::{check_ttl_for_parent, lock_outputs, post_tx};
use crate::api_impl::types::update_tx_slate_state;
use crate::backend::WalletBackend;
use crate::internal::{selection, tx, updater};
use crate::slate_versions::SlateVersion;
use crate::slatepack::SlatepackAddressIndex;
use crate::{
	address, BlockFees, CbData, Context, Error, NodeClient, Slate, SlateState, TxLogEntryType,
	VersionInfo, WalletInitStatus,
};
use grin_core::core::FeeFields;
use grin_core::libtx::{build, proof::ProofBuilder};
use grin_keychain::Keychain;
use grin_util::secp::key::SecretKey;

const FOREIGN_API_VERSION: u16 = 2;

/// Return the version info
pub fn check_version() -> VersionInfo {
	VersionInfo {
		foreign_api_version: FOREIGN_API_VERSION,
		supported_slate_versions: SlateVersion::iter().collect(),
	}
}

/// Build a coinbase transaction using `current_height` as the chain tip.
pub fn build_coinbase_for_height<C, K>(
	w: &mut WalletBackend<C, K>,
	current_height: u64,
	keychain_mask: Option<&SecretKey>,
	block_fees: &BlockFees,
	test_mode: bool,
) -> Result<CbData, Error>
where
	C: NodeClient,
	K: Keychain,
{
	updater::build_coinbase_for_height(w, current_height, keychain_mask, block_fees, test_mode)
}

/// Build a coinbase transaction
pub fn build_coinbase<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	block_fees: &BlockFees,
	test_mode: bool,
) -> Result<CbData, Error>
where
	C: NodeClient,
	K: Keychain,
{
	updater::build_coinbase(w, keychain_mask, block_fees, test_mode)
}

/// Receive a tx as recipient
pub fn receive_tx<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	dest_acct_name: Option<&str>,
	use_test_rng: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	receive_tx_with(w, keychain_mask, slate, dest_acct_name, use_test_rng, false)
}

/// As [`receive_tx`]. If `stateless`, only the child index moves on, and the
/// scan adds the output and its log entry once it is on chain.
pub fn receive_tx_with<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	dest_acct_name: Option<&str>,
	use_test_rng: bool,
	stateless: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if slate.amount == 0 {
		return Err(Error::InvalidAmount);
	}

	let mut ret_slate = slate.clone();
	if ret_slate.state != SlateState::Standard1 {
		return Err(Error::SlateState);
	}

	let keychain = w.keychain(keychain_mask)?;

	let tx = updater::retrieve_txs(w, None, Some(ret_slate.id), None, None, false)?;
	let mut log_cutoff = Context::cutoff_height(None, ret_slate.ttl_cutoff_height);
	if w.has_context(&ret_slate.id)? {
		let context = w.get_private_context(keychain_mask, ret_slate.id.as_bytes())?;
		let sent = tx.iter().find(|t| {
			t.tx_type == TxLogEntryType::TxSent && t.parent_key_id == context.parent_key_id
		});

		// Check that the slate matches our self-send
		let (key, nonce) = context.get_public_keys(keychain.secp());
		if context.calculated_excess.is_some()
			|| slate.amount != context.amount
			|| !matches!(
				slate.participant_data.as_slice(),
				[p] if p.public_blind_excess == key && p.public_nonce == nonce
			) {
			return Err(Error::SlateState);
		}

		log_cutoff = context.auto_cancel_height(&ret_slate, sent);
		ret_slate.ttl_cutoff_height =
			Context::cutoff_height(log_cutoff, ret_slate.ttl_cutoff_height).unwrap_or(0);
	} else if tx.iter().any(|t| t.tx_type == TxLogEntryType::TxSent)
		&& !tx.iter().any(|t| t.tx_type == TxLogEntryType::TxReceived)
	{
		return Err(Error::SlateState);
	}
	let parent_key_id = w.parent_key_id_for(dest_acct_name)?;
	let height = check_ttl_for_parent(w, &parent_key_id, ret_slate.ttl_cutoff_height, None)?;
	// Don't do this multiple times
	for t in &tx {
		if t.tx_type == TxLogEntryType::TxReceived {
			return Err(Error::TransactionAlreadyReceived(ret_slate.id.to_string()));
		}
		if t.tx_type.is_cancelled() {
			return Err(Error::TransactionWasCancelled(ret_slate.id.to_string()));
		}
	}

	ret_slate.tx = Some(Slate::empty_transaction());

	let context = if stateless {
		if matches!(w.init_status()?, WalletInitStatus::InitNoScanning) {
			// a wallet never refreshed would start its scan near the tip
			let mut batch = w.batch(keychain_mask)?;
			batch.save_init_status(WalletInitStatus::InitNeedsScanning)?;
			batch.commit()?;
		}
		let key_id = w.next_child_for(keychain_mask, &parent_key_id)?;
		ret_slate.add_transaction_elements(
			&keychain,
			&ProofBuilder::new(&keychain),
			vec![build::output(slate.amount, key_id.clone())],
		)?;
		let mut context = Context::new(keychain.secp(), &parent_key_id, use_test_rng, false);
		context.add_output(&key_id, &None, slate.amount);
		ret_slate.fill_round_1(&keychain, &mut context)?;
		context.initial_sec_key = context.sec_key.clone();
		ret_slate.fill_round_2(&keychain, &context.sec_key, &context.sec_nonce)?;
		context
	} else {
		tx::add_output_to_slate(
			w,
			keychain_mask,
			&mut ret_slate,
			height,
			&parent_key_id,
			log_cutoff,
			use_test_rng,
		)?
	};

	// Add our contribution to the offset
	ret_slate.adjust_offset(&keychain, &context)?;

	let excess = ret_slate.calc_excess(keychain.secp())?;

	if let Some(ref mut p) = ret_slate.payment_proof {
		let sig = tx::create_payment_proof_signature(
			ret_slate.amount,
			&excess,
			p.sender_address,
			address::address_from_derivation_path(
				&keychain,
				&parent_key_id,
				SlatepackAddressIndex(0),
			)?,
		)?;

		p.receiver_signature = Some(sig);
	}

	ret_slate.amount = 0;
	ret_slate.fee_fields = FeeFields::zero();
	ret_slate.remove_other_sigdata(&keychain, &context.sec_nonce, &context.sec_key)?;

	ret_slate.state = SlateState::Standard2;
	if !stateless {
		update_tx_slate_state(w, keychain_mask, &parent_key_id, &ret_slate)?;
	}

	Ok(ret_slate)
}

/// Receive a tx that this wallet has issued
pub fn finalize_tx<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	post_automatically: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	const LEGACY_LATE_LOCK_ERROR: &str = "Restart the legacy late-lock send";
	let mut stored_cutoff: Option<u64> = None;
	let mut issued = false;
	let mut older_invoice = false;
	for entry in w.tx_log_iter()? {
		let entry = entry?;
		if entry.tx_slate_id == Some(slate.id)
			&& matches!(
				entry.tx_type,
				TxLogEntryType::TxSent | TxLogEntryType::TxReceived
			) {
			if entry.tx_type == TxLogEntryType::TxReceived {
				match entry.tx_slate_state {
					Some(SlateState::Invoice1 | SlateState::Invoice2) => issued = true,
					None => older_invoice |= entry.kernel_excess.is_none(),
					_ => {}
				}
			}
			stored_cutoff = stored_cutoff
				.into_iter()
				.chain(entry.ttl_cutoff_height.filter(|height| *height != 0))
				.min();
		}
		if entry.tx_slate_id == Some(slate.id) && entry.tx_type.is_cancelled() {
			return Err(Error::TransactionWasCancelled(slate.id.to_string()));
		}
	}
	let mut sl = slate.clone();
	let mut context = match w.get_private_context(keychain_mask, sl.id.as_bytes()) {
		Ok(context) => context,
		Err(err) => {
			if !w.has_context(&sl.id)? {
				return Err(Error::TransactionDoesntExist(sl.id.to_string()));
			}
			return Err(err);
		}
	};
	// An interrupted receive can also lack a kernel
	issued |= older_invoice
		&& match context.calculated_excess {
			Some(_) => {
				context.initial_sec_key != context.sec_key
					&& context.initial_sec_nonce != context.sec_nonce
			}
			None => context.input_ids.is_empty() && context.late_lock_args.is_none(),
		};
	if sl.state == SlateState::Standard2 && context.ttl_cutoff_height.is_none() {
		if let Some(args) = context.late_lock_args.as_ref() {
			if args.ttl_blocks.is_some() {
				w.delete_unlogged_context(sl.id, &context)?;
				return Err(Error::Compatibility(LEGACY_LATE_LOCK_ERROR.into()));
			}
			context.ttl_cutoff_height = Some(0);
		}
	}

	let cutoff = Context::cutoff_height(context.ttl_cutoff_height, sl.ttl_cutoff_height)
		.into_iter()
		.chain(stored_cutoff)
		.min();
	sl.ttl_cutoff_height = cutoff.unwrap_or(0);
	let tip = if let Some(cutoff) = cutoff {
		let height = w.w2n_client().get_chain_tip()?.0;
		check_ttl_for_parent(w, &context.parent_key_id, cutoff, Some(height))?;
		Some(height)
	} else {
		None
	};

	if sl.state == SlateState::Invoice2 {
		// Only an invoice issued by this wallet can be finalized.
		if !issued {
			return Err(Error::SlateState);
		}

		// Add our contribution to the offset
		sl.adjust_offset(&w.keychain(keychain_mask)?, &context)?;

		let mut temp_ctx = context.clone();
		temp_ctx.sec_key = context.initial_sec_key.clone();
		temp_ctx.sec_nonce = context.initial_sec_nonce.clone();
		selection::repopulate_tx(w, keychain_mask, &mut sl, &temp_ctx, false)?;

		tx::complete_tx(w, keychain_mask, &mut sl, &context)?;
		tx::update_stored_tx(w, keychain_mask, &context, &sl, true)?;

		sl.state = SlateState::Invoice3;
		sl.amount = 0;
	} else if sl.state == SlateState::Standard2 {
		// Neither invoice role can finalize a standard send
		if issued || context.calculated_excess.is_some() {
			return Err(Error::SlateState);
		}

		let keychain = w.keychain(keychain_mask)?;
		let parent_key_id = context.parent_key_id.clone();

		if let Some(args) = context.late_lock_args.take() {
			// Check if provided receiver address from payment proof matches with saved recipient.
			if let Some(p) = &sl.payment_proof {
				if let Some(rec) = args.payment_proof_recipient_address {
					if rec.pub_key != p.receiver_address {
						return Err(Error::PaymentProof(
							"Recipient address on slate does not match original recipient address"
								.to_owned(),
						));
					}
				}
			} else if args.payment_proof_recipient_address.is_some() {
				return Err(Error::PaymentProof(
					"Expected Payment Proof for this Transaction is not present".to_owned(),
				));
			}

			// Transaction was late locked, select inputs+change now
			// and insert into original context

			let current_height = match tip {
				Some(height) => height,
				None => w.w2n_client().get_chain_tip()?.0,
			};
			let mut temp_sl = Slate::blank(2, false);
			temp_sl.amount = context.amount;
			let temp_context = selection::build_send_tx(
				w,
				&keychain,
				keychain_mask,
				&mut temp_sl,
				current_height,
				args.minimum_confirmations,
				args.max_outputs as usize,
				args.num_change_outputs as usize,
				args.selection_strategy_is_use_all,
				Some(context.fee.map(|f| f.fee()).unwrap_or(0)),
				parent_key_id.clone(),
				false,
				true,
				false,
			)?;

			// Add inputs and outputs to original context
			context.input_ids = temp_context.input_ids;
			context.output_ids = temp_context.output_ids;

			lock_outputs(w, keychain_mask, &sl, &context, true)?;
		}

		// Add our contribution to the offset
		sl.adjust_offset(&keychain, &context)?;

		selection::repopulate_tx(w, keychain_mask, &mut sl, &context, true)?;

		tx::complete_tx(w, keychain_mask, &mut sl, &context)?;
		tx::verify_slate_payment_proof(w, keychain_mask, &parent_key_id, &context, &sl)?;
		tx::update_stored_tx(w, keychain_mask, &context, &sl, false)?;
		sl.state = SlateState::Standard3;
		sl.amount = 0;
	} else {
		return Err(Error::SlateState);
	}
	if post_automatically {
		post_tx(w.w2n_client(), sl.tx_or_err()?, true)?;
	}
	Ok(sl)
}
