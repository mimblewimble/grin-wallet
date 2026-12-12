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

use super::owner::tx_lock_outputs;
use crate::api_impl::owner::{check_ttl, post_tx};
use crate::api_impl::types::update_tx_slate_state;
use crate::backend::WalletBackend;
use crate::internal::{selection, tx, updater};
use crate::slate_versions::SlateVersion;
use crate::slatepack::SlatepackAddressIndex;
use crate::{
	address, BlockFees, CbData, Error, NodeClient, Slate, SlateState, TxLogEntryType, VersionInfo,
};
use grin_core::core::FeeFields;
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
	if slate.amount == 0 {
		return Err(Error::InvalidAmount);
	}

	let mut ret_slate = slate.clone();
	if ret_slate.state != SlateState::Standard1 {
		return Err(Error::SlateState);
	}
	check_ttl(w, &ret_slate)?;
	let parent_key_id = w.parent_key_id_for(dest_acct_name)?;
	// Don't do this multiple times
	let tx = updater::retrieve_txs(w, None, Some(ret_slate.id), None, None, false)?;
	for t in &tx {
		if t.tx_type == TxLogEntryType::TxReceived {
			return Err(Error::TransactionAlreadyReceived(ret_slate.id.to_string()));
		}
		if t.tx_type == TxLogEntryType::TxReceivedCancelled {
			return Err(Error::TransactionWasCancelled(ret_slate.id.to_string()));
		}
	}

	ret_slate.tx = Some(Slate::empty_transaction());

	let height = w.last_confirmed_height_for_parent(&parent_key_id)?;
	let keychain = w.keychain(keychain_mask)?;

	let context = tx::add_output_to_slate(
		w,
		keychain_mask,
		&mut ret_slate,
		height,
		&parent_key_id,
		false,
		use_test_rng,
	)?;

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
	update_tx_slate_state(w, keychain_mask, &parent_key_id, &ret_slate)?;

	Ok(ret_slate)
}

/// Receive a tx as recipient without persisting anything.
///
/// Builds the same Standard2 response as [`receive_tx`], but the wallet
/// database is left untouched: no pending output, no transaction log entry,
/// no slate state and no sequential child index allocation. The output key
/// is taken from the stateless receive range `m/a/(0x40000000 | r0)/r1/r2`
/// (see `internal::keys::stateless_receive_key_id`) and is committed to in the output's rewindable range proof, so the output
/// is picked up by the regular chain scan once the sender has finalized and
/// posted the transaction. An exchange that the sender abandons therefore
/// leaves no trace in the receiving wallet.
///
/// Consequences of keeping no state:
/// * the same slate can be received more than once; every call returns a
///   different output and at most one of the resulting transactions can
///   confirm, since they all spend the sender's inputs
/// * the transaction only appears in the wallet once it is on chain; there
///   is no `TxReceived` entry carrying the slate id, and nothing to cancel
///
/// `min_amount`, if given, rejects requests for a smaller amount before any
/// output or signature is built.
pub fn receive_tx_stateless<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	dest_acct_name: Option<&str>,
	min_amount: Option<u64>,
	use_test_rng: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if slate.amount == 0 {
		return Err(Error::InvalidAmount);
	}
	if let Some(minimum) = min_amount {
		if slate.amount < minimum {
			return Err(Error::ReceiveAmountTooLow {
				amount: slate.amount,
				minimum,
			});
		}
	}

	let mut ret_slate = slate.clone();
	if ret_slate.state != SlateState::Standard1 {
		return Err(Error::SlateState);
	}
	check_ttl(w, &ret_slate)?;
	let parent_key_id = match dest_acct_name {
		Some(d) => {
			let pm = w.get_acct_path(d.to_owned())?;
			match pm {
				Some(p) => p.path,
				None => w.parent_key_id(),
			}
		}
		None => w.parent_key_id(),
	};

	ret_slate.tx = Some(Slate::empty_transaction());

	let keychain = w.keychain(keychain_mask)?;

	let context =
		tx::add_output_to_slate_stateless(&keychain, &mut ret_slate, &parent_key_id, use_test_rng)?;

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

	// An embedded receiver may enable stateless replies without going through
	// listener startup. Persist first-scan coverage before releasing its S2.
	w.prepare_stateless_receive(keychain_mask)?;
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
	for entry in w.tx_log_iter()? {
		let entry = entry?;
		if entry.tx_slate_id == Some(slate.id)
			&& matches!(
				entry.tx_type,
				TxLogEntryType::TxSentCancelled | TxLogEntryType::TxReceivedCancelled
			) {
			return Err(Error::TransactionWasCancelled(slate.id.to_string()));
		}
	}
	let mut sl = slate.clone();
	let mut context = w.get_private_context(keychain_mask, sl.id.as_bytes())?;
	check_ttl(w, &sl)?;
	if sl.state == SlateState::Invoice2 {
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

			let current_height = w.w2n_client().get_chain_tip()?.0;
			let mut temp_sl =
				tx::new_tx_slate(w, context.amount, false, 2, false, args.ttl_blocks)?;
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

			// Store the updated context
			{
				let mut batch = w.batch(keychain_mask)?;
				batch.save_private_context(sl.id.as_bytes(), &context)?;
				batch.commit()?;
			}

			// Now do the actual locking
			tx_lock_outputs(w, keychain_mask, &sl)?;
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
