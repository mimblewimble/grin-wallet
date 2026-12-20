// Copyright 2021 The Grin Develope;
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

use crate::api_impl::foreign::finalize_tx as foreign_finalize;
use crate::api_impl::owner_updater::StatusMessage;
use crate::internal::{keys, scan, selection, tx, updater};
use crate::slate::{PaymentInfo, Slate, SlateState};
use crate::slatepack::SlatepackAddressIndex;
use crate::types::{
	AcctPathMapping, Context, NodeClient, OutputData, OutputStatus, TxLogEntry, WalletInfo,
};
use crate::{
	address,
	mwixnet::{
		create_onion, ComSignature, Hop, MixnetReqCreationParams, MwixnetReqCreationResult,
		SwapReq, MAX_MWIXNET_HOPS,
	},
	slatepack, wallet_lock, BuiltOutput, Error, InitTxArgs, IssueInvoiceTxArgs, NodeHeightResult,
	OutputCommitMapping, PaymentProof, RetrieveTxQueryArgs, ScannedBlockInfo, Slatepack,
	SlatepackAddress, SlatepackArmor, SlatepackBin, TxLogEntryType, ViewWallet, WalletBackend,
	WalletInitStatus, WalletLCProvider,
};
use grin_core::core::amount_to_hr_string;
use grin_core::core::hash::Hashed;
use grin_core::core::{FeeFields, Output, OutputFeatures, Transaction, TransactionBody};
use grin_core::global::DEFAULT_ACCEPT_FEE_BASE;
use grin_core::libtx::proof;
use grin_keychain::ViewKey;
use grin_keychain::{BlindingFactor, Identifier, Keychain, SwitchCommitmentType};
use grin_util::secp::{key::SecretKey, pedersen::Commitment};
use grin_util::ToHex;
use grin_wallet_util::byte_ser;

use crate::contract;
use crate::contract::types::{
	ContractNewArgsAPI, ContractRevokeArgsAPI, ContractSetupArgsAPI, ContractView,
};
use crate::payment_proof::{EarlyPaymentProof, ProofWitness};
use crate::slate::PaymentProofType;
use crate::SlateVersion;
use ed25519_dalek::SigningKey as DalekSecretKey;
use ed25519_dalek::Verifier;
use ed25519_dalek::VerifyingKey as DalekPublicKey;
use grin_core::core::TxKernel;
use grin_tor::ov3::OnionV3Address;
use std::cmp;
use std::convert::{TryFrom, TryInto};
use std::sync::mpsc::Sender;
use uuid::Uuid;

/// List of accounts
pub fn accounts<C, K>(
	w: &mut WalletBackend<C, K>,
	minimum_confirmations: Option<u64>,
) -> Result<Vec<AcctPathMapping>, Error>
where
	C: NodeClient,
	K: Keychain,
{
	let mut accounts: Vec<AcctPathMapping> = if let Some(mc) = minimum_confirmations {
		updater::retrieve_accounts_info(w, mc)?
	} else {
		keys::accounts(w)?
	};
	let active = w.parent_key_id();
	for account in accounts.iter_mut() {
		account.current = Some(account.path == active);
	}
	accounts.sort_by(|a, b| a.path.cmp(&b.path));
	// Put active account on top.
	accounts.sort_by_key(|k| k.path != active);
	Ok(accounts)
}

/// New account path
pub fn create_account_path<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	label: &str,
) -> Result<Identifier, Error>
where
	C: NodeClient,
	K: Keychain,
{
	keys::new_acct_path(w, keychain_mask, label)
}

/// Set active account
pub fn set_active_account<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	label: &str,
) -> Result<(), Error>
where
	C: NodeClient,
	K: Keychain,
{
	w.set_active_account(keychain_mask, label)
}

/// Hash of the wallet root public key
pub fn get_rewind_hash<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
) -> Result<String, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	wallet_lock!(wallet_inst, w);
	let keychain = w.keychain(keychain_mask)?;
	let root_public_key = keychain.public_root_key();
	let rewind_hash = ViewKey::rewind_hash(keychain.secp(), root_public_key).to_hex();
	Ok(rewind_hash)
}

/// Retrieve the slatepack address for the current parent key at
/// the given index
pub fn get_slatepack_address<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	index: SlatepackAddressIndex,
) -> Result<SlatepackAddress, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	index.check()?;
	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();
	let k = w.keychain(keychain_mask)?;
	let sec_addr_key = address::address_from_derivation_path(&k, &parent_key_id, index)?;
	SlatepackAddress::try_from(&sec_addr_key)
}

/// Retrieve the decryption key for the current parent key
/// the given index
pub fn get_slatepack_secret_key<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	index: SlatepackAddressIndex,
) -> Result<DalekSecretKey, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	index.check()?;
	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();
	let k = w.keychain(keychain_mask)?;
	let sec_addr_key = address::address_from_derivation_path(&k, &parent_key_id, index)?;
	let d_skey = DalekSecretKey::from_bytes(&sec_addr_key.0);
	Ok(d_skey)
}

/// Label of another account that can decrypt the slatepack, if any
pub fn slatepack_account<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	slatepack: &Slatepack,
) -> Result<Option<String>, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	wallet_lock!(wallet_inst, w);
	let active = w.parent_key_id();
	let k = w.keychain(keychain_mask)?;
	for acct in w.acct_path_iter()?.filter(|acct| acct.path != active) {
		let sec_addr_key =
			address::address_from_derivation_path(&k, &acct.path, SlatepackAddressIndex(0))?;
		let dec_key = DalekSecretKey::from_bytes(&sec_addr_key.0);
		let mut candidate = slatepack.clone();
		if candidate.try_decrypt_payload(Some(&dec_key)).is_ok() {
			return Ok(Some(acct.label));
		}
	}
	Ok(None)
}

/// Create a slatepack message from the given slate
pub fn create_slatepack_message<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	sender_index: Option<SlatepackAddressIndex>,
	mut recipients: Vec<SlatepackAddress>,
) -> Result<String, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let sender = match sender_index.as_ref() {
		Some(i) => Some(get_slatepack_address(
			wallet_inst.clone(),
			keychain_mask,
			*i,
		)?),
		None => None,
	};
	if !recipients.is_empty() {
		if let Some(sender) = &sender {
			if !recipients.contains(sender) {
				recipients.push(sender.clone());
			}
		}
	}
	let slatepack = slate.create_slatepack(sender, recipients)?;
	slatepack.armor()
}

/// Unpack a slate from the given slatepack message,
/// optionally decrypting
pub fn slate_from_slatepack_message<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	slatepack: String,
	secret_indices: Vec<SlatepackAddressIndex>,
) -> Result<Slate, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let sp = decode_slatepack_message(
		wallet_inst.clone(),
		keychain_mask,
		slatepack,
		secret_indices,
	)
	.map_err(|e| Error::SlatepackDecryption(format!("Could not decrypt slatepack: {}", e)))?;
	if sp.is_encrypted() {
		if let Some(label) = slatepack_account(wallet_inst, keychain_mask, &sp)? {
			return Err(Error::SlatepackDecryption(format!(
				"it is encrypted for account '{}' of this wallet, make it the active account",
				label
			)));
		}
	}
	sp.get_slate()
}

/// Decode a slatepack message, to allow viewing
/// Will decrypt if possible, otherwise will return
/// undecrypted slatepack
pub fn decode_slatepack_message<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	slatepack: String,
	secret_indices: Vec<SlatepackAddressIndex>,
) -> Result<Slatepack, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	for i in &secret_indices {
		i.check()?;
	}
	let slatepack = parse_slatepack(slatepack.as_bytes())?;
	if slatepack.is_encrypted() && !secret_indices.is_empty() {
		let mut decrypted = slatepack.clone();
		if decrypt_slatepack(&mut decrypted, wallet_inst, keychain_mask, secret_indices).is_ok() {
			return Ok(decrypted);
		}
	}
	Ok(slatepack)
}

/// Deserialize provided data to slatepack
pub fn deserialize_slatepack<'a, L, C, K>(
	data: &[u8],
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	secret_indices: Vec<SlatepackAddressIndex>,
) -> Result<Slatepack, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let mut slatepack = parse_slatepack(data)?;
	decrypt_slatepack(&mut slatepack, wallet_inst, keychain_mask, secret_indices)?;
	Ok(slatepack)
}

/// Parse a slatepack without accessing wallet keys
pub fn parse_slatepack(data: &[u8]) -> Result<Slatepack, Error> {
	// check if data is armored, if so, remove and continue
	let data_len = data.len() as u64;
	if data_len < slatepack::min_size() || data_len > slatepack::max_size() {
		return Err(Error::SlatepackDeser("Data invalid length".to_string()));
	}

	let test_header = &data[..slatepack::HEADER.len()];

	let data = match str::from_utf8(test_header) {
		Ok(s) => {
			if s == slatepack::HEADER {
				SlatepackArmor::decode(data)?
			} else {
				data.to_vec()
			}
		}
		Err(_) => data.to_vec(),
	};

	// try as bin first, then as json
	let slatepack = match byte_ser::from_bytes::<SlatepackBin>(&data) {
		Ok(s) => s.0,
		Err(e) => {
			debug!("Not a valid binary slatepack: {} - Will try JSON", e);
			let content = String::from_utf8(data).map_err(|e| {
				let msg = format!("{}", e);
				Error::SlatepackDeser(msg)
			})?;
			serde_json::from_str(&content).map_err(|e| {
				let msg = format!("Error reading JSON slatepack: {}", e);
				Error::SlatepackDeser(msg)
			})?
		}
	};

	slatepack.ver_check_warn();
	Ok(slatepack)
}

/// Decrypt a parsed slatepack using wallet indices
pub fn decrypt_slatepack<'a, L, C, K>(
	slatepack: &mut Slatepack,
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	mut secret_indices: Vec<SlatepackAddressIndex>,
) -> Result<(), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	secret_indices.sort_unstable();
	secret_indices.dedup();
	if slatepack.is_encrypted() {
		// Try decrypt with selected indices.
		let mut try_decrypt_with = |indices: &Vec<SlatepackAddressIndex>| -> Result<(), Error> {
			for i in indices {
				let dec_key = get_slatepack_secret_key(wallet_inst.clone(), keychain_mask, *i)?;
				match slatepack.try_decrypt_payload(Some(&dec_key)) {
					Ok(_) => return Ok(()),
					Err(e) => {
						if matches!(e, Error::Age(_)) {
							continue;
						} else {
							return Err(e);
						}
					}
				}
			}
			Err(Error::SlatepackDecryption(
				"Can not decrypt slatepack with provided indexes".to_string(),
			))
		};

		// Try decrypt with initial indices.
		return match try_decrypt_with(&secret_indices) {
			Ok(_) => Ok(()),
			Err(_) => {
				// Collect indexes for transactions.
				let collect_indexes = |outstanding: bool,
				                       secret_indices: &Vec<SlatepackAddressIndex>|
				 -> Result<Vec<SlatepackAddressIndex>, Error> {
					wallet_lock!(wallet_inst, w);
					let mut indices: Vec<SlatepackAddressIndex> = w
						.tx_log_iter()?
						.flatten()
						.filter(|tx| {
							let tx_type = if outstanding {
								!tx.confirmed
									&& (tx.tx_type == TxLogEntryType::TxReceived
										|| tx.tx_type == TxLogEntryType::TxSent
										|| tx.tx_type == TxLogEntryType::TxReverted)
							} else {
								tx.confirmed || tx.tx_type.is_cancelled()
							};
							tx_type && tx.parent_key_id == w.parent_key_id()
						})
						.filter_map(|t| t.address_index)
						.filter(|i| !secret_indices.contains(i))
						.collect();
					indices.sort_unstable();
					indices.dedup();
					Ok(indices)
				};
				let mut indexes = collect_indexes(true, &secret_indices)?;
				match try_decrypt_with(&mut indexes) {
					Ok(_) => Ok(()),
					Err(_) => {
						for i in indexes {
							if !secret_indices.contains(&i) {
								secret_indices.push(i);
							}
						}
						let indexes = collect_indexes(false, &secret_indices)?;
						match try_decrypt_with(&indexes) {
							Ok(()) => Ok(()),
							Err(_) => {
								for i in indexes {
									if !secret_indices.contains(&i) {
										secret_indices.push(i);
									}
								}
								let mut indexes: Vec<SlatepackAddressIndex> = {
									wallet_lock!(wallet_inst, w);
									let parent = w.parent_key_id();
									w.private_context_iter()?
										.flatten()
										.filter(|c| c.parent_key_id == parent)
										.filter_map(|c| c.payment_proof_derivation_index)
										.chain(w.expired_slatepack_indices()?)
										.filter(|i| !secret_indices.contains(i))
										.collect()
								};
								indexes.sort_unstable();
								indexes.dedup();
								match try_decrypt_with(&indexes) {
									Ok(_) => Ok(()),
									Err(e) => Err(e),
								}
							}
						}
					}
				}
			}
		};
	}
	Ok(())
}

/// retrieve outputs
pub fn retrieve_outputs<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	include_spent: bool,
	refresh_from_node: bool,
	tx_id: Option<u32>,
) -> Result<(bool, Vec<OutputCommitMapping>), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let validated = if refresh_from_node {
		update_wallet_state(
			wallet_inst.clone(),
			keychain_mask,
			status_send_channel,
			false,
		)?
	} else {
		false
	};

	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();

	Ok((
		validated,
		updater::retrieve_outputs(w, keychain_mask, include_spent, tx_id, Some(&parent_key_id))?,
	))
}

/// Calculate max amount to send.
pub fn estimate_max_sendable<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	refresh_from_node: bool,
	minimum_confirmations: u64,
) -> Result<(bool, u64, u64, u32), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let validated = if refresh_from_node {
		update_wallet_state(
			wallet_inst.clone(),
			keychain_mask,
			status_send_channel,
			false,
		)?
	} else {
		false
	};

	wallet_lock!(wallet_inst, w);

	let parent_key_id = w.parent_key_id();
	let wallet_info = updater::retrieve_info(w, &parent_key_id, minimum_confirmations)?;
	let current_height = w.last_confirmed_height_for_parent(&parent_key_id)?;
	let max_outputs = 500;
	let change_outputs = 1;
	let (amount, fee, input_count) = match selection::select_coins_and_fee(
		w,
		wallet_info.amount_currently_spendable,
		true,
		current_height,
		minimum_confirmations,
		max_outputs,
		change_outputs,
		true,
		&parent_key_id,
	) {
		Ok((coins, _total, amount, fee)) => (amount, fee, coins.len() as u32),
		Err(e) => match e {
			Error::BigAmountError(amount, fee, input_count) => {
				let amount = amount.checked_sub(fee).ok_or(Error::GenericError(format!(
					"Transaction amount {} is too small to include fee {}, send lower amount",
					amount_to_hr_string(amount, true),
					amount_to_hr_string(fee, true)
				)))?;
				(amount, fee, input_count)
			}
			_ => return Err(e),
		},
	};

	Ok((validated, amount, fee, input_count))
}

/// Retrieve txs
pub fn retrieve_txs<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	refresh_from_node: bool,
	tx_id: Option<u32>,
	tx_slate_id: Option<Uuid>,
	query_args: Option<RetrieveTxQueryArgs>,
) -> Result<(bool, Vec<TxLogEntry>), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let validated = if refresh_from_node {
		update_wallet_state(
			wallet_inst.clone(),
			keychain_mask,
			status_send_channel,
			false,
		)?
	} else {
		false
	};

	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();
	let txs = updater::retrieve_txs(
		w,
		tx_id,
		tx_slate_id,
		query_args,
		Some(&parent_key_id),
		false,
	)?;

	Ok((validated, txs))
}

/// Retrieve summary info
pub fn retrieve_summary_info<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	refresh_from_node: bool,
	minimum_confirmations: u64,
) -> Result<(bool, WalletInfo), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let validated = if refresh_from_node {
		update_wallet_state(
			wallet_inst.clone(),
			keychain_mask,
			status_send_channel,
			false,
		)?
	} else {
		false
	};

	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();
	let wallet_info = updater::retrieve_info(w, &parent_key_id, minimum_confirmations)?;
	Ok((validated, wallet_info))
}

fn retrieve_payment_proof_tx<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	refresh_from_node: bool,
	tx_id: Option<u32>,
	tx_slate_id: Option<Uuid>,
) -> Result<TxLogEntry, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	if tx_id.is_none() && tx_slate_id.is_none() {
		return Err(Error::PaymentProofRetrieval(
			"Transaction ID or Slate UUID must be specified".to_owned(),
		));
	}
	let refresh_txs_from_node = if refresh_from_node {
		!update_wallet_state(
			wallet_inst.clone(),
			keychain_mask,
			status_send_channel,
			false,
		)?
	} else {
		false
	};
	let (_, mut txs) = retrieve_txs(
		wallet_inst,
		keychain_mask,
		status_send_channel,
		refresh_txs_from_node,
		tx_id,
		tx_slate_id,
		None,
	)?;
	if tx_id.is_none()
		&& txs.len() == 2
		&& txs
			.iter()
			.filter(|t| t.tx_type == TxLogEntryType::TxSent)
			.count() == 1
		&& txs
			.iter()
			.filter(|t| t.tx_type == TxLogEntryType::TxReceived)
			.count() == 1
	{
		txs.retain(|t| t.tx_type == TxLogEntryType::TxSent);
	}
	if txs.len() != 1 {
		return Err(Error::PaymentProofRetrieval(
			"Transaction doesn't exist".to_owned(),
		));
	}
	Ok(txs.pop().unwrap())
}

/// Retrieve payment proof
pub fn retrieve_payment_proof<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	refresh_from_node: bool,
	tx_id: Option<u32>,
	tx_slate_id: Option<Uuid>,
) -> Result<PaymentProof, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let tx = retrieve_payment_proof_tx(
		wallet_inst,
		keychain_mask,
		status_send_channel,
		refresh_from_node,
		tx_id,
		tx_slate_id,
	)?;
	let proof = match tx.payment_proof.as_ref() {
		Some(p) => p,
		None => {
			return Err(Error::PaymentProofRetrieval(
				"Transaction does not contain a payment proof".to_owned(),
			));
		}
	};
	let amount = tx.payment_proof_amount();
	let excess = match tx.kernel_excess {
		Some(e) => e,
		None => {
			return Err(Error::PaymentProofRetrieval(
				"Transaction does not contain kernel excess".to_owned(),
			));
		}
	};
	let r_sig = match proof.receiver_signature {
		Some(e) => e,
		None => {
			return Err(Error::PaymentProofRetrieval(
				"Proof does not contain receiver signature ".to_owned(),
			));
		}
	};
	let s_sig = match proof.sender_signature {
		Some(e) => e,
		None => {
			return Err(Error::PaymentProofRetrieval(
				"Proof does not contain sender signature ".to_owned(),
			));
		}
	};
	Ok(PaymentProof {
		amount,
		excess,
		recipient_address: SlatepackAddress::new(&proof.receiver_address),
		recipient_sig: r_sig,
		sender_address: SlatepackAddress::new(&proof.sender_address),
		sender_sig: s_sig,
		sender_address_path: Some(proof.sender_address_path),
	})
}

/// Look up the kernel used by a payment proof
pub(super) fn payment_proof_kernel<C: NodeClient>(
	client: &mut C,
	excess: &Commitment,
) -> Result<(TxKernel, u64), Error> {
	match client.get_kernel(excess, None, None) {
		Err(e) => Err(Error::PaymentProof(format!(
			"Error retrieving kernel from chain: {}",
			e
		))),
		Ok(None) => Err(Error::PaymentProof(format!(
			"Transaction kernel with excess {:?} not found on chain",
			excess
		))),
		Ok(Some((kernel, _, index))) => Ok((kernel, index)),
	}
}

/// Retrieve an early payment proof
pub fn retrieve_payment_proof_early<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	refresh_from_node: bool,
	tx_id: Option<u32>,
	tx_slate_id: Option<Uuid>,
) -> Result<EarlyPaymentProof, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let tx = retrieve_payment_proof_tx(
		wallet_inst.clone(),
		keychain_mask,
		status_send_channel,
		refresh_from_node,
		tx_id,
		tx_slate_id,
	)?;
	let p = tx.payment_proof.as_ref().ok_or_else(|| {
		Error::PaymentProofRetrieval("Transaction does not contain a payment proof".to_owned())
	})?;
	let amount = tx.payment_proof_amount();
	let sender_public_nonce = p.sender_public_nonce;
	let receiver_public_nonce = p.receiver_public_nonce.ok_or_else(|| {
		Error::PaymentProofRetrieval(
			"Early payment proof requires stored receiver public nonce".into(),
		)
	})?;
	let receiver_public_excess = p.receiver_public_excess.ok_or_else(|| {
		Error::PaymentProofRetrieval(
			"Early payment proof requires stored receiver public excess".into(),
		)
	})?;
	let timestamp = p.timestamp.ok_or_else(|| {
		Error::PaymentProofRetrieval("Early payment proof requires stored timestamp".into())
	})?;
	let sender_part_sig = p.sender_part_sig.ok_or_else(|| {
		Error::PaymentProofRetrieval(
			"Early payment proof requires stored sender partial signature".into(),
		)
	})?;
	let mut proof = EarlyPaymentProof {
		proof_type: PaymentProofType::try_from(
			p.proof_type.unwrap_or(PaymentProofType::Invoice.as_u8()),
		)?,
		amount,
		receiver_public_nonce,
		receiver_public_excess,
		sender_address: p.sender_address,
		timestamp: timestamp.timestamp(),
		memo: p.memo.clone(),
		promise_signature: p.receiver_signature,
		witness_data: None,
	};

	// Now to kernel lookup, to fill in the witness data
	// Check kernel exists
	let mut client = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().clone()
	};

	let kernel_excess = tx.kernel_excess.ok_or_else(|| {
		Error::PaymentProofRetrieval("Early payment proof transaction kernel excess missing".into())
	})?;

	let (retrieved_kernel, index) = payment_proof_kernel(&mut client, &kernel_excess)?;

	proof.witness_data = Some(ProofWitness {
		kernel_index: index,
		kernel_commitment: retrieved_kernel.excess,
		sender_partial_sig: sender_part_sig,
		sender_public_nonce,
	});

	Ok(proof)
}

/// Initiate tx as sender
pub fn init_send_tx<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	args: InitTxArgs,
	use_test_rng: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if let Some(v) = args.target_slate_version {
		SlateVersion::try_from(v)?;
	}
	if let Some(index) = args.address_index {
		index.check()?;
	}

	if args.amount == 0 {
		return Err(Error::InvalidAmount);
	}

	let payment_proof_address = if let Some(a) = &args.payment_proof_recipient_address {
		if a.valid_network() {
			Some(a)
		} else {
			return Err(Error::PaymentProofRetrieval(format!(
				"Wrong network for address {}",
				a
			)));
		}
	} else {
		None
	};

	let parent_key_id = match &args.src_acct_name {
		Some(d) => {
			let pm = w.get_acct_path(d.clone())?;
			match pm {
				Some(p) => p.path,
				None => w.parent_key_id(),
			}
		}
		None => w.parent_key_id(),
	};

	let mut slate = tx::new_tx_slate(w, args.amount, false, 2, use_test_rng, args.ttl_blocks)?;

	if let Some(v) = args.target_slate_version {
		slate.version_info.version = v;
	};

	// if we just want to estimate, don't save a context, just send the results
	// back
	if let Some(true) = args.estimate_only {
		let (total, fee) = tx::estimate_send_tx(
			w,
			keychain_mask,
			args.amount,
			args.amount_includes_fee.unwrap_or(false),
			args.minimum_confirmations,
			args.max_outputs as usize,
			args.num_change_outputs as usize,
			args.selection_strategy_is_use_all,
			args.refresh_outputs_from_node,
			&parent_key_id,
		)?;
		slate.amount = total;
		slate.fee_fields = fee.try_into().unwrap();
		return Ok(slate);
	}

	let height = w.w2n_client().get_chain_tip()?.0;
	let mut context = if args.late_lock.unwrap_or(false) {
		tx::create_late_lock_context(
			w,
			keychain_mask,
			&mut slate,
			height,
			&args,
			&parent_key_id,
			use_test_rng,
		)?
	} else {
		tx::add_inputs_to_slate(
			w,
			keychain_mask,
			&mut slate,
			height,
			args.minimum_confirmations,
			args.max_outputs as usize,
			args.num_change_outputs as usize,
			args.selection_strategy_is_use_all,
			args.refresh_outputs_from_node,
			&parent_key_id,
			true,
			use_test_rng,
			args.amount_includes_fee.unwrap_or(false),
		)?
	};

	let address_index = args.address_index.unwrap_or(SlatepackAddressIndex(0));
	if let Some(a) = payment_proof_address {
		let k = w.keychain(keychain_mask)?;

		let sec_addr_key =
			address::address_from_derivation_path(&k, &parent_key_id, address_index)?;
		let sender_address = OnionV3Address::from_private(&sec_addr_key.0)?;

		slate.payment_proof = Some(PaymentInfo {
			proof_type: PaymentProofType::Legacy,
			sender_address: Some(sender_address.to_ed25519()?),
			receiver_address: a.pub_key,
			promise_signature: None,
			timestamp: None,
			memo: None,
		});
	}

	// Save the aggsig context in our DB for when we
	// receive the transaction back
	{
		let mut batch = w.batch(keychain_mask)?;
		context.payment_proof_derivation_index = Some(address_index);
		context.ttl_cutoff_height = Some(slate.ttl_cutoff_height);
		batch.save_private_context(slate.id.as_bytes(), &context)?;
		batch.commit()?;
	}

	slate.compact()?;

	Ok(slate)
}

/// Initiate a transaction as the recipient (invoicing)
pub fn issue_invoice_tx<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	mut args: IssueInvoiceTxArgs,
	use_test_rng: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if let Some(v) = args.target_slate_version {
		SlateVersion::try_from(v)?;
	}
	if let Some(index) = args.address_index {
		index.check()?;
	}

	if args.amount == 0 {
		return Err(Error::InvalidAmount);
	}

	let parent_key_id = match args.dest_acct_name {
		Some(d) => {
			let pm = w.get_acct_path(d)?;
			match pm {
				Some(p) => p.path,
				None => w.parent_key_id(),
			}
		}
		None => w.parent_key_id(),
	};

	if args.address_index.is_none() {
		args.address_index = Some(w.next_tx_slatepack_address_index(&parent_key_id)?);
	}

	let mut slate = tx::new_tx_slate(w, args.amount, true, 2, use_test_rng, None)?;
	let height = w.w2n_client().get_chain_tip()?.0;
	let mut context = tx::add_output_to_slate(
		w,
		keychain_mask,
		&mut slate,
		height,
		&parent_key_id,
		None,
		use_test_rng,
	)?;

	if let Some(v) = args.target_slate_version {
		slate.version_info.version = v;
	};

	// Update transaction log address index
	let mut tx = w.get_tx_log_entry(&slate.id, &parent_key_id)?;
	if let Some(tx) = tx.as_mut() {
		tx.address_index = args.address_index;
		let mut batch = w.batch(keychain_mask)?;
		batch.save_tx_log_entry(tx.clone(), &parent_key_id)?;
		batch.commit()?;
	}

	// Save the aggsig context in our DB for when we
	// receive the transaction back
	{
		let mut batch = w.batch(keychain_mask)?;
		context.payment_proof_derivation_index = args.address_index;
		batch.save_private_context(slate.id.as_bytes(), &context)?;
		batch.commit()?;
	}

	slate.compact()?;

	Ok(slate)
}

/// Receive an invoice tx, essentially adding inputs to whatever
/// output was specified
pub fn process_invoice_tx<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	args: InitTxArgs,
	use_test_rng: bool,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if slate.amount == 0 {
		return Err(Error::InvalidAmount);
	}

	if slate.state != SlateState::Invoice1 {
		return Err(Error::SlateState);
	}
	let mut ret_slate = slate.clone();
	let parent_key_id = w.parent_key_id_for(args.src_acct_name.as_deref())?;
	// Don't do this multiple times
	let tx = updater::retrieve_txs(w, None, Some(ret_slate.id), None, None, false)?;
	for t in &tx {
		if t.tx_type == TxLogEntryType::TxSent {
			return Err(Error::TransactionAlreadyReceived(ret_slate.id.to_string()));
		}
		if t.tx_type.is_cancelled() {
			return Err(Error::TransactionWasCancelled(ret_slate.id.to_string()));
		}
	}

	let context_res = w.get_private_context(keychain_mask, slate.id.as_bytes());
	if let Ok(context) = &context_res {
		if !context.input_ids.is_empty() {
			return Err(Error::TransactionAlreadyReceived(slate.id.to_string()));
		}
	}

	let height = w.w2n_client().get_chain_tip()?.0;

	let local_cutoff = args.ttl_blocks.map(|blocks| height.saturating_add(blocks));
	let cutoff = Context::cutoff_height(local_cutoff, slate.ttl_cutoff_height).unwrap_or(0);
	check_ttl_for_parent(w, &parent_key_id, cutoff, Some(height))?;
	ret_slate.ttl_cutoff_height = cutoff;

	// if this is compact mode, we need to create the transaction now
	ret_slate.tx = Some(Slate::empty_transaction());

	let mut context = tx::add_inputs_to_slate(
		w,
		keychain_mask,
		&mut ret_slate,
		height,
		args.minimum_confirmations,
		args.max_outputs as usize,
		args.num_change_outputs as usize,
		args.selection_strategy_is_use_all,
		args.refresh_outputs_from_node,
		&parent_key_id,
		false,
		use_test_rng,
		false,
	)?;

	let keychain = w.keychain(keychain_mask)?;

	// Add our contribution to the offset
	if context_res.is_ok() {
		// Self sending: don't correct for inputs and outputs
		// here, as we will do it during finalization.
		let mut tmp_context = context.clone();
		tmp_context.input_ids.clear();
		tmp_context.output_ids.clear();
		ret_slate.adjust_offset(&keychain, &tmp_context)?;
	} else {
		ret_slate.adjust_offset(&keychain, &context)?;
	}

	// needs to be stored as we're removing sig data for return trip. this needs to be present
	// when locking transaction context and updating tx log with excess later
	context.calculated_excess = Some(ret_slate.calc_excess(keychain.secp())?);

	// if self-sending, merge contexts
	if let Ok(c) = context_res {
		context.payment_proof_derivation_index = c.payment_proof_derivation_index;
		context.initial_sec_key = c.initial_sec_key.clone();
		context.initial_sec_nonce = c.initial_sec_nonce.clone();
		context.amount = c.amount;
		context.output_ids.extend(c.output_ids);
		context.input_ids.extend(c.input_ids);
	}

	selection::repopulate_tx(w, keychain_mask, &mut ret_slate, &context, false)?;

	// Save the aggsig context in our DB for when we
	// receive the transaction back
	{
		let mut batch = w.batch(keychain_mask)?;
		context.ttl_cutoff_height = Some(local_cutoff.unwrap_or(0));
		batch.save_private_context(slate.id.as_bytes(), &context)?;
		batch.commit()?;
	}

	// Can remove amount as well as other sig data now
	ret_slate.amount = 0;
	ret_slate.remove_other_sigdata(&keychain, &context.sec_nonce, &context.sec_key)?;

	ret_slate.state = SlateState::Invoice2;
	Ok(ret_slate)
}

/// Lock sender outputs
pub fn tx_lock_outputs<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
) -> Result<(), Error>
where
	C: NodeClient,
	K: Keychain,
{
	let context = w.get_private_context(keychain_mask, slate.id.as_bytes())?;
	lock_outputs(w, keychain_mask, slate, &context, false)
}

pub(super) fn lock_outputs<C: NodeClient, K: Keychain>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	context: &Context,
	late_lock: bool,
) -> Result<(), Error> {
	if slate.state == SlateState::Invoice2 && context.input_ids.is_empty() {
		return Err(Error::SlateState);
	}
	let mut excess = None;

	let mut sl = slate.clone();

	if sl.tx.is_none() {
		sl.tx = Some(Slate::empty_transaction());
		selection::repopulate_tx(w, keychain_mask, &mut sl, context, true)?;
	}

	if slate.participant_data.len() == 1 {
		// purely for invoice workflow, payer needs the excess back temporarily for storage
		excess = context.calculated_excess;
	}

	let height = w.w2n_client().get_chain_tip()?.0;
	let cutoff =
		Context::cutoff_height(context.ttl_cutoff_height, sl.ttl_cutoff_height).unwrap_or(0);
	if let Err(err) = check_ttl_for_parent(w, &context.parent_key_id, cutoff, Some(height)) {
		if matches!(err, Error::TransactionExpired)
			&& sl.state == SlateState::Invoice2
			&& context.calculated_excess.is_some()
		{
			w.delete_unlogged_context(sl.id, context)?;
		}
		return Err(err);
	}
	selection::lock_tx_context(w, keychain_mask, &sl, height, context, excess, late_lock)
}

/// Finalize slate
pub fn finalize_tx<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	foreign_finalize(w, keychain_mask, slate, false)
}

/// cancel tx
pub fn cancel_tx<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	tx_id: Option<u32>,
	tx_slate_id: Option<Uuid>,
	refresh_from_node: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	if refresh_from_node
		&& !update_wallet_state(
			wallet_inst.clone(),
			keychain_mask,
			status_send_channel,
			false,
		)? {
		return Err(Error::TransactionCancellationError(
			"Can't contact running Grin node. Not Cancelling.".to_string(),
		));
	}
	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();
	tx::cancel_tx(w, keychain_mask, &parent_key_id, tx_id, tx_slate_id)
}

/// Cancel an unfinished send in its source account
pub fn cancel_failed_send<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	slate_id: Uuid,
) -> Result<(), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	wallet_lock!(wallet_inst, w);
	let entry = tx::find_tx(w, slate_id, None, TxLogEntryType::TxSent)?;
	if entry.tx_slate_state != Some(SlateState::Standard1) {
		return Err(Error::TransactionNotCancellable(slate_id.to_string()));
	}
	tx::cancel_tx(w, keychain_mask, &entry.parent_key_id, None, Some(slate_id))
}

/// get stored tx
/// crashes if stored tx has total fees exceeding 2^40 nanogrin
pub fn get_stored_tx<C, K>(
	w: &WalletBackend<C, K>,
	tx_id: Option<u32>,
	slate_id: Option<&Uuid>,
) -> Result<Option<Slate>, Error>
where
	C: NodeClient,
	K: Keychain,
{
	let mut uuid = None;
	if let Some(i) = tx_id {
		let tx = w.tx_by_id(i)?;
		if let Some(t) = tx {
			uuid = t.tx_slate_id;
		}
	}
	if uuid.is_none() {
		if let Some(sid) = slate_id {
			uuid = Some(sid.to_owned());
		}
	}
	let id = match uuid {
		Some(u) => u,
		None => {
			return Err(Error::StoredTx(
				"Both the provided Transaction Id and Slate UUID are invalid.".to_owned(),
			));
		}
	};
	let tx_res = w.get_stored_tx(&format!("{}", id))?;
	match tx_res {
		Some(tx) => {
			let mut slate = Slate::blank(2, false);
			slate.tx = Some(tx.clone());
			slate.fee_fields = tx.aggregate_fee_fields().unwrap(); // apply fee mask past HF4
			slate.id = id;
			slate.offset = tx.offset;
			slate.state = SlateState::Standard3;
			Ok(Some(slate))
		}
		None => Ok(None),
	}
}

/// Posts a transaction to the chain
/// take a client impl instead of wallet so as not to have to lock the wallet
pub fn post_tx<C>(client: &C, tx: &Transaction, fluff: bool) -> Result<(), Error>
where
	C: NodeClient,
{
	let res = client.post_tx(tx, fluff);
	if let Err(e) = res {
		error!("api: post_tx: failed with error: {}", e);
		Err(e)
	} else {
		debug!(
			"api: post_tx: successfully posted tx: {}, fluff? {}",
			tx.hash(),
			fluff
		);
		Ok(())
	}
}

/// Scan outputs with the rewind hash of a third-party wallet.
/// Help to retrieve outputs information that belongs it
pub fn scan_rewind_hash<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	rewind_hash: String,
	start_height: Option<u64>,
	status_send_channel: &Option<Sender<StatusMessage>>,
) -> Result<ViewWallet, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let is_hex = rewind_hash.chars().all(|c| c.is_ascii_hexdigit());
	let rewind_hash = rewind_hash.to_lowercase();
	if !(is_hex && rewind_hash.len() == 64) {
		return Err(Error::RewindHash("Invalid Rewind Hash".to_string()));
	}

	let tip = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().get_chain_tip()?
	};

	let start_height = start_height.unwrap_or(1);

	let info = scan::scan_rewind_hash(
		wallet_inst,
		rewind_hash,
		start_height,
		tip.0,
		status_send_channel,
	)?;
	Ok(info)
}

/// check repair
/// Accepts a wallet inst instead of a raw wallet so it can
/// lock as little as possible
pub fn scan<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	start_height: Option<u64>,
	delete_unconfirmed: bool,
	status_send_channel: &Option<Sender<StatusMessage>>,
) -> Result<(), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	{
		wallet_lock!(wallet_inst, w);
		match w.repair_tx_log(keychain_mask) {
			Ok(_) => {}
			Err(e) => warn!("Can not repair txs: {}", e),
		}
	}
	update_outputs(wallet_inst.clone(), keychain_mask, true)?;
	let tip = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().get_chain_tip()?
	};

	let start_height = start_height.unwrap_or(1);

	// Scan every 10k heights to save data between batches in case of interruption.
	let mut total_pmmr_range = None;
	for h in (start_height..tip.0 + 1).step_by(10001) {
		let batch_end_height = cmp::min(tip.0, h + 10000);
		let (mut info, range) = scan::scan(
			wallet_inst.clone(),
			keychain_mask,
			delete_unconfirmed,
			h,
			batch_end_height,
			start_height,
			tip.0,
			total_pmmr_range,
			status_send_channel,
		)?;
		info.hash = if batch_end_height == tip.0 {
			tip.1.clone()
		} else {
			"".to_owned()
		};
		total_pmmr_range = Some(range);

		wallet_lock!(wallet_inst, w);
		let mut batch = w.batch(keychain_mask)?;
		if !info.hash.is_empty() {
			batch.delete_expired_private_contexts(info.height)?;
		}
		batch.save_last_scanned_block(info)?;
		batch.commit()?;
	}

	Ok(())
}

/// node height
pub fn node_height<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
) -> Result<NodeHeightResult, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let res = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().get_chain_tip()
	};
	match res {
		Ok(r) => Ok(NodeHeightResult {
			height: r.0,
			header_hash: r.1,
			updated_from_node: true,
		}),
		Err(_) => {
			let outputs = retrieve_outputs(wallet_inst, keychain_mask, &None, true, false, None)?;
			let height = outputs.1.iter().map(|m| m.output.height).max().unwrap_or(0);
			Ok(NodeHeightResult {
				height,
				header_hash: "".to_owned(),
				updated_from_node: false,
			})
		}
	}
}

/// Wallet scan window in blocks (48 hours).
pub const REORG_RESCAN_WINDOW: u64 = 24 * 60 * 2;

/// Experimental, wrap the entire definition of how a wallet's state is updated
pub fn update_wallet_state<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	status_send_channel: &Option<Sender<StatusMessage>>,
	update_all: bool,
) -> Result<bool, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let parent_key_id = {
		wallet_lock!(wallet_inst, w);
		w.parent_key_id()
	};
	let client = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().clone()
	};

	// Step 1: Update outputs and transactions purely based on UTXO state
	if let Some(ref s) = status_send_channel {
		let _ = s.send(StatusMessage::UpdatingOutputs(
			"Updating outputs from node".to_owned(),
		));
	}
	let mut result = update_outputs(wallet_inst.clone(), keychain_mask, update_all)?;

	if !result {
		if let Some(ref s) = status_send_channel {
			let _ = s.send(StatusMessage::UpdateWarning(
				"Updater Thread unable to contact node".to_owned(),
			));
		}
		return Ok(result);
	}

	if let Some(ref s) = status_send_channel {
		let _ = s.send(StatusMessage::UpdatingTransactions(
			"Updating transactions".to_owned(),
		));
	}

	// Step 2: Update outstanding transactions with no change outputs by kernel
	let mut txs = {
		wallet_lock!(wallet_inst, w);
		updater::retrieve_txs(w, None, None, None, Some(&parent_key_id), true)?
	};
	result = update_txs_via_kernel(wallet_inst.clone(), keychain_mask, &mut txs)?;
	if !result {
		if let Some(ref s) = status_send_channel {
			let _ = s.send(StatusMessage::UpdateWarning(
				"Updater Thread unable to contact node".to_owned(),
			));
		}
		return Ok(result);
	}

	// Step 3: Scan back a bit on the chain
	let res = client.get_chain_tip();
	// if we can't get the tip, don't continue
	let tip = match res {
		Ok(t) => t,
		Err(_) => {
			if let Some(ref s) = status_send_channel {
				let _ = s.send(StatusMessage::UpdateWarning(
					"Updater Thread unable to contact node".to_owned(),
				));
			}
			return Ok(false);
		}
	};

	// Check if this is a restored wallet that needs a full scan
	let last_scanned_block = {
		wallet_lock!(wallet_inst, w);
		match w.init_status()? {
			WalletInitStatus::InitNoScanning => ScannedBlockInfo {
				height: tip.clone().0,
				hash: tip.clone().1,
				start_pmmr_index: 0,
				last_pmmr_index: 0,
			},
			_ => w.last_scanned_block()?,
		}
	};

	let start_height = last_scanned_block
		.height
		.saturating_sub(REORG_RESCAN_WINDOW);

	debug!(
		"update_wallet_state: last_scanned_block: {:?}",
		last_scanned_block
	);

	if last_scanned_block.height == 0 {
		let msg = "This wallet has not been scanned against the current chain. Beginning full scan... (this first scan may take a while, but subsequent scans will be much quicker)".to_string();
		if let Some(ref s) = status_send_channel {
			let _ = s.send(StatusMessage::FullScanWarn(msg));
		}
	}

	// Scan every 10k heights to save data between batches in case of interruption.
	let mut total_pmmr_range = None;
	for h in (start_height..tip.0 + 1).step_by(10001) {
		let batch_end_height = cmp::min(tip.0, h + 10000);
		let (mut info, range) = scan::scan(
			wallet_inst.clone(),
			keychain_mask,
			false,
			h,
			batch_end_height,
			start_height,
			tip.0,
			total_pmmr_range,
			status_send_channel,
		)?;
		info.hash = if batch_end_height == tip.0 {
			tip.1.clone()
		} else {
			"".to_owned()
		};
		total_pmmr_range = Some(range);

		wallet_lock!(wallet_inst, w);
		let mut batch = w.batch(keychain_mask)?;
		if !info.hash.is_empty() {
			batch.delete_expired_private_contexts(info.height)?;
		}
		batch.save_last_scanned_block(info)?;
		// init considered complete after first successful update
		batch.save_init_status(WalletInitStatus::InitComplete)?;
		batch.commit()?;
	}

	// Step 5: Cancel any transactions with an expired TTL
	let mut cancelled = Vec::new();
	for tx in txs {
		if tx.confirmed || tx.tx_slate_id.is_some_and(|id| cancelled.contains(&id)) {
			continue;
		}
		if let Some(e) = tx.ttl_cutoff_height {
			if tip.0 >= e {
				wallet_lock!(wallet_inst, w);
				let parent_key_id = w.parent_key_id();
				tx::cancel_tx(w, keychain_mask, &parent_key_id, Some(tx.id), None)?;
				if let Some(id) = tx.tx_slate_id {
					cancelled.push(id);
				}
			}
		}
	}

	Ok(result)
}

/// Check TTL
pub fn check_ttl<C, K>(w: &mut WalletBackend<C, K>, slate: &Slate) -> Result<(), Error>
where
	C: NodeClient,
	K: Keychain,
{
	let parent = w.parent_key_id();
	check_ttl_for_parent(w, &parent, slate.ttl_cutoff_height, None).map(|_| ())
}

// Receive uses the account height without contacting the node
pub(super) fn check_ttl_for_parent<C, K>(
	w: &mut WalletBackend<C, K>,
	parent: &Identifier,
	cutoff: u64,
	tip: Option<u64>,
) -> Result<u64, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if let Some(height) = tip {
		if cutoff == 0 {
			return Ok(height);
		}
		if height >= cutoff {
			return Err(Error::TransactionExpired);
		}
	}
	let height = w.last_confirmed_height_for_parent(parent)?;
	if cutoff != 0
		&& (height >= cutoff
			|| (*parent != w.parent_key_id() && w.last_confirmed_height()? >= cutoff))
	{
		return Err(Error::TransactionExpired);
	}
	Ok(tip.unwrap_or(height))
}

/// Check a slate TTL against the given block height
pub(crate) fn check_ttl_at_height(slate: &Slate, height: u64) -> Result<(), Error> {
	if slate.ttl_cutoff_height != 0 && height >= slate.ttl_cutoff_height {
		return Err(Error::TransactionExpired);
	}
	Ok(())
}

/// Verify/validate arbitrary payment proof
/// Returns (whether this wallet is the sender, whether this wallet is the recipient)
pub fn verify_payment_proof<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	proof: &PaymentProof,
) -> Result<(bool, bool), Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let sender_pubkey = proof.sender_address.pub_key;
	let msg = tx::payment_proof_message(proof.amount, &proof.excess, sender_pubkey)?;

	let (mut client, accounts, keychain) = {
		wallet_lock!(wallet_inst, w);
		(
			w.w2n_client().clone(),
			w.acct_path_iter()?.collect::<Vec<_>>(),
			w.keychain(keychain_mask)?,
		)
	};

	// Check kernel exists
	payment_proof_kernel(&mut client, &proof.excess)?;

	// Check Sigs
	let recipient_pubkey = proof.recipient_address.pub_key;
	if recipient_pubkey.verify(&msg, &proof.recipient_sig).is_err() {
		return Err(Error::PaymentProof(
			"Invalid recipient signature".to_owned(),
		));
	};

	let sender_pubkey = proof.sender_address.pub_key;
	if sender_pubkey.verify(&msg, &proof.sender_sig).is_err() {
		return Err(Error::PaymentProof("Invalid sender signature".to_owned()));
	};

	let mut sender_mine = false;
	let mut recipient_mine = false;

	for account in accounts {
		let sec_key = address::address_from_derivation_path(
			&keychain,
			&account.path,
			SlatepackAddressIndex(0),
		)?;
		let d_skey = DalekSecretKey::from_bytes(&sec_key.0);
		let possible_receiver_key: DalekPublicKey = (&d_skey).into();

		let sec_key = address::address_from_derivation_path(
			&keychain,
			&account.path,
			proof
				.sender_address_path
				.unwrap_or(SlatepackAddressIndex(0)),
		)?;
		let d_skey = DalekSecretKey::from_bytes(&sec_key.0);
		let possible_sender_key: DalekPublicKey = (&d_skey).into();

		sender_mine |= possible_sender_key == sender_pubkey;
		recipient_mine |= possible_receiver_key == recipient_pubkey;
	}

	Ok((sender_mine, recipient_mine))
}

/// Attempt to update outputs in wallet, return whether it was successful
fn update_outputs<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	update_all: bool,
) -> Result<bool, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	wallet_lock!(wallet_inst, w);
	let parent_key_id = w.parent_key_id();
	match updater::refresh_outputs(w, keychain_mask, &parent_key_id, update_all) {
		Ok(_) => Ok(true),
		Err(e) => {
			if let Error::InvalidKeychainMask = e {
				return Err(e);
			}
			Ok(false)
		}
	}
}

/// Update transactions that need to be validated via kernel lookup
fn update_txs_via_kernel<'a, L, C, K>(
	wallet_inst: crate::WalletHandle<'a, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	txs: &mut [TxLogEntry],
) -> Result<bool, Error>
where
	L: WalletLCProvider<'a, C, K>,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	let parent_key_id = {
		wallet_lock!(wallet_inst, w);
		w.parent_key_id()
	};

	let mut client = {
		wallet_lock!(wallet_inst, w);
		w.w2n_client().clone()
	};

	let height = match client.get_chain_tip() {
		Ok(h) => h.0,
		Err(_) => return Ok(false),
	};

	for tx in txs.iter_mut() {
		if tx.confirmed {
			continue;
		}
		if tx.amount_debited != 0 && tx.amount_credited != 0 {
			continue;
		}
		if let Some(e) = tx.kernel_excess {
			let res = client.get_kernel(&e, tx.kernel_lookup_min_height, Some(height));
			let kernel = match res {
				Ok(k) => k,
				Err(_) => return Ok(false),
			};
			if let Some(k) = kernel {
				debug!("Kernel Retrieved: {:?}", k);
				wallet_lock!(wallet_inst, w);
				let mut batch = w.batch(keychain_mask)?;
				tx.confirmed = true;
				tx.update_confirmation_ts();
				batch.save_tx_log_entry(tx.clone(), &parent_key_id)?;
				batch.commit()?;
			}
		} else {
			warn!("Attempted to update via kernel excess for transaction {:?}, but kernel excess was not stored", tx.tx_slate_id);
		}
	}
	Ok(true)
}

/// Builds an output for the wallet's next available key
pub fn build_output<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	features: OutputFeatures,
	amount: u64,
) -> Result<BuiltOutput, Error>
where
	C: NodeClient,
	K: Keychain,
{
	let k = w.keychain(keychain_mask)?;

	let key_id = keys::next_available_key(w, keychain_mask)?;

	let blind = k.derive_key(amount, &key_id, SwitchCommitmentType::Regular)?;
	let commit = k.secp().commit(amount, blind.clone())?;

	let proof_builder = proof::ProofBuilder::new(&k);
	let proof = proof::create(
		&k,
		&proof_builder,
		amount,
		&key_id,
		SwitchCommitmentType::Regular,
		commit,
		None,
	)?;

	let output = Output::new(features, commit, proof);

	Ok(BuiltOutput {
		blind: BlindingFactor::from_secret_key(blind),
		key_id,
		output,
	})
}

// Contract implementation

/// Initialize transaction contract
pub fn contract_new<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	args: &ContractNewArgsAPI,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	contract::new(
		&mut *w,
		keychain_mask,
		&args.setup_args,
		args.ttl_blocks,
		None,
	)
}

/// View a transaction contract
pub fn contract_view<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
) -> Result<ContractView, Error>
where
	C: NodeClient,
	K: Keychain,
{
	contract::view(&mut *w, keychain_mask, slate)
}

/// Sign transaction contract
pub fn contract_sign<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	args: &ContractSetupArgsAPI,
	slate: &Slate,
) -> Result<Slate, Error>
where
	C: NodeClient,
	K: Keychain,
{
	contract::sign(&mut *w, keychain_mask, slate, args)
}

/// Revoke transaction contract
pub fn contract_revoke<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	args: &ContractRevokeArgsAPI,
) -> Result<Option<Slate>, Error>
where
	C: NodeClient,
	K: Keychain,
{
	contract::revoke(&mut *w, keychain_mask, args)
}

/// Create MXMixnet request
pub fn create_mwixnet_req<C, K>(
	w: &mut WalletBackend<C, K>,
	keychain_mask: Option<&SecretKey>,
	params: &MixnetReqCreationParams,
	commitment: &Commitment,
	lock_output: bool,
	use_test_rng: bool,
) -> Result<MwixnetReqCreationResult, Error>
where
	C: NodeClient,
	K: Keychain,
{
	if params.server_keys.is_empty() {
		return Err(Error::GenericError(
			"mwixnet requires at least one server key".to_string(),
		));
	}
	if params.server_keys.len() > MAX_MWIXNET_HOPS {
		return Err(Error::GenericError(format!(
			"mwixnet supports at most {} server keys",
			MAX_MWIXNET_HOPS
		)));
	}

	let parent_key_id = w.parent_key_id();
	let keychain = w.keychain(keychain_mask)?;
	let outputs = updater::retrieve_outputs(w, keychain_mask, true, None, Some(&parent_key_id))?;
	let output = outputs
		.into_iter()
		.find(|o| o.commit == *commitment)
		.map(|o| o.output)
		.ok_or_else(|| Error::GenericError("output not found".to_string()))?;
	let current_height = w.w2n_client().get_chain_tip()?.0;
	if !output.eligible_to_spend(current_height, 1) {
		return Err(Error::GenericError("output is not spendable".to_string()));
	}

	let amount = output.value;
	let input_blind = keychain.derive_key(amount, &output.key_id, SwitchCommitmentType::Regular)?;

	let server_pubkeys = &params.server_keys;
	let minimum_fee = TransactionBody::weight_by_iok(1, 1, 1) * DEFAULT_ACCEPT_FEE_BASE;
	let fee_per_hop = params.fee_per_hop.unwrap_or(minimum_fee);
	if fee_per_hop < minimum_fee {
		return Err(Error::Fee(format!(
			"mwixnet fee is below the swap minimum {}",
			amount_to_hr_string(minimum_fee, true)
		)));
	}
	let fee = FeeFields::try_from(fee_per_hop).map_err(|e| Error::Fee(e.to_string()))?;
	let total_fee = fee_per_hop
		.checked_mul(server_pubkeys.len() as u64)
		.ok_or_else(|| Error::Fee("mwixnet fee overflow".to_string()))?;
	let total_fee_fields = FeeFields::try_from(total_fee)
		.map_err(|_| Error::Fee("mwixnet total fee exceeds FeeFields limit".to_string()))?;
	let new_amount = amount
		.checked_sub(total_fee)
		.ok_or_else(|| Error::Fee("mwixnet fees exceed output value".to_string()))?;
	let new_output = build_output(w, keychain_mask, OutputFeatures::Plain, new_amount)?;
	let secp = keychain.secp();

	let mut blind_sum = new_output
		.blind
		.split(&BlindingFactor::from_secret_key(input_blind.clone()), secp)?;

	let hops: Vec<Hop> = server_pubkeys
		.iter()
		.enumerate()
		.map(|(i, &p)| -> Result<Hop, Error> {
			if (i + 1) == server_pubkeys.len() {
				Ok(Hop {
					server_pubkey: p,
					excess: blind_sum.secret_key(secp)?,
					fee,
					rangeproof: Some(new_output.output.proof),
				})
			} else {
				let hop_excess = if use_test_rng {
					BlindingFactor::zero()
				} else {
					BlindingFactor::rand(secp)
				};
				blind_sum = blind_sum.split(&hop_excess, secp)?;
				Ok(Hop {
					server_pubkey: p,
					excess: hop_excess.secret_key(secp)?,
					fee,
					rangeproof: None,
				})
			}
		})
		.collect::<Result<Vec<_>, _>>()?;

	let onion = create_onion(commitment, &hops, use_test_rng)
		.map_err(|e| Error::GenericError(e.to_string()))?;
	let onion_bytes = onion.serialize().map_err(Error::Deser)?;
	let comsig = ComSignature::sign(amount, &input_blind, &onion_bytes, use_test_rng)
		.map_err(|e| Error::Signature(e.to_string()))?;

	// Lock output if requested
	let tx_id = if lock_output {
		let mut batch = w.batch(keychain_mask)?;
		let log_id = batch.next_tx_log_id(&parent_key_id)?;
		let mut tx = TxLogEntry::new(parent_key_id.clone(), TxLogEntryType::TxSent, log_id);
		tx.amount_debited = amount;
		tx.amount_credited = new_amount;
		tx.num_inputs = 1;
		tx.num_outputs = 1;
		tx.fee = Some(total_fee_fields);
		tx.kernel_lookup_min_height = Some(current_height);

		let mut update_output = batch.get(&output.key_id, &output.mmr_index)?;
		update_output.tx_log_entry = Some(log_id);
		batch.lock_output(&mut update_output)?;
		batch.save(OutputData {
			root_key_id: parent_key_id.clone(),
			key_id: new_output.key_id.clone(),
			n_child: new_output.key_id.to_path().last_path_index(),
			commit: Some(new_output.output.commitment().to_hex()),
			mmr_index: None,
			value: new_amount,
			status: OutputStatus::Unconfirmed,
			height: current_height,
			lock_height: 0,
			is_coinbase: false,
			tx_log_entry: Some(log_id),
		})?;
		batch.save_tx_log_entry(tx, &parent_key_id)?;
		batch.commit()?;
		Some(log_id)
	} else {
		None
	};

	Ok(MwixnetReqCreationResult {
		request: SwapReq { comsig, onion },
		tx_id,
	})
}
