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

//! Types and traits that should be provided by a wallet
//! implementation

use crate::config::{TorWalletConfig, WalletConfig};
use crate::contract::types::ContractSetupArgsAPI;
use crate::error::Error;
use crate::slate::PaymentMemo;
use crate::slate_versions::ser::{dalek_pubkey_serde, option_dalek_sig_serde, option_pubkey_serde};
use crate::slatepack::SlatepackAddressIndex;
use crate::{InitTxArgs, Slate, SlateState, WalletBackend};
use chrono::prelude::*;
use ed25519_dalek::Signature as DalekSignature;
use ed25519_dalek::VerifyingKey as DalekPublicKey;
use grin_core::core::hash::Hash;
use grin_core::core::FeeFields;
use grin_core::core::{Output, Transaction, TxKernel};
use grin_core::libtx::{aggsig, secp_ser};
use grin_core::{global, ser};
use grin_keychain::{Identifier, Keychain};
use grin_util::logger::LoggingConfig;
use grin_util::secp::key::{PublicKey, SecretKey};
use grin_util::secp::Signature;
use grin_util::secp::{pedersen, Secp256k1};
use grin_util::{ToHex, ZeroingString};
use rand::rngs::mock::StepRng;
use rand::thread_rng;
use std::collections::HashMap;
use std::time::Duration;
use std::{cmp, fmt};
use uuid::Uuid;

/// Combined trait to allow dynamic wallet dispatch
pub trait WalletInst<'a, L, C, K>: Send + Sync
where
	L: WalletLCProvider<'a, C, K> + Send + Sync,
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	/// Return the stored instance
	fn lc_provider(&mut self) -> Result<&mut dyn WalletLCProvider<'a, C, K>, Error>;
}

/// Trait for a provider of wallet lifecycle methods
pub trait WalletLCProvider<'a, C, K>: Send + Sync
where
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	/// Sets the top level system wallet directory
	/// default is assumed to be ~/.grin/main/wallet_data (or testnet equivalent)
	fn set_top_level_directory(&mut self, dir: &str) -> Result<(), Error>;

	/// Sets the top level system wallet directory
	/// default is assumed to be ~/.grin/main/wallet_data (or testnet equivalent)
	fn get_top_level_directory(&self) -> Result<String, Error>;

	/// Output a grin-wallet.toml file into the current top-level system wallet directory
	fn create_config(
		&self,
		chain_type: &global::ChainTypes,
		file_name: &str,
		wallet_config: Option<WalletConfig>,
		logging_config: Option<LoggingConfig>,
		tor_config: Option<TorWalletConfig>,
	) -> Result<(), Error>;

	/// Create the seed file and wallet database from a mnemonic or fresh entropy
	fn create_wallet(
		&mut self,
		name: Option<&str>,
		mnemonic: Option<ZeroingString>,
		entropy_size: usize,
		password: ZeroingString,
		test_mode: bool,
	) -> Result<(), Error>;

	/// Unlock the wallet and optionally mask its keychain
	fn open_wallet(
		&mut self,
		name: Option<&str>,
		password: ZeroingString,
		create_mask: bool,
		use_test_rng: bool,
	) -> Result<Option<SecretKey>, Error>;

	/// Close the wallet and drop its stored keychain
	fn close_wallet(&mut self, name: Option<&str>) -> Result<(), Error>;

	/// whether a wallet exists at the given directory
	fn wallet_exists(&self, name: Option<&str>) -> Result<bool, Error>;

	/// return mnemonic of given wallet
	fn get_mnemonic(
		&self,
		name: Option<&str>,
		password: ZeroingString,
	) -> Result<ZeroingString, Error>;

	/// Check whether a provided mnemonic string is valid
	fn validate_mnemonic(&self, mnemonic: ZeroingString) -> Result<(), Error>;

	/// Recover a seed from phrase, without destroying existing data
	/// should back up seed
	fn recover_from_mnemonic(
		&self,
		mnemonic: ZeroingString,
		password: ZeroingString,
	) -> Result<(), Error>;

	/// changes password
	fn change_password(
		&self,
		name: Option<&str>,
		old: ZeroingString,
		new: ZeroingString,
	) -> Result<(), Error>;

	/// deletes wallet
	fn delete_wallet(&self, name: Option<&str>) -> Result<(), Error>;

	/// return wallet instance
	fn wallet_inst(&mut self) -> Result<&mut WalletBackend<C, K>, Error>;
}

/// Encapsulate all wallet-node communication functions. No functions within libwallet
/// should care about communication details
pub trait NodeClient: Send + Sync + Clone {
	/// Return the URL of the check node
	fn node_url(&self) -> &str;

	/// Set the node URL
	fn set_node_url(&mut self, node_url: &str);

	/// Return the node api secret
	fn node_api_secret(&self) -> Option<String>;

	/// Change the API secret
	fn set_node_api_secret(&mut self, node_api_secret: Option<String>);

	/// Posts a transaction to a grin node
	fn post_tx(&self, tx: &Transaction, fluff: bool) -> Result<(), Error>;

	/// Returns the api version string and block header version as reported
	/// by the node. Result can be cached for later use
	fn get_version_info(&mut self) -> Option<NodeVersionInfo>;

	/// retrieves the current tip (height, hash) from the specified grin node
	fn get_chain_tip(&self) -> Result<(u64, String), Error>;

	/// Get a kernel and the height of the block it's included in. Returns
	/// (tx_kernel, height, mmr_index)
	fn get_kernel(
		&mut self,
		excess: &pedersen::Commitment,
		min_height: Option<u64>,
		max_height: Option<u64>,
	) -> Result<Option<(TxKernel, u64, u64)>, Error>;

	/// retrieve a list of outputs from the specified grin node
	/// need "by_height" and "by_id" variants
	fn get_outputs_from_node(
		&self,
		wallet_outputs: Vec<pedersen::Commitment>,
	) -> Result<HashMap<pedersen::Commitment, (String, u64, u64)>, Error>;

	/// Get a list of outputs from the node by traversing the UTXO
	/// set in PMMR index order.
	/// Returns
	/// (last available output index, last insertion index retrieved,
	/// outputs(commit, proof, is_coinbase, height, mmr_index))
	#[allow(clippy::type_complexity)]
	fn get_outputs_by_pmmr_index(
		&self,
		start_height: u64,
		end_height: Option<u64>,
		max_outputs: u64,
	) -> Result<
		(
			u64,
			u64,
			Vec<(pedersen::Commitment, pedersen::RangeProof, bool, u64, u64)>,
		),
		Error,
	>;

	/// Return the pmmr indices representing the outputs between a given
	/// set of block heights
	/// (start pmmr index, end pmmr index)
	fn height_range_to_pmmr_indices(
		&self,
		start_height: u64,
		end_height: Option<u64>,
	) -> Result<(u64, u64), Error>;
}

/// Node version info
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NodeVersionInfo {
	/// Semver version string
	pub node_version: String,
	/// block header verson
	pub block_header_version: u16,
	/// Whether this version info was successfully verified from a node
	pub verified: Option<bool>,
}

/// Information about an output that's being tracked by the wallet. Must be
/// enough to reconstruct the commitment associated with the ouput when the
/// root private key is known.

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, PartialOrd, Eq, Ord)]
pub struct OutputData {
	/// Root key_id that the key for this output is derived from
	pub root_key_id: Identifier,
	/// Derived key for this output
	pub key_id: Identifier,
	/// How many derivations down from the root key
	pub n_child: u32,
	/// The actual commit, optionally stored
	pub commit: Option<String>,
	/// PMMR Index, used on restore in case of duplicate wallets using the same
	/// key_id (2 wallets using same seed, for instance
	#[serde(with = "secp_ser::opt_string_or_u64")]
	pub mmr_index: Option<u64>,
	/// Value of the output, necessary to rebuild the commitment
	#[serde(with = "secp_ser::string_or_u64")]
	pub value: u64,
	/// Current status of the output
	pub status: OutputStatus,
	/// Height of the output
	#[serde(with = "secp_ser::string_or_u64")]
	pub height: u64,
	/// Height we are locked until
	#[serde(with = "secp_ser::string_or_u64")]
	pub lock_height: u64,
	/// Is this a coinbase output? Is it subject to coinbase locktime?
	pub is_coinbase: bool,
	/// Optional corresponding internal entry in tx entry log
	pub tx_log_entry: Option<u32>,
}

impl ser::Writeable for OutputData {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_bytes(&serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?)
	}
}

impl ser::Readable for OutputData {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<OutputData, ser::Error> {
		let data = reader.read_bytes_len_prefix()?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

impl OutputData {
	/// Lock a given output to avoid conflicting use
	pub fn lock(&mut self) {
		self.status = OutputStatus::Locked;
	}

	/// How many confirmations has this output received?
	/// If height == 0 then we are either Unconfirmed or the output was
	/// cut-through
	/// so we do not actually know how many confirmations this output had (and
	/// never will).
	pub fn num_confirmations(&self, current_height: u64) -> u64 {
		if self.height > current_height {
			return 0;
		}
		if self.status == OutputStatus::Unconfirmed {
			0
		} else {
			// if an output has height n and we are at block n
			// then we have a single confirmation (the block it originated in)
			1 + (current_height - self.height)
		}
	}

	/// Check if output is eligible to spend based on state and height and
	/// confirmations
	pub fn eligible_to_spend(&self, current_height: u64, minimum_confirmations: u64) -> bool {
		if [OutputStatus::Spent, OutputStatus::Locked].contains(&self.status)
			|| self.status == OutputStatus::Unconfirmed && self.is_coinbase
			|| self.lock_height > current_height
		{
			false
		} else {
			(self.status == OutputStatus::Unspent
				&& self.num_confirmations(current_height) >= minimum_confirmations)
				|| self.status == OutputStatus::Unconfirmed && minimum_confirmations == 0
		}
	}

	/// Marks this output as unspent if it was previously unconfirmed
	pub fn mark_unspent(&mut self) {
		match self.status {
			OutputStatus::Unconfirmed | OutputStatus::Reverted => {
				self.status = OutputStatus::Unspent
			}
			_ => {}
		}
	}

	/// Mark an output as spent
	pub fn mark_spent(&mut self) {
		match self.status {
			OutputStatus::Unspent | OutputStatus::Locked => self.status = OutputStatus::Spent,
			_ => (),
		}
	}

	/// Mark an output as reverted
	pub fn mark_reverted(&mut self) {
		if self.status == OutputStatus::Unspent {
			self.status = OutputStatus::Reverted
		}
	}
}
/// Status of an output that's being tracked by the wallet. Can either be
/// unconfirmed, spent, unspent, or locked (when it's been used to generate
/// a transaction but we don't have confirmation that the transaction was
/// broadcasted or mined).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Ord, PartialOrd)]
pub enum OutputStatus {
	/// Unconfirmed
	Unconfirmed,
	/// Unspent
	Unspent,
	/// Locked
	Locked,
	/// Spent
	Spent,
	/// Reverted
	Reverted,
}

impl fmt::Display for OutputStatus {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match *self {
			OutputStatus::Unconfirmed => write!(f, "Unconfirmed"),
			OutputStatus::Unspent => write!(f, "Unspent"),
			OutputStatus::Locked => write!(f, "Locked"),
			OutputStatus::Spent => write!(f, "Spent"),
			OutputStatus::Reverted => write!(f, "Reverted"),
		}
	}
}

/// Maximum private transaction context size.
/// Verified against `max_tx_weight()` below.
const MAX_CONTEXT_SIZE: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone)]
/// Holds the context for a single aggsig transaction
pub struct Context {
	/// Parent key id
	pub parent_key_id: Identifier,
	/// Secret key (of which public is shared)
	pub sec_key: SecretKey,
	/// Secret nonce (of which public is shared)
	/// (basically a SecretKey)
	pub sec_nonce: SecretKey,
	/// only used if self-sending an invoice
	pub initial_sec_key: SecretKey,
	/// as above
	pub initial_sec_nonce: SecretKey,
	/// store my outputs + amounts between invocations
	/// Id, mmr_index (if known), amount
	pub output_ids: Vec<(Identifier, Option<u64>, u64)>,
	/// store my inputs
	/// Id, mmr_index (if known), amount
	pub input_ids: Vec<(Identifier, Option<u64>, u64)>,
	/// store amount, so we can remove from slate if not
	/// needed by the other party
	pub amount: u64,
	/// store the calculated fee
	pub fee: Option<FeeFields>,
	/// Payment proof sender address derivation path, if needed
	pub payment_proof_derivation_index: Option<SlatepackAddressIndex>,
	/// If late-locking, store my transaction creation prefs
	/// for later
	pub late_lock_args: Option<InitTxArgs>,
	/// for invoice I2 Only, store the tx excess so we can
	/// remove it from the slate on return
	pub calculated_excess: Option<pedersen::Commitment>,
	/// Arguments that define which outputs to pick for a contract
	pub setup_args: Option<ContractSetupArgsAPI>,
	/// TxLogEntry id (needed to avoid a linear scan). Services that keep a long
	/// history might need to search through a list to update a txlogentry, so we
	/// keep the id in the context.
	pub log_id: Option<u32>,
	/// Contract signing deadline copied from the slate
	pub contract_ttl_cutoff_height: Option<u64>,
	/// Untweaked public nonce used for a sender-nonce payment proof
	pub sender_public_nonce: Option<PublicKey>,
	/// Own cutoff height, 0 for no TTL and None if not recorded
	#[serde(with = "secp_ser::opt_string_or_u64")]
	#[serde(default)]
	pub ttl_cutoff_height: Option<u64>,
}

impl Context {
	pub(crate) fn cutoff_height(local_cutoff: Option<u64>, slate_cutoff: u64) -> Option<u64> {
		let slate_cutoff = (slate_cutoff != 0).then_some(slate_cutoff);
		local_cutoff
			.filter(|height| *height != 0)
			.into_iter()
			.chain(slate_cutoff)
			.min()
	}

	pub(crate) fn auto_cancel_height(
		&self,
		slate: &Slate,
		sent: Option<&TxLogEntry>,
	) -> Option<u64> {
		// Only legacy contexts need a fallback
		let height = match (self.ttl_cutoff_height, sent) {
			(Some(height), _) => height,
			(None, Some(tx)) => tx.ttl_cutoff_height?,
			(None, None)
				if self
					.late_lock_args
					.as_ref()
					.is_some_and(|args| args.ttl_blocks.is_none()) =>
			{
				return None
			}
			(None, None) if matches!(slate.state, SlateState::Standard1 | SlateState::Invoice2) => {
				slate.ttl_cutoff_height
			}
			_ => return None,
		};
		(height != 0).then_some(height)
	}

	/// Create a new context with defaults
	pub fn new(
		secp: &Secp256k1,
		parent_key_id: &Identifier,
		use_test_rng: bool,
		is_initiator: bool,
	) -> Self {
		let sec_key = match use_test_rng {
			false => SecretKey::new(secp, &mut thread_rng()),
			true => {
				// allow for consistent test results
				let mut test_rng = if is_initiator {
					StepRng::new(1_234_567_890_u64, 1)
				} else {
					StepRng::new(1_234_567_891_u64, 1)
				};
				SecretKey::new(secp, &mut test_rng)
			}
		};
		Self::with_excess(secp, sec_key, parent_key_id, use_test_rng)
	}

	/// Create a new context with a specific excess
	pub fn with_excess(
		secp: &Secp256k1,
		sec_key: SecretKey,
		parent_key_id: &Identifier,
		use_test_rng: bool,
	) -> Self {
		let sec_nonce = match use_test_rng {
			false => aggsig::create_secnonce(secp).unwrap(),
			true => SecretKey::from_slice(secp, &[1; 32]).unwrap(),
		};
		Self {
			parent_key_id: parent_key_id.clone(),
			sec_key: sec_key.clone(),
			sec_nonce: sec_nonce.clone(),
			initial_sec_key: sec_key,
			initial_sec_nonce: sec_nonce,
			input_ids: vec![],
			output_ids: vec![],
			amount: 0,
			fee: None,
			payment_proof_derivation_index: None,
			late_lock_args: None,
			calculated_excess: None,
			setup_args: None,
			log_id: None,
			contract_ttl_cutoff_height: None,
			sender_public_nonce: None,
			ttl_cutoff_height: None,
		}
	}
}

impl Context {
	/// Returns net_change for the contract. Context is shared with the standard
	/// transaction flows, where setup_args is None, so a context that does not belong to
	/// a contract is reported rather than unwrapped.
	pub fn get_net_change(&self) -> Result<i64, Error> {
		self.setup_args
			.as_ref()
			.and_then(|args| args.net_change)
			.ok_or_else(|| {
				Error::GenericError("Context carries no contract net change".to_string())
			})
	}

	/// Tracks an output contributing to my excess value (if it needs to
	/// be kept between invocations
	pub fn add_output(&mut self, output_id: &Identifier, mmr_index: &Option<u64>, amount: u64) {
		self.output_ids
			.push((output_id.clone(), *mmr_index, amount));
	}

	/// Returns all stored outputs
	pub fn get_outputs(&self) -> Vec<(Identifier, Option<u64>, u64)> {
		self.output_ids.clone()
	}

	/// Tracks IDs of my inputs into the transaction
	/// be kept between invocations
	pub fn add_input(&mut self, input_id: &Identifier, mmr_index: &Option<u64>, amount: u64) {
		self.input_ids.push((input_id.clone(), *mmr_index, amount));
	}

	/// Returns all stored input identifiers
	pub fn get_inputs(&self) -> Vec<(Identifier, Option<u64>, u64)> {
		self.input_ids.clone()
	}

	/// Whether inputs or outputs have already been selected for this context
	pub fn has_inputs_or_outputs(&self) -> bool {
		!self.input_ids.is_empty() || !self.output_ids.is_empty()
	}

	/// Returns private key, private nonce
	pub fn get_private_keys(&self) -> (SecretKey, SecretKey) {
		(self.sec_key.clone(), self.sec_nonce.clone())
	}

	/// Returns public key, public nonce
	pub fn get_public_keys(&self, secp: &Secp256k1) -> (PublicKey, PublicKey) {
		(
			PublicKey::from_secret_key(secp, &self.sec_key).unwrap(),
			PublicKey::from_secret_key(secp, &self.sec_nonce).unwrap(),
		)
	}
}

impl ser::Writeable for Context {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		let data = serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?;
		if data.len() > MAX_CONTEXT_SIZE {
			return Err(ser::Error::TooLargeReadErr);
		}
		writer.write_bytes(&data)
	}
}

impl ser::Readable for Context {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<Context, ser::Error> {
		let data = read_bytes_len_prefix(reader)?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

/// Block Identifier
#[derive(Debug, Clone, PartialEq, PartialOrd, Eq, Ord)]
pub struct BlockIdentifier(pub Hash);

impl BlockIdentifier {
	/// return hash
	pub fn hash(&self) -> Hash {
		self.0
	}

	/// convert to hex string
	pub fn from_hex(hex: &str) -> Result<BlockIdentifier, Error> {
		let hash =
			Hash::from_hex(hex).map_err(|e| Error::GenericError(format!("Invalid hex: {}", e)))?;
		Ok(BlockIdentifier(hash))
	}
}

impl serde::ser::Serialize for BlockIdentifier {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: serde::ser::Serializer,
	{
		serializer.serialize_str(&self.0.to_hex())
	}
}

impl<'de> serde::de::Deserialize<'de> for BlockIdentifier {
	fn deserialize<D>(deserializer: D) -> Result<BlockIdentifier, D::Error>
	where
		D: serde::de::Deserializer<'de>,
	{
		deserializer.deserialize_str(BlockIdentifierVisitor)
	}
}

struct BlockIdentifierVisitor;

impl<'de> serde::de::Visitor<'de> for BlockIdentifierVisitor {
	type Value = BlockIdentifier;

	fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
		formatter.write_str("a block hash")
	}

	fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
	where
		E: serde::de::Error,
	{
		let block_hash = Hash::from_hex(s).unwrap();
		Ok(BlockIdentifier(block_hash))
	}
}

/// a contained wallet info struct, so automated tests can parse wallet info
/// can add more fields here over time as needed
#[derive(Serialize, Eq, PartialEq, Deserialize, Debug, Clone)]
pub struct WalletInfo {
	/// height from which info was taken
	#[serde(with = "secp_ser::string_or_u64")]
	pub last_confirmed_height: u64,
	/// Minimum number of confirmations for an output to be treated as "spendable".
	#[serde(with = "secp_ser::string_or_u64")]
	pub minimum_confirmations: u64,
	/// total amount in the wallet
	#[serde(with = "secp_ser::string_or_u64")]
	pub total: u64,
	/// amount awaiting finalization
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_awaiting_finalization: u64,
	/// amount awaiting confirmation
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_awaiting_confirmation: u64,
	/// coinbases waiting for lock height
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_immature: u64,
	/// amount currently spendable
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_currently_spendable: u64,
	/// amount locked via previous transactions
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_locked: u64,
	/// amount previously confirmed, now reverted
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_reverted: u64,
}

/// Types of transactions that can be contained within a TXLog entry
#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq)]
pub enum TxLogEntryType {
	/// A coinbase transaction becomes confirmed
	ConfirmedCoinbase,
	/// Outputs created when a transaction is received
	TxReceived,
	/// Inputs locked + change outputs when a transaction is created
	TxSent,
	/// Received transaction that was rolled back by user
	TxReceivedCancelled,
	/// Sent transaction that was rolled back by user
	TxSentCancelled,
	/// Received transaction that was reverted on-chain
	TxReverted,
	/// Self spend, as per contracts and mwixnet
	TxSelfSpend,
	/// Self Spend Cancelled (has to happen before sent to chain, flag rather than delete)
	TxSelfSpendCancelled,
}

impl TxLogEntryType {
	pub(crate) fn is_cancelled(&self) -> bool {
		matches!(self, Self::TxSentCancelled | Self::TxReceivedCancelled)
	}
}

impl fmt::Display for TxLogEntryType {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match *self {
			TxLogEntryType::ConfirmedCoinbase => write!(f, "Confirmed Coinbase"),
			TxLogEntryType::TxReceived => write!(f, "Received Tx"),
			TxLogEntryType::TxSent => write!(f, "Sent Tx"),
			TxLogEntryType::TxReceivedCancelled => write!(f, "Received Tx - Cancelled"),
			TxLogEntryType::TxSentCancelled => write!(f, "Sent Tx - Cancelled"),
			TxLogEntryType::TxReverted => write!(f, "Received Tx - Reverted"),
			TxLogEntryType::TxSelfSpend => write!(f, "Self Spend"),
			TxLogEntryType::TxSelfSpendCancelled => write!(f, "Self Spend - Cancelled"),
		}
	}
}

/// Optional transaction information, recorded when an event happens
/// to add or remove funds from a wallet. One Transaction log entry
/// maps to one or many outputs
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TxLogEntry {
	/// BIP32 account path used for creating this tx
	pub parent_key_id: Identifier,
	/// Local id for this transaction (distinct from a slate transaction id)
	pub id: u32,
	/// Slate transaction this entry is associated with, if any
	pub tx_slate_id: Option<Uuid>,
	/// Transaction slate state
	pub tx_slate_state: Option<SlateState>,
	/// Transaction type (as above)
	pub tx_type: TxLogEntryType,
	/// Time this tx entry was created
	/// #[serde(with = "tx_date_format")]
	pub creation_ts: DateTime<Utc>,
	/// Time this tx was confirmed (by this wallet)
	/// #[serde(default, with = "opt_tx_date_format")]
	pub confirmation_ts: Option<DateTime<Utc>>,
	/// Whether the inputs+outputs involved in this transaction have been
	/// confirmed (In all cases either all outputs involved in a tx should be
	/// confirmed, or none should be; otherwise there's a deeper problem)
	pub confirmed: bool,
	/// number of inputs involved in TX
	pub num_inputs: usize,
	/// number of outputs involved in TX
	pub num_outputs: usize,
	/// Amount credited via this transaction
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_credited: u64,
	/// Amount debited via this transaction
	#[serde(with = "secp_ser::string_or_u64")]
	pub amount_debited: u64,
	/// Fee
	pub fee: Option<FeeFields>,
	/// Cutoff block height
	#[serde(with = "secp_ser::opt_string_or_u64")]
	#[serde(default)]
	pub ttl_cutoff_height: Option<u64>,
	/// Location of the store transaction, (reference or resending)
	pub stored_tx: Option<String>,
	/// Associated kernel excess, for later lookup if necessary
	#[serde(with = "secp_ser::option_commitment_serde")]
	#[serde(default)]
	pub kernel_excess: Option<pedersen::Commitment>,
	/// Height reported when transaction was created, if lookup
	/// of kernel is necessary
	#[serde(default)]
	pub kernel_lookup_min_height: Option<u64>,
	/// Additional info needed to stored payment proof
	#[serde(default)]
	pub payment_proof: Option<StoredProofInfo>,
	/// Track the time it took for a transaction to get reverted
	#[serde(with = "option_duration_as_secs", default)]
	pub reverted_after: Option<Duration>,
	/// Slatepack address derivation path index
	#[serde(default)]
	pub address_index: Option<SlatepackAddressIndex>,
}

impl ser::Writeable for TxLogEntry {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_bytes(&serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?)
	}
}

impl ser::Readable for TxLogEntry {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<TxLogEntry, ser::Error> {
		let data = reader.read_bytes_len_prefix()?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

impl TxLogEntry {
	/// Return a new blank with TS initialised with next entry
	pub fn new(parent_key_id: Identifier, t: TxLogEntryType, id: u32) -> Self {
		TxLogEntry {
			parent_key_id,
			tx_type: t,
			id,
			tx_slate_id: None,
			tx_slate_state: None,
			creation_ts: Utc::now(),
			confirmation_ts: None,
			confirmed: false,
			amount_credited: 0,
			amount_debited: 0,
			num_inputs: 0,
			num_outputs: 0,
			fee: None,
			ttl_cutoff_height: None,
			stored_tx: None,
			kernel_excess: None,
			kernel_lookup_min_height: None,
			payment_proof: None,
			reverted_after: None,
			address_index: None,
		}
	}

	/// Given a vec of TX log entries, return credited + debited sums
	pub fn sum_confirmed(txs: &[TxLogEntry]) -> (u64, u64) {
		txs.iter().fold((0, 0), |acc, tx| match tx.confirmed {
			true => (acc.0 + tx.amount_credited, acc.1 + tx.amount_debited),
			false => acc,
		})
	}

	/// Update confirmation TS with now
	pub fn update_confirmation_ts(&mut self) {
		self.confirmation_ts = Some(Utc::now());
	}

	/// Amount covered by the stored payment proof; early (contract) proofs don't subtract the fee
	pub fn payment_proof_amount(&self) -> u64 {
		let early = self
			.payment_proof
			.as_ref()
			.is_some_and(|p| p.proof_type.is_some());
		if early || self.amount_credited >= self.amount_debited {
			self.amount_credited.abs_diff(self.amount_debited)
		} else {
			let fee = self.fee.map(|f| f.fee()).unwrap_or(0); // apply fee mask past HF4
			self.amount_debited - self.amount_credited - fee
		}
	}
}

/// Payment proof information. Differs from what is sent via
/// the slate
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StoredProofInfo {
	/// receiver address
	#[serde(with = "dalek_pubkey_serde")]
	pub receiver_address: DalekPublicKey,
	#[serde(with = "option_dalek_sig_serde")]
	/// Receiver signature for legacy proofs, or promise signature for early proofs
	pub receiver_signature: Option<DalekSignature>,
	/// sender address derivation path index
	pub sender_address_path: SlatepackAddressIndex,
	/// sender address
	#[serde(with = "dalek_pubkey_serde")]
	pub sender_address: DalekPublicKey,
	/// Legacy sender signature
	#[serde(with = "option_dalek_sig_serde")]
	pub sender_signature: Option<DalekSignature>,
	// Fields beyond here are specific to early payment proofs
	/// Assumed to be 0x00 (Legacy) if missing
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub proof_type: Option<u8>,
	/// receiver's public nonce from signing
	#[serde(
		default,
		with = "option_pubkey_serde",
		skip_serializing_if = "Option::is_none"
	)]
	pub receiver_public_nonce: Option<PublicKey>,
	/// receiver's public excess from signing
	#[serde(
		default,
		with = "option_pubkey_serde",
		skip_serializing_if = "Option::is_none"
	)]
	pub receiver_public_excess: Option<PublicKey>,
	/// Timestamp provided by recipient when signing
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub timestamp: Option<DateTime<Utc>>,
	/// Optional payment memo
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub memo: Option<PaymentMemo>,
	/// Early-proof sender partial signature
	#[serde(
		default,
		with = "secp_ser::option_sig_serde",
		skip_serializing_if = "Option::is_none"
	)]
	pub sender_part_sig: Option<Signature>,
	/// Untweaked sender public nonce for a sender-nonce proof
	#[serde(
		default,
		with = "option_pubkey_serde",
		skip_serializing_if = "Option::is_none"
	)]
	pub sender_public_nonce: Option<PublicKey>,
}

impl StoredProofInfo {
	pub(crate) fn new(
		receiver_address: DalekPublicKey,
		receiver_signature: Option<DalekSignature>,
		sender_address: DalekPublicKey,
		sender_address_path: SlatepackAddressIndex,
		sender_signature: Option<DalekSignature>,
	) -> Self {
		Self {
			receiver_address,
			receiver_signature,
			sender_address_path,
			sender_address,
			sender_signature,
			proof_type: None,
			receiver_public_nonce: None,
			receiver_public_excess: None,
			timestamp: None,
			memo: None,
			sender_part_sig: None,
			sender_public_nonce: None,
		}
	}
}

impl ser::Writeable for StoredProofInfo {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_bytes(&serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?)
	}
}

impl ser::Readable for StoredProofInfo {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<StoredProofInfo, ser::Error> {
		let data = reader.read_bytes_len_prefix()?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

/// Map of named accounts to BIP32 paths
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcctPathMapping {
	/// Label used by user.
	pub label: String,
	/// Corresponding parent BIP32 derivation path.
	pub path: Identifier,
	/// Wallet information for this account, can be loaded after deserialization.
	pub info: Option<WalletInfo>,
	/// Flag to check if this is current active account.
	pub current: Option<bool>,
}

impl ser::Writeable for AcctPathMapping {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_bytes(&serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?)
	}
}

impl ser::Readable for AcctPathMapping {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<AcctPathMapping, ser::Error> {
		let data = reader.read_bytes_len_prefix()?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

/// Dummy wrapper for the hex-encoded serialized transaction.
#[derive(Serialize, Deserialize)]
pub struct TxWrapper {
	/// hex representation of transaction
	pub tx_hex: String,
}

/// Store details of the last scanned block
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScannedBlockInfo {
	/// Node chain height (corresponding to the last PMMR index scanned)
	pub height: u64,
	/// Hash of tip
	pub hash: String,
	/// Starting PMMR Index
	pub start_pmmr_index: u64,
	/// Last PMMR Index
	pub last_pmmr_index: u64,
}

impl ser::Writeable for ScannedBlockInfo {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_bytes(&serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?)
	}
}

impl ser::Readable for ScannedBlockInfo {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<ScannedBlockInfo, ser::Error> {
		let data = reader.read_bytes_len_prefix()?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

/// Wrapper for reward output and kernel used when building a coinbase for a mining node.
/// Note: Not serializable, must be converted to necesssary "versioned" representation
/// before serializing to json to ensure compatibility with mining node.
#[derive(Debug, Clone)]
pub struct CbData {
	/// Output
	pub output: Output,
	/// Kernel
	pub kernel: TxKernel,
	/// Key Id
	pub key_id: Option<Identifier>,
}

/// Enum to determine what amount of scanning is required for a new wallet
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WalletInitStatus {
	/// Wallet is newly created and needs scanning
	InitNeedsScanning,
	/// Wallet is new but doesn't need scanning
	InitNoScanning,
	/// Wallet scan checks have been completed
	InitComplete,
}

impl ser::Writeable for WalletInitStatus {
	fn write<W: ser::Writer>(&self, writer: &mut W) -> Result<(), ser::Error> {
		writer.write_bytes(&serde_json::to_vec(self).map_err(|_| ser::Error::CorruptedData)?)
	}
}

impl ser::Readable for WalletInitStatus {
	fn read<R: ser::Reader>(reader: &mut R) -> Result<WalletInitStatus, ser::Error> {
		let data = reader.read_bytes_len_prefix()?;
		serde_json::from_slice(&data[..]).map_err(|_| ser::Error::CorruptedData)
	}
}

/// Utility struct for return values from below
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewWallet {
	/// Rewind Hash used to retrieve the outputs
	pub rewind_hash: String,
	/// All outputs information that belongs to the rewind hash
	pub output_result: Vec<ViewWalletOutputResult>,
	/// total balance
	pub total_balance: u64,
	/// last pmmr index
	pub last_pmmr_index: u64,
}
/// Utility struct for return values from below
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewWalletOutputResult {
	/// Output commitment as hex
	pub commit: String,
	/// Value in nanogrins
	pub value: u64,
	/// Block height of the output
	pub height: u64,
	/// Output position in the PMMR
	pub mmr_index: u64,
	/// Whether this is a mining reward
	pub is_coinbase: bool,
	/// Earliest spendable height
	pub lock_height: u64,
}

impl ViewWalletOutputResult {
	pub fn num_confirmations(&self, tip_height: u64) -> u64 {
		if self.height > tip_height {
			0
		} else {
			1 + (tip_height - self.height)
		}
	}
}

fn read_bytes_len_prefix<R: ser::Reader>(reader: &mut R) -> Result<Vec<u8>, ser::Error> {
	let len = reader.read_u64()?;
	if len > MAX_CONTEXT_SIZE as u64 {
		return Err(ser::Error::TooLargeReadErr);
	}
	let mut len = len as usize;
	match reader.read_limit() {
		None => reader.read_fixed_bytes(len),
		Some(limit) => {
			if limit == 0 {
				return reader.read_fixed_bytes(len);
			}
			let mut data = vec![];
			loop {
				if len == 0 {
					break;
				}
				let read_size = cmp::min(len, limit);
				let read_data = reader.read_fixed_bytes(read_size)?;
				data.extend_from_slice(&read_data);
				len -= read_size;
			}
			Ok(data)
		}
	}
}

/// Serializes an Option<Duration> to and from a string
pub mod option_duration_as_secs {
	use serde::de::Error;
	use serde::{Deserialize, Deserializer, Serializer};
	use std::time::Duration;

	/// Write whole seconds as a string, or null
	pub fn serialize<S>(dur: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: Serializer,
	{
		match dur {
			Some(dur) => serializer.serialize_str(&format!("{}", dur.as_secs())),
			None => serializer.serialize_none(),
		}
	}

	/// Read an optional duration from a seconds string
	pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
	where
		D: Deserializer<'de>,
	{
		match Option::<String>::deserialize(deserializer)? {
			Some(s) => {
				let secs = s
					.parse::<u64>()
					.map_err(|err| Error::custom(err.to_string()))?;
				Ok(Some(Duration::from_secs(secs)))
			}
			None => Ok(None),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use ed25519_dalek::SigningKey as DalekSecretKey;
	use grin_core::ser::{DeserializationMode, ProtocolVersion, Readable, Reader, StreamingReader};
	use grin_keychain::{ExtKeychain, ExtKeychainPath};
	use serde_json::Value;

	#[derive(Serialize, Deserialize, PartialEq, Clone, Debug)]
	struct TestSer {
		#[serde(with = "option_duration_as_secs", default)]
		dur: Option<Duration>,
	}

	#[test]
	fn payment_proof_amount() {
		let key = DalekSecretKey::from_bytes(&[1u8; 32]).verifying_key();
		let mut tx = TxLogEntry::new(Identifier::zero(), TxLogEntryType::TxSent, 0);
		tx.fee = Some(FeeFields::new(0, 23_000_000).unwrap());
		tx.payment_proof = Some(StoredProofInfo::new(
			key,
			None,
			key,
			SlatepackAddressIndex(0),
			None,
		));
		// legacy send
		tx.amount_debited = 1_500_000_000;
		tx.amount_credited = 477_000_000;
		assert_eq!(tx.payment_proof_amount(), 1_000_000_000);
		// contract send
		tx.amount_debited = 200_000_000;
		tx.amount_credited = 0;
		tx.payment_proof.as_mut().unwrap().proof_type = Some(1);
		assert_eq!(tx.payment_proof_amount(), 200_000_000);
	}

	#[test]
	fn duration_serde() {
		let some = TestSer {
			dur: Some(Duration::from_secs(100)),
		};
		let val = serde_json::to_value(some.clone()).unwrap();
		if let Value::Object(o) = &val {
			if let Value::String(s) = o.get("dur").unwrap() {
				assert_eq!(s, "100");
			} else {
				panic!("Invalid type");
			}
		} else {
			panic!("Invalid type")
		}
		assert_eq!(some, serde_json::from_value(val).unwrap());

		let none = TestSer { dur: None };
		let val = serde_json::to_value(none.clone()).unwrap();
		if let Value::Object(o) = &val {
			if let Value::Null = o.get("dur").unwrap() {
				// ok
			} else {
				panic!("Invalid type");
			}
		} else {
			panic!("Invalid type")
		}
		assert_eq!(none, serde_json::from_value(val).unwrap());

		let none2 = serde_json::from_str::<TestSer>("{}").unwrap();
		assert_eq!(none, none2);
	}

	#[test]
	fn reads_old_payment_proof() {
		let address = DalekSecretKey::from_bytes(&[1; 32])
			.verifying_key()
			.to_bytes()
			.to_hex();
		let proof = serde_json::json!({
			"receiver_address": address,
			"receiver_signature": null,
			"sender_address_path": 0,
			"sender_address": address,
			"sender_signature": null
		});

		let expected = proof.clone();
		let proof: StoredProofInfo = serde_json::from_value(proof).unwrap();
		assert!(proof.receiver_signature.is_none());
		let proof = serde_json::to_value(proof).unwrap();
		assert!(proof.get("receiver_signature").is_some());
		assert!(proof.get("promise_signature").is_none());
		assert_eq!(proof, expected);
	}

	#[test]
	fn stored_proof_json() {
		let secp = Secp256k1::new();
		let key = SecretKey::from_slice(&secp, &[1; 32]).unwrap();
		let public_key = PublicKey::from_secret_key(&secp, &key).unwrap();
		let signature = Signature::from_compact(&secp, &[11; 64]).unwrap();
		let address = DalekSecretKey::from_bytes(&[1; 32]).verifying_key();
		let proof = StoredProofInfo {
			proof_type: Some(1),
			receiver_public_nonce: Some(public_key),
			receiver_public_excess: Some(public_key),
			sender_public_nonce: Some(public_key),
			sender_part_sig: Some(signature),
			..StoredProofInfo::new(address, None, address, SlatepackAddressIndex(0), None)
		};
		let value = serde_json::to_value(&proof).unwrap();
		for field in [
			"receiver_public_nonce",
			"receiver_public_excess",
			"sender_public_nonce",
		] {
			assert_eq!(value[field], public_key.serialize_vec(&secp, true).to_hex());
		}
		assert_eq!(value["sender_part_sig"], [11u8; 64].to_hex());
		let recovered: StoredProofInfo = serde_json::from_value(value).unwrap();
		assert_eq!(recovered.receiver_public_nonce, proof.receiver_public_nonce);
		assert_eq!(
			recovered.receiver_public_excess,
			proof.receiver_public_excess
		);
		assert_eq!(recovered.sender_public_nonce, proof.sender_public_nonce);
		assert_eq!(recovered.sender_part_sig, proof.sender_part_sig);
	}

	#[test]
	fn context_cutoff_default() {
		let parent = ExtKeychainPath::new(1, 1, 0, 0, 0).to_identifier();
		let keychain = ExtKeychain::from_random_seed(true).unwrap();
		let context = Context::new(keychain.secp(), &parent, false, true);
		let mut value = serde_json::to_value(context).unwrap();
		value.as_object_mut().unwrap().remove("ttl_cutoff_height");
		let old: Context = serde_json::from_value(value).unwrap();
		assert_eq!(old.ttl_cutoff_height, None);
	}

	#[test]
	fn big_context_read() {
		let protocol_ver = ProtocolVersion(3);

		let create_context = || {
			let parent = ExtKeychainPath::new(1, 1, 0, 0, 0).to_identifier();
			let sender_keychain = ExtKeychain::from_random_seed(true).unwrap();

			let mut context = Context::new(sender_keychain.secp(), &parent, false, true);
			for i in 0..3000 {
				let key_id = ExtKeychain::derive_key_id(1, 1, i, 0, 0);
				context.add_output(&key_id, &None, i as u64);
			}
			context
		};

		{
			let context = create_context();
			let ser_value = ser::ser_vec(&context, protocol_ver).unwrap();
			let mut value = ser_value.as_slice();
			assert!(value.len() > 100_000);
			let context = ser::deserialize::<Context, &[u8]>(
				&mut value,
				protocol_ver,
				DeserializationMode::Full,
			);
			assert!(context.is_ok());
		}

		// StreamingReader has no per-read limit and reads the complete Context.
		let context = create_context();
		let ser_value = ser::ser_vec(&context, protocol_ver).unwrap();
		let mut value = ser_value.as_slice();
		let mut streaming_reader = StreamingReader::new(&mut value, protocol_ver);
		assert!(streaming_reader.read_limit().is_none());
		let res = Context::read(&mut streaming_reader);
		assert_eq!(res.unwrap().get_outputs().len(), 3000);
	}

	#[test]
	fn context_size_limit() {
		let protocol_ver = ProtocolVersion(3);
		let oversized_len = ((MAX_CONTEXT_SIZE + 1) as u64).to_be_bytes();
		let mut oversized_prefix = oversized_len.as_slice();
		let read = ser::deserialize::<Context, &[u8]>(
			&mut oversized_prefix,
			protocol_ver,
			DeserializationMode::Full,
		);
		assert_eq!(read.err(), Some(ser::Error::TooLargeReadErr));

		let parent = ExtKeychainPath::new(1, 1, 0, 0, 0).to_identifier();
		let sender_keychain = ExtKeychain::from_random_seed(true).unwrap();
		let mut context = Context::new(sender_keychain.secp(), &parent, false, true);
		context.late_lock_args = Some(InitTxArgs {
			src_acct_name: Some("x".repeat(MAX_CONTEXT_SIZE)),
			..Default::default()
		});

		assert_eq!(
			ser::ser_vec(&context, protocol_ver).unwrap_err(),
			ser::Error::TooLargeReadErr
		);
	}

	#[test]
	fn max_weight_context_size() {
		global::set_local_chain_type(global::ChainTypes::Mainnet);
		let max_tx_weight = global::max_tx_weight();
		let max_inputs = (1..)
			.take_while(|inputs| Transaction::weight_by_iok(*inputs, 1, 1) <= max_tx_weight)
			.last()
			.unwrap();

		let parent = ExtKeychainPath::new(1, 1, 0, 0, 0).to_identifier();
		let sender_keychain = ExtKeychain::from_random_seed(true).unwrap();
		let mut context = Context::new(sender_keychain.secp(), &parent, true, true);
		for i in 0..max_inputs {
			let key_id = ExtKeychain::derive_key_id(1, 1, i as u32, 0, 0);
			context.add_input(&key_id, &Some(u64::MAX), u64::MAX);
		}

		let size = serde_json::to_vec(&context).unwrap().len();
		println!("max-weight Context: {size} bytes ({max_inputs} inputs)");
		assert!(
			size <= MAX_CONTEXT_SIZE,
			"max-weight Context is {size} bytes, limit is {MAX_CONTEXT_SIZE}"
		);
	}
}
