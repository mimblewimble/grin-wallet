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

//! Error types for libwallet

use grin_core::core::{amount_to_hr_string, committed, transaction};
use grin_core::libtx;
use grin_tor::PostError;
use grin_util::secp;
use uuid::Uuid;

/// Wallet errors, mostly wrappers around underlying crypto or I/O errors.
#[derive(Clone, Eq, PartialEq, Debug, thiserror::Error, Serialize, Deserialize)]
pub enum Error {
	/// Invalid transaction amount
	#[error("Invalid amount (must be greater than zero)")]
	InvalidAmount,

	/// Not enough funds
	#[error("Not enough funds. Required: {needed_disp:?}, Available: {available_disp:?}")]
	NotEnoughFunds {
		/// available funds
		available: u64,
		/// Display friendly
		available_disp: String,
		/// Needed funds
		needed: u64,
		/// Display friendly
		needed_disp: String,
	},

	/// Big amount error.
	#[error(
		"Amount too large for a single transaction; can send at most {} using {2} inputs. Send that amount \
		to yourself using the 'all' selection strategy and a maximum of {2} inputs to consolidate outputs",
		amount_to_hr_string(*.0, true)
	)]
	BigAmountError(u64, u64, u32),

	/// Fee error
	#[error("Fee Error: {0}")]
	Fee(String),

	/// LibTX Error
	#[error("LibTx Error")]
	LibTX(#[from] libtx::Error),

	/// Keychain error
	#[error("Keychain error")]
	Keychain(#[from] grin_keychain::Error),

	/// Transaction Error
	#[error("Transaction error")]
	Transaction(#[from] transaction::Error),

	/// API Error
	#[error("Client Callback Error: {0}")]
	ClientCallback(String),

	/// Error from underlying secp lib
	#[error("Secp Lib Error")]
	Secp(#[from] secp::Error),

	/// Onion V3 Address Error
	#[error("Onion V3 Address Error: {0}")]
	OnionV3Address(String),

	/// Comsig error
	#[error("Comsig error: {0}")]
	ComSig(#[from] crate::mwixnet::ComSigError),

	/// mwixnet Onion error
	#[error("Onion error: {0}")]
	Onion(#[from] crate::mwixnet::OnionError),

	/// Callback implementation error conversion
	#[error("Trait Implementation error")]
	CallbackImpl(&'static str),

	/// Wallet backend error
	#[error("Wallet store error: {0}")]
	Backend(String),

	/// Requested item was not found in the wallet store
	#[error("Not found: {0}")]
	NotFoundErr(String),

	/// Callback implementation error conversion
	#[error("Restore Error")]
	Restore,

	/// An error in the format of the JSON structures exchanged by the wallet
	#[error("JSON format error: {0}")]
	Format(String),

	/// Other serialization errors
	#[error("Ser/Deserialization error")]
	Deser(grin_core::ser::Error),

	/// IO Error
	#[error("I/O error {0}")]
	IO(String),

	/// Error when contacting a node through its API
	#[error("Node API error")]
	Node,

	/// Error contacting wallet API
	#[error("Wallet Communication Error: {0}")]
	WalletComms(String),

	/// Error originating from hyper.
	#[error("Hyper error")]
	Hyper,

	/// Error originating from hyper uri parsing.
	#[error("Uri parsing error")]
	Uri,

	/// Signature error
	#[error("Signature error: {0}")]
	Signature(String),

	/// OwnerAPIEncryption
	#[error("{}", _0)]
	APIEncryption(String),

	/// Attempt to use duplicate transaction id in separate transactions
	#[error("Duplicate transaction ID error")]
	DuplicateTransactionId,

	/// Wallet seed already exists
	#[error("Wallet seed exists error: {0}")]
	WalletSeedExists(String),

	/// Wallet seed doesn't exist
	#[error("Wallet seed doesn't exist error")]
	WalletSeedDoesntExist,

	/// Wallet seed doesn't exist
	#[error("Wallet seed decryption error")]
	WalletSeedDecryption,

	/// Transaction doesn't exist
	#[error("Transaction {0} doesn't exist")]
	TransactionDoesntExist(String),

	/// Transaction already rolled back
	#[error("Transaction {0} cannot be cancelled")]
	TransactionNotCancellable(String),

	/// Cancellation error
	#[error("Cancellation Error: {0}")]
	TransactionCancellationError(String),

	/// Cancellation error
	#[error("Tx dump Error: {0}")]
	TransactionDumpError(&'static str),

	/// Attempt to repost a transaction that's already confirmed
	#[error("Transaction already confirmed error")]
	TransactionAlreadyConfirmed,

	/// Transaction has already been received
	#[error("Transaction {0} has already been received")]
	TransactionAlreadyReceived(String),

	/// Transaction has been cancelled
	#[error("Transaction {0} has been cancelled")]
	TransactionWasCancelled(String),

	/// Auto-cancel failed
	#[error("Could not cancel transaction {0} after Tor send failed: {1}")]
	AutoCancelFailed(Uuid, String),

	/// Auto-cancel skipped after uncertain delivery
	#[error("Tor delivery for transaction {0} is uncertain: {1}")]
	SlateDeliveryUncertain(Uuid, String),

	/// Attempt to repost a transaction that's not completed and stored
	#[error("Transaction building not completed: {0}")]
	TransactionBuildingNotCompleted(u32),

	/// Invalid BIP-32 Depth
	#[error("Invalid BIP32 Depth (must be 1 or greater)")]
	InvalidBIP32Depth,

	/// Attempt to add an account that exists
	#[error("Account Label '{0}' already exists")]
	AccountLabelAlreadyExists(String),

	/// Reference unknown account label
	#[error("Unknown Account Label '{0}'")]
	UnknownAccountLabel(String),

	/// Error from summing commitments via committed trait.
	#[error("Committed Error")]
	Committed(committed::Error),

	/// Error from summing commitments
	#[error("Committed Error: {0}")]
	Commit(String),

	/// Error Deserializing commit
	#[error("Commit Deserialize Error: {0}")]
	CommitDeser(String),

	/// Error Deserializing key
	#[error("Server Key Deserialize Error: {0}")]
	ServerKeyDeser(String),

	/// Parsing integert
	#[error("Can't parse as u64: {0}")]
	U64Deser(String),

	/// Can't parse slate version
	#[error("Can't parse slate version")]
	SlateVersionParse,

	/// Can't serialize slate
	#[error("Can't Serialize slate")]
	SlateSer,

	/// Can't deserialize slate
	#[error("Can't Deserialize slate")]
	SlateDeser,

	/// Invalid slate state
	#[error("Invalid slate state")]
	SlateState,

	/// Can't serialize slate pack
	#[error("Can't Serialize slatepack")]
	SlatepackSer,

	/// Can't deserialize slate
	#[error("Can't Deserialize slatepack: {0}")]
	SlatepackDeser(String),

	/// Unknown slate version
	#[error("Unknown Slate Version: {0}")]
	SlateVersion(u16),

	/// Attempt to use slate transaction data that doesn't exists
	#[error("Slate transaction required in this context")]
	SlateTransactionRequired,

	/// Attempt to downgrade slate that can't be downgraded
	#[error("Can't downgrade slate: {0}")]
	SlateInvalidDowngrade(String),

	/// Incompatible slate or stored transaction state
	#[error("Compatibility Error: {0}")]
	Compatibility(String),

	/// Keychain doesn't exist (wallet not openend)
	#[error("Keychain doesn't exist (has wallet been opened?)")]
	KeychainDoesntExist,

	/// Lifecycle Error
	#[error("Lifecycle Error: {0}")]
	Lifecycle(String),

	/// Invalid Keychain Mask Error
	#[error("Supplied Keychain Mask Token is incorrect")]
	InvalidKeychainMask,

	/// Generic Tor error
	#[error("Tor Error: {0}")]
	Tor(String),

	/// Tor post error if request was not sent.
	#[error("Tor not sent: {0}")]
	TorNotSent(String),

	/// Tor post error if request may have been sent.
	#[error("Tor possibly sent: {0}")]
	TorPossiblySent(String),

	/// Tor Configuration Error
	#[error("Tor Config Error: {0}")]
	TorConfig(String),

	/// Generating ED25519 Public Key
	#[error("Error generating ed25519 secret key: {0}")]
	ED25519Key(String),

	/// Generating Payment Proof
	#[error("Payment Proof generation error: {0}")]
	PaymentProof(String),

	/// Retrieving Payment Proof
	#[error("Payment Proof retrieval error: {0}")]
	PaymentProofRetrieval(String),

	/// Retrieving Payment Proof
	#[error("Payment Proof parsing error: {0}")]
	PaymentProofParsing(String),

	/// Retrieving Payment Proof
	#[error("Unable to verify payment proof: {0}")]
	PaymentProofValidation(String),

	/// Decoding OnionV3 addresses to payment proof addresses
	#[error("Proof Address decoding: {0}")]
	AddressDecoding(String),

	/// Payment proof - no sender address provided or found in slate
	#[error("Sender address has not been provided")]
	NoSenderAddressProvided,

	/// Transaction has expired it's TTL
	#[error("Transaction Expired")]
	TransactionExpired,

	/// Kernel features args don't exist
	#[error("Kernel Features Arg {0} missing")]
	KernelFeaturesMissing(String),

	/// Unknown Kernel Feature
	#[error("Unknown Kernel Feature: {0}")]
	UnknownKernelFeatures(u8),

	/// Invalid Kernel Feature
	#[error("Invalid Kernel Feature: {0}")]
	InvalidKernelFeatures(u8),

	/// Invalid Slatepack Data
	#[error("Invalid Slatepack Data: {0}")]
	InvalidSlatepackData(String),

	/// Slatepack Encryption
	#[error("Couldn't encrypt Slatepack: {0}")]
	SlatepackEncryption(String),

	/// Slatepack Decryption
	#[error("Couldn't decrypt Slatepack: {0}")]
	SlatepackDecryption(String),

	/// age error
	#[error("Age error: {0}")]
	Age(String),

	/// Rewind Hash parsing error
	#[error("Rewind Hash error: {0}")]
	RewindHash(String),

	/// Nonce creation error
	#[error("Nonce error: {0}")]
	Nonce(String),

	/// Slatepack address parsing error
	#[error("SlatepackAddress error: {0}")]
	SlatepackAddress(String),

	/// Retrieving Stored Tx
	#[error("Stored Tx error: {0}")]
	StoredTx(String),

	/// Trying to match index to context
	#[error("Cannot match transaction context to slate index")]
	ContextToIndex,
	/// Receive coinbase error
	#[error("Receive coinbase error: {0}")]
	ReceiveCoinbase(String),

	/// Other
	#[error("Generic error: {0}")]
	GenericError(String),
}

impl From<grin_wallet_config::ConfigError> for Error {
	fn from(error: grin_wallet_config::ConfigError) -> Error {
		Error::GenericError(format!("{}", error))
	}
}

impl From<grin_store::Error> for Error {
	fn from(error: grin_store::Error) -> Error {
		// Preserve "not found" so callers can distinguish a missing item from other
		// store errors; everything else collapses to a generic backend error.
		match error {
			grin_store::Error::NotFoundErr(s) => Error::NotFoundErr(s),
			other => Error::Backend(format!("{}", other)),
		}
	}
}

impl From<age::EncryptError> for Error {
	fn from(error: age::EncryptError) -> Error {
		Error::Age(format!("{}", error))
	}
}

impl From<age::DecryptError> for Error {
	fn from(error: age::DecryptError) -> Error {
		Error::Age(format!("{}", error))
	}
}

impl From<std::io::Error> for Error {
	fn from(e: std::io::Error) -> Error {
		Error::IO(e.to_string())
	}
}

impl From<&str> for Error {
	fn from(error: &str) -> Error {
		Error::Age(format!("Bech32 Key Encoding - {}", error))
	}
}

impl From<bech32::Error> for Error {
	fn from(error: bech32::Error) -> Error {
		Error::SlatepackAddress(format!("{}", error))
	}
}

impl From<grin_tor::Error> for Error {
	fn from(error: grin_tor::Error) -> Error {
		match error {
			grin_tor::Error::Config(e) => Error::TorConfig(e),
			grin_tor::Error::Generic(e) => Error::Tor(e),
			grin_tor::Error::Post(e) => match e {
				PostError::NotSent(e) => Error::TorNotSent(e),
				PostError::PossiblySent(e, _, _) => Error::TorPossiblySent(e),
			},
		}
	}
}

impl From<grin_tor::ov3::OnionV3Error> for Error {
	fn from(error: grin_tor::ov3::OnionV3Error) -> Error {
		Error::OnionV3Address(format!("{}", error))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn big_amount_message() {
		let message = Error::BigAmountError(3_000_000_000, 12_500_000, 2).to_string();
		assert!(message.contains("3.0"));
		assert_eq!(
			message
				.as_bytes()
				.windows("2 inputs".len())
				.filter(|&w| w == "2 inputs".as_bytes())
				.count(),
			2
		);
		assert!(message.contains("'all' selection strategy"));
		assert!(message.contains("consolidate outputs"));
	}
}
