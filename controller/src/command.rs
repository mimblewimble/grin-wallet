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

//! Grin wallet command-line function implementations

use crate::api::TLSConfig;
use crate::apiwallet::{should_cancel_failed_send, try_slatepack_sync_workflow, Owner};
use crate::config::{TorWalletConfig, WalletConfig, WALLET_CONFIG_FILE_NAME};
use crate::core::{core, global};
use crate::error::Error;
use crate::keychain;
use crate::libwallet::api_impl::owner::{self, decrypt_slatepack, deserialize_slatepack};
use crate::libwallet::api_impl::types::update_tx_slate_state;
use crate::libwallet::mwixnet::MixnetReqCreationParams;
use crate::libwallet::slatepack::get_slatepack_file_contents;
use crate::libwallet::slatepack::SlatepackAddressIndex;
use crate::libwallet::OutputCommitMapping;
use crate::libwallet::{
	self, InitTxArgs, IssueInvoiceTxArgs, NodeClient, PaymentProof, Slate, SlateState, Slatepack,
	SlatepackAddress, WalletLCProvider,
};
use crate::libwallet::{wallet_lock, WalletHandle};
use crate::libwallet::{TxLogEntry, TxLogEntryType};
use crate::util::secp::key::SecretKey;
use crate::util::secp::pedersen::Commitment;
use crate::util::{Mutex, ToHex, ZeroingString};
use crate::{controller, display};
use grin_tor::ov3::OnionV3Address;

use qr_code::QrCode;
use serde_json as json;
use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use uuid::Uuid;

fn show_recovery_phrase(phrase: ZeroingString) {
	println!("Your recovery phrase is:");
	println!();
	println!("{}", &*phrase);
	println!();
	println!("Please back-up these words in a non-digital format.");
}

/// Arguments common to all wallet commands
#[derive(Clone)]
pub struct GlobalArgs {
	pub account: Option<String>,
	pub api_secret: Option<String>,
	pub node_api_secret: Option<String>,
	pub show_spent: bool,
	pub password: Option<ZeroingString>,
	pub tls_conf: Option<TLSConfig>,
}

/// Arguments for init command
pub struct InitArgs {
	/// BIP39 recovery phrase length
	pub list_length: usize,
	pub password: ZeroingString,
	pub config: WalletConfig,
	pub recovery_phrase: Option<ZeroingString>,
	pub restore: bool,
}

/// Write config (default if None), initiate the wallet
pub fn init<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	_g_args: &GlobalArgs,
	args: InitArgs,
	test_mode: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	// Assume global chain type has already been initialized.
	let chain_type = global::get_chain_type();

	let mut w_lock = owner_api.wallet_inst.lock();
	let p = w_lock.lc_provider()?;
	p.create_config(&chain_type, WALLET_CONFIG_FILE_NAME, None, None, None)?;
	p.create_wallet(
		None,
		args.recovery_phrase,
		args.list_length,
		args.password.clone(),
		test_mode,
	)?;

	let m = p.get_mnemonic(None, args.password)?;
	show_recovery_phrase(m);
	Ok(())
}

/// Argument for recover
pub struct RecoverArgs {
	pub passphrase: ZeroingString,
}

pub fn recover<L, C, K>(owner_api: &mut Owner<L, C, K>, args: RecoverArgs) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let mut w_lock = owner_api.wallet_inst.lock();
	let p = w_lock.lc_provider()?;
	let m = p.get_mnemonic(None, args.passphrase)?;
	show_recovery_phrase(m);
	Ok(())
}

pub fn rewind_hash<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K>,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let rewind_hash = owner_api.get_rewind_hash(keychain_mask)?;
	println!();
	println!("Wallet Rewind Hash");
	println!("-------------------------------------");
	println!("{}", rewind_hash);
	println!();
	Ok(())
}

/// Arguments for rewind hash view wallet scan command
pub struct ViewWalletScanArgs {
	pub rewind_hash: String,
	pub start_height: Option<u64>,
	pub backwards_from_tip: Option<u64>,
}

pub fn scan_rewind_hash<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	args: ViewWalletScanArgs,
	dark_scheme: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let rewind_hash = args.rewind_hash;
	let tip_height = owner_api.node_height(None)?.height;
	let start_height = match args.backwards_from_tip {
		Some(b) => tip_height.saturating_sub(b),
		None => args.start_height.unwrap_or(1),
	};
	warn!(
		"Starting view wallet output scan from height {} ...",
		start_height
	);
	let result = owner_api.scan_rewind_hash(rewind_hash, Some(start_height));
	let deci_sec = Duration::from_millis(100);
	thread::sleep(deci_sec);
	match result {
		Ok(res) => {
			warn!("View wallet check complete");
			if res.total_balance != 0 {
				display::view_wallet_output(res.clone(), tip_height, dark_scheme)?;
			}
			display::view_wallet_balance(res.clone(), tip_height, dark_scheme);
			Ok(())
		}
		Err(e) => {
			error!("View wallet check failed: {}", e);
			Err(Error::from(e))
		}
	}
}

/// Background HTTP listener
pub struct Listener {
	stop: tokio::sync::watch::Sender<bool>,
	thread: Option<thread::JoinHandle<Result<(), Error>>>,
}

impl Listener {
	/// Stop the listener and wait for its thread
	pub fn stop(&mut self) -> Result<(), Error> {
		let _ = self.stop.send(true);
		self.join()
	}

	fn join(&mut self) -> Result<(), Error> {
		match self.thread.take() {
			Some(thread) => thread.join().map_err(|_| Error::ListenerError)?,
			None => Ok(()),
		}
	}
}

impl Drop for Listener {
	fn drop(&mut self) {
		if let Err(e) = self.stop() {
			error!("Unable to stop listener: {}", e);
		}
	}
}

#[allow(clippy::too_many_arguments)]
pub fn listen<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Arc<Mutex<Option<SecretKey>>>,
	config: WalletConfig,
	bridge: Option<String>,
	use_tor: Option<bool>,
	g_args: &GlobalArgs,
	background: Option<&mut Option<Listener>>,
	test_mode: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	if background
		.as_deref()
		.and_then(Option::as_ref)
		.and_then(|listener| listener.thread.as_ref())
		.is_some_and(|thread| !thread.is_finished())
	{
		return Err(Error::ListenerError);
	}
	let (stop, stop_rx) = tokio::sync::watch::channel(false);
	let stop_rx = background.is_some().then_some(stop_rx);
	let wallet_inst = owner_api.wallet_inst.clone();
	let config_path = owner_api.config_path();
	let g_args = g_args.clone();
	let api_thread = thread::Builder::new()
		.name("wallet-http-listener".to_string())
		.spawn(move || {
			let res = controller::foreign_listener(
				wallet_inst,
				config_path,
				bridge,
				use_tor,
				keychain_mask,
				&config.api_listen_addr(),
				g_args.tls_conf.clone(),
				test_mode,
				stop_rx,
			);
			if let Err(ref e) = res {
				error!("Error starting listener: {}", e);
			}
			res.map_err(Error::from)
		})
		.map_err(|_| Error::ListenerError)?;
	let mut listener = Listener {
		stop,
		thread: Some(api_thread),
	};
	if let Some(slot) = background {
		*slot = Some(listener);
		Ok(())
	} else {
		listener.join()
	}
}

pub fn owner_api<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<SecretKey>,
	config: &WalletConfig,
	g_args: &GlobalArgs,
	test_mode: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + Send + Sync + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	// keychain mask needs to be a sinlge instance, in case the foreign API is
	// also being run at the same time
	let km = Arc::new(Mutex::new(keychain_mask));
	let res = controller::owner_listener(
		owner_api,
		km,
		config.owner_api_listen_addr().as_str(),
		g_args.api_secret.clone(),
		g_args.tls_conf.clone(),
		config.owner_api_include_foreign,
		test_mode,
	);
	if let Err(e) = res {
		return Err(Error::LibWallet(e));
	}
	Ok(())
}

/// Arguments for account command
pub struct AccountArgs {
	pub create: Option<String>,
	pub minimum_confirmations: u64,
	pub active: Option<String>,
}

pub fn account<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: AccountArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	if let Some(label) = args.create {
		let res = {
			owner_api.create_account_path(keychain_mask, &label)?;
			thread::sleep(Duration::from_millis(200));
			info!("Account: '{}' Created!", label);
			Ok(())
		};
		if let Err(e) = res {
			thread::sleep(Duration::from_millis(200));
			error!("Error creating account '{}': {}", label, e);
			return Err(Error::LibWallet(e));
		}
	} else if let Some(label) = args.active {
		let res = {
			owner_api.set_active_account(keychain_mask, &label)?;
			thread::sleep(Duration::from_millis(200));
			info!("Account: '{}' set as active!", label);
			Ok(())
		};
		if let Err(e) = res {
			thread::sleep(Duration::from_millis(200));
			error!("Error setting account '{}' as active: {}", label, e);
			return Err(Error::LibWallet(e));
		}
	} else {
		let res = {
			let acct_mappings =
				owner_api.accounts_info(keychain_mask, args.minimum_confirmations)?;
			// give logging thread a moment to catch up
			thread::sleep(Duration::from_millis(200));
			display::accounts(acct_mappings);
			Ok(())
		};
		if let Err(e) = res {
			error!("Error listing accounts: {}", e);
			return Err(Error::LibWallet(e));
		}
	}
	Ok(())
}

/// Arguments for the send command
#[derive(Clone)]
pub struct SendArgs {
	pub amount: u64,
	pub amount_includes_fee: bool,
	pub use_max_amount: bool,
	pub minimum_confirmations: u64,
	pub selection_strategy: String,
	pub estimate_selection_strategies: bool,
	pub late_lock: bool,
	pub dest: Option<String>,
	pub change_outputs: usize,
	pub fluff: bool,
	pub max_outputs: usize,
	pub target_slate_version: Option<u16>,
	pub payment_proof_address: Option<String>,
	pub ttl_blocks: Option<u64>,
	pub skip_tor: Option<bool>,
	pub cancel_on_failure: bool,
	pub outfile: Option<String>,
	pub bridge: Option<String>,
	pub slatepack_qr: bool,
	pub address_index: Option<SlatepackAddressIndex>,
}

fn max_retry_args(mut init_args: InitTxArgs, amount: u64, max_inputs: u32) -> InitTxArgs {
	init_args.amount = amount;
	init_args.max_outputs = max_inputs;
	init_args.selection_strategy_is_use_all = true;
	init_args
}

fn estimate_strategies(use_max_amount: bool) -> &'static [&'static str] {
	if use_max_amount {
		&["all"]
	} else {
		&["smallest", "all"]
	}
}

pub fn send<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: SendArgs,
	tor_config: TorWalletConfig,
	dark_scheme: bool,
	test_mode: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	send_impl(
		owner_api,
		keychain_mask,
		args,
		tor_config,
		dark_scheme,
		test_mode,
		None,
	)
}

pub fn send_to_account<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: SendArgs,
	tor_config: TorWalletConfig,
	dark_scheme: bool,
	account: &str,
	payment_proof: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	if !owner_api
		.accounts(keychain_mask)?
		.iter()
		.any(|a| a.label == account)
	{
		return Err(libwallet::Error::UnknownAccountLabel(account.to_owned()).into());
	}

	send_impl(
		owner_api,
		keychain_mask,
		args,
		tor_config,
		dark_scheme,
		false,
		Some((account, payment_proof)),
	)
}

fn send_impl<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: SendArgs,
	mut tor_config: TorWalletConfig,
	dark_scheme: bool,
	test_mode: bool,
	account: Option<(&str, bool)>,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let dest = if args.estimate_selection_strategies {
		None
	} else {
		args.dest
			.as_deref()
			.map(SlatepackAddress::try_from)
			.transpose()?
	};

	let transfer = |init_args: InitTxArgs| match account {
		Some((account, payment_proof)) => owner_api.send_to_account(
			keychain_mask,
			init_args,
			account,
			payment_proof,
			false,
			args.fluff,
		),
		None => owner_api.init_send_tx(keychain_mask, init_args),
	};

	let mut slate = Slate::blank(2, false);
	let mut amount = args.amount;
	let (info_updated, update_skipped, wallet_info) = owner_api
		.retrieve_summary_info_with_refresh_status(
			keychain_mask,
			true,
			args.minimum_confirmations,
		)?;
	if !info_updated && !update_skipped {
		warn!("Wallet info update failed: node connection error");
	}
	if args.use_max_amount {
		amount = wallet_info.amount_currently_spendable;
		if amount == 0 {
			return Err(Error::GenericError("No spendable funds".to_string()));
		}
	}
	if args.estimate_selection_strategies {
		let strategies = estimate_strategies(args.use_max_amount)
			.iter()
			.copied()
			.map(|strategy| {
				let mut init_args = InitTxArgs {
					src_acct_name: None,
					amount,
					amount_includes_fee: Some(args.amount_includes_fee),
					minimum_confirmations: args.minimum_confirmations,
					max_outputs: args.max_outputs as u32,
					num_change_outputs: args.change_outputs as u32,
					selection_strategy_is_use_all: strategy == "all",
					refresh_outputs_from_node: !info_updated,
					estimate_only: Some(true),
					address_index: args.address_index,
					..Default::default()
				};
				let result = transfer(init_args.clone());
				let slate = match result {
					Ok(s) => s,
					Err(e) => match e {
						libwallet::Error::BigAmountError(a, _fee, max_inputs) => {
							debug!("{}", e);
							if args.use_max_amount {
								amount = a;
								init_args = max_retry_args(init_args, amount, max_inputs);
								transfer(init_args)?
							} else {
								return Err(e);
							}
						}
						_ => {
							return Err(e);
						}
					},
				};
				Ok((strategy, slate.amount, slate.fee_fields))
			})
			.collect::<Result<Vec<_>, grin_wallet_libwallet::Error>>()?;
		display::estimate(amount, strategies, dark_scheme);
	} else {
		let payment_proof_recipient_address = args
			.payment_proof_address
			.as_deref()
			.map(SlatepackAddress::try_from)
			.transpose()?;
		let mut init_args = InitTxArgs {
			src_acct_name: None,
			amount,
			amount_includes_fee: Some(args.amount_includes_fee),
			minimum_confirmations: args.minimum_confirmations,
			max_outputs: args.max_outputs as u32,
			num_change_outputs: args.change_outputs as u32,
			selection_strategy_is_use_all: args.selection_strategy == "all",
			refresh_outputs_from_node: !info_updated,
			target_slate_version: args.target_slate_version,
			payment_proof_recipient_address,
			ttl_blocks: args.ttl_blocks,
			late_lock: Some(args.late_lock),
			address_index: args.address_index,
			..Default::default()
		};
		let send = |init_args: InitTxArgs| -> Result<Slate, libwallet::Error> {
			let amount = init_args.amount;
			let slate = transfer(init_args)?;
			info!(
				"Tx created: {} grin to {} (strategy '{}')",
				core::amount_to_hr_string(amount, false),
				account
					.map(|(name, _)| name.to_owned())
					.or_else(|| dest.as_ref().map(ToString::to_string))
					.unwrap_or_else(|| "no destination".to_string()),
				args.selection_strategy,
			);
			Ok(slate)
		};
		slate = match send(init_args.clone()) {
			Ok(s) => s,
			Err(e) => match e {
				libwallet::Error::BigAmountError(a, _fee, max_inputs) => {
					debug!("{}", e);
					if args.use_max_amount {
						amount = a;
						init_args = max_retry_args(init_args, amount, max_inputs);
						send(init_args).map_err(|e| {
							info!("Tx not created: {}", e);
							Error::from(e)
						})?
					} else {
						info!("Tx not created: {}", e);
						return Err(Error::from(e));
					}
				}
				_ => {
					info!("Tx not created: {}", e);
					return Err(Error::from(e));
				}
			},
		};
	}

	if args.estimate_selection_strategies {
		return Ok(());
	}

	if let Some((account, _)) = account {
		if let Err(e) = owner_api.post_tx(keychain_mask, &slate, args.fluff) {
			error!(
				"Tx {} is finalized and stored, but posting failed: {}. Check its status before using repost or cancel",
				slate.id, e
			);
			return Err(e.into());
		}
		println!("Tx sent to account {}", account);
		return Ok(());
	}

	if let Some(b) = args.bridge.clone() {
		tor_config.set_bridge(b);
	}

	let output_sp = |owner_api: &mut Owner<L, C, K>, lock_outputs: bool| -> Result<(), Error> {
		let sender_index = {
			wallet_lock!(owner_api.wallet_inst, w);
			let context = w.get_private_context(keychain_mask, slate.id.as_bytes())?;
			context.payment_proof_derivation_index
		};
		Ok(output_slatepack(
			owner_api,
			keychain_mask,
			&slate,
			dest.clone(),
			args.outfile,
			lock_outputs,
			false,
			args.slatepack_qr,
			sender_index,
		)?)
	};

	let can_send = tor_config.send_tor(args.skip_tor);
	if test_mode || !can_send || dest.is_none() {
		return output_sp(owner_api, !args.late_lock);
	}

	if !args.late_lock {
		owner_api.tx_lock_outputs(keychain_mask, &slate)?;
	}

	let dest = dest.as_ref().unwrap();
	let res = try_slatepack_sync_workflow(&slate, dest, &tor_config, false);

	match res {
		Ok(s) => {
			let ret_slate = owner_api.finalize_tx(keychain_mask, &s)?;
			let result = owner_api.post_tx(keychain_mask, &ret_slate, args.fluff);
			match result {
				Ok(_) => {
					println!("Tx sent successfully",);
				}
				Err(e) => {
					error!("Tx sent fail: {}", e);
					return Err(e.into());
				}
			}
		}
		Err(e) => {
			error!("Error sending slate sync: {}", e);
			if should_cancel_failed_send(&e, args.cancel_on_failure, args.late_lock) {
				owner::cancel_failed_send(owner_api.wallet_inst.clone(), keychain_mask, slate.id)
					.map_err(|e| libwallet::Error::AutoCancelFailed(slate.id, e.to_string()))?;
				println!("Tx {} cancelled, outputs unlocked.", slate.id);
				return Err(Error::GenericError(format!(
					"Sending over Tor failed: {}",
					e
				)));
			}
			output_sp(owner_api, false)?;
			if !args.late_lock {
				println!(
					"Outputs are locked. To unlock them, cancel with `cancel -t {}`.",
					slate.id
				);
			}
		}
	}
	Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn output_slatepack<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	slate: &Slate,
	dest: Option<SlatepackAddress>,
	out_file_override: Option<String>,
	lock: bool,
	finalizing: bool,
	show_qr: bool,
	sender_index: Option<SlatepackAddressIndex>,
) -> Result<(), libwallet::Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	// Output the slatepack file to stdout and to a file
	// encrypt for recipient by default
	let recipients = match dest.clone() {
		Some(a) => vec![a],
		None => vec![],
	};
	let message =
		owner_api.create_slatepack_message(keychain_mask, slate, sender_index, recipients)?;
	let tld = owner_api.get_top_level_directory()?;

	// create a directory to which files will be output
	let slate_dir = format!("{}/{}", tld, "slatepack");
	let _ = std::fs::create_dir_all(slate_dir.clone());
	let out_file_name = match out_file_override {
		None => format!("{}/{}.{}.slatepack", slate_dir, slate.id, slate.state),
		Some(f) => f,
	};

	if lock {
		owner_api.tx_lock_outputs(keychain_mask, slate)?;
	}

	println!("{}", out_file_name);
	let mut output = File::create(out_file_name.clone())?;
	output.write_all(message.as_bytes())?;
	output.sync_all()?;

	println!();
	if !finalizing {
		let cancel_hint = if lock {
			format!(
				" or cancel it manually with `cancel -t {}` command",
				slate.id
			)
		} else {
			"".to_string()
		};
		println!(
			"Slatepack data follows. Please provide this output to the other party{}.",
			cancel_hint
		);
	} else {
		println!("Slatepack data follows.");
	}
	println!();
	println!("--- CUT BELOW THIS LINE ---");
	println!();
	println!("{}", message);
	println!("--- CUT ABOVE THIS LINE ---");
	println!();
	println!("Slatepack data was also output to");
	println!();
	println!("{}", out_file_name);
	println!();
	if show_qr {
		if let Ok(qr_string) = QrCode::new(message) {
			println!("{}", qr_string.to_string(false, 3));
			println!();
		}
	}
	if dest.is_some() {
		println!("The slatepack data is encrypted for the recipient only");
	} else {
		println!("The slatepack data is NOT encrypted");
	}
	println!();
	Ok(())
}

// Parse a slate and slatepack from a message
pub fn parse_slatepack<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	filename: Option<String>,
	message: Option<String>,
) -> Result<(Slate, Option<SlatepackAddress>), Error>
where
	L: WalletLCProvider<'static, C, K>,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let (slate, sender_address) = match filename {
		Some(f) => {
			// otherwise, get slate from slatepack
			let data = get_slatepack_file_contents(&f.into())?;
			let sp = deserialize_slatepack(
				&data,
				owner_api.wallet_inst.clone(),
				keychain_mask,
				vec![SlatepackAddressIndex(0)],
			)?;
			let sl = sp.get_slate()?;
			(sl, sp.sender)
		}
		None => {
			// try and parse directly from input_slatepack_message
			match message {
				Some(message) => {
					let sp = owner_api.decode_slatepack_message(
						keychain_mask,
						message.clone(),
						vec![SlatepackAddressIndex(0)],
					)?;
					let sl = sp.get_slate()?;
					(sl, sp.sender)
				}
				None => {
					let msg = "No slate provided via file or direct input";
					return Err(Error::GenericError(msg.into()));
				}
			}
		}
	};
	Ok((slate, sender_address))
}

/// Receive command argument
#[derive(Clone)]
pub struct ReceiveArgs {
	pub input_file: Option<String>,
	pub input_slatepack_message: Option<String>,
	pub skip_tor: Option<bool>,
	pub outfile: Option<String>,
	pub bridge: Option<String>,
	pub slatepack_qr: bool,
}

pub fn receive<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: ReceiveArgs,
	mut tor_config: TorWalletConfig,
	test_mode: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K>,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let (mut slate, ret_address) = parse_slatepack(
		owner_api,
		keychain_mask,
		args.input_file,
		args.input_slatepack_message,
	)?;
	match slate.state {
		SlateState::Invoice1 => {
			return Err(Error::GenericError(
				"Use the 'pay' command to process this invoice transaction".to_string(),
			))
		}
		SlateState::Standard2 | SlateState::Invoice2 => {
			return Err(Error::GenericError(
				"Use the 'finalize' command to complete this transaction".to_string(),
			))
		}
		SlateState::Standard3 | SlateState::Invoice3 => {
			return Err(Error::GenericError(
				"Use the 'post' command to post this finalized transaction to the chain"
					.to_string(),
			))
		}
		_ => {}
	}

	let km = keychain_mask.as_ref().map(|&m| m.to_owned());

	if let Some(b) = args.bridge {
		tor_config.set_bridge(b);
	}

	controller::foreign_single_use(
		owner_api.wallet_inst.clone(),
		owner_api.config_path(),
		km,
		|api| {
			slate = api.receive_tx(&slate, None, None)?;
			Ok(())
		},
	)?;

	let output_sp = || -> Result<(), Error> {
		Ok(output_slatepack(
			owner_api,
			keychain_mask,
			&slate,
			ret_address.clone(),
			args.outfile,
			false,
			false,
			args.slatepack_qr,
			None,
		)?)
	};

	let can_send = tor_config.send_tor(args.skip_tor);
	if test_mode || !can_send || ret_address.is_none() {
		return output_sp();
	}

	let dest = ret_address.as_ref().unwrap();
	let res = try_slatepack_sync_workflow(&slate, dest, &tor_config, true);

	match res {
		Ok(s) => {
			// Update slate state.
			{
				wallet_lock!(owner_api.wallet_inst, w);
				let parent_key_id = w.parent_key_id();
				match update_tx_slate_state(w, keychain_mask, &parent_key_id, &s) {
					Ok(_) => {}
					Err(e) => error!("Error on updating slate state: {}", e),
				}
			}
			println!();
			println!(
				"Transaction received and sent back to sender at {} for finalization.",
				dest
			);
			println!();
		}
		Err(e) => {
			error!("Error sending slate sync: {}", e);
			output_sp()?;
		}
	}
	Ok(())
}

pub fn read_slatepack(args: ReceiveArgs) -> Result<Slatepack, Error> {
	let data = match args.input_file {
		Some(f) => get_slatepack_file_contents(&f.into())?,
		None => match args.input_slatepack_message {
			Some(message) => message.into_bytes(),
			None => return Err(Error::ArgumentError("Invalid Slatepack Input".into())),
		},
	};
	Ok(owner::parse_slatepack(&data)?)
}

pub fn unpack<L, C, K>(
	wallet_inst: WalletHandle<'static, L, C, K>,
	keychain_mask: Option<&SecretKey>,
	mut slatepack: Slatepack,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	println!();
	println!("SLATEPACK CONTENTS");
	println!("------------------");
	println!("{}", slatepack);
	println!("------------------");

	if slatepack.mode == 1 {
		match decrypt_slatepack(
			&mut slatepack,
			wallet_inst,
			keychain_mask,
			vec![SlatepackAddressIndex(0)],
		)
		.and_then(|_| slatepack.get_slate())
		{
			Ok(s) => {
				println!("Slatepack is encrypted for this wallet");
				println!();
				println!("DECRYPTED SLATEPACK");
				println!("-------------------");
				println!("{}", slatepack);
				println!();
				println!("DECRYPTED SLATE");
				println!("---------------");
				println!("{}", s);
			}
			Err(_) => {
				println!("Slatepack payload cannot be decrypted by this wallet");
			}
		}
	} else {
		let slate = slatepack.get_slate()?;
		println!("Slatepack is not encrypted");
		println!();
		println!("SLATE");
		println!("-----");
		println!("{}", slate);
	}
	Ok(())
}

/// Finalize command args
#[derive(Clone)]
pub struct FinalizeArgs {
	pub input_file: Option<String>,
	pub input_slatepack_message: Option<String>,
	pub fluff: bool,
	pub nopost: bool,
	pub outfile: Option<String>,
	pub slatepack_qr: bool,
}

pub fn finalize<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: FinalizeArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let (mut slate, _) = parse_slatepack(
		owner_api,
		keychain_mask,
		args.input_file.clone(),
		args.input_slatepack_message.clone(),
	)?;
	match slate.state {
		SlateState::Standard1 => {
			return Err(Error::GenericError(
				"Use the 'receive' command on the recipient's wallet first".to_string(),
			))
		}
		SlateState::Invoice1 => {
			return Err(Error::GenericError(
				"Use the 'pay' command on the payer's wallet first".to_string(),
			))
		}
		SlateState::Standard3 | SlateState::Invoice3 => {
			return Err(Error::GenericError(
				"Use the 'post' command to post this finalized transaction to the chain"
					.to_string(),
			))
		}
		_ => {}
	}

	// Rather than duplicating the entire command, we'll just
	// try to determine what kind of finalization this is
	// based on the slate state
	let is_invoice = slate.state == SlateState::Invoice2;

	if is_invoice {
		let km = keychain_mask.as_ref().map(|&m| m.to_owned());
		controller::foreign_single_use(
			owner_api.wallet_inst.clone(),
			owner_api.config_path(),
			km,
			|api| {
				slate = api.finalize_tx(&slate, false)?;
				Ok(())
			},
		)?;
	} else {
		slate = owner_api.finalize_tx(keychain_mask, &slate)?
	}

	if !&args.nopost {
		let result = owner_api.post_tx(keychain_mask, &slate, args.fluff);
		match result {
			Ok(_) => {
				info!("Transaction sent successfully, check the wallet again for confirmation.");
				println!("Transaction posted");
			}
			Err(e) => {
				error!("Tx not sent: {}", e);
				return Err(Error::from(e));
			}
		}
	}

	println!("Transaction finalized successfully");

	output_slatepack(
		owner_api,
		keychain_mask,
		&slate,
		None,
		args.outfile,
		false,
		true,
		args.slatepack_qr,
		None,
	)?;

	Ok(())
}

/// Issue Invoice Args
pub struct IssueInvoiceArgs {
	/// Slatepack address
	pub dest: Option<String>,
	/// Issue invoice tx args
	pub issue_args: IssueInvoiceTxArgs,
	/// Output file override
	pub outfile: Option<String>,
	/// Show slatepack as QR code
	pub slatepack_qr: bool,
}

pub fn issue_invoice_tx<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: IssueInvoiceArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let dest = args
		.dest
		.as_deref()
		.map(SlatepackAddress::try_from)
		.transpose()?;
	let issue_args = args.issue_args.clone();

	let slate = owner_api.issue_invoice_tx(keychain_mask, issue_args.clone())?;

	let sender_index = {
		wallet_lock!(owner_api.wallet_inst, w);
		let context = w.get_private_context(keychain_mask, slate.id.as_bytes())?;
		context.payment_proof_derivation_index
	};
	output_slatepack(
		owner_api,
		keychain_mask,
		&slate,
		dest,
		args.outfile,
		false,
		false,
		args.slatepack_qr,
		sender_index,
	)?;
	Ok(())
}

/// Arguments for the process_invoice command
pub struct ProcessInvoiceArgs {
	pub minimum_confirmations: u64,
	pub selection_strategy: String,
	pub ret_address: Option<String>,
	pub max_outputs: usize,
	pub slate: Slate,
	pub estimate_selection_strategies: bool,
	pub ttl_blocks: Option<u64>,
	pub skip_tor: Option<bool>,
	pub outfile: Option<String>,
	pub bridge: Option<String>,
	pub slatepack_qr: bool,
}

/// Process invoice
pub fn process_invoice<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	mut tor_config: TorWalletConfig,
	args: ProcessInvoiceArgs,
	dark_scheme: bool,
	test_mode: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let ret_address = args
		.ret_address
		.as_deref()
		.map(SlatepackAddress::try_from)
		.transpose()?;
	let mut slate = args.slate.clone();

	// Refresh wallet state from node.
	let (info_updated, update_skipped, _) = owner_api.retrieve_summary_info_with_refresh_status(
		keychain_mask,
		true,
		args.minimum_confirmations,
	)?;
	if !info_updated && !update_skipped {
		warn!("Wallet info update failed: node connection error");
	}

	if args.estimate_selection_strategies {
		let strategies = vec!["smallest", "all"]
			.into_iter()
			.map(|strategy| {
				let init_args = InitTxArgs {
					src_acct_name: None,
					amount: slate.amount,
					minimum_confirmations: args.minimum_confirmations,
					max_outputs: args.max_outputs as u32,
					num_change_outputs: 1u32,
					selection_strategy_is_use_all: strategy == "all",
					refresh_outputs_from_node: !info_updated,
					estimate_only: Some(true),
					..Default::default()
				};
				let slate = owner_api.init_send_tx(keychain_mask, init_args)?;
				Ok((strategy, slate.amount, slate.fee_fields))
			})
			.collect::<Result<Vec<_>, libwallet::Error>>()?;
		display::estimate(slate.amount, strategies, dark_scheme);
		return Ok(());
	} else {
		let init_args = InitTxArgs {
			src_acct_name: None,
			amount: 0,
			minimum_confirmations: args.minimum_confirmations,
			max_outputs: args.max_outputs as u32,
			num_change_outputs: 1u32,
			selection_strategy_is_use_all: args.selection_strategy == "all",
			refresh_outputs_from_node: !info_updated,
			ttl_blocks: args.ttl_blocks,
			..Default::default()
		};
		let result = owner_api.process_invoice_tx(keychain_mask, &slate, init_args);
		slate = match result {
			Ok(s) => {
				info!(
					"Invoice processed: {} grin (strategy '{}')",
					core::amount_to_hr_string(slate.amount, false),
					args.selection_strategy,
				);
				s
			}
			Err(e) => {
				info!("Tx not created: {}", e);
				return Err(Error::from(e));
			}
		};
	}

	if let Some(b) = args.bridge {
		tor_config.set_bridge(b);
	}

	let output_sp = |owner_api: &mut Owner<L, C, K>, lock_outputs: bool| -> Result<(), Error> {
		Ok(output_slatepack(
			owner_api,
			keychain_mask,
			&slate,
			ret_address.clone(),
			args.outfile,
			lock_outputs,
			false,
			args.slatepack_qr,
			None,
		)?)
	};

	let can_send = tor_config.send_tor(args.skip_tor);
	if test_mode || !can_send || ret_address.is_none() {
		return output_sp(owner_api, true);
	}

	owner_api.tx_lock_outputs(keychain_mask, &slate)?;
	let dest = ret_address.as_ref().unwrap();
	let res = try_slatepack_sync_workflow(&slate, dest, &tor_config, true);

	match res {
		Ok(s) => {
			// Update slate state.
			{
				let mut w_lock = owner_api.wallet_inst.lock();
				let w = w_lock.lc_provider()?.wallet_inst()?;
				let parent_key_id = w.parent_key_id();
				match update_tx_slate_state(w, keychain_mask, &parent_key_id, &s) {
					Ok(_) => {}
					Err(e) => error!("Error on updating slate state: {}", e),
				}
			}
			println!();
			println!(
				"Transaction paid and sent back to initiator at {} for finalization.",
				dest
			);
			println!();
		}
		Err(e) => {
			error!("Error sending slate sync: {}", e);
			println!(
				"Outputs are locked. Check payment status before using `cancel -t {}`",
				slate.id
			);
			output_sp(owner_api, false)?;
		}
	}
	Ok(())
}

/// Info command args
pub struct InfoArgs {
	pub minimum_confirmations: u64,
}

pub fn info<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: InfoArgs,
	dark_scheme: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let updater_running = owner_api.updater_running.load(Ordering::Relaxed);
	let (validated, wallet_info) =
		owner_api.retrieve_summary_info(keychain_mask, true, args.minimum_confirmations)?;
	let account = account_label(owner_api)?;
	display::info(
		&account,
		&wallet_info,
		validated || updater_running,
		dark_scheme,
	);
	Ok(())
}

pub fn outputs<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	g_args: &GlobalArgs,
	dark_scheme: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let updater_running = owner_api.updater_running.load(Ordering::Relaxed);
	let res = owner_api.node_height(keychain_mask)?;
	let (validated, outputs) =
		owner_api.retrieve_outputs(keychain_mask, g_args.show_spent, true, None)?;
	let account = account_label(owner_api)?;
	display::outputs(
		&account,
		res.height,
		validated || updater_running,
		outputs,
		dark_scheme,
	)?;
	Ok(())
}

/// Txs command args
pub struct TxsArgs {
	pub id: Option<u32>,
	pub tx_slate_id: Option<Uuid>,
	pub count: Option<u32>,
}

pub fn txs<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: TxsArgs,
	dark_scheme: bool,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let updater_running = owner_api.updater_running.load(Ordering::Relaxed);
	let res = owner_api.node_height(keychain_mask)?;
	// Note advanced query args not currently supported by command line client
	let (validated, txs) =
		owner_api.retrieve_txs(keychain_mask, true, args.id, args.tx_slate_id, None)?;
	let include_status = args.id.is_none() && args.tx_slate_id.is_none();
	// If view count is specified, restrict the TX list to `txs.len() - count`
	let first_tx = args
		.count
		.map_or(0, |c| txs.len().saturating_sub(c as usize));
	let account = account_label(owner_api)?;
	display::txs(
		&account,
		res.height,
		validated || updater_running,
		&txs[first_tx..],
		include_status,
		dark_scheme,
	)?;

	// if given a particular transaction id or uuid, also get and display associated
	// inputs/outputs and messages
	let id = if args.id.is_some() {
		args.id
	} else if args.tx_slate_id.is_some() {
		if let Some(tx) = txs.iter().find(|t| t.tx_slate_id == args.tx_slate_id) {
			Some(tx.id)
		} else {
			println!("Could not find a transaction matching given txid.\n");
			None
		}
	} else {
		None
	};

	if id.is_some() {
		let (_, outputs) = owner_api.retrieve_outputs(keychain_mask, true, false, id)?;
		display::outputs(
			&account,
			res.height,
			validated || updater_running,
			outputs,
			dark_scheme,
		)?;
		// should only be one here, but just in case
		for tx in txs {
			display::payment_proof(&tx)?;
		}
	}
	Ok(())
}

/// Post
#[derive(Clone)]
pub struct PostArgs {
	pub input_file: Option<String>,
	pub input_slatepack_message: Option<String>,
	pub fluff: bool,
}

pub fn post<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: PostArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let (slate, _) = parse_slatepack(
		owner_api,
		keychain_mask,
		args.input_file,
		args.input_slatepack_message,
	)?;

	let fluff = args.fluff;
	owner_api.post_tx(keychain_mask, &slate, fluff)?;
	info!("Posted transaction");
	Ok(())
}

/// Repost
pub struct RepostArgs {
	pub id: u32,
	pub dump_file: Option<String>,
	pub fluff: bool,
}

fn matches_kernel(entry: &TxLogEntry, tx: &core::Transaction) -> bool {
	entry
		.kernel_excess
		.is_some_and(|excess| tx.kernels().iter().any(|k| k.excess == excess))
}

fn check_repost<L, C, K>(
	owner_api: &Owner<L, C, K>,
	tx: &core::Transaction,
	selected: &TxLogEntry,
	entries: &[TxLogEntry],
) -> Result<(), libwallet::Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let id = selected.id;
	let reverted = selected.tx_type == TxLogEntryType::TxReverted;
	let mut cutoff = None;
	for entry in entries {
		// The slate ID alone does not identify the other side of a self-send
		let is_selected = entry.id == id && entry.parent_key_id == selected.parent_key_id;
		if !is_selected && !matches_kernel(entry, tx) {
			continue;
		}
		if matches!(
			entry.tx_type,
			TxLogEntryType::TxReceivedCancelled | TxLogEntryType::TxSentCancelled
		) {
			return Err(libwallet::Error::TransactionWasCancelled(id.to_string()));
		}
		// The sender's confirmation can be stale after a reorg
		let confirmed = match entry.kernel_excess {
			Some(excess) if reverted && !is_selected && entry.confirmed => {
				let mut client = {
					wallet_lock!(owner_api.wallet_inst, w);
					w.w2n_client().clone()
				};
				client.get_kernel(&excess, None, None)?.is_some()
			}
			_ => entry.confirmed,
		};
		if confirmed {
			return Err(libwallet::Error::TransactionAlreadyConfirmed);
		}
		cutoff = cutoff
			.into_iter()
			.chain(entry.ttl_cutoff_height.filter(|h| *h != 0))
			.min();
	}

	if let Some(height) = cutoff {
		let (local, client) = {
			wallet_lock!(owner_api.wallet_inst, w);
			(w.last_confirmed_height()?, w.w2n_client().clone())
		};
		if local >= height || client.get_chain_tip()?.0 >= height {
			return Err(libwallet::Error::TransactionExpired);
		}
	}
	Ok(())
}

pub fn repost<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: RepostArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let id = args.id;
	let slate = owner_api
		.get_stored_tx(keychain_mask, Some(id), None)?
		.ok_or(libwallet::Error::TransactionBuildingNotCompleted(id))?;
	let tx = slate.tx_or_err()?;

	owner_api.refresh_from_node(keychain_mask)?;
	let (parent, entries) = {
		wallet_lock!(owner_api.wallet_inst, w);
		(
			w.parent_key_id(),
			libwallet::retrieve_txs(w, None, Some(slate.id), None, None, false)?,
		)
	};
	let log = entries
		.iter()
		.find(|t| t.parent_key_id == parent && t.id == id)
		.ok_or_else(|| libwallet::Error::TransactionDoesntExist(id.to_string()))?;
	let finalized = tx
		.kernels()
		.first()
		.is_some_and(|k| !libwallet::sig_is_blank(&k.excess_sig));
	// An unfinished single-kernel transaction can still be exported
	let partial = !finalized && tx.kernels().len() == 1;
	if !partial && log.kernel_excess.is_some() && !matches_kernel(log, tx) {
		return Err(libwallet::Error::StoredTx(format!(
			"Stored transaction does not match log entry {id}"
		))
		.into());
	}

	if let Some(path) = args.dump_file {
		let mut file = File::create(&path).map_err(|e| Error::GenericError(e.to_string()))?;
		json::to_writer(&mut file, tx).map_err(|e| Error::GenericError(e.to_string()))?;
		file.sync_all()
			.map_err(|e| Error::GenericError(e.to_string()))?;
		info!("Dumped transaction data for tx {id} to {path}");
		return Ok(());
	}

	if !finalized {
		return Err(libwallet::Error::TransactionBuildingNotCompleted(id).into());
	}
	check_repost(owner_api, tx, log, &entries)?;
	owner_api.post_tx(keychain_mask, &slate, args.fluff)?;
	info!("Reposted transaction with id {id}");
	Ok(())
}

/// Cancel
pub struct CancelArgs {
	pub tx_id: Option<u32>,
	pub tx_slate_id: Option<Uuid>,
	pub tx_id_string: String,
}

pub fn cancel<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: CancelArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let result = owner_api.cancel_tx(keychain_mask, args.tx_id, args.tx_slate_id);
	match result {
		Ok(_) => {
			info!("Transaction {} Cancelled", args.tx_id_string);
			Ok(())
		}
		Err(e) => {
			error!("TX Cancellation failed: {}", e);
			Err(Error::from(e))
		}
	}
}

/// wallet check
pub struct CheckArgs {
	pub delete_unconfirmed: bool,
	pub start_height: Option<u64>,
	pub backwards_from_tip: Option<u64>,
}

pub fn scan<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: CheckArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let tip_height = owner_api.node_height(keychain_mask)?.height;
	let start_height = match args.backwards_from_tip {
		Some(b) => tip_height.saturating_sub(b),
		None => args.start_height.unwrap_or(1),
	};
	warn!("Starting output scan from height {} ...", start_height);
	let result = owner_api.scan(keychain_mask, Some(start_height), args.delete_unconfirmed);
	match result {
		Ok(_) => {
			warn!("Wallet check complete",);
			Ok(())
		}
		Err(e) => {
			error!("Wallet check failed: {}", e);
			Err(Error::from(e))
		}
	}
}

/// Show wallet's slatepack address.
pub fn address<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	// Just address at derivation index 0 for now,
	// cause sender encrypts message for address,
	// and we don't know its derivation path index.
	let address = owner_api.get_slatepack_address(keychain_mask, SlatepackAddressIndex(0))?;
	let account = account_label(owner_api)?;
	println!();
	println!("Address for account - {}", account);
	println!("-------------------------------------");
	println!("{}", address);
	println!();
	Ok(())
}

/// Get current account label.
fn account_label<L, C, K>(owner_api: &mut Owner<L, C, K>) -> Result<String, Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	wallet_lock!(owner_api.wallet_inst, w);
	Ok(w.active_account().label)
}

/// Proof Export Args
pub struct ProofExportArgs {
	pub output_file: String,
	pub id: Option<u32>,
	pub tx_slate_id: Option<Uuid>,
}

pub fn proof_export<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: ProofExportArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let result = owner_api.retrieve_payment_proof(keychain_mask, true, args.id, args.tx_slate_id);
	match result {
		Ok(p) => {
			// actually export proof
			let mut proof_file = File::create(args.output_file.clone())
				.map_err(|e| Error::GenericError(format!("{}", e)))?;
			proof_file
				.write_all(json::to_string_pretty(&p).unwrap().as_bytes())
				.map_err(|e| Error::GenericError(format!("{}", e)))?;
			proof_file
				.sync_all()
				.map_err(|e| Error::GenericError(format!("{}", e)))?;
			warn!("Payment proof exported to {}", args.output_file);
			Ok(())
		}
		Err(e) => {
			error!("Proof export failed: {}", e);
			Err(Error::from(e))
		}
	}
}

/// Proof Verify Args
pub struct ProofVerifyArgs {
	pub input_file: String,
}

pub fn proof_verify<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: ProofVerifyArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let mut proof_f = match File::open(&args.input_file) {
		Ok(p) => p,
		Err(e) => {
			let msg = format!("{}", e);
			error!(
				"Unable to open payment proof file at {}: {}",
				args.input_file, e
			);
			return Err(Error::from(libwallet::Error::PaymentProofParsing(msg)));
		}
	};
	let mut proof = String::new();
	proof_f
		.read_to_string(&mut proof)
		.map_err(|e| Error::GenericError(format!("{}", e)))?;
	// read
	let proof: PaymentProof = match json::from_str(&proof) {
		Ok(p) => p,
		Err(e) => {
			let msg = format!("{}", e);
			error!("Unable to parse payment proof file: {}", e);
			return Err(Error::from(libwallet::Error::PaymentProofParsing(msg)));
		}
	};
	let result = owner_api.verify_payment_proof(keychain_mask, &proof);
	match result {
		Ok((iam_sender, iam_recipient)) => {
			println!("Payment proof's signatures are valid.");
			if iam_sender {
				println!("The proof's sender address belongs to this wallet.");
			}
			if iam_recipient {
				println!("The proof's recipient address belongs to this wallet.");
			}
			if !iam_recipient && !iam_sender {
				println!(
					"Neither the proof's sender nor recipient address belongs to this wallet."
				);
			}
			Ok(())
		}
		Err(e) => {
			error!("Proof not valid: {}", e);
			Err(Error::from(e))
		}
	}
}

pub struct MwixnetArgs {
	pub server: OnionV3Address,
	pub output: MwixnetOutput,
	pub minimum_confirmations: u64,
	pub params: MixnetReqCreationParams,
}

pub enum MwixnetOutput {
	Commitment(Commitment),
	MinimumAmount(u64),
	Max,
}

fn confirm_mwixnet_response(
	response: Result<Option<String>, libwallet::Error>,
	tx_id: u32,
) -> Result<(), Error> {
	let message = match response {
		Ok(None) => {
			println!("MWixnet request accepted (transaction {})", tx_id);
			return Ok(());
		}
		Ok(Some(message)) => format!("MWixnet rejected the request: {}", message),
		Err(error) => error.to_string(),
	};
	// The server may already have accepted the request
	Err(Error::GenericError(format!(
		"{}. Output remains locked as transaction {}. The server may already have accepted \
         the request. To cancel manually, use `cancel -i {}`.",
		message, tx_id, tx_id
	)))
}

pub fn mwixnet<L, C, K>(
	owner_api: &mut Owner<L, C, K>,
	keychain_mask: Option<&SecretKey>,
	args: MwixnetArgs,
) -> Result<(), Error>
where
	L: WalletLCProvider<'static, C, K> + 'static,
	C: NodeClient + 'static,
	K: keychain::Keychain + 'static,
{
	let height = owner_api.node_height(keychain_mask)?.height;
	let (refreshed, outputs) = owner_api.retrieve_outputs(keychain_mask, false, true, None)?;
	if !refreshed {
		return Err(Error::GenericError(
			"Could not refresh wallet outputs. MWixnet request was not created".to_string(),
		));
	}
	let eligible = |output: &&OutputCommitMapping| {
		output
			.output
			.eligible_to_spend(height, args.minimum_confirmations.max(1))
	};
	let output = match &args.output {
		MwixnetOutput::Commitment(commitment) => outputs
			.iter()
			.find(|output| output.commit == *commitment && eligible(output)),
		MwixnetOutput::MinimumAmount(amount) => outputs
			.iter()
			.filter(eligible)
			.filter(|output| output.output.value >= *amount)
			.min_by_key(|output| output.output.value),
		MwixnetOutput::Max => outputs
			.iter()
			.filter(eligible)
			.max_by_key(|output| output.output.value),
	}
	.ok_or_else(|| Error::GenericError("No eligible MWixnet output was found".to_string()))?;
	let commitment = output.commit;
	println!(
		"Selected MWixnet output {} with value {}",
		commitment.to_hex(),
		core::amount_to_hr_string(output.output.value, false)
	);

	let creation = owner_api.create_mwixnet_req(keychain_mask, &args.params, &commitment, true)?;
	match creation.tx_id {
		None => Err(Error::GenericError(
			"MWixnet request was created without locking its output".to_string(),
		)),
		Some(tx_id) => {
			let res = owner_api.send_mwixnet_req(&creation.request, args.server);
			confirm_mwixnet_response(res, tx_id)
		}
	}
}

#[cfg(test)]
mod tests {
	use super::confirm_mwixnet_response;

	#[test]
	fn listener_drop() {
		let (stop, mut rx) = tokio::sync::watch::channel(false);
		let (done_tx, done_rx) = std::sync::mpsc::channel();
		let thread = std::thread::spawn(move || {
			let runtime = tokio::runtime::Builder::new_current_thread()
				.build()
				.unwrap();
			runtime.block_on(rx.wait_for(|stop| *stop)).unwrap();
			done_tx.send(()).unwrap();
			Ok(())
		});
		drop(super::Listener {
			stop,
			thread: Some(thread),
		});
		assert_eq!(done_rx.try_recv(), Ok(()));
	}

	#[test]
	fn mwixnet_response_reports_uncertain_transactions_as_locked() {
		assert!(confirm_mwixnet_response(Ok(None), 3).is_ok());
		let error =
			confirm_mwixnet_response(Ok(Some("invalid response".to_string())), 3).unwrap_err();
		assert!(error
			.to_string()
			.contains("remains locked as transaction 3"));
		assert!(error.to_string().contains("cancel -i 3"));
		let error = confirm_mwixnet_response(
			Err(super::libwallet::Error::GenericError(
				"transport failed".into(),
			)),
			4,
		)
		.unwrap_err()
		.to_string();
		assert!(error.contains("transport failed"));
		assert!(error.contains("remains locked as transaction 4"));
		assert!(error.contains("cancel -i 4"));
		assert!(error.contains("may already have accepted"));
	}
}

#[cfg(test)]
mod send_tests {
	use super::*;

	#[test]
	fn max_retry_updates_args() {
		let args = InitTxArgs {
			amount: 100,
			max_outputs: 500,
			selection_strategy_is_use_all: false,
			..Default::default()
		};
		let args = max_retry_args(args, 42, 7);

		assert_eq!(args.amount, 42);
		assert_eq!(args.max_outputs, 7);
		assert!(args.selection_strategy_is_use_all);
	}

	#[test]
	fn max_estimate_uses_all() {
		assert_eq!(estimate_strategies(true), &["all"]);
		assert_eq!(estimate_strategies(false), &["smallest", "all"]);
	}
}
