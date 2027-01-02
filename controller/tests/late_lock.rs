// Copyright 2021 The Grin Developers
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

//! Tests and experimentations with late locking
#[macro_use]
extern crate log;
extern crate grin_wallet_controller as wallet;
extern crate grin_wallet_impls as impls;
extern crate grin_wallet_libwallet as libwallet;

use self::libwallet::InitTxArgs;
use impls::test_framework::{self, LocalWalletClient};
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};
use libwallet::slatepack::SlatepackAddressIndex;
use libwallet::{InitTxSendArgs, SlatepackAddress};

/// self send impl
fn late_lock_test_impl(test_dir: &'static str) -> Result<(), libwallet::Error> {
	// Create a new proxy to simulate server and wallet responses
	let mut wallet_proxy = create_wallet_proxy(test_dir);
	let chain = wallet_proxy.chain.clone();
	let stopper = wallet_proxy.running.clone();

	// Create a new wallet test client, and set its queues to communicate with the
	// proxy
	create_wallet_and_add!(
		client1,
		wallet1,
		mask1_i,
		test_dir,
		"wallet1",
		None,
		&mut wallet_proxy,
		false,
		api1
	);
	let mask1 = mask1_i.as_ref();
	create_wallet_and_add!(
		client2,
		wallet2,
		mask2_i,
		test_dir,
		"wallet2",
		None,
		&mut wallet_proxy,
		false,
		api2
	);
	let mask2 = mask2_i.as_ref();

	// Set the wallet proxy listener running
	thread::spawn(move || {
		if let Err(e) = wallet_proxy.run() {
			error!("Wallet Proxy error: {}", e);
		}
	});

	// add some accounts
	api1.create_account_path(mask1, "mining")?;
	api2.create_account_path(mask2, "account1")?;

	// Get some mining done
	{
		wallet_inst!(wallet1, w);
		w.set_account_by_name("mining")?;
	}
	{
		wallet_inst!(wallet2, w);
		w.set_account_by_name("account1")?;
	}

	test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false)?;

	let amount = 100_000_000_000;

	let args = InitTxArgs {
		src_acct_name: Some("mining".to_owned()),
		amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: false,
		late_lock: Some(true),
		..Default::default()
	};
	let slate_i = api1.init_send_tx(mask1, args.clone())?;
	println!("S1 SLATE: {}", slate_i);
	let mut slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
	println!("S2 SLATE: {}", slate);

	// Retry late locking after a failed transaction write
	let dir = Path::new(test_dir).join("wallet1/wallet_data/saved_txs");
	fs::remove_dir(&dir)?;
	let result = api1.finalize_tx(mask1, &slate);
	fs::create_dir(dir)?;
	assert!(matches!(result, Err(libwallet::Error::IO(_))));

	// A failed late-lock reply must not become the expected kernel
	let mut invalid = slate.clone();
	invalid.kernel_features = 2;
	invalid
		.kernel_features_args
		.get_or_insert_default()
		.lock_height = 10_000;
	invalid.update_kernel()?;
	let error = api1.finalize_tx(mask1, &invalid).unwrap_err();
	assert!(matches!(
		error,
		libwallet::Error::LibTX(grin_core::libtx::Error::Signature(_))
	));
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(slate.id), None)?;
	assert_eq!(txs.len(), 1);
	assert!(txs[0].stored_tx.is_none());
	assert!(api1.get_stored_tx(mask1, None, Some(&slate.id))?.is_none());

	slate = api1.finalize_tx(mask1, &slate)?;
	let stored = api1.get_stored_tx(mask1, None, Some(&slate.id))?.unwrap();
	assert_eq!(stored.tx, slate.tx);
	println!("S3 SLATE: {}", slate);

	// Now post tx to our node for inclusion in the next block.
	api1.post_tx(mask1, &slate, true)?;

	test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 3, false)?;

	// update/test contents of both accounts
	let (wallet1_refreshed, wallet_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert!(wallet1_refreshed);
	// Reward from mining 11 blocks, minus the amount sent.
	// Note: We mined the block containing the tx, so fees are effectively refunded.
	assert_eq!(560_000_000_000, wallet_info.amount_currently_spendable);

	// Late lock records the local receipt before the send
	for expired in [false, true] {
		let mut send_args = args.clone();
		send_args.ttl_blocks = expired.then_some(2);
		let send = api1.init_send_tx(mask1, send_args)?;
		client1.send_tx_slate_direct("wallet1", &send)?;
		let reply = client1.send_tx_slate_direct("wallet2", &send)?;
		api1.finalize_tx(mask1, &reply)?;
		if expired {
			test_framework::award_blocks_to_wallet(&chain, wallet2.clone(), mask2, 2, false)?;
		} else {
			api1.cancel_tx(mask1, None, Some(send.id))?;
		}
		let (_, txs) = api1.retrieve_txs(mask1, expired, None, Some(send.id), None)?;
		assert_eq!(txs.len(), 2);
		assert!(txs.iter().all(|t| matches!(
			t.tx_type,
			libwallet::TxLogEntryType::TxSentCancelled
				| libwallet::TxLogEntryType::TxReceivedCancelled
		)));
		let (_, info) = api1.retrieve_summary_info(mask1, false, 1)?;
		assert_eq!(info.amount_locked, 0);
	}

	let (_, before_sync) = api1.retrieve_summary_info(mask1, false, 1)?;

	// Make sure outputs are not locked on failed send with arguments.
	// Fail sending without starting Tor
	api1.set_tor_config(Some(grin_wallet_config::TorWalletConfig {
		use_integrated: Some(false),
		socks_proxy_addr: "invalid".into(),
		..Default::default()
	}))?;
	let args = InitTxArgs {
		src_acct_name: Some("mining".to_owned()),
		amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: false,
		late_lock: Some(true),
		send_args: Some(InitTxSendArgs {
			dest: "tgrin1xtxavwfgs48ckf3gk8wwgcndmn0nt4tvkl8a7ltyejjcy2mc6nfs9gm2lp".into(),
			post_tx: false,
			fluff: false,
			skip_tor: Some(false),
			cancel_on_failure: Some(true),
		}),
		..Default::default()
	};
	let slate = api1.init_send_tx(mask1, args)?;
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(slate.id), None)?;
	assert!(txs.is_empty());
	// Make sure spendable balance not changed.
	let (wallet1_refreshed, wallet_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert!(wallet1_refreshed);
	assert_eq!(
		before_sync.amount_currently_spendable,
		wallet_info.amount_currently_spendable
	);

	let (wallet2_refreshed, wallet_info) = api2.retrieve_summary_info(mask2, true, 1)?;
	assert!(wallet2_refreshed);
	assert_eq!(amount, wallet_info.amount_currently_spendable);

	// Slate's payment proof receiver change should fail on finalize step.
	let wallet2_dest = api2.get_slatepack_address(mask2, SlatepackAddressIndex(0))?;
	let args = InitTxArgs {
		payment_proof_recipient_address: Some(wallet2_dest),
		src_acct_name: Some("mining".to_owned()),
		amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: false,
		late_lock: Some(true),
		..Default::default()
	};
	let mut slate = api1.init_send_tx(mask1, args)?;

	slate = client1.send_tx_slate_direct("wallet2", &slate)?;
	slate.payment_proof.as_mut().unwrap().receiver_address = SlatepackAddress::try_from(
		"tgrin1xtxavwfgs48ckf3gk8wwgcndmn0nt4tvkl8a7ltyejjcy2mc6nfs9gm2lp",
	)?
	.pub_key;

	let res = api1.finalize_tx(mask1, &slate);
	assert!(res.is_err());
	assert!(res
		.err()
		.unwrap()
		.to_string()
		.contains("Recipient address on slate does not match original recipient address"));
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(slate.id), None)?;
	assert!(txs.is_empty());

	slate.payment_proof = None;
	assert!(api1
		.finalize_tx(mask1, &slate)
		.unwrap_err()
		.to_string()
		.contains("Expected Payment Proof for this Transaction is not present"));
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(slate.id), None)?;
	assert!(txs.is_empty());

	// let logging finish
	stopper.store(false, Ordering::Relaxed);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

#[test]
fn late_lock() {
	let test_dir = "test_output/late_lock";
	setup(test_dir);
	if let Err(e) = late_lock_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}
