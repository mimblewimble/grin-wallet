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

//! Test a wallet repost command
#[macro_use]
extern crate log;
extern crate grin_wallet_controller as wallet;
extern crate grin_wallet_impls as impls;
extern crate grin_wallet_libwallet as libwallet;

use grin_core as core;
use std::path::PathBuf;

use self::libwallet::{InitTxArgs, IssueInvoiceTxArgs, TxLogEntryType};
use impls::test_framework::{self, LocalWalletClient};
use impls::{PathToSlate, SlateGetter as _, SlatePutter as _};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;
use wallet::command::{repost, RepostArgs};

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};

/// self send impl
fn file_repost_test_impl(test_dir: &'static str) -> Result<(), libwallet::Error> {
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

	// few values to keep things shorter
	let reward = core::consensus::REWARD;

	// add some accounts
	api1.create_account_path(mask1, "mining")?;
	let listener = api1.create_account_path(mask1, "listener")?;

	api2.create_account_path(mask2, "account1")?;
	api2.create_account_path(mask2, "account2")?;

	// Get some mining done
	{
		wallet_inst!(wallet1, w);
		w.set_account_by_name("mining")?;
	}
	let mut bh = 10u64;
	let _ =
		test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, bh as usize, false);

	let send_file = format!("{}/part_tx_1.tx", test_dir);
	let receive_file = format!("{}/part_tx_2.tx", test_dir);

	// Should have 5 in account1 (5 spendable), 5 in account (2 spendable)
	let (wallet1_refreshed, wallet1_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert!(wallet1_refreshed);
	assert_eq!(wallet1_info.last_confirmed_height, bh);
	assert_eq!(wallet1_info.total, bh * reward);
	// send to send
	let args = InitTxArgs {
		src_acct_name: Some("mining".to_owned()),
		amount: reward * 2,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: true,
		..Default::default()
	};
	let mut slate = api1.init_send_tx(mask1, args)?;
	PathToSlate((&send_file).into()).put_tx(&slate, false)?;
	api1.tx_lock_outputs(mask1, &slate)?;

	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 3, false);
	bh += 3;

	// wallet 1 receives file to different account, completes
	{
		wallet_inst!(wallet1, w);
		w.set_account_by_name("listener")?;
	}

	wallet::controller::foreign_single_use(
		wallet1.clone(),
		PathBuf::from(test_dir),
		mask1_i.clone(),
		|api| {
			slate = PathToSlate((&send_file).into()).get_tx()?.0;
			slate = api.receive_tx(&slate, None, None)?;
			PathToSlate((&receive_file).into()).put_tx(&slate, false)?;
			Ok(())
		},
	)?;

	// wallet 1 receives file to different account, completes
	{
		wallet_inst!(wallet1, w);
		w.set_account_by_name("mining")?;
	}

	// wallet 1 finalize
	slate = PathToSlate((&receive_file).into()).get_tx()?.0;
	slate = api1.finalize_tx(mask1, &slate)?;

	// Now repost from cached
	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	println!("TXS[0]: {:?}", txs[0]);
	let stored_tx = api1.get_stored_tx(mask1, None, Some(&txs[0].tx_slate_id.unwrap()))?;
	println!("Stored tx: {:?}", stored_tx);
	api1.post_tx(mask1, &slate, false)?;
	bh += 1;

	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 3, false);
	bh += 3;

	// update/test contents of both accounts
	let (wallet1_refreshed, wallet1_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert!(wallet1_refreshed);
	assert_eq!(wallet1_info.last_confirmed_height, bh);
	assert_eq!(wallet1_info.total, bh * reward - reward * 2);

	{
		wallet_inst!(wallet1, w);
		w.set_account_by_name("listener")?;
	}

	let (wallet1_refreshed, wallet1_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert!(wallet1_refreshed);
	assert_eq!(wallet1_info.last_confirmed_height, bh);
	assert_eq!(wallet1_info.total, 2 * reward);

	// as above, but synchronously
	{
		wallet_inst!(wallet1, w);
		w.set_account_by_name("mining")?;
	}
	{
		wallet_inst!(wallet2, w);
		w.set_account_by_name("account1")?;
	}

	let amount = 60_000_000_000;

	// note this will increment the block count as part of the transaction "Posting"
	let args = InitTxArgs {
		src_acct_name: None,
		amount: reward * 2,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: true,
		..Default::default()
	};
	let slate_i = api1.init_send_tx(mask1, args)?;
	slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
	api1.tx_lock_outputs(mask1, &slate)?;
	slate = api1.finalize_tx(mask1, &slate)?;

	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 3, false);
	bh += 3;

	// Now repost from cached
	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	let stored_tx_slate = api1.get_stored_tx(mask1, Some(txs[0].id), None)?.unwrap();
	let mut api1 = api1;
	let mut repost_tx = |tx: &core::core::Transaction, dump_file| {
		{
			wallet_inst!(wallet1, w);
			w.store_tx(&slate.id.to_string(), tx)?;
		}
		let args = RepostArgs {
			id: txs[0].id,
			dump_file,
			fluff: false,
		};
		repost(&mut api1, mask1, args)
	};
	assert!(matches!(
		repost_tx(&core::core::Transaction::empty(), None),
		Err(wallet::Error::LibWallet(libwallet::Error::Transaction(
			core::core::transaction::Error::InvalidFeeFields
		)))
	));
	let dump = format!("{}/dump.tx", test_dir);
	let previous = stored_tx.unwrap();
	assert!(matches!(
		repost_tx(previous.tx_or_err()?, Some(dump.clone())),
		Err(wallet::Error::LibWallet(libwallet::Error::StoredTx(_)))
	));
	assert!(!std::path::Path::new(&dump).exists());
	let tx = stored_tx_slate.tx_or_err()?;
	let mut unfinished = tx.clone();
	unfinished.body.kernels[0].excess_sig = core::core::TxKernel::empty().excess_sig;
	assert_eq!(
		repost_tx(&unfinished, None),
		Err(wallet::Error::LibWallet(
			libwallet::Error::TransactionBuildingNotCompleted(txs[0].id)
		))
	);
	repost_tx(&unfinished, Some(dump.clone())).unwrap();
	assert_eq!(
		std::fs::read(dump).unwrap(),
		serde_json::to_vec(&unfinished).unwrap()
	);
	// A confirmed receipt can share the slate ID without sharing the kernel
	{
		wallet_inst!(wallet1, w);
		let mut receipt = w.get_tx_log_entry(&previous.id, &listener)?.unwrap();
		assert!(receipt.confirmed);
		assert_ne!(receipt.kernel_excess.unwrap(), tx.kernels()[0].excess);
		receipt.tx_slate_id = Some(slate.id);
		let mut batch = w.batch(mask1)?;
		batch.save_tx_log_entry(receipt, &listener)?;
		batch.commit()?;
	}
	repost_tx(tx, None).unwrap();
	bh += 1;

	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 3, false);
	bh += 3;

	// update/test contents of both accounts
	let (wallet1_refreshed, wallet1_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert!(wallet1_refreshed);
	assert_eq!(wallet1_info.last_confirmed_height, bh);
	assert_eq!(wallet1_info.total, bh * reward - reward * 4);

	let (wallet2_refreshed, wallet2_info) = api2.retrieve_summary_info(mask2, true, 1)?;
	assert!(wallet2_refreshed);
	assert_eq!(wallet2_info.last_confirmed_height, bh);
	assert_eq!(wallet2_info.total, 2 * amount);

	// let logging finish
	stopper.store(false, Ordering::Relaxed);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

#[test]
fn wallet_file_repost() {
	let test_dir = "test_output/file_repost";
	setup(test_dir);
	if let Err(e) = file_repost_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}

type TestOwner = grin_wallet_api::Owner<
	impls::DefaultLCProvider<LocalWalletClient, grin_keychain::ExtKeychain>,
	LocalWalletClient,
	grin_keychain::ExtKeychain,
>;

fn run_repost(
	dir: &'static str,
	prepare: impl FnOnce(&TestOwner, &grin_chain::Chain) -> Result<uuid::Uuid, libwallet::Error>,
) -> Result<(), wallet::Error> {
	setup(dir);
	let mut proxy = create_wallet_proxy(dir);
	let chain = proxy.chain.clone();
	let running = proxy.running.clone();
	create_wallet_and_add!(client, wallet, mask, dir, "wallet", None, &mut proxy, false, api);
	let mut api = api;
	let result = common::with_proxy(
		move || proxy.run(),
		running,
		|| {
			test_framework::award_blocks_to_wallet(&chain, wallet, None, 10, false)?;
			let id = prepare(&api, &chain).unwrap();
			let (_, entries) = api.retrieve_txs(None, false, None, Some(id), None)?;
			assert_eq!(entries.len(), 1);
			let args = RepostArgs {
				id: entries[0].id,
				dump_file: None,
				fluff: false,
			};
			let before = chain.head().unwrap().height;
			let expected_height = if api.updater_running.load(Ordering::Relaxed) {
				let (_, info) = api.retrieve_summary_info(None, false, 1)?;
				info.last_confirmed_height
			} else {
				before
			};
			let result = repost(&mut api, None, args);
			let (_, info) = api.retrieve_summary_info(None, false, 1)?;
			assert_eq!(info.last_confirmed_height, expected_height);
			let after = chain.head().unwrap().height;
			assert_eq!(after, before + u64::from(result.is_ok()));
			result
		},
	);
	drop(api);
	drop(chain);
	clean_output_dir(dir);
	result
}

fn invoice_repost(dir: &'static str, account: &str, ttl: u64) -> Result<(), wallet::Error> {
	run_repost(dir, |api, chain| {
		api.create_account_path(None, "issuer")?;
		let args = IssueInvoiceTxArgs {
			dest_acct_name: Some("issuer".into()),
			amount: core::consensus::REWARD,
			..Default::default()
		};
		let invoice = api.issue_invoice_tx(None, args)?;
		let args = InitTxArgs {
			minimum_confirmations: 1,
			ttl_blocks: Some(ttl),
			..Default::default()
		};
		let payment = api.process_invoice_tx(None, &invoice, args)?;
		api.tx_lock_outputs(None, &payment)?;
		api.finalize_tx(None, &payment)?;
		api.set_active_account(None, account)?;
		test_framework::award_blocks_to_wallet(chain, api.wallet_inst.clone(), None, 1, false)?;
		// Leave the payer one block behind while the issuer refreshes normally
		if account == "default" {
			let (_, info) = api.retrieve_summary_info(None, false, 1)?;
			assert!(info.last_confirmed_height < payment.ttl_cutoff_height);
			api.updater_running.store(true, Ordering::Relaxed);
		}
		Ok(invoice.id)
	})
}

#[test]
fn stale_repost_height() {
	let result = invoice_repost("test_output/stale_repost", "default", 1);
	assert_eq!(result, Err(libwallet::Error::TransactionExpired.into()));
}

#[test]
fn expired_self_invoice() {
	let result = invoice_repost("test_output/expired_repost", "issuer", 1);
	assert_eq!(result, Err(libwallet::Error::TransactionExpired.into()));
}

#[test]
fn unexpired_self_invoice() {
	invoice_repost("test_output/valid_repost", "issuer", 2).unwrap();
}

fn self_send(api: &TestOwner) -> Result<uuid::Uuid, libwallet::Error> {
	api.create_account_path(None, "recipient")?;
	let args = InitTxArgs {
		amount: core::consensus::REWARD,
		minimum_confirmations: 1,
		..Default::default()
	};
	let slate = api.send_to_account(None, args, "recipient", false, false, false)?;
	Ok(slate.id)
}

#[test]
fn repost_node_error() {
	let result = run_repost("test_output/repost_node_error", |api, _| {
		let id = self_send(api)?;
		// Disconnect the node only for posting
		api.updater_running.store(true, Ordering::Relaxed);
		libwallet::wallet_lock!(api.wallet_inst, w);
		let (disconnected, receiver) = std::sync::mpsc::channel();
		drop(receiver);
		*w.w2n_client().proxy_tx.lock() = disconnected;
		Ok(id)
	});
	assert_eq!(
		result,
		Err(wallet::Error::LibWallet(libwallet::Error::ClientCallback(
			"post_tx send".into()
		)))
	);
}

#[test]
fn reverted_self_send() {
	run_repost("test_output/reverted_repost", |api, _| {
		let id = self_send(api)?;
		api.set_active_account(None, "recipient")?;
		// A partial scan can revert the receipt before the sender refreshes
		api.updater_running.store(true, Ordering::Relaxed);
		libwallet::wallet_lock!(api.wallet_inst, w);
		let sender = w.parent_key_id_for(Some("default"))?;
		let recipient = w.parent_key_id();
		let mut sent = w.get_tx_log_entry(&id, &sender)?.unwrap();
		let mut received = w.get_tx_log_entry(&id, &recipient)?.unwrap();
		sent.confirmed = true;
		received.tx_type = TxLogEntryType::TxReverted;
		let mut batch = w.batch(None)?;
		batch.save_tx_log_entry(sent, &sender)?;
		batch.save_tx_log_entry(received, &recipient)?;
		batch.commit()?;
		Ok(id)
	})
	.unwrap();
}

#[test]
fn cancelled_self_send() {
	let result = run_repost("test_output/cancelled_repost", |api, _| {
		let id = self_send(api)?;
		// Older wallets could cancel just the sending side
		{
			libwallet::wallet_lock!(api.wallet_inst, w);
			let parent = w.parent_key_id();
			let mut sent = w.get_tx_log_entry(&id, &parent)?.unwrap();
			sent.tx_type = TxLogEntryType::TxSentCancelled;
			let mut batch = w.batch(None)?;
			batch.save_tx_log_entry(sent, &parent)?;
			batch.commit()?;
		}
		api.set_active_account(None, "recipient")?;
		Ok(id)
	});
	assert!(matches!(
		result,
		Err(wallet::Error::LibWallet(
			libwallet::Error::TransactionWasCancelled(_)
		))
	));
}
