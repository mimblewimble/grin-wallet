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

//! tests ttl_cutoff blocks
#[macro_use]
extern crate log;
extern crate grin_wallet_controller as wallet;
extern crate grin_wallet_impls as impls;
extern crate grin_wallet_util;

use grin_wallet_libwallet as libwallet;
use impls::test_framework::{self, LocalWalletClient};
use libwallet::{InitTxArgs, IssueInvoiceTxArgs, TxLogEntryType};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};

/// Test cutoff block times
fn ttl_cutoff_test_impl(test_dir: &'static str) -> Result<(), libwallet::Error> {
	// Create a new proxy to simulate server and wallet responses
	let mut wallet_proxy = create_wallet_proxy(test_dir);
	let chain = wallet_proxy.chain.clone();
	let stopper = wallet_proxy.running.clone();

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

	// Do some mining
	let bh = 10u64;
	let _ =
		test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, bh as usize, false);

	let amount = 60_000_000_000;
	// note this will increment the block count as part of the transaction "Posting"
	let args = InitTxArgs {
		src_acct_name: None,
		amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: true,
		ttl_blocks: Some(2),
		..Default::default()
	};
	let slate_i = api1.init_send_tx(mask1, args)?;
	let mut invoice = api2.issue_invoice_tx(
		mask2,
		IssueInvoiceTxArgs {
			amount,
			..Default::default()
		},
	)?;
	invoice.ttl_cutoff_height = chain.head().unwrap().height + 1;
	let payment = api1.process_invoice_tx(
		mask1,
		&invoice,
		InitTxArgs {
			ttl_blocks: Some(2),
			minimum_confirmations: 2,
			..Default::default()
		},
	)?;
	assert_eq!(payment.ttl_cutoff_height, invoice.ttl_cutoff_height);

	let mut slate = client1.send_tx_slate_direct("wallet2", &slate_i)?;
	slate.ttl_cutoff_height = 0;
	api1.tx_lock_outputs(mask1, &slate)?;
	{
		wallet_inst!(wallet1, w);
		let context = w.get_private_context(mask1, slate.id.as_bytes())?;
		assert_eq!(context.ttl_cutoff_height, Some(12));
	}
	let finalized = api1.finalize_tx(mask1, &slate)?;
	assert_eq!(finalized.ttl_cutoff_height, 12);

	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	let tx = txs[0].clone();

	assert_eq!(tx.ttl_cutoff_height, Some(12));

	// Now mine past the block, and check again. Transaction should be gone.
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false);

	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	let tx = txs[0].clone();

	assert_eq!(tx.ttl_cutoff_height, Some(12));
	assert_eq!(tx.tx_type, TxLogEntryType::TxSentCancelled);
	{
		wallet_inst!(wallet1, w);
		// No tx log before locking the invoice payment
		assert!(w.get_private_context(mask1, payment.id.as_bytes()).is_ok());
	}

	// Should also be gone in wallet 2, and output gone
	let (_, txs) = api2.retrieve_txs(mask2, true, None, Some(slate.id), None)?;
	let tx = txs[0].clone();
	let outputs = api2.retrieve_outputs(mask2, false, true, Some(tx.id))?.1;
	assert_eq!(outputs.len(), 0);

	assert_eq!(tx.ttl_cutoff_height, Some(12));
	assert_eq!(tx.tx_type, TxLogEntryType::TxReceivedCancelled);
	let late = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			late_lock: Some(true),
			ttl_blocks: Some(2),
			..Default::default()
		},
	)?;
	let mut late_reply = client1.send_tx_slate_direct("wallet2", &late)?;
	late_reply.ttl_cutoff_height = 0;

	// try again, except try and send off the transaction for completion beyond the expiry
	// note this will increment the block count as part of the transaction "Posting"
	let args = InitTxArgs {
		src_acct_name: None,
		amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: true,
		ttl_blocks: Some(2),
		..Default::default()
	};
	let slate_i = api1.init_send_tx(mask1, args)?;
	api1.tx_lock_outputs(mask1, &slate_i)?;
	slate = slate_i;

	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	let tx = txs[0].clone();

	assert_eq!(tx.ttl_cutoff_height, Some(14));

	// Mine past the ttl block and try to send
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false);
	assert_eq!(
		api1.finalize_tx(mask1, &late_reply).unwrap_err(),
		libwallet::Error::TransactionExpired
	);
	let (_, late_txs) = api1.retrieve_txs(mask1, false, None, Some(late.id), None)?;
	assert!(late_txs.is_empty());
	{
		wallet_inst!(wallet1, w);
		// The log sweep leaves unlocked contexts alone
		assert!(w.get_private_context(mask1, late.id.as_bytes()).is_ok());
	}
	// The locked send is cancelled and its context is gone
	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxSentCancelled);
	{
		wallet_inst!(wallet1, w);
		assert!(w.get_private_context(mask1, slate.id.as_bytes()).is_err());
	}

	// Wallet 2 will need to have updated past the TTL
	let (_, _) = api2.retrieve_txs(mask2, true, None, Some(slate.id), None)?;

	// And when wallet 1 sends, should be rejected
	let res = client1.send_tx_slate_direct("wallet2", &slate);
	println!("Send after TTL result is: {:?}", res);
	assert!(res.is_err());

	// The earlier reply cutoff survives finalization
	let initial = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			ttl_blocks: Some(2),
			..Default::default()
		},
	)?;
	let mut reply = client1.send_tx_slate_direct("wallet2", &initial)?;
	let cutoff = chain.head().unwrap().height + 1;
	reply.ttl_cutoff_height = cutoff;
	api1.tx_lock_outputs(mask1, &reply)?;
	let final_slate = api1.finalize_tx(mask1, &reply)?;
	assert_eq!(final_slate.ttl_cutoff_height, cutoff);
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(reply.id), None)?;
	assert_eq!(txs[0].ttl_cutoff_height, Some(cutoff));

	// Self send keeps the shorter received cutoff
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	let self_send = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			ttl_blocks: Some(5),
			..Default::default()
		},
	)?;
	api1.tx_lock_outputs(mask1, &self_send)?;
	let earlier_cutoff = self_send.ttl_cutoff_height - 2;
	let mut shortened = self_send.clone();
	shortened.ttl_cutoff_height = earlier_cutoff;
	let mut self_reply = client1.send_tx_slate_direct("wallet1", &shortened)?;
	assert_eq!(self_reply.ttl_cutoff_height, earlier_cutoff);
	self_reply.ttl_cutoff_height = 0;
	let self_final = api1.finalize_tx(mask1, &self_reply)?;
	assert_eq!(self_final.ttl_cutoff_height, earlier_cutoff);
	let (_, self_txs) = api1.retrieve_txs(mask1, false, None, Some(self_send.id), None)?;
	assert_eq!(self_txs.len(), 2);
	assert!(self_txs
		.iter()
		.all(|tx| tx.ttl_cutoff_height == Some(earlier_cutoff)));

	// The issuer keeps the earlier payer cutoff
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	let mut invoice = api2.issue_invoice_tx(
		mask2,
		IssueInvoiceTxArgs {
			amount,
			..Default::default()
		},
	)?;
	let payer_cutoff = chain.head().unwrap().height + 2;
	invoice.ttl_cutoff_height = payer_cutoff + 2;
	let payment = api1.process_invoice_tx(
		mask1,
		&invoice,
		InitTxArgs {
			ttl_blocks: Some(2),
			minimum_confirmations: 2,
			..Default::default()
		},
	)?;
	assert_eq!(payment.ttl_cutoff_height, payer_cutoff);
	api1.tx_lock_outputs(mask1, &payment)?;
	let finalized_invoice = api2.finalize_tx(mask2, &payment)?;
	assert_eq!(finalized_invoice.ttl_cutoff_height, payer_cutoff);
	assert_eq!(finalized_invoice.state, libwallet::SlateState::Invoice3);
	let (_, txs) = api2.retrieve_txs(mask2, false, None, Some(invoice.id), None)?;
	assert_eq!(txs[0].ttl_cutoff_height, Some(payer_cutoff));
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false);
	let (_, txs) = api2.retrieve_txs(mask2, true, None, Some(invoice.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxReceivedCancelled);

	// let logging finish
	stopper.store(false, Ordering::Relaxed);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

#[test]
fn ttl_cutoff() {
	let test_dir = "test_output/ttl_cutoff";
	setup(test_dir);
	if let Err(e) = ttl_cutoff_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}
