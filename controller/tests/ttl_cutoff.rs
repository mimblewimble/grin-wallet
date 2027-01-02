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

use grin_core::consensus::REWARD;
use grin_keychain::ExtKeychain;
use grin_util::Mutex;
use grin_wallet_libwallet as libwallet;
use impls::test_framework::{self, LocalWalletClient};
use libwallet::api_impl::owner;
use libwallet::slatepack::SlatepackAddressIndex;
use libwallet::{InitTxArgs, IssueInvoiceTxArgs, TxLogEntry, TxLogEntryType};
use libwallet::{StatusMessage, WalletInst, WalletLCProvider};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};

type Provider = impls::DefaultLCProvider<LocalWalletClient, ExtKeychain>;
type Lifecycle<'a> = dyn WalletLCProvider<'static, LocalWalletClient, ExtKeychain> + 'a;

struct SwitchAccount {
	wallet: Box<dyn WalletInst<'static, Provider, LocalWalletClient, ExtKeychain>>,
	early: Arc<AtomicBool>,
	switch_next: bool,
	status: Mutex<mpsc::Receiver<StatusMessage>>,
}

impl WalletInst<'static, Provider, LocalWalletClient, ExtKeychain> for SwitchAccount {
	fn lc_provider(&mut self) -> Result<&mut Lifecycle<'_>, libwallet::Error> {
		let provider = self.wallet.lc_provider()?;
		// Switch at the first opportunity after the refresh picks its account
		if self.switch_next {
			provider.wallet_inst()?.set_active_account(None, "other")?;
		}
		self.switch_next = self.early.swap(false, Ordering::Relaxed);
		let mut status = self.status.get_mut().try_iter();
		if status.any(|msg| matches!(msg, StatusMessage::ScanningComplete(_))) {
			provider.wallet_inst()?.set_active_account(None, "target")?;
		}
		Ok(provider)
	}
}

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
	let mut ttl_args = InitTxArgs {
		src_acct_name: None,
		amount,
		minimum_confirmations: 2,
		max_outputs: 500,
		num_change_outputs: 1,
		selection_strategy_is_use_all: true,
		ttl_blocks: Some(2),
		..Default::default()
	};
	let slate_i = api1.init_send_tx(mask1, ttl_args.clone())?;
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
	let mut expired_invoice = invoice;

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
		assert!(w.get_private_context(mask1, payment.id.as_bytes()).is_err());
	}

	// Should also be gone in wallet 2, and output gone
	let (_, txs) = api2.retrieve_txs(mask2, true, None, Some(slate.id), None)?;
	let tx = txs[0].clone();
	let outputs = api2.retrieve_outputs(mask2, false, true, Some(tx.id))?.1;
	assert_eq!(outputs.len(), 0);

	assert_eq!(tx.ttl_cutoff_height, Some(12));
	assert_eq!(tx.tx_type, TxLogEntryType::TxReceivedCancelled);
	let late_index = SlatepackAddressIndex(71);
	let late = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			late_lock: Some(true),
			address_index: Some(late_index),
			ttl_blocks: Some(2),
			..Default::default()
		},
	)?;
	let mut late_reply = client1.send_tx_slate_direct("wallet2", &late)?;
	late_reply.ttl_cutoff_height = 0;
	let no_ttl = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			..Default::default()
		},
	)?;

	// try again, except try and send off the transaction for completion beyond the expiry
	// note this will increment the block count as part of the transaction "Posting"
	let send_index = SlatepackAddressIndex(72);
	let args = InitTxArgs {
		address_index: Some(send_index),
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

	// The node is behind the wallet
	let set_height = |height| -> Result<(), libwallet::Error> {
		wallet_inst!(wallet1, w);
		let parent = w.parent_key_id();
		let mut batch = w.batch(mask1)?;
		batch.save_last_confirmed_height(&parent, height)?;
		batch.commit()
	};
	expired_invoice.ttl_cutoff_height = late.ttl_cutoff_height;
	api1.create_account_path(mask1, "other")?;
	let expired = libwallet::Error::TransactionExpired;
	for active in ["other", "default"] {
		api1.set_active_account(mask1, active)?;
		set_height(late.ttl_cutoff_height)?;
		let args = InitTxArgs {
			src_acct_name: Some("default".into()),
			..Default::default()
		};
		let pay = api1.process_invoice_tx(mask1, &expired_invoice, args);
		assert_eq!(pay.unwrap_err(), expired);
		assert_eq!(api1.tx_lock_outputs(mask1, &slate_i).unwrap_err(), expired);
		assert_eq!(api1.finalize_tx(mask1, &late_reply).unwrap_err(), expired);
		set_height(chain.head().unwrap().height)?;
	}

	{
		// Simulate a pre-upgrade context
		wallet_inst!(wallet1, w);
		let mut context = w.get_private_context(mask1, slate_i.id.as_bytes())?;
		context.ttl_cutoff_height = None;
		let mut batch = w.batch(mask1)?;
		batch.save_private_context(slate_i.id.as_bytes(), &context)?;
		batch.commit()?;
	}
	let mut legacy_reply = client1.send_tx_slate_direct("wallet2", &slate_i)?;
	for cutoff in [legacy_reply.ttl_cutoff_height, 0] {
		legacy_reply.ttl_cutoff_height = cutoff;
		assert!(matches!(
			api1.tx_lock_outputs(mask1, &legacy_reply),
			Err(libwallet::Error::Compatibility(message)) if message.contains("original slate")
		));
	}
	api1.tx_lock_outputs(mask1, &slate_i)?;
	slate = slate_i;

	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	let tx = txs[0].clone();

	assert_eq!(tx.ttl_cutoff_height, Some(14));
	{
		wallet_inst!(wallet1, w);
		let mut context = w.get_private_context(mask1, slate.id.as_bytes())?;
		context.ttl_cutoff_height = tx.ttl_cutoff_height;
		let mut batch = w.batch(mask1)?;
		batch.save_private_context(slate.id.as_bytes(), &context)?;
		batch.commit()?;
	}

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
		assert!(w.get_private_context(mask1, late.id.as_bytes()).is_ok());
	}
	api1.scan(mask1, None, false)?;
	{
		wallet_inst!(wallet1, w);
		assert!(w.get_private_context(mask1, late.id.as_bytes()).is_err());
		assert!(w.get_private_context(mask1, slate.id.as_bytes()).is_ok());
		assert!(w.get_private_context(mask1, no_ttl.id.as_bytes()).is_ok());
	}
	let mut expired_reply = late_reply.clone();
	expired_reply.ttl_cutoff_height = late.ttl_cutoff_height;
	assert_eq!(
		api1.finalize_tx(mask1, &expired_reply).unwrap_err(),
		libwallet::Error::TransactionDoesntExist(expired_reply.id.to_string())
	);
	assert!(matches!(
		api1.finalize_tx(mask1, &late_reply),
		Err(libwallet::Error::TransactionDoesntExist(_))
	));
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(slate.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxSent);
	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(slate.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxSentCancelled);
	{
		wallet_inst!(wallet1, w);
		assert!(w.get_private_context(mask1, slate.id.as_bytes()).is_err());
	}

	// Decrypt replies after cleanup
	for (reply, index) in [(&legacy_reply, send_index), (&late_reply, late_index)] {
		let address = api1.get_slatepack_address(mask1, index)?;
		let message = api2.create_slatepack_message(mask2, reply, None, vec![address])?;
		let decoded =
			api1.slate_from_slatepack_message(mask1, message, vec![SlatepackAddressIndex(0)])?;
		assert_eq!(decoded.id, reply.id);
	}

	// Wallet 2 will need to have updated past the TTL
	let (_, _) = api2.retrieve_txs(mask2, true, None, Some(slate.id), None)?;

	api2.create_account_path(mask2, "other")?;
	for (active, dest) in [("other", "default"), ("default", "other")] {
		api2.set_active_account(mask2, active)?;
		wallet_inst!(wallet2, w);
		assert!(matches!(
			libwallet::api_impl::foreign::receive_tx(w, mask2, &slate, Some(dest), false),
			Err(libwallet::Error::TransactionExpired)
		));
	}

	// Reply TTL is checked but not stored in TxSent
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
	assert_eq!(txs[0].ttl_cutoff_height, Some(initial.ttl_cutoff_height));

	// Self-send keeps the local TTL
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	for (ttl_blocks, legacy, late_lock) in [
		(Some(5), false, false),
		(None, false, false),
		(Some(5), false, true),
		(None, false, true),
		(Some(5), true, false),
		(None, true, false),
		(None, true, true),
		(Some(5), true, true),
	] {
		let (_, before) = api1.retrieve_summary_info(mask1, true, 1)?;
		let mut send = api1.init_send_tx(
			mask1,
			InitTxArgs {
				amount,
				minimum_confirmations: 2,
				selection_strategy_is_use_all: false,
				ttl_blocks,
				late_lock: late_lock.then_some(true),
				..Default::default()
			},
		)?;
		let own = send.ttl_cutoff_height;
		let earlier = chain.head().unwrap().height + 1;
		if legacy {
			wallet_inst!(wallet1, w);
			let mut context = w.get_private_context(mask1, send.id.as_bytes())?;
			context.ttl_cutoff_height = None;
			let mut batch = w.batch(mask1)?;
			batch.save_private_context(send.id.as_bytes(), &context)?;
			batch.commit()?;
		}
		if own == 0 && (!legacy || late_lock) {
			send.ttl_cutoff_height = earlier;
		}
		if !late_lock {
			api1.tx_lock_outputs(mask1, &send)?;
		}
		send.ttl_cutoff_height = earlier;
		let mut reply = client1.send_tx_slate_direct("wallet1", &send)?;
		assert_eq!(reply.ttl_cutoff_height, earlier);
		reply.ttl_cutoff_height = 0;
		if legacy && late_lock && ttl_blocks.is_some() {
			assert!(matches!(
				api1.finalize_tx(mask1, &reply),
				Err(libwallet::Error::Compatibility(_))
			));
			wallet_inst!(wallet1, w);
			w.get_private_context(mask1, send.id.as_bytes())?;
			continue;
		}
		let finalized = api1.finalize_tx(mask1, &reply)?;
		assert_eq!(finalized.ttl_cutoff_height, own);
		test_framework::award_blocks_to_wallet(&chain, wallet2.clone(), mask2, 1, false)?;
		let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(send.id), None)?;
		assert_eq!(txs.len(), 2);
		assert!(txs.iter().all(|tx| {
			matches!(
				tx.tx_type,
				TxLogEntryType::TxSent | TxLogEntryType::TxReceived
			) && tx.ttl_cutoff_height == (own != 0).then_some(own)
		}));
		api1.post_tx(mask1, &finalized, false)?;
		let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(send.id), None)?;
		assert_eq!(txs.len(), 2);
		assert!(txs.iter().all(|tx| tx.confirmed));
		let (_, after) = api1.retrieve_summary_info(mask1, false, 1)?;
		assert_eq!(after.total, before.total + REWARD);
	}

	// Issuer checks but does not store payer TTL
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
	assert_eq!(
		api1.finalize_tx(mask1, &payment).unwrap_err(),
		libwallet::Error::SlateState
	);
	let finalized_invoice = api2.finalize_tx(mask2, &payment)?;
	assert_eq!(finalized_invoice.ttl_cutoff_height, payer_cutoff);
	assert_eq!(finalized_invoice.state, libwallet::SlateState::Invoice3);
	let (_, txs) = api2.retrieve_txs(mask2, false, None, Some(invoice.id), None)?;
	assert_eq!(txs[0].ttl_cutoff_height, None);
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false);
	let (_, txs) = api2.retrieve_txs(mask2, true, None, Some(invoice.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxReceived);
	expired_invoice.ttl_cutoff_height = chain.head().unwrap().height;
	{
		wallet_inst!(wallet1, w);
		assert!(w.last_confirmed_height()? < expired_invoice.ttl_cutoff_height);
	}
	assert_eq!(
		api1.process_invoice_tx(
			mask1,
			&expired_invoice,
			InitTxArgs {
				ttl_blocks: Some(2),
				minimum_confirmations: 2,
				..Default::default()
			},
		)
		.unwrap_err(),
		libwallet::Error::TransactionExpired
	);
	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(payment.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxSentCancelled);
	// Issuer TTL does not auto-cancel payer inputs
	let mut invoice_without_local_ttl = api2.issue_invoice_tx(
		mask2,
		IssueInvoiceTxArgs {
			amount,
			..Default::default()
		},
	)?;
	invoice_without_local_ttl.ttl_cutoff_height = chain.head().unwrap().height + 1;
	let payment_without_local_ttl = api1.process_invoice_tx(
		mask1,
		&invoice_without_local_ttl,
		InitTxArgs {
			minimum_confirmations: 2,
			..Default::default()
		},
	)?;
	expired_invoice.ttl_cutoff_height = invoice_without_local_ttl.ttl_cutoff_height;
	let unlocked = api1.process_invoice_tx(mask1, &expired_invoice, InitTxArgs::default())?;
	api1.tx_lock_outputs(mask1, &payment_without_local_ttl)?;
	let (_, txs) =
		api1.retrieve_txs(mask1, false, None, Some(payment_without_local_ttl.id), None)?;
	assert_eq!(txs[0].ttl_cutoff_height, None);
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false);
	let (_, txs) =
		api1.retrieve_txs(mask1, true, None, Some(payment_without_local_ttl.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxSent);
	for payment in [&unlocked, &payment_without_local_ttl] {
		assert_eq!(
			api1.tx_lock_outputs(mask1, payment),
			Err(libwallet::Error::TransactionExpired)
		);
	}
	{
		wallet_inst!(wallet1, w);
		assert!(w
			.get_private_context(mask1, unlocked.id.as_bytes())
			.is_err());
		w.get_private_context(mask1, payment_without_local_ttl.id.as_bytes())?;
	}

	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	let mut no_ttl_reply = client1.send_tx_slate_direct("wallet2", &no_ttl)?;
	no_ttl_reply.ttl_cutoff_height = chain.head().unwrap().height + 2;
	api1.tx_lock_outputs(mask1, &no_ttl_reply)?;
	assert_eq!(
		api1.finalize_tx(mask1, &no_ttl_reply)?.ttl_cutoff_height,
		no_ttl_reply.ttl_cutoff_height
	);
	let (_, no_ttl_txs) = api1.retrieve_txs(mask1, false, None, Some(no_ttl.id), None)?;
	assert_eq!(no_ttl_txs[0].ttl_cutoff_height, None);
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	let late_no_ttl = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			late_lock: Some(true),
			..Default::default()
		},
	)?;
	let mut late_no_ttl_reply = client1.send_tx_slate_direct("wallet2", &late_no_ttl)?;
	late_no_ttl_reply.ttl_cutoff_height = chain.head().unwrap().height + 2;
	assert_eq!(
		api1.finalize_tx(mask1, &late_no_ttl_reply)?
			.ttl_cutoff_height,
		late_no_ttl_reply.ttl_cutoff_height
	);
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	let _ = api1.retrieve_txs(mask1, true, None, None, None)?;
	let legacy_late = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			late_lock: Some(true),
			selection_strategy_is_use_all: false,
			..Default::default()
		},
	)?;
	{
		wallet_inst!(wallet1, w);
		let mut context = w.get_private_context(mask1, legacy_late.id.as_bytes())?;
		context.ttl_cutoff_height = None;
		let mut batch = w.batch(mask1)?;
		batch.save_private_context(legacy_late.id.as_bytes(), &context)?;
		batch.commit()?;
	}
	let mut legacy_late_reply = client1.send_tx_slate_direct("wallet2", &legacy_late)?;
	legacy_late_reply.ttl_cutoff_height = chain.head().unwrap().height + 2;
	api1.finalize_tx(mask1, &legacy_late_reply)?;
	let (_, legacy_txs) = api1.retrieve_txs(mask1, false, None, Some(legacy_late.id), None)?;
	assert_eq!(legacy_txs[0].ttl_cutoff_height, None);
	let legacy_late_with_ttl = api1.init_send_tx(
		mask1,
		InitTxArgs {
			amount,
			minimum_confirmations: 2,
			late_lock: Some(true),
			ttl_blocks: Some(2),
			..Default::default()
		},
	)?;
	{
		wallet_inst!(wallet1, w);
		let mut context = w.get_private_context(mask1, legacy_late_with_ttl.id.as_bytes())?;
		context.ttl_cutoff_height = None;
		let mut batch = w.batch(mask1)?;
		batch.save_private_context(legacy_late_with_ttl.id.as_bytes(), &context)?;
		batch.commit()?;
	}
	let legacy_reply = client1.send_tx_slate_direct("wallet2", &legacy_late_with_ttl)?;
	assert!(matches!(
		api1.finalize_tx(mask1, &legacy_reply),
		Err(libwallet::Error::Compatibility(message)) if message.contains("legacy late-lock")
	));
	{
		wallet_inst!(wallet1, w);
		assert!(w
			.get_private_context(mask1, legacy_late_with_ttl.id.as_bytes())
			.is_err());
	}
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 10, false);
	let legacy_invoice = api2.issue_invoice_tx(
		mask2,
		IssueInvoiceTxArgs {
			amount: 1_000_000_000,
			..Default::default()
		},
	)?;
	let legacy_payment = api1.process_invoice_tx(
		mask1,
		&legacy_invoice,
		InitTxArgs {
			ttl_blocks: Some(2),
			minimum_confirmations: 2,
			..Default::default()
		},
	)?;
	{
		// Simulate a pre-upgrade invoice context
		wallet_inst!(wallet1, w);
		let mut context = w.get_private_context(mask1, legacy_payment.id.as_bytes())?;
		context.ttl_cutoff_height = None;
		let mut batch = w.batch(mask1)?;
		batch.save_private_context(legacy_payment.id.as_bytes(), &context)?;
		batch.commit()?;
	}
	api1.tx_lock_outputs(mask1, &legacy_payment)?;
	let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(legacy_payment.id), None)?;
	assert_eq!(
		txs[0].ttl_cutoff_height,
		Some(legacy_payment.ttl_cutoff_height)
	);
	let _ = test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false);
	let (_, txs) = api1.retrieve_txs(mask1, true, None, Some(legacy_payment.id), None)?;
	assert_eq!(txs[0].tx_type, TxLogEntryType::TxSentCancelled);

	// Only the external recipient's reply is finalized
	ttl_args.payment_proof_recipient_address =
		Some(api2.get_slatepack_address(mask2, SlatepackAddressIndex(0))?);
	let early = Arc::new(AtomicBool::new(false));
	let (status_tx, status_rx) = mpsc::channel();
	{
		let mut wallet = wallet1.lock();
		let empty = Box::new(impls::DefaultWalletImpl::new(client1.clone()).unwrap());
		*wallet = Box::new(SwitchAccount {
			wallet: std::mem::replace(&mut *wallet, empty),
			early: early.clone(),
			switch_next: false,
			status: Mutex::new(status_rx),
		});
	}
	for (account, sender_first, no_change) in [
		("other", false, false),
		("other", true, false),
		("other", true, true),
		("default", false, false),
	] {
		let (_, before) = api1.retrieve_summary_info(mask1, true, 1)?;
		let mut args = ttl_args.clone();
		if no_change {
			args.amount = before.amount_currently_spendable;
			args.minimum_confirmations = 1;
			args.amount_includes_fee = Some(true);
		}
		let send = api1.init_send_tx(mask1, args)?;
		api1.tx_lock_outputs(mask1, &send)?;
		api1.set_active_account(mask1, account)?;
		client1.send_tx_slate_direct("wallet1", &send)?;
		let (_, txs) = api1.retrieve_txs(mask1, false, None, Some(send.id), None)?;
		let received = txs
			.iter()
			.find(|t| t.tx_type == TxLogEntryType::TxReceived)
			.unwrap();
		api1.set_active_account(mask1, "default")?;
		let reply = client1.send_tx_slate_direct("wallet2", &send)?;
		let finalized = api1.finalize_tx(mask1, &reply)?;
		let kernel = finalized.tx_or_err()?.kernels()[0].excess;
		assert_ne!(received.kernel_excess, Some(kernel));
		api1.post_tx(mask1, &finalized, false)?;
		test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 2, false)?;

		if sender_first {
			early.store(true, Ordering::Relaxed);
			let (ok, entries) = api1.retrieve_txs(mask1, true, None, Some(send.id), None)?;
			assert!(ok);
			api1.set_active_account(mask1, "default")?;
			let (_, sent) = api1.retrieve_txs(mask1, false, None, Some(send.id), None)?;
			assert_eq!(sent.len(), 1);
			assert_eq!(sent[0].tx_type, TxLogEntryType::TxSent);
			assert!(sent[0].confirmed);
			assert_eq!(sent[0].amount_credited == 0, no_change);
			assert_eq!(entries[0].tx_type, TxLogEntryType::TxReceived);
		}
		api1.set_active_account(mask1, account)?;
		let (refreshed, txs) = api1.retrieve_txs(mask1, true, None, Some(send.id), None)?;
		assert!(refreshed);
		let tx = txs.iter().find(|t| t.id == received.id).unwrap();
		assert!(!tx.confirmed);
		assert_eq!(tx.tx_type, TxLogEntryType::TxReceivedCancelled);
		assert_eq!(tx.kernel_excess, received.kernel_excess);
		assert_eq!(tx.tx_slate_state, received.tx_slate_state);
		assert_eq!(tx.stored_tx, received.stored_tx);
		assert!(matches!(
			api1.cancel_tx(mask1, Some(received.id), None),
			Err(libwallet::Error::TransactionNotCancellable(_))
		));

		api1.set_active_account(mask1, "default")?;
		let (refreshed, txs) = api1.retrieve_txs(mask1, true, None, Some(send.id), None)?;
		assert!(refreshed);
		assert!(txs
			.iter()
			.any(|t| t.confirmed && t.tx_type == TxLogEntryType::TxSent));
		assert_eq!(txs.len(), if account == "default" { 2 } else { 1 });
		let (_, after) = api1.retrieve_summary_info(mask1, false, 1)?;
		assert_eq!(after.total, before.total + 3 * REWARD - send.amount);
		let proof = api1.retrieve_payment_proof(mask1, false, None, Some(send.id))?;
		assert_eq!(proof.excess, kernel);
		assert_eq!(api1.verify_payment_proof(mask1, &proof)?, (true, false));
	}

	// A stale confirmed receipt must not stop other TTL cancellations
	let pending = uuid::Uuid::new_v4();
	let expired = uuid::Uuid::new_v4();
	let due = uuid::Uuid::new_v4();
	let unrelated = uuid::Uuid::new_v4();
	let origin = api1.create_account_path(mask1, "origin")?;
	let target = api1.create_account_path(mask1, "target")?;
	{
		wallet_inst!(wallet1, w);
		let source = w.parent_key_id();
		let dest = w.get_acct_path("other".into())?.unwrap().path;
		let mut batch = w.batch(mask1)?;
		let cutoff = Some(chain.head().unwrap().height);
		for (parent, kind, id, confirmed, ttl) in [
			(&source, TxLogEntryType::TxSent, pending, false, cutoff),
			(&dest, TxLogEntryType::TxReceived, pending, true, cutoff),
			(&source, TxLogEntryType::TxReceived, expired, false, cutoff),
			// Same local ID in two fresh accounts
			(&origin, TxLogEntryType::TxReceived, due, false, cutoff),
			(&target, TxLogEntryType::TxReceived, unrelated, false, None),
		] {
			let mut entry = TxLogEntry::new(parent.clone(), kind, batch.next_tx_log_id(parent)?);
			entry.tx_slate_id = Some(id);
			entry.confirmed = confirmed;
			entry.ttl_cutoff_height = ttl;
			batch.save_tx_log_entry(entry, parent)?;
		}
		batch.commit()?;
	}
	for _ in 0..2 {
		let (refreshed, entries) = api1.retrieve_txs(mask1, true, None, Some(expired), None)?;
		assert!(refreshed);
		assert_eq!(entries[0].tx_type, TxLogEntryType::TxReceivedCancelled);
		let (_, entries) = api1.retrieve_txs(mask1, false, None, Some(pending), None)?;
		assert_eq!(entries[0].tx_type, TxLogEntryType::TxSent);
	}

	// Switch accounts after the refresh has loaded its TTL entries
	api1.set_active_account(mask1, "origin")?;
	let (refreshed, receipts) =
		owner::retrieve_txs(wallet1, mask1, &Some(status_tx), true, None, None, None)?;
	assert!(refreshed);
	assert_eq!(receipts[0].tx_slate_id, Some(unrelated));
	assert_eq!(receipts[0].tx_type, TxLogEntryType::TxReceived);
	api1.set_active_account(mask1, "origin")?;
	let (_, entries) = api1.retrieve_txs(mask1, false, None, Some(due), None)?;
	assert_eq!(entries[0].id, receipts[0].id);
	assert_eq!(entries[0].tx_type, TxLogEntryType::TxReceivedCancelled);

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
