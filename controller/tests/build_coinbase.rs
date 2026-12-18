// Copyright 2026 The Grin Developers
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

#[macro_use]
mod common;

use common::{clean_output_dir, create_wallet_proxy, setup};
use std::path::PathBuf;

use log::error;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use grin_wallet_impls::test_framework;
use grin_wallet_impls::test_framework::LocalWalletClient;
use grin_wallet_libwallet::api_impl::foreign;
use grin_wallet_libwallet::OutputStatus::{Locked, Unconfirmed, Unspent};
use grin_wallet_libwallet::{BlockFees, InitTxArgs};

fn build_coinbase_test_impl(test_dir: &'static str) -> Result<(), grin_wallet_libwallet::Error> {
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
		true,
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

	let reward = grin_core::consensus::REWARD;

	// Start off with a few blocks
	test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 5, false)?;

	// Check wallet 1 balance
	let (_, wallet1_info) = api1.retrieve_summary_info(mask1, true, 1)?;
	assert_eq!(wallet1_info.amount_currently_spendable, reward * 2);

	// Send from wallet 1 to wallet 2
	let slate = {
		let args = InitTxArgs {
			src_acct_name: None,
			amount: reward,
			minimum_confirmations: 1,
			max_outputs: 500,
			num_change_outputs: 1,
			selection_strategy_is_use_all: true,
			..Default::default()
		};
		let mut slate = api1.init_send_tx(mask1, args)?;

		grin_wallet_controller::controller::foreign_single_use(
			wallet2.clone(),
			PathBuf::from(test_dir),
			mask2_i.clone(),
			|api| {
				slate = api.receive_tx(&slate, None, None)?;
				Ok(())
			},
		)?;

		api1.tx_lock_outputs(mask1, &slate)?;
		api1.finalize_tx(mask1, &slate)?
	};

	let cur_height = chain.head_header().unwrap().height;

	let outputs_before = api1.retrieve_outputs(mask1, true, true, None)?;

	// Check bad height.
	for h in [cur_height + 11, cur_height - 1, 0] {
		let bad_height_block = BlockFees {
			fees: 0,
			key_id: None,
			height: h,
		};

		let mut w_lock = wallet1.lock();
		let w = w_lock.lc_provider()?.wallet_inst()?;
		let res =
			foreign::build_coinbase_for_height(w, cur_height, mask1, &bad_height_block, false);
		assert!(res.is_err());
		let err = format!(
			"Invalid block height {}, current node tip is {}",
			bad_height_block.height, cur_height
		);
		assert!(res.err().unwrap().to_string().contains(&err));
	}

	// Check bad key.
	for (coinbase, status) in [(true, Unspent), (true, Locked), (false, Unconfirmed)] {
		let output = outputs_before
			.1
			.iter()
			.map(|o| &o.output)
			.find(|o| o.mmr_index.is_none() && o.is_coinbase == coinbase && o.status == status)
			.expect("missing test output");
		let key_id = &output.key_id;
		let bad_key_block = BlockFees {
			fees: 0,
			key_id: Some(key_id.clone()),
			height: cur_height + 1,
		};

		let mut w_lock = wallet1.lock();
		let w = w_lock.lc_provider()?.wallet_inst()?;
		let res = foreign::build_coinbase_for_height(w, cur_height, mask1, &bad_key_block, false);
		let new_key_id = res?.key_id.expect("expected a new coinbase key");
		assert_ne!(new_key_id, *key_id);
	}

	// Check outputs unchanged.
	let outputs_after = api1.retrieve_outputs(mask1, true, false, None)?;
	assert_eq!(outputs_after.1.len(), outputs_before.1.len() + 3);
	for output in &outputs_before.1 {
		assert!(outputs_after.1.contains(output));
	}

	api1.post_tx(mask1, &slate, false)?;

	// Check wallet 2 balance
	let (_, wallet2_info) = api2.retrieve_summary_info(mask2, true, 1)?;
	assert_eq!(wallet2_info.amount_currently_spendable, reward);

	// Mine few blocks
	test_framework::award_blocks_to_wallet(&chain, wallet2.clone(), mask2, 5, false)?;

	// Good key block can be rewarded.
	{
		let cur_height = chain.head_header().unwrap().height;
		let mut good_key_block = BlockFees {
			fees: 0,
			key_id: None,
			height: cur_height,
		};
		let mut w_lock = wallet1.lock();
		let w = w_lock.lc_provider()?.wallet_inst()?;
		let res = foreign::build_coinbase_for_height(w, cur_height, mask1, &good_key_block, false);
		let good_key = res?.key_id.expect("expected a coinbase key");
		let output_count = w.iter()?.count();

		good_key_block.key_id = Some(good_key);
		let res = foreign::build_coinbase_for_height(w, cur_height, mask1, &good_key_block, false);
		assert_eq!(res?.key_id, good_key_block.key_id);
		assert_eq!(w.iter()?.count(), output_count);
	}

	// Good heights blocks can be rewarded
	let cur_height = chain.head_header().unwrap().height;
	for i in [0, 10] {
		let good_height_block = BlockFees {
			fees: 0,
			key_id: None,
			height: cur_height + i,
		};
		let mut w_lock = wallet1.lock();
		let w = w_lock.lc_provider()?.wallet_inst()?;
		let res =
			foreign::build_coinbase_for_height(w, cur_height, mask1, &good_height_block, false);
		assert!(res.is_ok());
	}

	// let logging finish
	stopper.store(false, Ordering::Relaxed);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

#[test]
fn build_coinbase() {
	let test_dir = "test_output/build_coinbase";
	setup(test_dir);
	if let Err(e) = build_coinbase_test_impl(test_dir) {
		panic!("Libwallet Error: {}", e);
	}
	clean_output_dir(test_dir);
}
