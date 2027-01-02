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

//! Receiving without saving anything until the payment is on chain
#[macro_use]
extern crate log;
extern crate grin_wallet_controller as wallet;
extern crate grin_wallet_impls as impls;

use grin_core::global::{self, ChainTypes};
use grin_util::{Mutex, ZeroingString};
use grin_wallet_config::GlobalWalletConfig;
use grin_wallet_libwallet as libwallet;
use impls::test_framework::{self, LocalWalletClient};
use libwallet::{
	InitTxArgs, Slate, SlateVersion, TxLogEntryType, VersionedSlate, WalletInitStatus,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{atomic::Ordering, Arc};
use std::thread;
use std::time::Duration;

#[macro_use]
mod common;
use common::{clean_output_dir, create_wallet_proxy, setup};

const ADDR: &str = "127.0.0.1:43477";

/// Call the running listener, as a sender does
fn call(method: &str, params: Value) -> Value {
	let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
	let mut stream = (0..50)
		.find_map(|_| {
			thread::sleep(Duration::from_millis(100));
			TcpStream::connect(ADDR).ok()
		})
		.expect("listener");
	let len = body.len();
	write!(stream, "POST /v2/foreign HTTP/1.1\r\nHost: {ADDR}\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n{body}").unwrap();
	let mut reply = String::new();
	stream.read_to_string(&mut reply).unwrap();
	let json = &reply[reply.find('{').unwrap()..=reply.rfind('}').unwrap()];
	serde_json::from_str::<Value>(json).unwrap()["result"].take()
}

fn run(test_dir: &'static str) -> Result<(), libwallet::Error> {
	let seed = Some(ZeroingString::from(
		"affair pistol cancel crush garment candy ancient flag work \
		 market crush dry stand focus mutual weapon offer ceiling rival turn team spring \
		 where swift",
	));
	let none: Option<ZeroingString> = None;
	let mut proxy = create_wallet_proxy(test_dir);
	let chain = proxy.chain.clone();
	let stopper = proxy.running.clone();
	create_wallet_and_add!(
		_client1, wallet1, mask1_i, test_dir, "wallet1", none, &mut proxy, false, api1
	);
	create_wallet_and_add!(
		_client2, wallet2, mask2_i, test_dir, "wallet2", seed, &mut proxy, false, api2
	);
	create_wallet_and_add!(
		client3, _wallet3, mask3_i, test_dir, "wallet3", seed, &mut proxy, false, api3
	);
	let (mask1, mask2, mask3) = (mask1_i.as_ref(), mask2_i.as_ref(), mask3_i.as_ref());
	thread::spawn(move || {
		if let Err(e) = proxy.run() {
			error!("Wallet Proxy error: {}", e);
		}
	});
	let blocks = global::coinbase_maturity() as usize + 5;
	test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, blocks, false)?;
	{
		// the receiver has never been refreshed
		wallet_inst!(wallet2, w);
		let mut batch = w.batch(mask2)?;
		batch.save_init_status(WalletInitStatus::InitNoScanning)?;
		batch.commit()?;
	}

	let config_path = PathBuf::from(test_dir).join("grin-wallet.toml");
	let mut config = GlobalWalletConfig::for_chain(&ChainTypes::AutomatedTesting, &config_path);
	config.members.wallet.stateless_receive = Some(true);
	std::fs::write(&config_path, config.ser_config().unwrap()).unwrap();
	let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
	let (wallet, mask) = (wallet2.clone(), Arc::new(Mutex::new(mask2_i.clone())));
	let listener = thread::spawn(move || {
		wallet::controller::foreign_listener(
			wallet,
			config_path,
			None,
			Some(false),
			mask,
			ADDR,
			None,
			false,
			Some(stop_rx),
		)
	});

	// requests that are never finished leave nothing behind
	let amount = 2_000_000_000;
	let args = InitTxArgs {
		amount,
		minimum_confirmations: 1,
		num_change_outputs: 1,
		..Default::default()
	};
	let request = api1.init_send_tx(mask1, args)?;
	let sent = VersionedSlate::into_version(request, SlateVersion::V4)?;
	let replies: Vec<_> = (0..5)
		.map(|_| call("receive_tx", json!([sent, null, null])))
		.collect();
	assert!(replies
		.windows(2)
		.all(|r| r[0]["Ok"]["coms"] != r[1]["Ok"]["coms"]));
	assert!(
		call(
			"build_coinbase",
			json!([{"fees": 0, "height": blocks, "key_id": null}])
		)["Err"] != Value::Null
	);
	assert!(api2
		.retrieve_outputs(mask2, true, false, None)?
		.1
		.is_empty());
	assert!(api2
		.retrieve_txs(mask2, false, None, None, None)?
		.1
		.is_empty());

	// the sender finishes one of them: the ordinary scan finds it
	let reply: VersionedSlate = serde_json::from_value(replies[2]["Ok"].clone()).unwrap();
	let reply = Slate::from(reply);
	api1.tx_lock_outputs(mask1, &reply)?;
	let done = api1.finalize_tx(mask1, &reply)?;
	api1.post_tx(mask1, &done, false)?;
	test_framework::award_blocks_to_wallet(&chain, wallet1.clone(), mask1, 3, false)?;
	stop_tx.send(true).unwrap();
	listener.join().unwrap()?;
	// so does a wallet restored from the same words
	api3.scan(mask3, None, true)?;
	for (api, mask) in [(&api2, mask2), (&api3, mask3)] {
		assert_eq!(
			api.retrieve_summary_info(mask, true, 1)?
				.1
				.amount_currently_spendable,
			amount
		);
		let txs = api.retrieve_txs(mask, false, None, None, None)?.1;
		assert!(txs.len() == 1 && txs[0].confirmed && txs[0].amount_credited == amount);
	}

	// the other wallet spends it: the receipt is not taken for a reverted one
	let args = InitTxArgs {
		amount: amount / 2,
		minimum_confirmations: 1,
		..Default::default()
	};
	let slate = api3.init_send_tx(mask3, args)?;
	let slate = client3.send_tx_slate_direct("wallet1", &slate)?;
	api3.tx_lock_outputs(mask3, &slate)?;
	let done = api3.finalize_tx(mask3, &slate)?;
	api1.post_tx(mask1, &done, false)?;
	api2.scan(mask2, None, false)?;
	assert_eq!(
		api2.retrieve_summary_info(mask2, true, 1)?
			.1
			.amount_reverted,
		0
	);
	let txs = api2.retrieve_txs(mask2, false, None, None, None)?.1;
	assert!(txs
		.iter()
		.all(|t| t.tx_type == TxLogEntryType::TxReceived && t.confirmed));

	stopper.store(false, Ordering::Relaxed);
	thread::sleep(Duration::from_millis(200));
	Ok(())
}

#[test]
fn stateless_receive() {
	let dir = "test_output/stateless_receive";
	setup(dir);
	// the threads of the listener have no chain type of their own
	global::init_global_chain_type(ChainTypes::AutomatedTesting);
	if let Err(e) = run(dir) {
		panic!("{}", e);
	}
	clean_output_dir(dir);
}
