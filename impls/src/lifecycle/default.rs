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

//! Default wallet lifecycle provider

use crate::config::{
	config, GlobalWalletConfig, GlobalWalletConfigMembers, TorWalletConfig, WalletConfig,
	GRIN_WALLET_DIR,
};
use crate::core::global;
use crate::keychain::Keychain;
use crate::libwallet::{Error, NodeClient, WalletBackend, WalletInitStatus, WalletLCProvider};
use crate::lifecycle::seed::WalletSeed;
use crate::util::secp::key::SecretKey;
use crate::util::ZeroingString;
use grin_util::logger::LoggingConfig;
use grin_wallet_config::config::reload_global_config;
use std::fs;
use std::path::{Path, PathBuf, MAIN_SEPARATOR};

fn set_owner_permissions(dir: &Path) {
	if let Err(e) = grin_util::file::set_owner_permissions(dir) {
		error!("Cannot set owner permissions for {}: {}", dir.display(), e);
	}
}

pub struct DefaultLCProvider<C, K>
where
	C: NodeClient,
	K: Keychain,
{
	data_dir: String,
	node_client: C,
	backend: Option<WalletBackend<C, K>>,
}

impl<C, K> DefaultLCProvider<C, K>
where
	C: NodeClient,
	K: Keychain,
{
	/// Create new provider
	pub fn new(node_client: C) -> Self {
		DefaultLCProvider {
			node_client,
			data_dir: "default".to_owned(),
			backend: None,
		}
	}
}

impl<'a, C, K> WalletLCProvider<'a, C, K> for DefaultLCProvider<C, K>
where
	C: NodeClient + 'a,
	K: Keychain + 'a,
{
	fn set_top_level_directory(&mut self, dir: &str) -> Result<(), Error> {
		let sep = &MAIN_SEPARATOR.to_string();
		self.data_dir = dir.replace("/", sep).replace("\\", sep);
		Ok(())
	}

	fn get_top_level_directory(&self) -> Result<String, Error> {
		Ok(self.data_dir.clone())
	}

	fn create_config(
		&self,
		chain_type: &global::ChainTypes,
		file_name: &str,
		wallet_config: Option<WalletConfig>,
		logging_config: Option<LoggingConfig>,
		tor_config: Option<TorWalletConfig>,
	) -> Result<(), Error> {
		let mut config_file_name = PathBuf::from(&self.data_dir);
		config_file_name.push(file_name);

		let mut data_dir_name = PathBuf::from(&self.data_dir);
		data_dir_name.push(GRIN_WALLET_DIR);
		if config_file_name.exists() && data_dir_name.exists() {
			let msg = format!(
				"{} already exists in the target directory ({}). Please remove it first",
				file_name,
				config_file_name.to_str().unwrap()
			);
			return Err(Error::Lifecycle(msg));
		}

		if config_file_name.exists() {
			return Ok(());
		}

		let mut default_config = GlobalWalletConfig::for_chain(chain_type, &config_file_name);
		let config_file_version = default_config.members.config_file_version;
		let logging = match logging_config.clone() {
			Some(l) => Some(l),
			None => default_config.members.logging,
		};
		// Check if config was provided, if not load default and set update to "true"
		let (wallet, update) = match wallet_config.clone() {
			Some(w) => (w, false),
			None => (default_config.members.wallet, true),
		};
		let tor = match tor_config.clone() {
			Some(t) => Some(t),
			None => default_config.members.tor,
		};
		default_config = GlobalWalletConfig {
			members: GlobalWalletConfigMembers {
				config_file_version,
				wallet,
				tor,
				logging,
			},
			..default_config
		};

		// default settings are updated if no config was provided, no support for top_dir/here
		let mut abs_path_node = std::env::current_dir()?;
		abs_path_node.push(&self.data_dir);
		let mut absolute_path_wallet = std::env::current_dir()?;
		absolute_path_wallet.push(&self.data_dir);

		// if no config provided, update defaults
		if update {
			// create top level dir if it doesn't exist
			let dd = PathBuf::from(&self.data_dir);
			if !dd.exists() {
				// try create
				fs::create_dir_all(dd)?;
				default_config.update_paths(&abs_path_node, &absolute_path_wallet);
			}
		};
		let res =
			default_config.write_to_file(config_file_name.to_str().unwrap(), false, None, None);
		if let Err(e) = res {
			let msg = format!(
				"Error creating config file as ({}): {}",
				config_file_name.to_str().unwrap(),
				e
			);
			return Err(Error::Lifecycle(msg));
		}

		reload_global_config(&config_file_name)?;

		info!(
			"File {} configured and created",
			config_file_name.to_str().unwrap(),
		);

		let mut api_secret_path = PathBuf::from(&self.data_dir);
		api_secret_path.push(PathBuf::from(config::API_SECRET_FILE_NAME));
		if !api_secret_path.exists() {
			config::init_api_secret(&api_secret_path)?;
		} else {
			config::check_api_secret(&api_secret_path)?;
		}

		Ok(())
	}

	fn create_wallet(
		&mut self,
		_name: Option<&str>,
		mnemonic: Option<ZeroingString>,
		entropy_size: usize,
		password: ZeroingString,
		test_mode: bool,
	) -> Result<(), Error> {
		let mut data_dir = PathBuf::from(&self.data_dir);
		data_dir.push(GRIN_WALLET_DIR);
		let data_dir_name = data_dir.to_str().unwrap();
		let seed_exists = WalletSeed::seed_file_exists(data_dir_name);
		if !test_mode && seed_exists {
			config::check_for_empty_seed(&data_dir)?;
			let msg = format!("Wallet seed already exists at: {}", data_dir_name);
			return Err(Error::WalletSeedExists(msg));
		}
		let entropy_size = if entropy_size == 0 { 32 } else { entropy_size };
		WalletSeed::init_file(
			data_dir_name,
			entropy_size,
			mnemonic.clone(),
			password,
			test_mode,
		)
		.map_err(|e| Error::Lifecycle(format!("Error creating wallet seed: {}", e)))?;

		if seed_exists && WalletBackend::<C, K>::exists(data_dir_name) {
			return Ok(());
		}

		if !seed_exists {
			info!("Wallet seed file created");
		}
		let mut wallet: WalletBackend<C, K> =
			match WalletBackend::new(data_dir_name, self.node_client.clone()) {
				Err(e) => {
					let msg = format!("Error creating wallet: {}, Data Dir: {}", e, data_dir_name);
					error!("{}", msg);
					return Err(Error::Lifecycle(msg));
				}
				Ok(d) => d,
			};
		// Save init status of this wallet, to determine whether it needs a full UTXO scan
		let mut batch = wallet.batch_no_mask()?;
		batch.save_init_status(if seed_exists || mnemonic.is_some() {
			WalletInitStatus::InitNeedsScanning
		} else {
			WalletInitStatus::InitNoScanning
		})?;
		batch.commit()?;

		set_owner_permissions(&data_dir);

		info!("Wallet database backend created at {}", data_dir_name);
		Ok(())
	}

	fn open_wallet(
		&mut self,
		_name: Option<&str>,
		password: ZeroingString,
		create_mask: bool,
		use_test_rng: bool,
	) -> Result<Option<SecretKey>, Error> {
		let mut data_dir = PathBuf::from(&self.data_dir);
		data_dir.push(GRIN_WALLET_DIR);

		let data_dir_name = data_dir.to_str().unwrap();
		if !WalletSeed::seed_file_exists(data_dir_name) {
			return Err(Error::WalletSeedDoesntExist);
		}
		config::check_for_empty_seed(&data_dir)?;

		set_owner_permissions(&data_dir);

		let mut wallet: WalletBackend<C, K> =
			match WalletBackend::new(data_dir_name, self.node_client.clone()) {
				Err(e) => {
					let msg = format!("Error opening wallet: {}, Data Dir: {}", e, data_dir_name);
					return Err(Error::Lifecycle(msg));
				}
				Ok(d) => d,
			};
		let wallet_seed = WalletSeed::from_file(data_dir_name, password).map_err(|_| {
			Error::Lifecycle("Error opening wallet (is password correct?)".to_owned())
		})?;
		if wallet_seed.is_empty() {
			warn!("This wallet has an empty seed and its funds are unsafe. Move them to a new wallet.");
		}
		let keychain = wallet_seed
			.derive_keychain(global::is_testnet())
			.map_err(|_| Error::Lifecycle("Error deriving keychain".to_owned()))?;

		let mask = wallet.set_keychain(keychain, create_mask, use_test_rng)?;
		self.backend = Some(wallet);
		Ok(mask)
	}

	fn close_wallet(&mut self, _name: Option<&str>) -> Result<(), Error> {
		if let Some(b) = self.backend.as_mut() {
			b.close()?
		}
		self.backend = None;
		Ok(())
	}

	fn wallet_exists(&self, _name: Option<&str>) -> Result<bool, Error> {
		let mut data_dir_name = PathBuf::from(&self.data_dir);
		data_dir_name.push(GRIN_WALLET_DIR);
		let data_dir_name = data_dir_name.to_str().unwrap();
		let res = WalletSeed::seed_file_exists(data_dir_name);
		Ok(res)
	}

	fn get_mnemonic(
		&self,
		_name: Option<&str>,
		password: ZeroingString,
	) -> Result<ZeroingString, Error> {
		let mut data_dir_name = PathBuf::from(&self.data_dir);
		data_dir_name.push(GRIN_WALLET_DIR);
		let data_dir_name = data_dir_name.to_str().unwrap();
		let wallet_seed = WalletSeed::from_file(data_dir_name, password)
			.map_err(|_| Error::Lifecycle("Error opening wallet seed file".into()))?;
		let res = wallet_seed
			.to_mnemonic()
			.map_err(|e| Error::Lifecycle(format!("Error recovering wallet seed: {}. This wallet has no valid recovery phrase and its funds may be unsafe. Move them to a new wallet.", e)))?;
		Ok(ZeroingString::from(res))
	}

	fn validate_mnemonic(&self, mnemonic: ZeroingString) -> Result<(), Error> {
		match WalletSeed::from_mnemonic(mnemonic) {
			Ok(_) => Ok(()),
			Err(_) => Err(Error::GenericError("Validating mnemonic".into())),
		}
	}

	fn recover_from_mnemonic(
		&self,
		mnemonic: ZeroingString,
		password: ZeroingString,
	) -> Result<(), Error> {
		let mut data_dir_name = PathBuf::from(&self.data_dir);
		data_dir_name.push(GRIN_WALLET_DIR);
		let data_dir_name = data_dir_name.to_str().unwrap();
		WalletSeed::recover_from_phrase(data_dir_name, mnemonic, password)
			.map_err(|_| Error::Lifecycle("Error recovering from mnemonic".into()))?;
		Ok(())
	}

	fn change_password(
		&self,
		_name: Option<&str>,
		old: ZeroingString,
		new: ZeroingString,
	) -> Result<(), Error> {
		let mut data_dir_name = PathBuf::from(&self.data_dir);
		data_dir_name.push(GRIN_WALLET_DIR);
		let data_dir_name = data_dir_name.to_str().unwrap();
		// Get seed for later check
		let orig_wallet_seed = WalletSeed::from_file(data_dir_name, old)
			.map_err(|_| Error::Lifecycle("Error opening wallet seed file".into()))?;
		let orig_mnemonic = orig_wallet_seed
			.to_mnemonic()
			.map_err(|_| Error::Lifecycle("Error recovering mnemonic".into()))?;

		// Back up existing seed, and keep track of filename as we're deleting it
		// once the password change is confirmed
		let backup_name = WalletSeed::backup_seed(data_dir_name)
			.map_err(|_| Error::Lifecycle("Error temporarily backing up existing seed".into()))?;

		// Delete seed file
		WalletSeed::delete_seed_file(data_dir_name).map_err(|_| {
			Error::Lifecycle("Unable to delete seed file for password change".into())
		})?;

		// Init a new file
		let _ = WalletSeed::init_file(
			data_dir_name,
			0,
			Some(ZeroingString::from(orig_mnemonic)),
			new.clone(),
			false,
		);
		info!("Wallet seed file created");

		let new_wallet_seed = WalletSeed::from_file(data_dir_name, new)
			.map_err(|_| Error::Lifecycle("Error opening wallet seed file".into()))?;

		if orig_wallet_seed != new_wallet_seed {
			let msg =
				"New and Old wallet seeds are not equal on password change, not removing backups."
					.to_string();
			return Err(Error::Lifecycle(msg));
		}
		// Removing old file
		info!("Password change confirmed, removing old seed file.");
		fs::remove_file(backup_name).map_err(|e| Error::IO(e.to_string()))?;

		Ok(())
	}

	fn delete_wallet(&self, _name: Option<&str>) -> Result<(), Error> {
		let data_dir_name = PathBuf::from(&self.data_dir);
		warn!(
			"Removing all wallet data from: {}",
			data_dir_name.to_str().unwrap()
		);
		fs::remove_dir_all(data_dir_name).map_err(|e| Error::IO(e.to_string()))?;
		Ok(())
	}

	fn wallet_inst(&mut self) -> Result<&mut WalletBackend<C, K>, Error> {
		match self.backend.as_mut() {
			None => {
				let msg = "Wallet has not been opened".into();
				Err(Error::Lifecycle(msg))
			}
			Some(b) => Ok(b),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::keychain::ExtKeychain;
	use crate::lifecycle::seed::{EncryptedWalletSeed, SEED_FILE};
	use crate::node_clients::HTTPNodeClient;
	use std::fs::File;
	use std::io::Write;
	use std::time::Duration;

	fn provider(test_dir: &str) -> DefaultLCProvider<HTTPNodeClient, ExtKeychain> {
		let client =
			HTTPNodeClient::new("http://127.0.0.1:1", None, Duration::from_secs(1)).unwrap();
		let mut provider = DefaultLCProvider::new(client);
		provider.set_top_level_directory(test_dir).unwrap();
		provider
	}

	#[test]
	#[cfg(any(unix, windows))]
	fn owner_permissions() -> std::io::Result<()> {
		let test_dir = "test_output/owner_permissions";
		let _ = fs::remove_dir_all(test_dir);
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut provider = provider(test_dir);
		let data_dir = PathBuf::from(test_dir).join(GRIN_WALLET_DIR);
		let password = ZeroingString::from("password");
		provider
			.create_wallet(None, None, 0, password.clone(), false)
			.unwrap();
		provider.close_wallet(None).unwrap();

		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let seed = data_dir.join(SEED_FILE);
			let db = data_dir.join("db/multi_lmdb/data.mdb");
			assert!(grin_util::file::has_owner_permissions(&data_dir).unwrap());
			assert!(grin_util::file::has_owner_permissions(&seed).unwrap());
			assert!(grin_util::file::has_owner_permissions(&db).unwrap());

			let mnemonic = provider.get_mnemonic(None, password.clone()).unwrap();
			provider
				.recover_from_mnemonic(mnemonic, password.clone())
				.unwrap();
			assert_eq!(fs::metadata(&seed)?.permissions().mode() & 0o777, 0o600);

			fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o777))?;
			fs::set_permissions(&seed, fs::Permissions::from_mode(0o644))?;
			fs::set_permissions(&db, fs::Permissions::from_mode(0o644))?;
			provider.open_wallet(None, password, false, false).unwrap();
			assert!(grin_util::file::has_owner_permissions(&data_dir).unwrap());
			assert_eq!(fs::metadata(seed)?.permissions().mode() & 0o777, 0o600);
			assert_eq!(fs::metadata(db)?.permissions().mode() & 0o777, 0o600);
		}
		#[cfg(windows)]
		{
			use windows_permissions::{
				constants::{AceFlags, SeObjectType::SE_FILE_OBJECT, SecurityInformation},
				utilities::current_process_sid,
				wrappers::{
					ConvertStringSecurityDescriptorToSecurityDescriptor as parse_descriptor,
					GetNamedSecurityInfo, SetNamedSecurityInfo,
				},
			};
			let user = current_process_sid()?;
			let info = SecurityInformation::Dacl;
			let check = |file: &Path, inherited: bool| -> std::io::Result<()> {
				for (path, count) in [(data_dir.as_path(), 2), (file, 1)] {
					let sd = GetNamedSecurityInfo(path, SE_FILE_OBJECT, info)?;
					let acl = sd.dacl().unwrap();
					assert_eq!(acl.len(), count);
					for i in 0..count {
						let ace = acl.get_ace(i).unwrap();
						assert_eq!(ace.sid(), Some(&*user));
						if path == file {
							assert_eq!(ace.flags().contains(AceFlags::Inherited), inherited);
						}
					}
				}
				Ok(())
			};
			check(&data_dir.join(SEED_FILE), false)?;

			// Drop inheritable permissions before reopening
			let sd = parse_descriptor(&format!("D:(A;;FA;;;{user})"))?;
			let acl = sd.dacl().unwrap();
			SetNamedSecurityInfo(&data_dir, SE_FILE_OBJECT, info, None, None, Some(acl), None)?;
			provider.open_wallet(None, password, false, false).unwrap();
			let child = data_dir.join("child");
			File::create(&child)?;
			check(&child, true)?;
		}
		provider.close_wallet(None).unwrap();
		fs::remove_dir_all(test_dir)
	}

	#[test]
	fn missing_wallet_data() {
		let test_dir = "test_output/missing_wallet_data";
		let _ = fs::remove_dir_all(test_dir);
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut provider = provider(test_dir);
		let data_dir = PathBuf::from(test_dir).join(GRIN_WALLET_DIR);

		let error = provider
			.open_wallet(None, ZeroingString::from("test"), false, false)
			.unwrap_err();
		assert_eq!(error, Error::WalletSeedDoesntExist);
		assert!(!data_dir.exists());

		fs::create_dir_all(&data_dir).unwrap();
		let seed = data_dir.join(SEED_FILE);
		File::create(&seed).unwrap();
		let password = ZeroingString::from("test");
		let create = provider.create_wallet(None, None, 0, password.clone(), false);
		let open = provider.open_wallet(None, password, false, false);
		for error in [create.unwrap_err(), open.unwrap_err()] {
			assert!(error.to_string().contains("Wallet seed file is empty"));
		}
		assert_eq!(fs::metadata(seed).unwrap().len(), 0);
		fs::remove_dir_all(test_dir).unwrap();
	}

	#[test]
	fn default_recovery_phrase() {
		let test_dir = "test_output/default_recovery_phrase";
		let _ = fs::remove_dir_all(test_dir);
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut provider = provider(test_dir);
		let password = ZeroingString::from("test");

		provider
			.create_wallet(None, None, 0, password.clone(), false)
			.unwrap();
		let mnemonic = provider.get_mnemonic(None, password.clone()).unwrap();

		assert_eq!(mnemonic.split_whitespace().count(), 24);
		provider
			.create_wallet(None, Some(mnemonic), 0, password.clone(), true)
			.unwrap();
		provider.open_wallet(None, password, false, false).unwrap();
		assert!(matches!(
			provider.wallet_inst().unwrap().init_status().unwrap(),
			WalletInitStatus::InitNoScanning
		));
		provider.close_wallet(None).unwrap();
		fs::remove_dir_all(test_dir).unwrap();
	}

	#[test]
	fn missing_wallet_db() -> Result<(), Error> {
		let dir = "test_output/missing_wallet_db";
		let _ = fs::remove_dir_all(dir);
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut provider = provider(dir);
		let password = ZeroingString::from("test");
		let db = Path::new(dir).join(GRIN_WALLET_DIR).join("db");
		provider.create_wallet(None, None, 0, password.clone(), false)?;
		let mnemonic = provider.get_mnemonic(None, password.clone())?;

		for (empty_dir, phrase) in [(false, Some(mnemonic)), (true, None)] {
			fs::remove_dir_all(&db)?;
			if empty_dir {
				fs::create_dir(&db)?;
			}
			provider.create_wallet(None, phrase, 0, password.clone(), true)?;
			assert!(db.join("multi_lmdb/data.mdb").is_file());
			provider.open_wallet(None, password.clone(), false, false)?;
			let status = provider.wallet_inst()?.init_status()?;
			assert!(matches!(status, WalletInitStatus::InitNeedsScanning));
			provider.close_wallet(None)?;
		}
		fs::remove_dir_all(dir)?;
		Ok(())
	}

	#[test]
	fn mnemonic_error_redacted() {
		let test_dir = "test_output/mnemonic_error_redacted";
		let _ = fs::remove_dir_all(test_dir);
		let mut provider = provider(test_dir);
		let input = ZeroingString::from("INVALID_INPUT_MARKER ".repeat(12));
		let error = provider
			.create_wallet(None, Some(input), 32, ZeroingString::from("test"), false)
			.unwrap_err()
			.to_string();

		assert!(error.contains("invalid bip39 word"));
		assert!(!error.contains("INVALID_INPUT_MARKER"));
		assert!(!provider.wallet_exists(None).unwrap());
		fs::remove_dir_all(test_dir).unwrap();
	}

	#[test]
	fn missing_recovery_phrase() {
		let test_dir = "test_output/missing_recovery_phrase";
		let _ = fs::remove_dir_all(test_dir);
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		let mut provider = provider(test_dir);
		let password = ZeroingString::from("test");
		let data_dir = PathBuf::from(test_dir).join(GRIN_WALLET_DIR);
		fs::create_dir_all(&data_dir).unwrap();

		let mut seed_file_path = data_dir.clone();
		seed_file_path.push(SEED_FILE);

		let enc_seed = EncryptedWalletSeed::from_seed(
			&WalletSeed::from_bytes(vec![].as_slice()),
			password.clone(),
		)
		.unwrap();
		let enc_seed_json = serde_json::to_string_pretty(&enc_seed).unwrap();
		let mut file = File::create(&seed_file_path).unwrap();
		file.write_all(enc_seed_json.as_bytes()).unwrap();

		let error = match provider.get_mnemonic(None, password.clone()) {
			Ok(_) => panic!("expected missing recovery phrase error"),
			Err(error) => error,
		};

		assert_eq!(
			error,
			Error::Lifecycle("Error recovering wallet seed: BIP39 Mnemonic (word list) Error: invalid mnemonic/entropy length 0. This wallet has no valid recovery phrase and its funds may be unsafe. Move them to a new wallet.".into())
		);
		provider.open_wallet(None, password, false, false).unwrap();
		provider.close_wallet(None).unwrap();
		assert_eq!(fs::read_to_string(seed_file_path).unwrap(), enc_seed_json);
		fs::remove_dir_all(test_dir).unwrap();
	}
}
