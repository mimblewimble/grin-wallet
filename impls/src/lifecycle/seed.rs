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

use crate::blake2;
use core::num::NonZeroU32;
use rand::{thread_rng, Rng};
use ring::aead;
use ring::pbkdf2;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::keychain::{mnemonic, Keychain};
use crate::util::{self, ToHex};
use crate::Error;

pub use crate::config::config::SEED_FILE;

#[derive(Clone, PartialEq, ZeroizeOnDrop)]
pub struct WalletSeed(Vec<u8>);

impl WalletSeed {
	pub fn from_bytes(bytes: &[u8]) -> WalletSeed {
		WalletSeed(bytes.to_vec())
	}

	pub(super) fn is_empty(&self) -> bool {
		self.0.is_empty()
	}

	pub fn from_mnemonic(word_list: util::ZeroingString) -> Result<WalletSeed, Error> {
		let res = mnemonic::to_entropy(&word_list);
		match res {
			Ok(s) => Ok(WalletSeed::from_bytes(&s)),
			Err(mnemonic::Error::BadWord(_)) => {
				Err(Error::Mnemonic("invalid bip39 word".to_owned()))
			}
			Err(e) => Err(Error::Mnemonic(format!("{}", e))),
		}
	}

	pub fn _from_hex(hex: &str) -> Result<WalletSeed, Error> {
		let bytes =
			util::from_hex(hex).map_err(|_| Error::GenericError("Invalid hex".to_owned()))?;
		Ok(WalletSeed::from_bytes(&bytes))
	}

	pub fn _to_hex(&self) -> String {
		self.0.to_vec().to_hex()
	}

	pub fn to_mnemonic(&self) -> Result<String, Error> {
		let result = mnemonic::from_entropy(&self.0);
		match result {
			Ok(r) => Ok(r),
			Err(e) => Err(Error::Mnemonic(format!("{}", e))),
		}
	}

	pub fn _derive_keychain_old(old_wallet_seed: [u8; 32], password: &str) -> Vec<u8> {
		let seed = blake2::blake2b::blake2b(64, password.as_bytes(), &old_wallet_seed);
		seed.as_bytes().to_vec()
	}

	pub fn derive_keychain<K: Keychain>(&self, is_testnet: bool) -> Result<K, Error> {
		let result = K::from_seed(&self.0, is_testnet)?;
		Ok(result)
	}

	pub fn init_new(
		entropy_size: usize,
		test_mode: bool,
		password: Option<util::ZeroingString>,
	) -> Result<WalletSeed, Error> {
		let mut seed: Vec<u8> = vec![];
		let mut rng = thread_rng();
		if !test_mode {
			for _ in 0..entropy_size {
				seed.push(rng.gen());
			}
		} else {
			// Hash password and use for test seed so we have a way of keeping test wallets unique
			// but predictable
			seed = blake2::blake2b::blake2b(32, b"", password.unwrap().as_bytes())
				.as_bytes()
				.to_vec();
		}
		let _ = mnemonic::from_entropy(seed.as_slice())
			.map(util::ZeroingString::from)
			.map_err(|e| Error::Mnemonic(format!("{}", e)))?;
		Ok(WalletSeed(seed))
	}

	pub fn seed_file_exists(data_file_dir: &str) -> bool {
		let mut path = PathBuf::from(data_file_dir);
		path.push(SEED_FILE);
		debug!("Seed file path: {}", path.display());
		path.exists()
	}

	pub fn backup_seed(data_file_dir: &str) -> Result<PathBuf, Error> {
		let mut seed_file_name = PathBuf::from(data_file_dir);
		seed_file_name.push(SEED_FILE);

		let mut backup_seed_file_name = PathBuf::from(data_file_dir);
		backup_seed_file_name.push(format!("{}.bak", SEED_FILE));
		let mut i = 1;
		while Path::new(&backup_seed_file_name).exists() {
			backup_seed_file_name = PathBuf::from(data_file_dir);
			backup_seed_file_name.push(format!("{}.bak.{}", SEED_FILE, i));
			i += 1;
		}
		if fs::rename(&seed_file_name, &backup_seed_file_name).is_err() {
			return Err(Error::GenericError(
				"Can't rename wallet seed file".to_owned(),
			));
		}
		warn!(
			"{} backed up as {}",
			seed_file_name.display(),
			backup_seed_file_name.display()
		);
		Ok(backup_seed_file_name)
	}

	pub fn recover_from_phrase(
		data_file_dir: &str,
		word_list: util::ZeroingString,
		password: util::ZeroingString,
	) -> Result<(), Error> {
		let mut seed_file_path = PathBuf::from(data_file_dir);
		seed_file_path.push(SEED_FILE);
		debug!("data file dir: {}", data_file_dir);
		if WalletSeed::seed_file_exists(data_file_dir) {
			debug!("seed file exists");
			WalletSeed::backup_seed(data_file_dir)?;
		}
		if !Path::new(&data_file_dir).exists() {
			return Err(Error::WalletDoesntExist(
				data_file_dir.to_owned(),
				"To create a new wallet from a recovery phrase, use 'grin-wallet init -r'"
					.to_owned(),
			));
		}
		let seed = WalletSeed::from_mnemonic(word_list)?;
		let enc_seed = EncryptedWalletSeed::from_seed(&seed, password)?;
		let enc_seed_json = serde_json::to_string_pretty(&enc_seed).map_err(|_| Error::Format)?;
		let mut file =
			grin_util::file::create_private_file(&seed_file_path).map_err(|_| Error::IO)?;
		file.write_all(enc_seed_json.as_bytes())
			.map_err(|_| Error::IO)?;
		warn!("Seed created from word list");
		Ok(())
	}

	pub fn init_file(
		data_file_dir: &str,
		entropy_size: usize,
		recovery_phrase: Option<util::ZeroingString>,
		password: util::ZeroingString,
		test_mode: bool,
	) -> Result<WalletSeed, Error> {
		// create directory if it doesn't exist
		fs::create_dir_all(data_file_dir).map_err(|_| Error::IO)?;

		let mut seed_file_path = PathBuf::from(data_file_dir);
		seed_file_path.push(SEED_FILE);
		if seed_file_path.exists() {
			if test_mode {
				return WalletSeed::from_file(data_file_dir, password);
			}
			let msg = format!("Wallet seed already exists at: {}", data_file_dir);
			error!("{}", msg);
			return Err(Error::WalletSeedExists(msg));
		}

		warn!(
			"Generating wallet seed file at: {}",
			seed_file_path.display()
		);
		let seed = match recovery_phrase {
			Some(p) => WalletSeed::from_mnemonic(p)?,
			None => WalletSeed::init_new(entropy_size, test_mode, Some(password.clone()))?,
		};

		let enc_seed = EncryptedWalletSeed::from_seed(&seed, password)?;
		let enc_seed_json = serde_json::to_string_pretty(&enc_seed).map_err(|_| Error::Format)?;
		match grin_util::file::create_private_file(&seed_file_path) {
			Ok(mut f) => {
				f.write_all(enc_seed_json.as_bytes())
					.map_err(|_| Error::IO)?;
			}
			Err(e) => {
				error!(
					"Cannot create wallet seed file at {}: {}",
					seed_file_path.display(),
					e
				);
				return Err(Error::IO);
			}
		}
		Ok(seed)
	}

	pub fn from_file(
		data_file_dir: &str,
		password: util::ZeroingString,
	) -> Result<WalletSeed, Error> {
		let mut seed_file_path = PathBuf::from(data_file_dir);
		seed_file_path.push(SEED_FILE);

		if seed_file_path.exists() {
			let mut file = File::open(seed_file_path).map_err(|_| Error::IO)?;
			let mut buffer = String::new();
			file.read_to_string(&mut buffer).map_err(|_| Error::IO)?;
			let enc_seed: EncryptedWalletSeed =
				serde_json::from_str(&buffer).map_err(|_| Error::Format)?;
			let wallet_seed = enc_seed.decrypt(&password)?;
			Ok(wallet_seed)
		} else {
			error!(
				"wallet seed file {} could not be opened (grin-wallet init). \
				 Run \"grin-wallet init\" to initialize a new wallet.",
				seed_file_path.display()
			);
			Err(Error::WalletSeedDoesntExist)
		}
	}

	pub fn delete_seed_file(data_file_dir: &str) -> Result<(), Error> {
		let mut seed_file_path = PathBuf::from(data_file_dir);
		seed_file_path.push(SEED_FILE);
		if seed_file_path.exists() {
			debug!("Deleting wallet seed file at: {}", seed_file_path.display());
			fs::remove_file(seed_file_path).map_err(|_| Error::IO)?;
		}
		Ok(())
	}
}

/// Encrypted wallet seed, for storing on disk and decrypting
/// with provided password

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EncryptedWalletSeed {
	encrypted_seed: String,
	/// Salt, not so useful in single case but include anyhow for situations
	/// where someone wants to store many of these
	pub salt: String,
	/// Nonce
	pub nonce: String,
}

/// Old encryption iterations.
const OLD_ENC_ITERATIONS: u32 = 100;
/// Recommended encryption iterations (OWASP 2023).
const REC_ENC_ITERATIONS: u32 = 220000;

impl EncryptedWalletSeed {
	/// Create a new encrypted seed from the given seed + password
	pub fn from_seed(
		seed: &WalletSeed,
		password: util::ZeroingString,
	) -> Result<EncryptedWalletSeed, Error> {
		let salt: [u8; 8] = thread_rng().gen();
		let nonce: [u8; 12] = thread_rng().gen();
		let password = password.as_bytes();
		let mut key = [0; 32];
		pbkdf2::derive(
			pbkdf2::PBKDF2_HMAC_SHA512,
			NonZeroU32::new(REC_ENC_ITERATIONS).unwrap(),
			&salt,
			password,
			&mut key,
		);

		let mut enc_bytes = seed.0.clone();
		let unbound_key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).unwrap();
		key.zeroize();

		let sealing_key: aead::LessSafeKey = aead::LessSafeKey::new(unbound_key);
		let aad = aead::Aad::from(&[]);
		let res = sealing_key.seal_in_place_append_tag(
			aead::Nonce::assume_unique_for_key(nonce),
			aad,
			&mut enc_bytes,
		);
		if res.is_err() {
			return Err(Error::Encryption);
		}

		Ok(EncryptedWalletSeed {
			encrypted_seed: enc_bytes.to_hex(),
			salt: salt.to_hex(),
			nonce: nonce.to_hex(),
		})
	}

	/// Decrypt seed
	pub fn decrypt(&self, password: &str) -> Result<WalletSeed, Error> {
		self.decrypt_with_iterations(password, &[REC_ENC_ITERATIONS, OLD_ENC_ITERATIONS])
	}

	fn decrypt_with_iterations(
		&self,
		password: &str,
		iterations: &[u32],
	) -> Result<WalletSeed, Error> {
		let salt = match util::from_hex(&self.salt.clone()) {
			Ok(s) => s,
			Err(_) => return Err(Error::Encryption),
		};
		let nonce = match util::from_hex(&self.nonce.clone()) {
			Ok(s) => s,
			Err(_) => return Err(Error::Encryption),
		};
		let n = nonce.try_into().map_err(|_| Error::Encryption)?;
		let password = password.as_bytes();

		for &i in iterations {
			let mut key = [0; 32];
			pbkdf2::derive(
				pbkdf2::PBKDF2_HMAC_SHA512,
				NonZeroU32::new(i).unwrap(),
				&salt,
				password,
				&mut key,
			);
			let unbound_key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).unwrap();
			key.zeroize();

			let opening_key: aead::LessSafeKey = aead::LessSafeKey::new(unbound_key);
			let aad = aead::Aad::from(&[]);

			let mut ciphertext =
				util::from_hex(&self.encrypted_seed).map_err(|_| Error::Encryption)?;
			let res = opening_key.open_in_place(
				aead::Nonce::assume_unique_for_key(n),
				aad,
				&mut ciphertext,
			);

			if let Ok(seed) = res {
				let len = seed.len();
				ciphertext.truncate(len);
				return Ok(WalletSeed(ciphertext));
			}
		}
		Err(Error::Encryption)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::util::ZeroingString;

	#[test]
	fn reuse_test_seed() {
		let dir = "test_output/reuse_test_seed";
		let _ = fs::remove_dir_all(dir);
		let password = ZeroingString::from("test");
		let seed = WalletSeed::init_file(dir, 32, None, password.clone(), false).unwrap();
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let file = fs::metadata(Path::new(dir).join(SEED_FILE)).unwrap();
			assert_eq!(file.permissions().mode() & 0o777, 0o600);
		}
		let reused = WalletSeed::init_file(dir, 32, None, password, true).unwrap();
		assert!(reused == seed);
		fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn wallet_seed_encrypt() {
		static_assertions::assert_impl_all!(WalletSeed: ZeroizeOnDrop);
		static_assertions::assert_not_impl_any!(WalletSeed: std::fmt::Debug);
		static_assertions::assert_not_impl_any!(crate::libwallet::Context: std::fmt::Debug);

		// Wrong entropy size.
		let wrong_entropy_size = WalletSeed::init_new(31, false, None).err();
		assert!(wrong_entropy_size.is_some());

		let password = ZeroingString::from("passwoid");
		let wallet_seed = WalletSeed::init_new(32, false, None).unwrap();
		let mut enc_wallet_seed =
			EncryptedWalletSeed::from_seed(&wallet_seed, password.clone()).unwrap();
		println!("EWS: {:?}", enc_wallet_seed);
		let decrypted_wallet_seed = enc_wallet_seed.decrypt(&password).unwrap();
		assert!(wallet_seed == decrypted_wallet_seed);
		assert!(
			enc_wallet_seed
				.decrypt_with_iterations(&password, &[220_000])
				.unwrap()
				== wallet_seed
		);

		// Wrong password
		let decrypted_wallet_seed = enc_wallet_seed.decrypt("");
		assert!(decrypted_wallet_seed.is_err());

		// Wrong nonce
		enc_wallet_seed.nonce = "wrongnonce".to_owned();
		let decrypted_wallet_seed = enc_wallet_seed.decrypt(&password);
		assert!(decrypted_wallet_seed.is_err());

		enc_wallet_seed.nonce = "00".to_owned();
		let res = enc_wallet_seed.decrypt(&password);
		assert_eq!(res.err(), Some(Error::Encryption));
	}

	#[test]
	fn decrypt_old_seed() {
		let json = r#"{
			"encrypted_seed": "93f821d4d5604bab8fb467835d517a87060b25fab1531ab6f60f0090ea3b03b5",
			"salt": "abb6a13d10c655fe",
			"nonce": "5ab8ddc3df1006ffb101eb6a"
		}"#;
		let seed: EncryptedWalletSeed = serde_json::from_str(json).unwrap();
		let expected = WalletSeed::from_bytes(&[0; 16]);
		assert!(seed.decrypt("test").unwrap() == expected);
		assert_eq!(seed.decrypt("wrong").err(), Some(Error::Encryption));
	}
}
