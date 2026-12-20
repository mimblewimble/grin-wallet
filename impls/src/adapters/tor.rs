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

use crate::adapters::types::HttpSlateSender;
use crate::config::TorWalletConfig;
use crate::libwallet::Error;
use crate::libwallet::SlatepackAddress;

use async_trait::async_trait;
use grin_tor::config::TorConfig;
use grin_tor::ov3::OnionV3Address;
use grin_tor::{start_tor, TorHttpClient};
use std::collections::HashMap;

#[derive(Clone)]
pub struct TorSlateSender<T> {
	host_url: String,
	tor_config: T,
}

impl<T> TorSlateSender<T>
where
	T: TorConfig + Sync + Send,
{
	/// Create instance from receiver address and Tor config, return Error if Tor can not be started.
	pub fn new(dest: &SlatepackAddress, tor_config: T) -> Result<TorSlateSender<T>, Error> {
		let tor_addr = OnionV3Address::from(dest);
		let host_url = tor_addr.to_http_str();
		start_tor(&tor_config)?;
		Ok(TorSlateSender {
			host_url,
			tor_config,
		})
	}
}

impl<T> TorHttpClient<T> for TorSlateSender<T>
where
	T: TorConfig + Sync + Send,
{
	fn tor_config(&self) -> &T {
		&self.tor_config
	}
}

#[async_trait]
impl<T> HttpSlateSender for TorSlateSender<T>
where
	T: TorConfig + Sync + Send,
{
	fn host_url(&self) -> String {
		self.host_url.clone()
	}

	async fn post(&self, url: &str, body: String) -> Result<String, Error> {
		let mut headers = HashMap::new();
		headers.insert("accept", "application/json");
		headers.insert("content-type", "application/json");
		self.post_tor(url, Some(headers), body, TorWalletConfig::RESPONSE_LIMIT)
			.await
			.map(|response| response.into_body())
			.map_err(|e| e.into())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn slate_versions() {
		let mut slate = Slate::blank(2, false);
		for (requested, expected) in [(4, SlateVersion::V4), (5, SlateVersion::V5)] {
			slate.version_info.version = requested;
			assert_eq!(
				slate_version(&slate, &["V5".into(), "V4".into()]).unwrap(),
				expected
			);
			assert_eq!(
				slate_version(&slate, &[format!("V{}", requested)]).unwrap(),
				expected
			);
			let other = if requested == 4 { "V5" } else { "V4" };
			assert!(matches!(
				slate_version(&slate, &[other.into()]),
				Err(Error::ClientCallback(_))
			));
			assert!(slate_version(&slate, &[]).is_err());
		}
		slate.version_info.version = 6;
		assert!(matches!(
			slate_version(&slate, &["V5".into(), "V4".into()]),
			Err(Error::SlateVersion(6))
		));
	}
}
