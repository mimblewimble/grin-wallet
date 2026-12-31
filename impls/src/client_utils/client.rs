// Copyright 2018 The Grin Developers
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

//! High level JSON/HTTP client API

use crate::util::to_base64;

use futures::StreamExt;
use lazy_static::lazy_static;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use reqwest::{ClientBuilder, Method, Proxy, RequestBuilder};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::{Builder, Handle, Runtime};

// Global Tokio runtime.
lazy_static! {
	pub static ref RUNTIME: Arc<Runtime> =
		Arc::new(Builder::new_multi_thread().enable_all().build().unwrap());
}

#[derive(Clone, Eq, thiserror::Error, PartialEq, Debug)]
#[allow(clippy::enum_variant_names)]
pub enum Error {
	#[error("Internal error: {0}")]
	Internal(String),
	#[error("Bad arguments: {0}")]
	_Argument(String),
	#[error("Not found.")]
	_NotFound,
	#[error("Request error: {0}")]
	RequestError(String),
	#[error("ResponseError error: {0}")]
	ResponseError(String),
}

#[derive(Clone)]
pub struct Client {
	client: reqwest::Client,
	/// Response size limit.
	resp_limit: usize,
}

impl Client {
	/// New client
	pub fn new(request_timeout: Duration, resp_limit: usize) -> Result<Self, Error> {
		Self::build(None, request_timeout, resp_limit)
	}

	pub fn with_proxy(
		socks_proxy_addr: SocketAddr,
		scheme: &'static str,
		request_timeout: Duration,
		resp_limit: usize,
	) -> Result<Self, Error> {
		Self::build(
			Some((socks_proxy_addr, scheme)),
			request_timeout,
			resp_limit,
		)
	}

	fn build(
		proxy: Option<(SocketAddr, &str)>,
		request_timeout: Duration,
		resp_limit: usize,
	) -> Result<Self, Error> {
		let mut headers = HeaderMap::new();
		headers.insert(USER_AGENT, HeaderValue::from_static("grin-client"));
		headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
		headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

		let mut builder = ClientBuilder::new()
			.timeout(request_timeout)
			.default_headers(headers);

		if let Some(p) = proxy {
			let (addr, scheme) = p;
			let proxy = Proxy::all(format!("{}{}:{}", scheme, addr.ip(), addr.port()))
				.map_err(|e| Error::Internal(format!("Unable to create proxy: {}", e)))?;
			builder = builder.proxy(proxy);
		}

		let client = builder
			.build()
			.map_err(|e| Error::Internal(format!("Unable to build client: {}", e)))?;

		Ok(Client { client, resp_limit })
	}

	/// Helper function to easily issue a HTTP GET request against a given URL that
	/// returns a JSON object. Handles request building, JSON deserialization and
	/// response code checking.
	pub fn _get<T>(&self, url: &str, api_secret: Option<String>) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de>,
	{
		self.handle_request(self.build_request(url, Method::GET, api_secret, None)?)
	}

	/// Helper function to easily issue an async HTTP GET request against a given
	/// URL that returns a future. Handles request building, JSON deserialization
	/// and response code checking.
	pub async fn _get_async<T>(&self, url: &str, api_secret: Option<String>) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de> + Send + 'static,
	{
		self.handle_request_async(self.build_request(url, Method::GET, api_secret, None)?)
			.await
	}

	/// Helper function to easily issue a HTTP GET request
	/// on a given URL that returns nothing. Handles request
	/// building and response code checking.
	pub fn _get_no_ret(&self, url: &str, api_secret: Option<String>) -> Result<(), Error> {
		let req = self.build_request(url, Method::GET, api_secret, None)?;
		self.send_request(req)?;
		Ok(())
	}

	/// Helper function to easily issue a HTTP POST request with the provided JSON
	/// object as body on a given URL that returns a JSON object. Handles request
	/// building, JSON serialization and deserialization, and response code
	/// checking.
	pub fn post<IN, OUT>(
		&self,
		url: &str,
		api_secret: Option<String>,
		input: &IN,
	) -> Result<OUT, Error>
	where
		IN: Serialize,
		for<'de> OUT: Deserialize<'de>,
	{
		let req = self.create_post_request(url, api_secret, input)?;
		self.handle_request(req)
	}

	/// Helper function to easily issue an async HTTP POST request with the
	/// provided JSON object as body on a given URL that returns a future. Handles
	/// request building, JSON serialization and deserialization, and response code
	/// checking.
	pub async fn post_async<IN, OUT>(
		&self,
		url: &str,
		input: &IN,
		api_secret: Option<String>,
	) -> Result<OUT, Error>
	where
		IN: Serialize,
		OUT: Send + 'static,
		for<'de> OUT: Deserialize<'de>,
	{
		self.handle_request_async(self.create_post_request(url, api_secret, input)?)
			.await
	}

	/// Helper function to easily issue a HTTP POST request with the provided JSON
	/// object as body on a given URL that returns nothing. Handles request
	/// building, JSON serialization, and response code
	/// checking.
	pub fn _post_no_ret<IN>(
		&self,
		url: &str,
		api_secret: Option<String>,
		input: &IN,
	) -> Result<(), Error>
	where
		IN: Serialize,
	{
		let req = self.create_post_request(url, api_secret, input)?;
		self.send_request(req)?;
		Ok(())
	}

	/// Helper function to easily issue an async HTTP POST request with the
	/// provided JSON object as body on a given URL that returns a future. Handles
	/// request building, JSON serialization and deserialization, and response code
	/// checking.
	pub async fn _post_no_ret_async<IN>(
		&self,
		url: &str,
		api_secret: Option<String>,
		input: &IN,
	) -> Result<(), Error>
	where
		IN: Serialize,
	{
		self.send_request_async(self.create_post_request(url, api_secret, input)?)
			.await?;
		Ok(())
	}

	fn build_request(
		&self,
		url: &str,
		method: Method,
		api_secret: Option<String>,
		body: Option<String>,
	) -> Result<RequestBuilder, Error> {
		let mut builder = self.client.request(method, url);
		if let Some(api_secret) = api_secret {
			let basic_auth = format!("Basic {}", to_base64(&format!("grin:{}", api_secret)));
			builder = builder.header(AUTHORIZATION, basic_auth);
		}

		if let Some(body) = body {
			builder = builder.body(body);
		}

		Ok(builder)
	}

	pub fn create_post_request<IN>(
		&self,
		url: &str,
		api_secret: Option<String>,
		input: &IN,
	) -> Result<RequestBuilder, Error>
	where
		IN: Serialize,
	{
		let json = serde_json::to_string(input)
			.map_err(|e| Error::Internal(format!("Could not serialize data to JSON: {}", e)))?;
		self.build_request(url, Method::POST, api_secret, Some(json))
	}

	fn handle_request<T>(&self, req: RequestBuilder) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de>,
	{
		let data = self.send_request(req)?;
		serde_json::from_str(&data)
			.map_err(|e| Error::ResponseError(format!("Cannot parse response: {}", e)))
	}

	async fn handle_request_async<T>(&self, req: RequestBuilder) -> Result<T, Error>
	where
		for<'de> T: Deserialize<'de> + Send + 'static,
	{
		let data = self.send_request_async(req).await?;
		let ser = serde_json::from_str(&data)
			.map_err(|e| Error::ResponseError(format!("Cannot parse response: {}", e)))?;
		Ok(ser)
	}

	async fn send_request_async(&self, req: RequestBuilder) -> Result<String, Error> {
		let resp = req
			.send()
			.await
			.map_err(|e| Error::RequestError(format!("Cannot make request: {}", e)))?;
		let status = resp.status();
		if status.is_client_error() || status.is_server_error() {
			return Err(Error::ResponseError(format!("HTTP {}", status)));
		}

		if let Some(length) = resp.content_length() {
			if length > self.resp_limit as u64 {
				return Err(Error::ResponseError(format!(
					"Response with length {} exceeds size limit {}",
					length, self.resp_limit
				)));
			}
		}

		let mut body = Vec::new();
		let mut stream = resp.bytes_stream();

		while let Some(chunk) = stream.next().await {
			let chunk =
				chunk.map_err(|e| Error::ResponseError(format!("Cannot parse response: {}", e)))?;

			if body.len().saturating_add(chunk.len()) > self.resp_limit {
				return Err(Error::ResponseError(format!(
					"Response exceeds size limit ({})",
					self.resp_limit
				)));
			}
			body.extend_from_slice(&chunk);
		}

		let text = String::from_utf8(body)
			.map_err(|e| Error::ResponseError(format!("Cannot parse response: {}", e)))?;
		Ok(text)
	}

	pub fn send_request(&self, req: RequestBuilder) -> Result<String, Error> {
		// This client is currently used both outside and inside the tokio runtime
		// context. In the latter case we are not allowed to do a blocking call to
		// our global runtime, which unfortunately means we have to spawn a new thread
		if Handle::try_current().is_ok() {
			let rt = RUNTIME.clone();
			let client = self.clone();
			std::thread::spawn(move || rt.block_on(async { client.send_request_async(req).await }))
				.join()
				.unwrap()
		} else {
			RUNTIME.block_on(self.send_request_async(req))
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
	use tokio::net::TcpListener;

	#[tokio::test]
	async fn http_status() {
		let client = Client {
			client: ClientBuilder::new()
				.no_proxy()
				.timeout(Duration::from_secs(5))
				.build()
				.unwrap(),
			resp_limit: 3,
		};
		let fixed = |body: &str| format!("Content-Length: {}\r\n\r\n{body}", body.len());
		let chunked = |a: &str, b: &str| {
			format!(
				"Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
				a.len(),
				b.len()
			)
		};
		for (status, body, expected) in [
			("200 OK", fixed("{}"), Ok(serde_json::json!({}))),
			("200 OK", fixed("[1]"), Ok(serde_json::json!([1]))),
			("200 OK", chunked("[", "1]"), Ok(serde_json::json!([1]))),
			(
				"200 OK",
				fixed("[10]"),
				Err(Error::ResponseError(
					"Response with length 4 exceeds size limit 3".into(),
				)),
			),
			(
				"200 OK",
				chunked("[1", "0]"),
				Err(Error::ResponseError(
					"Response exceeds size limit (3)".into(),
				)),
			),
			(
				"401 Unauthorized",
				fixed("<html>Unauthorized</html>"),
				Err(Error::ResponseError("HTTP 401 Unauthorized".into())),
			),
		] {
			let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
			let url = format!("http://{}", listener.local_addr().unwrap());
			let server = tokio::spawn(async move {
				let (mut stream, _) = listener.accept().await.unwrap();
				let mut headers = BufReader::new(&mut stream).lines();
				while let Some(line) = headers.next_line().await.unwrap() {
					if line.is_empty() {
						break;
					}
				}
				let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\n{body}");
				stream.write_all(response.as_bytes()).await.unwrap();
			});
			assert_eq!(
				client._get_async::<serde_json::Value>(&url, None).await,
				expected
			);
			server.await.unwrap();
		}
	}
}
