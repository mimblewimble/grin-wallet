[![Continuous Integration](https://github.com/mimblewimble/grin-wallet/actions/workflows/ci.yaml/badge.svg)](https://github.com/mimblewimble/grin-wallet/actions/workflows/ci.yaml)
[![Coverage Status](https://img.shields.io/codecov/c/github/mimblewimble/grin-wallet/master.svg)](https://codecov.io/gh/mimblewimble/grin-wallet)
[![Chat](https://img.shields.io/gitter/room/grin_community/Lobby.svg)](https://gitter.im/grin_community/Lobby)
[![Support](https://img.shields.io/badge/support-on%20gitter-brightgreen.svg)](https://gitter.im/grin_community/support)
[![](https://img.shields.io/badge/dynamic/json.svg?label=docs&uri=https%3A%2F%2Fcrates.io%2Fapi%2Fv1%2Fcrates%2Fgrin-wallet%2Fversions&query=%24.versions%5B0%5D.num&colorB=4F74A6)](https://docs.rs/releases/search?query=grin_wallet)
[![Release Version](https://img.shields.io/github/release/mimblewimble/grin-wallet.svg)](https://github.com/mimblewimble/grin-wallet/releases)
[![License](https://img.shields.io/github/license/mimblewimble/grin-wallet.svg)](https://github.com/mimblewimble/grin-wallet/blob/master/LICENSE)

# Grin Wallet

This is the reference implementation of [Grin's](https://github.com/mimblewimble/grin) wallet. It consists of 2 major pieces:

* The Grin Wallet APIs, which are intended for use by Grin community wallet developers. The wallet APIs can be directly linked into other projects or invoked via a JSON-RPC interface.

* A reference command-line wallet, which provides a baseline wallet for Grin and demonstrates how the wallet APIs should be called.

## Contributing

To get involved, read our [contributing docs](https://github.com/mimblewimble/grin/blob/master/CONTRIBUTING.md).

Find us:

* Telegram: [Grin Development](https://t.me/grindevelopment)
* Chat: [Keybase](https://keybase.io/team/grincoin), more instructions on how to join [here](https://grin.mw/community).

## Usage

To use the command-line wallet, we recommend using the latest release from the [Releases page](https://github.com/mimblewimble/grin-wallet/releases). There are distributions for Linux, MacOS and Windows.
OpenBSD and FreeBSD release binaries require the system `sqlite3` package.
Snap wallets live in `~/snap/grin-wallet/current/.grin/`, separate from your existing `~/.grin/` wallet.

Creating or restoring a wallet writes a `wallet.seed` that older wallet versions cannot open. Changing your wallet password upgrades an existing seed file the same way.

Full documentation outlining how to use the command line wallet can be found on [Grin's Wiki](https://github.com/mimblewimble/docs/wiki/Wallet-User-Guide)

To build locally install Rust and execute in the project directory:
```
git submodule update --init --recursive
cargo build --release
./target/release/grin-wallet
```

The wallet can start a Grin node in the same process and use its API:
```
./target/release/grin-wallet --embedded-node <wallet-command>
```
The embedded node uses the normal `grin-server.toml` lookup. Pass a specific
configuration with `--node-config <path>`.

On Windows, install Visual Studio Build Tools 2022 with C++ support and the Windows SDK. Start VS Code from the **x64 Native Tools Command Prompt** so its terminal can find `cl.exe`. Then run:

```bat
cargo build --release --locked
```

## License

Apache License v2.0
