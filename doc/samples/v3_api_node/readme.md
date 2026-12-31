# Connecting to the wallet's V3 Owner API from Node

This is a small sample with code that demonstrates how to initialize the Wallet V3's Secure API and call API functions through it.

To run this sample:

First run the Owner API:

```.sh
grin-wallet owner_api
```

The Owner API requires HTTP Basic authentication. Set `GRIN_OWNER_API_SECRET` to the secret from the file specified by `api_secret_path` in `grin-wallet.toml`.

```.sh
export GRIN_OWNER_API_SECRET="$(cat /path/to/.owner_api_secret)"
```

The sample uses the secret as the password for the `grin` user. It connects over HTTP by default. If you configured TLS for the Owner API, switch the client in `src/index.js` to HTTPS.

Ensure the client connection settings in `src/index.js` match the Owner API address and `open_wallet` method has right `password` at `main` function.

Then (assuming Node.js >=20 and npm are installed on the system):

```.sh
npm install
node src/index.js
```

Feel free to play around with the sample, modifying it to call whatever functions you'd like to see in operation!
