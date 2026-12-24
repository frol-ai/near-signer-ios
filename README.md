# NEAR Signer: near-connect executor (GitHub Pages)

Built files from `host/optical/` of [frol-ai/near-signer-ios@feat/redesign](https://github.com/frol-ai/near-signer-ios/tree/f235057a4c3ceec37102d0b24502dbf68aeba940) (commit `f235057a4c3ceec37102d0b24502dbf68aeba940`, near/near-signer-ios#26).

- `near-signer-qr-executor.js`: the near-connect sandbox executor
- `near-signer-qr-camera.html`: the camera page the executor opens (manifest `allowsOpen`)
- `dapp.html`: a test dapp that registers the executor as a debug wallet (permissions `storage`, `allowsOpen` and `bluetooth`: Bluetooth works in Chrome and Edge)
- `index.html`: the standalone camera-transfer page
