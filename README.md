# NEAR Signer: near-connect executor (GitHub Pages)

Built files from `host/optical/` of [frol-ai/near-signer-ios@feat/guide-ux](https://github.com/frol-ai/near-signer-ios/tree/ec19223831748d8b6bf251e7008fd8052db436d7) (commit `ec19223831748d8b6bf251e7008fd8052db436d7`, near/near-signer-ios#16, on top of near/near-signer-ios feat/mldsa-keys).

- `near-signer-qr-executor.js`: the near-connect sandbox executor
- `near-signer-qr-camera.html`: the camera page the executor opens (manifest `allowsOpen`)
- `dapp.html`: a test dapp that registers the executor as a debug wallet (permissions `storage`, `allowsOpen` and `bluetooth`: Bluetooth works in Chrome and Edge)
- `index.html`: the standalone camera-transfer page
