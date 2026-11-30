Dora Vota v1.1.1 is a maintenance release for Linux/amd64. It updates Cosmos SDK and CometBFT dependencies and improves the PQC Auth CLI, including registration key fingerprint checks, consistent-height queries and error reporting for protected transaction broadcasts.

Download `dorad-v1.1.1-linux-amd64` and `SHA256SUMS` from **Assets**. From the download directory, run:

```sh
sha256sum -c SHA256SUMS
chmod +x dorad-v1.1.1-linux-amd64
./dorad-v1.1.1-linux-amd64 version --long
```

Expected version: `v1.1.1`  
Binary build commit: `2b2cc79a339f82d0351fed125bcdbdbc65f75f9e`  
Binary SHA-256: `ae25afbece7953b8e988316e1536f800819f12b66c9ec4ac25b9bf9b9341b9fe`

The `v1.1.1-binaries` tag identifies this binary distribution. GitHub’s automatic source archives for this tag contain the distribution manifest.
