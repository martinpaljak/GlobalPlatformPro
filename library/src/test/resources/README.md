# Test keys


| File | Contents |
|------|----------|
| `test-dap-p256-priv.pem` | P-256 private key, `EC PRIVATE KEY` |
| `test-dap-p256-priv-enc.pem` | same key, `EC PRIVATE KEY` encrypted with AES-128-CBC |
| `test-dap-p256-pkcs8.pem` | same key, PKCS#8 `PRIVATE KEY` |
| `test-dap-p256-pkcs8-enc.pem` | same key, PKCS#8 `ENCRYPTED PRIVATE KEY` (PBES2, AES-128-CBC) |
| `test-dap-p256-pub.pem` | public key of the same key |
| `test-dap-p256-csr.pem` | certificate request of the same key, `CN=test` |
| `test-dap-p256-cert.pem` | self-signed certificate of the same key, `CN=test` |
| `test-ec-params-p256.pem` | same key, after the `EC PARAMETERS` block that `openssl ecparam -genkey` writes |
| `test-ec-explicit-p256.pem` | same key with explicit curve parameters, after an explicit `EC PARAMETERS` block |
| `test-dap-rsa-1k.pem` | RSA-1024 private key, `RSA PRIVATE KEY` |
| `test-dap-rsa-1k-priv.pem` | same key, PKCS#8 `PRIVATE KEY` |
| `test-dap-rsa-1k-pub.pem` | public key of the same key |
| `test-dap-rsa-2k.pem` | RSA-2048 private key, PKCS#8 `PRIVATE KEY` |
| `test-dm-rsa-1k.pem` | RSA-1024 private key, `RSA PRIVATE KEY` |
| `test-dm-rsa-2k.pem` | RSA-2048 private key, PKCS#8 `PRIVATE KEY` |
| `test-ed25519.pem` | Ed25519 private key, PKCS#8 `PRIVATE KEY` |
| `test-ed25519-pub.pem` | public key of the Ed25519 key |
| `test-secp256k1.pem` | secp256k1 private key, `EC PRIVATE KEY` |

The encrypted keys, the certificate request, the certificate and the parameters files come from `test-dap-p256-priv.pem`:

```sh
openssl ec -in test-dap-p256-priv.pem -aes128 -passout pass:test -out test-dap-p256-priv-enc.pem
openssl pkcs8 -topk8 -in test-dap-p256-priv.pem -v2 aes-128-cbc -passout pass:test -out test-dap-p256-pkcs8-enc.pem
openssl req -new -key test-dap-p256-priv.pem -subj /CN=test -out test-dap-p256-csr.pem
openssl req -new -x509 -key test-dap-p256-priv.pem -subj /CN=test -days 36500 -out test-dap-p256-cert.pem
{ openssl ecparam -name prime256v1; cat test-dap-p256-priv.pem; } > test-ec-params-p256.pem
{ openssl ecparam -name prime256v1 -param_enc explicit; openssl ec -in test-dap-p256-priv.pem -param_enc explicit; } > test-ec-explicit-p256.pem
```

The rest:

```sh
openssl pkey -in test-ed25519.pem -pubout -out test-ed25519-pub.pem
openssl ecparam -name secp256k1 -genkey -noout -out test-secp256k1.pem
```
