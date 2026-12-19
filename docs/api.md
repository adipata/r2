# r2 local HTTP API

r2 can expose its keys to other programs over a small HTTP API: list the keys, sign with
one, verify with one. The operator stays in control: the API is off until they start it in
the console, it only reaches the providers they have logged in to, and it stops when they
stop it or leave r2.

This document is the contract for client implementations (the first one is
[enctree](https://github.com/adipata/enctree)). It describes version `v1`.

- [Operating the API](#operating-the-api)
- [Transport](#transport)
- [Authentication](#authentication)
- [Errors](#errors)
- [`GET /v1/keys`](#get-v1keys)
- [`POST /v1/sign`](#post-v1sign)
- [`POST /v1/verify`](#post-v1verify)
- [Mechanisms and parameters](#mechanisms-and-parameters)
- [Client checklist](#client-checklist)

## Operating the API

The operator runs these commands at the `r2>` prompt.

| Command | Effect |
|---|---|
| `api` | Shows whether the API is running, its address, whether a key is required and how many requests it has answered. |
| `api start` | Starts it on `127.0.0.1:7272`. Only programs on the same machine can reach it. No API key. |
| `api start :9000` | Same, on another port. |
| `api start 0.0.0.0` | Starts it on all interfaces (or give one interface address, such as `192.168.1.5`), port 7272. Prints an API key that every request must carry. |
| `api start 192.168.1.5:9000` | An interface address and a port. |
| `api start --key` | Loopback, but with an API key as well. |
| `api stop` | Stops it. |

```
r2> login prodhsm
r2> api start
API listening on http://127.0.0.1:7272 — programs on this machine only, no API key; `api stop` ends it
requests are answered while r2 waits at its prompt, for every provider that is logged in
r2>
api: 127.0.0.1 sign prodhsm:ca-key — ok
```

What the operator should know:

- **The API starts disabled** every time r2 starts. Nothing in `r2.yaml` turns it on.
- **Every logged-in provider is exposed**, including the in-memory provider. The API never
  logs in, never asks for a PIN and never prompts: a provider that is logged out answers
  with an error until the operator logs in at the console.
- **Only listing, signing and verifying are possible.** There is no endpoint that creates,
  changes, exports or deletes anything.
- **Each request prints one line above the prompt** (`api: <client address> <what> —
  <outcome>`) and is written to the log. Data and signatures are never logged.
- **Requests are answered while r2 waits at its `r2>` prompt.** While a console command
  runs, or while r2 waits for an answer to one of its own questions (a PIN, a
  confirmation), requests wait and are answered as soon as the prompt is back.
- **It needs an interactive terminal.** `api start` is refused when r2 reads its commands
  from a pipe or a file.
- **The API key is shown once**, when the API starts, and is new at every `api start`.

## Transport

- Plain **HTTP/1.1**, no TLS. On an address other than loopback the API key, the data and
  the signatures cross the network unencrypted; use it only on a network you trust.
- Base URL: `http://<address>:<port>`, by default `http://127.0.0.1:7272`. All paths start
  with `/v1/`.
- Request and response bodies are **JSON** (`Content-Type: application/json`, UTF-8).
  `POST` requests must send that content type and a `Content-Length`. Chunked request
  bodies (`Transfer-Encoding`) are not supported.
- **One request per connection.** Every response carries `Connection: close`; open a new
  connection for each request.
- **Limits:** request body at most 1 MiB (1,048,576 bytes), request headers at most
  16 KiB. Once r2 starts reading a request it must be complete within 5 seconds.
- **Client timeout:** use a response timeout of at least 30 seconds. A request that arrives
  while the operator runs a command is answered only when that command ends, and a
  signature on an HSM can itself take seconds.
- Requests are handled one at a time, in arrival order.
- A request with an `Origin` header is refused (403): the API is for programs, not for
  web pages.

## Authentication

Whether a key is needed is decided when the operator starts the API:

| Started with | API key |
|---|---|
| `api start` (loopback) | none |
| `api start --key` | required |
| any address that is not loopback (`0.0.0.0`, an interface address) | required |

When a key is required, send it on every request:

```
Authorization: Bearer 3f6c0c1e…(64 hex characters)
```

A missing or wrong key is answered with `401` and kind `unauthorized`. The key is 32
random bytes in hex. It changes at every `api start`, so a client must let its user enter
it again after the API was restarted.

When no key is required, the `Host` header of the request must be an IP address or
`localhost` (with or without a port), which is what an HTTP client sends when it is given
`http://127.0.0.1:7272` or `http://localhost:7272`. Anything else is refused with `403`.

## Errors

Every error is a JSON object with an HTTP status that is not 200:

```json
{
  "error": {
    "kind": "key_not_found",
    "message": "no key 'ca-key' on provider prodhsm",
    "hint": null
  }
}
```

`message` is the text the r2 console would show for the same failure, and `hint` (a string
or `null`) says how to fix it. Show both to the user. Decide in code on `kind` and the
status only; the wording of messages may change.

| Status | `kind` | Meaning |
|---|---|---|
| 400 | `bad_request` | The request is not valid HTTP or JSON, or a key reference is malformed. |
| 400 | `param` | A field or a mechanism parameter is missing or invalid. `error.param` names it. |
| 400 | `unknown_mechanism` | The mechanism name does not exist for this key. The hint lists the valid ones. |
| 400 | `unsupported` | The key or the provider cannot do this operation. |
| 401 | `unauthorized` | The API key is missing or wrong. |
| 403 | `forbidden` | The request carries an `Origin` header, or (without a key) a `Host` that is a DNS name. |
| 404 | `not_found` | No such endpoint. |
| 404 | `provider_not_found` | The provider named in the reference or query does not exist. |
| 404 | `key_not_found` | No object matches the key reference. |
| 405 | `method_not_allowed` | Wrong HTTP method for the path. |
| 408 | `timeout` | The request was not received completely in time. |
| 409 | `ambiguous_key` | Several objects match the key reference. `error.candidates` lists their references. |
| 409 | `not_logged_in` | The provider is logged out. The operator must run `login <provider>` in r2. |
| 413 | `too_large` | The body is larger than 1 MiB. |
| 415 | `unsupported_media_type` | A `POST` without `Content-Type: application/json`. |
| 431 | `bad_request` | The request headers are larger than 16 KiB. |
| 500 | `pkcs11` | The token refused the operation; the message carries the `CKR_…` name. |
| 500 | `crypto`, `provider` | The operation failed in the provider. |
| 501 | `bad_request` | `Transfer-Encoding` was used. |

A signature that does not verify is **not** an error: `POST /v1/verify` answers `200` with
`"valid": false`.

## `GET /v1/keys`

Lists the keys, certificates and data objects of the logged-in providers. It is the
console's `keys` command.

Query parameters (all optional):

| Parameter | Meaning |
|---|---|
| `provider` | List only this provider. Unknown: `404 provider_not_found`. Logged out: `409 not_logged_in`. |
| `filter` | Keep only objects whose `ref` contains this text, ignoring case. |
| `public_keys` | `false` leaves the public keys out (`public_key` is then always `null`). r2 reads each public key from its provider, so on a token with very many objects a list without them is faster. |

```
GET /v1/keys?provider=prodhsm&filter=ca HTTP/1.1
Host: 127.0.0.1:7272
```

```json
{
  "count": 2,
  "keys": [
    {
      "ref": "prodhsm:ca-key:priv",
      "provider": "prodhsm",
      "label": "ca-key",
      "id": "0a1b",
      "class": "private",
      "algorithm": "ec",
      "size_bits": null,
      "curve": "p256",
      "exportable": false,
      "public_key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE…"
    },
    {
      "ref": "prodhsm:ca-key:pub",
      "provider": "prodhsm",
      "label": "ca-key",
      "id": "0a1b",
      "class": "public",
      "algorithm": "ec",
      "size_bits": null,
      "curve": "p256",
      "exportable": true,
      "public_key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE…"
    }
  ],
  "providers": [
    { "name": "prodhsm", "complete": true }
  ],
  "not_logged_in": []
}
```

| Field | Type | Meaning |
|---|---|---|
| `count` | number | Number of entries in `keys`, after the filter. |
| `keys[].ref` | string | The reference of this object. It is unambiguous within the list: pass it as `key` to sign and verify. |
| `keys[].provider` | string | Provider name. |
| `keys[].label` | string | The object's label (`CKA_LABEL`). May be empty. |
| `keys[].id` | string or null | The object's id (`CKA_ID`) in lower-case hex. |
| `keys[].class` | string | `secret`, `private`, `public`, `cert` or `data`. |
| `keys[].algorithm` | string | `aes`, `rsa`, `ec`, `ec-edwards` (Ed25519, Ed448), `ec-montgomery` (X25519, X448), `generic`, `other`, or `-` for data objects. For a certificate, the algorithm of its public key. |
| `keys[].size_bits` | number or null | AES and generic key size, RSA modulus size. `null` for EC keys. |
| `keys[].curve` | string or null | `p256`, `p384`, `p521`, `ed25519`, `ed448`, `x25519`, `x448`, or another curve name. `null` when the key has no curve. |
| `keys[].exportable` | boolean | Whether the key value can leave the provider in clear. |
| `keys[].public_key` | string or null | The public key as a DER `SubjectPublicKeyInfo`, always in base64 (standard alphabet, with padding). Present on public keys, on certificates (the key inside the certificate) and on private keys that have a public key or certificate with the same id (or, without an id, the same label) on the same provider. `null` for secret keys and data objects, for a private key stored alone, when the provider could not read it, and with `public_keys=false`. |
| `providers[]` | array | The providers that were listed. `complete` is `false` while r2 is still reading a large token's objects in the background: the list then holds what was read so far, and a later request returns more. |
| `not_logged_in` | array of strings | Providers that were left out because the operator has not logged in to them. Always empty when `provider` is given. |

A key pair appears as two entries, `…:priv` and `…:pub`, and a certificate with the same
label as a third, `…:cert`. Objects are listed in provider order.

`public_key` lets a client check a new signature itself and find the r2 key that belongs
to a certificate it has open: compare the certificate's `subjectPublicKeyInfo` bytes with
`public_key`. The entries of one key pair carry the same value.

## `POST /v1/sign`

Signs data with a private key, or computes a MAC with a secret key. It is the console's
`sign` command.

Request body:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `key` | string | yes | A key reference, see [Key references](#key-references). |
| `data` | string | yes | The bytes to sign, encoded as `encoding` says. May be empty. |
| `mechanism` | string | no | The mechanism name, see [Mechanisms and parameters](#mechanisms-and-parameters). May be left out when the key has only one sign mechanism (EC and Edwards keys); otherwise `400 param` with a hint listing the choices. |
| `params` | object | no | Mechanism parameters by name. Values are strings, numbers or booleans. Parameters left out take their default. |
| `encoding` | string | no | `"base64"` (default; standard alphabet with padding) or `"hex"`. Applies to `data` and to the `signature` in the response. |

Unknown fields are refused with `400 param`.

```
POST /v1/sign HTTP/1.1
Host: 127.0.0.1:7272
Content-Type: application/json
Content-Length: 89

{"key":"prodhsm:ca-key","mechanism":"ecdsa","params":{"hash":"sha256"},"data":"aGVsbG8="}
```

```json
{
  "key": "prodhsm:ca-key#0a1b",
  "mechanism": "ecdsa",
  "encoding": "base64",
  "signature": "kq3…(88 characters)…w=="
}
```

| Field | Meaning |
|---|---|
| `key` | The reference of the key that signed, as r2 resolved it. |
| `mechanism` | The mechanism that was used. |
| `encoding` | The encoding of `signature`. |
| `signature` | The signature or MAC bytes. |

**`data` is normally the message**, not its hash (for example the DER bytes of a
`tbsCertificate`, a COSE `Sig_structure`, or the JWS signing input): r2 hashes it with the
function the mechanism's `hash` parameter names.

**To sign a hash the client already computed**, set the parameter `prehashed` to `true`
and send the digest as `data`:

```json
{
  "key": "prodhsm:ca-key",
  "mechanism": "ecdsa",
  "params": { "hash": "sha256", "prehashed": true },
  "encoding": "hex",
  "data": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
}
```

`hash` must still name the function that produced the digest, and `data` must have
exactly its length (20, 28, 32, 48 or 64 bytes), otherwise the answer is `400 param` with
`error.param` = `prehashed`. The result is the same signature as signing the message, so
it verifies either way. `prehashed` exists for `pkcs1`, `pss` and `ecdsa`. Ed25519 and
Ed448 sign the message itself and cannot take a hash, and neither can the MACs.

### Key references

A key reference is the text the r2 console uses to name a key:

```
<provider>:<label>[#<id-hex>][:<class>][@<handle>]
```

| Reference | Selects |
|---|---|
| `prodhsm:ca-key` | The object labelled `ca-key`. A key pair with one label and id counts as one key: sign takes its private half and verify its public half. |
| `prodhsm:ca-key#0a1b` | The same, when several keys share the label: the one with this id. |
| `prodhsm:ca-key:priv` | The private key. Classes: `priv`, `pub`, `cert`, `secret`, `data`. |
| `prodhsm:ca-key@1234` | The object with this handle, for objects that nothing else tells apart. Handles are only valid while r2 keeps its session. |

The simplest client takes the `ref` values of `GET /v1/keys` and sends them back
unchanged. When a reference matches several different objects the answer is
`409 ambiguous_key`, and `error.candidates` lists references that do tell them apart. r2
never picks one silently.

## `POST /v1/verify`

Verifies a signature or a MAC. It is the console's `verify` command.

The request body has the fields of `POST /v1/sign` plus:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `signature` | string | yes | The signature or MAC to check, in the request's `encoding`. |

`key` may name a public key, a certificate (its public key is used), a secret key (for a
MAC), or a private key or bare key-pair reference, in which case r2 verifies with the
public half stored beside it. `mechanism` and `params` must be the ones the signature was
made with, except `prehashed`, which only says whether `data` is the message or its
digest.

```
POST /v1/verify HTTP/1.1
Host: 127.0.0.1:7272
Content-Type: application/json
Content-Length: <length of the body>

{"key":"prodhsm:ca-key","mechanism":"ecdsa","params":{"hash":"sha256"},"data":"aGVsbG8=","signature":"kq3…w=="}
```

```json
{
  "key": "prodhsm:ca-key#0a1b",
  "mechanism": "ecdsa",
  "valid": true
}
```

`valid` is `true` when the signature matches and `false` when it does not. Both are
status `200`. Errors (unknown key, logged-out provider, bad parameters) use the statuses
of the [error table](#errors).

## Mechanisms and parameters

The mechanism names and parameters are those of the console (`ops <provider>` lists what a
provider offers for each key type). Sign and verify share them.

| Key | `mechanism` | Parameters | Signature format |
|---|---|---|---|
| RSA | `pkcs1` | `hash`: `sha1`, `sha224`, `sha256` (default), `sha384`, `sha512`; `prehashed` (default `false`) | RSASSA-PKCS1-v1_5, as long as the modulus. |
| RSA | `pss` | `hash` as above (default `sha256`); `mgf_hash` (default: same as `hash`); `salt_len` in bytes (default: the hash length; `-1` = the maximum); `prehashed` (default `false`) | RSASSA-PSS, as long as the modulus. |
| RSA | `raw` | none | Raw RSA: `data` is the complete padded block, at most as long as the modulus. The client does the padding. |
| EC (P-256, P-384, P-521, …) | `ecdsa` | `hash` as above (default `sha256`); `prehashed` (default `false`) | **`r` followed by `s`**, each as wide as the curve (64 bytes for P-256, 96 for P-384, 132 for P-521). Not DER. |
| Ed25519, Ed448 | `eddsa` | none | The raw EdDSA signature (64 or 114 bytes) over the message. |
| Generic secret | `hmac` | `hash` as above (default `sha256`); `mac_len` in bytes (default: the full hash length) | The MAC. |
| AES | `cmac` | `mac_len` in bytes (default 16) | The MAC. |
| AES | `gmac` | `iv`: 12 bytes, **required**, written as hex (`"0x…"` or plain hex) or base64; `mac_len` (default 16) | The MAC. |

Notes for clients:

- **`prehashed`** is a boolean (`true`, or the text `"yes"`): `data` is then the digest
  named by `hash` and is signed or verified as it is. See
  [`POST /v1/sign`](#post-v1sign). Verify accepts it too, with the digest as `data`.
- **ECDSA signatures are `r || s`.** JOSE (`ES256`, `ES384`, `ES512`) and COSE use exactly
  this form. X.509 and CMS need the DER form `SEQUENCE { INTEGER r, INTEGER s }`: split
  the signature in two halves and encode each as an unsigned big-endian INTEGER. For
  verify, convert a DER signature back to fixed-width `r || s` first.
- **The ECDSA hash is a parameter, not a property of the key.** `ES256` is `ecdsa` with
  `hash: sha256` on a `p256` key, `ES384` is `hash: sha384` on `p384`, `ES512` is
  `hash: sha512` on `p521`.
- **RSA-PSS** as used by JOSE `PS256` and by most X.509 profiles is `hash` = `mgf_hash`
  and `salt_len` = the hash length, which are the defaults once `hash` is set.
- A provider may not offer every mechanism (a token lists what it supports). The answer is
  then `400 unsupported` or `500 pkcs11`.
- A parameter that has no default and is missing is answered with `400 param` and the name
  of the parameter; the API never asks the operator for it.
- Mechanism parameter values that are bytes (`iv`) are text in the console's input
  formats, not in the request's `encoding`.

## Client checklist

1. Let the user configure the base URL (default `http://127.0.0.1:7272`) and an optional
   API key. Send the key as `Authorization: Bearer <key>` when one is set.
2. Open a new connection per request, send `Content-Type: application/json` on `POST`,
   and wait at least 30 seconds for the response.
3. Send no `Origin` header, and connect by IP address or `localhost` when no key is used.
4. Call `GET /v1/keys`, let the user choose an entry, and keep its `ref`.
5. Send the message bytes to `POST /v1/sign` with the mechanism and the `hash` parameter
   that the target format requires, or send the digest with `prehashed: true`.
6. Convert an ECDSA signature to DER when the target format wants DER.
7. On an error, show `error.message` and `error.hint`. On `409 not_logged_in`, tell the
   user to log in at the r2 console. On `401`, ask for the API key again.

A complete exchange with `curl`:

```sh
curl -s http://127.0.0.1:7272/v1/keys

curl -s http://127.0.0.1:7272/v1/sign \
  -H 'Content-Type: application/json' \
  -d '{"key":"mem:sig","mechanism":"ecdsa","params":{"hash":"sha256"},"data":"aGVsbG8="}'

curl -s http://127.0.0.1:7272/v1/verify \
  -H 'Content-Type: application/json' \
  -d '{"key":"mem:sig","mechanism":"ecdsa","data":"aGVsbG8=","signature":"<signature from sign>"}'
```

With an API key, add `-H 'Authorization: Bearer <key>'` to each call.
