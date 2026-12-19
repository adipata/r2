# r2

r2 is an interactive cryptographic operator console written in Rust: a REPL for working
with keys and crypto operations across pluggable providers — an in-memory software
provider (always on, backed by OpenSSL) and any PKCS#11 module (HSMs, smartcards; SoftHSM2
is auto-detected). It ships as a single binary, `r2`.

This is a quick start; the full behavior, command set and configuration schema live in
[`spec.md`](spec.md).

## Install & run

Download a release archive (`r2-<version>-<target>.tar.gz`, `.zip` on Windows) for
Linux (x86_64/aarch64, glibc ≥ 2.28), macOS (x86_64/arm64/universal) or Windows (x86_64),
check it against `SHA256SUMS`, and put `r2` on your `PATH`. OpenSSL is linked in; nothing
else is needed. Or build from source (below).

On an older Linux (RHEL/CentOS 7-class, glibc 2.17 to 2.27), where the regular archive
fails with ``version `GLIBC_2.18' not found``, take
`r2-<version>-x86_64-unknown-linux-gnu.2.17.tar.gz`: the same x86_64 build, linked against
glibc 2.17.

```console
$ r2 --version
r2 0.2.0
$ r2
r2 0.2.0 — type 'help' for commands
r2>
```

(On a terminal a small plain-text ASCII-art dog is printed above the startup line; never
into a pipe.)

Flags: `--version`, `--config PATH` (explicit config file), `--debug` (debug logging,
warnings mirrored to stderr, full backtraces for unexpected errors).

On a terminal r2 uses a line editor (history, Tab completion, highlighting); with piped
stdin it reads plain lines, so scripted sessions work on every OS:

```console
$ printf 'providers\nexit\n' | r2
```

## First session

The memory provider (`mem`) works immediately, no configuration:

```text
r2> generate mem aes size=256 --label demo
r2> encrypt mem:demo gcm iv=0x000102030405060708090a0b deadbeef   # footer: "<n> bytes in <t>"
r2> encrypt mem:demo kwp --in rsa-key.p8 --out rsa-key.kwp --outformat raw   # AES-KWP wrap
r2> decrypt mem:demo kwp --in rsa-key.kwp          # unwrap; hex, base64 or a file
r2> generate mem generic size=256 --label mac     # CKK_GENERIC_SECRET (HMAC key)
r2> sign mem:mac hmac hash=sha256 deadbeef
r2> sign hsm:ca ecdsa prehashed=yes 0x2cf24d…9824   # sign a SHA-256 digest you computed
r2> random mem 32                                 # 32 bytes from the provider's RNG
r2> load mem data 48656c6c6f --label note        # CKO_DATA: opaque bytes
r2> load mem --file server.pem --format cert --label srv   # X.509 certificate
r2> keys mem                                      # every object: keys, certs, data
r2> ops mem
r2> help
r2> exit
```

Missing mechanism parameters are prompted for (`encrypt mem:demo gcm deadbeef` asks for
the IV; an empty answer there draws a random IV from the provider and prints it);
omitted data opens a paste prompt that ends with an empty line. Results show how long the
provider operation took (`in 4ms` after a result line, `<n> bytes in <t>` under a hex
result).

`kwp` is AES Key Wrap with Padding (RFC 5649, NIST SP 800-38F KWP, PKCS#11
`CKM_AES_KEY_WRAP_KWP`): `encrypt` wraps and `decrypt` unwraps data of any length under an
AES key, byte-compatible with HSMs and `openssl enc -id-aes256-wrap-pad`. It takes no IV
(the RFC fixes it), and an unwrap that fails its integrity check (wrong key, altered data)
is an error with no output. On a PKCS#11 token the mode appears in `ops` when the token
lists a KWP mechanism for encrypt/decrypt (on a Thales Luna also the vendor `CKM_AES_KWP`).

Objects are keys (AES, generic secret, RSA, EC incl. Ed25519/Ed448/X25519/X448),
certificates and data objects; `keys` lists every object a provider holds — on PKCS#11
tokens, key types r2 cannot operate on are still listed (algorithm `other`) and can be
deleted.

With SoftHSM2 installed (`brew install softhsm` / `apt install softhsm2`), a `softhsm`
provider appears automatically. The first `login softhsm` starts a one-time wizard that
creates the token directory, initializes a token (you pick the PINs), and offers to save
the provider entry to your config:

```text
r2> providers
r2> login softhsm          # first run: wizard, then PIN prompt
r2> generate softhsm aes size=256 --label mykey   # template editor opens; OK row accepts
r2> copy mem:demo softhsm
r2> key template softhsm:mykey mykey.yaml         # dump the object's attribute template
r2> logout softhsm
```

A locked or forgotten user PIN can be reset by the token's Security Officer, without
touching the keys on it (the `pkcs11-tool --login --login-type so --init-pin` equivalent):

```text
r2> init-pin prodhsm --slot 16     # prompts for the SO PIN, then the new user PIN twice
```

On HSMs with many objects, `keys` and Tab completion read a key cache that r2 loads in
the background after `login` (a spinner on the right of the prompt shows the progress).
Commands that use a key still look it up live on the token. Ctrl+G or `cache stop` stops
loading and keeps what was read; `keys` shows what is cached, then waits for the rest
(Ctrl+C stops only the wait):

```text
r2> login prodhsm --no-cache       # log in without loading the cache
r2> cache                          # state of each provider's cache
r2> cache prodhsm                  # (re)load it in the background
```

Other programs can use the keys you unlocked through a local HTTP API (list keys, sign,
verify). It is off until you start it, listens on `127.0.0.1:7272` by default, and asks
clients for a generated API key on any other address. Requests are answered while r2 waits
at its prompt, and each one shows a line above it. The API for client authors is in
[docs/api.md](docs/api.md):

```text
r2> api start                      # this machine only, no API key
r2> api start 0.0.0.0              # all interfaces; prints the API key clients must send
r2> api                            # address, key or not, requests answered
r2> api stop
```

Keys on PKCS#11 tokens go through a checklist template editor before creation — defaults
are conservative (sensitive, non-extractable); flip rows deliberately. On a terminal it is
an inline panel: ↑/↓ move, Space toggles a checkbox or edits a value (hex for bytes such as
CKA_ID, text for CKA_LABEL), `-`/`+` disable/enable a row, `a` adds an attribute from a
list filtered as you type, `:` takes a line of the typed grammar (`5=0xc0fe`, `add
CKA_X=v`), Enter on `[ OK ]` accepts, Esc cancels. Piped sessions use the typed grammar
(`3`, `5=0xc0fe`, `-7`/`+7`, `add CKA_X=v`, `ok`, `cancel`) at the `template> ` prompt.

## Configuration

Everything runs on built-in defaults without a config file. To customize, create an
`r2.yaml`; it is discovered in this order:

1. `--config PATH`
2. `$R2_CONFIG`
3. `./r2.yaml`
4. the platform user config dir: `~/.config/r2/r2.yaml` on Linux (`$XDG_CONFIG_HOME`
   honoured), `~/Library/Application Support/r2/r2.yaml` on macOS,
   `%LOCALAPPDATA%\r2\r2\r2.yaml` on Windows

Your file is deep-merged over the defaults — set only what you change (lists replace). The
most common addition is a real PKCS#11 module:

```yaml
providers:
  pkcs11:
    - name: prodhsm
      library: /usr/lib/libvendor_pkcs11.so
      token_label: PROD-TOKEN     # optional; slot: <id> also works
      cache_on_login: false       # optional; overrides `cache: {on_login: true}`
      protected: false            # optional; allows `delete` here (default true)
```

Every provider is **protected** by default: `delete` is refused until its entry sets
`protected: false` (`providers.memory.protected` for the memory provider,
`softhsm.protected` for the autodetected SoftHSM). There is no override inside r2; the
`providers` table shows which providers are protected.

On an unprotected provider, `delete <provider>:<label>` removes every object sharing that
label after one confirmation, `delete <provider>:*1024*` removes every object whose label
matches the pattern (`*` any run of characters, `?` one character) after listing them and
asking, and `delete <provider> --all` removes everything the provider holds once you type
the provider's name to confirm. Objects without a label are listed and addressed as
`<provider>::<class>` (or `<provider>:#<id>`).

`config path` and `config show --origin` inside the REPL show which file each setting
came from; `config show --defaults` prints the embedded defaults. The full schema
(templates, custom attributes, custom mechanisms) is in spec §4.8 and §7; the embedded
defaults are in [`crates/r2-config/src/defaults.yaml`](crates/r2-config/src/defaults.yaml).

## Development

The workspace pins its toolchain in `rust-toolchain.toml` (rustup installs it). Tests run
under [cargo-nextest](https://nexte.st); the [`justfile`](justfile) wraps the commands.

```console
$ cargo build --workspace
$ cargo nextest run --workspace                     # unit + integration tests
$ eval "$(scripts/softhsm-init.sh)"                 # a fresh SoftHSM2 test token…
$ cargo nextest run --workspace --features softhsm  # …for the SoftHSM suites
$ cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings
$ cargo deny check                                  # supply chain
$ cargo llvm-cov nextest --workspace --fail-under-lines 80   # coverage floor
```

See [`CLAUDE.md`](CLAUDE.md) for conventions and [`loops.md`](loops.md) for how the
implementation was decomposed.

## Building the binary

A development build is `cargo build -p r2-cli` (binary `target/debug/r2`), linking the
system OpenSSL 3. Release builds link a vendored, static OpenSSL 3 (legacy provider
compiled in, so old PKCS#12 files load anywhere):

```console
$ cargo build -p r2-cli --release --locked --features vendored-openssl
$ target/release/r2 --version
```

That needs Perl and make (Windows: Strawberry Perl and NASM, see
[Building on Windows](#building-on-windows)). The release pipeline
(`.github/workflows/release.yml`) does the same per target through
[`scripts/release/`](scripts/release): `build.sh <target-triple>` (Linux via
`cargo zigbuild` against glibc 2.28, so the binary runs on RHEL/Rocky 8-class HSM hosts;
`R2_GLIBC_BASELINE=2.17` gives the extra `x86_64-unknown-linux-gnu.2.17` archive for
RHEL/CentOS 7-class hosts),
`check-binary.sh` (static OpenSSL ≥ 3.2 with the default and legacy providers, glibc
baseline), `smoke.sh` (`--version`, a piped `help`/`providers`/`exit` session and the
legacy PKCS#12 fixtures), `package.sh` and `sha256sums.sh`. A pushed tag `v<version>`
publishes a GitHub release; a manual dispatch is a dry run.

What's in (and not in) the binary:

- The embedded `defaults.yaml` is compiled in, so the binary works with no config file.
- Vendor PKCS#11 libraries — including SoftHSM2 — are **not** bundled; they are loaded at
  runtime from the library path in your config (or the SoftHSM probe list).
- Code signing and notarization are out of scope.

Packaging decisions are documented in spec §9.

### Building on Windows

Windows has no system OpenSSL, so a plain `cargo build` fails in `openssl-sys` with
"Could not find directory of OpenSSL installation". Pick one of:

- **vcpkg** (what CI does; best for day-to-day builds, OpenSSL is built once and linked
  statically, so `r2.exe` needs no OpenSSL DLLs):

  ```bat
  git clone https://github.com/microsoft/vcpkg C:\vcpkg
  C:\vcpkg\bootstrap-vcpkg.bat
  C:\vcpkg\vcpkg install openssl:x64-windows-static-md
  setx VCPKG_ROOT C:\vcpkg
  ```

  Then, in a new terminal, `cargo build -p r2-cli`.

- **Vendored OpenSSL** (what release builds do; legacy provider included). Needs
  Strawberry Perl and NASM:

  ```bat
  winget install StrawberryPerl.StrawberryPerl
  winget install NASM.NASM
  set OPENSSL_SRC_PERL=C:\Strawberry\perl\bin\perl.exe
  set PATH=%PATH%;C:\Program Files\NASM
  cargo build -p r2-cli --features vendored-openssl
  ```

  `OPENSSL_SRC_PERL` matters: the Perl that ships with Git for Windows cannot run
  OpenSSL's `Configure`.

`cargo build`, `cargo nextest run --workspace` and `cargo clippy` work from `cmd` or
PowerShell. The `scripts/` helpers are bash, and the `--features softhsm` tests need
SoftHSM2, so run those under WSL.

## License

GPL-3.0 (see [`LICENSE`](LICENSE)).
