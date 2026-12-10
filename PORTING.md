# RStd

**日本語**: aon-co-jp の全リポジトリで使う基本部品(url・cookie・walkdir・jsonschema・SSH など)を、外部依存なしの Rust で作り直して1か所にまとめるリポジトリです。目的は、外部の部品の脆弱性通知とメジャー更新に振り回されないことです。JSON は既存の [RJSON](https://github.com/aon-co-jp/RJSON) を使います。

- `rstd-walk`(済): walkdir 互換のディレクトリ走査。依存ゼロ。`walkdir = { package = "rstd-walk", git = "https://github.com/aon-co-jp/RStd" }` と書けば、`walkdir::WalkDir` を使う既存コードはそのまま動きます。既定ではシンボリックリンクをたどりません。試験3件。
- `rstd-cookie`(済): cookie 互換(lib 名 `cookie`)。依存ゼロ。`cookie = { package = "rstd-cookie", git = "https://github.com/aon-co-jp/RStd" }` で差し替え。`Cookie::new`・`parse`・`parse_encoded`・`split_parse`・`build`/`CookieBuilder`・各属性・`Display`・`CookieJar`(add/add_original/get/remove/delta/iter)・`Key`・`signed`/`private` を用意し、RFC 6265 に沿って解析・出力。署名は HMAC-SHA256(RFC 4231 の試験ベクトルで確認、名前も MAC に含む)。暗号化は ChaCha20-Poly1305(RFC 8439 の試験ベクトルで確認)で、ノンスは毎回 OS の乱数(Windows は BCryptGenRandom、Unix は /dev/urandom)から取るので fork でも重ならない(RUSTSEC-2026-0594 対策)。`cookie` との違い: 時刻は `time` でなく `std::time`(`Max-Age` は `Duration`、`Expires` は `SystemTime`)、private は AES-256-GCM でなく ChaCha20-Poly1305 なので `cookie` クレートが書いた private クッキーとは互換が無い(署名つきは同じ形式)。`Key::derive_from` の出力も `cookie` とは異なる。暗号は外部監査を受けていない(暗号部品は rstd-crypto に移した)。試験7件(暗号の試験は rstd-crypto 側)。
- `rstd-url`(済): url クレート互換の URL 解析(WHATWG 仕様)。依存ゼロ。`url = { package = "rstd-url", git = "https://github.com/aon-co-jp/RStd" }` と書けば `url::Url` を使う既存コードがそのまま動きます。対応: `Url::parse`・`join`・`parse_with_params`・`scheme`・`username`・`password`・`host`・`host_str`・`domain`・`port`・`port_or_known_default`・`path`・`path_segments`・`query`・`query_pairs`・`query_pairs_mut`・`fragment`・`origin`・`as_str`・`Display`・`set_scheme/host/ip_host/port/username/password/path/query/fragment`、`url::form_urlencoded`。百分率符号化、IPv4(16進・8進・短縮形)、IPv6(圧縮・IPv4埋め込み)、IDNA は小文字化・全角変換・punycode のみ(UTS46 の完全な対応表は持たない)。再帰を使わないので、入れ子の `blob:` で `origin()` がスタック溢れする問題(RUSTSEC-2026-0592)は起きません。試験8件: url 2.5.8 との出力比較(正常約70件・異常18件・相対解決38件・setter 100件)、WHATWG の代表例、`blob:` 5000段の入れ子。url クレートは比較用の dev-dependency としてだけ使います。
- `rstd-crypto`(済): 依存ゼロの暗号部品をまとめた共通 crate。SHA-256/512、HMAC-SHA256/512、HKDF-SHA256、ChaCha20・Poly1305・ChaCha20-Poly1305(RFC 8439)、chacha20-poly1305@openssh.com、X25519(RFC 7748)、Ed25519(RFC 8032)、表引きなしの定数時間 AES-128/256 と AES-CTR(FIPS 197・SP 800-38A のベクトルで確認、数 MB/s と遅め。rstd-ssh への組み込みは未了)、base64、OS 乱数。FIPS 180・RFC 4231・5869・7748(1000回反復を含む)・8032・8439 の公式試験ベクトルすべてと一致を確認。秘密に関わる処理は分岐なし・定数時間の比較。rstd-cookie と rstd-ssh はこれを共有する。外部監査は受けていない。試験17件。
- `rstd-ssh`(SSH-2 クライアント、依存は rstd-crypto のみ): バージョン交換・KEXINIT・curve25519-sha256 鍵交換(OpenSSH の strict KEX で Terrapin 対策)・ssh-ed25519 ホスト鍵の検証・chacha20-poly1305@openssh.com・公開鍵認証(ssh-ed25519、暗号化されていない openssh-key-v1 秘密鍵)・セッションチャネル(exec・サブシステム、ウィンドウ制御あり)・SFTP v3 の最小限(read/write/read_dir/metadata/create_dir/remove)。ホスト鍵は known_hosts と必ず照合し、未知の鍵・違う鍵・@revoked は接続を拒否する(全受け入れの仕組みは用意しない)。API は russh に寄せた同期版(`client::connect(Arc<Config>, addr, handler)`・`Handler::check_server_key`・`authenticate_publickey`・`channel_open_session`・`Channel::exec`/`wait` → `ChannelMsg`)。WSL の OpenSSH 9.6p1 sshd(127.0.0.1、使い捨て鍵、`scripts/wsl-sshd-test.sh`)と相互接続して実測: exec・終了コード・標準エラー、6MB の出力と 3MB の入力(ウィンドウ制御)、未知・不一致のホスト鍵の拒否、誤った利用者鍵の拒否、SFTP の 200KB 往復・一覧・削除。試験10件(相互接続5件は `RSTD_SSH_TEST_DIR` を設定したときだけ動く)。未対応: 鍵の再交換(rekey)、AES、RSA/ECDSA 鍵、パスワード認証、ハッシュ化された known_hosts、ポート転送、サーバー側。
- `rstd-base64`(済): base64 0.22 互換(lib 名 `base64`)。依存ゼロ。`base64 = { package = "rstd-base64", git = "https://github.com/aon-co-jp/RStd" }` で差し替え(0.22・0.23 の engine API を使うコードはそのまま動く)。`Engine`(encode・encode_string・encode_slice・decode・decode_vec・decode_slice・decode_slice_unchecked)、`engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD, PAD, NO_PAD}`、`GeneralPurposeConfig`・`DecodePaddingMode`、`alphabet`(STANDARD・URL_SAFE・CRYPT・BCRYPT・IMAP_MUTF7・BIN_HEX・`Alphabet::new`)、`prelude`、`encoded_len`・`decoded_len_estimate`。エラーの種類と位置は base64 0.22.1 と同じ。非対応: `display`・`read`・`write`。試験4件: base64 0.22.1 との比較(28通りの engine で長さ0〜199の encode、約34万回の decode を正常・異常とも照合、出力先が小さい場合も含む)、RFC 4648 の試験ベクトル。e-gov で置き換え済み。
- 予定: rstd-ssh の rekey、定数時間の AES-CTR、必要ならサーバー側。

**English**: RStd rebuilds the basic building blocks used across aon-co-jp (url, cookie, walkdir, jsonschema, SSH and so on) in dependency-free Rust, in one place, so the repositories stop chasing third-party advisories and major bumps. JSON stays in [RJSON](https://github.com/aon-co-jp/RJSON).

- `rstd-walk` (done): walkdir-compatible directory walker with no dependencies; with `walkdir = { package = "rstd-walk", git = "https://github.com/aon-co-jp/RStd" }` existing `walkdir::WalkDir` code compiles unchanged. Symlinks are not followed by default. 3 tests.
- `rstd-cookie` (done): cookie-compatible (lib name `cookie`), no dependencies; swap in with `cookie = { package = "rstd-cookie", git = "https://github.com/aon-co-jp/RStd" }`. Provides `Cookie::new`/`parse`/`parse_encoded`/`split_parse`, `build`/`CookieBuilder`, all attributes, `Display`, `CookieJar` (add/add_original/get/remove/delta/iter), `Key`, `signed`/`private`, parsing and serialising per RFC 6265. Signing is HMAC-SHA256 (checked against RFC 4231 vectors; the name is bound into the MAC). Encryption is ChaCha20-Poly1305 (checked against RFC 8439 vectors) with a fresh nonce from the OS RNG for every cookie (BCryptGenRandom / /dev/urandom), so forks cannot reuse nonces (RUSTSEC-2026-0594). Differences from `cookie`: `std::time` instead of `time` (`Duration` for Max-Age, `SystemTime` for Expires); private cookies use ChaCha20-Poly1305 instead of AES-256-GCM, so they are not interchangeable with private cookies written by the `cookie` crate (signed cookies use the same format); `Key::derive_from` output differs. The crypto has no external audit (primitives now live in rstd-crypto). 7 tests (crypto vectors are in rstd-crypto).
- `rstd-url` (done): WHATWG URL parser compatible with the common `url` crate API, no dependencies; with `url = { package = "rstd-url", git = "https://github.com/aon-co-jp/RStd" }` existing `url::Url` code compiles unchanged. Covers parse/join/parse_with_params, all getters listed above, query_pairs(_mut), origin, the main setters and `url::form_urlencoded`. Percent-encoding, IPv4 (hex/octal/short forms), IPv6 (compression, embedded IPv4); IDNA is limited to case folding, full-width mapping and punycode (no full UTS46 table). Nothing recurses, so nested `blob:` cannot overflow the stack in `origin()` (RUSTSEC-2026-0592). 8 tests: output compared with url 2.5.8 (~70 valid, 18 invalid, 38 relative, 100 setter calls), WHATWG examples, and a 5000-deep `blob:` nest. The url crate is a dev-dependency used only for comparison.
- `rstd-crypto` (done): shared dependency-free crypto primitives: SHA-256/512, HMAC-SHA256/512, HKDF-SHA256, ChaCha20, Poly1305, ChaCha20-Poly1305 (RFC 8439), chacha20-poly1305@openssh.com, X25519 (RFC 7748), Ed25519 (RFC 8032), table-free constant-time AES-128/256 and AES-CTR (FIPS 197 / SP 800-38A vectors; a few MB/s; not yet wired into rstd-ssh), base64, OS randomness. Matches every official vector used from FIPS 180, RFC 4231, 5869, 7748 (incl. 1000 iterations), 8032 and 8439. Secret-dependent code is branch-free with constant-time comparison. Shared by rstd-cookie and rstd-ssh. Not externally audited. 17 tests.
- `rstd-ssh` (SSH-2 client, depends only on rstd-crypto): version exchange, KEXINIT, curve25519-sha256 kex with OpenSSH strict KEX (Terrapin countermeasure), ssh-ed25519 host key verification, chacha20-poly1305@openssh.com, public-key auth (ssh-ed25519, unencrypted openssh-key-v1 keys), session channels (exec, subsystems, flow-control windows), minimal SFTP v3 (read/write/read_dir/metadata/create_dir/remove). Host keys are always checked against known_hosts; unknown, changed or @revoked keys refuse the connection (there is no accept-all handler). API is a synchronous take on russh (`client::connect(Arc<Config>, addr, handler)`, `Handler::check_server_key`, `authenticate_publickey`, `channel_open_session`, `Channel::exec`/`wait` -> `ChannelMsg`). Measured against WSL OpenSSH 9.6p1 sshd (127.0.0.1, throwaway keys, `scripts/wsl-sshd-test.sh`): exec with exit status and stderr, 6 MB output / 3 MB input through windows, unknown and mismatched host keys refused, wrong user key refused, SFTP 200 KB round trip, listing, removal. 10 tests (the 5 interop tests run only when `RSTD_SSH_TEST_DIR` is set). Not supported: re-keying, AES, RSA/ECDSA keys, password auth, hashed known_hosts, port forwarding, server side.
- `rstd-base64` (done): base64 0.22-compatible (lib name `base64`), no dependencies; swap in with `base64 = { package = "rstd-base64", git = "https://github.com/aon-co-jp/RStd" }` (code using the 0.22/0.23 engine API compiles unchanged). `Engine` (encode, encode_string, encode_slice, decode, decode_vec, decode_slice, decode_slice_unchecked), `engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD, PAD, NO_PAD}`, `GeneralPurposeConfig`, `DecodePaddingMode`, `alphabet` (STANDARD, URL_SAFE, CRYPT, BCRYPT, IMAP_MUTF7, BIN_HEX, `Alphabet::new`), `prelude`, `encoded_len`, `decoded_len_estimate`. Error kinds and offsets match base64 0.22.1. Not provided: `display`, `read`, `write`. 4 tests: compared with base64 0.22.1 (encode of lengths 0-199 on 28 engines, ~340k decodes checked for both success and error, including too-small output slices) plus RFC 4648 vectors. Already swapped in e-gov.
- Planned: rstd-ssh re-keying, constant-time AES-CTR, server side if needed.

方針は POLICY.md / See POLICY.md for the rules.

## jsonschema → rstd-jsonschema

**日本語**: `jsonschema = "0.6x"` を `rstd-jsonschema = { git = "https://github.com/aon-co-jp/RStd" }` に替えます。値の型は serde_json ではなく RJSON の `LightValue` です。serde_json の値を持っているなら `rstd_jsonschema::parse_light(&value.to_string())` で変換します。対応: `jsonschema::validator_for(&s)?` → `Validator::new(&s)?`、`v.is_valid(&x)` → 同じ、`v.iter_errors(&x)` → `v.validate(&x)` の `Err(Vec<ValidationError>)`(`instance_path`・`schema_path`・`message` は文字列)。`format`・外部 `$ref`・`unevaluated*` に頼るスキーマは移せません(外部 `$ref` は読み込み時にエラー)。

**English**: Replace `jsonschema = "0.6x"` with `rstd-jsonschema = { git = "https://github.com/aon-co-jp/RStd" }`. Values are RJSON `LightValue`, not serde_json; convert a serde_json value with `rstd_jsonschema::parse_light(&value.to_string())`. Mapping: `jsonschema::validator_for(&s)?` → `Validator::new(&s)?`, `v.is_valid(&x)` → same, `v.iter_errors(&x)` → `v.validate(&x)` returning `Err(Vec<ValidationError>)` (`instance_path`, `schema_path`, `message` are strings). Schemas relying on `format`, external `$ref` or `unevaluated*` cannot move (external `$ref` fails at load time).

## 直接依存の集計 / Direct dependency tally (2026-12-10)

**日本語**: F:\ の手元リポジトリ(作業用の `_*`・`target` を除く)の Cargo.toml 305 個で、小さめのクレートを直接依存に持つリポジトリの数を数えました。上から順に依存ゼロの互換部品にしていきます。済: base64 → rstd-base64(url・cookie・walkdir・jsonschema は先に済)。

**English**: Count of local repositories on F:\ (305 Cargo.toml files, excluding `_*` scratch folders and `target`) that list each small crate as a direct dependency. Dependency-free replacements are built from the top. Done: base64 → rstd-base64 (url, cookie, walkdir, jsonschema were done earlier).

| crate | repos | 
|---|---|
| anyhow | 43 |
| sha2 | 39 |
| bytes | 31 |
| rand | 31 |
| thiserror | 28 |
| chrono | 23 |
| tempfile | 19 |
| sha1 | 19 |
| base64 | 18 (done / 済) |
| regex | 18 |
| toml | 17 |
| hmac | 16 |
| uuid | 15 |
| zip | 9 |
| once_cell | 7 |
| flate2 | 7 |
| hex | 6 |
| lazy_static | 4 |
| rand_core, dirs, semver, getrandom | 2 each |
| glob, blake3 | 1 each |
