# RStd POLICY

**日本語**
- 外部クレートに依存しない(std のみ)。既存クレートと同じ lib 名にして `xxx = { package = "rstd-xxx", git = "https://github.com/aon-co-jp/RStd" }` で差し替えられる形にする。
- 暗号は外部監査が無いので、公開された試験ベクトル(FIPS・RFC)で一致を確かめたものだけを入れる。確かめられないものは未実装と明記する。秘密データで表を引く実装(ソフトウェア AES など)は避ける。
- 暗号部品は `rstd-crypto` に1つだけ置き、各 crate はそれを使う(重複実装しない)。公式ベクトルが無い組み立て(openssh の chacha など)は、確かめた部品の上に作り、その旨を明記する。
- 乱数(ノンス・鍵)は毎回 OS から取り、プロセス内に状態を持たない(fork でノンスが重ならないように)。
- 元のクレートとの出力比較試験を書く。元のクレートは比較専用の dev-dependency としてだけ使い、通常の依存には入れない(rstd-url は url 2.5.8 と比較)。
- SSH はホスト鍵を必ず known_hosts と照合する。検証なしで受け入れる仕組みは作らない。相互接続は本物の OpenSSH(127.0.0.1、使い捨て鍵)で実測する。
- 実測(`cargo test`)してから「完了」と書く。秘密は書かない。`.tmp-*` は add しない。
- push 前に `git fetch` して origin/main に rebase する(複数セッションが workspace の members を編集する)。
- 例外として自前の RJSON(`default-features = false`、依存ゼロ)だけは依存してよい。rstd-jsonschema は serde_json を使わず RJSON の `LightValue` を使う。API は jsonschema と同じ形ではないので差し替えは PORTING の対応表で行う。扱えない正規表現や外部 `$ref` は黙って通さず、スキーマ読み込み時にエラーにする。
- README・CLAUDE・PORTING・POLICY は日英で更新する。

**English**
- No external crates (std only). Use the same lib name as the crate being replaced so `xxx = { package = "rstd-xxx", git = "https://github.com/aon-co-jp/RStd" }` is a drop-in swap.
- Crypto has no external audit: ship only primitives verified against published test vectors (FIPS/RFC); otherwise state it is unimplemented. Avoid secret-indexed table lookups (e.g. software AES).
- Keep crypto primitives in `rstd-crypto` only and reuse them (no duplicates). Constructions without official vectors (e.g. OpenSSH ChaCha) are built on verified parts and documented as such.
- Randomness (nonces, keys) comes from the OS every time, with no in-process state, so forks never reuse nonces.
- Write output-comparison tests against the original crate, pulled in only as a dev-dependency for comparison, never as a normal dependency (rstd-url compares with url 2.5.8).
- Exception: our own RJSON (`default-features = false`, dependency-free) is allowed. rstd-jsonschema uses RJSON `LightValue`, never serde_json. Its API is not jsonschema-shaped, so migrate with the table in PORTING. Unsupported regex syntax and external `$ref` fail at schema load time instead of passing silently.
- SSH host keys are always checked against known_hosts; never add an accept-anything path. Interop is measured against real OpenSSH on 127.0.0.1 with throwaway keys.
- Run `cargo test` before claiming done. Never commit secrets. Never add `.tmp-*`.
- `git fetch` and rebase onto origin/main before pushing (several sessions edit workspace members).
- Keep README, CLAUDE, PORTING and POLICY updated in Japanese and English.
