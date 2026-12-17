# RStd POLICY

**日本語**
- 外部クレートに依存しない(std のみ)。既存クレートと同じ lib 名にして `xxx = { package = "rstd-xxx", git = "https://github.com/aon-co-jp/RStd" }` で差し替えられる形にする。
- 暗号は外部監査が無いので、公開された試験ベクトル(FIPS・RFC)で一致を確かめたものだけを入れる。確かめられないものは未実装と明記する。秘密データで表を引く実装(ソフトウェア AES など)は避ける。
- 暗号部品は `rstd-crypto` に1つだけ置き、各 crate はそれを使う(重複実装しない)。公式ベクトルが無い組み立て(openssh の chacha など)は、確かめた部品の上に作り、その旨を明記する。
- 乱数(ノンス・鍵)は毎回 OS から取り、プロセス内に状態を持たない(fork でノンスが重ならないように)。
- 元のクレートとの出力比較試験を書く。元のクレートは比較専用の dev-dependency としてだけ使い、通常の依存には入れない(rstd-url は url 2.5.8 と比較)。
- SSH はホスト鍵を必ず known_hosts と照合する。検証なしで受け入れる仕組みは作らない。相互接続は本物の OpenSSH(127.0.0.1、使い捨て鍵)で実測する。作業の区切りごとに OpenSSH の最新リリース・SSH の脆弱性・RFC/draft を日英で調べ、出典と取り入れた点を PORTING に記録する(外部コードは写さない)。
- 実測(`cargo test`)してから「完了」と書く。秘密は書かない。`.tmp-*` は add しない。
- push 前に `git fetch` して origin/main に rebase する(複数セッションが workspace の members を編集する)。
- 例外として自前の RJSON(`default-features = false`、依存ゼロ)だけは依存してよい。rstd-jsonschema は serde_json を使わず RJSON の `LightValue` を使う。API は jsonschema と同じ形ではないので差し替えは PORTING の対応表で行う。扱えない正規表現や外部 `$ref` は黙って通さず、スキーマ読み込み時にエラーにする。
- 他実装や仕様を調べたら、出典 URL と取り入れた点・理由を PORTING に日英で残す。外部のコードは写さず、ライセンスを確かめる。
- README・CLAUDE・PORTING・POLICY は日英で更新する。

**English**
- No external crates (std only). Use the same lib name as the crate being replaced so `xxx = { package = "rstd-xxx", git = "https://github.com/aon-co-jp/RStd" }` is a drop-in swap.
- Crypto has no external audit: ship only primitives verified against published test vectors (FIPS/RFC); otherwise state it is unimplemented. Avoid secret-indexed table lookups (e.g. software AES).
- Keep crypto primitives in `rstd-crypto` only and reuse them (no duplicates). Constructions without official vectors (e.g. OpenSSH ChaCha) are built on verified parts and documented as such.
- Randomness (nonces, keys) comes from the OS every time, with no in-process state, so forks never reuse nonces.
- Write output-comparison tests against the original crate, pulled in only as a dev-dependency for comparison, never as a normal dependency (rstd-url compares with url 2.5.8).
- Exception: our own RJSON (`default-features = false`, dependency-free) is allowed. rstd-jsonschema uses RJSON `LightValue`, never serde_json. Its API is not jsonschema-shaped, so migrate with the table in PORTING. Unsupported regex syntax and external `$ref` fail at schema load time instead of passing silently.
- When researching other implementations or the spec, record source URLs and what was adopted and why in PORTING (ja/en). Never copy external code; check licences.
- SSH host keys are always checked against known_hosts; never add an accept-anything path. Interop is measured against real OpenSSH on 127.0.0.1 with throwaway keys. At each milestone, research the latest OpenSSH releases, SSH vulnerabilities and RFCs/drafts (JP/EN) and log sources and what was adopted in PORTING (no copied code).
- Run `cargo test` before claiming done. Never commit secrets. Never add `.tmp-*`.
- `git fetch` and rebase onto origin/main before pushing (several sessions edit workspace members).
- Keep README, CLAUDE, PORTING and POLICY updated in Japanese and English.

## Versionless API の方針 / Versionless API policy (2026-11-25)
**日本語**: このリポジトリのAPIは **Versionless**(URL・パッケージ名に `v1` 等を付けず、互換性を壊さず足すだけで進化させる)。欄は足すだけ・足す欄は省略可能・知らない欄は無視・名前変更は新名を足して旧を非推奨に(期限は既定で6か月以上、使用0を確認してから削除)・enumは未知の値を許容・安全上の緊急修正は例外。既存の `.v1` は呼び出し側を壊さないよう当面残し、版なしの別名を追加して段階的に畳む。詳細・出典は [`runo/API-POLICY.md`](https://github.com/aon-co-jp/runo/blob/main/API-POLICY.md) 末尾。適用はこれから順に行う。
**English**: This repository's APIs are **Versionless**: no `v1` in URLs or package names; evolve by adding only, without breaking compatibility. Only add fields, new fields are optional, ignore unknown fields, rename by adding the new name and deprecating the old (default deadline 6 months or more, remove only after confirming zero use), tolerate unknown enum values, emergency security fixes are the exception. Existing `.v1` names stay for now so callers do not break; a versionless alias is added and `.v1` is retired in stages. Details and sources: the end of [`runo/API-POLICY.md`](https://github.com/aon-co-jp/runo/blob/main/API-POLICY.md). Rollout is step by step.

## API 方針: REST 全廃・gRPC / Connect へ
**日本語**: このリポジトリでは **REST API を新規に作らない**。ブラウザ・`curl` から呼ぶ API は **Connect の単純呼び出し**(`POST /<パッケージ>.<Service>/<Method>`、`content-type: application/json`)、サービス間は **gRPC / gRPC-web**。GraphQL は読み取り専用。既存の REST は触るときに移し、移したら旧経路は消す。JSON は RJSON(`from_str_secure` / `parse_secure`)で読む。例外は相手の規格が形を決めるもの(ACME、OAuth/OIDC のコールバック、第三者の Webhook、ヘルスチェック、静的ファイル、OTLP)のみ。迷ったら Connect。正本は [`runo/API-POLICY.md`](https://github.com/aon-co-jp/runo/blob/main/API-POLICY.md)。
**English**: This repository **does not add new REST APIs**. APIs called from browsers or `curl` use **Connect unary calls** (`POST /<package>.<Service>/<Method>`, `content-type: application/json`); service-to-service calls use **gRPC / gRPC-web**. GraphQL is read-only. Existing REST is migrated when touched and the old route is removed. Read JSON with RJSON (`from_str_secure` / `parse_secure`). Exceptions are only shapes dictated by someone else's standard (ACME, OAuth/OIDC callbacks, third-party webhooks, health checks, static files, OTLP). When in doubt, use Connect. Source of truth: the link above.

## 完成まで作り切る方針 / Finish everything policy (2026-11-27)
**日本語**: 全リポジトリで、**未確認は自動で確認し、未実施は実施し、未了は完成させる**(確認を求めず進める)。使用頻度が低いと判断される機能や、**1から作り直す大規模開発になる内容でも、やめずに最後まで開発・TEST・DEBUGする**(別の方式で済ませない、後回しにしない)。進め方: 調査(英語・日本語の検索とGitHub) → 設計 → 実装 → 実機/実データで確認 → 失敗は原因を直して再試験 → README・CLAUDE・PORTING・POLICY を日英で更新 → push。「できた」と書くのは実測した範囲だけ、確認できなかった所は「未確認」と正直に書く。例外(確認を取る): 元に戻せない削除、秘密の公開、所有者の認証・決済・実機操作が要るもの、利用者のシステム設定の変更。
**English**: In every repository, **verify what is unverified, do what is not yet done, and finish what is unfinished** automatically, without asking. Even features that look rarely used, or work that means **a large rewrite from scratch, are developed, tested and debugged to the end** (no substituting another approach, no postponing). Method: research (English and Japanese search plus GitHub) -> design -> implement -> verify on real devices or data -> fix causes and retest on failure -> update README, CLAUDE, PORTING and POLICY in Japanese and English -> push. Write "done" only for what was measured, and say "unverified" honestly for the rest. Exceptions that still need confirmation: irreversible deletions, publishing secrets, anything needing the owner's authentication, payment or real-device actions, and changes to the user's system settings.
## サーバー側の決まり / Server-side rules (2026-12-11)
- **日本語**: rstd-ssh のサーバー側は「認証前は認証以外を受けない」「exec・shell・転送は出さない」「署名方式は要求と一致必須」「チャネル数・溜め込み量に上限」を守る。SFTP は必ずルート配下に閉じ込める。根拠は PORTING.md の調査記録 2026-12-11。
- **English**: The rstd-ssh server accepts nothing but auth before authentication, offers no exec, shell or forwarding, requires the signature algorithm to match the request, and caps channels and queued output. SFTP is always confined to its root. Reasons: PORTING.md research log 2026-12-11.

## 秘密鍵ファイルの扱い / Private key files (2026-12-11)
**日本語**: パスフレーズは呼び出し側がファイルか環境変数から渡し、誤りの文言やログに出さない。導出した鍵は使い終えたら 0 で上書きする。認証付き暗号(GCM・ChaCha20-Poly1305)はタグを定数時間で照合してから復号する。弱い形式(DES-EDE3-CBC・PBES1)は読まず、`ssh-keygen -p` での作り直しを案内する。試験用の鍵は使い捨てで、パスフレーズは試験コードに書いた固定の文字列だけ。
**English**: Callers pass the passphrase from a file or environment variable; it never appears in errors or logs. Derived keys are zeroed after use. Authenticated ciphers (GCM, ChaCha20-Poly1305) check the tag in constant time before decrypting. Weak formats (DES-EDE3-CBC, PBES1) are not read; the error points to re-encrypting with `ssh-keygen -p`. Test keys are throwaway, with only the fixed passphrase written in the test code.

## RStd — acceptance criteria / 判定基準

Document unsupported patterns and test downstream callers before claiming compatibility.

未対応のパターンを明記し、互換性を示す前に利用側でも検証します。

## RStd — design review / 設計審査

Require an initialization and ownership argument for every raw copy. Benchmark before introducing unsafe code.

生ポインターのコピーには初期化と所有権の根拠を示し、unsafe 導入前に性能を測定します。

Prefer safe slices. Document allocation bounds, alignment, initialized length, overlap and ownership before any unsafe access.

安全なスライスを優先し、unsafe 操作の前に確保範囲、整列、初期化済みの長さ、領域の重複、所有権を明記します。

## Open choice / 未決の選択肢

Safe slices simplify ownership checks. MaybeUninit may avoid redundant initialization but adds partial-write obligations.

安全なスライスは所有権の検証が容易です。MaybeUninit は重複初期化を省ける場合がありますが、部分書き込みの管理が必要です。

Keep the current default until the trial in PORTING.md records benefits, costs and a rollback path. / PORTING.md の試行で利点、費用、戻し方を記録するまでは現行の既定値を維持します。
