# RStd

**日本語**: aon-co-jp の全リポジトリで使う基本部品(url・cookie・walkdir・jsonschema・SSH など)を、外部依存なしの Rust で作り直して1か所にまとめるリポジトリです。目的は、外部の部品の脆弱性通知とメジャー更新に振り回されないことです。JSON は既存の [RJSON](https://github.com/aon-co-jp/RJSON) を使います。

- `rstd-walk`(済): walkdir 互換のディレクトリ走査。依存ゼロ。`walkdir = { package = "rstd-walk", git = "https://github.com/aon-co-jp/RStd" }` と書けば、`walkdir::WalkDir` を使う既存コードはそのまま動きます。既定ではシンボリックリンクをたどりません。試験3件。
- 予定: url、cookie、jsonschema、SSH(暗号は外部監査が無いので特に慎重に試験する)。

**English**: RStd rebuilds the basic building blocks used across aon-co-jp (url, cookie, walkdir, jsonschema, SSH and so on) in dependency-free Rust, in one place, so the repositories stop chasing third-party advisories and major bumps. JSON stays in [RJSON](https://github.com/aon-co-jp/RJSON).

- `rstd-walk` (done): walkdir-compatible directory walker with no dependencies; with `walkdir = { package = "rstd-walk", git = "https://github.com/aon-co-jp/RStd" }` existing `walkdir::WalkDir` code compiles unchanged. Symlinks are not followed by default. 3 tests.
- Planned: url, cookie, jsonschema, SSH (no external audit for crypto, so it needs especially careful testing).
