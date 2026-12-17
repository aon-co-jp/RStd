# RStd — Codex / ChatGPT

## Working in RStd

Read [POLICY.md](POLICY.md) and the relevant section of [PORTING.md](PORTING.md). Treat historical handoff messages as context.

Compare `rstd-regex` with `regex` 1.x on empty matches, Unicode text and capture groups. Check byte offsets as well as matched text.

Document unsupported patterns and test downstream callers before claiming compatibility.

空一致、Unicode 文字列、キャプチャグループについて `rstd-regex` と `regex` 1.x を比較します。一致文字列とバイト位置を確認します。

未対応のパターンを明記し、互換性を示す前に利用側でも検証します。

Keep API changes backward compatible and versionless. Do not introduce REST. Report checks run and checks skipped. Keep existing translations aligned. Ask before adding README.japan.md.

## RStd — proposal review / 設計案の確認

Require an initialization and ownership argument for every raw copy. Benchmark before introducing unsafe code.

生ポインターのコピーには初期化と所有権の根拠を示し、unsafe 導入前に性能を測定します。

Check [PORTING.md](PORTING.md) and [POLICY.md](POLICY.md). Keep proposals separate from measured results. / 設計案と実測結果を区別します。 Maintain existing README translations together. / 既存の各言語版 README を同期します。

[RStd](MEMORY.md)
