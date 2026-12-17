# Rust memory review / Rust メモリ操作の確認

## Operation choice / 操作の選択

| C intent | Safe Rust | Raw alternative | Contract / 条件 |
| --- | --- | --- | --- |
| memcpy | `copy_from_slice` | `ptr::copy_nonoverlapping` | Equal slice lengths, Copy elements, disjoint ranges / 同じ長さ、Copy 型、重複なし |
| memmove | `copy_within` | `ptr::copy` | Overlap allowed, both ranges in bounds / 重複可、両範囲が境界内 |
| memset | `fill` | `ptr::write_bytes` | Typed values versus a repeated byte / 値の充填とバイト反復を区別 |
| memcmp | `[u8]::cmp` | — | Lexicographic ordering. Equality alone uses `==` / 辞書順。等価判定だけなら `==` |

Raw counts are in elements of T. Check multiplication overflow, alignment, allocation bounds, access permissions and aliasing. Bitwise copying an owning value can cause a double drop. Byte ordering of an integer differs from numeric ordering. No particular machine instruction or constant-time behavior is guaranteed.

生ポインター操作の個数は T の要素数です。乗算のオーバーフロー、アラインメント、確保範囲、アクセス権、別名参照の条件を確認します。所有権のある値をビット単位で複製すると二重解放の危険があります。整数のバイト順と数値順は異なる場合があります。特定の機械命令への変換や定数時間動作は保証されません。

```rust
let mut data = [1u8, 2, 3, 4];
data.copy_within(0..3, 1);
assert_eq!(data, [1, 1, 2, 3]);
let mut words = [0u32; 2];
words.fill(1);
assert_eq!(words, [1, 1]);
assert_ne!(words[0], u32::from_ne_bytes([1; 4]));
```

## Initialization and FFI / 初期化と FFI

Use `MaybeUninit<T>`, `Box::new_uninit` or `Vec::spare_capacity_mut` for staged writes only when justified. Track the initialized prefix. Before `assume_init`, prove that every required field holds a valid value. Before increasing vector length, verify the producer honored capacity and initialized every added element. On failure drop only initialized owners. Reject an invalid foreign length before creating a slice. Even an empty Rust slice needs a non-null aligned pointer.

段階的な書き込みが必要な場合だけ未初期化領域を使い、先頭から初期化済みの個数を追跡します。初期化完了とみなす前に全フィールドの値が有効であることを確認します。ベクターの長さを増やす前に書き込み側が容量を守り、追加要素をすべて初期化したことを確認します。失敗時は初期化した所有値だけを破棄します。外部の不正な長さはスライス生成前に拒否します。空の Rust スライスにも非 null で整列したポインターが必要です。

Use `mem::take` for a default replacement, `mem::replace` for a supplied replacement and `mem::swap` to exchange values. `NonNull<T>` excludes null but can dangle. `Option<NonNull<T>>` shares its size and alignment. Neither proves a lifetime.

既定値と交換する場合は take、指定値なら replace、2つの値の交換なら swap を使います。NonNull は null を除外しても参照先の生存を保証しません。Option で包んでもサイズとアラインメントは同じです。

## Binary formats / バイナリ形式

`repr(C)` can include padding. `repr(transparent)` preserves the underlying field layout under its representation rules. Neither establishes wire compatibility. For bytemuck, distinguish `Zeroable` from `Pod` and use fallible casts on external slices. For zerocopy choose `TryFromBytes` when bit patterns need validation, `FromBytes` for unrestricted patterns and `IntoBytes` for output. Specify byte order, size, alignment and lifetime. Test truncated records, misalignment and both byte orders before measuring throughput.

C 互換配置にはパディングがあり得ます。透過表現は規則に従って内部フィールドの配置を保ちます。どちらも通信形式の互換性までは保証しません。bytemuck ではゼロ値の有効性と Pod の条件を区別し、外部スライスには失敗を返せる変換を使います。zerocopy ではビット列の検査が必要なら TryFromBytes、任意のビット列が有効なら FromBytes、出力には IntoBytes を検討します。バイト順、サイズ、整列、寿命を明示し、欠損、位置ずれ、両方のバイト順を試してから速度を測ります。

[Slice](https://doc.rust-lang.org/std/primitive.slice.html) · [Raw copy](https://doc.rust-lang.org/std/ptr/fn.copy_nonoverlapping.html) · [Byte fill](https://doc.rust-lang.org/std/ptr/fn.write_bytes.html) · [MaybeUninit](https://doc.rust-lang.org/std/mem/union.MaybeUninit.html) · [NonNull](https://doc.rust-lang.org/std/ptr/struct.NonNull.html) · [FFI slices](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html) · [Pod](https://docs.rs/bytemuck/latest/bytemuck/trait.Pod.html) · [zerocopy](https://github.com/google/zerocopy/blob/main/zerocopy/README.md)

## Open choice / 未決の選択肢

Safe slices simplify ownership checks. MaybeUninit may avoid redundant initialization but adds partial-write obligations.

安全なスライスは所有権の検証が容易です。MaybeUninit は重複初期化を省ける場合がありますが、部分書き込みの管理が必要です。

**Trial proposal / 試行案**

Keep slices by default. Consider uninitialized storage only with a measured gain and verified failure cleanup.

スライスを基本とし、性能改善を実測して失敗時の後始末を検証できた箇所だけ未初期化領域を検討します。
