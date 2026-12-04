# 検証・改善の記録

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md)

2026-12-04の内部レビューと改善過程を説明します。AIを利用したソースレビューとローカル検査であり、独立した外部セキュリティ監査や安全性認証ではありません。

## 読む順序

1. [修正前の監査](reports/01-initial-audit.ko.md)
2. [セキュリティ修正と回帰検査](reports/02-remediation.ko.md)
3. [GUI専用の最適化](reports/03-optimization.ko.md)

## 現在の状態

CLIと `.evault` の対応を削除しました。`.ffen` v1と `.ffenp` の互換性を維持しています。公開準備で単体・統合・変異テストと合成fixtureをリポジトリに戻し、CIに接続しました。テストはリリース実行ファイルに含まれません。

## 検証と限界

最適化時のWindows検査はGUI構成117件、コア構成94件が成功しました。以下のコマンドで現在のチェックアウトを検査できます。条件付きテストのため件数はOSによって異なります。Linux/macOSの実機動作、電源断・ディスク障害注入、実証明書での署名はローカルで未検証です。依存関係の脆弱性0件は検査時点の結果です。

## 性能測定

2,000ファイル（2,137,600 bytes）を旧版・新版で交互に3回測定しました。既定test profileの中央値は暗号化9.642 → 6.535秒（32.2%短縮）、復元3.805 → 2.204秒（42.1%短縮）でした。KDFは計測外です。リリースGUI全体のベンチマークではなく、機器と処理内容で結果は異なります。

## 公開資料と再現

詳細レポートは当時の韓国語記録です。その後の変更はこの案内とGit履歴を優先してください。実ユーザーデータ・鍵・証明書、生ログ・ビルドキャッシュは含みません。fixtureは公開テストパスワードを使う合成データです。

## 検査の実行

公開準備後、WindowsでGUI構成117件・コア構成94件が再度成功しました。書式・静的検査と文書内のローカルリンクも確認しました。

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --all-targets
cargo test --locked --lib bench_encrypt_2000_small_files -- --ignored --nocapture
```
