# ffen — フォルダ・ファイル暗号化

[한국어](README.md) | [English](README.en.md) | **日本語**

[初回利用](#初回利用) · [ビルドと起動](#ビルドと起動) · [検証・改善の記録](docs/README.ja.md)

ファイルやフォルダをローカルで暗号化するデスクトップアプリです。韓国語・英語・日本語のUIと内蔵マニュアルを備え、認証付き暗号と暗号化された鍵カタログを使用します。配布実行ファイルはGUI専用の `ffen` 一つです。

## ビルドと起動

- Rust 1.95以上と、Windows 10/11・macOS・Linuxのグラフィカルセッションが必要です。
- Linuxのビルドパッケージ: libxcb-render0-dev、libxcb-shape0-dev、libxcb-xfixes0-dev、libxkbcommon-dev libxkbcommon-x11-dev、libssl-dev、pkg-config。
- LinuxのトレイはGTKに依存せずStatusNotifierホストを使います。トレイ初期化に失敗してもウィンドウは利用できます。

```sh
cargo build --locked --release --bin ffen
cargo run --locked --release --bin ffen
```

Windowsの実行ファイルはプロジェクト内の `target/release/ffen.exe`、他のOSでは `target/release/ffen` です。ダブルクリックまたは直接起動してください。

## 主な機能

| 機能 | 内容 |
|---|---|
| 通常の `.ffen` ボールト | ファイルは個別AES-256-GCMとAESコンテナの2層、フォルダは独立XChaCha20-Poly1305外層を加えた3層 |
| 独立 `.ffenp` ファイル | 鍵カタログを使わないパスフレーズ暗号化・復号 |
| 鍵管理 | Argon2id、マスターパスワード変更、復旧キー更新、新しいデータ鍵での再暗号化 |
| 復元・管理 | 全体/選択復元、プレビュー、検索・並べ替え、パス再関連付け、記録削除、完全整合性検証 |
| 元データ処理 | 保持・毎回確認・ゴミ箱・完全削除・安全削除、変更された元データの削除阻止 |
| 自動処理 | 安定性確認後のフォルダ監視、下位フォルダ・既存ファイル処理オプション |
| 保護・バックアップ | 即時/アイドルロック、中止、非公開復旧シート、認証済みバックアップ取込、自動20世代保持 |

## 初回利用

1. GUIで強力で固有のマスターパスワードを設定し、復旧キーをオフラインで保存します。
2. 出力フォルダと元データ処理方針を選び、ファイルやフォルダをドロップします。
3. 暗号化された鍵カタログと復旧キーを別々にバックアップし、実際の復元を試します。

`.ffen` には対応する `keystore.ffen.db` またはバックアップと、マスターパスワード/復旧キーが必要です。復旧キーだけでは紛失したカタログを再作成できません。`.ffenp` にはそのパスフレーズが必要です。旧 `.evault` 拡張子は非対応です。

Windowsでは鍵カタログはユーザー別のローカルアプリデータ、出力はユーザーの `ffen_vaults` が既定です。実際のパスはGUIに表示します。パスワード・復旧キー変更は現在のカタログに適用され、過去のバックアップの認証情報は有効な場合があります。流出したデータ鍵は再暗号化で置き換えてください。

バックアップ取込は、ロック画面に **そのバックアップのマスターパスワード** を入力してから実行します。認証後、既存カタログを固有名の非公開 `keystore_before_import_…` コピーに保存して置き換えます。鍵を結合する機能ではないため、必要なボールトの復元まで以前のコピーを保持します。

## 安全性と処理方式

### 形式と検証

- `.ffen` v1と `FFENP1` のバイナリ形式は維持します。内容・名前・空フォルダ・更新時刻・Unix所有者実行ビットを保持し、復元権限は非公開にします。ACL・所有権・xattr・作成時刻・ハードリンク関係を含む完全バックアップではありません。
- 公開前に内部の鍵・AEAD・ファイルID・サイズ・SHA-256を検証し、保存済みカタログも再認証します。検証は復元とコードを共有しますが、ファイル平文をディスクに保存しません。暗号化中間コンテナやmanifestは所有者専用の一時領域を使用する場合があります。
- 実際の復元は非公開stagingで検証し、完成出力を一度同期して公開します。既存宛先を上書き・結合しません。元データ削除前には内容変更も再確認します。
- NTFS名前付きストリーム、非互換名、Unicode/大文字小文字衝突、シンボリックリンク・junction、非対応種類を拒否します。安全削除は複数ハードリンクを拒否します。
### リソース制限

- カタログ64 MiB、manifest32 MiB、論理archive1 TiB、パス深度128要素が上限です。容量・検証失敗時には既存鍵と元データを保持します。カタログが満杯なら別のカタログを使います。
- 既定KDF上限は256 MiB・6反復・4 laneで、プロセス内の導出を直列化します。上限を超える古い独自設定ファイルは、元の信頼できるツールによる別途復旧が必要です。
### ロック・監視・削除

- ロックはUIを直ちに隠し、協調的中止を要求します。KDF・ファイルシステム・安全削除の呼出しは即時停止できない場合があります。アプリバッファを消去してもOS・ライブラリのコピー、paging・dumpの消去は保証しません。
- 監視キュー超過時は監視を止め、元データを保持します。負荷を減らし、既存ファイル処理を有効にして再開します。予約設定watch_extra_dirs/watch_ignore_patterns/watch_ignore_hiddenは有効なフィルタではありません。
- 乱数・ゼロ上書きはSSD・snapshot・バックアップの物理消去を保証しません。通常のエラー・中止では一時ファイルを削除し、強制終了後のマーカー付き作業領域は同じルートの次回利用時に削除します。

## 開発・配布

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --all-targets
cargo check --locked --no-default-features --lib
cargo deny check advisories bans licenses sources
cargo run --locked --bin ffen -- --smoke-test
```

単体・統合・変異テストと合成fixtureはリポジトリに含め、CIでも実行します。[検証・改善の記録](docs/README.ja.md)に問題・修正根拠・測定方法・未検証範囲をまとめています。smokeは分離した保存先で実際のウィンドウを開閉します。

合成互換性fixtureの公開パスワードは `tests/fixtures/README.md` に記載しています。実データには使わないでください。

`src`・`vendor`・Cargoファイルはビルドソース、`.github` と `scripts` はGitHub検査・リリース用です。リリースはCI成功後、GUI一つとSHA-256、元の依存関係・フォント通知をまとめます。Windows署名はWINDOWS_SIGN_CERT_BASE64/WINDOWS_SIGN_CERT_PASSWORD、macOS署名はMACOS_SIGN_CERT_BASE64/MACOS_SIGN_CERT_PASSWORD/MACOS_SIGN_IDENTITY、公証はMACOS_NOTARY_KEY_BASE64/MACOS_NOTARY_KEY_ID/MACOS_NOTARY_ISSUERで任意に有効化します。認証情報がなければ未署名です。

アプリはMITライセンスです。Linuxトレイのksni 0.3.8はzbus 6互換パッチを含みUnlicenseを維持します。再配布時はOFL-1.1・Ubuntu-font-1.0など、元の依存関係・フォント通知を保持してください。脆弱性は公開Issueではなく、リポジトリのGitHub Security Advisoriesで非公開報告してください。
