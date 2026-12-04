//! Multi-language User Manual ("사용 설명서" / "User Manual" / "使い方ガイド") tab for `ffen`.

use std::path::Path;

use egui::{Color32, CornerRadius, Frame, RichText, Stroke};

use crate::ui::fonts::ThemePalette;
use crate::ui::i18n::{tr, Language};

/// Renders the scrollable localized User Manual content inside the active `egui::Ui`.
pub fn render_manual_tab(
    ui: &mut egui::Ui,
    keystore_path: &Path,
    output_dir: &Path,
    lang: Language,
) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    // Intro banner
    Frame::new()
        .fill(if pal.dark {
            Color32::from_rgb(16, 36, 44)
        } else {
            Color32::from_rgb(240, 253, 250)
        })
        .stroke(Stroke::new(1.0_f32, pal.accent))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "ffen 사용 설명서",
                        "ffen User Manual",
                        "ffen 使い方ガイド",
                    ))
                    .size(18.0)
                    .strong()
                    .color(pal.accent),
                );
                ui.add_space(6.0);
                manual_badge(
                    ui,
                    tr(
                        lang,
                        "중첩 암호화 볼트",
                        "Nested Encryption Vault",
                        "多層暗号化ボルト",
                    ),
                    if pal.dark {
                        Color32::from_rgb(19, 78, 74)
                    } else {
                        Color32::from_rgb(204, 251, 241)
                    },
                    Color32::from_rgb(94, 234, 212),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr(
                    lang,
                    "ffen은 로컬 파일과 폴더를 다중 계층 AEAD 암호화로 보호하고, 자동 키 관리(KMS)와 무결성 검증을 제공하는 데스크톱 보안 볼트 도구입니다.",
                    "ffen protects local files and folders with multi-layer AEAD encryption, automatic key management (KMS), and full integrity verification.",
                    "ffenはローカルのファイルやフォルダを多層AEAD暗号化で保護し、自動鍵管理(KMS)と整合性検証を提供するデスクトップセキュリティボールトです。",
                ))
                .size(12.5)
                .color(Color32::from_rgb(203, 213, 225)),
            );
        });

    ui.add_space(10.0);

    ui.label(tr(lang,
        "지원 범위: 파일 내용·이름·빈 폴더, 수정 시각과 소유자 실행 비트입니다. ACL·소유권·xattr·생성 시각·하드링크 관계가 필요하면 원본을 유지하세요. 전체 검증은 파일 평문을 디스크에 쓰지 않으며 자동 백업은 최근 20세대를 보관합니다.",
        "Supported content: file bytes, names, empty folders, modification time and the owner-executable bit. Keep originals if ACLs, ownership, xattrs, creation times or hardlink relationships matter. Full verification does not save file plaintext to disk; automatic backups retain 20 generations.",
        "対応範囲はファイル内容・名前・空フォルダ、更新時刻と所有者実行ビットです。ACL・所有権・xattr・作成時刻・ハードリンク関係が必要なら元データを保持してください。完全検証ではファイル平文をディスクに保存せず、自動バックアップは最新20世代を保持します。"));

    // 1. Overview & Nested Encryption
    manual_card(
        ui,
        tr(
            lang,
            "1. 앱 소개 & 중첩 암호화 구조",
            "1. Overview & Nested Encryption",
            "1. 概要と多層入れ子暗号化構造",
        ),
        tr(
            lang,
            "보안 아키텍처",
            "Security Architecture",
            "セキュリティ構造",
        ),
        |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "ffen은 암호화 대상(단일 파일 / 폴더)에 따라 자동으로 다중 암호화 계층을 적용하며, 모든 결과물은 단일 볼트 파일(.ffen)로 저장됩니다.",
                    "ffen automatically applies multi-layer encryption based on the target (single file vs. folder) and outputs a single .ffen vault file.",
                    "ffenは対象（単一ファイル／フォルダ）に応じて自動的に多層暗号化を適用し、すべて単一の .ffen ボールトファイルとして保存します。",
                ))
                .size(12.5)
                .color(Color32::from_rgb(203, 213, 225)),
            );
            ui.add_space(8.0);

            sub_box(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    manual_badge(
                        ui,
                        tr(
                            lang,
                            "단일 파일 · 2중 암호화",
                            "Single File · 2-Layer",
                            "単一ファイル・2重暗号化",
                        ),
                        Color32::from_rgb(19, 78, 74),
                        Color32::from_rgb(94, 234, 212),
                    );
                    ui.label(
                        RichText::new("AES-256-GCM  →  Container AES-256-GCM")
                            .monospace()
                            .size(12.0)
                            .color(Color32::from_rgb(226, 232, 240)),
                    );
                });
                ui.add_space(3.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "원본 파일을 개별 키(AES-256-GCM)로 먼저 암호화한 뒤, 메타데이터와 함께 컨테이너(AES-256-GCM)로 한 번 더 감싸 .ffen 파일로 저장합니다.",
                        "Encrypts the file with a unique AES-256-GCM key, then wraps it with its manifest inside an AES-256-GCM container (.ffen).",
                        "元ファイルを個別の鍵(AES-256-GCM)で暗号化し、マニフェストと共にコンテナ(AES-256-GCM)でさらに包んで .ffen に保存します。",
                    ))
                    .size(12.0)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
            });

            ui.add_space(6.0);

            sub_box(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    manual_badge(
                        ui,
                        tr(
                            lang,
                            "폴더 · 3중 중첩 암호화",
                            "Folder · 3-Layer Nested",
                            "フォルダ・3重入れ子暗号化",
                        ),
                        Color32::from_rgb(49, 46, 129),
                        Color32::from_rgb(165, 180, 252),
                    );
                    ui.label(
                        RichText::new(
                            "Per-file AES-256-GCM  →  Container AES-256-GCM  →  Outer XChaCha20-Poly1305",
                        )
                        .monospace()
                        .size(12.0)
                        .color(Color32::from_rgb(226, 232, 240)),
                    );
                });
                ui.add_space(3.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "폴더 내부의 모든 파일에 고유한 랜덤 키를 부여해 병렬로 AES-256-GCM 암호화하고, 폴더 컨테이너(AES-256-GCM)로 묶은 뒤 최외곽을 XChaCha20-Poly1305 래퍼로 한 번 더 감쌉니다.",
                        "Encrypts every file in parallel with its own random AES-256-GCM key, packs them into an AES-256-GCM container, and wraps the outer layer with XChaCha20-Poly1305.",
                        "フォルダ内の全ファイルを固有のランダム鍵で並列AES-256-GCM暗号化し、コンテナ(AES-256-GCM)にまとめた上で最外層をXChaCha20-Poly1305で保護します。",
                    ))
                    .size(12.0)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
            });

            ui.add_space(6.0);
            bullet(
                ui,
                tr(lang, "출력 확장자 (.ffen)", "Output Extension (.ffen)", "出力拡張子 (.ffen)"),
                tr(
                    lang,
                    "암호화된 볼트는 .ffen 확장자로 생성하고 엽니다. 독립 파일 암호화에는 .ffenp 형식을 사용합니다.",
                    "Encrypted vaults are created and opened as .ffen files. Independent file encryption uses .ffenp.",
                    "暗号化ボールトは .ffen ファイルとして作成・開封します。独立ファイルの暗号化には .ffenp を使用します。",
                ),
            );
        },
    );

    ui.add_space(10.0);

    // 2. Master Password & Recovery Key
    manual_card(
        ui,
        tr(
            lang,
            "2. 마스터 비밀번호 & 복구 키 관리",
            "2. Master Password & Recovery Key",
            "2. マスターパスワードとリカバリーキー管理",
        ),
        tr(
            lang,
            "KMS · 메모리 보안",
            "KMS · Memory Security",
            "KMS・メモリ保護",
        ),
        |ui| {
            bullet(
                ui,
                tr(lang, "최초 설정 및 복구 키 백업", "Initial Setup & Backup", "初期設定とバックアップ"),
                tr(
                    lang,
                    "앱 최초 실행 시 마스터 비밀번호를 설정하면 1회성 256비트 복구 키가 표시됩니다. 비밀번호 분실 시 유일한 복구 수단이므로 안전한 곳에 반드시 백업하세요.",
                    "On first launch, setting a master password generates a one-time 256-bit Recovery Key. Back it up safely — it is the only way to reset a forgotten password.",
                    "初回起動時にマスターパスワードを設定すると256ビットのリカバリーキーが1回だけ表示されます。パスワード忘失時の唯一の復旧手段のため必ず保管してください。",
                ),
            );
            bullet(
                ui,
                tr(lang, "비밀번호 재설정 및 복구 키 재발급", "Reset & Key Rotation", "パスワード再設定・キー再発行"),
                tr(
                    lang,
                    "잠금 화면의 '복구 키로 비밀번호 재설정'으로 비밀번호를 재설정할 수 있으며, '설정 / 보안' 탭에서 언제든 새 복구 키를 재발급(기존 키 무효화)할 수 있습니다.",
                    "Use 'Reset Password with Recovery Key' on the lock screen to recover access, or rotate to a brand-new Recovery Key anytime in the Settings / Security tab.",
                    "ロック画面からリカバリーキーでパスワードを再設定でき、「設定 / セキュリティ」タブからいつでも新しいリカバリーキーを再発行（旧キーは無効化）できます。",
                ),
            );
            bullet(
                ui,
                tr(lang, "자동 키 관리 및 zeroize 소거", "Auto KMS & Zeroize", "自動鍵管理とzeroize消去"),
                tr(
                    lang,
                    "앱이 소유한 키 버퍼는 잠금·종료 시 zeroize로 소거합니다. 작업 취소에는 시간이 걸릴 수 있으며 라이브러리·OS의 사본과 페이징까지 소거를 보장하지는 않습니다.",
                    "App-owned key buffers are zeroized on lock and exit. Cancellation may take time; library/OS copies and paging cannot be guaranteed erased.",
                    "アプリが所有する鍵バッファはロック・終了時にzeroizeで消去します。中止には時間がかかる場合があり、ライブラリやOSのコピー・ページングの消去は保証できません。",
                ),
            );
        },
    );

    ui.add_space(10.0);

    // 3. Encryption & Original Deletion
    manual_card(
        ui,
        tr(
            lang,
            "3. 파일·폴더 암호화 & 원본 삭제",
            "3. Encrypting Files/Folders & Original Deletion",
            "3. ファイル・フォルダ暗号化と元ファイル削除",
        ),
        tr(
            lang,
            "암호화 워크플로",
            "Encryption Workflow",
            "暗号化ワークフロー",
        ),
        |ui| {
            bullet(
                ui,
                tr(lang, "드래그 앤 드롭 또는 버튼 선택", "Drag & Drop or Picker", "ドラッグ＆ドロップ／選択ボタン"),
                tr(
                    lang,
                    "파일이나 폴더를 창에 끌어다 놓거나 '파일 선택 암호화' / '폴더 선택 암호화' 버튼으로 암호화를 시작하세요.",
                    "Drop files or folders onto the window, or use 'Encrypt Files' / 'Encrypt Folder' in the workspace tab.",
                    "ファイルやフォルダをウィンドウにドロップするか、「ファイルを選択して暗号化」／「フォルダを選択して暗号化」ボタンから開始できます。",
                ),
            );
            path_callout(
                ui,
                tr(
                    lang,
                    "현재 설정된 출력 폴더",
                    "Current Output Folder",
                    "現在の出力フォルダ",
                ),
                output_dir,
            );
            ui.add_space(6.0);
            bullet(
                ui,
                tr(lang, "암호화 후 원본 처리 방식", "Post-Encryption Original Policy", "暗号化後の元ファイル処理"),
                tr(
                    lang,
                    "'매번 물어보기', '검증 후 휴지통으로 이동', '검증 후 완전히 삭제', '검증 후 보안 삭제(덮어쓰기)' 중 선택할 수 있습니다. '매번 물어보기' 상태에서는 무결성 검증 완료 후 2단계 확인 창이 표시됩니다(Esc 지원).",
                    "Choose between 'Ask every time', 'Move to Recycle Bin', 'Delete permanently', or 'Secure wipe (overwrite)'. In 'Ask every time' mode, a 2-step confirmation dialog appears after verification (Esc supported).",
                    "「毎回確認する」「ゴミ箱へ移動」「完全に削除」「完全消去（上書き）」から選択できます。「毎回確認する」では整合性検証後に2段階確認ダイアログが表示されます（Esc対応）。",
                ),
            );
            bullet(
                ui,
                tr(lang, "보안 삭제 (덮어쓰기) 안내", "Secure Wipe Note", "完全消去（上書き）について"),
                tr(
                    lang,
                    "보안 삭제는 삭제 전 난수와 0으로 덮어써 복구를 어렵게 합니다. 단, SSD는 웨어 레벨링 특성상 물리 블록의 완전 소거가 100% 보장되지 않을 수 있습니다.",
                    "Secure wipe overwrites file bytes with random data and zeros before unlinking. Note that SSD wear-leveling may retain physical blocks outside OS control.",
                    "完全消去は削除前に乱数と0で上書きします。ただしSSDはウェアレベリングの特性上、物理ブロックの完全消去が100%保証されない場合があります。",
                ),
            );
        },
    );

    ui.add_space(10.0);

    // 4. Decryption, Preview & Vault Management
    manual_card(
        ui,
        tr(
            lang,
            "4. 복호화 · 미리보기(부분 복호화) · 볼트 관리",
            "4. Decryption, Preview & Vault Management",
            "4. 復号・プレビュー（部分復号）・ボールト管理",
        ),
        tr(
            lang,
            "원본 복원 · 목록 관리",
            "Restore & Manage",
            "復元・一覧管理",
        ),
        |ui| {
            bullet(
                ui,
                tr(lang, ".ffen 드래그 앤 드롭 / 버튼 복호화", "Full Decryption", "全体復号"),
                tr(
                    lang,
                    ".ffen 파일을 창에 드롭하거나 볼트 목록의 '복호화' 버튼으로 출력 폴더에 원본을 복원할 수 있습니다.",
                    "Drop a .ffen file onto the window or click 'Decrypt' in the Vault List to restore plaintext to the output folder.",
                    ".ffen ファイルをドロップするか、ボールト一覧の「復号」ボタンで出力フォルダに復元できます。",
                ),
            );
            bullet(
                ui,
                tr(lang, "미리보기 & 선택 항목 복호화", "Preview & Partial Decrypt", "プレビュー＆選択復号"),
                tr(
                    lang,
                    "볼트 목록의 '미리보기'를 누르면 전체를 풀지 않고 내부 파일 목록을 확인해 원하는 파일만 체크해 복호화할 수 있습니다.",
                    "Click 'Preview' on any vault to inspect its file list and decrypt only the specific files you check.",
                    "ボールト一覧の「プレビュー」から内部ファイル一覧を確認し、チェックしたファイルだけを部分復号できます。",
                ),
            );
            bullet(
                ui,
                tr(lang, "경로 재지정 & 볼트 삭제", "Relink & Delete Vault", "パス再指定＆ボールト削除"),
                tr(
                    lang,
                    "이동된 볼트는 '경로 재지정'으로 다시 연결할 수 있으며, '삭제' 시 Keystore 기록만 지우거나 .ffen 파일까지 함께(휴지통/완전 삭제) 제거할 수 있습니다.",
                    "Use 'Relink' if a .ffen file moved. Clicking 'Delete' lets you remove only the Keystore record or also delete the .ffen file (Recycle Bin or permanent).",
                    "移動したファイルは「パス再指定」で再接続できます。「削除」ではキー記録のみ削除するか、.ffen ファイルも一緒に削除（ゴミ箱／完全削除）するか選べます。",
                ),
            );
        },
    );

    ui.add_space(10.0);

    // 5. Watch Folder
    manual_card(
        ui,
        tr(
            lang,
            "5. 감시 폴더 (Watch Folder) 자동 암호화",
            "5. Watch Folder Auto-Encryption",
            "5. 監視フォルダ (Watch Folder) 自動暗号化",
        ),
        tr(
            lang,
            "실시간 자동화",
            "Real-Time Automation",
            "リアルタイム自動化",
        ),
        |ui| {
            bullet(
                ui,
                tr(lang, "감시 옵션 설정", "Watch Options", "監視オプション"),
                tr(
                    lang,
                    "감시 폴더를 지정하고 원본 처리 방식(보존/휴지통/완전 삭제/보안 삭제), '하위 폴더 포함 감시', '시작 시 기존 파일 일괄 암호화' 옵션을 선택한 뒤 '감시 시작'을 누르세요.",
                    "Pick a folder, choose the post-encryption original action, and optionally enable recursive watching or encrypting existing files on start.",
                    "監視フォルダを指定し、元ファイル処理方式・サブフォルダ監視・開始時の既存ファイル一括暗号化を設定して「監視開始」を押します。",
                ),
            );
        },
    );

    ui.add_space(10.0);

    // 6. Settings, Auto-Backup & Windows Defender
    manual_card(
        ui,
        tr(
            lang,
            "6. 설정 / 보안 · 자동 백업 · 문제 해결",
            "6. Settings, Auto-Backup & Troubleshooting",
            "6. 設定・自動バックアップ・トラブルシューティング",
        ),
        tr(
            lang,
            "운영 및 보안",
            "Operations & Security",
            "運用とセキュリティ",
        ),
        |ui| {
            bullet(
                ui,
                tr(lang, "Keystore 수동/자동 백업", "Manual & Auto Backup", "手動／自動バックアップ"),
                tr(
                    lang,
                    "'설정 / 보안' 탭에서 수동 백업을 내보내거나 'Keystore 자동 백업 폴더'를 지정해 변경 시마다 자동 갱신할 수 있습니다.",
                    "Export a manual backup or configure an Auto-Backup Folder in Settings / Security so keystore_auto_backup.ffen.db updates automatically on every change.",
                    "「設定 / セキュリティ」タブで手動バックアップをエクスポートしたり、自動バックアップフォルダを指定して変更ごとに自動更新できます。",
                ),
            );
            bullet(
                ui,
                tr(lang, "언어 설정 (한국어 / English / 日本語)", "Language Switching", "言語設定"),
                tr(
                    lang,
                    "상단 '언어' 탭 또는 잠금 화면 우측 상단에서 언제든 한국어·영어·일본어로 즉시 전환할 수 있으며 설정이 자동 저장됩니다.",
                    "Switch between Korean, English, and Japanese anytime from the Language tab or the top-right selector on the lock screen.",
                    "上部の「言語」タブまたはロック画面右上からいつでも韓国語・英語・日本語を切り替えられ、設定は自動保存されます。",
                ),
            );
            path_callout(
                ui,
                tr(
                    lang,
                    "현재 Keystore 경로",
                    "Current Keystore Path",
                    "現在のKeystoreパス",
                ),
                keystore_path,
            );
            ui.add_space(6.0);

            Frame::new()
                .fill(Color32::from_rgb(42, 32, 16))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(180, 120, 32)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Windows Defender '제어된 폴더 액세스' 안내",
                            "Windows Defender 'Controlled Folder Access' Tip",
                            "Windows Defender「コントロールされたフォルダーアクセス」について",
                        ))
                        .size(12.5)
                        .strong()
                        .color(Color32::from_rgb(251, 191, 36)),
                    );
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Windows 보안의 '제어된 폴더 액세스' 기능이 켜져 있으면 문서/바탕 화면/사진 폴더 쓰기가 차단될 수 있습니다. 기본 출력 폴더(ffen_vaults)를 사용하거나 Windows 보안에서 ffen.exe를 허용 목록에 추가하세요.",
                            "If Controlled Folder Access is enabled in Windows Security, writing to Documents/Desktop/Pictures may be blocked. Use the default ffen_vaults folder or allow ffen.exe in Windows Security.",
                            "Windowsセキュリティの「コントロールされたフォルダーアクセス」が有効な場合、ドキュメント等への書き込みがブロックされることがあります。既定の ffen_vaults フォルダを使用するか、ffen.exe を許可アプリに追加してください。",
                        ))
                        .size(12.0)
                        .color(Color32::from_rgb(253, 230, 138)),
                    );
                });
        },
    );

    ui.add_space(8.0);
}

fn manual_card(
    ui: &mut egui::Ui,
    title: &str,
    tag: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    Frame::new()
        .fill(pal.card_bg)
        .stroke(Stroke::new(1.0_f32, pal.card_stroke))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(14.5)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.add_space(6.0);
                manual_badge(ui, tag, pal.inset_bg, pal.text_muted);
            });
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            add_contents(ui);
        });
}

fn sub_box(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    Frame::new()
        .fill(pal.inset_bg)
        .stroke(Stroke::new(1.0_f32, pal.card_stroke))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn path_callout(ui: &mut egui::Ui, label: &str, path: &Path) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    ui.add_space(4.0);
    Frame::new()
        .fill(pal.inset_bg)
        .stroke(Stroke::new(1.0_f32, pal.card_stroke))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("{label}:"))
                        .size(11.5)
                        .strong()
                        .color(pal.accent),
                );
                ui.label(
                    RichText::new(path.display().to_string())
                        .monospace()
                        .size(11.5)
                        .color(pal.text_primary),
                );
            });
        });
}

fn bullet(ui: &mut egui::Ui, heading: &str, body: &str) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("•").size(13.0).strong().color(pal.accent));
        ui.label(
            RichText::new(format!("{heading}:"))
                .size(12.5)
                .strong()
                .color(pal.text_primary),
        );
        ui.label(RichText::new(body).size(12.5).color(pal.text_secondary));
    });
    ui.add_space(4.0);
}

fn manual_badge(ui: &mut egui::Ui, text: &str, fill: Color32, text_color: Color32) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, text_color.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(text_color));
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn render_manual_tab_renders_cleanly_for_all_languages() {
        let ctx = egui::Context::default();
        let keystore = PathBuf::from("/tmp/ffen/keystore.ffen.db");
        let output = PathBuf::from("/tmp/ffen/vaults");

        for lang in [Language::Korean, Language::English, Language::Japanese] {
            let mut output_frame = ctx.run_ui(egui::RawInput::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    render_manual_tab(ui, &keystore, &output, lang);
                });
            });
            output_frame.textures_delta.clear();
            assert!(
                !output_frame.shapes.is_empty(),
                "manual tab should produce rendered shapes for {lang:?}"
            );
        }
    }
}
