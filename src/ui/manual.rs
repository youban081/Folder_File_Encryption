//! Korean User Manual ("사용 설명서") tab for `ffen`.

use std::path::Path;

use egui::{Color32, CornerRadius, Frame, RichText, Stroke};

/// Renders the scrollable Korean User Manual content inside the active `egui::Ui`.
pub fn render_manual_tab(ui: &mut egui::Ui, keystore_path: &Path, output_dir: &Path) {
    // Intro banner
    Frame::new()
        .fill(Color32::from_rgb(16, 36, 44))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 212, 191)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("ffen 사용 설명서")
                        .size(18.0)
                        .strong()
                        .color(Color32::from_rgb(94, 234, 212)),
                );
                ui.add_space(6.0);
                manual_badge(
                    ui,
                    "중첩 암호화 볼트",
                    Color32::from_rgb(19, 78, 74),
                    Color32::from_rgb(94, 234, 212),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "ffen은 로컬 파일과 폴더를 다중 계층 AEAD 암호화로 보호하고, 자동 키 관리(KMS)와 무결성 검증을 제공하는 데스크톱 보안 볼트 도구입니다.",
                )
                .size(12.5)
                .color(Color32::from_rgb(203, 213, 225)),
            );
        });

    ui.add_space(10.0);

    // 1. 앱 소개 & 중첩 암호화 구조
    manual_card(ui, "1. 앱 소개 & 중첩 암호화 구조", "보안 아키텍처", |ui| {
        ui.label(
            RichText::new(
                "ffen은 암호화 대상(단일 파일 / 폴더)에 따라 자동으로 다중 암호화 계층을 적용하며, 모든 결과물은 단일 볼트 파일(.ffen)로 저장됩니다.",
            )
            .size(12.5)
            .color(Color32::from_rgb(203, 213, 225)),
        );
        ui.add_space(8.0);

        sub_box(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                manual_badge(
                    ui,
                    "단일 파일 · 2중 암호화",
                    Color32::from_rgb(19, 78, 74),
                    Color32::from_rgb(94, 234, 212),
                );
                ui.label(
                    RichText::new("AES-256-GCM  →  폴더 컨테이너 AES-256-GCM")
                        .monospace()
                        .size(12.0)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
            });
            ui.add_space(3.0);
            ui.label(
                RichText::new(
                    "원본 파일을 개별 키(AES-256-GCM)로 먼저 암호화한 뒤, 메타데이터와 함께 컨테이너(AES-256-GCM)로 한 번 더 감싸 .ffen 파일로 저장합니다.",
                )
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
        });

        ui.add_space(6.0);

        sub_box(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                manual_badge(
                    ui,
                    "폴더 · 3중 중첩 암호화",
                    Color32::from_rgb(49, 46, 129),
                    Color32::from_rgb(165, 180, 252),
                );
                ui.label(
                    RichText::new(
                        "파일별 병렬 AES-256-GCM  →  폴더 컨테이너 AES-256-GCM  →  외부 래퍼 XChaCha20-Poly1305",
                    )
                    .monospace()
                    .size(12.0)
                    .color(Color32::from_rgb(226, 232, 240)),
                );
            });
            ui.add_space(3.0);
            ui.label(
                RichText::new(
                    "폴더 내부의 모든 파일에 고유한 랜덤 키를 부여해 병렬로 AES-256-GCM 암호화하고, 폴더 컨테이너(AES-256-GCM)로 묶은 뒤 최외곽을 XChaCha20-Poly1305 래퍼로 한 번 더 감쌉니다.",
                )
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
        });

        ui.add_space(6.0);
        bullet(
            ui,
            "출력 확장자 (.ffen)",
            "암호화된 볼트는 모두 .ffen 확장자로 생성됩니다. 기존 .evault 볼트 파일의 복호화도 함께 지원합니다.",
        );
    });

    ui.add_space(10.0);

    // 2. 마스터 비밀번호 & 복구 키 관리
    manual_card(ui, "2. 마스터 비밀번호 & 복구 키 관리", "KMS · 메모리 보안", |ui| {
        bullet(
            ui,
            "최초 설정",
            "앱을 처음 실행하면 마스터 비밀번호를 설정해 로컬 Keystore를 생성합니다. 생성 직후 1회성 복구 키(Recovery Key)가 화면에 표시됩니다.",
        );
        bullet(
            ui,
            "복구 키 백업 필수",
            "복구 키는 최초 생성 시 한 번만 표시됩니다. 비밀번호를 잊어버렸을 때 볼트를 복구할 수 있는 유일한 수단이므로 종이·오프라인 저장소·암호 관리자 등 안전한 곳에 반드시 백업하세요.",
        );
        bullet(
            ui,
            "비밀번호 재설정 방법",
            "잠금 화면에서 '복구 키로 비밀번호 재설정' 탭(옵션)을 선택한 뒤, 백업해 둔 복구 키와 새 마스터 비밀번호를 입력하면 기존 볼트 키를 유지한 채 비밀번호를 변경할 수 있습니다.",
        );
        bullet(
            ui,
            "자동 키 관리(KMS) 및 zeroize 메모리 소거",
            "파일·컨테이너·외부 래퍼의 개별 암호화 키는 앱이 자동으로 생성·관리하므로 사용자가 외울 필요가 없습니다. '지금 잠금', 자동 잠금, 또는 앱 종료 시 메모리에 올라간 모든 키는 zeroize로 즉시 0으로 덮어써 안전하게 소거됩니다.",
        );
    });

    ui.add_space(10.0);

    // 3. 파일·폴더 암호화 방법
    manual_card(ui, "3. 파일·폴더 암호화 방법", "암호화 워크플로", |ui| {
        bullet(
            ui,
            "드래그 앤 드롭",
            "암호화할 파일이나 폴더를 창 위로 끌어다 놓으면 즉시 암호화가 시작됩니다. 여러 파일을 한 번에 드롭할 수도 있습니다.",
        );
        bullet(
            ui,
            "버튼으로 선택",
            "'암호화 / 볼트' 탭의 '파일 선택 암호화' 또는 '폴더 선택 암호화' 버튼을 눌러 대상을 직접 선택할 수 있습니다.",
        );
        bullet(
            ui,
            "출력 폴더 설정",
            "'출력 폴더 변경...' 버튼으로 .ffen 볼트가 저장될 폴더를 변경할 수 있습니다.",
        );
        path_callout(ui, "현재 설정된 출력 폴더", output_dir);
        ui.add_space(6.0);
        bullet(
            ui,
            "암호화 후 원본 처리 방식",
            "'암호화 후 원본 처리' 선택에서 '매번 물어보기', '검증 후 휴지통으로 이동', '검증 후 완전히 삭제', '검증 후 보안 삭제 (덮어쓰기)' 중 원하는 정책을 설정할 수 있습니다. '매번 물어보기' 상태에서는 암호화와 AEAD+SHA-256 무결성 검증이 완료된 뒤 2단계 확인 창이 표시되며, Esc 키로 닫거나 이전 단계로 돌아갈 수 있습니다.",
        );
        bullet(
            ui,
            "보안 삭제 (덮어쓰기) 안내",
            "보안 삭제는 파일을 삭제하기 전 난수와 0으로 덮어써 복구를 어렵게 합니다. 단, SSD는 웨어 레벨링(Wear-leveling) 특성상 물리 블록의 완전 소거가 100% 보장되지 않을 수 있습니다.",
        );
        bullet(
            ui,
            "작업 취소 버튼",
            "암호화 또는 복호화가 진행되는 동안 진행률 표시줄 옆의 '취소' 버튼을 누르면 안전하게 작업을 중단합니다. 취소 시 불완전한 출력 파일은 정리되고 원본은 보존됩니다.",
        );
    });

    ui.add_space(10.0);

    // 4. 복호화 방법
    manual_card(ui, "4. 복호화 방법 & 볼트 관리", "원본 복원 · 목록 관리", |ui| {
        bullet(
            ui,
            ".ffen 드래그 앤 드롭",
            ".ffen 파일을 앱 창에 드래그 앤 드롭하면 암호화 볼트로 자동 인식하여 현재 출력 폴더에 원본을 복호화합니다.",
        );
        bullet(
            ui,
            "'.ffen 복호화' 버튼",
            "'암호화 / 볼트' 탭의 '.ffen 복호화' 버튼을 클릭해 복호화할 .ffen 파일을 선택할 수 있습니다.",
        );
        bullet(
            ui,
            "볼트 목록 검색 · 미리보기(부분 복호화) · 경로 재지정 · 삭제",
            "하단 '볼트 목록'에서 이름이나 경로로 볼트를 실시간 검색할 수 있습니다. '미리보기'를 누르면 볼트를 전부 풀지 않고도 내부 파일 목록을 확인해 원하는 파일만 선택 복호화할 수 있습니다. 파일이 이동된 경우 '경로 재지정'으로 다시 연결할 수 있고, '삭제'를 누르면 Keystore 기록만 지우거나 .ffen 파일까지 함께(휴지통/완전 삭제) 삭제할 수 있습니다.",
        );
    });

    ui.add_space(10.0);

    // 5. 감시 폴더(Watch Folder) 자동 암호화
    manual_card(ui, "5. 감시 폴더 (Watch Folder) 자동 암호화", "실시간 자동화", |ui| {
        bullet(
            ui,
            "감시 폴더 지정 및 시작",
            "'감시 폴더 (Watch Folder)' 카드에서 '폴더 선택...'으로 대상 폴더를 고른 뒤 '감시 시작'을 클릭하세요.",
        );
        bullet(
            ui,
            "자동 암호화 동작",
            "감시가 활성화되면 해당 폴더에 새로 추가되는 파일이나 폴더를 감지해 자동으로 암호화하고 현재 출력 폴더에 .ffen 볼트를 생성합니다.",
        );
        bullet(
            ui,
            "원본 처리 · 하위 폴더 감시 · 기존 파일 일괄 암호화",
            "감시 시작 전에 자동 암호화 후 원본 처리 방식(원본 보존 / 휴지통 / 완전 삭제 / 보안 삭제), '하위 폴더 포함 감시', '시작 시 기존 파일 일괄 암호화' 옵션을 설정할 수 있습니다. 작업이 끝나면 '감시 중지' 버튼으로 실시간 감시를 종료하세요. (볼트 잠금 시 감시도 함께 중지됩니다.)",
        );
    });

    ui.add_space(10.0);

    // 6. 설정 / 보안 · 트레이 · 문제 해결 팁
    manual_card(ui, "6. 설정 / 보안 · 트레이 · 문제 해결 팁", "운영 및 문제 해결", |ui| {
        bullet(
            ui,
            "설정 / 보안 탭 & 설정 자동 저장",
            "'설정 / 보안' 탭에서 유휴 자동 잠금 시간, 창 닫기(X) 시 시스템 트레이 최소화, 마스터 비밀번호 변경, Keystore 백업 내보내기를 관리할 수 있습니다. 출력 폴더, 감시 폴더, 원본 삭제 옵션 등 모든 환경 설정은 변경 즉시 자동 저장됩니다.",
        );
        bullet(
            ui,
            "시스템 트레이 최소화 및 빠른 잠금",
            "'창 닫기(X) 시 시스템 트레이로 최소화' 옵션을 켜면 창을 닫아도 앱이 종료되지 않고 트레이로 숨겨집니다. 트레이 아이콘 메뉴에서 창 열기, 빠른 잠금(Quick Lock), 완전 종료(Quit)를 실행할 수 있습니다.",
        );
        bullet(
            ui,
            "Keystore 수동/자동 백업 및 복구 키 재발급",
            ".ffen 파일만 있고 Keystore 파일이 없으면 복호화할 수 없습니다. '설정 / 보안' 탭에서 수동 백업을 내보내거나 'Keystore 자동 백업 폴더'를 지정해 변경 시마다 자동 백업할 수 있습니다. 또한 마스터 비밀번호 확인 후 언제든 새 복구 키를 재발급(기존 복구 키 무효화)할 수 있습니다.",
        );
        path_callout(ui, "현재 Keystore 경로", keystore_path);
        ui.add_space(6.0);

        // Windows Defender Controlled Folder Access tip
        Frame::new()
            .fill(Color32::from_rgb(42, 32, 16))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(180, 120, 32)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(egui::Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Windows Defender '제어된 폴더 액세스' 안내")
                        .size(12.5)
                        .strong()
                        .color(Color32::from_rgb(251, 191, 36)),
                );
                ui.add_space(3.0);
                ui.label(
                    RichText::new(
                        "Windows 보안의 '제어된 폴더 액세스(랜섬웨어 방지)' 기능이 켜져 있으면 문서(Documents), 바탕 화면(Desktop), 사진(Pictures) 등 보호 폴더에 파일 쓰기가 차단될 수 있습니다. 기본 출력 폴더(예: 사용자 홈의 ffen_vaults) 같은 일반 폴더를 사용하거나, Windows 보안 → 바이러스 및 위협 방지 → 랜섬웨어 방지 → '제어된 폴더 액세스를 통해 앱 허용'에서 ffen.exe를 허용 목록에 추가하세요.",
                    )
                    .size(12.0)
                    .color(Color32::from_rgb(253, 230, 138)),
                );
            });
    });

    ui.add_space(8.0);
}

fn manual_card(
    ui: &mut egui::Ui,
    title: &str,
    tag: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    Frame::new()
        .fill(Color32::from_rgb(22, 27, 37))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 50, 66)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(14.5)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(6.0);
                manual_badge(
                    ui,
                    tag,
                    Color32::from_rgb(30, 41, 59),
                    Color32::from_rgb(148, 163, 184),
                );
            });
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            add_contents(ui);
        });
}

fn sub_box(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    Frame::new()
        .fill(Color32::from_rgb(17, 21, 30))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 46, 62)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn path_callout(ui: &mut egui::Ui, label: &str, path: &Path) {
    ui.add_space(4.0);
    Frame::new()
        .fill(Color32::from_rgb(15, 20, 29))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 52, 70)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("{label}:"))
                        .size(11.5)
                        .strong()
                        .color(Color32::from_rgb(94, 234, 212)),
                );
                ui.label(
                    RichText::new(path.display().to_string())
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
            });
        });
}

fn bullet(ui: &mut egui::Ui, heading: &str, body: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new("•")
                .size(13.0)
                .strong()
                .color(Color32::from_rgb(45, 212, 191)),
        );
        ui.label(
            RichText::new(format!("{heading}:"))
                .size(12.5)
                .strong()
                .color(Color32::from_rgb(226, 232, 240)),
        );
        ui.label(
            RichText::new(body)
                .size(12.5)
                .color(Color32::from_rgb(186, 199, 216)),
        );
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
