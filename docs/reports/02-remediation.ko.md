> **이력 문서 · 2026-12-04** — 보안 수정 직후 기록입니다. 이후 CLI 및 .evault 지원 제거와 검증 방식 개선이 적용되었습니다.
>
> [현재 상태와 재현 방법](../README.md) · AI 도구를 활용한 내부 검토 기록이며 독립적인 외부 보안 감사 인증이 아닙니다. 경로는 공개용 표기로 치환했으며, 과거 소스 위치·검사 수·보관 설명은 당시 기준입니다.

# ffen 수정 및 회귀 검증 보고서

작성일: 2026-12-04 (Asia/Seoul)
대상: PROJECT_ROOT
기준 커밋: 944af8bcd1b44863e6fec06702055710242b1dc7
근거: [수정 전 감사](01-initial-audit.ko.md)

사용자가 요청한 감사 지적 사항의 수정, 기존 기능의 회귀 검증, 한국어·영어·일본어 문서 및 GUI 안내의 동시 갱신을 수행했다. 커밋·푸시·태그 생성·GitHub 게시를 실행하지 않았다. 수정된 소스는 프로젝트 작업 디렉터리에 있다. 검사 기록, 빌드 결과, 이전 문서는 이 외부 보고서 디렉터리에 보존했다.

## 목차

- [핵심 수정 대응표](#핵심-수정-대응표)
- [추가 위험·개선 권고 대응](#추가-위험개선-권고-대응)
- [기존 기능을 유지하기 위한 조치](#기존-기능을-유지하기-위한-조치)
- [검증 결과](#검증-결과)
- [외부 기록과 프로젝트 정리](#외부-기록과-프로젝트-정리)
- [확인하지 못한 범위와 남은 운영 조건](#확인하지-못한-범위와-남은-운영-조건)

## 핵심 수정 대응표

| 항목 | 수정 내용 | 확인 근거 |
|---|---|---|
| F01 생성·복원 이름 검증 불일치 | 생성 전에 복원과 공통으로 예약 이름, 금지 문자, 경로 깊이·길이, 대소문자·Unicode 정규화 충돌, 파일·디렉터리 충돌을 검사한다. 전체 내부 복원 검증이 성공해야 게시 및 원본 삭제 단계로 진행한다. | 기존 왕복 검사, Windows trailing-dot 입력의 조기 거부·원본 보존 회귀 검사. Unix 전용 충돌 검사는 CI에서 실행하도록 포함. |
| F02 저장 후 읽을 수 없는 키 저장소 | 평문 직렬화와 최종 JSON envelope의 크기를 쓰기 전에 제한한다. 64 MiB 초과 시 이전 파일을 교체하지 않는다. 저장 직후 실제 DB를 다시 읽어 revision·인증·레코드를 검증한다. 오류는 별도 catalog 사용을 안내한다. | 대형 메타데이터 저장 실패 후 기존 DB 바이트·잠금 해제 보존 검사. |
| F03 하드링크 보안 삭제 | 트리 전체를 먼저 검사하고 실제 덮어쓰기 핸들의 링크 수를 다시 검사한다. 다중 하드링크를 거부한다. Unix no-follow와 Windows 공유 금지·reparse 처리를 적용했다. | 선택한 링크와 외부 링크 모두 바이트가 변하지 않는 회귀 검사. |
| F04 NTFS ADS 누락 | 파일·디렉터리의 명명된 스트림을 스캔·스냅샷·삭제 전 검사에서 거부한다. 보존하지 못하는 데이터를 삭제하지 않는다. 스트림을 지원하지 않는 FAT/exFAT는 볼륨 기능 조회 후 허용한다. | Windows ADS 포함 입력의 조기 거부·원본 보존 검사. 실제 FAT/exFAT 매체는 미검증. |
| F05 인증 없는 백업 덮어쓰기 | GUI 가져오기는 백업 비밀번호로 전체 인증한 후 OS 잠금·revision 확인을 거쳐 교체한다. 교체 전 기존 DB를 고유 이름의 비공개 복구 사본으로 남긴다. 기존 import_backup API는 새 목적지 생성만 허용하여 기존 데이터 덮어쓰기를 막았다. | 변조·잘못된 비밀번호·정상 가져오기·이전 키 복구 사본 검사. |
| F06 불완전한 deep 검사 | 실제 전체 복원 파이프라인으로 모든 계층, 키, 파일, ID, 크기, SHA-256을 검증한다. Verify All도 동일한 검사를 사용한다. 임시 평문이 비공개 공간에 생성됨을 3개 언어로 안내한다. | 인증 가능한 외곽 컨테이너 안의 누락 payload·누락 키를 deep에서 거부하는 검사. |
| F07 Unix 비밀번호 에코 | 크로스 플랫폼 rpassword를 사용한다. TTY 보호 실패 시 일반 에코 입력으로 조용히 전환하지 않는다. 파이프 입력은 유지했다. 수동 Windows TTY unsafe 구현을 제거했다. | Windows CLI 통합·기존 파이프 입력 검사. Unix TTY 실기동은 이 환경에서 미검증. |
| F08 독립 포맷 임시 평문 | .ffenp도 출력 파일시스템의 owner-only 작업 디렉터리, 소유 마커, OS 잠금, 비정상 종료 잔존 정리, 충돌 없는 게시를 사용한다. Windows 비공개 파일 DACL을 생성 시점에 적용한다. | 폐기된 표시 작업공간 정리, 목적지 충돌 보존, 공개 부모 ACL 비상속 검사. |
| F09 공개 crypto API 목적지 훼손 | encrypt_file/decrypt_file의 공개 시그니처를 유지하고 내부 비공개 staging 및 no-replace 게시로 통일했다. 오류·인증 실패·충돌 시 기존 목적지를 보존한다. | 공개 API 암호화·복호화의 기존 목적지 보존 검사. |
| F10 폰트 라이선스 | OFL-1.1·Ubuntu-font-1.0 및 tray 패치의 Unlicense를 정책에 반영했다. 배포 스크립트가 원본 라이선스·폰트 고지와 패키지 목록을 포함한다. | cargo-deny 네 정책 통과. 외부 license-bundle 743개 파일과 OFL/UFL 실제 포함 확인. |
| F11 Linux 트레이 GTK 누락 | 유지되는 tray-icon의 ksni backend로 옮겨 GTK 의존 경로를 제거했다. ksni 0.3.8의 공개 API를 유지하면서 zbus 6 호환 패치를 vendor에 둔다. 트레이 초기화 오류는 앱 전체 종료로 연결하지 않는다. | backend 컴파일 및 Windows에서 실행 가능한 36개 테스트 통과. 실제 D-Bus가 필요한 3개는 Linux CI에 전체 실행을 연결. |
| F12 지원 종료 macOS 러너 | Intel 대상은 macos-15-intel로 교체했다. 릴리스 전에 재사용 CI가 성공해야 한다. | actionlint 통과. 실제 원격 태그 릴리스는 실행하지 않음. |
| F13 메모리 안전성·유지보수 중단 의존성 | eframe/egui 0.38, rfd 0.18, notify 9, tray-icon 0.28, zbus 6 경로로 갱신했다. 이전 GTK/glib 및 7개 유지보수 중단 경로를 제거했다. | RustSec 최신 조회: 일반 취약점 0, unsound/unmaintained를 포함한 별도 경고 0. cargo-deny 전체 통과. |

## 추가 위험·개선 권고 대응

1. **게시 내구성:** 출력 파일·트리 sync를 수행하고 Unix의 목적지·이전 부모 디렉터리 sync 실패를 전파한다. 실패한 상태에서 원본 삭제를 승인하지 않는다. 실제 전원 차단 실험은 하지 않았다.
2. **메타데이터 범위:** v1 헤더를 바꾸지 않고 선택적 manifest 필드로 수정 시각·Unix 소유자 실행 비트를 복원한다. 기본 권한은 비공개로 유지한다. ACL·소유자·xattr·생성 시각·하드링크 관계의 완전한 백업은 지원하지 않으며 README와 GUI에서 이를 명시한다. ADS는 무시하지 않고 거부한다.
3. **KDF 자원:** 기본 대화형 상한을 256 MiB·6회·4 lane으로 제한하고 프로세스 내 동시 파생을 직렬화한다. 과거 유효한 파일을 복구할 수 있도록 명시적 CLI --allow-expensive-kdf 범위에서 기존 1 GiB·32회·16 lane 형식을 허용한다. 신뢰되지 않은 파일에는 활성화하지 않도록 안내한다. 허용 범위를 벗어나면 비용을 쓰기 전에 실패한다.
4. **archive/manifest 상한:** 생성과 소비 양쪽의 manifest 32 MiB, 논리 archive 1 TiB, 항목 100만, 경로 깊이 128·길이 32 KiB 제한을 맞췄다. 선택 복원도 전체 manifest를 검증한다. 중복 ID·payload 이름·경로·잘못된 digest를 거부한다. 압축 해제 시 누적 크기와 디스크 용량을 확인한다.
5. **작업 중 잠금:** busy 상태에서도 유휴 잠금을 요청한다. UI 비밀·선택 상태를 즉시 제거하고 작업 취소 후 키를 해제한다. 잠금 완료는 대기 작업 정리 후 한 번만 통지하고, 지연된 토큰이 새 잠금 해제를 취소하지 않도록 수정했다. KDF·OS 호출·wipe는 협동적 취소의 지연이 남는다.
6. **CLI 비밀:** 복구 키 파일·숨김 프롬프트를 추가했다. 기존 --recovery-key는 경고와 함께 호환 유지한다. 파서 값과 인자 사본을 소거한다. init의 stdout 복구 키 출력을 유지하되 로그 기록 위험을 안내한다.
7. **복구 시트:** 비공개 create_new 파일로만 저장하고 sync한다. 기존 파일을 덮어쓰지 않는다.
8. **자동 백업:** 독립된 시간·UUID 세대의 최신 20개를 보존한다. 기존 keystore_auto_backup.ffen.db 최신 사본도 유지한다. 가져오기 전 사본과 과거 자격 증명의 유효성을 안내한다.
9. **큐 상한:** 명령 256, 감시 이벤트 4096, pending 10000 상한을 두었다. 진행·로그 backlog를 억제하고 결과 backlog/overflow 시 감시를 중단하며 원본을 보존한다. 감시 재시작과 encrypt-existing 재처리 방법을 안내한다. 중요한 완료·오류 이벤트를 잃지 않도록 이벤트 채널 자체는 unbounded이고 생산 작업을 제한한다. 모든 큐·메모리 할당에 절대적인 전체 메모리 상한이 생긴 것은 아니다.
10. **배포 권한:** 릴리스가 CI 성공에 의존하며 contents:write는 게시 작업으로 좁혔다. 액션은 SHA로 고정하고 checkout 자격 증명을 남기지 않는다. 선택적 Windows 서명 확인과 macOS 서명·공증, 임시 인증서 정리를 추가했다. 실제 인증서와 원격 CI가 없어 서명 실행 결과는 확인하지 않았다. GitHub 태그 보호 규칙은 로컬 소스로 설정할 수 없으며 이번 요청에 원격 저장소 관리 권한은 포함되지 않았다.
11. **설명 정확성:** 세 README 및 내장 설명서의 즉시 소거·deep/일괄 검증·백업 보장 표현을 실제 구현과 맞췄다. 이전 감사/설계 문서는 이 디렉터리로 이동했다.
12. **예약 감시 필드:** 기존 watch_extra_dirs/watch_ignore_patterns/watch_ignore_hidden 값을 설정 저장 시 보존한다. 아직 활성 필터가 아닌 예약 호환 필드임을 문서화했다. 공개 GUI에 존재하지 않던 필터 기능을 동작한다고 주장하지 않는다.
13. **비용·공간:** 동일 파일시스템에서 staging과 출력 동시 사용량을 합산하고 여유 공간 사전 검사를 강화했다. 완전 복원 검증은 추가 I/O 비용이 있다. 용량·권한·장치 오류를 원본 삭제 승인 전에 처리한다. 임의 동시 외부 쓰기·모든 파일시스템의 실제 여유 공간을 보장하지는 못한다.

## 기존 기능을 유지하기 위한 조치

- 기존 단위·CLI·호환 fixture·변이 테스트를 제거하지 않았다. 기존 v1 .ffen/.evault 고정 fixture 및 키 저장소, .ffenp 왕복, 파일·폴더·빈 디렉터리, 압축·선택 복원, 복구·비밀번호 변경·키 회전·재암호화, 백업, 취소·감시 및 3개 언어 GUI 렌더링 검사를 유지했다.
- 공개 암호 API와 GUI 생성자, 기존 CLI 옵션, 설정의 예약 필드, 최신 백업 별칭을 유지했다. 보안상 위험했던 기존 목적지 덮어쓰기와 비인증 기존 catalog 교체는 명시적 오류/인증된 대체 경로로 변경했다.
- eframe 갱신으로 App UI/logic·패널·파일 드롭 API를 이식했다. 숨겨진 창에서도 이벤트·트레이·잠금 처리를 진행한다. 새 버전 headless 렌더 테스트는 texture delta를 정상 소비하도록 고쳤으며 기존 검증 조건을 제거하지 않았다.
- 최종 검토에서 발견한 상대 출력 파일명(.ffenp) 회귀도 수정했다. CLI 통합 검사에 작업 디렉터리와 파일명만 지정하는 사용법을 추가했다. 실패 재현 로그(relative-output-before-fix.log)는 삭제하지 않았다.
- 최소 지원 Rust는 1.89에서 **1.95**로 상승했다. 기존 암호화 파일의 포맷 버전은 유지한다. 의존성 유지보수 경고를 없애기 위한 빌드 환경 변경이다.

## 검증 결과

| 검사 | 결과 | 로그 |
|---|---|---|
| 기본 cargo test --locked --offline --all-targets | 116개 통과, 성능 1개 기본 제외 | checks/tests-default.log |
| GUI 제외 cargo test --locked --offline --no-default-features --all-targets | 93개 통과, 성능 1개 기본 제외 | checks/tests-headless.log |
| 신규 보안 회귀 tests/security_regressions.rs | 12개 통과; 위 합계에 포함 | 두 전체 테스트 로그 |
| cargo fmt --all -- --check | 통과 | 최종 콘솔 검사 |
| 기본/GUI 제외 clippy --all-targets -D warnings | 통과 | checks/clippy.log, clippy-headless.log |
| Rust 1.95.0 cargo check --all-targets | 통과 | checks/msrv.log |
| rustdoc --no-deps --document-private-items, -D warnings | 통과 | checks/rustdoc.log |
| cargo audit --json | 취약점 0, 별도 경고 0; lockfile dependency-count 439 | checks/cargo-audit.json |
| cargo deny advisories/bans/licenses/sources | 모두 통과 | checks/cargo-deny.log |
| actionlint 1.7.12 | 통과; shellcheck/pyflakes 미사용 | checks/actionlint.log (성공 시 빈 파일) |
| ksni/zbus 6 backend 컴파일 | 통과 | checks/backend-compatibility.log |
| backend 단위 검사 | Windows 가능한 36개 통과, D-Bus 3개 별도 | checks/backend-without-session.log |
| 2000개 작은 파일 별도 성능/왕복 검사 | 통과; 암호화 9.513초, 복호화 3.606초, 2137600 bytes | checks/performance.log |
| git diff --check | 통과 | 최종 콘솔 검사 |

기본 합계는 97 unit + 1 CLI + 2 fixture + 4 변이 + 12 신규 보안 검사다. GUI 제외 합계는 74 unit + 동일 통합 19개다. 프로세스 간 잠금 검사가 띄운 하위 프로세스의 1개 출력을 중복 집계하지 않았다. 성능 테스트는 위 기본 제외 1개를 직접 실행한 결과이며, 이전 측정과 동시 부하·추가 검증 비용이 달라 성능 동등성을 주장하지 않는다.

최종 소스의 Windows release GUI/CLI 빌드가 모두 통과했다. 배포용 GUI를 실제 프로세스로 실행하고 종료까지 기다린 smoke 검사도 종료 코드 0으로 통과했다. 결과는 checks/release-default.log, release-cli.log, gui-smoke.log 및 FINAL_STATUS.json에 기록했다. 실제 GUI smoke는 새 임시 config·catalog 경로를 사용하고 사용자 기존 저장소를 열지 않는다.

backend-tests.log의 최초 전체 39개 실행은 36개 통과·3개 실패다. 실패한 3개는 Windows의 D-Bus session 연결 불가에서 발생했다. 실패 기록을 보존하며 이를 전체 통과로 집계하지 않는다. Linux CI는 살아 있는 dbus-run-session에서 39개 전체 검사와 Xvfb 실제 앱 시작을 수행하도록 작성했다. 이번 로컬 작업에서는 원격 CI를 실행하지 않았다.

## 외부 기록과 프로젝트 정리

- 기존 원본 감사: PRIVATE_REPORT_ARCHIVE\folder_file_encryption-audit-2026-12-04
- 현재 보고서·로그·빌드: PRIVATE_REPORT_ARCHIVE\ffen-improvements-2026-12-04
- 이전 SECURITY.md, CHANGELOG.md, docs 전체: previous-documentation
- 이전 target 전체 및 새 Cargo 출력: build (최소 Rust 검사는 msrv-build)
- 원본 라이선스 묶음 검증 결과: license-bundle
- 로컬 수정 diff: tracked-changes.patch (Git tracked 파일만 포함; 신규 scripts/vendor/security_regressions는 프로젝트에 별도 존재)
- 최종 Git 상태: checks/git-status.txt

프로젝트 루트에 검사 보고서·로그·빌드 디렉터리를 남기지 않았다. 사용자용 문서는 README.md/README.en.md/README.ja.md로 통일했다. 동작 검증에 필요한 tests 소스·고정 fixture, 배포 scripts, CI workflow, vendor 소스와 법적 LICENSE/UNLICENSE는 제품 유지에 필요하므로 남겼다. .gitignore에는 실행 중 catalog·복구 시트·암호문·비밀 환경 파일·인증서·로그가 실수로 올라가지 않도록 패턴을 추가했고 고정 테스트 fixture 예외는 유지했다.

## 확인하지 못한 범위와 남은 운영 조건

Linux/macOS 실제 실행·트레이 메뉴 클릭, Unix TTY 입력 에코·권한, FAT/exFAT·네트워크 공유 실매체, OS/전원 강제 종료 및 디스크 오류 주입, sanitizer/Miri/coverage-guided fuzzing, 메모리 덤프·swap·SSD 물리 소거, 실제 GitHub 태그 릴리스·플랫폼 서명·공증은 수행하지 않았다. 기존 변이 테스트는 coverage-guided fuzzing이 아니다. 이 제한 때문에 모든 환경에서 결함이 절대 없다는 보장은 할 수 없다.

이전 버전이 출력 부모에 남긴 표시 없는 .ffenp_* 임시 파일은 이름만으로 소유권을 증명할 수 없어 자동 삭제하지 않는다. 새 버전이 생성하는 소유 마커·OS 잠금이 있는 폐기 작업공간을 안전하게 정리한다. 키 저장소·복구 키의 독립 백업과 중요한 원본의 실제 복원 시험은 계속 필요하다. 이번 작업은 ACL/xattr까지 보존하는 완전한 파일시스템 백업 포맷을 추가한 것이 아니다.