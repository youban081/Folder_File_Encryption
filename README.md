# ffen — 폴더 및 파일 암호화

**한국어** | [English](README.en.md) | [日本語](README.ja.md)

[처음 사용하기](#처음-사용하기) · [빌드와 실행](#빌드와-실행) · [검토·개선 기록](docs/README.md)

파일·폴더를 로컬에서 암호화하는 데스크톱 앱입니다. 한국어·영어·일본어 UI와 내장 설명서를 제공하며, 인증 암호화와 암호화된 키 저장소를 사용합니다. 배포 실행 파일은 GUI 전용 `ffen` 하나입니다.

## 빌드와 실행

- Rust 1.95 이상, Windows 10/11·macOS·Linux 그래픽 세션이 필요합니다.
- Linux 빌드 패키지: libxcb-render0-dev, libxcb-shape0-dev, libxcb-xfixes0-dev, libxkbcommon-dev libxkbcommon-x11-dev, libssl-dev, pkg-config.
- Linux 트레이는 StatusNotifier 호스트를 사용하며 GTK에 의존하지 않습니다. 트레이 초기화에 실패해도 창은 계속 사용할 수 있습니다.

```sh
cargo build --locked --release --bin ffen
cargo run --locked --release --bin ffen
```

Windows 실행 파일은 프로젝트의 `target/release/ffen.exe`, 다른 OS에서는 `target/release/ffen`입니다. 실행 파일을 더블 클릭하거나 직접 실행합니다.

## 주요 기능

| 기능 | 내용 |
|---|---|
| 일반 볼트 `.ffen` | 파일은 파일별 AES-256-GCM과 AES 컨테이너의 2계층, 폴더는 독립 XChaCha20-Poly1305 외곽을 더한 3계층 |
| 독립 파일 `.ffenp` | 키 저장소 없이 비밀번호로 파일 암호화·복호화 |
| 키 관리 | Argon2id, 마스터 비밀번호 변경, 복구 키 교체, 새 데이터 키로 재암호화 |
| 복원·관리 | 전체/선택 복원, 미리보기, 검색·정렬, 경로 재연결, 기록 삭제, 전체 무결성 검사 |
| 원본 처리 | 유지·매번 확인·휴지통·영구 삭제·보안 삭제, 변경된 원본의 삭제 차단 |
| 자동화 | 안정성 검사 후 폴더 감시, 하위 폴더와 기존 파일 처리 옵션 |
| 보호·백업 | 빠른 잠금·유휴 잠금·취소, 비공개 복구 시트, 인증된 백업 가져오기, 자동 백업 20세대 |

## 처음 사용하기

1. GUI에서 강력하고 고유한 마스터 비밀번호를 설정하고 복구 키를 오프라인으로 보관합니다.
2. 출력 폴더와 원본 처리 정책을 선택한 뒤 파일이나 폴더를 끌어 놓습니다.
3. 암호화된 키 저장소와 복구 키를 별도 매체에 백업하고 실제 복원도 시험합니다.

`.ffen`에는 해당 `keystore.ffen.db` 또는 백업과 마스터 비밀번호/복구 키가 필요합니다. 복구 키만으로 유실된 키 저장소를 재생성할 수 없습니다. `.ffenp`에는 그 파일의 비밀번호가 필요합니다. 이전 `.evault` 확장자는 지원하지 않습니다.

Windows 기본 키 저장소는 사용자별 로컬 앱 데이터, 기본 출력은 사용자 `ffen_vaults` 폴더입니다. 실제 경로는 GUI에서 확인합니다. 비밀번호·복구 키 변경은 현재 저장소에만 적용되므로 과거 백업의 자격 증명은 여전히 유효할 수 있습니다. 노출된 데이터 키는 재암호화로 교체합니다.

백업 가져오기는 잠금 화면에 **백업의 마스터 비밀번호**를 입력한 뒤 실행합니다. 인증 후 현재 저장소를 고유한 `keystore_before_import_…` 비공개 사본으로 보존하고 교체합니다. 키를 병합하는 기능은 아니므로 필요한 볼트를 모두 복원할 때까지 이전 사본을 유지합니다.

## 안전성과 처리 방식

### 형식과 검증

- `.ffen` v1과 `FFENP1`의 바이너리 형식은 유지합니다. 파일 내용·이름·빈 폴더·수정 시각·Unix 소유자 실행 비트를 보존하고 복원 권한은 비공개로 설정합니다. ACL·소유권·xattr·생성 시각·하드링크 관계까지 보존하는 백업은 아닙니다.
- 게시 전에 모든 내부 키·AEAD·파일 ID·크기·SHA-256을 검증하고 저장한 키 저장소를 다시 인증합니다. 이 검증은 복원과 코드를 공유하지만 파일 평문을 디스크에 저장하지 않습니다. 암호화된 중간 컨테이너와 manifest는 소유자 전용 임시 공간을 사용할 수 있습니다.
- 실제 복원은 비공개 staging에서 검증한 후 한 번 동기화하여 게시합니다. 기존 파일·폴더를 덮어쓰거나 병합하지 않습니다. 원본 삭제 전 내용 변경도 다시 검사합니다.
- NTFS 명명 스트림, 비호환 이름, Unicode/대소문자 충돌, 심볼릭 링크·junction과 지원하지 않는 파일 종류는 거부합니다. 보안 삭제는 다중 하드링크를 거부합니다.
### 자원 제한

- 키 저장소 64 MiB, manifest 32 MiB, 논리 archive 1 TiB, 경로 깊이 128개 제한이 있습니다. 용량·검증 실패 시 기존 키와 원본을 유지합니다. 키 저장소가 가득 차면 별도 저장소를 사용합니다.
- 기본 KDF 상한은 256 MiB·6회·4 lane이며 프로세스 내 파생을 직렬화합니다. 이를 넘는 과거 사용자 지정 파일은 원래의 신뢰할 수 있는 도구를 사용한 별도 복구가 필요합니다.
### 잠금·감시·삭제

- 잠금은 UI를 즉시 숨기고 협동적 취소를 요청합니다. KDF·파일시스템 호출·보안 삭제는 즉시 중단되지 않을 수 있습니다. 앱 버퍼를 소거해도 OS·라이브러리 사본, paging·dump의 소거는 보장할 수 없습니다.
- 감시 큐 초과 시 감시를 멈추고 원본을 유지합니다. 부하를 줄인 뒤 기존 파일 처리 옵션으로 다시 시작합니다. 예약 설정 watch_extra_dirs/watch_ignore_patterns/watch_ignore_hidden은 활성 필터가 아닙니다.
- 보안 삭제의 난수·0 덮어쓰기는 SSD·snapshot·백업의 물리 소거를 보장하지 않습니다. 취소·일반 오류의 임시 파일은 정리하고, 강제 종료로 남은 표시 작업공간은 같은 루트를 다음에 사용할 때 정리합니다.

## 개발·배포

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --all-targets
cargo check --locked --no-default-features --lib
cargo deny check advisories bans licenses sources
cargo run --locked --bin ffen -- --smoke-test
```

단위·통합·변이 검사와 합성 fixture는 저장소에 포함되어 CI에서도 실행합니다. [검토·개선 기록](docs/README.md)에서 발견한 문제, 수정 근거, 성능 측정과 미검증 범위를 확인할 수 있습니다. smoke는 별도 저장 경로에서 실제 창을 열고 닫습니다.

합성 호환성 fixture의 공개 비밀번호는 `tests/fixtures/README.md`에 설명되어 있습니다. 실제 데이터에 사용하지 마세요.

`src`, `vendor`, Cargo 파일은 빌드 소스이고 `.github`와 `scripts`는 GitHub 검사·릴리즈에 사용합니다. 릴리즈는 CI를 먼저 실행하고 GUI 하나와 SHA-256, 원본 라이선스·폰트 고지를 묶습니다. Windows 서명은 WINDOWS_SIGN_CERT_BASE64/WINDOWS_SIGN_CERT_PASSWORD, macOS 서명은 MACOS_SIGN_CERT_BASE64/MACOS_SIGN_CERT_PASSWORD/MACOS_SIGN_IDENTITY, 공증은 MACOS_NOTARY_KEY_BASE64/MACOS_NOTARY_KEY_ID/MACOS_NOTARY_ISSUER로 선택적으로 활성화합니다. 자격 증명이 없으면 서명되지 않은 빌드입니다.

앱은 MIT 라이선스입니다. Linux 트레이의 ksni 0.3.8은 zbus 6 호환 패치를 포함하며 Unlicense를 유지합니다. 의존성과 폰트의 OFL-1.1·Ubuntu-font-1.0 등 원본 고지를 재배포 시 보존하세요. 취약점은 공개 이슈 대신 저장소의 GitHub Security Advisories로 비공개 제보해 주세요.
