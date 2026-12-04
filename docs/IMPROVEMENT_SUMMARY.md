> **과거 작업 요약**: CLI가 존재하던 이전 단계의 기록입니다. 현재 CLI와 `.evault` 지원은 제거되었고, 작업 중 잠금 및 검증 방식도 이후 변경되었습니다. 아래 수치·기능 설명은 현재 릴리즈의 보장을 뜻하지 않습니다. 최신 상태와 검사 방법은 [공개 문서 안내](README.md)를 참고하세요. AI 도구를 활용한 내부 검토이며 독립적인 외부 감사 인증이 아닙니다.

# ffen 코드베이스 점검, 보안 강화 및 공급망 개선 정리

이 문서는 `ffen` 프로젝트 전반에 대해 수행한 코드 분석, 보안·성능·UX 개선, 기능 추가, 그리고 외부 의존성(Crate) 공급망 검증 및 조치 내역을 공개용으로 카테고리별로 정리한 기록입니다.

---

## 1. 점검 및 작업 개요

프로젝트의 핵심 모듈(암호화·키스토어·파일시스템, 파이프라인·워커·CLI, GUI·UX, 테스트·CI/CD)을 대상으로 다음 4가지 관점에서 분석하고 전 항목을 반영했습니다.

- **개선해야 할 점**: 치명적 보안·데이터 유출 버그, 크로스플랫폼 빌드/런타임 결함, 메모리 소거 누락, UI 깨짐
- **개선하면 좋을 점**: 파이프라인 성능·임시 디스크 사용량 최적화, 진행률·가상 스크롤 개선, 코드 구조 정비
- **추가해야 할 점**: 헤드리스 CLI 비상 복구 기능 및 안전한 비밀번호 입력, 통합/호환성 테스트, 포맷 명세 보강
- **추가하면 좋을 점**: 선택적 gzip 압축, 볼트 정렬·필터·건강 상태 배지, 단축키, 공급망 표면 축소

---

## 2. 보안 및 데이터 안전성 강화

### 2.1 키 교체(`reencrypt_vault`) 중 평문 휴지통 유출 수정
- **원인**: `src/pipeline/maintenance.rs`에서 키 교체를 위해 임시 보안 스테이징 디렉터리에 복호화한 뒤 재암호화할 때 `OriginalDeleteMode::Trash`가 전달되어, 복호화된 평문이 OS 휴지통으로 이동할 위험이 있었습니다.
- **조치**: `delete_mode: None`으로 수정해 평문이 외부 휴지통으로 나가지 않고 소유자 전용 `TempDirGuard` 정리로만 제거되도록 변경했습니다.

### 2.2 키스토어 암호학 및 상태 무결성 강화 (`src/keystore.rs`)
- **헤더 바인딩 AAD 도입**: `header_bound_aad` 필드를 도입해 페이로드 AEAD 인증 시 KDF 파라미터, 솔트, 래핑 슬롯 등 봉투 헤더 전체를 바인딩하여 슬롯 스플라이싱/롤백 공격을 방지했습니다. (기존 v1 키스토어 하위 호환성 유지)
- **`DB_KEY` 교체 및 KDF 업그레이드 경로**: 복구 키 재발급(`rotate_recovery_key`) 시 내부 `DB_KEY`를 새 256-bit 난수로 교체하고, `change_master_password_with_kdf` 및 `recovery_kdf_params`를 통해 기존 복구 슬롯을 깨뜨리지 않고 마스터 KDF 비용을 업그레이드할 수 있도록 개선했습니다.
- **트랜잭션 롤백 및 DoS 방어**:
  - `delete_vault_record`, `update_record`에서 `save()` 실패 시 메모리 상태를 롤백하도록 보강했습니다.
  - 키스토어 파일 읽기 상한(`64 MiB`)을 적용해 비정상 대용량 파일로 인한 OOM을 방지했습니다.
  - 암호화 실패·취소 시 고아(orphan) 키 레코드가 남지 않도록 검증 완료 후 일괄 저장하도록 변경했습니다.
  - 암호학적 백업 검증(`verify_backup_with_password`) 및 키스토어 리로드·병합(`reload_and_merge`) API를 추가했습니다.

### 2.3 메모리 소거(`zeroize`) 및 복구 키 노출 차단
- `Cargo.toml`에서 `aes-gcm`의 `zeroize` feature를 활성화해 확장된 라운드 키 상태가 드롭 시 소거되도록 했습니다.
- `src/crypto.rs`의 `decrypt_stream`에서 복호화 버퍼(`ct_buf`)를 최대 청크 크기로 선할당해 버퍼 축소 시 `len..capacity` 영역에 이전 청크 평문이 남는 문제를 제거하고, 파일 복호화 실패·취소 시 미검증 부분 평문을 즉시 삭제하도록 수정했습니다.
- `src/ui/auth.rs` 및 `src/ui/app/mod.rs`에서 잠금(Lock / 자동 잠금) 시 복구 키 모달을 즉시 닫고 소거하며, 비밀번호 표시 토글 초기화 및 잠금·종료 시 클립보드 즉시 소거(`clear_recovery_clipboard_now`)를 적용했습니다.

### 2.4 볼트 삭제 순서 안전화
- `src/worker/mod.rs`에서 볼트 파일과 키스토어 기록을 함께 삭제할 때, 파일 삭제가 먼저 성공한 경우에만 키스토어 기록을 제거하도록 순서를 변경해 파일 잠금·권한 오류로 인한 복구 불가 키 소실을 방지했습니다.

---

## 3. 크로스플랫폼 및 파일시스템 안정화

- **링크/리파스 포인트 검사 정밀화 (`src/secure_fs.rs`)**:
  - macOS의 시스템 심볼릭 링크(`/var`, `/tmp`)를 허용해 임시 작업 공간 생성 실패를 방지했습니다.
  - Windows에서 모든 리파스 포인트(`0x400`)를 일괄 차단하던 방식 대신, 실제 심볼릭 링크 및 정션(`IO_REPARSE_TAG_SYMLINK`, `IO_REPARSE_TAG_MOUNT_POINT`)만 차단해 OneDrive 등 클라우드 동기화 폴더 오차단을 해결했습니다.
  - Windows 긴 경로(248자 이상)에 `\\?\` 확장 접두사를 적용했습니다.
- **Linux 비-x86 아키텍처 컴파일 수정**: `renameat2` / `renamex_np` FFI 시그니처를 `c_char`, `c_int`, `c_uint`로 수정해 Linux `aarch64` / `armv7` / `riscv64` 빌드를 지원합니다.
- **Unix 디스크 여유 공간 파싱 개선**: `df -Pk --` 사용 및 `Capacity%` 열 기준 역방향 파싱으로 공백이 포함된 마운트 경로(`/Volumes/My Drive` 등)에서도 정상 동작하도록 수정했습니다.
- **임시 작업 공간 및 설정 파일 보호**:
  - `PrivateWorkspace` 생성 실패·`Drop`·`cleanup_stale` 과정에서 단일 오류로 전체 정리가 중단되거나 스테이징 디렉터리가 누수되지 않도록 보강했습니다.
  - `src/config.rs`에서 손상된 JSON 감지 시 `.corrupt` 백업을 보존하고 Unix `0o600` 권한 및 디렉터리 `fsync`를 적용했습니다.

---

## 4. 파이프라인 성능 최적화 및 기능 확장

- **고속 매니페스트 전용 미리보기 (`inspect_vault`)**: `src/pipeline/archive.rs`에 `decrypt_and_read_manifest_only`를 추가해 전체 `.enc` 파일을 임시 디스크에 풀지 않고 첫 TAR 엔트리인 `manifest.json`만 읽고 즉시 중단합니다.
- **선택 복호화 필터링 (`decrypt_vault_selected`)**: `decrypt_and_unpack_tar_flat_filtered`를 도입해 사용자가 선택한 파일의 `.enc` 엔트리만 추출하도록 최적화했습니다.
- **임시 디스크 피크 사용량 절감 및 사전 공간 검사**: 단계 종료 즉시 중간 스테이징 디렉터리(`inner`, `outer_unpacked`, `inner_unpacked`)를 정리하고, 복호화 전에도 출력 디렉터리 여유 공간을 사전 확인합니다.
- **선택적 gzip 압축 지원**: `EncryptOptions.compress` 및 설정의 `compress_vaults` 옵션으로 암호화 전 gzip 압축을 선택할 수 있으며, 복호화 시 gzip 매직(`0x1F 0x8B`)을 자동 감지해 기존 무압축 v1 볼트와 완벽 호환됩니다.
- **진행률 및 취소 처리 보강**: 단일 파일 암호화 바이트 단위 진행률 콜백 연동, TAR 언팩 및 `sync_all` 루프 내 협동 취소 체크, `verify_all_vaults` 진행률 표시 순서 보정, 내부 키 존재 여부까지 검사하는 `verify_vault_deep`를 추가했습니다.

---

## 5. 워커 및 감시 폴더(Watch Folder) 개선

- **재귀 감시 중복 암호화 방지**: `src/worker/mod.rs`에서 준비된 항목을 경로순 정렬 후 상위 폴더가 포함된 하위 항목을 중복 제거해 이중 암호화 및 `NotFound` 오류를 방지했습니다.
- **심볼릭 링크 및 임시 파일 필터링**: `symlink_metadata` 기반 심볼릭 링크 무시와 함께 OS 메타데이터(`Thumbs.db`, `.DS_Store`, `desktop.ini`), 오피스 임시 파일(`~$*`), `.ffenp`, `.db`, `.lock` 확장을 무시 목록에 추가했습니다.
- **Windows 파일 공유 모드 개선**: `src/worker/watch.rs`에서 `share_mode(0)` 대신 `FILE_SHARE_READ(1)`를 사용해 백신·인덱서 등 읽기 프로세스와 충돌을 줄였습니다.
- **취소 플래그 일관성 및 독립 볼트 지원**: `handle_verify_all_vaults`, `handle_reencrypt_vault`, `handle_delete_original_paths`의 `reset_cancellation()` 누락/레이스를 수정하고, 독립 `.ffenp` 암·복호화 워커 명령을 추가했습니다.

---

## 6. 헤드리스 CLI (`ffen-cli`) 고도화

`src/bin/ffen-cli.rs`를 비상 복구 및 자동화 스크립트에 적합하도록 개편했습니다.

- **엄격한 인자 파서**: `--flag value`, `--flag=value`, 반복 플래그를 지원하고 알 수 없는 플래그나 누락된 값을 즉시 거부합니다.
- **안전한 비밀번호 입력**: `--password-file <path>`, `FFEN_PASSWORD` 환경 변수, Windows 콘솔 에코 숨김 TTY 프롬프트를 지원하며 입력 버퍼를 즉시 `zeroize`합니다.
- **신규 서브커맨드 및 옵션**:
  - `verify --deep`, `decrypt --select <rel_path>`, `encrypt --compress --delete-mode <mode>`
  - `recover --recovery-key <key>`, `change-password --upgrade-kdf`
  - `backup-export`, `backup-verify --with-password`
  - `encrypt-standalone --calibrated`, `--json` 머신 리더블 출력, `--version`
  - `verify-all`에서 손상(`CORRUPTED`) 상세 사유 출력

---

## 7. GUI / UX 및 접근성 개선

- **라이트/다크 테마 통합 (`ThemePalette`)**: `src/ui/fonts.rs`에 시맨틱 팔레트를 도입해 라이트 모드에서도 카드·헤더·로그·모달·사용 설명서 전반의 가독성을 확보했습니다.
- **글자 크기 이중 확대 버그 수정**: `text_styles` 누적 배율과 `set_zoom_factor`가 중복 적용되던 문제를 제거해 선형적이고 가역적인 배율 조절을 구현했습니다.
- **오류 가시성 및 작업 보호**:
  - 잠금 해제 상태에서 누락되던 `WorkerEvent::Error`를 활동 로그에 기록하도록 수정했습니다.
  - 암호화/복호화/검증 작업 중(`busy`) 유휴 자동 잠금이 작업을 중단하지 않도록 보호했습니다.
  - 드래그 앤 드롭이 작업 탭 외 화면이나 모달 열림 상태에서 오작동하지 않도록 제한했습니다.
- **사용성 및 편의 기능**:
  - `Verify All` 결과를 볼트별 배지(`✓ 정상` / `! 누락` / `✕ 손상`)로 표시
  - 볼트 정렬(최신순 / 이름 오름차순·내림차순), 누락 필터, 출력 폴더 탐색기 열기 버튼
  - 활동 로그 경고/오류 필터 및 클립보드 복사 버튼
  - 단축키(`Ctrl+L` 즉시 잠금, `Ctrl+F` 볼트 검색 포커스, `Ctrl+1..4` 탭 전환)
  - 볼트 미리보기 가상 스크롤(`show_rows`), 검색 필터 기준 전체 선택/해제, 검색창 포커스 중 `Esc` 오동작 방지
  - 시스템 트레이 메뉴/툴팁 다국어화, 비밀번호 강도 표시 바 확대 적용

---

## 8. 외부 의존성(Crate) 신뢰성 검증 및 공급망 보안 강화

### 8.1 외부 Crate 신뢰성 평가
- **출처 검증**: 전체 의존성이 공식 `crates.io` 단일 레지스트리 출처이며, 비공식 git 또는 사설 레지스트리 의존성이 없음을 확인했습니다.
- **핵심 암호화·보안 크레이트**: `aes-gcm`, `chacha20poly1305`, `argon2`, `sha2`, `zeroize`(RustCrypto 공식), `rand`, `flate2`, `tar`, `walkdir` 등 생태계 표준 크레이트만 사용하며 취약점 0건입니다.
- **초기 `cargo audit` 검출 내역**:
  - High 취약점 2건: `quick-xml 0.30.0` (`RUSTSEC-2026-0194`, `RUSTSEC-2026-0195`) — Linux 전용 `eframe -> accesskit_unix -> atspi -> zbus_xml` 경로
  - 직접 의존성 Unmaintained 1건: `chrono 0.4.45` (`RUSTSEC-2026-0543`)

### 8.2 공급망 보안 조치 및 전후 비교
1. **GUI 의존성 Cargo `gui` feature 분리**: `default = ["gui"]`로 GUI/OS 통합 크레이트를 선택 의존성으로 분리하고, 헤드리스 CLI(`ffen-cli`)를 `--no-default-features`로 독립 빌드할 수 있도록 구성했습니다. (`.github/workflows/release.yml` 반영)
2. **`eframe` / `egui` 기본 feature 최소화**: `default-features = false` 적용 및 불필요한 `accesskit` 경로 제거로 `quick-xml 0.30.0` High 취약점 2건을 완전히 제거했습니다.
3. **`chrono` → `jiff 0.2` 교체**: 유지보수가 활발한 `jiff`로 이전하면서 RFC 3339 직렬화 호환성을 유지했습니다.

| 지표 | 조치 전 | 조치 후 |
|---|---:|---:|
| **`cargo audit` High 취약점** | 2건 (`quick-xml 0.30.0`) | **0건** |
| **직접 의존성 Unmaintained 경고** | 1건 (`chrono`) | **0건** |
| **`cargo audit` 전체 허용 경고** | 12건 | **8건** |
| **`Cargo.lock` 전체 크레이트 수** | 554개 | **525개 (-29)** |
| **헤드리스 `ffen-cli` 고유 크레이트 수** | 554개 | **118개 (-79%)** |

---

## 9. 테스트 · 문서 · 릴리스 검증 요약

- **문서 및 릴리스 보강**:
  - `docs/FORMAT.md`에 `header_bound_aad`, `recovery_kdf_params`, `manifest.json`/`outer_manifest.json`/`KeyRecord` 스키마, gzip 컨테이너, `FFENP1`(`.ffenp`) 포맷 명세를 추가했습니다.
  - `.github/workflows/release.yml`에 `linux-aarch64`, `macos-x86_64` 타깃과 헤드리스 `ffen-cli` 빌드를 반영했습니다.
- **최종 검증 결과**:
  - `cargo audit`: **0 vulnerabilities**
  - `cargo fmt --all -- --check`: **통과**
  - `cargo clippy --all-targets -- -D warnings` 및 `--no-default-features --bin ffen-cli`: **경고 0건 통과**
  - `cargo test --all-targets`: **전체 통과** (단위 97건, CLI 통합 `tests/cli_integration.rs` 1건, 동결 v1/`.ffenp` 하위 호환 `tests/compat_fixtures.rs` 2건, 파서/스트림 퍼즈 `tests/fuzz_parsers.rs` 4건)
