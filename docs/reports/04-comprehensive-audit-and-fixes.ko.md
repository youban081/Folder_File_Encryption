# 종합 보안·신뢰성·성능·UX 점검 및 개선 보고서 (4차)

- **작성일**: 2026-12-08
- **대상**: `ffen` 전체 코드베이스 (`src/**`, `tests/**`, `.github/workflows/release.yml`)
- **성격**: 내부 정적·동적 코드 감사, 일괄 수정, 회귀 테스트 추가 및 전체 검증 기록 (독립 외부 감사 인증 아님)

---

## 1. 점검 개요

기존 1~3차 검토·최적화 이후의 최신 코드베이스를 대상으로 암호화·키스토어·파일시스템, 파이프라인, 백그라운드 워커·감시 폴더, GUI·UX·트레이, CI/릴리스 파이프라인 5개 영역을 정밀 점검했습니다. 발견한 보안·무결성·동시성·성능·UX 결함을 일괄 수정하고, 핵심 보안 계약에 대한 회귀 테스트 5건을 추가해 전체 검증 매트릭스를 통과시켰습니다.

### 변경 파일 요약 (`git diff --stat` 기준)
- **핵심 보안/FS/암호화**: `src/secure_fs.rs`, `src/crypto.rs`, `src/keystore.rs`, `src/config.rs`
- **파이프라인**: `src/pipeline/encrypt.rs`, `src/pipeline/decrypt.rs`, `src/pipeline/archive.rs`, `src/pipeline/wipe.rs`, `src/pipeline/standalone.rs`, `src/pipeline/mod.rs`
- **워커·감시 폴더**: `src/worker/mod.rs`, `src/worker/watch.rs`, `src/worker/tests.rs`
- **GUI·트레이**: `src/ui/auth.rs`, `src/ui/tray.rs`, `src/ui/app/mod.rs`, `src/ui/app/events.rs`, `src/ui/app/modals.rs`, `src/ui/app/settings.rs`, `src/ui/app/workspace.rs`
- **CI·테스트**: `.github/workflows/release.yml`, `tests/security_regressions.rs`

---

## 2. 영역별 수정 내역 및 개선 결과

### 2.1 파일시스템·암호화·키스토어·설정

| 항목 | 기존 문제 (Before) | 수정 내용 (Fix) | 개선 결과 (After) |
|---|---|---|---|
| **다중 사용자 Unix `/tmp` 락·워크스페이스 강화** (`src/secure_fs.rs`) | `coordination_lock()`과 `workspace_root()`가 공용 `/tmp`에 예측 가능한 경로를 사용하고, `O_NOFOLLOW`·소유자(`uid == geteuid()`)·`0o700` 권한 검증이 없어 로컬 DoS 및 디렉터리 선점 위험이 있었습니다. | Unix에서 `ProjectDirs::runtime_dir()` / `data_local_dir()` 하위를 우선 사용하고, `ensure_private_root_dir()`로 소유자·`0o700`을 검증하며, 락 파일을 `O_NOFOLLOW` + `fstat` 소유자·일반 파일 확인 후 잠그도록 변경했습니다. | 타 로컬 사용자가 `/tmp` 경로를 선점해 DoS를 유발하거나 스테이징 루트를 가로채는 공격을 차단합니다. |
| **Unix 디스크 여유 공간 조회 `libc::statvfs` 전환** (`src/secure_fs.rs`) | `available_disk_space()`가 매 호출마다 `PATH` 기반 `df -Pk` 서브프로세스를 실행하고 텍스트를 파싱했으며, 단일 상대 경로(`out.ffen`)에서 `None`을 반환했습니다. | `libc::statvfs` 직접 호출로 교체하고 빈 부모 경로를 `.`로 정규화했습니다. (`parse_df_pk_available_bytes` 제거) | `PATH` 하이재킹·마운트 경로 파싱 오류를 제거하고, 대량 아카이브 해제 시 수천 번의 `fork`/`exec` 오버헤드를 없앴습니다. |
| **`sync_tree` 읽기 전용 파일 및 심볼릭 링크 처리** (`src/secure_fs.rs`) | 모든 비-디렉터리 항목을 `read(true).write(true)`로 열어 `0o444` 파일(`.git/objects/*` 등) 복원 시 `PermissionDenied`로 게시가 실패했고, 심볼릭 링크를 따라갔습니다. | 루트 `symlink_metadata` 검사, 순회 중 심볼릭 링크 스킵, Unix `O_RDONLY \| O_NOFOLLOW` `sync_all()` 적용. | 읽기 전용 파일이 포함된 폴더 복원·게시가 정상 동작하며 심볼릭 링크 추적 위험이 사라졌습니다. |
| **Windows 긴 경로·리파스 포인트 보강** (`src/secure_fs.rs`) | `wide()`가 `\\?\` 접두사 적용 시 `/` → `\` 정규화와 UNC(`\\?\UNC\...`)를 처리하지 않았고, `FindFirstFileW`가 끝 `\` 경로에서 실패했습니다. | `/` → `\` 정규화, UNC 경로 변환, `FindFirstFileW` 호출 전 후행 `\` 제거를 반영했습니다. | 긴 경로·UNC 경로 및 후행 구분자가 붙은 OneDrive 클라우드 폴더 오차단을 방지합니다. |
| **공통 `secure_fs::atomic_write` 및 `create_private_dir_all` 통합** (`src/secure_fs.rs`, `src/keystore.rs`, `src/config.rs`) | `keystore.rs`와 `config.rs`에 보안 보장이 서로 다른 `atomic_write`가 중복 구현되어 있었고, Windows 이름 변경 재시도도 빠져 있었습니다. | `reject_links`, `create_private_file`, `sync_all`, Windows `PermissionDenied` 재시도, `sync_parent`를 통합한 `secure_fs::atomic_write`로 일원화했습니다. | 키스토어와 설정 파일 모두 일관된 원자적·비공개 쓰기 및 Windows 백신/동시 읽기 충돌 완화를 보장합니다. |
| **키스토어 읽기 상한·락·백업 복원 안전성** (`src/keystore.rs`) | `save()`/`export_backup()`가 64 MiB 상한 없는 `fs::read`를 사용했고, `lock_destination()`에 `O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT`가 없었으며, `import_backup*` 쓰기 실패 시 부분 파일이 남을 수 있었습니다. | `read_bounded()` 통일, 락 파일 링크 차단 플래그 추가, 파일 생성 성공 후 쓰기/동기화 실패 시에만 부분 파일 정리(기존 대상 파일 보존)를 적용했습니다. | OOM DoS·락 심볼릭 링크 TOCTOU·손상된 부분 백업 잔류를 방지합니다. |
| **설정 파일 로드 상한 및 안전한 `.corrupt` 백업** (`src/config.rs`) | `AppConfig::load`가 무제한 `read_to_string`과 링크/권한 미검사 `fs::copy`를 사용했습니다. | 1 MiB 읽기 상한, `reject_links`, `create_private_file` 기반 `.corrupt` 백업으로 교체했습니다. | 비정상 대용량 설정 파일이나 심볼릭 링크를 통한 파일 덮어쓰기를 차단합니다. |
| **복호화 청크 버퍼 지연 할당** (`src/crypto.rs`) | `decrypt_stream`이 청크 0 인증 전에 `header.chunk_size + 16`(최대 64 MiB)을 즉시 선할당했습니다. | 실제 읽은 `ct_len`에 맞춰 `ct_buf`를 지연 확장(`resize`)하도록 변경했습니다. | 64바이트 악성 헤더로 대량 메모리를 선할당시키는 DoS를 차단합니다. |

---

### 2.2 파이프라인 (`src/pipeline/*`)

| 항목 | 기존 문제 (Before) | 수정 내용 (Fix) | 개선 결과 (After) |
|---|---|---|---|
| **오류·취소 경로 미저장 키 레코드 누수 수정** (`src/pipeline/encrypt.rs`) | `encrypt_single_file`·`encrypt_folder`에서 `check_cancelled()?`, `checked_add()?`, `update_record_unsaved()?` 경로가 `remove_records_unsaved`를 건너뛰어 고아 키가 메모리에 남아 다음 저장 시 DB에 영구 기록되었습니다. | 커밋·검증·저장 구간을 단일 결과 블록으로 묶어 모든 오류/취소 경로에서 미저장 키 레코드를 일괄 롤백하도록 보강했습니다. | 암호화 취소·오류 시 키스토어에 고아 키가 절대 누적되지 않습니다. |
| **이중 외곽 볼트 검증 제거** (`src/pipeline/encrypt.rs`, `src/pipeline/mod.rs`) | 게시 직전 `verify_encrypted_vault`로 외곽 볼트를 1회 전체 복호화한 뒤 곧바로 `verify_vault_deep`으로 다시 외곽·내부·파일 전체를 복호화했습니다. | 중복된 `verify_encrypted_vault` 패스를 제거하고 `verify_vault_deep` 단일 전체 검증으로 통합했습니다. | 동일한 100% AEAD+SHA-256+내부키 무결성 보장을 유지하면서 암호화 시 외곽 컨테이너 읽기·복호화 I/O를 절반으로 줄였습니다. |
| **게시 후 원본 삭제 실패 처리 개선** (`src/pipeline/encrypt.rs`) | 볼트 게시와 키 저장이 완료된 뒤 `delete_original_path`가 실패하면 전체 암호화 실패(`Err`)로 반환되어 UI 목록 갱신과 자동 백업이 누락되었습니다. | 삭제 실패를 `original_deleted: false`와 `original_delete_warning: Some(...)`으로 반환하도록 변경했습니다. | 이미 게시된 볼트가 정상 등록·백업되고, 감시 모드에서 무한 재암호화 루프에 빠지지 않습니다. |
| **Gzip/TAR 압축 폭탄 방어 및 아카이브당 1회 공간 검사** (`src/pipeline/archive.rs`) | `GzDecoder`에 해제 바이트 상한이 없어 PAX 확장 헤더·gzip 폭탄으로 OOM/CPU 고갈이 가능했고, 파일마다 디스크 공간 검사를 반복했으며, 디스크 항목에 호스트 `uid`/`gid`/`mtime`이 기록되었습니다. | `BoundedReader`로 매니페스트 읽기(`MAX_MANIFEST_BYTES + 1 MiB`)와 전체 해제(`MAX_VAULT_BYTES + 헤더 여유분`)를 하드 캡으로 제한하고, 디스크 여유 공간은 아카이브당 1회 조회 후 메모리 예산으로 추적하며, `TarInput::Disk`에도 정규화된 합성 TAR 헤더를 사용했습니다. | 압축 폭탄 DoS를 차단하고, 대량 파일 복원 성능을 크게 개선하며, 호스트 메타데이터 누출을 없앴습니다. |
| **보안 삭제 `fchmod` 및 0바이트 읽기 전용 파일 수정** (`src/pipeline/wipe.rs`) | 읽기 전용 해제 시 `fs::set_permissions`(심볼릭 링크 추적 가능)를 썼고, `len > 0` 블록 안에 있어 Windows에서 0바이트 읽기 전용 파일 삭제가 실패했습니다. | `O_NOFOLLOW`로 연 프로브 핸들에서 `probe.set_permissions()`(`fchmod`)를 수행하고, 0바이트 파일에도 읽기 전용 속성을 해제하도록 수정했습니다. 중복 `reject_unpreserved_streams` 호출도 정리했습니다. | 심볼릭 링크 `chmod` TOCTOU를 제거하고 0바이트 읽기 전용 파일 보안 삭제를 정상화했습니다. |
| **복호화 하위 디렉터리 비공개 권한 및 버퍼링** (`src/pipeline/decrypt.rs`, `src/pipeline/standalone.rs`) | 복호화된 하위 디렉터리가 umask(`0o755`)로 생성되었고, `decrypt.rs`는 비버퍼링 `File` 쓰기를, `standalone.rs`는 8 KiB 버퍼를 사용했으며, `.ffenp` 게시 전 검증·크기 제한·링크 검사가 빠져 있었습니다. | `create_private_dir_all`(`0o700`) 적용, 256 KiB `BufReader`/`BufWriter` 통일, `.ffenp` `MAX_VAULT_BYTES`·게시 전 AEAD 스트림 검증·`reject_links(vault_path)` 추가. | 다중 사용자 환경의 평문 디렉터리 노출을 막고, 독립 `.ffenp` 포맷의 안전성과 I/O 성능을 `.ffen` 수준으로 끌어올렸습니다. |

---

### 2.3 백그라운드 워커 및 감시 폴더 (`src/worker/*`)

| 항목 | 기존 문제 (Before) | 수정 내용 (Fix) | 개선 결과 (After) |
|---|---|---|---|
| **재귀 감시 하위 파일-상위 폴더 500ms 경합 수정** (`src/worker/mod.rs`) | 새 폴더와 내부 파일이 함께 생성될 때 파일이 500ms 먼저 준비되어 `covered_dirs`를 우회해 단독 2중 볼트로 먼저 암호화되고, 500ms 뒤 폴더가 다시 이중 암호화되었습니다. | 하위 파일 승격 전 `active.pending`에 상위 디렉터리가 대기 중이면 승격을 보류하도록 수정했습니다. | 새 폴더 트리가 단일 3중 볼트로 깔끔하게 묶여 암호화됩니다. |
| **감시 루프 타이머 기아(Starvation) 및 오버플로우 즉시 처리** (`src/worker/mod.rs`) | 이벤트가 50ms 간격보다 빠르게 들어오면 `after(delay)`가 매번 리셋되어 `process_ready_watch_items()`와 `watch_overflow` 처리가 무기한 지연되었습니다. | 루프 전체에서 유지되는 고정 `Instant` 데드라인을 사용하고, `watch_overflow` 감지 시 루프 최상단에서 즉시 처리하도록 변경했습니다. | 대량 파일 이벤트 폭주 상황에서도 안정성 체크와 오버플로우 안전 정지가 지연 없이 동작합니다. |
| **지연 원본 삭제 TOCTOU 축소** (`src/worker/mod.rs`) | 원본 스냅샷 검증을 먼저 하고 시간이 오래 걸리는 `verify_vault_deep` 뒤에 삭제해, 검증 중 원본이 변경되어도 삭제될 수 있었습니다. | 볼트 해시·키스토어 영속성·`verify_vault_deep`을 먼저 완료한 뒤 삭제 직전에 `snapshot.verify`를 수행하도록 순서를 재배치했습니다. | 대용량 볼트 지연 삭제 시 원본 변경 감지 레이스 구간을 최소화합니다. |
| **볼트 삭제 시 헤더 ID 검증** (`src/worker/mod.rs`) | `handle_delete_vault_record`가 전달된 `vault_path`의 헤더 `entry_id`나 일반 파일 여부를 검증하지 않고 삭제했습니다. | `symlink_metadata`로 일반 파일 여부를 확인하고 `read_vault_header(path)?.entry_id == vault_id` 일치 시에만 삭제하도록 강제했습니다. | 경로 불일치·오래된 경로로 인한 무관한 파일/디렉터리 삭제 사고를 원천 차단합니다. |
| **감시 압축 설정 연동·취소 대응·상태 정리** (`src/worker/mod.rs`, `src/worker/watch.rs`) | 감시 모드가 `compress: false`로 고정되어 있었고, `capture_watch_dir_snapshot`이 취소 플래그를 확인하지 않았으며, 실패/취소 항목도 `recently_processed`에 기록되고 취소 시 오류 이벤트가 발생했습니다. | `compress` 옵션을 `StartWatchFolderWithOptions`·`ActiveWatcher`에 연동하고, `capture_watch_dir_snapshot`에 취소 체크를 추가하며, 성공 시에만 `recently_processed`를 기록하고, 취소는 경고 로그로 처리, 키스토어 전환 시 `pending_deletions`를 초기화했습니다. | 감시 모드의 설정 일관성·잠금 응답성·오류 복구력이 개선되었습니다. |

---

### 2.4 GUI · 보안 · UX · 라이트 테마 (`src/ui/*`)

| 항목 | 기존 문제 (Before) | 수정 내용 (Fix) | 개선 결과 (After) |
|---|---|---|---|
| **잠금 후 인플라이트 이벤트 게이팅 & 일관된 세션 초기화** (`src/ui/app/mod.rs`, `src/ui/app/events.rs`) | `LockKeystore` 전송 직후 큐에 남아 있던 `RecoveryKeyRotated`/`Unlocked`/`VaultList`/`VaultInspected`/`PromptDeleteOriginals`가 잠금 상태를 덮어쓰거나 복구 키 모달을 다시 열 수 있었고, 잠금 시 `logs`와 일부 상태 필드가 초기화되지 않았습니다. | `lock_pending` 게이팅을 도입해 `WorkerEvent::Locked` 도착 전까지 이전 세션 이벤트를 폐기하고, `clear_unlocked_session_state()`로 모든 세션 상태와 경로 로그(`self.logs`)를 일괄 초기화하도록 통일했습니다. | 잠금 직후의 레이스 조건과 메모리 내 민감 경로 잔류를 차단합니다. |
| **유휴 자동 잠금 우회 차단 & 트레이 종료/잠금 정리** (`src/ui/app/events.rs`) | `WindowFocused(false)`/`PointerGone` 및 백그라운드 `PromptDeleteOriginals`가 활동으로 간주되었고, OS 절전·장시간 파일 다이얼로그 복귀 시 포커스 이벤트가 만료 검사보다 먼저 `last_activity`를 리셋했습니다. | 만료 검사를 입력 체크보다 **먼저** 실행하고, 실제 사용자 입력 이벤트(`Key`, `Text`, `PointerButton`, `PointerMoved`, `MouseWheel`, `Touch`, `dropped_files`)만 활동으로 인정하도록 수정했습니다. `TrayAction::Quit`/`QuickLock` 시 비밀값과 클립보드를 즉시 소거합니다. | 절전·대화상자·백그라운드 작업으로 인한 자동 잠금 우회를 차단합니다. |
| **인증·복구 키 비밀값 소거 강화** (`src/ui/auth.rs`) | `AuthAction` 비밀 필드가 일반 `String`이었고, `format_printable_recovery_sheet`의 `escaped_key`가 소거되지 않았으며, `clear_recovery_clipboard_now()`가 대기 중인 클립보드 타이머 세대(`CLIPBOARD_CLEAR_GEN`)를 갱신하지 않았습니다. 미사용 비인증 `AuthAction::ImportBackup`도 남아 있었습니다. | `AuthAction` 비밀 필드를 `Zeroizing<String>`으로 전환, 미사용 `ImportBackup` 제거, `escaped_key` `Zeroizing` 적용, `clear_recovery_clipboard_now()`에서 `CLIPBOARD_CLEAR_GEN` 증가, 복구 모드에서 백업 가져오기 버튼 오동작 방지. | UI 레이어의 비밀값 메모리·클립보드 수명 관리를 일관되게 강화했습니다. |
| **라이트 테마 가독성 전면 복구** (`src/ui/auth.rs`, `src/ui/app/settings.rs`, `src/ui/app/workspace.rs`, `src/ui/app/modals.rs`) | 다수의 카드 제목·프롬프트·언어 카드에 `Color32::WHITE`와 다크 고정 배경색이 남아 라이트 테마에서 흰 배경 위 흰 글씨로 보이지 않았습니다. | `ThemePalette::for_ctx()`의 `text_primary`, `text_secondary`, `text_muted`, `inset_bg`, `card_bg`, `card_stroke`로 일괄 교체했습니다. | 라이트·다크 테마 모두에서 높은 대비와 가독성을 유지합니다. |
| **트레이 다국어 실시간 갱신 & 모달 UX·성능 개선** (`src/ui/tray.rs`, `src/ui/app/mod.rs`, `src/ui/app/modals.rs`) | 언어 전환 시 트레이 메뉴·툴팁이 갱신되지 않았고, 140% 확대 시 고정 폭 모달이 잘렸으며, 미리보기 검색창 `Esc`가 모달을 닫았고, 삭제 대상/미리보기 모달에서 매 프레임 `is_dir()` 시스콜과 O(N) 문자열 할당이 발생했습니다. | `SystemTray::set_language()` 연동, 모달 폭을 `content_rect().width() - 32.0`으로 클램핑, 파괴적 모달 버튼 `!busy` 게이팅, 검색창 `Esc` 처리(`has_focus() \|\| lost_focus()`), `is_dirs`·`rel_paths_lower`·`total_bytes` 사전 캐싱, 볼트 재연결 시 stale `vault_health` 배지 정리. | 다국어·고배율 접근성·응답성이 크게 향상되었습니다. |

---

### 2.5 CI / 릴리스 파이프라인 (`.github/workflows/release.yml`)
- **문제**: 의존성 라이선스 번들링 스텝이 Linux/macOS 러너에서도 `shell: pwsh` + `python` 명령에 의존해 `ubuntu-24.04-arm` 등에서 환경 차이로 실패할 위험이 있었습니다.
- **수정**: Windows(`shell: pwsh`)와 Unix(`shell: bash`, `command -v python3 || command -v python`)로 스텝을 분리했습니다.

---

## 3. 추가된 회귀 테스트

1. `secure_fs::tests::available_disk_space_handles_relative_nonexistent_path` (`src/secure_fs.rs`): 단일 상대 경로에 대한 `statvfs` 여유 공간 조회 검증.
2. `secure_fs::tests::sync_tree_handles_readonly_files_without_permission_error` (`src/secure_fs.rs`): Unix `0o444` 읽기 전용 파일 포함 트리 `sync_tree` 성공 검증.
3. `secure_wipe_removes_readonly_zero_byte_file` (`tests/security_regressions.rs`): 0바이트 읽기 전용 파일의 보안 삭제 성공 검증.
4. `gzip_decompression_bomb_is_rejected_during_inspection` (`tests/security_regressions.rs`): 36 MiB 0-블록 압축 폭탄 `.ffen`이 `inspect_vault` 단계에서 메모리 폭발 없이 거부되는지 검증.
5. `delete_vault_with_file_refuses_mismatched_vault_id_and_preserves_target` (`tests/security_regressions.rs`): `DeleteVaultWithFile`에 다른 볼트의 파일 경로가 전달될 때 헤더 ID 불일치를 감지해 파일과 키 기록을 모두 보존하는지 검증.

---

## 4. 최종 검증 결과

Linux 환경(Rust toolchain, `--locked`)에서 아래 전체 명령을 실행하여 모두 통과했습니다.

| 검증 명령 | 결과 |
|---|---|
| `cargo fmt --all -- --check` | **통과** |
| `cargo clippy --locked --all-targets -- -D warnings` | **통과 (경고 0건)** |
| `cargo test --locked --all-targets` | **통과 (120 passed, 0 failed, 1 ignored bench)** — lib 101, compat 2, fuzz 4, security_regressions 13 |
| `cargo test --locked --no-default-features --all-targets` | **통과 (97 passed, 0 failed, 1 ignored bench)** — lib 78, compat 2, fuzz 4, security_regressions 13 |
| `cargo check --locked --no-default-features --lib` | **통과** |

---

## 5. 향후 선택적 구조 개선 과제

이번 작업은 기존 `.ffen` v1 / `.ffenp` 바이너리 호환성과 공개 API 안정성을 유지하면서 모든 보안·신뢰성·성능·UX 결함을 해결하는 데 집중했습니다. 중장기 유지보수 관점에서 아래 구조 리팩터링을 추가 고려할 수 있습니다.
- `FfenApp`(UI)의 잠금 해제 세션 필드를 `Option<UnlockedSession>`으로 타입 수준 분리.
- `WorkerState`(`src/worker/mod.rs`)의 감시 폴더 상태 머신과 키스토어 핸들러를 별도 서브모듈로 분리.
- macOS 릴리스 아티팩트를 `.app`/`.dmg` 번들로 패키징하여 공증 티켓 스테이플링(`xcrun stapler staple`) 지원.
