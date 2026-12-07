# 검토·개선 기록

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md)

이 문서는 2026-12-04의 내부 검토와 개선 과정을 설명합니다. AI 도구를 활용한 소스 검토·로컬 검사이며 독립적인 외부 보안 감사나 안전성 인증이 아닙니다.

## 읽는 순서

1. [수정 전 감사](reports/01-initial-audit.ko.md)
2. [보안 수정 및 회귀 검증](reports/02-remediation.ko.md)
3. [GUI 전용 최적화](reports/03-optimization.ko.md)
4. [종합 보안·신뢰성·성능·UX 점검 및 개선 (4차)](reports/04-comprehensive-audit-and-fixes.ko.md)

## 현재 상태

CLI와 `.evault` 지원을 제거했습니다. `.ffen` v1 및 `.ffenp` 호환성을 유지합니다. 공개 준비 과정에서 단위·통합·변이 검사와 합성 fixture를 저장소에 복원하고 CI에 연결했습니다. 테스트는 릴리즈 실행 파일에 포함되지 않습니다.

## 검증 근거와 한계

최적화 당시 Windows에서 GUI 구성 117개, 핵심 구성 94개 검사를 통과했습니다. 아래 명령으로 현재 체크아웃을 재검사할 수 있습니다. OS별 검사 수는 조건부 테스트에 따라 다릅니다. Linux/macOS 실기동, 전원 차단·디스크 장애 주입, 실제 인증서 서명은 로컬에서 확인하지 않았습니다. 의존성 취약점 0건은 검사 당시 결과이며 이후에도 같다는 보장은 아닙니다.

## 성능 측정

파일 2,000개(2,137,600 bytes)를 이전/수정 후 번갈아 3회 실행했습니다. 기본 test profile의 중앙값은 암호화 9.642 → 6.535초(32.2% 단축), 복원 3.805 → 2.204초(42.1% 단축)였습니다. KDF는 타이머 밖이며 릴리즈 GUI 전체 성능 측정은 아닙니다. 기기와 작업에 따라 달라집니다.

## 공개 자료와 재현

상세 보고서는 당시 기록으로 보존합니다. 이후 변경은 이 안내와 Git 이력을 우선하세요. 실제 사용자 데이터·키·인증서, 원시 로그·빌드 캐시는 포함하지 않습니다. 테스트 fixture는 공개 비밀번호를 사용하는 합성 데이터입니다.

## 재검사

이번 공개 준비 후 같은 Windows 환경에서 GUI 117개·핵심 94개 검사를 다시 통과했습니다. 형식·정적 검사와 문서 내부 링크도 확인했습니다.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --all-targets
cargo test --locked --lib bench_encrypt_2000_small_files -- --ignored --nocapture
```

## 원격 CI 후속 수정

첫 원격 실행에서 Unix 키 저장소 잠금 충돌과 자동 백업 검사가 실패했습니다. 잠금 가드가 파일을 닫기 전에 OS 잠금을 명시적으로 해제하도록 수정하고, 복제 핸들이 남아 있어도 해제되는지 확인하는 회귀 검사를 추가했습니다. 기존 117/94개 수치는 당시 기록이며 새 검사 1개가 추가되었습니다.
