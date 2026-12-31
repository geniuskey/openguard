# OpenGuard

> Inspect before you trust. Harden before you distribute.

OpenGuard는 공개 소프트웨어의 **특정 버전**을 정확한 commit과 파일 해시로 고정한 뒤 다음 작업을 수행합니다.

- 소스, 의존성, 원본 배포 바이너리를 분석합니다.
- 격리된 샌드박스에서 원본의 실제 네트워크·파일·프로세스 동작을 기록합니다.
- 정책 프로파일(예: *Offline*)에 맞춰 검토된 소규모 패치를 적용합니다.
- 네트워크 없이 소스에서 다시 빌드합니다.
- 결과물을 원본과 같은 조건으로 다시 검사해 나란히 비교합니다.
- 무엇을 어떤 도구 버전·DB 날짜로 검사했고, 무엇이 발견·변경됐고, 무엇을 검사하지 못했는지 모두 기록합니다.

목표는 특정 바이너리가 어떻게 분석·수정·빌드됐는지, 무엇이 아직 확인되지 않았는지를 누구나 확인하고 재현할 수 있게 하는 것입니다.

OpenGuard는 백신이나 공식 인증이 **아니며**, 어떤 보증도 하지 않습니다. "미탐지(not_detected)"는 기록된 조건에서 검사를 수행했지만 아무것도 찾지 못했다는 뜻일 뿐, 안전하다는 뜻이 아닙니다.

**현재 상태: v0.2 진행 중.** 레퍼런스 레시피 1개: [Herdr 0.9.5, Offline 프로파일](recipes/herdr/0.9.5/). 대상 플랫폼은 linux/x86_64, linux/aarch64, windows/x86_64입니다.

| 대상 | 실행 확인 환경 |
|---|---|
| linux/x86_64 | Ubuntu 22.04, RHEL 8.10(UBI 8.10), Debian 12 컨테이너 + Rocky Linux 8.10 VM(RHEL 8 커널 계열) |
| linux/aarch64 | Ubuntu 22.04, RHEL 8.10(UBI 8.10), Debian 12 컨테이너 |
| windows/x86_64 | 아웃바운드가 차단된 일회용 Windows Server 2022 VM |

컨테이너는 호스트 커널을 쓰므로 배포판의 사용자 공간(라이브러리, 셸, git)만 확인합니다. RHEL 8 커널은 x86_64에서 Rocky Linux 8.10 VM으로 확인합니다.

## 빠른 시작

필요 환경: Docker(macOS/Windows는 Docker Desktop, Linux는 Docker Engine), Go 1.23 이상, git, 디스크 약 5 GB
새 빌더·관찰용 이미지를 만들면 바로 전 이미지 하나만 남기고 더 오래된 것은 자동으로 지웁니다.

```sh
go build -o bin/ ./cmd/...                               # openguard, og-observe
./bin/openguard doctor                                   # 격리 환경 확인
./bin/openguard validate recipes/herdr/0.9.5
./bin/openguard run recipes/herdr/0.9.5 --target linux/aarch64 --profile offline
./bin/openguard catalog add work/runs/herdr-0.9.5-offline-linux-aarch64/<run-id>
./bin/openguard catalog build && open site/index.html
```

로컬에서는 Docker 호스트와 같은 아키텍처의 대상을 실행하세요. 나머지 대상은 GitHub Actions의 **Pipeline** 워크플로가 일회용 러너에서 빌드·검증하고, 보고서와 번들을 워크플로 artifact로 올립니다. Windows 대상은 일회용 VM에서만 실행됩니다.

upstream에 새 stable 버전이 나오면 **Upstream monitor** 워크플로가 이슈를 엽니다. 그러면 검토를 마친 레시피에서 다음 버전을 시작합니다.

```sh
./bin/openguard recipe port recipes/herdr/0.9.5 0.9.6    # recipes/herdr/0.9.6 과 PORT.md 생성
```

fork는 하지 않습니다. 버전마다 레시피 디렉터리를 따로 두고, 검토가 끝난 디렉터리는 다시 고치지 않습니다.

## 산출물

| 파일 | 내용 |
|---|---|
| `SECURITY_REPORT.md` / `report.json` | 배포 게이트, 변경사항, 원본 대비 비교, 전체 검사와 근거, 도구·조건, 한계 |
| `NETWORK_REPORT.json` | 관찰된 모든 외부 연결 시도. *프로그램 자체*와 *그 안에서 실행된 작업(셸·에이전트)*을 분리해 기록 |
| `bundle/<이름>/` | 빌드 파일, LICENSE, THIRD_PARTY_NOTICES, PATCHES.diff, 수정 소스 tarball, BUILD.md, SBOM, 보고서, 서명되지 않은 출처 증명, SHA256SUMS |
| `run.json` | 모든 입력(레시피·패치·소스·이미지·의존성)과 출력의 다이제스트, 모든 컨테이너 실행 설정 |

## 원칙

- 신뢰할 수 없는 코드는 작업용 PC에서 실행하지 않습니다. Linux에서는 네트워크 차단, 모든 capability 제거, 읽기 전용 루트, 자원 제한이 걸린 일회용 컨테이너나 네트워크 장치 없는 VM에서 실행합니다. Windows에서는 방화벽으로 아웃바운드를 막은 일회용 CI VM에서만 실행하며, 엔진이 실행 전에 차단 상태를 직접 확인합니다.
- 외부 분석 서비스에 아무것도 업로드하지 않습니다. OpenGuard 자체에는 텔레메트리가 없습니다.
- 검사하지 못한 항목은 `not_verified`, 실패한 항목은 `failed`로 표시하며, 이런 항목이 남아 있으면 배포 게이트는 `hold` 상태로 유지됩니다.
- 엔진은 배포를 승인하지 않습니다. 공개 배포에는 사람의 검토와 라이선스·상표 확인이 필요합니다.
- 원본 프로그램의 인증, 권한 검사, 라이선스 검증, 무결성 검증 같은 보안 통제를 우회하지 않습니다.

어떤 기준으로 대상을 고르고, 무엇을 바꾸고, 언제 결과를 인정하고, 누가 공개하는지: [동작 기준](docs/how-it-works.ko.md)

자세한 내용: [아키텍처](docs/architecture.md) · [개발 계획](docs/development-plan.md) · [정책](docs/policies.md) · [보안 정책](SECURITY.md) · [기여 가이드](CONTRIBUTING.md)

## 이름과 라이선스

"OpenGuard"는 가칭입니다. 동명의 보안 프로젝트가 있으므로 글로벌 공개 전에 상표와 혼동 가능성을 다시 검토해야 합니다. OpenGuard는 MIT 라이선스로 제공되며, 분석·재빌드한 소프트웨어는 각자의 라이선스를 따릅니다.
