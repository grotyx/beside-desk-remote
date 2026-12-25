# BesideDesk

BesideDesk는 Tailscale을 기반으로 만든 안전한 원격 데스크톱 앱입니다. Windows, macOS, Linux에서 쓸 수 있고, 같은 네트워크(LAN) 연결과 인터넷 직접 연결도 지원합니다.

[홈페이지](https://besidedesk.hwanis.com) · [다운로드](https://github.com/grotyx/beside-desk-remote/releases) · [사용 설명서](docs/manual.ko.md) · [English](README.md)

<img src="docs/img/approval.ko.webp" alt="확인된 Tailscale 계정과 기기를 보여 주는 화면 공유 요청 창" width="480">

## 기능

- **원격 제어**: 여러 모니터 전환, 한글 입력, 단축키 전달을 지원합니다. 공개된 설치 파일은 영상 코덱으로 VP9를 씁니다.
- **클립보드와 파일**: 텍스트, 이미지, 파일, 폴더를 주고받습니다. 권한은 방향별로 따로 정합니다.
- **컴퓨터 소리**: 소리 공유 권한을 따로 정합니다. 접속하는 쪽에서는 음소거와 음량을 조절하고, 공유하는 쪽에서는 언제든 소리 공유를 멈출 수 있습니다.
- **무인 접속**: 신뢰하는 기기가 승인 없이 접속하도록 허용할 수 있습니다. Windows에서 로그인 화면 서비스(선택 사항)를 설정하면 서비스에서 허용한 기기로 잠금 화면, 로그인 화면, UAC 창도 제어할 수 있습니다.
- **여러 연결 방법**: Tailscale, LAN, 인터넷 직접 연결을 지원합니다. 직접 운영하는 중계 서버와 ID 서버를 쓸 수도 있습니다.
- **서명된 업데이트**: 서명을 확인한 업데이트만 설치합니다. Windows MSI와 Linux `.deb` 패키지는 자동 설치를 지원합니다.

## 설치

- **Windows**: x64 `.msi`를 열어 설치한 뒤 시작 메뉴에서 BesideDesk를 엽니다.
- **Linux**: Debian이나 Ubuntu에서는 `.deb`를 설치합니다. Fedora나 openSUSE에서는 `.rpm` 패키지를 씁니다. RPM을 직접 만들려면 [패키징 안내](docs/packaging.md)를 참고하세요.
- **macOS**: 설치 파일은 아직 공개하지 않았습니다. macOS 12.3 이상이면 소스에서 빌드한 앱을 실행할 수 있습니다. [빌드 안내](docs/build.md)와 [패키징 안내](docs/packaging.md)를 참고하세요.

공개된 설치 파일은 [GitHub 릴리스 페이지](https://github.com/grotyx/beside-desk-remote/releases)에서 받으세요.

## 빠른 시작

1. 두 컴퓨터에서 BesideDesk를 엽니다. 화면을 공유할 컴퓨터의 **홈**에서 **수신 재개**를 누릅니다.
2. 두 컴퓨터 모두 Tailscale을 쓴다면 접속하는 쪽의 **Tailscale** 탭을 열고 **내 Tailscale 기기**에서 상대를 고릅니다. LAN이나 인터넷으로 직접 연결하려면 **IP / LAN** 탭에 상대 주소나 **연결 코드**를 입력합니다.
3. **연결**을 누릅니다. 비밀번호를 묻는 창이 뜨면 상대 화면의 8자리 **일회용 비밀번호**를 입력하고 **비밀번호 확인**을 누릅니다.
4. 공유하는 쪽에서 허용할 권한을 확인하고 **화면 공유 허용**을 누릅니다.

터미널에서 쓰려면 `besidedesk --help`를 실행하거나 [명령줄 안내](docs/manual.ko.md#12-명령줄-사용)를 참고하세요.

## 보안 모델

세션은 종단 간 암호화되며, 중계 서버를 거쳐도 마찬가지입니다. 처음에는 접속 받기가 꺼져 있고, 연결에 BesideDesk가 운영하는 서버를 쓰지 않습니다. 접속 받기를 켠 뒤에도 기본 설정에서는 처음 보는 기기가 접속할 때 일회용 비밀번호와 공유하는 쪽의 승인이 필요합니다. 공유하는 쪽은 권한을 정하고, 공유 배너에서 언제든 제어를 멈추거나 연결을 끊을 수 있습니다. 접속과 권한 변경은 변조를 감지할 수 있는 기록으로 남기며, 화면, 비밀번호, 입력 내용은 기록하지 않습니다.

네트워크가 서로 다르면 공유기 포트를 열 필요가 없는 Tailscale을 권장합니다. 상대의 신원은 접속을 받는 컴퓨터의 Tailscale로 확인합니다. 기기나 계정 규칙을 정하면 Tailscale 연결에서 일회용 비밀번호와 승인을 생략할 수 있습니다. 이 규칙은 믿을 수 있는 기기에만 쓰세요.

## 문서

| 문서 | 내용 |
|:--|:--|
| [한국어 사용 설명서](docs/manual.ko.md), [영어 사용 설명서](docs/manual.en.md) | 설치, 연결, 권한, 문제 해결 |
| [빌드 안내](docs/build.md) | 코덱, NASM, 빌드 옵션 |
| [패키징 안내](docs/packaging.md) | 설치 파일 만들기와 업데이트 게시 |
| [모니터 없는 컴퓨터](docs/headless.md) | 모니터 없이 화면 공유하기 |
| [디렉터리 프로토콜](docs/plan/M2-directory.md) | ID 서버 규격 |
| [변경 기록](CHANGELOG.md) | 버전별 변경 사항 |

## 소스에서 빌드

`rust-toolchain.toml`에 지정된 Rust 툴체인을 사용합니다. [빌드 안내](docs/build.md)의 의존성을 설치한 뒤 아래 명령을 실행하세요.

```sh
cargo build --release -p rc
```

빌드한 실행 파일은 `target/release/besidedesk`입니다(Windows에서는 `besidedesk.exe`). 설치 파일을 만들려면 [패키징 안내](docs/packaging.md)를 참고하세요. 전체 테스트는 `cargo test`로 실행합니다.

## 프로젝트 구조

| 경로 | 역할 |
|:--|:--|
| `apps/rc`, `apps/rc-directory` | 데스크톱 앱, 명령줄, 업데이트, Windows 서비스, ID 서버 |
| `crates/rc-ui`, `crates/rc-host`, `crates/rc-viewer` | 사용자 인터페이스, 호스트 세션, 뷰어 세션 |
| `crates/rc-transport`, `crates/rc-proto`, `crates/rc-auth`, `crates/rc-tailnet` | 연결, 프로토콜, 인증, Tailscale 연동 |
| `crates/rc-capture`, `crates/rc-input`, `crates/rc-codec`, `crates/rc-codec-mf`, `crates/rc-vpx-sys` | 화면 캡처, 입력, 영상 |
| `crates/rc-transfer`, `crates/rc-store`, `crates/rc-platform` | 파일·클립보드 전송, 로컬 저장소, OS별 도우미 |
| `packaging` | 플랫폼별 설치 파일 빌드 스크립트 |

## 기여와 이슈

풀 리퀘스트를 환영합니다. 버그를 제보할 때는 앱 버전, 운영체제, 연결 방식, 재현 순서를 적어 주세요. 로그나 스크린샷에 있는 개인정보는 미리 지워 주세요. 버그와 기능 제안은 저장소의 **Issues** 탭에 올려 주세요.

보안 문제는 [contact@hwanis.com](mailto:contact@hwanis.com)으로 비공개 제보해 주세요.

## 라이선스

BesideDesk는 [GNU Affero General Public License v3.0](LICENSE)(AGPL-3.0-only)에 따라 배포합니다.

Tailscale은 Tailscale Inc.의 등록 상표입니다. BesideDesk는 독립 프로젝트이며 Tailscale Inc.와 제휴하거나 Tailscale Inc.의 보증을 받은 제품이 아닙니다.

BesideDesk가 마음에 드신다면 이 저장소에서 별(Star)을 눌러 주세요. 다른 분들이 찾는 데 도움이 됩니다.
