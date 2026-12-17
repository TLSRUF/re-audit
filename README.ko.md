<p align="center">
  <img src="assets/banner.jpg" alt="re-audit: 육각형 단계 노드(detect, read, strings, secrets, binary 또는 apk, summary)가 이어진 파이프라인과 은은한 헥스덤프 배경" width="100%">
</p>

<h1 align="center">re-audit</h1>

<p align="center">
  정적 분석 기반으로 리버스 엔지니어링을 보조하는 취약점 트리아지 도구.<br/>
  CLI로도, AI 에이전트가 직접 조작하는 <b>MCP 서버</b>로도 씁니다.<br/>
  Ghidra/Java 설치 0 · 프로젝트 DB 0 · 네트워크 요청 0 · 대상 실행 0.
</p>

<p align="center">
  <a href="https://github.com/TLSRUF/re-audit/actions/workflows/ci.yml"><img src="https://github.com/TLSRUF/re-audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <a href="https://m8ven.ai/mcp/tlsruf-re-audit-ark0u6?s=readme"><img src="https://m8ven.ai/badge/mcp/tlsruf-re-audit-ark0u6?v=485ca08589862abef831e98e8e11387b" alt="M8ven Score"></a>
  <a href="https://glama.ai/mcp/servers/TLSRUF/re-audit"><img src="https://glama.ai/mcp/servers/TLSRUF/re-audit/badges/score.svg" alt="TLSRUF/re-audit MCP server on Glama"></a>
</p>

<p align="center">
  <a href="README.md">English</a> | <b>한국어</b>
</p>

<p align="center">
  <a href="#01--왜-번거로운가">01 왜 번거로운가</a> ·
  <a href="#02--무엇이-달라지는가">02 무엇이 달라지는가</a> ·
  <a href="#03--왜-믿을-수-있는가">03 왜 믿을 수 있는가</a> ·
  <a href="#04--범위">04 범위</a> ·
  <a href="#05--시작하기">05 시작하기</a> ·
  <a href="#06--운영">06 운영</a>
</p>

> **정적 분석만 합니다.** 본인 소유가 아닌 대상에 쓰기 전에 [04 · 범위](#04--범위)를 먼저 읽어주세요.

---

## 01 · 왜 번거로운가

<img src="assets/ch01.jpg" alt="사방에 널린 원시 바이트와 서로 이어지지 않는 도구들" width="100%">

- 모르는 바이너리를 처음 훑어보는 데 **디컴파일러 세팅**이 필요하면 곤란합니다. Ghidra 계열 도구는 Ghidra/Java 설치, 프로젝트 데이터베이스, 스크립팅할 GUI를 요구합니다.
- 가장 먼저 보고 싶은 점검 -- 문자열, 하드코딩된 시크릿, 익스플로잇 완화 기법, APK manifest 플래그 -- 은 보통 **출력 형식이 제각각인 별개의 도구**에 흩어져 있습니다.
- AI 에이전트가 이걸 직접 조작하기는 어렵고, Ghidra 기반 MCP 서버를 쓰면 그 설치와 데이터베이스가 그대로 딸려 옵니다.
- 대상 파일은 **기본적으로 적대적**입니다(CTF 샘플, 실제 악성코드, 조작된 APK). 조작된 입력에 멈추거나 수 GB를 먹는 스캐너는 그 자체로 문제입니다.

트리아지에 필요한 건 *빠른 첫 답*인데, 무거운 길은 아직 필요 없는 깊이까지 값을 치르게 합니다. re-audit은 Ghidra 수준의 완전한 디컴파일 깊이를 포기하고, 가볍고 스크립트로 돌리기 좋고 CI에 물리기 좋은 쪽을 택했습니다. 결과가 더 깊은 수동 분석을 요구하면 그때 Ghidra/radare2 MCP 서버와 같이 쓰면 됩니다.

| 상황 | 오늘 | re-audit |
|---|---|---|
| 모르는 파일을 처음 볼 때 | 디컴파일러에 프로젝트부터 만든다 | `re-audit scan ./file` -- 리포트 하나 |
| 익스플로잇 완화 기법(NX, PIE, RELRO, 카나리, CFG …) | 포맷마다 다른 체커 | `re-audit binary` -- LIEF로 ELF / PE / Mach-O |
| APK manifest 위험 요소 | manifest를 디코딩해서 눈으로 읽는다 | `re-audit apk` |
| 하드코딩된 시크릿 | `grep` 돌리고 기도 | `re-audit secrets` -- 패턴 + 엔트로피, 값은 redact |
| AI 에이전트에게 시키기 | GUI나 디컴파일러를 붙여야 한다 | `re-audit-mcp` -- stdio로 툴 6개 |
| CI 연동, 공유 | 손으로 쓴 메모와 스크린샷 | `--json`, `--out`, `--html` |
| "지금 뭘 하고 있지?" | 볼 수 있는 게 없다 | `--dash` -- 단계별로 보는 실행 |

## 02 · 무엇이 달라지는가

<img src="assets/ch02.jpg" alt="하나로 이어진 파이프라인: 단계가 순서대로 켜지고 finding이 summary로 흘러든다" width="100%">

**명령 한 줄, 구조화된 리포트 하나.** 파이프라인은 `detect → read → strings → secrets → binary | apk → summary`이고, `summary_findings` 목록이 들어 있는 리포트 하나로 돌려줍니다.

```bash
re-audit scan ./my_app.apk                      # 전체 감사, 사람이 읽기 좋은 출력
re-audit scan ./my_app.apk --json               # 전체 리포트를 JSON으로
re-audit scan ./binary.exe --out report.json
re-audit scan ./binary.exe --html report.html   # 공유하기 좋은 스타일 입힌 HTML 리포트
re-audit scan ./binary.exe --dash               # 브라우저에서 단계별 진행을 보기 (127.0.0.1)
re-audit scan ./binary.exe --dash-snapshot run.html   # 오프라인 재생 가능한 단일 HTML 대시보드

re-audit strings ./binary.exe                   # 문자열 추출만
re-audit secrets ./binary.exe                   # 시크릿 패턴 스캔만
re-audit binary ./binary.exe                    # 익스플로잇 완화 기법 체크만
re-audit apk ./my_app.apk                       # APK manifest 감사만
```

![re-audit 터미널 데모](examples/demo.gif)

<details>
<summary>전체 HTML 리포트 (클릭해서 스크린샷 펼치기)</summary>

![re-audit HTML 리포트](examples/screenshots/report_full.png)

</details>

이 페이지의 터미널 데모, HTML 리포트, 대시보드 녹화는 전부 이 저장소 코드가 실제로 낸 결과입니다 -- `notepad.exe`와 `tests/`에 있는 가짜(synthetic) 시크릿 픽스처를 대상으로 돌린 것이고, 연출되거나 조작된 데이터는 하나도 없습니다. 배너와 챕터 상단 이미지는 이 페이지를 위해 그린 일러스트(`scripts/make_readme_assets.py`)이며 도구의 출력이 아닙니다.

**라이브 대시보드 (선택)** -- `--dash`(CLI) 또는 `full_audit(path, dashboard=true)`(MCP)를 쓰면 감사가 돌아가는 모습을 단계마다 육각형 하나씩으로 보여줍니다.

![re-audit 대시보드](examples/screenshots/dashboard.gif)

*실제 출력: `re-audit scan C:\Windows\System32\notepad.exe --dash`를 브라우저에서 녹화한 것입니다. 재생 속도는 보기 좋게 조절했고 표시된 시간은 실측값입니다. 마지막에 `binary` 단계에 마우스를 올린 모습이 나옵니다.*

`binary`와 `apk`는 택일 분기라서 파일 형식에 해당하지 않는 쪽은 건너뜀으로 표시됩니다. 끝난 단계 주위에는 개별 점검 항목(NX, PIE, RELRO, exported provider …)이 작은 정사각형 표식으로 나타나고, 발견된 finding은 심각도 색을 띤 작은 패킷이 되어 summary 노드로 날아가 합쳐지며, 노드에 마우스를 올리면 점검 항목 목록이 보입니다. 실패한 단계는 실패로 표시됩니다: `secrets` 타임아웃이나 `binary`/`apk` 파싱 오류는 부분 결과로 감사가 계속되지만, 초반 실패(파일 없음, 크기 초과)는 실행을 끝내고 남은 단계를 건너뜀으로 보여줍니다. 상태는 모양으로 구분하고 색은 보조로만 씁니다: 점선 = 대기, 빛나는 윤곽 = 실행 중, ✓ = 완료, ✕ = 오류, 흐림 = 건너뜀.

- **시간은 실측, 재생 속도만 조절.** 작은 파일의 감사는 수십 ms에 끝나기 때문에, 페이지는 기록된 단계별 시간을 따라갈 수 있을 만큼 천천히 재생합니다(배너에 그렇게 표시되고 실제 총 시간도 같이 나옵니다). 각 노드에 적힌 `ms`는 실측값입니다. 아직 진행 중인 실행은 실시간으로 보여줍니다.
- **CLI:** `Dashboard: http://127.0.0.1:<port>/r/<token>/` 를 출력하고 Ctrl-C 전까지 서빙합니다. `--dash-snapshot FILE`은 같은 화면을 오프라인에서 재생되는 단일 HTML 파일로 저장합니다.
- **MCP:** 툴 결과에 `dashboard_url`이 들어가며, 서버는 MCP 프로세스가 사는 동안 유지됩니다. URL은 *이 컴퓨터*를 가리키므로, MCP 서버가 브라우저와 같은 곳에서 돌 때만 쓸 수 있습니다.
- **선택적이고 로컬 전용:** 요청하지 않으면 아무것도 import 하거나 열지 않습니다. 서버는 `127.0.0.1`의 임의 포트에 바인딩하고, 각 실행을 추측 불가능한 경로 아래에서만 서빙하며, 외부 `Host` 헤더(DNS rebinding)를 거부하고, 페이지는 CSP(외부 로드 없음, eval 없음)로 잠가 둡니다. 스캔한 파일에서 가져온 값은 정제한 뒤 일반 텍스트로만 렌더링하고, 매치된 시크릿 값은 페이지로 보내지 않습니다.

**뭘 검사하나**

| 영역 | 점검 항목 |
|---|---|
| **문자열** | URL, IP, 파일시스템 경로, 위험한 함수 참조(`strcpy`, `system`, `eval(`, `pickle.loads` 등) |
| **시크릿** | AWS/Google/Slack/GitHub 키 형식, PEM 개인키 블록, JWT, 일반적인 패스워드/API 키 할당문, DB 연결 문자열, 그리고 정규식이 놓칠 만한 것들을 위한 고엔트로피 토큰 탐지 |
| **바이너리** ([LIEF](https://lief.re/) 사용) | NX/DEP, PIE/ASLR, RELRO(ELF), 스택 카나리, Control Flow Guard / SafeSEH(32비트) / high-entropy ASLR(PE), 내장 Authenticode 서명(PE, 보고만 함. 대부분의 Windows 시스템 파일처럼 카탈로그로 서명된 파일은 `False`로 나옴)과 코드 서명(Mach-O), 비어 있거나 상대 경로인 `RPATH`/`RUNPATH` 항목과 텍스트 재배치(ELF), 쓰기와 실행이 동시에 가능한 메모리(ELF 세그먼트, PE 섹션, Mach-O 세그먼트), 그리고 메모리 안전하지 않은 import 목록 |
| **APK** ([androguard](https://github.com/androguard/androguard) 사용) | `debuggable`, `allowBackup`, `usesCleartextTraffic`, 위험 권한, 권한으로 보호되지 않는 exported activity/service/receiver/provider(`android.permission.DUMP`로 보호되는 `androidx.profileinstaller` 리시버처럼 권한이 지키는 컴포넌트는 플래그하지 않고 `permission_guarded`에 따로 나열), 서명 방식(v1 단독), 28 미만의 `targetSdkVersion` |

시크릿 스캐너는 Stripe 라이브 키, GitHub fine-grained 토큰, SendGrid 키, npm 토큰, Anthropic 키도 알아봅니다. 매치된 값은 평문으로 출력하지 않습니다. `match`는 앞뒤 네 글자만 남기고, 주변 `context`도 마찬가지이며 바로 옆에 있는 다른 시크릿까지 가립니다. `strings` 섹션도 별도의 표기로 가립니다. URL 속 비밀번호(`scheme://user:pw@host`)와 시크릿 패턴에 걸리는 값은 `<redacted: ...>`로 출력되고, 8,192자를 넘는 문자열은 길이만 표시됩니다. `masked`는 이 때문에 영향받은 출력 값의 개수입니다. 가리는 것은 출력되는 값뿐이고 탐지는 여전히 원본 문자열에서 돌아갑니다. 높은 엔트로피 토큰은 휴리스틱이라 여기서는 가리지 않습니다. 리포트도 파일에서 나온 결과물이니 공유할 때 주의하세요.

## 03 · 왜 믿을 수 있는가

<img src="assets/ch03.jpg" alt="통과한 검사 83개와 건너뛴 1개" width="100%">

- **추측이 아니라 측정** -- `notepad.exe`(352 KB) 스캔은 개발 PC(Windows)에서 여러 번 돌려 보니 처음부터 끝까지 대략 50~85 ms였습니다(환경에 따라 다릅니다). 단계별 수치는 대시보드에서 볼 수 있습니다.
- **목(mock)이 아니라 실제 아티팩트** -- 테스트는 `C:\Windows\System32\notepad.exe`와 가짜(synthetic) 시크릿 픽스처를 대상으로 돕니다. CI는 `windows-latest`에서 Python 3.10, 3.11, 3.12로 실행되고, CLI를 스모크 테스트하며, MCP 서버가 툴 6개를 모두 등록하는지 확인합니다. 두 번째 잡 `real-binaries`는 러너의 컴파일러로 ELF(Linux)·Mach-O(macOS) 바이너리를 직접 컴파일하고 Android SDK(`aapt2`, `d8`, `apksigner`)로 APK를 만든 뒤, 만들 때 쓴 플래그(Mach-O는 `codesign`, `otool`, `nm`의 출력까지)와 분석 결과를 대조합니다.
- **테스트 468개** -- C 컴파일러와 Android SDK가 없는 Windows PC에서 `pytest tests/ -q` 결과는 424 passed, 44 skipped입니다(2026-12-18 기준). 스킵되는 건 실제 툴체인이 필요한 테스트(CI의 `real-binaries` 잡이 Linux·macOS에서 실행)와, 본인 소유의 실제 디버그 `.apk`가 필요한 APK end-to-end 테스트(`RE_AUDIT_TEST_APK`)입니다.
- **적대적 입력을 전제로 설계** -- re-audit은 애초에 신뢰할 수 없는 파일을 분석하는 게 본업이라, 공격자가 고른 바이트를 스캔하는 게 예외가 아니라 일반적인 상황입니다. [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill)로 이 저장소를 감사한 결과, 실제로 로컬에서 측정까지 확인된 구체적인 DoS 취약점 2개를 찾아서 고쳤습니다:
  - 50바이트 정도의 크래프트된 문자열이 시크릿 스캐너를 몇 분간 멈추게 할 수 있었음(정규식 ReDoS) -- 선형 시간 검사로 다시 작성해서 수정.
  - 2MB 이하의 크래프트된 APK가 의존성 라이브러리의 압축 해제 폭탄 증폭을 통해 1~2GB의 메모리를 강제로 할당시킬 수 있었음 -- 실제 압축 해제 전에 헤더만 보는 크기 체크를 추가해서 수정.
- **방어 심화** -- 모든 진입점이 파일 크기 상한(300 MB)을 적용하고 정규식 기반 스캔을 wall-clock 타임아웃(30초)으로 감싸서, 앞으로 비슷한 결함이 있는 패턴이 나와도 멈추는 대신 명확한 에러로 끝납니다(`re_audit/limits.py`).
- **판정이 아니라 후보** -- 이 도구의 결과는 **사람이 검토해야 할 휴리스틱 후보**일 뿐, 확인되고 실제로 악용 가능한 취약점이 아닙니다.

**자주 틀리는 것들:**

| 틀리기 쉬운 것 | 실제로는 |
|---|---|
| finding을 그대로 업체에 신고 | 검증 안 된 후보입니다. 먼저 직접 검증하세요 |
| Ghidra 수준의 디컴파일을 기대 | 포함돼 있지 않습니다. 깊은 분석은 Ghidra/radare2 MCP 서버와 같이 쓰세요 |
| 유니버설 바이너리의 Mach-O 결과가 모든 아키텍처를 다룬다고 읽음 | 첫 번째 슬라이스만 분석하며, `mitigations.notes`에 슬라이스가 몇 개였는지 적힙니다. 64비트 fat 헤더는 LIEF가 지원하지 않아 아예 읽지 못합니다 |
| ELF의 `stack_canary: null`을 "카나리 없음"으로 읽음 | 정적 링크된 파일에는 판단할 동적 심볼이 없습니다(`__stack_chk_fail`은 프로그램이 카나리를 쓰든 말든 libc.a에서 딸려 옵니다). 그래서 "알 수 없음"으로 보고하고 `mitigations.notes`에 이유를 적습니다 |
| 대시보드 애니메이션 속도를 스캔 속도로 착각 | 재생 속도만 보기 좋게 조절한 것입니다. 노드의 `ms`가 실측 시간입니다 |
| MCP 서버가 준 `dashboard_url`을 남에게 공유 | 서버가 돌고 있는 컴퓨터를 가리키므로, 브라우저도 거기 있을 때만 쓸 수 있습니다 |
| 스캔이 끝나면 `--dash`가 알아서 종료될 거라고 기대 | CLI는 Ctrl-C 전까지 계속 서빙합니다 |
| "정적 분석이니까 아무 데나 써도 된다" | 디스크에 있는 파일에 돌리는 건 안전하지만, 본인 소유가 아닌 서비스를 테스트해도 된다는 뜻은 아닙니다. [범위](#04--범위) 참고 |

## 04 · 범위

<img src="assets/ch04.jpg" alt="0 네 개: 네트워크 요청, 실행, 설치, 데이터베이스 모두 없음" width="100%">

**먼저 읽어주세요.** 이 도구는 **정적 분석만** 합니다. 하지 않는 것이 핵심입니다:

| | |
|---|---|
| **네트워크 요청 0** | 하나도 보내지 않습니다. 선택 기능인 [라이브 대시보드](#02--무엇이-달라지는가)만 소켓을 엽니다 -- 요청했을 때만 `127.0.0.1` 로컬 리스너 하나를 띄우고, 밖으로 내보내는 것은 여전히 없습니다. |
| **대상 실행 0** | 대상을 실행하거나, 구동하거나, 계측하지 않습니다. 지정한 로컬 파일의 바이트만 읽습니다. |
| **Ghidra/Java 설치 0** | Python 의존성(LIEF, androguard, click, rich, mcp) 외에 설치할 것이 없습니다. |
| **프로젝트 DB 0** | 만들고 정리해야 할 데이터베이스가 없습니다. |
| **뜻밖의 소켓 0** | 요청해야만 켜집니다. 대시보드 모듈은 요청하지 않으면 import 조차 되지 않아서, 기본 스캔과 MCP 경로는 소켓을 열지 않습니다. |

그래서 디스크에 있는 어떤 파일에 돌려도 안전합니다. 다만 이게 *본인 소유가 아니거나 테스트 권한이 없는 서비스*에 써도 된다는 뜻은 **아닙니다**. 뭔가에 이 도구를 쓰기 전에 확인하세요:

- **본인 소유 코드/빌드** -- 항상 괜찮습니다.
- **CTF 바이너리, crackme, 일부러 취약하게 만든 앱**(Juice Shop, DVWA, HackTheBox/picoCTF 타겟) -- 괜찮습니다.
- **실제 회사의 앱이나 웹사이트** -- 서명된 허가를 받았거나, 대상이 공개된 버그바운티/취약점 신고 프로그램(HackerOne, Bugcrowd, 또는 업체 자체의 `security.txt`/바운티 페이지)을 운영 중이고 본인 행위가 그 명시된 범위와 규칙 안에 있을 때만 가능합니다.
- 범위나 프로그램이 없으면 테스트하지 마세요. 발견한 내용은 업체의 공식 보안 연락처로만 신고하고, 직접 채널이 없으면 국가 CERT(한국이면 KISA)를 통하세요. 요청받지 않은 신고에 대가를 요구하지 마세요 -- 그건 공갈로 읽힐 수 있습니다.

이 도구가 내놓는 결과는 **사람이 검토해야 할 휴리스틱 후보**일 뿐, 확인되고 실제로 악용 가능한 취약점이 아닙니다. 업체에 뭔가 신고하기 전에 항상 직접 검증하세요.

## 05 · 시작하기

<img src="assets/ch05.jpg" alt="하나에서 두 갈래로 갈라졌다가 summary로 합쳐지고, 다시 세 가지 출력으로 나뉜다" width="100%">

re-audit은 아직 PyPI에 올라가 있지 않으니 소스에서 설치하세요(Python 3.10 이상):

```bash
git clone https://github.com/TLSRUF/re-audit
cd re-audit
pip install -e .
re-audit scan ./my_app.apk
```

**MCP 서버** -- `re-audit-mcp`로 직접 실행하거나, Claude Code(`claude mcp add re-audit -- re-audit-mcp`)나 다른 MCP 클라이언트 설정에 `re-audit-mcp`(stdio transport)를 등록하세요. 노출되는 툴 목록:

| 툴 | 용도 |
|---|---|
| `detect_file_type` | 매직 바이트로 ELF / PE / Mach-O / APK / JAR 식별 |
| `scan_strings` | 문자열 추출 + 분류 (URL, IP, 경로, 위험한 API 이름). 출력에 든 자격증명은 가립니다 |
| `scan_secrets` | 하드코딩된 자격증명/토큰/키 패턴 + 고엔트로피 스캔 (redact 처리) |
| `scan_binary_mitigations` | NX, PIE/ASLR, RELRO, 스택 카나리, CFG, high-entropy ASLR, RPATH/RUNPATH, 텍스트 재배치, 쓰기+실행 가능 메모리, 위험한 import |
| `scan_apk` | debuggable/backup/cleartext 플래그, 위험 권한, exported 컴포넌트, 서명 방식, targetSdk |
| `full_audit` | 위 전부 실행해서 하나의 리포트로 합침 (`dashboard=true`면 `dashboard_url`도 반환) |

서버의 instructions는 연결된 에이전트에게 스캔 전에 대상이 범위 안에 있는지 확인하고 결과를 미검증 후보로 제시하라고 지시합니다 -- 다만 이건 프롬프트 수준의 권고일 뿐 강제 장치는 아닙니다. 범위를 정하는 건 여전히 당신의 몫입니다.

**레시피**

| | 언제 | 핵심 |
|---|---|---|
| **A. 빠른 트리아지** | 모르는 파일 | `re-audit scan <file>` |
| **B. CI 게이트 / 보관** | 파이프라인 | `--fail-on high`, `--json`, `--out report.json`, `--sarif scan.sarif` |
| **C. 사람과 공유** | 리뷰, 인수인계 | `--html report.html` |
| **D. 실행 과정 보기** | 데모, 느린 단계 확인 | `--dash`, 또는 오프라인 재생 파일 `--dash-snapshot run.html` |
| **E. 점검 하나만** | 좁은 질문 | `strings` / `secrets` / `binary` / `apk` |
| **F. 에이전트가 직접 조작** | Claude Code 등 MCP 클라이언트 | `re-audit-mcp` + `full_audit` |

**CI 게이트**

```bash
re-audit scan ./app.apk --fail-on high --out report.json
```

종료 코드: `0` 완료(또는 `--fail-on` 없음), `1` 오류, `2` 잘못된 사용(click 자체 코드), `3` 임계값 이상의 finding 발견. `--fail-on`은 `critical`, `high`, `medium`, `low`, `info` 중 하나를 받고, 그 심각도와 그 위 심각도에서 걸립니다. 분석기가 실패했고(리포트에 `*_error` 섹션이 있음) 임계값에 해당하는 finding이 없으면 통과시키지 않고 `1`로 끝납니다 -- 들여다보지 못한 스캔은 깨끗한 스캔이 아니기 때문입니다. 현재 점검은 다섯 단계를 모두 사용하며, `CRITICAL`은 APK `debuggable` 점검에서만 나옵니다.

JSON 리포트에는 finding이 두 번 들어 있습니다. `summary_findings`(`"HIGH: ..."` 문자열, 기존 그대로)와 스크립트용 `findings`(`{stage, rule, severity, message}`)입니다. `rule`은 해당 점검의 고정 ID(`binary/no-pie`, `apk/exported-provider` 등 -- [`re_audit/rules.py`](re_audit/rules.py) 참고)이고, `message` 문구는 바뀔 수 있어도 ID는 바뀌지 않습니다.

`--sarif scan.sarif`는 같은 finding을 SARIF 2.1.0으로 써서, 이를 받는 도구에 넘길 수 있게 합니다. 각 결과에는 `ruleId`, 레벨(`CRITICAL`/`HIGH` → error, `MEDIUM` → warning, 나머지 → note), 그리고 위치로 스캔한 파일 하나가 들어갑니다. finding이 파일 전체에 대한 것이라 줄 번호는 없습니다. 분석기가 죽은 경우는 "결과 0건"이 아니라 실패한 실행으로 기록됩니다. 테스트가 출력을 OASIS 공식 SARIF 2.1.0 JSON 스키마(`tests/fixtures/`에 포함)로 검증하고 까다로운 파일 경로도 확인하지만, 실제 컴파일러가 만든 파일의 결과를 API로, 그리고 아래 예제 워크플로를 GitHub Actions에서 돌려서 GitHub 코드 스캐닝에 올려 봤고, 오류나 경고 없이 받아들여져 결과 하나가 알림 하나가 되었습니다. 가리킬 줄이 없어서 GitHub는 모든 알림을 파일의 1행에 표시합니다.

**GitHub 코드 스캐닝** -- [`examples/github-code-scanning.yml`](examples/github-code-scanning.yml)은 그대로 복사해 쓰는 워크플로입니다. 빌드 산출물을 스캔하고, SARIF를 올리고, `--fail-on`에 걸리면 잡을 실패시킵니다. 틀리기 쉬운 부분이 두 가지 있습니다. 업로드 단계에는 `always()`가 있어야 합니다. 없으면 게이트가 실패했을 때 업로드가 건너뛰어지는데, 정작 결과가 필요한 때가 게이트가 실패했을 때입니다. 포크에서 온 PR은 토큰이 읽기 전용이라 업로드를 건너뜁니다. 규칙마다 조치 방법 설명(SARIF `help`)이 들어 있고, 결과마다 코드 스캐닝이 다음 업로드에서 같은 finding을 알아보는 데 쓰는 지문(`reAuditFinding/v1`, 규칙 id와 파일 경로로 만들고 메시지는 쓰지 않음)이 들어 있습니다. GitHub에서 확인한 것: 같은 finding을 다시 올려도 새 알림이 생기지 않았고, 사라진 finding은 고쳐짐으로 닫혔으며, 메시지(개수나 목록)만 바뀐 finding은 같은 알림으로 남고 문구만 갱신되었습니다. 알림은 소스 줄이 아니라 빌드된 파일에 대한 것이라 diff에 표시할 위치가 없습니다. 코드 스캐닝은 public 저장소에서 무료이고, private 저장소는 GitHub의 유료 코드 보안 제품이 필요합니다.

**구성**

| 경로 | 역할 |
|---|---|
| [`re_audit/cli.py`](re_audit/cli.py) | `re-audit` 명령 |
| [`re_audit/mcp_server.py`](re_audit/mcp_server.py) | MCP 서버(툴 6개) |
| [`re_audit/report.py`](re_audit/report.py) | 파이프라인: 분석기 결과를 리포트 하나로 합치고 단계별 진행 이벤트를 내보냄 |
| [`re_audit/analyzers/`](re_audit/analyzers/) | `strings_scan`, `secrets`, `binary`(LIEF), `apk`(androguard) |
| [`re_audit/detect.py`](re_audit/detect.py) | 매직 바이트로 파일 형식 식별 |
| [`re_audit/limits.py`](re_audit/limits.py) | 신뢰할 수 없는 입력을 위한 파일 크기 상한과 wall-clock 타임아웃 |
| [`re_audit/rules.py`](re_audit/rules.py), [`re_audit/sarif.py`](re_audit/sarif.py) | finding의 고정 규칙 ID와, 이를 쓰는 SARIF 2.1.0 변환기 |
| [`re_audit/severity.py`](re_audit/severity.py) | finding 심각도를 해석하는 단일 파서. 리포트, 대시보드, `--fail-on` 게이트가 함께 씀 |
| [`re_audit/html_report.py`](re_audit/html_report.py) | 자기완결 HTML 리포트 |
| [`re_audit/dash/`](re_audit/dash/) | 선택 기능인 라이브 대시보드: `state.py`, `server.py`, `dash.html`(단일 파일, 외부 자산 없음) |
| [`tests/`](tests/) | 실제 아티팩트와 가짜 픽스처를 대상으로 한 테스트 |
| [`scripts/`](scripts/) | `make_demo_gif.py`(터미널 데모), `make_readme_assets.py`(배너와 챕터 상단 이미지) |
| [`examples/`](examples/) | 데모 GIF, 샘플 HTML 리포트, 스크린샷 |

## 06 · 운영

<img src="assets/ch06.jpg" alt="스스로 점검을 이어 가는 단계의 순환" width="100%">

```bash
pip install -e .
pip install pytest jsonschema pyyaml   # jsonschema: SARIF 출력을 공식 스키마로 검증합니다. pyyaml: 예제 워크플로를 읽습니다
pytest tests/ -v
```

테스트는 목(mock) 대신 실제 아티팩트(`C:\Windows\System32\notepad.exe`)를 대상으로 돌아가기 때문에, CI는 `windows-latest`에서 실행됩니다. APK 분석기의 end-to-end 테스트는 본인 소유의 실제 디버그 `.apk`가 필요합니다 -- 로컬에서 돌리려면 `RE_AUDIT_TEST_APK`에 경로를 지정하세요. 지정하지 않으면 스킵됩니다(저장소를 가볍게 유지하려고 바이너리 픽스처는 커밋하지 않습니다). `tests/test_real_binaries.py`와 `tests/test_real_apk.py`는 파일을 그때그때 빌드하며, 컴파일러나 Android SDK가 없으면 스킵됩니다. 다른 컴파일러(예: Android NDK clang)는 `RE_AUDIT_TEST_CC`로, Android 도구는 `RE_AUDIT_TEST_BUILD_TOOLS` / `RE_AUDIT_TEST_ANDROID_JAR`로 지정할 수 있습니다.

**이미지 다시 만들기**

```bash
python scripts/make_demo_gif.py        # examples/demo.gif -- 순수 Pillow로 터미널 프레임을 직접 그림 (pty/ffmpeg 불필요)
python scripts/make_readme_assets.py   # assets/*.jpg -- 순수 Pillow, 고정폭 TrueType 폰트 필요
```

`examples/screenshots/dashboard.gif`는 `re-audit scan <file> --dash`를 브라우저에서 녹화한 것입니다.

## 라이선스

[MIT](LICENSE)
