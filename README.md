# gguf-check

내 PC에 받아 둔 GGUF 모델 파일을 열어 보지 않고(실행하지 않고) 세 가지를 확인하는 작은 스크립트입니다. [English below](#english)

1. **텐서 뒤에 붙은 바이트**: 모델 데이터가 끝난 뒤에 붙은 내용은 llama.cpp, Ollama, LM Studio가 읽지 않습니다. 그래서 프로그램을 숨겨 둘 수 있습니다.
2. **채팅 템플릿 속 명령**: 모델이 답할 때 명령 줄을 출력하게 하거나, 에이전트에게 셸 도구를 부르라고 지시하는 문구(`powershell`, `Invoke-WebRequest`, `[SYSTEM DIRECTIVE]`, 주소 등)
3. **원본과 같은 파일인지**: Hugging Face 저장소가 공개한 SHA-256과 비교합니다. 지금 파일에 없으면 최근 커밋 200개까지 거슬러 찾습니다. Ollama로 받은 hf.co 모델은 자동으로, 직접 받은 파일은 `--hf 저장소이름`을 줄 때 비교합니다.

2026년 11월 Malspark가 보고한 Hugging Face 악성 GGUF 5개(Mir2k, timdedid 계정)가 1번과 2번 방법을 썼습니다. 자세한 배경과 직접 돌려 본 결과는 블로그 글에 있습니다: https://bric.pe.kr/blog/gguf-malware-check-local-models

## 사용법

```bash
pip install gguf                       # llama.cpp 프로젝트가 배포하는 GGUF 읽기 패키지
python gguf_check.py ~/models          # 파일이나 폴더
python gguf_check.py --ollama          # Ollama가 받은 모델 전부 (~/.ollama/models)
python gguf_check.py model.gguf --hf owner/repo   # 그 저장소의 SHA-256과 비교
python gguf_check.py ~/models --offline           # Hugging Face 조회 없이
```

폴더와 `--ollama`를 같이 쓸 때는 `--ollama`를 맨 뒤에 둡니다. 결과는 파일마다 `OK` 또는 `CHECK`이고, `CHECK`가 하나라도 있으면 종료 코드 1입니다.

## 시험 파일로 확인

`tests/make_fixtures.py`는 해가 없는 작은 GGUF 4개를 만듭니다(정상, 뒤에 100 kB를 붙인 것, «매 답변 앞에 명령 줄을 출력하라»는 템플릿, «에이전트는 powershell 도구를 불러라»는 템플릿). 명령은 실행되지 않으며 주소는 존재할 수 없는 `example.invalid`입니다.

```bash
python tests/make_fixtures.py tests/fixtures
python gguf_check.py tests/fixtures --offline    # 정상 1개 OK, 나머지 3개 CHECK
```

## 이 스크립트가 못 하는 것

- **가중치 자체에 심은 백도어**는 찾지 못합니다. 헤더, 꼬리, 템플릿만 봅니다.
- 템플릿 검사는 **문자열 목록**입니다. 단어를 쪼개거나 인코딩하면 빠져나갈 수 있습니다. 템플릿을 직접 읽어 보는 것이 가장 확실합니다.
- `NOT FOUND`가 곧 악성이라는 뜻은 아닙니다. 저장소 주인이 파일을 고치고 이력을 정리하면 예전 파일은 어디에서도 찾을 수 없습니다(블로그 글의 NVIDIA 사례). 원인을 확인하라는 표시입니다.
- Ollama가 쓰는 템플릿은 GGUF 안의 템플릿이 아니라 Ollama의 template 레이어입니다. 둘 다 검사하고, 비전 프로젝터와 초안(draft) 모델 파일도 같이 봅니다.
- 텐서 사이 정렬 여백이나 0 배율 블록에 숨긴 데이터는 찾지 않습니다.

더 자세한 검사(0 배율 블록 속 데이터, 정리된 파일 만들기)는 Malspark 보고서가 소개한 gguf-radar가 합니다([보고서](https://malspark.com/blog/malicious-gguf-models-hugging-face/)). 이 저장소는 Python 표준 라이브러리와 `gguf` 패키지만 쓰는 짧은 대안입니다. 어느 쪽이든 실행 전에 코드를 읽어 보세요.

## English

A short script that checks local GGUF models without loading or rendering them:

1. **Bytes after the last tensor.** llama.cpp, Ollama and LM Studio never read past the tensor data, so a program can be hidden there.
2. **Commands in the chat template**: text that makes the model print a command line, or tells an agent to call a shell tool (`powershell`, `Invoke-WebRequest`, `[SYSTEM DIRECTIVE]`, URLs, ...).
3. **Is it the published file?** SHA-256 compared with the Hugging Face repository, including up to 200 recent commits (automatic for Ollama hf.co models, `--hf owner/repo` for files).

The five malicious GGUF repositories reported by Malspark in November 2026 (accounts Mir2k and timdedid) used tricks 1 and 2.

```bash
pip install gguf
python gguf_check.py ~/models
python gguf_check.py --ollama
python gguf_check.py model.gguf --hf owner/repo
```

Limits: it does not find backdoors in the weights; the template check is a word list and can be evaded; `NOT FOUND` means "find out why", not "malicious" (owners rewrite history). For a deeper scan see gguf-radar, introduced in the Malspark report. Read any scanner before you run it, this one included.

License: MIT
