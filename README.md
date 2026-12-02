# NginxLint

nginx.conf의 **문법은 맞지만 위험한** 흔한 설정 실수를 규칙 ID·행 번호·심각도로 찾아 주는 정적 점검 CLI. 외부 의존성 없음(Python 표준 라이브러리). 입력 파일은 수정하지 않습니다.

## 실행
```bash
cd nginxlint
set PYTHONPATH=src            # PowerShell: $env:PYTHONPATH="src"
python -m nginxlint check samples/bad.conf
python -m nginxlint check samples/good.conf samples/proxy_slash.conf --format json
python -m nginxlint check samples/bad.conf --fail-on high   # HIGH 이상이면 종료 코드 1
python -m unittest discover -s tests
```

종료 코드: 0 정상, 1 `--fail-on` 기준 이상 발견, 2 파일 읽기 실패.

## 규칙
| ID | 심각도 | 내용 |
|---|---|---|
| NG000 | HIGH | 구문 오류 |
| NG001 | MEDIUM/LOW | `server_tokens on` 또는 미지정 |
| NG002 | MEDIUM | `Access-Control-Allow-Origin *` |
| NG003 | HIGH | `ssl_protocols`에 TLSv1/TLSv1.1 등 포함 |
| NG004 | MEDIUM | 80 포트 server에 HTTPS 리다이렉트 없음 |
| NG005 | MEDIUM/LOW | `client_max_body_size` 0·과대·미지정 |
| NG006 | MEDIUM | `proxy_pass` 끝 슬래시 불일치 |
| NG007 | HIGH | `alias` 끝 슬래시 불일치 |
| NG008 | MEDIUM | location 안의 `if` |
| NG009 | MEDIUM | `server_name` 중복 |
| NG010 | INFO | `include` 미추적 |

## 구조
```
src/nginxlint/   parser · rules · report · cli
samples/         good.conf · bad.conf · proxy_slash.conf (가짜 도메인 example.test)
tests/           test_nginxlint.py (24개)
docs/            요구사항 분석서·명세서, 개발일정표, 포트폴리오, 순서도, 데이터 정의서
```

## 현재 결과 (샘플, 회귀 방지용)
`good.conf` 0건 · `bad.conf` 9건(HIGH 2, MEDIUM 6, INFO 1) · `proxy_slash.conf` 2건. 합성 1,000개 server(1,002줄)는 49.7ms(1회 측정).

## 한계
휴리스틱이라 "지적 없음"이 안전을 뜻하지 않습니다. `include`는 따라가지 않고, 설정 병합·상속을 모르며, 정규식 location은 NG006/NG007에서 건너뜁니다. 따옴표 없는 정규식 안의 중괄호는 구문 오류로 보고될 수 있습니다. 자세한 내용은 [docs/04_포트폴리오.md](docs/04_포트폴리오.md)를 참고하세요.

## 문서
- [요구사항 분석서](docs/01_요구사항분석서.md)
- [요구사항 명세서](docs/02_요구사항명세서.md)
- [개발 일정표](docs/03_개발일정표.md)
- [포트폴리오](docs/04_포트폴리오.md)
- [순서도](docs/05_순서도.md)
- [데이터 정의서](docs/06_데이터정의서.md)
