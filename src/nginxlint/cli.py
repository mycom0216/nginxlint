from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import to_json, to_markdown
from .rules import ORDER, check_text


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="nginxlint")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="nginx.conf 점검")
    c.add_argument("files", nargs="+")
    c.add_argument("--format", choices=["md", "json"], default="md")
    c.add_argument("--fail-on", choices=["info", "low", "medium", "high"], default=None)
    args = p.parse_args(argv)

    # 읽기 실패와 점검에서 발견한 지적을 따로 다룬다. 입력 오류는 2, 설정한 심각도 이상의 지적은 1로 돌려줘 CI가 원인을 구분할 수 있다.
    results, io_error = [], False
    for name in args.files:
        try:
            text = Path(name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            print(f"읽기 실패: {name}: {e}", file=sys.stderr)
            io_error = True
            continue
        results.append((Path(name).as_posix(), check_text(text, Path(name).as_posix())))
    if io_error:
        return 2
    print(to_json(results) if args.format == "json" else to_markdown(results))
    if args.fail_on:
        limit = ORDER[args.fail_on.upper()]
        if any(ORDER[f.severity] >= limit for _, fs in results for f in fs):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
