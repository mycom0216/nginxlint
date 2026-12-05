"""규칙 판정. 모두 휴리스틱이며 '발견 없음'이 안전을 뜻하지 않는다."""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict

from .parser import Node, ParseError, parse

ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
MAX_BODY_BYTES = 100 * 1024 * 1024  # 100 MiB 초과는 과대로 본다
WEAK_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}

HINTS = {
    "NG000": "구문 오류를 고친 뒤 다시 점검하세요.",
    "NG001": "http 블록에 server_tokens off; 를 지정하세요.",
    "NG002": "허용할 출처를 명시하세요(예: 특정 도메인 하나).",
    "NG003": "ssl_protocols TLSv1.2 TLSv1.3; 으로 제한하세요.",
    "NG004": "80 포트 server에 return 301 https://$host$request_uri; 를 추가하세요.",
    "NG005": "업로드 상한을 http/server/location에 명시하고 필요한 만큼만 허용하세요.",
    "NG006": "location 접두 경로와 proxy_pass URI의 끝 슬래시를 맞추세요.",
    "NG007": "location 접두 경로와 alias 경로의 끝 슬래시를 맞추세요.",
    "NG008": "if 대신 try_files, map, return을 쓰세요(if is evil).",
    "NG009": "server_name이 겹치지 않게 정리하세요.",
    "NG010": "include된 파일은 따로 점검하세요.",
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    line: int
    message: str
    file: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["hint"] = HINTS[self.rule_id]
        return {k: d[k] for k in ("rule_id", "severity", "file", "line", "message", "hint")}


def _port(v: str) -> str:
    v = v.strip()
    if v.startswith("unix:"):
        return v
    if v.startswith("["):
        rest = v.split("]", 1)[1] if "]" in v else ""
        return rest[1:] if rest.startswith(":") else "80"
    if ":" in v:
        return v.rsplit(":", 1)[1]
    return v if v.isdigit() else "80"


def _listens(server: Node) -> list[tuple[str, bool]]:
    out = []
    for d in server.direct("listen"):
        if not d.args:
            continue
        port = _port(d.args[0])
        out.append((port, "ssl" in d.args[1:] or port == "443"))
    return out or [("80", False)]


def _names(server: Node) -> set[str]:
    names: set[str] = set()
    for d in server.direct("server_name"):
        names.update(a for a in d.args if a not in ("_", '""', ""))
    return names


def _has_https_redirect(server: Node) -> bool:
    for n in server.walk():
        if n.name == "return" and n.args:
            if n.args[0].lower().startswith("https://"):
                return True
            if len(n.args) >= 2 and n.args[0] in {"301", "302", "303", "307", "308"} \
                    and n.args[1].lower().startswith("https://"):
                return True
        if n.name == "rewrite" and len(n.args) >= 2 and n.args[1].lower().startswith("https://"):
            return True
    return False


def _size_bytes(v: str) -> int | None:
    m = re.fullmatch(r"(\d+)([kKmMgG]?)", v)
    if not m:
        return None
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[m.group(2).lower()]
    return int(m.group(1)) * mult


def _prefix_location(n: Node) -> str | None:
    """접두 일치 location의 경로. 정규식/완전일치/이름 location은 None."""
    if n.name != "location" or not n.args:
        return None
    if n.args[0] in ("=", "~", "~*") or n.args[0].startswith("@"):
        return None
    return n.args[-1]


def check_tree(root: Node, file: str = "") -> list[Finding]:
    f: list[Finding] = []

    def add(rule: str, sev: str, node_or_line, msg: str) -> None:
        line = node_or_line if isinstance(node_or_line, int) else node_or_line.line
        f.append(Finding(rule, sev, line, msg, file))

    # 트리를 한 번 순회해 공통 입력을 만들고, 전체 지시문과 server/http 블록을 분리한다. 이후 규칙은 텍스트 표현이 아니라 노드와 문맥을 본다.
    nodes = list(root.walk())
    servers = [n for n in nodes if n.name == "server" and n.is_block]
    http_blocks = [n for n in nodes if n.name == "http" and n.is_block]

    # NG001 server_tokens
    tokens = [n for n in nodes if n.name == "server_tokens"]
    for n in tokens:
        if n.args[:1] == ["on"]:
            add("NG001", "MEDIUM", n, "server_tokens on: nginx 버전이 응답 헤더/오류 페이지에 노출됩니다.")
    if http_blocks and not tokens:
        add("NG001", "LOW", http_blocks[0], "server_tokens 미지정: 기본값(on)이라 버전이 노출됩니다.")

    # NG002 와일드카드 CORS
    for n in nodes:
        if n.name == "add_header" and len(n.args) >= 2 \
                and n.args[0].lower() == "access-control-allow-origin" and n.args[1] == "*":
            add("NG002", "MEDIUM", n, "Access-Control-Allow-Origin *: 모든 출처에 응답을 공개합니다.")

    # NG003 약한 TLS 버전
    for n in nodes:
        if n.name == "ssl_protocols":
            weak = [a for a in n.args if a.lower() in WEAK_PROTOCOLS]
            if weak:
                add("NG003", "HIGH", n, f"ssl_protocols에 약한 프로토콜 포함: {', '.join(weak)}")

    # NG004 HTTP -> HTTPS 리다이렉트 없음
    info = {id(s): (_listens(s), _names(s)) for s in servers}
    # 이름별 TLS server를 미리 찾아 두어, 80번 포트 블록을 검사할 때 같은 이름을 제공하는 별도 블록이 있는지 확인한다.
    ssl_by_name: dict[str, set[int]] = {}
    for s in servers:
        listens, names = info[id(s)]
        if any(ssl for _, ssl in listens):
            for nm in names:
                ssl_by_name.setdefault(nm, set()).add(id(s))
    for s in servers:
        listens, names = info[id(s)]
        if not any(p == "80" and not ssl for p, ssl in listens):
            continue
        has_tls_twin = any(sid != id(s) for nm in names for sid in ssl_by_name.get(nm, ()))
        if has_tls_twin and not _has_https_redirect(s):
            add("NG004", "MEDIUM", s, f"80 포트 server({', '.join(sorted(names))})에 HTTPS 리다이렉트가 없습니다.")

    # NG005 client_max_body_size
    sizes = [n for n in nodes if n.name == "client_max_body_size"]
    for n in sizes:
        b = _size_bytes(n.args[0]) if n.args else None
        if b == 0:
            add("NG005", "MEDIUM", n, "client_max_body_size 0: 업로드 크기 검사를 끕니다(무제한).")
        elif b is not None and b > MAX_BODY_BYTES:
            add("NG005", "MEDIUM", n, f"client_max_body_size {n.args[0]}: 100m를 넘는 과대 설정입니다.")
    if not sizes and (http_blocks or servers):
        first = (http_blocks or servers)[0]
        add("NG005", "LOW", first, "client_max_body_size 미지정: 기본값(1m)이 의도와 맞는지 확인하세요.")

    # NG006 proxy_pass 끝 슬래시 / NG007 alias 끝 슬래시
    for n in nodes:
        prefix = _prefix_location(n)
        if prefix is None:
            continue
        for d in n.direct("proxy_pass"):
            url = d.args[0] if d.args else ""
            if "$" in url:
                continue
            m = re.match(r"^(?:https?://[^/]+)(/.*)?$", url)
            if m and m.group(1) is not None and prefix.endswith("/") != m.group(1).endswith("/"):
                add("NG006", "MEDIUM", d,
                    f"location '{prefix}'와 proxy_pass URI '{m.group(1)}'의 끝 슬래시가 다릅니다.")
        for d in n.direct("alias"):
            path = d.args[0] if d.args else ""
            if "$" in path:
                continue
            if prefix.endswith("/") != path.endswith("/"):
                add("NG007", "HIGH", d,
                    f"location '{prefix}'와 alias '{path}'의 끝 슬래시가 다릅니다(경로 이탈 위험).")

    # NG008 location 안의 if
    for n in nodes:
        if n.name == "if" and n.is_block and any(a.name == "location" for a in n.ancestors()):
            if any(c.name != "return" for c in n.children or []):
                add("NG008", "MEDIUM", n, "location 안의 if에 return 외 지시문이 있습니다(if is evil).")

    # NG009 중복 server_name (같은 부모, 겹치는 listen 포트)
    groups: dict[int, list[Node]] = {}
    for s in servers:
        groups.setdefault(id(s.parent), []).append(s)
    # 같은 부모 안에서만 (이름, 포트) 조합을 비교한다. 처음 등장한 블록을 남겨야 이후 지적이 일관된 참조 행을 표시한다.
    for group in groups.values():
        seen: dict[tuple[str, str], int] = {}  # (server_name, port) -> 처음 등장한 server 순번
        for j, b in enumerate(group):
            names_b = info[id(b)][1]
            ports_b = {p for p, _ in info[id(b)][0]}
            hits = [seen[(nm, p)] for nm in names_b for p in ports_b if (nm, p) in seen]
            if hits:
                a = group[min(hits)]
                shared = info[id(a)][1] & names_b
                add("NG009", "MEDIUM", b,
                    f"server_name {', '.join(sorted(shared))}이(가) {a.line}행 server와 중복됩니다.")
            for nm in names_b:
                for p in ports_b:
                    seen.setdefault((nm, p), j)

    # NG010 include 미추적
    for n in nodes:
        if n.name == "include" and n.args:
            add("NG010", "INFO", n, f"include {n.args[0]}: 따라가지 않아 내용을 점검하지 못했습니다.")

    f.sort(key=lambda x: (x.line, x.rule_id))
    return f


def check_text(text: str, file: str = "") -> list[Finding]:
    try:
        root = parse(text)
    # 트리 생성에 실패하면 개별 규칙 결과는 믿을 수 없다. 구문 오류 한 건만 돌려주어 추측성 지적이 연쇄적으로 생기지 않게 한다.
    except ParseError as e:
        return [Finding("NG000", "HIGH", e.line, f"구문 오류: {e.msg}", file)]
    return check_tree(root, file)
