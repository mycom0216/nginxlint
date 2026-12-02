"""nginx.conf 간이 파서: 주석/따옴표/지시문/중괄호 블록만 해석한다.

한계: include는 따라가지 않고, 따옴표 없는 정규식 안의 중괄호는 지원하지 않는다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, Optional


class ParseError(ValueError):
    def __init__(self, msg: str, line: int):
        super().__init__(f"line {line}: {msg}")
        self.msg = msg
        self.line = line


@dataclass(eq=False)
class Node:
    name: str
    args: list[str]
    line: int
    children: Optional[list["Node"]] = None  # None이면 단순 지시문, 리스트면 블록
    parent: Optional["Node"] = field(default=None, repr=False)

    @property
    def is_block(self) -> bool:
        return self.children is not None

    def walk(self) -> Iterator["Node"]:
        yield self
        for c in self.children or []:
            yield from c.walk()

    def direct(self, name: str) -> list["Node"]:
        return [c for c in (self.children or []) if c.name == name]

    def ancestors(self) -> list["Node"]:
        out, p = [], self.parent
        while p is not None:
            out.append(p)
            p = p.parent
        return out


def tokenize(text: str) -> list[tuple[str, str, int]]:
    toks: list[tuple[str, str, int]] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in "{};":
            toks.append((c, c, line))
            i += 1
        elif c in "'\"":
            quote, start, buf = c, line, []
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                buf.append(text[i])
                i += 1
            if i >= n:
                raise ParseError("닫히지 않은 따옴표", start)
            i += 1
            toks.append(("word", "".join(buf), start))
        else:
            start = i
            while i < n and not text[i].isspace() and text[i] not in "{};":
                i += 1
            toks.append(("word", text[start:i], line))
    return toks


def parse(text: str) -> Node:
    root = Node("main", [], 0, children=[])
    stack = [root]
    words: list[tuple[str, int]] = []

    def attach(node: Node) -> None:
        node.parent = stack[-1]
        stack[-1].children.append(node)  # type: ignore[union-attr]

    for kind, val, line in tokenize(text):
        if kind == "word":
            words.append((val, line))
        elif kind == ";":
            if not words:
                raise ParseError("빈 지시문", line)
            attach(Node(words[0][0], [w for w, _ in words[1:]], words[0][1]))
            words = []
        elif kind == "{":
            if not words:
                raise ParseError("이름 없는 블록", line)
            node = Node(words[0][0], [w for w, _ in words[1:]], words[0][1], children=[])
            attach(node)
            stack.append(node)
            words = []
        else:  # "}"
            if words:
                raise ParseError("'}' 앞에 ';' 누락", line)
            if len(stack) == 1:
                raise ParseError("짝이 없는 '}'", line)
            stack.pop()
    if words:
        raise ParseError("파일 끝에서 ';' 누락", words[0][1])
    if len(stack) > 1:
        raise ParseError(f"닫히지 않은 블록 '{stack[-1].name}'", stack[-1].line)
    return root
