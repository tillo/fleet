"""Format-preserving dashboard JSON load/save, so a query edit diffs as a query edit.

Detects indent width, ASCII-escaping and the trailing newline of the original file
and writes the edited object back the same way."""
import json
import re


def detect(text):
    m = re.search(r"\n( +)\S", text)
    return {
        "indent": len(m.group(1)) if m else 2,
        "ensure_ascii": not any(ord(c) > 127 for c in text),
        "newline": text.endswith("\n"),
    }


def load(path):
    text = open(path, encoding="utf-8").read()
    return json.loads(text), detect(text)


def dumps(obj, fmt):
    out = json.dumps(obj, indent=fmt["indent"], ensure_ascii=fmt["ensure_ascii"])
    return out + ("\n" if fmt["newline"] else "")


def save(path, obj, fmt):
    open(path, "w", encoding="utf-8").write(dumps(obj, fmt))


def walk(panels):
    for p in panels or []:
        yield p
        yield from walk(p.get("panels"))
