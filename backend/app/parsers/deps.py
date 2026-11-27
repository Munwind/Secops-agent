"""Đọc file phụ thuộc: package.json, package-lock.json, requirements.txt, pom.xml, go.mod (US-4.2)."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

from ..intel.versions import clean_version

MAX_BYTES = 1_000_000


class DepsError(ValueError):
    pass


def detect_kind(filename: str, content: str) -> str:
    fn = (filename or "").lower().rsplit("/", 1)[-1]
    if fn == "package-lock.json":
        return "package-lock"
    if fn.endswith("package.json"):
        return "package"
    if fn.endswith(".txt") and "requirements" in fn or fn.endswith("requirements.txt"):
        return "requirements"
    if fn.endswith("pom.xml") or fn.endswith(".pom"):
        return "pom"
    if fn == "go.mod" or fn.endswith("go.mod"):
        return "gomod"
    s = content.lstrip()
    if s.startswith("{"):
        try:
            d = json.loads(s)
            if "lockfileVersion" in d:
                return "package-lock"
            if "dependencies" in d or "devDependencies" in d:
                return "package"
        except Exception:
            pass
    if s.startswith("<") and "<project" in s:
        return "pom"
    if s.startswith("module ") or re.search(r"^require\s", s, re.M):
        return "gomod"
    if re.search(r"^[A-Za-z0-9_.\-\[\]]+\s*(==|>=|~=)", s, re.M):
        return "requirements"
    return ""


def parse(filename: str, content: str) -> tuple[str, list[dict]]:
    """Trả (loại file, [{name, version, ecosystem}])."""
    if len(content.encode("utf-8", "ignore")) > MAX_BYTES:
        raise DepsError("File quá lớn: tối đa 1 MB.")
    kind = detect_kind(filename, content)
    if not kind:
        raise DepsError("Không nhận ra định dạng. Hỗ trợ: package.json, package-lock.json, requirements.txt, pom.xml, go.mod.")
    try:
        comps = {
            "package": _package_json,
            "package-lock": _package_lock,
            "requirements": _requirements,
            "pom": _pom,
            "gomod": _gomod,
        }[kind](content)
    except DepsError:
        raise
    except Exception as e:
        raise DepsError(f"File {kind} sai cú pháp: {str(e)[:120]}")
    seen = set()
    out = []
    for c in comps:
        key = (c["ecosystem"], c["name"], c["version"])
        if c["version"] and key not in seen:
            seen.add(key)
            out.append(c)
    if not out:
        raise DepsError("Không tìm thấy thư viện nào có phiên bản cụ thể trong file.")
    return kind, out


def _package_json(content: str) -> list[dict]:
    d = json.loads(content)
    out = []
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, ver in (d.get(sec) or {}).items():
            v = clean_version(str(ver))
            out.append({"name": name, "version": v, "ecosystem": "npm"})
    return out


def _package_lock(content: str) -> list[dict]:
    d = json.loads(content)
    out = []
    pkgs = d.get("packages")
    if isinstance(pkgs, dict):
        for path, info in pkgs.items():
            if not path or not isinstance(info, dict):
                continue
            name = info.get("name") or path.split("node_modules/")[-1]
            if info.get("version"):
                out.append({"name": name, "version": info["version"], "ecosystem": "npm"})
    else:
        def walk(deps):
            for name, info in (deps or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    out.append({"name": name, "version": info["version"], "ecosystem": "npm"})
                    walk(info.get("dependencies"))
        walk(d.get("dependencies"))
    return out


def _requirements(content: str) -> list[dict]:
    out = []
    for line in content.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(==|===|~=|>=)\s*([0-9][^\s;,]*)", line)
        if m:
            out.append({"name": m.group(1).lower(), "version": m.group(3), "ecosystem": "PyPI"})
    return out


def _pom(content: str) -> list[dict]:
    content = re.sub(r'\sxmlns="[^"]+"', "", content, count=1)
    root = ET.fromstring(content)
    props = {}
    pe = root.find("properties")
    if pe is not None:
        for p in pe:
            props[p.tag] = (p.text or "").strip()
    pv = root.findtext("version") or root.findtext("parent/version") or ""
    props.setdefault("project.version", pv)

    def resolve(v: str) -> str:
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), ""), v or "")

    out = []
    for dep in root.iter("dependency"):
        g = (dep.findtext("groupId") or "").strip()
        a = (dep.findtext("artifactId") or "").strip()
        v = resolve((dep.findtext("version") or "").strip())
        if g and a and v:
            out.append({"name": f"{g}:{a}", "version": v, "ecosystem": "Maven"})
    return out


def _gomod(content: str) -> list[dict]:
    out = []
    in_block = False
    for line in content.splitlines():
        line = line.split("//")[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        m = None
        if in_block:
            m = re.match(r"(\S+)\s+(v\S+)", line)
        elif line.startswith("require "):
            m = re.match(r"require\s+(\S+)\s+(v\S+)", line)
        if m:
            out.append({"name": m.group(1), "version": m.group(2).lstrip("v"), "ecosystem": "Go"})
    return out
