"""Read-only audit of repository instruction-file scopes for Codex."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import quote_from_bytes

DEFAULT_BUDGET = 32768
MAX_FILE = 2 * 1024 * 1024
SKIP = {".git", "node_modules", "__pycache__", "dist", "build", "vendor"}
RULE = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+)(Always|Never)\s+(.+?)\s*$", re.I)


def safe_fallbacks(names):
    result = ["AGENTS.override.md", "AGENTS.md"]
    for name in names:
        if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
            raise ValueError("fallback names must be plain filenames")
        if name not in result:
            result.append(name)
    return result


def read_candidate(path):
    """Only regular files; never follow final symlinks or print instructions."""
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        return None, None, "not a regular file"
    if st.st_size > MAX_FILE:
        return None, st.st_size, "exceeds scanner file cap"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            return None, None, "not a regular file"
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        return None, len(raw), "exceeds scanner file cap"
    try:
        return raw.decode("utf-8"), len(raw), None
    except UnicodeDecodeError:
        return None, len(raw), "invalid UTF-8"


def scope_parts(root, raw):
    relative = Path(raw)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("scope must be a directory relative to the root")
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink() or not current.is_dir():
            raise ValueError("scope must exist and must not traverse symlinks")
    return current.relative_to(root).as_posix()


def excluded_dirs(names):
    result = set(SKIP)
    for name in names:
        if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
            raise ValueError("excluded directory names must be plain names")
        result.add(name)
    return result


def scan(root, scopes=(), budget=DEFAULT_BUDGET, fallbacks=(), exclude_dirs=()):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("root must be a directory")
    if budget < 1:
        raise ValueError("budget must be positive")
    names = safe_fallbacks(fallbacks)
    exclusions = excluded_dirs(exclude_dirs)
    explicit = [scope_parts(root, p) for p in scopes]
    warnings = []
    inventory = {}
    selected = {}
    bodies = {}
    def rel(path):
        return path.relative_to(root).as_posix()
    def warn(code, path, **extra):
        warnings.append({"code": code, "path": path, **extra})
    def walk_error(exc):
        raise ValueError("a directory could not be read") from exc
    for dirpath, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        directory = Path(dirpath)
        dirs[:] = sorted(name for name in dirs if name not in exclusions and not name.startswith(".")
                         and not (directory / name).is_symlink())
        scope = rel(directory)
        # Explicitly report only known instruction filenames, including nonregular entries.
        for name in names:
            path = directory / name
            try:
                body, size, error = read_candidate(path)
            except FileNotFoundError:
                continue
            except OSError:
                body, size, error = None, None, "unreadable"
            entry = {"path": rel(path), "scope": scope, "bytes": size, "status": "candidate"}
            inventory[rel(path)] = entry
            if error:
                entry["status"] = "skipped"
                warn("unreadable_instruction", rel(path), reason=error)
            elif not body.strip():
                entry["status"] = "empty"
                warn("empty_instruction", rel(path))
            elif scope in selected:
                entry["status"] = "shadowed"
                warn("shadowed_instruction", rel(path), selected=selected[scope])
            else:
                entry["status"] = "selected"
                selected[scope] = rel(path)
                bodies[rel(path)] = body
    # If a requested scope is in an ignored tree, fail instead of suggesting coverage.
    for scope in explicit:
        if scope != "." and any(p.startswith(".") or p in exclusions for p in Path(scope).parts):
            raise ValueError("explicit scope is in an excluded directory")
    if "." not in selected:
        warn("no_root_instruction", ".")
    reports = []
    for scope in sorted(set([".", *explicit, *selected])):
        dirs = ["."] + [Path(*Path(scope).parts[:i]).as_posix() for i in range(1, len(Path(scope).parts)+1)]
        chain = [selected[p] for p in dirs if p in selected]
        total = sum(inventory[p]["bytes"] for p in chain)
        remaining = budget
        entries = []
        for path in chain:
            size = inventory[path]["bytes"]
            available = min(size, remaining)
            entries.append({"path": path, "bytes": size, "estimated_available_bytes": available})
            remaining -= available
        if total > budget:
            warn("budget_exceeded", scope, total_bytes=total, budget=budget)
        # Conservative exact-opposite bullet detection, not semantic interpretation.
        seen = {}
        pairs = set()
        for path in chain:
            fenced = False
            for number, line in enumerate(bodies[path].splitlines(), 1):
                if line.lstrip().startswith(("```", "~~~")):
                    fenced = not fenced
                    continue
                match = RULE.match(line) if not fenced else None
                if not match:
                    continue
                polarity, phrase = match.groups()
                key = " ".join(phrase.casefold().rstrip(".").split())
                polarity = polarity.casefold()
                opposite = "never" if polarity == "always" else "always"
                for other, line_no in seen.get((key, opposite), []):
                    pair = (other, line_no, path, number)
                    if pair not in pairs:
                        warn("opposite_directive", scope, first_file=other, first_line=line_no,
                             second_file=path, second_line=number)
                        pairs.add(pair)
                seen.setdefault((key, polarity), []).append((path, number))
        reports.append({"scope": scope, "instruction_files": entries, "total_bytes": total,
                        "covered": bool(chain)})
    return {"budget_bytes": budget, "files": list(inventory.values()), "scopes": reports, "findings": warnings}


def sarif_report(report):
    """Convert review findings to SARIF 2.1.0 without leaking instruction text."""
    codes = sorted({item["code"] for item in report["findings"]})

    def location(path, line=None):
        physical = {"artifactLocation": {"uri": quote_from_bytes(os.fsencode(path), safe="/")}}
        if line is not None:
            physical["region"] = {"startLine": line, "endLine": line}
        return {"physicalLocation": physical}

    results = []
    for item in report["findings"]:
        code = item["code"]
        result = {"ruleId": code, "level": "warning",
                  "message": {"text": code.replace("_", " ")}}
        if code == "opposite_directive":
            result["locations"] = [location(item["second_file"], item["second_line"])]
            result["relatedLocations"] = [
                {"id": 1, **location(item["first_file"], item["first_line"])}
            ]
        elif code in {"empty_instruction", "shadowed_instruction", "unreadable_instruction"}:
            result["locations"] = [location(item["path"])]
        # Root and budget findings describe a scope, not a source file.
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Codex Instruction Audit",
                                      "rules": [{"id": code} for code in codes]}},
                  "results": results}],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="explicit repository root")
    parser.add_argument("--scope", action="append", default=[], help="additional relative working directory")
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET, help="project instruction byte budget")
    parser.add_argument("--fallback", action="append", default=[], help="additional filename in discovery order")
    parser.add_argument("--exclude-dir", action="append", default=[], help="additional literal directory name to skip")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="stable machine-readable report")
    output.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 review findings")
    args = parser.parse_args(argv)
    try:
        report = scan(args.root, args.scope, args.budget, args.fallback, args.exclude_dir)
    except (ValueError, OSError):
        print("audit: invalid root, scope, budget, fallback filename, excluded directory name or unreadable directory", file=sys.stderr)
        return 2
    if args.sarif:
        print(json.dumps(sarif_report(report), indent=2, ensure_ascii=True))
    elif args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        print(f"Files: {len(report['files'])} | Scopes: {len(report['scopes'])} | Findings: {len(report['findings'])}")
        for scope in report["scopes"]:
            chain = " -> ".join(item["path"] for item in scope["instruction_files"]) or "(no guidance)"
            print(f"{scope['scope']!r}: {scope['total_bytes']}/{report['budget_bytes']} bytes | {chain!r}")
        for item in report["findings"]:
            print(f"{item['code']}: {item['path']!r}")
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
