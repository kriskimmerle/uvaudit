#!/usr/bin/env python3
"""uvaudit — uv Project & Workspace Auditor

Audit uv-specific configuration in pyproject.toml for best practices,
deprecated patterns, security risks, and common misconfigurations.

Complements wsaudit (general workspace health) with uv-specific checks.

Zero dependencies. Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


__version__ = "0.1.0"


# ─── Data Structures ────────────────────────────────────────────────


@dataclass
class Finding:
    """An audit finding."""
    severity: str      # critical, high, medium, low, info
    rule: str          # Rule ID (UV01-UV20)
    title: str
    detail: str
    file: str = ""
    remediation: str = ""


@dataclass
class UvProject:
    """Parsed uv project data."""
    path: str
    pyproject: dict[str, Any] = field(default_factory=dict)
    uv_config: dict[str, Any] = field(default_factory=dict)
    project_config: dict[str, Any] = field(default_factory=dict)
    build_system: dict[str, Any] = field(default_factory=dict)
    dep_groups: dict[str, Any] = field(default_factory=dict)
    is_workspace_root: bool = False
    workspace_members: list[str] = field(default_factory=list)
    has_uv_lock: bool = False
    uv_lock_mtime: float = 0
    pyproject_mtime: float = 0
    findings: list[Finding] = field(default_factory=list)


# ─── TOML Parser ────────────────────────────────────────────────────


def _parse_toml(text: str) -> dict[str, Any]:
    """Minimal TOML parser for pyproject.toml files.

    Handles: tables, arrays of tables, strings, integers, floats,
    booleans, arrays, inline tables. Enough for pyproject.toml.
    """
    # Try stdlib tomllib first (Python 3.11+)
    try:
        import tomllib
        return tomllib.loads(text)
    except ImportError:
        pass

    # Fallback: basic parser
    result: dict[str, Any] = {}
    current_table: dict[str, Any] = result
    current_path: list[str] = []

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1

        # Skip comments and empty lines
        if not line or line.startswith("#"):
            continue

        # Array of tables [[...]]
        if line.startswith("[[") and line.endswith("]]"):
            path = line[2:-2].strip()
            keys = _split_key(path)
            current_table = result
            for j, key in enumerate(keys[:-1]):
                if key not in current_table:
                    current_table[key] = {}
                current_table = current_table[key]
                if isinstance(current_table, list):
                    current_table = current_table[-1]
            last = keys[-1]
            if last not in current_table:
                current_table[last] = []
            current_table[last].append({})
            current_table = current_table[last][-1]
            current_path = keys
            continue

        # Table [...]
        if line.startswith("[") and line.endswith("]"):
            path = line[1:-1].strip()
            keys = _split_key(path)
            current_table = result
            for key in keys:
                if key not in current_table:
                    current_table[key] = {}
                val = current_table[key]
                if isinstance(val, list):
                    current_table = val[-1]
                else:
                    current_table = val
            current_path = keys
            continue

        # Key = Value
        if "=" in line:
            eq_pos = line.index("=")
            key_part = line[:eq_pos].strip().strip('"')
            val_part = line[eq_pos + 1:].strip()

            # Handle multi-line arrays
            if val_part.startswith("[") and "]" not in val_part:
                while i < len(lines) and "]" not in val_part:
                    val_part += " " + lines[i].strip()
                    i += 1

            # Handle multi-line strings
            if val_part.startswith('"""') or val_part.startswith("'''"):
                delim = val_part[:3]
                if val_part.count(delim) < 2:
                    while i < len(lines):
                        val_part += "\n" + lines[i]
                        i += 1
                        if delim in lines[i - 1]:
                            break

            value = _parse_value(val_part)
            keys = _split_key(key_part)
            target = current_table
            for k in keys[:-1]:
                if k not in target:
                    target[k] = {}
                target = target[k]
            target[keys[-1]] = value

    return result


def _split_key(key: str) -> list[str]:
    """Split a dotted TOML key, respecting quotes."""
    parts = []
    current = ""
    in_quotes = False
    quote_char = ""
    for char in key:
        if char in ('"', "'") and not in_quotes:
            in_quotes = True
            quote_char = char
        elif char == quote_char and in_quotes:
            in_quotes = False
        elif char == "." and not in_quotes:
            parts.append(current.strip().strip('"').strip("'"))
            current = ""
            continue
        else:
            current += char
    if current:
        parts.append(current.strip().strip('"').strip("'"))
    return parts


def _parse_value(val: str) -> Any:
    """Parse a TOML value."""
    val = val.strip()

    # Remove inline comments
    if "#" in val and not val.startswith('"') and not val.startswith("'"):
        # Simple heuristic: find # not inside strings
        in_str = False
        for j, c in enumerate(val):
            if c in ('"', "'") and (j == 0 or val[j-1] != "\\"):
                in_str = not in_str
            elif c == "#" and not in_str:
                val = val[:j].strip()
                break

    if val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1]
    if val.startswith('"""') and val.endswith('"""'):
        return val[3:-3]
    if val.startswith("'''") and val.endswith("'''"):
        return val[3:-3]
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.startswith("["):
        return _parse_array(val)
    if val.startswith("{"):
        return _parse_inline_table(val)
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def _parse_array(val: str) -> list:
    """Parse a TOML array."""
    val = val.strip()
    if val == "[]":
        return []
    inner = val[1:-1].strip()
    items = []
    depth = 0
    current = ""
    in_str = False
    str_char = ""
    for c in inner:
        if c in ('"', "'") and not in_str:
            in_str = True
            str_char = c
            current += c
        elif c == str_char and in_str:
            in_str = False
            current += c
        elif c in ("[", "{") and not in_str:
            depth += 1
            current += c
        elif c in ("]", "}") and not in_str:
            depth -= 1
            current += c
        elif c == "," and depth == 0 and not in_str:
            items.append(_parse_value(current.strip()))
            current = ""
        else:
            current += c
    if current.strip():
        items.append(_parse_value(current.strip()))
    return items


def _parse_inline_table(val: str) -> dict:
    """Parse a TOML inline table."""
    val = val.strip()
    if val == "{}":
        return {}
    inner = val[1:-1].strip()
    result = {}
    depth = 0
    current = ""
    in_str = False
    str_char = ""
    for c in inner:
        if c in ('"', "'") and not in_str:
            in_str = True
            str_char = c
            current += c
        elif c == str_char and in_str:
            in_str = False
            current += c
        elif c in ("[", "{") and not in_str:
            depth += 1
            current += c
        elif c in ("]", "}") and not in_str:
            depth -= 1
            current += c
        elif c == "," and depth == 0 and not in_str:
            k, v = current.split("=", 1)
            result[k.strip().strip('"')] = _parse_value(v.strip())
            current = ""
        else:
            current += c
    if current.strip() and "=" in current:
        k, v = current.split("=", 1)
        result[k.strip().strip('"')] = _parse_value(v.strip())
    return result


# ─── Project Loading ────────────────────────────────────────────────


def load_project(project_dir: str) -> UvProject:
    """Load and parse a uv project."""
    proj = UvProject(path=project_dir)

    pyproject_path = os.path.join(project_dir, "pyproject.toml")
    if not os.path.exists(pyproject_path):
        proj.findings.append(Finding(
            severity="critical", rule="UV00",
            title="No pyproject.toml found",
            detail=f"Expected at {pyproject_path}",
            file=pyproject_path,
            remediation="Run `uv init` to create a project.",
        ))
        return proj

    # Parse pyproject.toml
    try:
        with open(pyproject_path) as f:
            proj.pyproject = _parse_toml(f.read())
    except Exception as e:
        proj.findings.append(Finding(
            severity="critical", rule="UV00",
            title=f"Failed to parse pyproject.toml: {e}",
            detail=str(e),
            file=pyproject_path,
        ))
        return proj

    proj.pyproject_mtime = os.path.getmtime(pyproject_path)

    # Extract sections
    tool = proj.pyproject.get("tool", {})
    proj.uv_config = tool.get("uv", {})
    proj.project_config = proj.pyproject.get("project", {})
    proj.build_system = proj.pyproject.get("build-system", {})
    proj.dep_groups = proj.pyproject.get("dependency-groups", {})

    # Check for workspace
    workspace = proj.uv_config.get("workspace", {})
    if workspace:
        proj.is_workspace_root = True
        members = workspace.get("members", [])
        if isinstance(members, list):
            proj.workspace_members = members

    # Check for uv.lock
    lock_path = os.path.join(project_dir, "uv.lock")
    if os.path.exists(lock_path):
        proj.has_uv_lock = True
        proj.uv_lock_mtime = os.path.getmtime(lock_path)

    return proj


# ─── Audit Rules ────────────────────────────────────────────────────


def audit_project(proj: UvProject) -> list[Finding]:
    """Run all audit rules on a project."""
    findings = proj.findings.copy()
    pyproject_path = os.path.join(proj.path, "pyproject.toml")

    # UV01: Deprecated dev-dependencies
    if "dev-dependencies" in proj.uv_config:
        findings.append(Finding(
            severity="medium", rule="UV01",
            title="Deprecated tool.uv.dev-dependencies",
            detail="tool.uv.dev-dependencies is deprecated in favor of [dependency-groups].dev",
            file=pyproject_path,
            remediation="Move dev dependencies to [dependency-groups] dev = [...]. "
                        "See: https://docs.astral.sh/uv/concepts/projects/dependencies/#dev-dependencies",
        ))

    # UV02: Workspace-root-only settings in non-root member
    # (Can only check if we know this is a member, not root)
    root_only = ["constraint-dependencies", "build-constraint-dependencies",
                 "exclude-dependencies", "override-dependencies"]
    if not proj.is_workspace_root:
        for setting in root_only:
            if setting in proj.uv_config:
                findings.append(Finding(
                    severity="high", rule="UV02",
                    title=f"Workspace-root-only setting: tool.uv.{setting}",
                    detail=f"tool.uv.{setting} is only read from the workspace root pyproject.toml. "
                           f"This setting will be ignored in this workspace member.",
                    file=pyproject_path,
                    remediation=f"Move tool.uv.{setting} to the workspace root pyproject.toml.",
                ))

    # UV03: Stale uv.lock
    if proj.has_uv_lock and proj.pyproject_mtime > proj.uv_lock_mtime:
        findings.append(Finding(
            severity="medium", rule="UV03",
            title="Stale uv.lock",
            detail="pyproject.toml is newer than uv.lock",
            file=os.path.join(proj.path, "uv.lock"),
            remediation="Run `uv lock` to update the lockfile.",
        ))

    # UV04: Missing requires-python
    if "requires-python" not in proj.project_config:
        findings.append(Finding(
            severity="medium", rule="UV04",
            title="Missing requires-python",
            detail="No project.requires-python specified",
            file=pyproject_path,
            remediation="Add requires-python = \">=3.x\" to [project]. "
                        "uv recommends this for proper dependency resolution.",
        ))

    # UV05: Custom index configuration issues
    indexes = proj.uv_config.get("index", [])
    if isinstance(indexes, list):
        for idx in indexes:
            if isinstance(idx, dict):
                url = idx.get("url", "")
                name = idx.get("name", "unnamed")

                # UV06: HTTP index (security risk)
                if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                    findings.append(Finding(
                        severity="high", rule="UV06",
                        title=f"HTTP index: {name}",
                        detail=f"Index '{name}' uses HTTP ({url}), vulnerable to MITM attacks",
                        file=pyproject_path,
                        remediation="Use HTTPS for package indexes to prevent tampering.",
                    ))

                # Check for explicit/default flags
                has_explicit = "explicit" in idx
                has_default = "default" in idx
                if not has_explicit and not has_default and len(indexes) > 1:
                    findings.append(Finding(
                        severity="low", rule="UV05",
                        title=f"Index without priority flags: {name}",
                        detail=f"Index '{name}' has no explicit/default flag. "
                               f"Priority is determined by order, which may be surprising.",
                        file=pyproject_path,
                        remediation="Set explicit = true (for targeted deps) or default = true (fallback).",
                    ))

    # UV07: Sources with unpinned git refs
    sources = proj.uv_config.get("sources", {})
    if isinstance(sources, dict):
        for pkg_name, source in sources.items():
            if isinstance(source, dict):
                git = source.get("git", "")
                if git:
                    has_pin = any(k in source for k in ("rev", "tag"))
                    if not has_pin:
                        branch = source.get("branch", "")
                        findings.append(Finding(
                            severity="medium" if branch else "high",
                            rule="UV07",
                            title=f"Unpinned git source: {pkg_name}",
                            detail=f"Git source for '{pkg_name}' ({git}) has no rev or tag pin"
                                   + (f" (using branch: {branch})" if branch else ""),
                            file=pyproject_path,
                            remediation="Pin git dependencies to a specific tag or rev for reproducibility.",
                        ))

                # UV08: Local path that doesn't exist
                local_path = source.get("path", "")
                if local_path:
                    abs_path = os.path.join(proj.path, local_path)
                    if not os.path.exists(abs_path):
                        findings.append(Finding(
                            severity="high", rule="UV08",
                            title=f"Missing local source: {pkg_name}",
                            detail=f"Path '{local_path}' does not exist (resolved: {abs_path})",
                            file=pyproject_path,
                            remediation="Fix the path or remove the source entry.",
                        ))

    # UV09: Workspace members without pyproject.toml
    if proj.is_workspace_root:
        _check_workspace_members(proj, findings)

    # UV10: package = false but build-system defined
    pkg_setting = proj.uv_config.get("package")
    if pkg_setting is False and proj.build_system:
        findings.append(Finding(
            severity="low", rule="UV10",
            title="package = false with build-system defined",
            detail="tool.uv.package = false but [build-system] exists. "
                   "The build system will be ignored during sync.",
            file=pyproject_path,
            remediation="Remove [build-system] if you don't need packaging, "
                        "or remove tool.uv.package = false.",
        ))

    # UV11: package = true but no build-system
    if pkg_setting is True and not proj.build_system:
        findings.append(Finding(
            severity="medium", rule="UV11",
            title="package = true without build-system",
            detail="tool.uv.package = true but no [build-system] defined. "
                   "uv will use the legacy setuptools backend.",
            file=pyproject_path,
            remediation="Add [build-system] with an explicit build backend (hatchling, setuptools, etc.).",
        ))

    # UV13: No uv.lock when pyproject.toml exists
    if not proj.has_uv_lock and proj.project_config:
        findings.append(Finding(
            severity="medium", rule="UV13",
            title="No uv.lock file",
            detail="pyproject.toml exists but no uv.lock. Dependencies are not locked.",
            file=pyproject_path,
            remediation="Run `uv lock` to create a lockfile for reproducible installs.",
        ))

    # UV14: Check for inline script dependencies
    _check_inline_scripts(proj, findings)

    # UV15: Conflicts reference non-existent extras
    conflicts = proj.uv_config.get("conflicts", [])
    optional_deps = proj.project_config.get("optional-dependencies", {})
    if isinstance(conflicts, list):
        for conflict_group in conflicts:
            if isinstance(conflict_group, list):
                for item in conflict_group:
                    if isinstance(item, dict):
                        extra = item.get("extra", "")
                        if extra and extra not in optional_deps:
                            findings.append(Finding(
                                severity="medium", rule="UV15",
                                title=f"Conflict references non-existent extra: {extra}",
                                detail=f"Conflict declaration references extra '{extra}' "
                                       f"but it's not defined in [project.optional-dependencies]",
                                file=pyproject_path,
                                remediation=f"Define [{extra}] in [project.optional-dependencies] "
                                            f"or remove from conflicts.",
                            ))
                        group = item.get("group", "")
                        if group and group not in proj.dep_groups:
                            findings.append(Finding(
                                severity="medium", rule="UV15",
                                title=f"Conflict references non-existent group: {group}",
                                detail=f"Conflict declaration references group '{group}' "
                                       f"but it's not defined in [dependency-groups]",
                                file=pyproject_path,
                                remediation=f"Define [{group}] in [dependency-groups] "
                                            f"or remove from conflicts.",
                            ))

    # UV16: Override dependencies (should be reviewed)
    overrides = proj.uv_config.get("override-dependencies", [])
    if overrides:
        findings.append(Finding(
            severity="low", rule="UV16",
            title=f"Override dependencies in use ({len(overrides)} overrides)",
            detail="tool.uv.override-dependencies are typically temporary workarounds",
            file=pyproject_path,
            remediation="Review overrides periodically. Remove when upstream fixes are available.",
        ))

    # UV18: No dependency groups defined
    if not proj.dep_groups and not proj.uv_config.get("dev-dependencies"):
        # Only flag if project has real dependencies (it's not an empty project)
        deps = proj.project_config.get("dependencies", [])
        if deps:
            findings.append(Finding(
                severity="low", rule="UV18",
                title="No development dependency groups",
                detail="No [dependency-groups] and no tool.uv.dev-dependencies defined",
                file=pyproject_path,
                remediation="Define dev dependencies: [dependency-groups] dev = [\"ruff\", \"pytest\"]",
            ))

    # UV19: managed = false
    if proj.uv_config.get("managed") is False:
        findings.append(Finding(
            severity="info", rule="UV19",
            title="Python management disabled",
            detail="tool.uv.managed = false — uv will not manage Python installations",
            file=pyproject_path,
        ))

    # UV20: Check dependencies for common issues
    _check_dependencies(proj, findings)

    return findings


def _check_workspace_members(proj: UvProject, findings: list[Finding]) -> None:
    """Check workspace member directories."""
    import glob

    for member_pattern in proj.workspace_members:
        # Expand glob patterns
        member_dirs = glob.glob(os.path.join(proj.path, member_pattern))
        if not member_dirs:
            findings.append(Finding(
                severity="medium", rule="UV09",
                title=f"Workspace member pattern matches nothing: {member_pattern}",
                detail=f"Pattern '{member_pattern}' doesn't match any directories",
                file=os.path.join(proj.path, "pyproject.toml"),
                remediation="Update workspace members list or create the expected directories.",
            ))
        for member_dir in member_dirs:
            if os.path.isdir(member_dir):
                member_pyproject = os.path.join(member_dir, "pyproject.toml")
                if not os.path.exists(member_pyproject):
                    findings.append(Finding(
                        severity="high", rule="UV09",
                        title=f"Workspace member missing pyproject.toml: {os.path.basename(member_dir)}",
                        detail=f"Directory '{member_dir}' is a workspace member but has no pyproject.toml",
                        file=member_dir,
                        remediation="Add a pyproject.toml to the workspace member directory.",
                    ))


def _check_inline_scripts(proj: UvProject, findings: list[Finding]) -> None:
    """Check for Python scripts with inline dependencies."""
    # Look for .py files in the project root that might have inline deps
    for entry in os.listdir(proj.path):
        if entry.endswith(".py") and os.path.isfile(os.path.join(proj.path, entry)):
            filepath = os.path.join(proj.path, entry)
            try:
                with open(filepath, encoding="utf-8", errors="replace") as f:
                    first_lines = f.read(2000)

                # Check for PEP 723 inline script metadata
                if "# /// script" in first_lines:
                    # Check if it has requires-python
                    if "requires-python" not in first_lines:
                        findings.append(Finding(
                            severity="low", rule="UV14",
                            title=f"Inline script without requires-python: {entry}",
                            detail=f"Script {entry} has inline dependencies but no requires-python",
                            file=filepath,
                            remediation="Add requires-python to inline script metadata for reproducibility.",
                        ))
            except (OSError, UnicodeDecodeError):
                pass


def _check_dependencies(proj: UvProject, findings: list[Finding]) -> None:
    """Check project dependencies for common issues."""
    pyproject_path = os.path.join(proj.path, "pyproject.toml")
    deps = proj.project_config.get("dependencies", [])

    if isinstance(deps, list):
        for dep in deps:
            if isinstance(dep, str):
                dep_stripped = dep.strip()

                # Completely unpinned (no version specifier at all)
                if re.match(r'^[a-zA-Z][a-zA-Z0-9._-]*$', dep_stripped):
                    findings.append(Finding(
                        severity="low", rule="UV20",
                        title=f"Unpinned dependency: {dep_stripped}",
                        detail=f"Dependency '{dep_stripped}' has no version constraint",
                        file=pyproject_path,
                        remediation="Add a version constraint (e.g., >=1.0). "
                                    "uv.lock pins exact versions, but constraints document intent.",
                    ))

    # Check for setuptools in dependencies (often accidentally included)
    dep_names = []
    for dep in deps if isinstance(deps, list) else []:
        if isinstance(dep, str):
            name = re.split(r'[>=<!\[;]', dep.strip())[0].strip()
            dep_names.append(name.lower())

    build_deps = ["setuptools", "wheel", "build", "flit", "hatch", "hatchling",
                  "pdm-backend", "maturin", "scikit-build"]
    for bd in build_deps:
        if bd in dep_names:
            findings.append(Finding(
                severity="low", rule="UV20",
                title=f"Build tool in runtime dependencies: {bd}",
                detail=f"'{bd}' is a build tool and probably belongs in [build-system].requires",
                file=pyproject_path,
                remediation=f"Move '{bd}' to [build-system].requires or [dependency-groups].dev.",
            ))


# ─── Scoring ────────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}


def calculate_grade(findings: list[Finding]) -> tuple[str, int]:
    """Calculate grade from findings."""
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    if score == 0:
        return "A", score
    elif score <= 5:
        return "B", score
    elif score <= 15:
        return "C", score
    elif score <= 30:
        return "D", score
    else:
        return "F", score


# ─── Output Formatting ──────────────────────────────────────────────

SEVERITY_COLORS = {
    "critical": "\033[91m",
    "high": "\033[93m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
GRADE_COLORS = {
    "A": "\033[92m", "B": "\033[93m", "C": "\033[33m",
    "D": "\033[91m", "F": "\033[91m",
}


def format_text(findings: list[Finding], no_color: bool = False) -> str:
    """Format findings as human-readable text."""
    if no_color:
        sc = {k: "" for k in SEVERITY_COLORS}
        gc = {k: "" for k in GRADE_COLORS}
        reset = bold = ""
    else:
        sc = SEVERITY_COLORS
        gc = GRADE_COLORS
        reset = RESET
        bold = BOLD

    lines = []
    lines.append(f"{bold}uvaudit v{__version__} — uv Project Auditor{reset}")
    lines.append("")

    grade, score = calculate_grade(findings)

    by_sev = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    lines.append(f"{bold}SUMMARY{reset}")
    lines.append(f"  Findings: {len(findings)}")
    lines.append(f"  Grade:    {gc.get(grade, '')}{grade}{reset} (risk score: {score})")
    parts = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in by_sev:
            parts.append(f"{sc.get(sev, '')}{by_sev[sev]} {sev}{reset}")
    if parts:
        lines.append(f"  Breakdown: {', '.join(parts)}")
    lines.append("")

    if not findings:
        lines.append(f"  {gc['A']}✅ No issues found. Your uv config looks great!{reset}")
        lines.append("")
        return "\n".join(lines)

    # Group by rule
    for f in sorted(findings, key=lambda x: (
        list(SEVERITY_WEIGHTS.keys()).index(x.severity), x.rule
    )):
        color = sc.get(f.severity, "")
        lines.append(f"  {color}[{f.severity.upper():>8}]{reset} [{f.rule}] {f.title}")
        if f.detail != f.title:
            lines.append(f"             {f.detail}")
        if f.remediation:
            lines.append(f"             → {f.remediation}")
    lines.append("")

    return "\n".join(lines)


def format_json_output(findings: list[Finding], proj: UvProject) -> str:
    """Format as JSON."""
    grade, score = calculate_grade(findings)
    data = {
        "version": __version__,
        "project": proj.path,
        "is_workspace_root": proj.is_workspace_root,
        "has_uv_lock": proj.has_uv_lock,
        "grade": grade,
        "risk_score": score,
        "total_findings": len(findings),
        "findings": [
            {
                "severity": f.severity,
                "rule": f.rule,
                "title": f.title,
                "detail": f.detail,
                "file": f.file,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
    return json.dumps(data, indent=2)


# ─── Main ───────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="uvaudit",
        description="uv Project & Workspace Auditor — check uv-specific config for best practices.",
        epilog="Examples:\n"
               "  uvaudit                     # Audit current directory\n"
               "  uvaudit ./myproject         # Audit specific project\n"
               "  uvaudit --json              # JSON output\n"
               "  uvaudit --ci --threshold B  # CI mode\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "path", nargs="?", default=".",
        help="Project directory to audit (default: current directory)",
    )
    parser.add_argument(
        "--json", action="store_true", dest="json_output",
        help="Output as JSON",
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--ci", action="store_true",
        help="CI mode: exit 1 if grade below threshold",
    )
    parser.add_argument(
        "--threshold", default="C",
        help="Minimum passing grade for CI mode (default: C)",
    )
    parser.add_argument(
        "--min-severity", default="info",
        choices=["critical", "high", "medium", "low", "info"],
        help="Minimum severity to report (default: info)",
    )
    parser.add_argument(
        "--ignore-rules", nargs="+", default=[],
        help="Rule IDs to ignore (e.g., UV16 UV18)",
    )
    parser.add_argument(
        "--version", "-v", action="version",
        version=f"uvaudit {__version__}",
    )
    args = parser.parse_args()

    project_dir = os.path.abspath(args.path)
    no_color = args.no_color or not sys.stdout.isatty()

    # Load and audit
    proj = load_project(project_dir)
    findings = audit_project(proj)

    # Filter by severity
    sev_order = ["critical", "high", "medium", "low", "info"]
    min_idx = sev_order.index(args.min_severity)
    findings = [f for f in findings if sev_order.index(f.severity) <= min_idx]

    # Filter ignored rules
    if args.ignore_rules:
        ignore_set = set(args.ignore_rules)
        findings = [f for f in findings if f.rule not in ignore_set]

    # Output
    if args.json_output:
        print(format_json_output(findings, proj))
    else:
        print(format_text(findings, no_color=no_color))

    # CI mode
    if args.ci:
        grade, _ = calculate_grade(findings)
        grades = ["A", "B", "C", "D", "F"]
        if grades.index(grade) > grades.index(args.threshold):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
