"""Zero-dependency CycloneDX 1.6 SBOM generators for Rust (Cargo.lock) and Go (go.mod/go.sum).

Emits deterministic CycloneDX 1.6 JSON directly compatible with ``validate_cra_bundle.py``
without requiring external binary toolchains at validation time. For Rust workspaces, also
produces a static supply-chain property summary of ``unsafe`` blocks, ``extern`` FFI
boundaries, and ``build.rs`` scripts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

UTC = timezone.utc  # noqa: UP017

_RUST_UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|\(|fn\b|impl\b|trait\b|extern\b)")
_RUST_EXTERN_RE = re.compile(r'\bextern\s+(?:"[^"]*"\s*)?(?:\{|fn\b)')
_GO_MODULE_RE = re.compile(r"^module\s+(\S+)\s*$")
_GO_REQUIRE_SINGLE_RE = re.compile(r"^require\s+(\S+)\s+(\S+)(.*)$")
_GO_REQUIRE_ENTRY_RE = re.compile(r"^(\S+)\s+(\S+)(.*)$")
_MAX_RS_FILE_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class RustSafetyAudit:
    """Heuristic static count of unsafe blocks, extern FFI declarations, and build scripts."""

    rs_files_scanned: int
    unsafe_occurrences: int
    extern_ffi_occurrences: int
    build_rs_files: tuple[str, ...]
    skipped_symlink_rs_files: int = 0


def _strip_rust_comments_and_strings(source: str, *, keep_abi_strings: bool = False) -> str:
    """Strip Rust line/nested-block comments and normal/raw string literals cleanly."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif source[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
        elif (ch == "r" or (ch == "b" and nxt == "r")) and (
            (ch == "r" and i + 1 < n and source[i + 1] in {'"', "#"})
            or (ch == "b" and i + 2 < n and source[i + 2] in {'"', "#"})
        ):
            start = i + (2 if ch == "b" else 1)
            j = start
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                hashes = j - start
                closing = '"' + ("#" * hashes)
                end_idx = source.find(closing, j + 1)
                i = n if end_idx == -1 else end_idx + len(closing)
                out.append('""')
            else:
                out.append(ch)
                i += 1
        elif ch == "'" or (ch == "b" and nxt == "'"):
            # Distinguish Rust char / byte-char literals ('"', '\'', '\x22') from lifetimes ('a).
            q_pos = i + 1 if ch == "b" else i
            if q_pos + 1 < n and source[q_pos + 1] == "\\":
                # Skip the escaped character at q_pos + 2 (critical for '\'' and '\\').
                end_c = q_pos + 3
                while end_c < n and source[end_c] != "'" and (end_c - q_pos) <= 16:
                    end_c += 1
                if end_c < n and source[end_c] == "'":
                    out.append("' '")
                    i = end_c + 1
                    continue
            elif q_pos + 2 < n and source[q_pos + 2] == "'":
                out.append("' '")
                i = q_pos + 3
                continue
            out.append(ch)
            i += 1
        elif ch == '"':
            start_q = i
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            if keep_abi_strings and re.search(r"\bextern\s+$", "".join(out[-16:])):
                out.append(source[start_q:i])
            else:
                out.append('""')
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def audit_rust_unsafe_and_ffi(source_dir: Path) -> RustSafetyAudit:
    """Heuristic scan of .rs files under source_dir (excluding root target/) for unsafe/FFI."""
    rs_files = 0
    skipped_symlinks = 0
    unsafe_count = 0
    extern_count = 0
    build_scripts: list[str] = []

    for path in sorted(source_dir.rglob("*.rs")):
        rel = path.relative_to(source_dir)
        if (rel.parts and rel.parts[0] == "target") or ".git" in rel.parts:
            continue
        if path.is_symlink():
            skipped_symlinks += 1
            continue
        if not path.is_file():
            continue
        if path.name == "build.rs":
            build_scripts.append(rel.as_posix())
        if path.stat().st_size > _MAX_RS_FILE_BYTES:
            continue
        rs_files += 1
        raw = path.read_text(encoding="utf-8", errors="replace")
        cleaned_ffi = _strip_rust_comments_and_strings(raw, keep_abi_strings=True)
        extern_count += len(_RUST_EXTERN_RE.findall(cleaned_ffi))
        unsafe_count += len(_RUST_UNSAFE_RE.findall(cleaned_ffi))

    return RustSafetyAudit(
        rs_files_scanned=rs_files,
        unsafe_occurrences=unsafe_count,
        extern_ffi_occurrences=extern_count,
        build_rs_files=tuple(build_scripts),
        skipped_symlink_rs_files=skipped_symlinks,
    )


def _deterministic_serial_uuid(seed: str) -> str:
    d = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"urn:uuid:{d[0:8]}-{d[8:12]}-4{d[13:16]}-a{d[17:20]}-{d[20:32]}"


def _cargo_purl(name: str, version: str, source: str | None = None) -> str:
    base = f"pkg:cargo/{quote(name.lower(), safe='-_.')}@{quote(version, safe='+-_.')}"
    if not source:
        return base
    if source.startswith("git+"):
        return f"{base}?vcs_url={quote(source, safe='')}"
    if source != "registry+https://github.com/rust-lang/crates.io-index":
        return f"{base}?repository_url={quote(source, safe='')}"
    return base


def _cargo_local_purl(name: str, version: str) -> str:
    enc_name = quote(name.lower(), safe="-_.")
    enc_ver = quote(version, safe="+-_.")
    return f"pkg:generic/local-cargo/{enc_name}@{enc_ver}"


def _golang_local_replace_purl(orig_mod: str, orig_ver: str, local_path: str) -> str:
    parts = [quote(seg, safe="-_.") for seg in orig_mod.split("/") if seg]
    return (
        f"pkg:generic/local-go-replace/{'/'.join(parts)}@{quote(orig_ver, safe='+-_.')}"
        f"?local_path={quote(local_path, safe='')}"
    )


def _cargo_dep_source_matches(pkg_src: str, dep_src: str) -> bool:
    if pkg_src == dep_src:
        return True
    # Cargo omits the precise #<commit-sha> fragment from dependency refs for git sources.
    return (
        pkg_src.startswith("git+")
        and dep_src.startswith("git+")
        and pkg_src.split("#", 1)[0] == dep_src.split("#", 1)[0]
    )


def _golang_purl(module_path: str, version: str) -> str:
    parts = [quote(seg, safe="-_.") for seg in module_path.split("/") if seg]
    return f"pkg:golang/{'/'.join(parts)}@{quote(version, safe='+-_.')}"


def _parse_cargo_dep_ref(dep_spec: str) -> tuple[str, str | None, str | None]:
    """Parse Cargo.lock dependency string: 'name' | 'name version' | 'name version (source)'."""
    tokens = dep_spec.split()
    if not tokens:
        return "", None, None
    name = tokens[0]
    ver = tokens[1] if len(tokens) >= 2 else None
    src: str | None = None
    if len(tokens) >= 3 and tokens[2].startswith("(") and tokens[-1].endswith(")"):
        src = " ".join(tokens[2:])[1:-1]
    return name, ver, src


def generate_cargo_cyclonedx(
    source_dir: Path,
    *,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 SBOM from Cargo.toml + Cargo.lock with Rust safety properties."""
    cargo_toml_path = source_dir / "Cargo.toml"
    cargo_lock_path = source_dir / "Cargo.lock"
    if not cargo_toml_path.is_file() or cargo_toml_path.is_symlink():
        raise FileNotFoundError(f"Missing regular Cargo.toml under {source_dir}")
    if not cargo_lock_path.is_file() or cargo_lock_path.is_symlink():
        raise FileNotFoundError(f"Missing regular Cargo.lock under {source_dir}")

    manifest = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    lock = tomllib.loads(cargo_lock_path.read_text(encoding="utf-8"))

    ws_pkg = manifest.get("workspace", {}).get("package") or {}
    pkg_section = manifest.get("package") or ws_pkg or {}

    def _resolve_workspace_field(key: str, default: str | None = None) -> str | None:
        val = pkg_section.get(key)
        if isinstance(val, dict) and val.get("workspace") is True:
            val = ws_pkg.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        return default

    root_name = _resolve_workspace_field("name", source_dir.name) or source_dir.name
    root_version = _resolve_workspace_field("version", "0.0.0") or "0.0.0"
    root_license = _resolve_workspace_field("license", None)
    root_purl = _cargo_purl(root_name, root_version)

    packages = lock.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock [[package]] must be an array.")

    by_name: dict[str, list[tuple[str, str, str]]] = {}
    name_ver_counts: dict[tuple[str, str], int] = {}
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        pname = str(pkg.get("name", ""))
        pver = str(pkg.get("version", ""))
        if pname and pver:
            name_ver_counts[(pname, pver)] = name_ver_counts.get((pname, pver), 0) + 1

    def _pkg_bom_ref(pkg: dict[str, Any], pname: str, pver: str) -> str:
        src_val = pkg.get("source")
        src_str = str(src_val) if isinstance(src_val, str) else ""
        base = _cargo_purl(pname, pver)
        if name_ver_counts.get((pname, pver), 0) <= 1:
            return base
        suffix = hashlib.sha256(src_str.encode("utf-8")).hexdigest()[:8]
        return f"{base}#src-{suffix}"

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        pname = str(pkg.get("name", ""))
        pver = str(pkg.get("version", ""))
        src_val = pkg.get("source")
        src_str = str(src_val) if isinstance(src_val, str) else ""
        if pname and pver:
            by_name.setdefault(pname, []).append((pver, src_str, _pkg_bom_ref(pkg, pname, pver)))

    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    root_seen = False

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        pname = str(pkg.get("name", ""))
        pver = str(pkg.get("version", ""))
        if not pname or not pver:
            continue
        src_val = pkg.get("source")
        src_opt: str | None = str(src_val) if isinstance(src_val, str) else None
        is_local_path = src_opt is None
        bom_ref = _pkg_bom_ref(pkg, pname, pver)
        dep_refs: list[str] = []
        raw_deps = pkg.get("dependencies", [])
        if isinstance(raw_deps, list):
            for raw_dep in raw_deps:
                if not isinstance(raw_dep, str):
                    continue
                dname, dver, dsrc = _parse_cargo_dep_ref(raw_dep)
                if not dname:
                    continue
                candidates = by_name.get(dname, [])
                if dver is not None and dsrc is not None:
                    matched = [
                        ref
                        for ver, src, ref in candidates
                        if ver == dver and _cargo_dep_source_matches(src, dsrc)
                    ]
                    if matched:
                        dep_refs.append(matched[0])
                elif dver is not None:
                    matched = [ref for ver, _src, ref in candidates if ver == dver]
                    if len(matched) == 1:
                        dep_refs.append(matched[0])
                    elif len(matched) > 1:
                        # Cargo omits "(source)" on a dependency ref when targeting a local package.
                        local_matched = [
                            ref for ver, src, ref in candidates if ver == dver and src == ""
                        ]
                        if len(local_matched) == 1:
                            dep_refs.append(local_matched[0])
                elif len(candidates) == 1:
                    dep_refs.append(candidates[0][2])

        dependencies.append({"ref": bom_ref, "dependsOn": sorted(set(dep_refs))})

        if is_local_path and pname == root_name and pver == root_version and not root_seen:
            root_seen = True
            continue

        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": pname,
            "version": pver,
        }
        if not is_local_path:
            comp["purl"] = _cargo_purl(pname, pver, src_opt)
        else:
            comp["purl"] = _cargo_local_purl(pname, pver)
            comp["properties"] = [{"name": "cra:cargo:source-kind", "value": "local-path"}]
        checksum = pkg.get("checksum")
        if isinstance(checksum, str) and re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum.lower()}]
        components.append(comp)

    if not root_seen:
        dependencies.insert(0, {"ref": root_purl, "dependsOn": []})

    rust_audit = audit_rust_unsafe_and_ffi(source_dir)
    root_comp: dict[str, Any] = {
        "type": "library" if (source_dir / "src" / "lib.rs").is_file() else "application",
        "bom-ref": root_purl,
        "name": root_name,
        "version": root_version,
        "purl": root_purl,
        "properties": [
            {"name": "cra:ecosystem", "value": "rust"},
            {"name": "cra:rust:rs-files-scanned", "value": str(rust_audit.rs_files_scanned)},
            {"name": "cra:rust:unsafe-occurrences", "value": str(rust_audit.unsafe_occurrences)},
            {
                "name": "cra:rust:extern-ffi-occurrences",
                "value": str(rust_audit.extern_ffi_occurrences),
            },
            {
                "name": "cra:rust:has-build-rs",
                "value": str(bool(rust_audit.build_rs_files)).lower(),
            },
        ],
    }
    if isinstance(root_license, str) and root_license.strip():
        root_comp["licenses"] = [{"expression": root_license.strip()}]

    ts = timestamp or datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": _deterministic_serial_uuid(f"rust:{root_purl}:{len(components)}"),
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": root_comp,
        },
        "components": sorted(components, key=lambda c: str(c["bom-ref"])),
        "dependencies": sorted(dependencies, key=lambda d: str(d["ref"])),
    }


def generate_go_cyclonedx(
    source_dir: Path,
    *,
    root_version: str = "0.1.0",
    root_license: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 SBOM from go.mod (+ optional go.sum)."""
    go_mod_path = source_dir / "go.mod"
    if not go_mod_path.is_file() or go_mod_path.is_symlink():
        raise FileNotFoundError(f"Missing regular go.mod under {source_dir}")

    module_path: str | None = None
    requires: list[tuple[str, str, bool]] = []
    replacements: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    block_mode: str | None = None  # "require" | "replace" | None

    def _split_go_comment(line: str) -> tuple[str, str]:
        in_quote = False
        escaped = False
        for idx in range(len(line)):
            ch = line[idx]
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quote:
                escaped = True
                continue
            if ch == '"':
                in_quote = not in_quote
                continue
            if not in_quote and ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                return line[:idx].strip(), line[idx + 2 :].strip()
        return line.strip(), ""

    def _split_go_tokens(text: str) -> list[str]:
        try:
            return shlex.split(text)
        except ValueError:
            return text.split()

    def _unquote_go_token(tok: str) -> str:
        if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
            return tok[1:-1]
        return tok

    def _parse_replace_spec(spec: str) -> None:
        if "=>" not in spec:
            return
        lhs, rhs = (part.strip() for part in spec.split("=>", 1))
        l_parts = _split_go_tokens(lhs)
        r_parts = _split_go_tokens(rhs)
        if not l_parts or not r_parts:
            return
        old_mod = l_parts[0]
        old_ver = l_parts[1] if len(l_parts) >= 2 else None
        if len(r_parts) == 1:
            # Local filesystem replace directive (e.g. `replace example.org/dep => ./forks/dep`)
            replacements[(old_mod, old_ver)] = (r_parts[0], None)
        else:
            replacements[(old_mod, old_ver)] = (r_parts[0], r_parts[1])

    for raw_line in go_mod_path.read_text(encoding="utf-8").splitlines():
        code, comment = _split_go_comment(raw_line)
        has_indirect = comment == "indirect" or comment.startswith("indirect ")
        if not code:
            continue
        if block_mode is not None:
            if code == ")":
                block_mode = None
                continue
            if block_mode == "require":
                m = _GO_REQUIRE_ENTRY_RE.match(code)
                if m:
                    requires.append(
                        (_unquote_go_token(m.group(1)), _unquote_go_token(m.group(2)), has_indirect)
                    )
            elif block_mode == "replace":
                _parse_replace_spec(code)
            continue
        if re.match(r"^require\s*\($", code):
            block_mode = "require"
            continue
        if re.match(r"^replace\s*\($", code):
            block_mode = "replace"
            continue
        m_mod = _GO_MODULE_RE.match(code)
        if m_mod:
            module_path = _unquote_go_token(m_mod.group(1))
            continue
        m_req = _GO_REQUIRE_SINGLE_RE.match(code)
        if m_req:
            requires.append(
                (_unquote_go_token(m_req.group(1)), _unquote_go_token(m_req.group(2)), has_indirect)
            )
            continue
        m_rep = re.match(r"^replace\s+(.+)$", code)
        if m_rep:
            _parse_replace_spec(m_rep.group(1).strip())

    if not module_path:
        raise ValueError("go.mod missing required 'module <path>' directive.")

    # Refuse symlinked go.sum rather than silently ignoring it
    gosum_hashes: dict[tuple[str, str], str] = {}
    go_sum_path = source_dir / "go.sum"
    if go_sum_path.is_symlink():
        raise FileNotFoundError(f"Refused symlinked go.sum under {source_dir}")
    if go_sum_path.is_file():
        for line in go_sum_path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 3 and not parts[1].endswith("/go.mod"):
                gosum_hashes[(parts[0], parts[1])] = parts[2]

    root_purl = _golang_purl(module_path, root_version)
    components: list[dict[str, Any]] = []
    root_dep_refs: list[str] = []
    dependencies: list[dict[str, Any]] = []
    seen_purls: set[str] = set()

    for orig_mod, orig_ver, indirect in requires:
        mod, ver = replacements.get(
            (orig_mod, orig_ver), replacements.get((orig_mod, None), (orig_mod, orig_ver))
        )
        is_local_replace = ver is None
        if is_local_replace:
            # Local replace target: emit pkg:generic/local-go-replace (never upstream pkg:golang/).
            local_purl = _golang_local_replace_purl(orig_mod, orig_ver, mod)
            if local_purl in seen_purls:
                continue
            seen_purls.add(local_purl)
            root_dep_refs.append(local_purl)
            components.append(
                {
                    "type": "library",
                    "bom-ref": local_purl,
                    "name": orig_mod,
                    "version": orig_ver,
                    "purl": local_purl,
                    "properties": [
                        {"name": "cra:golang:indirect", "value": str(indirect).lower()},
                        {"name": "cra:golang:replace-local", "value": mod},
                    ],
                }
            )
            continue

        assert ver is not None
        purl = _golang_purl(mod, ver)
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        root_dep_refs.append(purl)
        props = [{"name": "cra:golang:indirect", "value": str(indirect).lower()}]
        if (mod, ver) in gosum_hashes:
            props.append({"name": "cra:golang:gosum", "value": gosum_hashes[(mod, ver)]})
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": mod,
                "version": ver,
                "purl": purl,
                "properties": props,
            }
        )

    dependencies.append({"ref": root_purl, "dependsOn": sorted(set(root_dep_refs))})

    root_comp: dict[str, Any] = {
        "type": "application",
        "bom-ref": root_purl,
        "name": module_path,
        "version": root_version,
        "purl": root_purl,
        "properties": [{"name": "cra:ecosystem", "value": "golang"}],
    }
    if root_license:
        root_comp["licenses"] = [{"expression": root_license}]

    ts = timestamp or datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": _deterministic_serial_uuid(f"golang:{root_purl}:{len(components)}"),
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": root_comp,
        },
        "components": sorted(components, key=lambda c: str(c["bom-ref"])),
        "dependencies": sorted(dependencies, key=lambda d: str(d["ref"])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX 1.6 SBOMs from Rust Cargo.lock or Go go.mod."
    )
    parser.add_argument("--ecosystem", required=True, choices=["rust", "go"])
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--root-version", default="0.1.0")
    parser.add_argument("--root-license", default=None)
    parser.add_argument("--timestamp", default=None)
    args = parser.parse_args(argv)

    if args.ecosystem == "rust":
        sbom = generate_cargo_cyclonedx(args.source, timestamp=args.timestamp)
    else:
        sbom = generate_go_cyclonedx(
            args.source,
            root_version=args.root_version,
            root_license=args.root_license,
            timestamp=args.timestamp,
        )

    if args.out.is_symlink():
        raise ValueError(f"Refused writing SBOM through symlink: {args.out}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
