"""Zero-dependency CRA / CycloneDX / SPDX / OpenVEX / RFC 9116 validation engine (MIT)."""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlparse

# Ensure bundled sibling module import works even under `python3 -I` isolated mode
# without ever putting the caller's working directory on sys.path.
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from spdx_parser import (  # noqa: E402
    SpdxCatalog,
    SpdxParseError,
    evaluate_spdx_policy,
    parse_atomic_spdx_unit,
    parse_spdx_expression,
)

UTC = timezone.utc  # noqa: UP017 (Python 3.10+ runner compatibility)

SUPPORTED_CDX_VERSIONS = {"1.5", "1.6"}
VALID_CDX_15_COMPONENT_TYPES = {
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
}
VALID_CDX_COMPONENT_TYPES = VALID_CDX_15_COMPONENT_TYPES | {"cryptographic-asset"}
_LOAD_ERROR = object()
VALID_OPENVEX_CONTEXTS = {"https://openvex.dev/ns/v0.2.0"}
VALID_OPENVEX_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
VALID_OPENVEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}

_UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PURL_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9.+-]*$")
_PURL_QUAL_KEY_RE = re.compile(r"^[a-zA-Z._-][a-zA-Z0-9._-]*$")
_CASE_INSENSITIVE_PURL_TYPES = {
    "bitbucket",
    "cargo",
    "composer",
    "deb",
    "docker",
    "gem",
    "github",
    "golang",
    "hex",
    "npm",
    "nuget",
    "oci",
    "pub",
    "pypi",
    "rpm",
}
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_MD_ESCAPE_RE = re.compile(r"([\\`*_\[\]()!<>|#~])")
_FORBIDDEN_LINE_SEPS = ("\u0085", "\u2028", "\u2029", "\x0b", "\x0c")

_LICENSE_NAME_ALIASES: dict[str, str] = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "isc license": "ISC",
    "mozilla public license 2.0": "MPL-2.0",
}


@dataclass(frozen=True)
class Finding:
    """Structured validation finding with deterministic error code and exit mapping."""

    code: str
    severity: str  # error | warning
    category: str  # sbom_schema | sbom_policy | license_hygiene | openvex | security_txt
    message: str
    exit_code: int

    def __post_init__(self) -> None:
        if self.severity not in {"error", "warning"}:
            raise ValueError(f"Unsupported Finding severity: {self.severity!r}")
        if self.severity == "error" and self.exit_code <= 0:
            raise ValueError(f"Error finding {self.code!r} must have exit_code > 0.")
        if self.severity == "warning" and self.exit_code != 0:
            raise ValueError(f"Warning finding {self.code!r} must have exit_code == 0.")


@dataclass
class ValidationReport:
    """Aggregate report separating CRA statutory mapping, kit hygiene, and out-of-CI duties."""

    sbom_schema_valid: bool = True
    policy_checks_passed: bool = True
    component_count: int = 0
    license_violations: int = 0
    vex_statements: int = 0
    findings: list[Finding] = field(default_factory=list)
    scope_classification: dict[str, list[str]] = field(
        default_factory=lambda: {
            "cra_statutory_aligned_inputs": [
                "CycloneDX 1.5/1.6 SBOM structure and dependency inventory "
                "(CRA Annex I Part II(1)).",
            ],
            "kit_policy_and_hygiene_checks": [
                "SPDX 2.2/3.0 license policy hygiene (kit policy, outside CRA statutory scope).",
                "OpenVEX v0.2.0 exploitability cross-checks (supply-chain best practice).",
                "RFC 9116 security.txt syntax and expiration hygiene (CVD operational hygiene).",
            ],
            "out_of_ci_organizational_obligations": [
                "Legal role classification (non-commercial OSS vs Steward Art. 24 "
                "vs Manufacturer Art. 13/14).",
                "ENISA Single Reporting Platform 24h/72h/14d notifications (Art. 14 / Art. 24(3)).",
                "10-year technical documentation release archival "
                "(ephemeral CI artifacts are NOT archival).",
            ],
        }
    )
    scope_disclaimer: str = (
        "Automated CI checks verify CycloneDX structure, SPDX license hygiene (kit policy, "
        "outside CRA statutory scope), OpenVEX format, and RFC 9116 metadata. They do not "
        "constitute legal conformity assessment or 10-year CRA Art. 13 release archival."
    )

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)
        if finding.severity == "error":
            if finding.category == "sbom_schema":
                self.sbom_schema_valid = False
            else:
                self.policy_checks_passed = False
            if finding.category == "license_hygiene":
                self.license_violations += 1

    def exit_code(self) -> int:
        errors = [f.exit_code for f in self.findings if f.severity == "error"]
        return min(errors) if errors else 0


@dataclass(frozen=True)
class ParsedPurl:
    """Canonicalized Package URL preserving subpath identity."""

    canonical: str
    unversioned: str
    has_version: bool
    has_qualifiers: bool


def _parse_rfc3339(ts: str) -> datetime | None:
    if not _RFC3339_RE.match(ts):
        return None
    normalized = ts.upper().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo is not None else None


def _strict_unquote(text: str) -> str | None:
    try:
        return unquote(text, errors="strict")
    except UnicodeDecodeError:
        return None


def parse_purl(raw_purl: str) -> ParsedPurl | None:
    """Parse and canonicalize a Package URL (PURL) per purl-spec, preserving subpath."""
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw_purl):
        return None
    text = raw_purl.strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    if text[:4].lower() != "pkg:":
        return None
    rest = text[4:]
    # Strip optional leading slashes after pkg: (spec permits pkg://type/...)
    rest = rest.lstrip("/")

    # Split subpath (#) from right-most/first #
    subpath_segments: list[str] = []
    if "#" in rest:
        rest, raw_subpath = rest.split("#", 1)
        for seg in raw_subpath.split("/"):
            decoded = _strict_unquote(seg)
            if decoded is None:
                return None
            if not decoded or decoded == ".":
                continue
            if decoded == ".." or "/" in decoded or "\\" in decoded:
                return None
            subpath_segments.append(decoded)

    # Split qualifiers (?)
    qualifiers: list[tuple[str, str]] = []
    if "?" in rest:
        rest, raw_quals = rest.split("?", 1)
        if raw_quals:
            for pair in raw_quals.split("&"):
                if not pair:
                    continue
                if "=" not in pair:
                    return None
                k, v = pair.split("=", 1)
                k_low = k.lower()
                if not _PURL_QUAL_KEY_RE.match(k_low):
                    return None
                v_dec = _strict_unquote(v)
                if v_dec is None:
                    return None
                if v_dec:
                    qualifiers.append((k_low, v_dec))
        qualifiers.sort(key=lambda item: item[0])

    # Split type/path
    if "/" not in rest:
        return None
    raw_type, path_part = rest.split("/", 1)
    if not _PURL_TYPE_RE.match(raw_type):
        return None
    ptype = raw_type.lower()

    # Split version (@) on the last segment
    version = ""
    has_version = False
    if "@" in path_part:
        before_ver, raw_ver = path_part.rsplit("@", 1)
        if "/" not in raw_ver:
            if not raw_ver:
                return None
            ver_dec = _strict_unquote(raw_ver)
            if ver_dec is None:
                return None
            version = ver_dec
            has_version = True
            path_part = before_ver

    path_segments: list[str] = []
    for seg in path_part.split("/"):
        if seg == "":
            continue
        dec_seg = _strict_unquote(seg)
        if dec_seg is None:
            return None
        path_segments.append(dec_seg)
    if not path_segments:
        return None
    name = path_segments[-1]
    namespace_segs = path_segments[:-1]

    if ptype in _CASE_INSENSITIVE_PURL_TYPES:
        name = name.lower()
        namespace_segs = [seg.lower() for seg in namespace_segs]
    if ptype == "pypi":
        name = re.sub(r"[-_.]+", "-", name)

    encoded_segs = [quote(seg, safe="-_.") for seg in [*namespace_segs, name]]
    base_path = "/".join(encoded_segs)
    encoded_subpath = "/".join(quote(seg, safe="-_.") for seg in subpath_segments)
    unversioned = f"pkg:{ptype}/{base_path}"
    if encoded_subpath:
        unversioned = f"{unversioned}#{encoded_subpath}"

    canonical = f"pkg:{ptype}/{base_path}"
    if has_version:
        canonical = f"{canonical}@{quote(version, safe='+-_.')}"
    if qualifiers:
        q_str = "&".join(f"{k}={quote(v, safe='')}" for k, v in qualifiers)
        canonical = f"{canonical}?{q_str}"
    if encoded_subpath:
        canonical = f"{canonical}#{encoded_subpath}"

    return ParsedPurl(
        canonical=canonical,
        unversioned=unversioned,
        has_version=has_version,
        has_qualifiers=bool(qualifiers),
    )


def normalize_purl(raw_purl: str) -> str:
    """Return canonical PURL string if valid, otherwise stripped input."""
    parsed = parse_purl(raw_purl)
    return parsed.canonical if parsed is not None else raw_purl.strip()


def _walk_components_recursive(
    nodes: Any,
    *,
    report: ValidationReport,
    path_label: str,
) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if nodes is None:
        return collected
    if not isinstance(nodes, list):
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                f"{path_label} must be an array.",
                2,
            )
        )
        return collected

    stack: list[tuple[Any, str]] = [
        (item, f"{path_label}[{idx}]") for idx, item in reversed(list(enumerate(nodes)))
    ]
    while stack:
        item, label = stack.pop()
        if not isinstance(item, dict):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"{label} must be a JSON object.",
                    2,
                )
            )
            continue
        collected.append(item)
        children = item.get("components")
        if children is not None:
            if not isinstance(children, list):
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        f"{label}.components must be an array.",
                        2,
                    )
                )
            else:
                for c_idx, child in reversed(list(enumerate(children))):
                    stack.append((child, f"{label}.components[{c_idx}]"))
    return collected


def _walk_services_recursive(
    nodes: Any,
    *,
    report: ValidationReport,
    path_label: str,
) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if nodes is None:
        return collected
    if not isinstance(nodes, list):
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                f"{path_label} must be an array.",
                2,
            )
        )
        return collected

    stack: list[tuple[Any, str]] = [
        (item, f"{path_label}[{idx}]") for idx, item in reversed(list(enumerate(nodes)))
    ]
    while stack:
        item, label = stack.pop()
        if not isinstance(item, dict):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"{label} must be a JSON object.",
                    2,
                )
            )
            continue
        if not isinstance(item.get("name"), str) or not item["name"].strip():
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"{label} missing required string 'name'.",
                    2,
                )
            )
        collected.append(item)
        nested = item.get("services")
        if nested is not None:
            if not isinstance(nested, list):
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        f"{label}.services must be an array.",
                        2,
                    )
                )
            else:
                for s_idx, child in reversed(list(enumerate(nested))):
                    stack.append((child, f"{label}.services[{s_idx}]"))
    return collected


def _collect_all_bom_refs(
    root_comp: dict[str, Any] | None,
    all_components: list[dict[str, Any]],
    all_services: list[dict[str, Any]],
) -> list[str]:
    refs: list[str] = []
    seen_ids: set[int] = set()
    if root_comp is not None:
        seen_ids.add(id(root_comp))
        if isinstance(root_comp.get("bom-ref"), str):
            refs.append(root_comp["bom-ref"])
    for comp in all_components:
        if id(comp) in seen_ids:
            continue
        seen_ids.add(id(comp))
        if isinstance(comp.get("bom-ref"), str):
            refs.append(comp["bom-ref"])
    for svc in all_services:
        if isinstance(svc.get("bom-ref"), str):
            refs.append(svc["bom-ref"])
    return refs


@dataclass(frozen=True)
class SbomIdentityIndex:
    """Canonical and unversioned PURL indices extracted from the SBOM."""

    product_exact: set[str]
    product_unversioned: set[str]
    component_exact: set[str]
    component_unversioned: set[str]


def _validate_policy_exceptions(
    policy: dict[str, Any],
    *,
    catalog: SpdxCatalog,
    now: datetime,
    report: ValidationReport,
) -> list[tuple[str, str]]:
    """Validate and return active (purl_pattern, canonical_spdx_unit) exceptions."""
    active_exceptions: list[tuple[str, str]] = []
    raw_excs = policy.get("exceptions", [])
    if not isinstance(raw_excs, list):
        report.add(
            Finding(
                "POLICY_EXCEPTION_INVALID",
                "error",
                "license_hygiene",
                "Policy 'exceptions' field must be an array.",
                4,
            )
        )
        return active_exceptions

    required_fields = ("component_purl_pattern", "spdx_unit", "reason", "reviewer", "expires_at")
    for idx, exc in enumerate(raw_excs):
        if not isinstance(exc, dict):
            report.add(
                Finding(
                    "POLICY_EXCEPTION_INVALID",
                    "error",
                    "license_hygiene",
                    f"Exception[{idx}] must be a JSON object.",
                    4,
                )
            )
            continue
        missing = [
            key
            for key in required_fields
            if not isinstance(exc.get(key), str) or not exc[key].strip()
        ]
        if missing:
            report.add(
                Finding(
                    "POLICY_EXCEPTION_INVALID",
                    "error",
                    "license_hygiene",
                    f"Exception[{idx}] missing required string fields: {', '.join(missing)}.",
                    4,
                )
            )
            continue

        purl_pat = exc["component_purl_pattern"].strip()
        raw_unit = exc["spdx_unit"].strip()
        exp_str = exc["expires_at"].strip()

        exp_dt = _parse_rfc3339(exp_str)
        if exp_dt is None:
            report.add(
                Finding(
                    "POLICY_EXCEPTION_INVALID",
                    "error",
                    "license_hygiene",
                    f"Exception[{idx}] for {purl_pat} has invalid RFC 3339 expires_at {exp_str!r}.",
                    4,
                )
            )
            continue

        try:
            atom = parse_atomic_spdx_unit(raw_unit, catalog)
        except SpdxParseError as err:
            report.add(
                Finding(
                    "POLICY_EXCEPTION_INVALID",
                    "error",
                    "license_hygiene",
                    f"Exception[{idx}] for {purl_pat} has invalid spdx_unit {raw_unit!r}: {err}",
                    4,
                )
            )
            continue

        if exp_dt <= now:
            report.add(
                Finding(
                    "EXCEPTION_EXPIRED",
                    "error",
                    "license_hygiene",
                    f"Policy exception for {purl_pat} ({atom.canonical()}) expired at {exp_str}.",
                    4,
                )
            )
            continue

        # Normalize pattern prefix if it starts with pkg:<TYPE>/
        norm_pat = purl_pat
        if norm_pat[:4].lower() == "pkg:" and "/" in norm_pat[4:]:
            ptype, tail = norm_pat[4:].split("/", 1)
            norm_pat = f"pkg:{ptype.lower()}/{tail}"
        active_exceptions.append((norm_pat, atom.canonical()))

    return active_exceptions


def validate_sbom_and_licenses(
    sbom: Any,
    *,
    policy: dict[str, Any],
    catalog: SpdxCatalog,
    fail_on_unlicensed: bool,
    now: datetime,
    report: ValidationReport,
) -> SbomIdentityIndex:
    """Validate CycloneDX 1.5/1.6 schema, kit policy checks, and SPDX license policy."""
    empty_index = SbomIdentityIndex(set(), set(), set(), set())
    if not isinstance(sbom, dict):
        report.add(
            Finding("SBOM_SCHEMA_INVALID", "error", "sbom_schema", "SBOM must be a JSON object.", 2)
        )
        return empty_index

    if sbom.get("bomFormat") != "CycloneDX":
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                f"Expected bomFormat 'CycloneDX', got {sbom.get('bomFormat')!r}.",
                2,
            )
        )

    spec_ver = sbom.get("specVersion")
    if not isinstance(spec_ver, str) or spec_ver not in SUPPORTED_CDX_VERSIONS:
        report.add(
            Finding(
                "SBOM_UNSUPPORTED_VERSION",
                "error",
                "sbom_schema",
                f"Unsupported CycloneDX specVersion {spec_ver!r}; expected 1.5 or 1.6.",
                2,
            )
        )

    bom_ver = sbom.get("version")
    if bom_ver is not None and (
        not isinstance(bom_ver, int) or isinstance(bom_ver, bool) or bom_ver < 1
    ):
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                f"CycloneDX version must be an integer >= 1, got {bom_ver!r}.",
                2,
            )
        )

    serial = sbom.get("serialNumber")
    if serial is not None and (not isinstance(serial, str) or not _UUID_URN_RE.match(serial)):
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                f"Invalid CycloneDX serialNumber URN UUID: {serial!r}.",
                2,
            )
        )

    deps = sbom.get("dependencies")
    if deps is not None:
        if not isinstance(deps, list):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    "CycloneDX 'dependencies' must be an array.",
                    2,
                )
            )
        else:
            for idx, dep in enumerate(deps):
                if (
                    not isinstance(dep, dict)
                    or not isinstance(dep.get("ref"), str)
                    or not dep["ref"]
                ):
                    report.add(
                        Finding(
                            "SBOM_SCHEMA_INVALID",
                            "error",
                            "sbom_schema",
                            f"CycloneDX dependencies[{idx}] requires non-empty string 'ref'.",
                            2,
                        )
                    )
                elif dep.get("dependsOn") is not None and (
                    not isinstance(dep["dependsOn"], list)
                    or not all(isinstance(d, str) and d for d in dep["dependsOn"])
                ):
                    report.add(
                        Finding(
                            "SBOM_SCHEMA_INVALID",
                            "error",
                            "sbom_schema",
                            f"CycloneDX dependencies[{idx}].dependsOn must contain strings.",
                            2,
                        )
                    )

    product_exact: set[str] = set()
    product_unversioned: set[str] = set()
    component_exact: set[str] = set()
    component_unversioned: set[str] = set()

    meta = sbom.get("metadata")
    if meta is not None and not isinstance(meta, dict):
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                "CycloneDX 'metadata' must be a JSON object.",
                2,
            )
        )
        meta = None

    root_comp_raw = meta.get("component") if isinstance(meta, dict) else None
    root_comp: dict[str, Any] | None = None
    if root_comp_raw is not None:
        if not isinstance(root_comp_raw, dict):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    "metadata.component must be a JSON object.",
                    2,
                )
            )
        else:
            root_comp = root_comp_raw
            r_type = root_comp.get("type")
            if not isinstance(r_type, str) or r_type not in VALID_CDX_COMPONENT_TYPES:
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        f"metadata.component has invalid CycloneDX type {r_type!r}.",
                        2,
                    )
                )
            if not isinstance(root_comp.get("name"), str) or not root_comp["name"].strip():
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        "metadata.component missing required string 'name'.",
                        2,
                    )
                )

    # Kit policy check: product identification (distinct from CycloneDX schema validity)
    if root_comp is None:
        report.add(
            Finding(
                "SBOM_PRODUCT_UNIDENTIFIED",
                "error",
                "sbom_policy",
                "Kit policy requires metadata.component to identify the shipped product.",
                3,
            )
        )
    else:
        if not isinstance(root_comp.get("name"), str) or not root_comp["name"].strip():
            report.add(
                Finding(
                    "SBOM_PRODUCT_UNIDENTIFIED",
                    "error",
                    "sbom_policy",
                    "metadata.component.name is required to identify the product.",
                    3,
                )
            )
        if not isinstance(root_comp.get("version"), str) or not root_comp["version"].strip():
            report.add(
                Finding(
                    "SBOM_PRODUCT_UNIDENTIFIED",
                    "error",
                    "sbom_policy",
                    "metadata.component.version is required to identify the product release.",
                    3,
                )
            )
        raw_root_purl = root_comp.get("purl")
        if isinstance(raw_root_purl, str) and raw_root_purl.strip():
            parsed_root = parse_purl(raw_root_purl)
            if parsed_root is None:
                report.add(
                    Finding(
                        "SBOM_INVALID_PURL",
                        "error",
                        "sbom_policy",
                        f"metadata.component has invalid PURL: {raw_root_purl!r}.",
                        3,
                    )
                )
            else:
                product_exact.add(parsed_root.canonical)
                product_unversioned.add(parsed_root.unversioned)
        elif isinstance(root_comp.get("bom-ref"), str) and root_comp["bom-ref"].strip():
            ref_val = root_comp["bom-ref"].strip()
            parsed_ref = parse_purl(ref_val)
            if parsed_ref is not None:
                product_exact.add(parsed_ref.canonical)
                product_unversioned.add(parsed_ref.unversioned)
            else:
                product_exact.add(ref_val)

    # Recursively walk components under metadata.component AND top-level components
    meta_nested_components = (
        _walk_components_recursive(
            root_comp.get("components"),
            report=report,
            path_label="metadata.component.components",
        )
        if root_comp is not None
        else []
    )
    top_components = _walk_components_recursive(
        sbom.get("components"),
        report=report,
        path_label="components",
    )
    all_components = [*meta_nested_components, *top_components]
    all_services = _walk_services_recursive(
        sbom.get("services"),
        report=report,
        path_label="services",
    )

    report.component_count = len(all_components)

    # Recursive bom-ref uniqueness across root, nested components, and nested services
    seen_refs: set[str] = set()
    for ref in _collect_all_bom_refs(root_comp, all_components, all_services):
        if ref in seen_refs:
            report.add(
                Finding(
                    "SBOM_DUPLICATE_BOM_REF",
                    "error",
                    "sbom_policy",
                    f"Duplicate CycloneDX bom-ref detected: {ref!r}.",
                    3,
                )
            )
        seen_refs.add(ref)

    # Validate SPDX policy structure & exceptions
    allowed_spdx = set(policy.get("allowed_spdx", []))
    denied_spdx = set(policy.get("denied_spdx", []))
    active_exceptions = _validate_policy_exceptions(policy, catalog=catalog, now=now, report=report)

    valid_component_types = (
        VALID_CDX_COMPONENT_TYPES if spec_ver == "1.6" else VALID_CDX_15_COMPONENT_TYPES
    )
    if root_comp is not None:
        r_type_check = root_comp.get("type")
        if r_type_check == "cryptographic-asset" and spec_ver != "1.6":
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    "metadata.component type 'cryptographic-asset' requires CycloneDX 1.6.",
                    2,
                )
            )
    evaluated_components: list[tuple[dict[str, Any], bool]] = (
        [(root_comp, True)] if root_comp is not None else []
    ) + [(c, False) for c in all_components]
    for comp, is_root in evaluated_components:
        cname = comp.get("name")
        ctype = comp.get("type")
        if not isinstance(cname, str) or not cname.strip():
            if not is_root:
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        "Component missing required non-empty 'name'.",
                        2,
                    )
                )
            cname = "<unnamed>"
        if not is_root and (not isinstance(ctype, str) or ctype not in valid_component_types):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"Component {cname!r} has invalid CycloneDX type {ctype!r}.",
                    2,
                )
            )
        comp_hashes = comp.get("hashes")
        if comp_hashes is not None and (
            not isinstance(comp_hashes, list)
            or not all(
                isinstance(h, dict)
                and isinstance(h.get("alg"), str)
                and h["alg"].strip()
                and isinstance(h.get("content"), str)
                and h["content"].strip()
                for h in comp_hashes
            )
        ):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"Component {cname!r} has malformed 'hashes' entries.",
                    2,
                )
            )

        raw_purl = comp.get("purl")
        parsed_purl: ParsedPurl | None = None
        if isinstance(raw_purl, str) and raw_purl.strip():
            parsed_purl = parse_purl(raw_purl)
            if parsed_purl is None:
                if not is_root:
                    report.add(
                        Finding(
                            "SBOM_INVALID_PURL",
                            "error",
                            "sbom_policy",
                            f"Component {cname!r} has invalid PURL: {raw_purl!r}.",
                            3,
                        )
                    )
            elif not is_root:
                component_exact.add(parsed_purl.canonical)
                component_unversioned.add(parsed_purl.unversioned)
        elif raw_purl is not None and not is_root:
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"Component {cname!r} has non-string purl.",
                    2,
                )
            )
        elif ctype == "library" and not is_root:
            report.add(
                Finding(
                    "SBOM_MISSING_LIBRARY_PURL",
                    "error",
                    "sbom_policy",
                    f"Library component {cname!r} is missing a Package URL (purl).",
                    3,
                )
            )

        # Match active policy exceptions against canonical PURL using fnmatchcase
        exempted: set[str] = set()
        if parsed_purl is not None:
            for pat, unit in active_exceptions:
                if fnmatch.fnmatchcase(parsed_purl.canonical, pat):
                    exempted.add(unit)

        licenses_raw = comp.get("licenses")
        if licenses_raw is not None and not isinstance(licenses_raw, list):
            report.add(
                Finding(
                    "SBOM_SCHEMA_INVALID",
                    "error",
                    "sbom_schema",
                    f"Component {cname!r} licenses field must be an array.",
                    2,
                )
            )
            continue

        licenses = licenses_raw if isinstance(licenses_raw, list) else []
        expressions: list[str] = []
        handled_unstructured = False
        had_malformed_entry = False

        for entry in licenses:
            if not isinstance(entry, dict):
                had_malformed_entry = True
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        f"Component {cname!r} has non-object entry in licenses[].",
                        2,
                    )
                )
                continue

            has_expr_key = "expression" in entry
            has_lic_key = "license" in entry
            if has_expr_key and has_lic_key:
                had_malformed_entry = True
                report.add(
                    Finding(
                        "SBOM_SCHEMA_INVALID",
                        "error",
                        "sbom_schema",
                        f"Component {cname!r} license choice cannot set both "
                        "'expression' and 'license'.",
                        2,
                    )
                )
                continue

            if has_expr_key:
                expr_val = entry.get("expression")
                if isinstance(expr_val, str) and expr_val.strip():
                    expressions.append(expr_val.strip())
                else:
                    had_malformed_entry = True
                    report.add(
                        Finding(
                            "LICENSE_DENIED",
                            "error",
                            "license_hygiene",
                            f"Component {cname!r} has empty or non-string license expression.",
                            4,
                        )
                    )
                continue

            if has_lic_key:
                lic_obj = entry.get("license")
                if not isinstance(lic_obj, dict):
                    had_malformed_entry = True
                    report.add(
                        Finding(
                            "SBOM_SCHEMA_INVALID",
                            "error",
                            "sbom_schema",
                            f"Component {cname!r} license entry 'license' must be an object.",
                            2,
                        )
                    )
                    continue
                if "id" in lic_obj and "name" in lic_obj:
                    had_malformed_entry = True
                    report.add(
                        Finding(
                            "SBOM_SCHEMA_INVALID",
                            "error",
                            "sbom_schema",
                            f"Component {cname!r} license object cannot set both "
                            "'id' and 'name'.",
                            2,
                        )
                    )
                    continue
                lic_id = lic_obj.get("id")
                lic_name = lic_obj.get("name")
                if isinstance(lic_id, str) and lic_id.strip():
                    expressions.append(lic_id.strip())
                elif isinstance(lic_name, str) and lic_name.strip():
                    alias_spdx = _LICENSE_NAME_ALIASES.get(lic_name.strip().lower())
                    if alias_spdx is not None:
                        expressions.append(alias_spdx)
                    else:
                        handled_unstructured = True
                        report.add(
                            Finding(
                                "LICENSE_UNSTRUCTURED",
                                "error",
                                "license_hygiene",
                                f"Component {cname!r} uses unstructured license.name "
                                f"{lic_name!r} without SPDX ID.",
                                4,
                            )
                        )
                else:
                    had_malformed_entry = True
                    report.add(
                        Finding(
                            "LICENSE_DENIED",
                            "error",
                            "license_hygiene",
                            f"Component {cname!r} license object lacks valid 'id' or 'name'.",
                            4,
                        )
                    )
                continue

            # Neither 'expression' nor 'license' key present (e.g. {})
            had_malformed_entry = True
            report.add(
                Finding(
                    "LICENSE_DENIED",
                    "error",
                    "license_hygiene",
                    f"Component {cname!r} contains empty or unrecognized license entry.",
                    4,
                )
            )

        if not expressions and not handled_unstructured:
            if fail_on_unlicensed:
                report.add(
                    Finding(
                        "LICENSE_UNDECLARED",
                        "error",
                        "license_hygiene",
                        f"Component {cname!r} has no valid declared license "
                        "(--fail-on-unlicensed).",
                        4,
                    )
                )
            elif not had_malformed_entry:
                report.add(
                    Finding(
                        "LICENSE_UNDECLARED",
                        "warning",
                        "license_hygiene",
                        f"Component {cname!r} has no declared license.",
                        0,
                    )
                )
            continue

        for expr in expressions:
            try:
                ast = parse_spdx_expression(expr, catalog)
            except SpdxParseError as err:
                report.add(
                    Finding(
                        "LICENSE_DENIED",
                        "error",
                        "license_hygiene",
                        f"Component {cname!r} has malformed SPDX expression {expr!r}: {err}",
                        4,
                    )
                )
                continue

            result = evaluate_spdx_policy(
                ast,
                allowed_spdx=allowed_spdx,
                denied_spdx=denied_spdx,
                catalog=catalog,
                exempted_units=exempted,
            )
            for warn in result.warnings:
                report.add(
                    Finding("LICENSE_UNKNOWN", "warning", "license_hygiene", f"{cname}: {warn}", 0)
                )
            if not result.allowed:
                if result.unknown_units and not result.denied_units:
                    report.add(
                        Finding(
                            "LICENSE_UNKNOWN",
                            "error",
                            "license_hygiene",
                            f"Component {cname!r} uses unknown/unasserted SPDX unit(s): "
                            f"{', '.join(result.unknown_units)}.",
                            4,
                        )
                    )
                else:
                    all_bad = list(result.denied_units) + list(result.unknown_units)
                    report.add(
                        Finding(
                            "LICENSE_DENIED",
                            "error",
                            "license_hygiene",
                            f"Component {cname!r} license {expr!r} violates policy "
                            f"({', '.join(all_bad)}).",
                            4,
                        )
                    )

    return SbomIdentityIndex(
        product_exact=product_exact,
        product_unversioned=product_unversioned,
        component_exact=component_exact,
        component_unversioned=component_unversioned,
    )


@dataclass(frozen=True)
class _VexIdentity:
    raw: str
    parsed: ParsedPurl | None


def _extract_vex_identities(obj: dict[str, Any]) -> tuple[list[_VexIdentity], bool]:
    """Extract VEX @id and identifiers.purl; returns (identities, had_malformed_id)."""
    ids: list[_VexIdentity] = []
    malformed = False

    if "@id" in obj:
        raw_id = obj["@id"]
        if isinstance(raw_id, str) and raw_id.strip():
            stripped = raw_id.strip()
            parsed = parse_purl(stripped) if stripped[:4].lower() == "pkg:" else None
            if stripped[:4].lower() == "pkg:" and parsed is None:
                malformed = True
            else:
                ids.append(_VexIdentity(raw=stripped, parsed=parsed))
        else:
            malformed = True

    identifiers = obj.get("identifiers")
    if identifiers is not None:
        if not isinstance(identifiers, dict):
            malformed = True
        elif "purl" in identifiers:
            raw_purl = identifiers["purl"]
            if isinstance(raw_purl, str) and raw_purl.strip():
                parsed = parse_purl(raw_purl.strip())
                if parsed is None:
                    malformed = True
                else:
                    ids.append(_VexIdentity(raw=parsed.canonical, parsed=parsed))
            else:
                malformed = True

    return ids, malformed


def _matches_sbom_index(
    identities: list[_VexIdentity],
    exact_set: set[str],
    unversioned_set: set[str],
) -> bool:
    for ident in identities:
        if ident.parsed is not None:
            if ident.parsed.canonical in exact_set:
                return True
            # Allow unversioned VEX PURL (no @version/qualifiers) to match versioned SBOM
            if (
                not ident.parsed.has_version
                and not ident.parsed.has_qualifiers
                and ident.parsed.unversioned in unversioned_set
            ):
                return True
        elif ident.raw in exact_set:
            return True
    return False


def validate_openvex(
    vex: Any,
    *,
    sbom_index: SbomIdentityIndex,
    orphan_mode: str,
    report: ValidationReport,
) -> None:
    """Validate OpenVEX v0.2.0 envelope, statements, and product/subcomponent cross-checks."""
    if orphan_mode not in {"fail", "warn"}:
        raise ValueError(f"Unsupported orphan_mode {orphan_mode!r}; expected 'fail' or 'warn'.")
    if not isinstance(vex, dict):
        report.add(Finding("VEX_INVALID", "error", "openvex", "OpenVEX must be a JSON object.", 5))
        return

    ctx = vex.get("@context")
    if not isinstance(ctx, str) or ctx not in VALID_OPENVEX_CONTEXTS:
        report.add(
            Finding(
                "VEX_INVALID",
                "error",
                "openvex",
                f"Unsupported OpenVEX @context: {ctx!r}.",
                5,
            )
        )
    if not isinstance(vex.get("@id"), str) or not vex["@id"].strip():
        report.add(Finding("VEX_INVALID", "error", "openvex", "OpenVEX missing @id.", 5))
    if not isinstance(vex.get("author"), str) or not vex["author"].strip():
        report.add(Finding("VEX_INVALID", "error", "openvex", "OpenVEX missing author.", 5))
    ts = vex.get("timestamp")
    if not isinstance(ts, str) or _parse_rfc3339(ts) is None:
        report.add(
            Finding("VEX_INVALID", "error", "openvex", "OpenVEX missing RFC 3339 timestamp.", 5)
        )
    ver = vex.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
        report.add(
            Finding("VEX_INVALID", "error", "openvex", "OpenVEX version must be positive int.", 5)
        )

    doc_products = vex.get("products")
    if doc_products is not None and not isinstance(doc_products, list):
        report.add(
            Finding(
                "VEX_INVALID", "error", "openvex", "OpenVEX document products must be a list.", 5
            )
        )
        doc_products = None

    statements = vex.get("statements")
    if not isinstance(statements, list) or len(statements) == 0:
        report.add(
            Finding(
                "VEX_INVALID",
                "error",
                "openvex",
                "OpenVEX requires a non-empty statements[] array.",
                5,
            )
        )
        return

    report.vex_statements = len(statements)
    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            report.add(Finding("VEX_INVALID", "error", "openvex", f"Statement {idx} not obj.", 5))
            continue
        vuln = stmt.get("vulnerability")
        if not isinstance(vuln, dict) or not isinstance(vuln.get("name"), str) or not vuln["name"]:
            report.add(
                Finding(
                    "VEX_INVALID",
                    "error",
                    "openvex",
                    f"Statement {idx} missing vulnerability.name.",
                    5,
                )
            )
        status = stmt.get("status")
        if not isinstance(status, str) or status not in VALID_OPENVEX_STATUSES:
            report.add(
                Finding(
                    "VEX_INVALID",
                    "error",
                    "openvex",
                    f"Statement {idx} invalid status {status!r}.",
                    5,
                )
            )
            continue

        justification = stmt.get("justification")
        impact = stmt.get("impact_statement")
        action = stmt.get("action_statement")

        # Validate justification whenever present, even if impact_statement is also provided
        if justification is not None and (
            not isinstance(justification, str) or justification not in VALID_OPENVEX_JUSTIFICATIONS
        ):
            report.add(
                Finding(
                    "VEX_INVALID",
                    "error",
                    "openvex",
                    f"Statement {idx} has invalid OpenVEX justification {justification!r}.",
                    5,
                )
            )

        if status == "not_affected":
            has_valid_just = (
                isinstance(justification, str) and justification in VALID_OPENVEX_JUSTIFICATIONS
            )
            has_impact = isinstance(impact, str) and bool(impact.strip())
            if not (has_valid_just or has_impact):
                report.add(
                    Finding(
                        "VEX_INVALID",
                        "error",
                        "openvex",
                        f"Statement {idx} not_affected requires valid justification or "
                        "impact_statement.",
                        5,
                    )
                )
        elif status == "affected" and (not isinstance(action, str) or not action.strip()):
            report.add(
                Finding(
                    "VEX_INVALID",
                    "error",
                    "openvex",
                    f"Statement {idx} affected requires non-empty action_statement.",
                    5,
                )
            )

        products = stmt.get("products") if "products" in stmt else doc_products
        if not isinstance(products, list) or not products:
            report.add(
                Finding(
                    "VEX_INVALID", "error", "openvex", f"Statement {idx} missing products[].", 5
                )
            )
            continue

        for prod in products:
            if not isinstance(prod, dict):
                report.add(
                    Finding("VEX_INVALID", "error", "openvex", f"Statement {idx} bad product.", 5)
                )
                continue
            pids, prod_malformed = _extract_vex_identities(prod)
            if prod_malformed or not pids:
                report.add(
                    Finding(
                        "VEX_INVALID",
                        "error",
                        "openvex",
                        f"Statement {idx} product lacks valid @id or identifiers.purl.",
                        5,
                    )
                )
                continue

            parent_resolved = _matches_sbom_index(
                pids, sbom_index.product_exact, sbom_index.product_unversioned
            )
            if not parent_resolved:
                sev = "error" if orphan_mode == "fail" else "warning"
                raw_ids = [ident.raw for ident in pids]
                report.add(
                    Finding(
                        "VEX_ORPHAN_PRODUCT",
                        sev,
                        "openvex",
                        f"Statement {idx} product {raw_ids} not found in SBOM.",
                        5 if sev == "error" else 0,
                    )
                )

            subs = prod.get("subcomponents")
            if subs is not None and not isinstance(subs, list):
                report.add(
                    Finding(
                        "VEX_INVALID",
                        "error",
                        "openvex",
                        f"Statement {idx} product subcomponents must be an array.",
                        5,
                    )
                )
                continue
            if isinstance(subs, list):
                for s_idx, sub in enumerate(subs):
                    if not isinstance(sub, dict):
                        report.add(
                            Finding(
                                "VEX_INVALID",
                                "error",
                                "openvex",
                                f"Statement {idx} subcomponent[{s_idx}] must be an object.",
                                5,
                            )
                        )
                        continue
                    sids, sub_malformed = _extract_vex_identities(sub)
                    if sub_malformed or not sids:
                        report.add(
                            Finding(
                                "VEX_INVALID",
                                "error",
                                "openvex",
                                f"Statement {idx} subcomponent[{s_idx}] lacks valid @id or purl.",
                                5,
                            )
                        )
                        continue
                    sub_resolved = _matches_sbom_index(
                        sids, sbom_index.component_exact, sbom_index.component_unversioned
                    )
                    # Absent subcomponent allowed for component_not_present only if parent matched
                    allow_absent = (
                        parent_resolved
                        and status == "not_affected"
                        and justification == "component_not_present"
                    )
                    if not sub_resolved and not allow_absent:
                        sev = "error" if orphan_mode == "fail" else "warning"
                        raw_sids = [ident.raw for ident in sids]
                        report.add(
                            Finding(
                                "VEX_ORPHAN_PRODUCT",
                                sev,
                                "openvex",
                                f"Statement {idx} subcomponent {raw_sids} not found in SBOM.",
                                5 if sev == "error" else 0,
                            )
                        )


def _split_rfc9116_lines(text: str) -> list[str] | None:
    """Split strictly on CRLF or LF per RFC 9116; reject exotic Unicode line separators."""
    for sep in _FORBIDDEN_LINE_SEPS:
        if sep in text:
            return None
    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        return None
    return normalized.split("\n")


def _unwrap_pgp_cleartext(lines: list[str]) -> tuple[list[str], bool]:
    """Unwrap RFC 4880 cleartext OpenPGP framing if present; returns (body_lines, framing_ok)."""
    if not lines or lines[0].strip() != "-----BEGIN PGP SIGNED MESSAGE-----":
        return lines, True

    body_lines: list[str] = []
    in_body = False
    found_sig_begin = False
    found_sig_end = False

    for line in lines[1:]:
        stripped = line.strip()
        if not in_body:
            if stripped == "":
                in_body = True
            elif stripped == "-----BEGIN PGP SIGNATURE-----":
                return [], False
            continue
        if not found_sig_begin:
            if stripped == "-----BEGIN PGP SIGNATURE-----":
                found_sig_begin = True
                continue
            body_lines.append(line[2:] if line.startswith("- ") else line)
        elif stripped == "-----END PGP SIGNATURE-----":
            found_sig_end = True
            break

    return body_lines, (in_body and found_sig_begin and found_sig_end)


def _is_valid_https_uri(uri: str) -> bool:
    if not uri or any(ch.isspace() for ch in uri):
        return False
    try:
        parsed = urlparse(uri)
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or not parsed.netloc or not parsed.hostname:
        return False
    host = parsed.hostname
    return ("." in host) or (":" in host)


def _is_valid_contact_uri(uri: str) -> bool:
    if not uri or any(ch.isspace() for ch in uri):
        return False
    try:
        parsed = urlparse(uri)
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return _is_valid_https_uri(uri)
    if scheme == "mailto":
        addr = parsed.path
        if "@" not in addr:
            return False
        local, domain = addr.rsplit("@", 1)
        return bool(local and domain and "." in domain)
    if scheme == "tel":
        # RFC 3966 §5.1: global numbers start with '+', local numbers require ';phone-context='.
        tel_body = f"{parsed.path};{parsed.params}" if parsed.params else parsed.path
        num_part, *params = tel_body.split(";")
        if not any(ch.isdigit() for ch in num_part):
            return False
        if num_part.startswith("+"):
            return bool(re.fullmatch(r"\+[0-9().\-]{3,32}", num_part))
        has_context = any(p.lower().startswith("phone-context=") and len(p) > 14 for p in params)
        return has_context and bool(re.fullmatch(r"[0-9().\-*#]{3,32}", num_part))
    return False


def validate_security_txt(raw_text: str, *, now: datetime, report: ValidationReport) -> None:
    """Validate RFC 9116 security.txt syntax, Contact URIs, and Expires RFC 3339 freshness."""
    raw_lines = _split_rfc9116_lines(raw_text)
    if raw_lines is None:
        report.add(
            Finding(
                "SECURITY_TXT_INVALID",
                "error",
                "security_txt",
                "security.txt contains non-RFC-9116 line separators (use LF or CRLF only).",
                6,
            )
        )
        return

    body_lines, pgp_ok = _unwrap_pgp_cleartext(raw_lines)
    if not pgp_ok:
        report.add(
            Finding(
                "SECURITY_TXT_INVALID",
                "error",
                "security_txt",
                "Truncated or malformed OpenPGP cleartext signature framing in security.txt.",
                6,
            )
        )
        return

    contacts: list[str] = []
    expires_vals: list[str] = []
    preferred_lang_count = 0

    for lineno, raw_line in enumerate(body_lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            report.add(
                Finding(
                    "SECURITY_TXT_INVALID",
                    "error",
                    "security_txt",
                    f"Line {lineno}: missing ':' field separator.",
                    6,
                )
            )
            continue
        key, val = line.split(":", 1)
        field_name = key.strip().lower()
        field_val = val.strip()
        if field_name == "contact":
            if not _is_valid_contact_uri(field_val):
                report.add(
                    Finding(
                        "SECURITY_TXT_INVALID",
                        "error",
                        "security_txt",
                        f"Line {lineno}: Contact URI must be a valid "
                        "https://, mailto:, or tel: destination.",
                        6,
                    )
                )
            else:
                contacts.append(field_val)
        elif field_name == "expires":
            expires_vals.append(field_val)
        elif field_name == "preferred-languages":
            preferred_lang_count += 1
            if preferred_lang_count > 1:
                report.add(
                    Finding(
                        "SECURITY_TXT_INVALID",
                        "error",
                        "security_txt",
                        f"Line {lineno}: RFC 9116 forbids multiple Preferred-Languages fields.",
                        6,
                    )
                )
        elif field_name == "encryption":
            # RFC 9116 Section 2.5.4: web URIs must use https://; dns: and openpgp4fpr: are valid.
            try:
                parsed_enc = urlparse(field_val)
            except ValueError:
                parsed_enc = None
            enc_scheme = parsed_enc.scheme.lower() if parsed_enc else ""
            enc_ok = (
                _is_valid_https_uri(field_val)
                if enc_scheme in {"https", "http"}
                else enc_scheme in {"dns", "openpgp4fpr"} and bool(parsed_enc and parsed_enc.path)
            )
            if not enc_ok:
                report.add(
                    Finding(
                        "SECURITY_TXT_INVALID",
                        "error",
                        "security_txt",
                        f"Line {lineno}: Encryption URI must use https://, dns:, or openpgp4fpr:.",
                        6,
                    )
                )
        elif field_name in (
            "canonical",
            "policy",
            "acknowledgments",
            "hiring",
        ) and not _is_valid_https_uri(field_val):
            report.add(
                Finding(
                    "SECURITY_TXT_INVALID",
                    "error",
                    "security_txt",
                    f"Line {lineno}: {key.strip()} URI must use https:// per RFC 9116.",
                    6,
                )
            )

    if not contacts:
        report.add(
            Finding(
                "SECURITY_TXT_INVALID",
                "error",
                "security_txt",
                "RFC 9116 requires at least one valid Contact field.",
                6,
            )
        )
    if len(expires_vals) != 1:
        report.add(
            Finding(
                "SECURITY_TXT_INVALID",
                "error",
                "security_txt",
                f"RFC 9116 requires exactly one Expires field (found {len(expires_vals)}).",
                6,
            )
        )
        return

    exp_dt = _parse_rfc3339(expires_vals[0])
    if exp_dt is None:
        report.add(
            Finding(
                "SECURITY_TXT_INVALID",
                "error",
                "security_txt",
                f"Expires must be an RFC 3339 date-time with timezone: {expires_vals[0]!r}.",
                6,
            )
        )
        return

    if exp_dt <= now:
        report.add(
            Finding(
                "SECURITY_TXT_EXPIRED",
                "error",
                "security_txt",
                f"security.txt expired at {expires_vals[0]} (now={now.isoformat()}).",
                6,
            )
        )
    elif exp_dt - now < timedelta(days=30):
        report.add(
            Finding(
                "SECURITY_TXT_EXPIRING_SOON",
                "warning",
                "security_txt",
                f"security.txt expires within 30 days ({expires_vals[0]}).",
                0,
            )
        )
    elif exp_dt - now > timedelta(days=366):
        report.add(
            Finding(
                "SECURITY_TXT_HORIZON_ADVISORY",
                "warning",
                "security_txt",
                f"RFC 9116 Section 2.5.5 recommends Expires under 1 year ({expires_vals[0]}).",
                0,
            )
        )


_INVISIBLE_CF_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]"
)
_AUTOLINK_RE = re.compile(r"(https?://|www\.)", re.IGNORECASE)
_EMAIL_AUTOLINK_RE = re.compile(r"([A-Za-z0-9._%+-])@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _sanitize_markdown_text(text: str, max_len: int = 240) -> str:
    """Neutralize Markdown/HTML control characters, bidi controls, and GFM autolinks."""
    stripped = _INVISIBLE_CF_RE.sub("", text)
    single_line = " ".join(stripped.replace("\r", " ").replace("\n", " ").split())
    if len(single_line) > max_len:
        single_line = single_line[: max_len - 3] + "..."
    escaped = _MD_ESCAPE_RE.sub(r"\\\1", single_line)
    # Break bare GFM autolinks (URLs & email addresses) so untrusted inputs never render links.
    no_urls = _AUTOLINK_RE.sub(
        lambda m: m.group(0).replace("://", "[:]//").replace("www.", "www[.]"),
        escaped,
    )
    return _EMAIL_AUTOLINK_RE.sub(r"\1[@]\2", no_urls)


def render_markdown_summary(report: ValidationReport) -> str:
    lines = [
        "# CRA Readiness Verification Summary",
        "",
        "## 1. CRA Statutory-Aligned Inputs (CycloneDX SBOM)",
        f"- **CycloneDX schema valid:** `{str(report.sbom_schema_valid).lower()}`",
        f"- **Components inventoried:** {report.component_count}",
        "",
        "## 2. Kit Policy & Hygiene Checks (Outside CRA Statutory Scope)",
        f"- **Kit policy checks passed:** `{str(report.policy_checks_passed).lower()}`",
        f"- **SPDX license policy violations:** {report.license_violations}",
        f"- **OpenVEX statements checked:** {report.vex_statements}",
        "",
        "## 3. Out-of-CI Organizational Obligations",
        "- Legal role qualification (non-commercial OSS vs Steward Art. 24 "
        "vs Manufacturer Art. 13/14).",
        "- ENISA Single Reporting Platform notifications (Art. 14 / Art. 24(3)).",
        "- 10-year technical documentation release archival "
        "(ephemeral CI artifacts do not satisfy archival).",
        "",
        f"> **Scope boundary:** {report.scope_disclaimer}",
        "",
    ]
    if report.findings:
        lines.append("## Findings")
        lines.append("")
        for f in report.findings:
            safe_msg = _sanitize_markdown_text(f.message)
            lines.append(f"- `[{f.severity.upper()}]` `{f.code}` ({f.category}): {safe_msg}")
    else:
        lines.append("All configured checks passed with 0 findings.")
    return "\n".join(lines) + "\n"


_MAX_INPUT_FILE_BYTES = 16 * 1024 * 1024


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(
                f"Duplicate JSON object key {key!r} refused for parser-differential safety."
            )
        out[key] = value
    return out


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {val!r} is forbidden.")


def _has_relative_symlink_component(path: Path) -> bool:
    """Reject symlinked final target or symlinked intermediate dirs inside relative/cwd paths."""
    if path.is_symlink():
        return True
    if not path.is_absolute():
        cur = Path(".")
        for part in path.parts:
            cur = cur / part
            if cur.is_symlink():
                return True
    else:
        try:
            rel = path.relative_to(Path.cwd())
        except ValueError:
            return False
        cur = Path.cwd()
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                return True
    return False


def _load_json_safe(
    path: Path,
    *,
    code: str,
    category: str,
    exit_code: int,
    label: str,
    report: ValidationReport,
) -> Any | None:
    try:
        if _has_relative_symlink_component(path) or not path.is_file():
            raise OSError("Input must be a regular non-symlink file.")
        st = path.stat()
        if st.st_size > _MAX_INPUT_FILE_BYTES:
            raise OSError(f"File size {st.st_size} exceeds {_MAX_INPUT_FILE_BYTES}-byte limit.")
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        report.add(Finding(code, "error", category, f"Failed to read {label}: {err}", exit_code))
        return _LOAD_ERROR
    try:
        return json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as err:
        report.add(Finding(code, "error", category, f"Malformed JSON in {label}: {err}", exit_code))
        return _LOAD_ERROR


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate CycloneDX, SPDX, OpenVEX, RFC 9116.")
    parser.add_argument("--sbom", required=True, help="Path to CycloneDX 1.5/1.6 JSON SBOM.")
    parser.add_argument("--policy", required=True, help="Path to trusted SPDX license policy JSON.")
    parser.add_argument("--vex", default="", help="Optional path to OpenVEX v0.2.0 JSON.")
    parser.add_argument("--vex-orphan-mode", choices=["fail", "warn"], default="fail")
    parser.add_argument(
        "--security-txt", default="", help="Optional path to RFC 9116 security.txt."
    )
    parser.add_argument("--now", default="", help="Optional RFC 3339 reference timestamp.")
    parser.add_argument("--fail-on-unlicensed", action="store_true")
    parser.add_argument("--summary-out", default="", help="Optional path for Markdown summary.")
    parser.add_argument("--json-out", default="", help="Optional path for JSON report.")
    parser.add_argument(
        "--github-output", default="", help="Optional path to append GitHub Actions outputs."
    )
    args = parser.parse_args(argv)

    now = _parse_rfc3339(args.now) if args.now else datetime.now(tz=UTC)
    if now is None:
        print(f"Invalid --now RFC 3339 timestamp: {args.now!r}", file=sys.stderr)
        return 2

    report = ValidationReport()
    catalog = SpdxCatalog.load_default()

    policy_data = _load_json_safe(
        Path(args.policy),
        code="POLICY_EXCEPTION_INVALID",
        category="license_hygiene",
        exit_code=4,
        label="policy file",
        report=report,
    )
    sbom_data = _load_json_safe(
        Path(args.sbom),
        code="SBOM_SCHEMA_INVALID",
        category="sbom_schema",
        exit_code=2,
        label="SBOM file",
        report=report,
    )

    sbom_index = SbomIdentityIndex(set(), set(), set(), set())
    if policy_data is not _LOAD_ERROR and not isinstance(policy_data, dict):
        report.add(
            Finding(
                "POLICY_EXCEPTION_INVALID",
                "error",
                "license_hygiene",
                "License policy file must be a JSON object.",
                4,
            )
        )
    if sbom_data is not _LOAD_ERROR and not isinstance(sbom_data, dict):
        report.add(
            Finding(
                "SBOM_SCHEMA_INVALID",
                "error",
                "sbom_schema",
                "CycloneDX SBOM root must be a JSON object.",
                2,
            )
        )
    elif sbom_data is not _LOAD_ERROR and isinstance(policy_data, dict):
        sbom_index = validate_sbom_and_licenses(
            sbom_data,
            policy=policy_data,
            catalog=catalog,
            fail_on_unlicensed=args.fail_on_unlicensed,
            now=now,
            report=report,
        )

    if args.vex:
        vex_data = _load_json_safe(
            Path(args.vex),
            code="VEX_INVALID",
            category="openvex",
            exit_code=5,
            label="OpenVEX file",
            report=report,
        )
        if vex_data is not _LOAD_ERROR:
            validate_openvex(
                vex_data,
                sbom_index=sbom_index,
                orphan_mode=args.vex_orphan_mode,
                report=report,
            )

    if args.security_txt:
        try:
            with Path(args.security_txt).open("r", encoding="utf-8", newline="") as handle:
                sec_text = handle.read()
        except (OSError, UnicodeDecodeError) as err:
            report.add(
                Finding(
                    "SECURITY_TXT_INVALID",
                    "error",
                    "security_txt",
                    f"Failed to read security.txt as UTF-8: {err}",
                    6,
                )
            )
        else:
            validate_security_txt(sec_text, now=now, report=report)

    if args.summary_out:
        Path(args.summary_out).write_text(render_markdown_summary(report), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(asdict(report), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.github_output:
        gh_lines = [
            f"sbom-schema-valid={str(report.sbom_schema_valid).lower()}",
            f"policy-checks-passed={str(report.policy_checks_passed).lower()}",
            f"component-count={report.component_count}",
            f"license-violations={report.license_violations}",
            f"vex-statements={report.vex_statements}",
            f"summary-path={args.summary_out}",
        ]
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write("\n".join(gh_lines) + "\n")

    return report.exit_code()


if __name__ == "__main__":
    raise SystemExit(main())
