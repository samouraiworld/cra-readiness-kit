"""Tests for Rust (Cargo.lock + unsafe/FFI) and Go (go.mod/go.sum) CycloneDX 1.6 generators."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from ecosystem_sbom import (
    audit_rust_unsafe_and_ffi,
    generate_cargo_cyclonedx,
    generate_go_cyclonedx,
)
from ecosystem_sbom import main as sbom_cli_main
from validate_cra_bundle import main as validate_cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]
PERMISSIVE_POLICY = REPO_ROOT / "actions" / "cra-sbom-vex" / "policies" / "default-permissive.json"


def test_real_rust_fixture_generates_valid_cyclonedx16_and_passes_cra_validator() -> None:
    rust_dir = REPO_ROOT / "examples" / "rust-crate"
    with tempfile.TemporaryDirectory(prefix="cra-rust-") as tmp:
        out_sbom = Path(tmp) / "rust.cdx.json"
        rc_gen = sbom_cli_main(
            [
                "--ecosystem",
                "rust",
                "--source",
                str(rust_dir),
                "--out",
                str(out_sbom),
                "--timestamp",
                "2026-12-13T12:00:00Z",
            ]
        )
        assert rc_gen == 0
        sbom = json.loads(out_sbom.read_text(encoding="utf-8"))
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.6"
        root_comp = sbom["metadata"]["component"]
        assert root_comp["purl"] == "pkg:cargo/cra-demo-crate@0.1.0"
        props = {p["name"]: p["value"] for p in root_comp["properties"]}
        assert props["cra:ecosystem"] == "rust"
        assert props["cra:rust:unsafe-occurrences"] == "0"
        assert props["cra:rust:extern-ffi-occurrences"] == "0"
        assert props["cra:rust:has-build-rs"] == "false"

        rc_val = validate_cli_main(
            ["--sbom", str(out_sbom), "--policy", str(PERMISSIVE_POLICY)]
        )
        assert rc_val == 0


def test_cargo_lock_with_dependencies_checksums_and_unsafe_ffi_audit() -> None:
    with tempfile.TemporaryDirectory(prefix="cra-rust-deps-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text(
            '[package]\nname = "ng-bridge-demo"\nversion = "0.2.0"\nlicense = "MIT"\n',
            encoding="utf-8",
        )
        (root / "Cargo.lock").write_text(
            'version = 3\n\n'
            '[[package]]\nname = "ng-bridge-demo"\nversion = "0.2.0"\n'
            'dependencies = ["serde 1.0.217"]\n\n'
            '[[package]]\nname = "serde"\nversion = "1.0.217"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n',
            encoding="utf-8",
        )
        (root / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
        (root / "src" / "lib.rs").write_text(
            '// unsafe { ignored_in_comment() }\n'
            '/* outer /* nested */ extern "C" { fn ignored_nested(); } */\n'
            'const R1: &str = r#"say " unsafe { ignored_raw() } "#;\n'
            'const R2: &str = r#"extern "C" { fn ignored_raw_ffi(); }"#;\n'
            'const S: &str = "unsafe { ignored_in_string }";\n'
            'extern { fn bare_hook(); }\n'
            'pub unsafe extern "C" fn c_entry() { bare_hook(); }\n',
            encoding="utf-8",
        )

        audit = audit_rust_unsafe_and_ffi(root)
        assert audit.rs_files_scanned == 2
        assert audit.unsafe_occurrences == 1
        assert audit.extern_ffi_occurrences == 2
        assert audit.build_rs_files == ("build.rs",)

        sbom = generate_cargo_cyclonedx(
            root,
            timestamp="2026-12-13T12:00:00Z",
        )
        assert len(sbom["components"]) == 1
        dep = sbom["components"][0]
        assert dep["purl"] == "pkg:cargo/serde@1.0.217"
        assert dep["hashes"][0]["alg"] == "SHA-256"
        assert "licenses" not in dep

        out_sbom = root / "sbom.cdx.json"
        out_sbom.write_text(json.dumps(sbom), encoding="utf-8")
        # Default policy warns on unlicensed deps; --fail-on-unlicensed fails closed (exit 4)
        rc_val = validate_cli_main(["--sbom", str(out_sbom), "--policy", str(PERMISSIVE_POLICY)])
        assert rc_val == 0
        rc_strict = validate_cli_main(
            [
                "--sbom",
                str(out_sbom),
                "--policy",
                str(PERMISSIVE_POLICY),
                "--fail-on-unlicensed",
            ]
        )
        assert rc_strict == 4


def test_real_go_fixture_and_multi_require_go_mod_pass_cra_validator() -> None:
    go_dir = REPO_ROOT / "examples" / "go-module"
    with tempfile.TemporaryDirectory(prefix="cra-go-") as tmp:
        out_sbom = Path(tmp) / "go.cdx.json"
        rc_gen = sbom_cli_main(
            [
                "--ecosystem",
                "go",
                "--source",
                str(go_dir),
                "--out",
                str(out_sbom),
                "--root-version",
                "0.1.0",
                "--root-license",
                "MIT",
                "--timestamp",
                "2026-12-13T12:00:00Z",
            ]
        )
        assert rc_gen == 0
        rc_val = validate_cli_main(
            ["--sbom", str(out_sbom), "--policy", str(PERMISSIVE_POLICY)]
        )
        assert rc_val == 0

        # Multi-module go.mod + go.sum
        multi = Path(tmp) / "multi"
        multi.mkdir()
        (multi / "go.mod").write_text(
            "module github.com/samouraiworld/sample-go\n\n"
            "go 1.22\n\n"
            "require (\n"
            "\tgolang.org/x/crypto v0.31.0\n"
            "\tgolang.org/x/sys v0.28.0 // indirect\n"
            ")\n",
            encoding="utf-8",
        )
        (multi / "go.sum").write_text(
            "golang.org/x/crypto v0.31.0 h1:abc123=\n"
            "golang.org/x/crypto v0.31.0/go.mod h1:def456=\n",
            encoding="utf-8",
        )
        sbom = generate_go_cyclonedx(
            multi, root_version="0.2.0", root_license="MIT", timestamp="2026-12-13T12:00:00Z"
        )
        purls = {c["purl"] for c in sbom["components"]}
        assert purls == {
            "pkg:golang/golang.org/x/crypto@v0.31.0",
            "pkg:golang/golang.org/x/sys@v0.28.0",
        }
        multi_sbom = multi / "sbom.json"
        multi_sbom.write_text(json.dumps(sbom), encoding="utf-8")
        rc_multi = validate_cli_main(
            ["--sbom", str(multi_sbom), "--policy", str(PERMISSIVE_POLICY)]
        )
        assert rc_multi == 0


def test_ecosystem_sbom_rejects_missing_or_symlinked_lockfiles_and_resolves_workspace_fields() -> (
    None
):
    with tempfile.TemporaryDirectory(prefix="cra-sym-") as tmp:
        root = Path(tmp)
        with pytest.raises(FileNotFoundError):
            generate_cargo_cyclonedx(root)
        with pytest.raises(FileNotFoundError):
            generate_go_cyclonedx(root)

        # Symlinked Cargo.lock / go.mod must be refused
        outside = root / "outside.toml"
        outside.write_text('version = 4\n', encoding="utf-8")
        (root / "Cargo.toml").write_text(
            '[package]\nname = "ws-demo"\nversion.workspace = true\nlicense.workspace = true\n'
            '[workspace.package]\nversion = "1.2.3"\nlicense = "MIT"\n',
            encoding="utf-8",
        )
        (root / "Cargo.lock").symlink_to(outside)
        with pytest.raises(FileNotFoundError):
            generate_cargo_cyclonedx(root)

        # Replace symlink with real file and verify workspace inheritance
        (root / "Cargo.lock").unlink()
        (root / "Cargo.lock").write_text(
            'version = 4\n[[package]]\nname = "ws-demo"\nversion = "1.2.3"\n',
            encoding="utf-8",
        )
        sbom = generate_cargo_cyclonedx(root, timestamp="2026-12-13T12:00:00Z")
        assert sbom["metadata"]["component"]["purl"] == "pkg:cargo/ws-demo@1.2.3"
        assert sbom["metadata"]["component"]["licenses"] == [{"expression": "MIT"}]

        # Symlinked go.mod refused
        go_outside = root / "outside.mod"
        go_outside.write_text("module example.org/x\n", encoding="utf-8")
        (root / "go.mod").symlink_to(go_outside)
        with pytest.raises(FileNotFoundError):
            generate_go_cyclonedx(root)

        # Source-distinct Cargo packages get unique CycloneDX 1.6 bom-refs
        dup_dir = root / "dup-cargo"
        dup_dir.mkdir()
        (dup_dir / "Cargo.toml").write_text(
            '[package]\nname = "app"\nversion = "1.0.0"\nlicense = "MIT"\n',
            encoding="utf-8",
        )
        (dup_dir / "Cargo.lock").write_text(
            'version = 4\n'
            '[[package]]\nname = "app"\nversion = "1.0.0"\n'
            '[[package]]\nname = "dep"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            '[[package]]\nname = "dep"\nversion = "1.0.0"\n'
            'source = "git+https://example.org/dep#1234567"\n',
            encoding="utf-8",
        )
        dup_sbom = generate_cargo_cyclonedx(dup_dir, timestamp="2026-12-13T12:00:00Z")
        bom_refs = [c["bom-ref"] for c in dup_sbom["components"]]
        purls = sorted(c["purl"] for c in dup_sbom["components"])
        assert len(bom_refs) == 2 and len(set(bom_refs)) == 2
        assert purls[0] == "pkg:cargo/dep@1.0.0"
        assert purls[1].startswith("pkg:cargo/dep@1.0.0?vcs_url=")

        # Rust char literal '"' before unsafe, Rust 2024 #[unsafe(no_mangle)], and src/target/mod.rs
        rust_ev = root / "rust-evasion"
        (rust_ev / "src" / "target").mkdir(parents=True)
        (rust_ev / "src" / "lib.rs").write_text(
            "pub fn quote_trick() -> char {\n"
            "    let q = '\"';\n"
            "    unsafe { core::hint::black_box(q) }\n"
            "}\n"
            "#[unsafe(no_mangle)]\n"
            "pub extern \"C\" fn exported() {}\n",
            encoding="utf-8",
        )
        (rust_ev / "src" / "target" / "mod.rs").write_text(
            "pub fn nested() { unsafe { core::hint::black_box(1); } }\n",
            encoding="utf-8",
        )
        ev_audit = audit_rust_unsafe_and_ffi(rust_ev)
        assert ev_audit.rs_files_scanned == 2
        assert ev_audit.unsafe_occurrences == 3
        assert ev_audit.extern_ffi_occurrences == 1

        # Go `) // comment` block termination, remote/local `replace`, and symlinked go.sum refusal
        go_rep = root / "go-rep"
        go_rep.mkdir()
        (go_rep / "go.mod").write_text(
            "module example.org/main\n"
            "require (\n"
            "\texample.org/old v1.0.0 // not indirect\n"
            "\texample.org/localdep v0.5.0 // indirect\n"
            ") // end require\n"
            "replace example.org/old => example.org/fork v1.2.0\n"
            "replace example.org/localdep => ./forks/localdep\n",
            encoding="utf-8",
        )
        rep_sbom = generate_go_cyclonedx(go_rep, timestamp="2026-12-13T12:00:00Z")
        by_name = {c["name"]: c for c in rep_sbom["components"]}
        assert by_name["example.org/fork"]["purl"] == "pkg:golang/example.org/fork@v1.2.0"
        assert {"name": "cra:golang:indirect", "value": "false"} in by_name["example.org/fork"][
            "properties"
        ]
        # Local replacement MUST NOT emit an upstream registry PURL
        assert "purl" not in by_name["example.org/localdep"]
        assert {"name": "cra:golang:replace-local", "value": "./forks/localdep"} in by_name[
            "example.org/localdep"
        ]["properties"]

        (go_rep / "go.sum").symlink_to(go_outside)
        with pytest.raises(FileNotFoundError):
            generate_go_cyclonedx(go_rep)
