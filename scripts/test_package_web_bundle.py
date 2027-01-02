#!/usr/bin/env python3
"""Unit tests for deterministic `scripts/package_web_bundle.py` build and strict verify."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_web_bundle as pwb  # noqa: E402


def write_fake_wasm_bindgen(script_path: Path, version: str) -> None:
    script_path.write_text(
        f"""#!/usr/bin/env python3
import pathlib, sys
if sys.argv[1:] == ["--version"]:
    print("wasm-bindgen {version}")
    sys.exit(0)
out_idx = sys.argv.index("--out-dir") + 1
out_dir = pathlib.Path(sys.argv[out_idx])
wasm_in = pathlib.Path(sys.argv[-1]).read_bytes()
(out_dir / "nocket_wasm.js").write_text("export default async function init() {{}}\\n", encoding="utf-8")
(out_dir / "nocket_wasm_bg.wasm").write_bytes(wasm_in)
""",
        encoding="utf-8",
    )
    os.chmod(script_path, stat.S_IRWXU)


class PackageWebBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pin = pwb.read_wasm_bindgen_pin()
        self.tmp = tempfile.TemporaryDirectory(prefix="test-nocket-web-bundle-")
        self.root = Path(self.tmp.name)
        self.fake_wasm = self.root / "nocket_wasm.wasm"
        self.fake_wasm.write_bytes(pwb.WASM_MAGIC + b"\x00\x01\x02\x03")
        self.fake_cli = self.root / "wasm-bindgen"
        write_fake_wasm_bindgen(self.fake_cli, self.pin)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_build_is_byte_deterministic_and_verifies(self) -> None:
        out_a = self.root / "out_a"
        out_b = self.root / "out_b"
        pwb.build_bundle(self.fake_wasm, str(self.fake_cli), out_a)
        pwb.build_bundle(self.fake_wasm, str(self.fake_cli), out_b)

        manifest_a = (out_a / pwb.MANIFEST_FILENAME).read_bytes()
        manifest_b = (out_b / pwb.MANIFEST_FILENAME).read_bytes()
        self.assertEqual(manifest_a, manifest_b)

        verified = pwb.verify_bundle(out_a)
        self.assertEqual(verified["wasm_bindgen_version"], self.pin)
        self.assertEqual(
            [f["path"] for f in verified["files"]],
            sorted((*pwb.WEB_SOURCE_FILES, *pwb.GENERATED_WASM_FILES)),
        )
        self.assertIn("wallet_rpc.js", [f["path"] for f in verified["files"]])

    def test_rejects_non_wasm_magic(self) -> None:
        bad = self.root / "bad.wasm"
        bad.write_bytes(b"NOT_WASM_MAGIC")
        with self.assertRaisesRegex(ValueError, "magic"):
            pwb.build_bundle(bad, str(self.fake_cli), self.root / "out")

    def test_rejects_mismatched_wasm_bindgen_version(self) -> None:
        wrong_cli = self.root / "wasm-bindgen-wrong"
        write_fake_wasm_bindgen(wrong_cli, "0.2.999")
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            pwb.build_bundle(self.fake_wasm, str(wrong_cli), self.root / "out")

    def test_verify_detects_1_byte_tamper_extra_file_symlink_and_traversal(self) -> None:
        out = self.root / "bundle"
        pwb.build_bundle(self.fake_wasm, str(self.fake_cli), out)

        # 1. Extra unmanifested file fails verify.
        extra = out / "evil.js"
        extra.write_text("console.log('hi');", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "file set mismatch"):
            pwb.verify_bundle(out)
        extra.unlink()

        # 2. 1-byte tamper in worker.js fails verify.
        worker = out / "worker.js"
        orig_worker = worker.read_bytes()
        worker.write_bytes(orig_worker + b" ")
        with self.assertRaisesRegex(ValueError, "integrity mismatch"):
            pwb.verify_bundle(out)
        worker.write_bytes(orig_worker)

        # 3. Symlink entry inside bundle fails verify.
        link_path = out / "sneaky.js"
        os.symlink(worker, link_path)
        with self.assertRaisesRegex(ValueError, "non-regular"):
            pwb.verify_bundle(out)
        link_path.unlink()

        # 4. Path traversal inside bundle-manifest.json fails verify.
        manifest_file = out / pwb.MANIFEST_FILENAME
        orig_manifest_text = manifest_file.read_text(encoding="utf-8")
        doc = json.loads(orig_manifest_text)
        doc["files"][0]["path"] = "../escape.js"
        manifest_file.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "invalid bundle manifest path"):
            pwb.verify_bundle(out)

        # 5. Tampered manifest omitting wallet_rpc.js (even when deleted on disk) fails verify (`SEC-10`).
        doc_missing = json.loads(orig_manifest_text)
        doc_missing["files"] = [f for f in doc_missing["files"] if f["path"] != "wallet_rpc.js"]
        manifest_file.write_text(json.dumps(doc_missing), encoding="utf-8")
        (out / "wallet_rpc.js").unlink()
        with self.assertRaisesRegex(ValueError, "required bundle files"):
            pwb.verify_bundle(out)

    def test_rejects_unremapped_host_paths_in_build_and_verify(self) -> None:
        mac_prefix = b"/" + b"Users" + b"/"
        for needle in (
            mac_prefix + b"alice/.cargo/registry/src/foo.rs",
            b"/" + b"home" + b"/runner/.cargo/git/checkouts/bar.rs",
            b"C:\\" + b"Users" + b"\\alice\\.cargo\\registry\\baz.rs",
            b"/root/src/lib.rs",
            b"/tmp/build/out.rs",
            b"/private/var/folders/xx/foo.rs",
            b"/private/tmp/stage/bar.rs",
            b"/var/folders/ab/cd/T/baz.rs",
            b"/opt/custom/.cargo/registry/src/qux.rs",
            b"/opt/custom/.rustup/toolchains/stable/lib.rs",
        ):
            tainted = self.root / "tainted.wasm"
            tainted.write_bytes(pwb.WASM_MAGIC + b"\x00" + needle + b"\x00")
            with self.assertRaisesRegex(ValueError, "unremapped host path prefix"):
                pwb.build_bundle(tainted, str(self.fake_cli), self.root / "out_tainted")

        # Remapped crate paths containing `/src/private/` (e.g. serde-1.0.230) MUST be allowed.
        clean_serde = self.root / "clean_serde.wasm"
        clean_serde.write_bytes(
            pwb.WASM_MAGIC + b"\x00/cargo/registry/src/serde-1.0.230/src/private/de.rs\x00"
        )
        pwb.build_bundle(clean_serde, str(self.fake_cli), self.root / "out_clean_serde")
        pwb.verify_bundle(self.root / "out_clean_serde")

        # verify_bundle also refuses a bundle whose manifest hashes match a tainted .wasm or .js
        out = self.root / "bundle_tainted_verify"
        pwb.build_bundle(self.fake_wasm, str(self.fake_cli), out)
        tainted_bytes = pwb.WASM_MAGIC + b"\x00" + mac_prefix + b"dev/project/src/lib.rs\x00"
        wasm_out = out / "nocket_wasm_bg.wasm"
        wasm_out.write_bytes(tainted_bytes)
        manifest_file = out / pwb.MANIFEST_FILENAME
        doc = json.loads(manifest_file.read_text(encoding="utf-8"))
        byte_len, digest = pwb.sha256_file(wasm_out)
        for entry in doc["files"]:
            if entry["path"] == "nocket_wasm_bg.wasm":
                entry["byte_len"] = byte_len
                entry["sha256"] = digest
        manifest_file.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unremapped host path prefix"):
            pwb.verify_bundle(out)

        # Tainted generated nocket_wasm.js is also rejected by verify_bundle.
        out_js = self.root / "bundle_tainted_js"
        pwb.build_bundle(self.fake_wasm, str(self.fake_cli), out_js)
        js_out = out_js / "nocket_wasm.js"
        js_out.write_bytes(b"// " + mac_prefix + b"dev/glue.js\nexport default function() {}\n")
        js_manifest = out_js / pwb.MANIFEST_FILENAME
        js_doc = json.loads(js_manifest.read_text(encoding="utf-8"))
        js_len, js_digest = pwb.sha256_file(js_out)
        for entry in js_doc["files"]:
            if entry["path"] == "nocket_wasm.js":
                entry["byte_len"] = js_len
                entry["sha256"] = js_digest
        js_manifest.write_text(json.dumps(js_doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unremapped host path prefix"):
            pwb.verify_bundle(out_js)


if __name__ == "__main__":
    unittest.main()
