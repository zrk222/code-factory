"""Regression coverage for huggingface surface, visual listing."""

from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from factoryline import __version__
from scripts.huggingface_space_metadata import inspect

ROOT = Path(__file__).resolve().parents[1]
SPACE = ROOT / "deploy" / "huggingface"


def test_playground_accepts_safe_comparisons_and_separates_link_failures() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required to exercise the playground script")
    script = r"""
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");
const elements = new Map();
const element = (id) => {
  if (!elements.has(id)) elements.set(id, {
    value: "", hidden: true, dataset: {}, getAttribute() {},
    setAttribute() {}, removeAttribute() {}, querySelectorAll: () => [],
    addEventListener(type, listener) { this[type] = listener; },
    scrollIntoView() {},
  });
  return elements.get(id);
};
const context = vm.createContext({
  document: { getElementById: element }, TypeError, AbortSignal, URL,
  TextDecoder, fetch: async () => { throw new TypeError("offline"); },
});
vm.runInContext(readFileSync(process.argv[1], "utf8"), context);

async function check() {
  const snippet = element("snippet");
  const run = () => element("snippet-form").submit({ preventDefault() {} });
  for (const [code, expected] of [
    ["return x <= 50", 50],
    ["return x == 50", 50],
    ["if x < 50: return True\n    return False", 49],
  ]) {
    snippet.value = "def check(x):\n    " + code;
    await run();
    assert.equal(element("strong-proof").textContent, `assert check(${expected}) is True`);
  }
  snippet.value = "def check(x):\n    return other == 50";
  await run();
  assert.match(element("source-status").textContent, /input name/);

  const link = element("public-file");
  const status = () => element("source-status").textContent;
  const submit = () => element("public-file-form").submit({ preventDefault() {} });
  link.value = "missing-link-scheme";
  await submit();
  assert.match(status(), /Paste a permanent link/);
  link.value = "https://github.com/example/sample/blob/" + "a".repeat(40) + "/file.py";
  await submit();
  assert.match(status(), /Couldn't reach the provider/);
  context.fetch = async (url, options) => {
    assert.equal(url, link.value.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/"));
    assert.equal(options.credentials, "omit");
    assert.equal(options.redirect, "error");
    return new Response(null, { status: 404 });
  };
  await submit();
  assert.match(status(), /could not find that public file/);
  context.fetch = async () => new Response("def imported(n):\n    return n == 4");
  await submit();
  assert.match(status(), /Both versions passed/);
  assert.equal(element("strong-proof").textContent, "assert imported(4) is True");
}
check().catch((error) => { console.error(error); process.exitCode = 1; });
"""
    subprocess.run(
        [node, "-e", script, str(SPACE / "proof.js")],
        check=True,
        timeout=15,
    )


def test_preview_separates_candidate_regressions_from_accuracy_and_review() -> None:
    page = (SPACE / "index.html").read_text(encoding="utf-8")
    readme = (SPACE / "README.md").read_text(encoding="utf-8")
    assert "Seeded finding example:" in page
    assert "sample tenant-read inputs illustrate a finding and repaired case" in page
    assert (
        "First Proof uses a generated sandbox to check the demonstration, not your repository."
        in readme
    )
    assert "Candidate CI verification and human review are still required." in page
    assert "not a live scan, tenant-isolation proof" in page
    assert "accuracy benchmark or independent review" in page
    assert "Not a customer case or independent certification." in page
    assert "does not approve its result" in page
    assert "not code correctness or release readiness" in page
    assert "not a hosted repository scanner" in page
    assert "The default static scan analyzes Python" in page
    assert "Other native analysis requires configured workers" in page
    assert "541 annotated fixture findings and checked 65 detector removals" in page
    assert (
        "123 tests covering recall scoring, paired CodeQL evidence and retention"
        in page
    )
    assert (
        "Blade runtime fixtures track input across dynamic and nested includes" in page
    )
    assert "strict pattern hits" not in page
    assert (
        "polyglot-readiness-round7.json" in page
        and "Advisory recall: 0/161" not in page
    )
    assert f"Code Factory {__version__} · Static workflow overview" in page
    assert "Provider availability tracked separately" in page
    assert all(name in page for name in ("FactoryLine", "ForgeLine", "SpecLine"))
    assert "88.24% decided actionable precision" not in page
    assert "83.33% among 36 decided alerts" not in page
    assert "6 true positives" not in page + readme
    assert "2 true negatives" not in page + readme
    assert "false positives or false negatives" not in page + readme
    assert "latest local strict ForgeLine report" not in page + readme
    assert "Local tests do not establish live provider support" in readme
    assert f"https://pypi.org/project/factoryline-code-factory/{__version__}/" in page
    assert f"https://github.com/zrk222/code-factory/releases/tag/v{__version__}" in page


def test_huggingface_space_has_static_metadata_and_canonical_release_links() -> None:
    readme = (SPACE / "README.md").read_text(encoding="utf-8")
    page = (SPACE / "index.html").read_text(encoding="utf-8")

    assert "sdk: static" in readme
    assert "app_file: index.html" in readme
    short_description = next(
        line.removeprefix("short_description: ")
        for line in readme.splitlines()
        if line.startswith("short_description: ")
    )
    assert len(short_description) <= 60
    assert "factoryline-code-factory" in page
    assert "Static workflow overview" in page
    assert (
        f'href="https://github.com/zrk222/code-factory/releases/tag/v{__version__}"'
        in page
    )
    normalized_readme = " ".join(readme.split())
    assert "Other native analysis requires configured workers" in normalized_readme
    assert "Check the result status and audited file count" in normalized_readme
    assert "doi.org/10.5281/zenodo.24740486" in page
    assert "doi.org/10.5281/zenodo.21381405" in readme
    assert "MIT OR Apache-2.0" in readme
    assert "docs/commercial-model.md" in page
    assert '<meta name="viewport"' in page
    assert 'id="story-video"' in page
    assert 'aria-label="From requirements to WMM: Code Factory walkthrough"' in page
    assert 'id="seeded-demo"' in page
    assert 'poster="cf-story-v5-poster.jpg"' in page
    assert 'src="cf-story-v5-narrated.mp4"' in page
    assert (SPACE / "cf-story-v5-poster.jpg").is_file()
    assert (SPACE / "cf-story-v5-narrated.mp4").is_file()
    assert "57-second narrated walkthrough" in page
    assert "Not a customer case or independent certification." in page
    assert "not a hosted repository scanner" in page
    assert "It does not approve its result." in page
    assert (
        "Local tests do not establish marketplace availability or live provider compatibility."
        in page
    )
    assert (
        "No native Blitzy or Mastra integration or live compatibility test is claimed."
        in page
    )
    assert (
        "First Proof uses a generated sandbox to check the demonstration, not your repository."
        in readme
    )
    # Check the media actually linked by the concise preview, not retired captures.
    for name in ("cf-operations-pr354-poster.png", "cf-operations-pr354-105s.mp4"):
        assert f'="{name}"' in page
        assert (SPACE / name).is_file()
    assert "not a screen recording or live Devin session" in page
    assert "Skip to product proof" in page
    assert 'class="brand" href="#main"' in page

    external_anchors = re.findall(r'<a\b[^>]*href="https://[^>]+>', page)
    assert external_anchors
    for anchor in external_anchors:
        assert 'target="_blank"' in anchor
        assert 'rel="noopener noreferrer"' in anchor


def test_huggingface_workflow_uses_secret_and_scoped_source_directory() -> None:
    workflow = (ROOT / ".github" / "workflows" / "huggingface-space.yml").read_text(
        encoding="utf-8"
    )

    assert "secrets.HF_TOKEN" in workflow
    assert 'test -n "$HF_TOKEN"' in workflow
    assert 'repo_id="zrk222/code-factory"' in workflow
    assert 'repo_type="space"' in workflow
    assert 'folder_path="deploy/huggingface"' in workflow
    token = workflow.index('test -n "$HF_TOKEN"')
    checkout = workflow.index(
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    )
    validate = workflow.index("Validate static Space metadata before remote upload")
    install = workflow.index("Install Hugging Face CLI")
    publish = workflow.index("Publish static Space")
    assert token < checkout < validate < install < publish
    assert "scripts/huggingface_space_metadata.py" in workflow


def test_huggingface_metadata_inspection_rejects_the_remote_api_limit_locally(
    tmp_path: Path,
) -> None:
    valid_result = inspect(SPACE / "README.md")
    assert valid_result["ok"] is True
    assert valid_result["marker"] == "HUGGINGFACE_SPACE_METADATA_VALID"
    assert valid_result["short_description_length"] == 45

    invalid_readme = tmp_path / "README.md"
    invalid_readme.write_text(
        (SPACE / "README.md")
        .read_text(encoding="utf-8")
        .replace(
            "short_description: Polyglot code evidence for AI-assisted teams.",
            f"short_description: {'x' * 61}",
        ),
        encoding="utf-8",
    )
    result = inspect(invalid_readme)
    assert result["ok"] is False
    assert result["marker"] == "HUGGINGFACE_SPACE_METADATA_INVALID"
    assert result["short_description_length"] == 61


def test_huggingface_metadata_preflight_cli_reports_the_local_result(
    tmp_path: Path,
) -> None:
    script = ROOT / "scripts" / "huggingface_space_metadata.py"
    valid = subprocess.run(
        [sys.executable, str(script), "--readme", str(SPACE / "README.md"), "--json"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert valid.returncode == 0
    assert json.loads(valid.stdout)["marker"] == "HUGGINGFACE_SPACE_METADATA_VALID"

    invalid_readme = tmp_path / "invalid-README.md"
    invalid_readme.write_text(
        (SPACE / "README.md")
        .read_text(encoding="utf-8")
        .replace(
            "short_description: Polyglot code evidence for AI-assisted teams.",
            f"short_description: {'x' * 61}",
        ),
        encoding="utf-8",
    )
    invalid = subprocess.run(
        [sys.executable, str(script), "--readme", str(invalid_readme), "--json"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert invalid.returncode == 1
    invalid_result = json.loads(invalid.stdout)
    assert invalid_result["marker"] == "HUGGINGFACE_SPACE_METADATA_INVALID"
    assert invalid_result["short_description_length"] == 61


ASSETS = ROOT / "docs" / "assets"
CURRENT_PRODUCT_CAPTURES = (
    ASSETS / "factoryline-logo-480.png",
    ASSETS / "marketplace" / "factory-studio-mvp-1280x800.png",
    ASSETS / "marketplace" / "graph-ops-proofsearch.png",
    ASSETS / "marketplace" / "graph-ops-proofsearch-controls.png",
    ASSETS / "marketplace" / "graph-ops-evidence-frontier.png",
)
PUBLIC_VISUAL_SURFACES = (
    ROOT / "README.md",
    ROOT / "LAUNCH_KIT.md",
    ROOT / "PUBLICATION_GUIDE.md",
    ROOT / "docs" / "PRODUCT_VISUALS.md",
    ROOT / "docs" / "PRODUCT_HUNT_GALLERY.md",
    ROOT / "deploy" / "huggingface" / "index.html",
)
RETIRED_PUBLIC_VISUALS = (
    "code-factory-quickstart-v0171.mp4",
    "code-factory-quickstart-cover-v0171.png",
    "factory-studio-control-room-1080.png",
    "factory-studio-control-room.png",
    "code-factory-design.png",
    "code-factory-proof-first.png",
    "how-it-works/",
    "HOW_IT_WORKS_VISUAL.md",
)


def _png_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert data[12:16] == b"IHDR"
    return struct.unpack(">II", data[16:24])


def test_current_product_visuals_are_real_capture_shapes() -> None:
    assert _png_dimensions(CURRENT_PRODUCT_CAPTURES[0]) == (480, 480)
    assert _png_dimensions(CURRENT_PRODUCT_CAPTURES[1]) == (1280, 800)
    assert _png_dimensions(CURRENT_PRODUCT_CAPTURES[2]) == (1280, 800)
    assert _png_dimensions(CURRENT_PRODUCT_CAPTURES[3]) == (1280, 800)
    assert _png_dimensions(CURRENT_PRODUCT_CAPTURES[4]) == (1280, 800)

    visuals = (ROOT / "docs" / "PRODUCT_VISUALS.md").read_text(encoding="utf-8")
    for asset in (
        "factoryline-logo-480.png",
        "factory-studio-mvp-1280x800.png",
        "graph-ops-proofsearch.png",
        "graph-ops-proofsearch-controls.png",
        "graph-ops-evidence-frontier.png",
    ):
        assert asset in visuals
    assert "incomplete proof state" in visuals
    assert "not a simulated green result" in visuals


def test_public_storefronts_use_current_product_media_and_exclude_retired_visuals() -> (
    None
):
    public_copy = "\n".join(
        path.read_text(encoding="utf-8") for path in PUBLIC_VISUAL_SURFACES
    )

    assert "docs/PRODUCT_VISUALS.md" in public_copy
    assert "factory-studio-mvp-1280x800.png" in public_copy
    assert "graph-ops-proofsearch.png" in public_copy
    assert "graph-ops-proofsearch-controls.png" in public_copy
    assert "graph-ops-evidence-frontier.png" in public_copy
    assert "factoryline-logo-480.png" in public_copy
    for retired in RETIRED_PUBLIC_VISUALS:
        assert retired not in public_copy
    for unsupported in ("2.6 hrs", "$14.37", "82%", "github.com/code-factory"):
        assert unsupported not in public_copy


def test_product_hunt_gallery_is_copy_ready_and_platform_accurate() -> None:
    guide = (ROOT / "docs" / "PRODUCT_HUNT_GALLERY.md").read_text(encoding="utf-8")
    names = (
        "factoryline-logo-480.png",
        "factory-studio-mvp-1280x800.png",
        "graph-ops-proofsearch.png",
        "graph-ops-proofsearch-controls.png",
        "graph-ops-evidence-frontier.png",
    )
    offsets = [guide.index(name) for name in names]

    assert offsets == sorted(offsets)
    assert "at least two images" in guide
    assert "1270 × 760" in guide
    assert "native aspect ratio" in guide
    assert "LISTING_NOT_FOUND" in guide


def test_zenodo_and_release_metadata_only_package_current_public_visuals() -> None:
    from factoryline import __version__

    metadata = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    workflow = (ROOT / ".github" / "workflows" / "publish.yml").read_text(
        encoding="utf-8"
    )

    assert metadata["version"] == __version__
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    released = re.search(
        rf"^## {re.escape(__version__)}\s+[^\r\n]*?(\d{{4}}-\d{{2}}-\d{{2}})",
        changelog,
        re.MULTILINE,
    )
    assert "publication_date" not in metadata or (
        released is not None and metadata["publication_date"] == released.group(1)
    )
    assert "resumable assembly" in metadata["description"]
    assert "541 annotated synthetic findings" in metadata["description"]
    assert (
        "40-case held-out model review in which the precision gates passed and the second pass missed its recall target"
        in metadata["description"]
    )
    assert "conceptual visual walkthrough" not in metadata["description"]
    assert "product-captures" in metadata["keywords"]
    for asset in (
        "docs/assets/factoryline-logo-480.png",
        "docs/assets/marketplace/factory-studio-mvp-1280x800.png",
        "docs/assets/marketplace/graph-ops-studio-1280x800.png",
        "docs/assets/marketplace/graph-ops-proofsearch.png",
        "docs/assets/marketplace/graph-ops-proofsearch-controls.png",
        "docs/assets/marketplace/graph-ops-evidence-frontier.png",
    ):
        assert asset in workflow
    for retired in RETIRED_PUBLIC_VISUALS:
        assert retired not in workflow
