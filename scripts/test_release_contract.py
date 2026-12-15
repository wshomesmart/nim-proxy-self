#!/usr/bin/env python3
"""Guard the release workflow's publication, Cosign, and artifact contract."""

from pathlib import Path
import unittest


WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "release.yml"


class ReleaseContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_cosign_cli_is_explicitly_pinned(self) -> None:
        self.assertEqual(self.workflow.count("cosign-release: v3.1.2"), 2)

    def test_blob_signing_uses_sigstore_bundles(self) -> None:
        self.assertIn('--bundle "$f.sigstore.json"', self.workflow)
        self.assertNotIn("--output-signature", self.workflow)
        self.assertNotIn("--output-certificate", self.workflow)

    def test_release_publishes_and_verifies_bundles(self) -> None:
        self.assertIn("nim-proxy-*.tar.gz.sigstore.json", self.workflow)
        self.assertIn("nim-proxy-sbom.spdx.json.sigstore.json", self.workflow)
        self.assertIn(
            "printf '  --bundle "
            "nim-proxy-%s-linux-amd64.tar.gz.sigstore.json",
            self.workflow,
        )

    def test_release_uses_runner_gh_cli(self) -> None:
        self.assertNotIn("softprops/action-gh-release", self.workflow)
        self.assertIn("GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", self.workflow)
        self.assertIn("RELEASE_TAG: ${{ needs.prepare.outputs.tag }}", self.workflow)
        self.assertIn("REPOSITORY: ${{ github.repository }}", self.workflow)
        self.assertIn('gh release create "$RELEASE_TAG"', self.workflow)
        self.assertIn('--repo "$REPOSITORY"', self.workflow)
        self.assertIn("--generate-notes", self.workflow)
        self.assertIn('--notes "$(<release-notes.md)"', self.workflow)

    def test_sbom_generated_by_pinned_direct_syft(self) -> None:
        # The retired anchore/sbom-action path produced SBOMs whose root
        # digest did not resolve in the registry (v0.6.7, v0.6.8); the scan
        # must stay on the deterministic registry source + pinned platform.
        self.assertNotIn("uses: anchore/sbom-action", self.workflow)
        self.assertIn(
            "https://raw.githubusercontent.com/anchore/syft/v1.42.3/install.sh",
            self.workflow,
        )
        self.assertIn("sha256sum -c -", self.workflow)
        self.assertIn('syft scan "registry:${IMAGE}@${MANIFEST_DIGEST}"', self.workflow)
        self.assertIn("--platform linux/amd64", self.workflow)

    def test_sbom_root_digest_is_gated_before_publish(self) -> None:
        self.assertIn("Assert SBOM root digest is the published amd64 image", self.workflow)
        self.assertIn(
            'select(.SPDXID | startswith("SPDXRef-DocumentRoot"))', self.workflow
        )
        self.assertIn(
            "SBOM root digest $root != published amd64 manifest", self.workflow
        )
        self.assertIn(
            'docker buildx imagetools inspect "${IMAGE}@sha256:${root}"', self.workflow
        )
        # The gate must run before the SBOM artifact is uploaded (and the
        # release job's `needs: [prepare, merge]` then keeps publication off).
        self.assertLess(
            self.workflow.index("Assert SBOM root digest is the published amd64 image"),
            self.workflow.index("name: sbom"),
        )


if __name__ == "__main__":
    unittest.main()
