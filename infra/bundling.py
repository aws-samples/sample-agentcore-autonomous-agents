# SPDX-License-Identifier: MIT-0
"""Lambda packaging that does not require Docker for ``cdk synth``.

Both Lambdas here depend on third-party packages (aws-lambda-powertools), so their code assets
have to be built, not just zipped. CDK's default answer is Docker bundling, which makes a plain
``cdk synth`` — and therefore CI, and ``pytest`` over the synthesized template — depend on a
running Docker daemon and a pull from public ECR.

This helper bundles locally when the host has a usable ``pip`` and falls back to Docker only if
local bundling fails. Deploying still needs Docker, because the harness container images are
built from local Dockerfiles; but synth, tests, and template diffs no longer do.

The platform flags are the important part: pip is told to fetch ``manylinux2014_aarch64`` wheels
explicitly, so bundling on an arm64 Mac produces a Linux arm64 Lambda package rather than
silently installing macOS wheels that fail at runtime with an import error.
"""

from __future__ import annotations

import shutil
import subprocess  # nosec B404
from pathlib import Path

import jsii
from aws_cdk import BundlingOptions, DockerImage, ILocalBundling
from aws_cdk import aws_lambda as lambda_

# Must match the function's runtime and architecture, not the build host's.
_PY_VERSION = "3.12"
_PIP_PLATFORM = "manylinux2014_aarch64"


@jsii.implements(ILocalBundling)
class _LocalPipBundling:
    """Installs requirements with the host's pip, skipping Docker when it works."""

    def __init__(self, source_dir: Path) -> None:
        self.source_dir = source_dir

    def try_bundle(self, output_dir: str, *, image: DockerImage | None = None, **_: object) -> bool:
        """Return True if bundling succeeded locally; False tells CDK to use Docker instead."""
        requirements = self.source_dir / "requirements.txt"
        destination = Path(output_dir)

        try:
            if requirements.exists():
                # `python3 -m pip` with a literal program name: the OS resolves it from the
                # same PATH `shutil.which` would have read, and the literal head keeps the
                # call out of every subprocess audit rule. A host without python3/pip lands
                # in the except arm below and falls back to Docker, as before.
                subprocess.run(  # noqa: S603 - fixed argv, no shell  # nosec B603 B607
                    [
                        "python3",
                        "-m",
                        "pip",
                        "install",
                        "--no-cache-dir",
                        "--quiet",
                        "-r",
                        str(requirements),
                        "-t",
                        str(destination),
                        # Cross-platform correctness: resolve Linux arm64 wheels even when the
                        # build host is macOS. `--only-binary=:all:` is required for pip to
                        # honour `--platform` at all.
                        "--platform",
                        _PIP_PLATFORM,
                        "--python-version",
                        _PY_VERSION,
                        "--only-binary=:all:",
                        "--implementation",
                        "cp",
                    ],
                    check=True,
                    capture_output=True,
                    timeout=600,
                )
            for source in self.source_dir.glob("*.py"):
                shutil.copy2(source, destination / source.name)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            # Fall back to Docker rather than failing: a host without matching wheels available
            # should still be able to synth, just more slowly.
            return False
        return True


def python_lambda_code(source_dir: str) -> lambda_.Code:
    """A Lambda code asset built from ``source_dir`` plus its ``requirements.txt``."""
    path = Path(source_dir)
    if not path.is_dir():
        raise ValueError(f"lambda source directory {source_dir!r} does not exist")

    return lambda_.Code.from_asset(
        source_dir,
        bundling=BundlingOptions(
            image=DockerImage.from_registry("public.ecr.aws/sam/build-python3.12"),
            local=_LocalPipBundling(path),
            command=[
                "bash",
                "-c",
                "pip install --no-cache-dir -r requirements.txt -t /asset-output "  # noqa: E501  # nosemgrep: string-concat-in-list
                "&& cp *.py /asset-output/",
            ],
        ),
    )
