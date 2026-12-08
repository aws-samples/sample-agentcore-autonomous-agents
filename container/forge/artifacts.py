# SPDX-License-Identifier: MIT-0
"""S3 for everything that is not code: transcripts, diffs, logs, session state, caches.

Git is the source of truth for code; S3 is never the live working directory (ADR-0003). The
asymmetry in error handling here is deliberate and reflects that: artifact and cache operations
are best-effort, because losing them costs diagnosability or speed but never correctness, while
a failed *restore* of session state only means the harness starts without prior context.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import subprocess  # nosec B404
import tarfile
import tempfile
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)

_BOTO_CONFIG = Config(retries={"max_attempts": 5, "mode": "adaptive"})


class ArtifactStore:
    """Namespaced access to this deployment's artifacts bucket."""

    def __init__(self, bucket: str, harness: str, *, client: Any | None = None) -> None:
        self.bucket = bucket
        self.harness = harness
        self._client = client or boto3.client("s3", config=_BOTO_CONFIG)

    # ---- key layout (docs/CONTRACT.md §3) -------------------------------------

    def job_prefix(self, job_id: str) -> str:
        return f"jobs/{job_id}/"

    def session_prefix(self, session_key: str) -> str:
        # Session keys are caller-supplied (defaulting to `owner/name`), so they are hashed
        # rather than interpolated: a key containing `../` or a leading `/` would otherwise
        # write outside the intended namespace.
        digest = hashlib.sha256(session_key.encode()).hexdigest()[:32]
        return f"sessions/{self.harness}/{digest}/"

    def cache_prefix(self, repo: str) -> str:
        digest = hashlib.sha256(repo.encode()).hexdigest()[:32]
        return f"caches/{self.harness}/{digest}/"

    # ---- job artifacts --------------------------------------------------------

    def put_text(self, job_id: str, name: str, body: str) -> str | None:
        """Upload one artifact. Returns the key, or None if the upload failed."""
        key = f"{self.job_prefix(job_id)}{name}"
        try:
            self._client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=body.encode(),
                ContentType=_content_type(name),
                ServerSideEncryption="aws:kms",
            )
            return key
        except Exception:
            # Best effort by design: a job that produced a correct PR must not be reported as
            # failed because its log upload did not land.
            logger.warning("failed to upload artifact %s for job %s", name, job_id)
            return None

    def put_json(self, job_id: str, name: str, payload: dict[str, Any]) -> str | None:
        return self.put_text(job_id, name, json.dumps(payload, indent=2, default=str))

    # ---- harness session state -----------------------------------------------

    def save_session(self, session_key: str, state_dir: Path, metadata: dict[str, Any]) -> bool:
        """Checkpoint a harness's state directory so a later job can resume its context.

        This is the piece that makes an ephemeral filesystem tolerable: each harness keeps its
        session transcript under one relocatable directory, so one tarball preserves everything
        needed for `--resume` (ADR-0003 rationale 4).
        """
        if not state_dir.exists():
            logger.info("no state directory at %s; nothing to checkpoint", state_dir)
            return False

        prefix = self.session_prefix(session_key)
        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / "state.tar.gz"
            try:
                with tarfile.open(archive, "w:gz") as tar:
                    tar.add(state_dir, arcname=".")
                self._client.put_object(
                    Bucket=self.bucket,
                    Key=f"{prefix}state.tar.gz",
                    Body=archive.read_bytes(),
                    ServerSideEncryption="aws:kms",
                )
                self._client.put_object(
                    Bucket=self.bucket,
                    Key=f"{prefix}manifest.json",
                    Body=json.dumps(metadata, default=str).encode(),
                    ContentType="application/json",
                    ServerSideEncryption="aws:kms",
                )
                return True
            except Exception:
                logger.warning("failed to checkpoint session state for key %s", session_key)
                return False

    def restore_session(self, session_key: str, state_dir: Path) -> dict[str, Any] | None:
        """Restore a checkpoint. Returns the manifest, or None when there is nothing to resume.

        A miss is normal and not an error — it simply means this is the first job for that
        session key, and the harness starts fresh.
        """
        prefix = self.session_prefix(session_key)
        try:
            manifest_obj = self._client.get_object(
                Bucket=self.bucket, Key=f"{prefix}manifest.json"
            )
            manifest = json.loads(manifest_obj["Body"].read())
            state_obj = self._client.get_object(Bucket=self.bucket, Key=f"{prefix}state.tar.gz")
            payload = state_obj["Body"].read()
        except Exception:
            logger.info("no resumable session state for key %s", session_key)
            return None

        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / "state.tar.gz"
            archive.write_bytes(payload)
            state_dir.mkdir(parents=True, exist_ok=True)
            try:
                with tarfile.open(archive, "r:gz") as tar:
                    _safe_extract(tar, state_dir)
            except Exception:
                logger.warning("session archive for %s was unreadable; starting fresh", session_key)
                return None
        # The manifest came from object storage via json.loads, so its shape is unverified;
        # treat anything that is not an object as a corrupt checkpoint rather than trusting it.
        if not isinstance(manifest, dict):
            logger.warning("session manifest for %s was not an object; starting fresh", session_key)
            return None
        return {str(key): value for key, value in manifest.items()}

    # ---- dependency caches ----------------------------------------------------

    def restore_cache(self, repo: str, workdir: Path) -> bool:
        """Restore a dependency cache into the workspace. A miss costs time only."""
        key = f"{self.cache_prefix(repo)}deps.tar.zst"
        try:
            obj = self._client.get_object(Bucket=self.bucket, Key=key)
            payload = obj["Body"].read()
        except Exception:
            logger.info("no dependency cache for %s", repo)
            return False

        if shutil.which("zstd") is None:
            logger.info("zstd unavailable in image; skipping cache restore")
            return False

        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / "deps.tar.zst"
            archive.write_bytes(payload)
            result = subprocess.run(  # noqa: S603 - fixed argv, no shell  # nosec B603 B607
                ["tar", "--use-compress-program=zstd", "-xf", str(archive), "-C", str(workdir)],
                capture_output=True,
                timeout=600,
            )
            if result.returncode != 0:
                logger.warning("cache restore for %s failed; continuing without it", repo)
                return False
        return True

    def save_cache(self, repo: str, workdir: Path, paths: list[str]) -> bool:
        """Archive dependency directories for the next job. Best effort."""
        present = [p for p in paths if (workdir / p).exists()]
        if not present or shutil.which("zstd") is None:
            return False

        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / "deps.tar.zst"
            result = subprocess.run(  # noqa: S603 - fixed argv, no shell  # nosec B603 B607
                [
                    "tar",
                    "--use-compress-program=zstd",
                    "-cf",
                    str(archive),
                    "-C",
                    str(workdir),
                    *present,
                ],
                capture_output=True,
                timeout=900,
            )
            if result.returncode != 0:
                return False
            try:
                self._client.put_object(
                    Bucket=self.bucket,
                    Key=f"{self.cache_prefix(repo)}deps.tar.zst",
                    Body=archive.read_bytes(),
                    ServerSideEncryption="aws:kms",
                )
                return True
            except Exception:
                logger.warning("failed to upload dependency cache for %s", repo)
                return False


def _safe_extract(tar: tarfile.TarFile, destination: Path) -> None:
    """Extract rejecting any member that would escape ``destination``.

    The archive is one we wrote, but it is fetched from object storage and expanded with the
    container's privileges, so a path-traversal member is treated as hostile rather than
    trusted.
    """
    root = destination.resolve()
    for member in tar.getmembers():
        target = (root / member.name).resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"refusing to extract {member.name!r} outside {root}")
        if member.issym() or member.islnk():
            link_target = (target.parent / member.linkname).resolve()
            if not link_target.is_relative_to(root):
                raise ValueError(f"refusing to extract link {member.name!r} pointing outside")
    # `filter="data"` in addition to the checks above, not instead of them: it is the stricter
    # of the two (it also drops device nodes, setuid bits, and absolute paths) and it becomes
    # the default in Python 3.14, so setting it explicitly both hardens this now and keeps the
    # behaviour fixed across versions.
    tar.extractall(destination, filter="data")  # noqa: S202 - members validated above


def _content_type(name: str) -> str:
    if name.endswith(".json"):
        return "application/json"
    if name.endswith(".jsonl"):
        return "application/x-ndjson"
    if name.endswith(".patch") or name.endswith(".diff"):
        return "text/x-diff"
    return "text/plain; charset=utf-8"
