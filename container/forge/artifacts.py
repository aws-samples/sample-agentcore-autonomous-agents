# SPDX-License-Identifier: MIT-0
"""S3 for everything that is not code: transcripts, diffs, logs, session state, caches.

Git is the source of truth for code; S3 is never the live working directory (ADR-0003). The
asymmetry in error handling here is deliberate and reflects that: artifact and cache operations
are best-effort, because losing them costs diagnosability or speed but never correctness, while
a failed *restore* of session state only means the harness starts without prior context.

Shared state is untrusted input (threat-model T006). ``sessions/<harness>/`` and
``caches/<harness>/`` are shared by every job on a harness, and code inside any job — a
prompt-injected agent, a malicious repository dependency — holds the runtime role. So nothing
read back from those prefixes is trusted because of *where* it is, only because of *who wrote
it*:

* **Writer provenance in the key.** Every checkpoint and cache is written under
  ``<prefix><writerJobId>/``, and with session-scoped IAM the runtime role may only PutObject
  under ``*/${aws:AgentCoreRuntimeSourceSid}/*`` (infra/constructs/harness_runtime.py), so the
  job id in a key is the job that wrote it. A restore lists the candidates newest-first and
  accepts the first whose writer the lookup Lambda confirms is a job of *this* repository
  (``JobLookup.get_job`` answers only for the caller's own repo). A job on another repository
  can still drop an object into our prefix, but it is skipped, so it costs at most a miss.
* **Member allowlists on extraction.** A cache may only populate the dependency directories it
  was saved from; a session checkpoint may only populate the harness's transcript subpaths,
  never its config (hooks, MCP servers, steering). Anything else in an archive is treated as
  hostile and the whole archive is refused.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess  # nosec B404
import tarfile
import tempfile
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path, PurePosixPath
from typing import IO, Any, Protocol

import boto3
from botocore.config import Config

logger = logging.getLogger(__name__)

_BOTO_CONFIG = Config(retries={"max_attempts": 5, "mode": "adaptive"})

#: The dependency directories a cache may carry, relative to the workspace. Mirrors
#: ``forge.runner.CACHE_PATHS`` (which is what the runner passes to :meth:`save_cache`); kept
#: here too because :meth:`restore_cache` takes no paths, and the restore-side allowlist must
#: not come from the archive it is vetting.
CACHE_PATHS: tuple[str, ...] = ("node_modules", ".venv", "vendor", ".cache/pip")

#: Per harness, the subpaths of its state dir that a session checkpoint carries: the session
#: transcripts ``--resume`` needs and nothing else (T006). Everything else in the state dir is
#: either config baked into the image (Codex ``config.toml``, Kiro ``settings/mcp.json``) or a
#: file the CLI would load as instructions or code on start — Claude ``settings.json`` hooks,
#: ``CLAUDE.md``, ``commands/``/``agents/``; Codex ``AGENTS.md``/``prompts/``; Kiro
#: ``settings/``/``agents/``/``steering/``/``hooks/`` — which a poisoned checkpoint must never
#: be able to plant in a later resumed job.
#:
#: * Claude Code: ``projects/<CLAUDE_CODE_PROJECT_DIR_NAME>/<session>.jsonl``.
#: * Codex: ``sessions/YYYY/MM/DD/rollout-*.jsonl`` (``archived_sessions/`` after archiving).
#: * Kiro V3: ``sessions/<workspace-hash>/sess_<id>/`` plus its search index under the same
#:   directory. Characterised from the public CLI docs, not from a production state dir —
#:   re-check with ``find /state/kiro`` after a real resumed run if Kiro resume stops working.
SESSION_STATE_PATHS: dict[str, tuple[str, ...]] = {
    "claude": ("projects",),
    "codex": ("sessions", "archived_sessions"),
    # kiro-cli 3.x keeps transcripts in sessions/<workspace-hash>/<id>/session.json and finds
    # them through session-index/*.jsonl (+ session-relationships/): data, not config.
    "kiro": ("sessions", "session-index", "session-relationships"),
}

#: Config the image bakes into a harness state dir, as ``(pristine copy, path in state dir)``.
#: Re-copied after every restore so the config a resumed job runs with is always the image's,
#: whatever the checkpoint held. Kiro's ``settings/mcp.json`` is absent only because
#: Dockerfile.kiro bakes it straight into ``/state/kiro`` with no pristine copy to restore from;
#: it is still protected, because ``settings/`` is never extracted from a checkpoint.
BAKED_CONFIG: dict[str, tuple[tuple[str, str], ...]] = {
    "codex": (("/etc/forge/codex-config.toml", "config.toml"),),
}

#: How many newest candidates a restore will try to verify. Each costs one lookup Lambda call,
#: and anything planted by another repository's job is skipped, so the cap bounds the cost of
#: a flood of spoofed objects to "a cache miss" rather than to unbounded calls.
MAX_PROVENANCE_CANDIDATES = 5

#: A listing page holds 1,000 keys; caches expire after 30 days (StorageStack), so ten pages is
#: far beyond any one repository's job count within that window.
_MAX_LIST_PAGES = 10

_CACHE_OBJECT = "deps.tar.zst"
_SESSION_MANIFEST = "manifest.json"
_SESSION_STATE = "state.tar.gz"
_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class ProvenanceLookup(Protocol):
    """What the store needs from ``forge.platform_calls.JobLookup``."""

    def get_job(self, job_id: str) -> dict[str, Any] | None: ...


class RejectedArchive(ValueError):
    """An archive held a member it may not contain; the whole archive is refused."""


class ArtifactStore:
    """Namespaced access to this deployment's artifacts bucket.

    ``job_id`` is the job this runtime session is executing — the writer id stamped into every
    session and cache key, and the only one the session-scoped role may write under. ``lookup``
    confirms the writer of a shared object before it is restored; without one, every restore of
    shared state is a miss (fail closed).
    """

    def __init__(
        self,
        bucket: str,
        harness: str,
        *,
        client: Any | None = None,
        job_id: str | None = None,
        lookup: ProvenanceLookup | None = None,
        cache_paths: Sequence[str] = CACHE_PATHS,
    ) -> None:
        self.bucket = bucket
        self.harness = harness
        self.job_id = job_id
        self._lookup = lookup
        self._cache_paths = tuple(cache_paths)
        self._client = client or boto3.client("s3", config=_BOTO_CONFIG)

    # ---- key layout (docs/CONTRACT.md §3) -------------------------------------

    def job_prefix(self, job_id: str) -> str:
        return f"jobs/{job_id}/"

    def session_prefix(self, session_key: str) -> str:
        # Session keys are caller-supplied (defaulting to `owner/name`), so they are hashed
        # rather than interpolated: a key containing `../` or a leading `/` would otherwise
        # write outside the intended namespace. Checkpoints live one level below, under the
        # writer's job id (module docstring).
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
        """Checkpoint a harness's session transcripts so a later job can resume its context.

        This is the piece that makes an ephemeral filesystem tolerable: each harness keeps its
        session transcript under one relocatable directory, so one tarball preserves everything
        needed for `--resume` (ADR-0003 rationale 4). Only the harness's
        :data:`SESSION_STATE_PATHS` are archived — never its config, and never credentials a
        CLI may have cached beside the transcripts.
        """
        if not self.job_id:
            logger.warning("no job id configured; not checkpointing session %s", session_key)
            return False
        if not state_dir.exists():
            logger.info("no state directory at %s; nothing to checkpoint", state_dir)
            return False
        present = [
            sub
            for sub in SESSION_STATE_PATHS.get(self.harness, ())
            if (state_dir / sub).is_dir() and not (state_dir / sub).is_symlink()
        ]
        if not present:
            logger.info("no session transcripts under %s; nothing to checkpoint", state_dir)
            return False

        prefix = f"{self.session_prefix(session_key)}{self.job_id}/"
        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / _SESSION_STATE
            try:
                with tarfile.open(archive, "w:gz") as tar:
                    for sub in present:
                        tar.add(state_dir / sub, arcname=sub, filter=_session_add_filter)
                # State before manifest: a listed manifest therefore implies its state object.
                self._client.put_object(
                    Bucket=self.bucket,
                    Key=f"{prefix}{_SESSION_STATE}",
                    Body=archive.read_bytes(),
                    ServerSideEncryption="aws:kms",
                )
                self._client.put_object(
                    Bucket=self.bucket,
                    Key=f"{prefix}{_SESSION_MANIFEST}",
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
        session key, and the harness starts fresh. The checkpoint restored is the newest one
        whose writer the lookup confirms is a job of this repository *and* of this session key
        (T006): a job of the same repository on a different chain could otherwise splice its
        transcript into ours. Checkpoints written before the per-writer layout are not found.
        """
        prefix = self.session_prefix(session_key)
        writer = self._confirmed_writer(prefix, _SESSION_MANIFEST, session_key=session_key)
        if writer is None:
            logger.info("no resumable session state for key %s", session_key)
            return None
        key_prefix = f"{prefix}{writer}/"
        try:
            manifest_obj = self._client.get_object(
                Bucket=self.bucket, Key=f"{key_prefix}{_SESSION_MANIFEST}"
            )
            manifest = json.loads(manifest_obj["Body"].read())
            state_obj = self._client.get_object(
                Bucket=self.bucket, Key=f"{key_prefix}{_SESSION_STATE}"
            )
            payload = state_obj["Body"].read()
        except Exception:
            logger.info("session checkpoint from job %s was incomplete; starting fresh", writer)
            return None
        # The manifest came from object storage via json.loads, so its shape is unverified;
        # treat anything that is not an object, or that names a different writer than its key,
        # as a corrupt checkpoint rather than trusting it.
        if not isinstance(manifest, dict):
            logger.warning("session manifest for %s was not an object; starting fresh", session_key)
            return None
        if manifest.get("jobId") not in (None, writer):
            logger.warning("session manifest from job %s names another job; starting fresh", writer)
            return None

        allowed = SESSION_STATE_PATHS.get(self.harness, ())
        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / _SESSION_STATE
            archive.write_bytes(payload)
            state_dir.mkdir(parents=True, exist_ok=True)
            try:
                with tarfile.open(archive, "r:gz") as tar:
                    members = _vet_session_members(tar, allowed)
                    _safe_extract(tar, state_dir, members=members)
            except (RejectedArchive, tarfile.FilterError) as rejected:
                logger.warning(
                    "session checkpoint from job %s refused (%s); starting fresh", writer, rejected
                )
                return None
            except Exception:
                logger.warning("session archive for %s was unreadable; starting fresh", session_key)
                return None
        self._restore_baked_config(state_dir)
        return {str(key): value for key, value in manifest.items()}

    def _restore_baked_config(self, state_dir: Path) -> None:
        """Put the image's pristine config back over anything a restore could have touched."""
        for source, relative in BAKED_CONFIG.get(self.harness, ()):
            pristine = Path(source)
            if not pristine.is_file():
                continue
            target = state_dir / relative
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    target.unlink()
                shutil.copyfile(pristine, target)
            except OSError:
                logger.warning("could not restore baked config %s", relative)

    # ---- dependency caches ----------------------------------------------------

    def restore_cache(self, repo: str, workdir: Path) -> bool:
        """Restore a dependency cache into the workspace. A miss costs time only.

        Only a cache written by a confirmed job of ``repo`` is considered, and only members
        inside :data:`CACHE_PATHS` are extracted (module docstring). A cache that holds anything
        else — a ``.git/hooks`` entry, a harness settings file, a source edit, a link pointing
        back into the checkout — is refused whole, because its writer was not the benign
        dependency install we expected.
        """
        if shutil.which("zstd") is None:
            logger.info("zstd unavailable in image; skipping cache restore")
            return False
        prefix = self.cache_prefix(repo)
        writer = self._confirmed_writer(prefix, _CACHE_OBJECT, repo=repo)
        if writer is None:
            logger.info("no dependency cache for %s", repo)
            return False
        try:
            obj = self._client.get_object(
                Bucket=self.bucket, Key=f"{prefix}{writer}/{_CACHE_OBJECT}"
            )
            payload = obj["Body"].read()
        except Exception:
            logger.info("dependency cache from job %s could not be read", writer)
            return False

        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / _CACHE_OBJECT
            archive.write_bytes(payload)
            try:
                # Two passes over the stream: vet every member first so a hostile archive is
                # refused before anything lands, then extract with a per-member re-check that
                # catches what only the live filesystem can show (a pre-existing symlink).
                with _zstd_tar_stream(archive) as tar:
                    _vet_cache_members(tar, workdir, self._cache_paths)
                contained = _cache_extract_filter(workdir, self._cache_paths)
                with _zstd_tar_stream(archive) as tar:
                    tar.extractall(workdir, filter=contained)  # noqa: S202  # nosec B202
            except (RejectedArchive, tarfile.FilterError) as rejected:
                logger.warning(
                    "dependency cache from job %s refused (%s); continuing without it",
                    writer,
                    rejected,
                )
                return False
            except Exception:
                logger.warning("cache restore for %s failed; continuing without it", repo)
                return False
        return True

    def save_cache(self, repo: str, workdir: Path, paths: list[str]) -> bool:
        """Archive dependency directories for the next job. Best effort."""
        if not self.job_id:
            logger.warning("no job id configured; not saving dependency cache for %s", repo)
            return False
        # Only paths the restore side will accept: anything else would make the archive one
        # that every later restore refuses.
        present = [p for p in paths if p in self._cache_paths and (workdir / p).exists()]
        if not present or shutil.which("zstd") is None:
            return False

        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / _CACHE_OBJECT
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
                    Key=f"{self.cache_prefix(repo)}{self.job_id}/{_CACHE_OBJECT}",
                    Body=archive.read_bytes(),
                    ServerSideEncryption="aws:kms",
                )
                return True
            except Exception:
                logger.warning("failed to upload dependency cache for %s", repo)
                return False

    # ---- writer provenance ----------------------------------------------------

    def _candidates(self, prefix: str, leaf: str) -> list[str]:
        """Writer job ids under ``prefix`` holding ``leaf``, newest first, capped.

        Strict on shape: only ``<prefix><uuid>/<leaf>`` counts. The IAM pattern
        ``*/${sid}/*`` would also admit a key such as ``<prefix><victimId>/<ourId>/<leaf>``,
        so anything with extra segments is ignored rather than parsed generously.
        """
        found: list[tuple[Any, str]] = []
        paginator = self._client.get_paginator("list_objects_v2")
        try:
            for page_number, page in enumerate(
                paginator.paginate(Bucket=self.bucket, Prefix=prefix)
            ):
                for obj in page.get("Contents") or []:
                    writer, _, name = str(obj["Key"])[len(prefix) :].partition("/")
                    if name == leaf and _JOB_ID.fullmatch(writer):
                        found.append((obj["LastModified"], writer))
                if page_number + 1 >= _MAX_LIST_PAGES:
                    logger.warning("more than %d listing pages under %s", _MAX_LIST_PAGES, prefix)
                    break
        except Exception:
            logger.info("could not list %s", prefix)
            return []
        found.sort(key=lambda entry: entry[0], reverse=True)
        return [writer for _, writer in found[:MAX_PROVENANCE_CANDIDATES]]

    def _confirmed_writer(
        self,
        prefix: str,
        leaf: str,
        *,
        repo: str | None = None,
        session_key: str | None = None,
    ) -> str | None:
        """The newest candidate writer the lookup confirms, or None (a miss).

        ``JobLookup.get_job`` returns a job only if it is on the *caller's* repository, which is
        read from the caller's own META record by the lookup Lambda — the trust anchor. The
        extra field checks are belt and braces against a lookup that answers more broadly.
        """
        candidates = self._candidates(prefix, leaf)
        if not candidates:
            return None
        if self._lookup is None:
            logger.warning("no job lookup configured; cannot verify shared state under %s", prefix)
            return None
        for writer in candidates:
            try:
                meta = self._lookup.get_job(writer)
            except Exception:
                meta = None
            if not isinstance(meta, dict):
                logger.warning("skipping %s%s: writer is not a job of this repo", prefix, writer)
                continue
            if repo is not None and meta.get("repo") != repo:
                logger.warning("skipping %s%s: writer is on another repository", prefix, writer)
                continue
            if session_key is not None and (
                (meta.get("sessionKey") or meta.get("repo")) != session_key
            ):
                logger.warning("skipping %s%s: writer belongs to another session", prefix, writer)
                continue
            return writer
        return None


# ---- archive vetting ------------------------------------------------------------


def _member_parts(name: str) -> tuple[str, ...]:
    """A member name as path components, refusing absolute paths and ``..``."""
    if not name or name.startswith("/") or "\\" in name:
        raise RejectedArchive(f"member {name!r} has an unsafe name")
    parts = tuple(part for part in PurePosixPath(name).parts if part != ".")
    if ".." in parts:
        raise RejectedArchive(f"member {name!r} has a '..' component")
    return parts


def _under(parts: tuple[str, ...], roots: Sequence[str]) -> bool:
    for root in roots:
        root_parts = PurePosixPath(root).parts
        if parts[: len(root_parts)] == root_parts:
            return True
    return False


def _vet_session_members(tar: tarfile.TarFile, allowed: Sequence[str]) -> list[tarfile.TarInfo]:
    """Members of a session archive, refused whole if any is not a plain transcript file/dir."""
    vetted: list[tarfile.TarInfo] = []
    for member in tar.getmembers():
        parts = _member_parts(member.name)
        if not parts:
            continue  # the archive root ("."), which would re-mode the state dir itself
        if not (member.isreg() or member.isdir()):
            raise RejectedArchive(f"member {member.name!r} is not a regular file or directory")
        if not _under(parts, allowed):
            raise RejectedArchive(f"member {member.name!r} is outside the harness session paths")
        vetted.append(member)
    return vetted


def _session_add_filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    # Write only what the restore side accepts, so a symlink a CLI happened to leave in its
    # transcript dir does not make every later resume refuse the checkpoint.
    return info if info.isreg() or info.isdir() else None


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _vet_cache_members(tar: tarfile.TarFile, workdir: Path, cache_paths: Sequence[str]) -> None:
    """Refuse a dependency cache holding anything but files, dirs and safe links in cache dirs.

    Symlinks are allowed — ``node_modules/.bin`` is all relative links and a venv's interpreter
    is an absolute link outside the workspace — but never one that resolves into the workspace
    outside the cache dirs (that is a route into the checkout or ``.git``), and never as the
    ancestor of another member (extracting "through" an archive link writes wherever it points).
    """
    roots = {os.path.abspath(workdir), os.path.realpath(workdir)}
    names: list[tuple[str, ...]] = []
    links: set[tuple[str, ...]] = set()
    for member in tar:
        parts = _member_parts(member.name)
        if not parts:
            raise RejectedArchive(f"member {member.name!r} is the workspace root")
        if ".git" in parts:
            raise RejectedArchive(f"member {member.name!r} is inside a .git directory")
        if not _under(parts, cache_paths):
            raise RejectedArchive(f"member {member.name!r} is outside the cache directories")
        if member.issym():
            _vet_cache_link(member, parts, roots, cache_paths)
            links.add(parts)
        elif not (member.isreg() or member.isdir()):
            raise RejectedArchive(
                f"member {member.name!r} is a hard link, device or fifo, which a cache never holds"
            )
        names.append(parts)
    for parts in names:
        for depth in range(1, len(parts)):
            if parts[:depth] in links:
                raise RejectedArchive(f"member {'/'.join(parts)!r} is beneath an archive symlink")


def _vet_cache_link(
    member: tarfile.TarInfo,
    parts: tuple[str, ...],
    roots: set[str],
    cache_paths: Sequence[str],
) -> None:
    linkname = member.linkname
    for root in roots:
        if linkname.startswith("/"):
            target = os.path.normpath(linkname)
        else:
            target = os.path.normpath(os.path.join(root, *parts[:-1], linkname))
        if not _within(target, root):
            continue  # outside the workspace: an interpreter or system library, allowed
        relative = tuple(PurePosixPath(os.path.relpath(target, root)).parts)
        if relative == (".",) or ".git" in relative or not _under(relative, cache_paths):
            raise RejectedArchive(
                f"symlink {member.name!r} -> {linkname!r} points into the workspace outside "
                "the cache directories"
            )


def _cache_extract_filter(
    workdir: Path, cache_paths: Sequence[str]
) -> Callable[[tarfile.TarInfo, str], tarfile.TarInfo]:
    """``tar`` filter (strips setuid/setgid and absolute names) plus a live containment check.

    Not the stricter ``data`` filter: it rejects every absolute symlink, which is exactly what
    a venv's ``bin/python`` is. The containment check resolves each member's location on the
    real filesystem, so a pre-existing symlink in the checkout (say a committed ``vendor`` link)
    cannot redirect a write out of the cache dirs.
    """
    real_root = os.path.realpath(workdir)
    cache_roots = [os.path.join(real_root, *PurePosixPath(p).parts) for p in cache_paths]

    def _filter(member: tarfile.TarInfo, dest_path: str) -> tarfile.TarInfo:
        filtered = tarfile.tar_filter(member, dest_path)
        location = os.path.join(dest_path, filtered.name)
        # A link's own location is its parent dir plus its name; realpath of the full path
        # would follow the link if it already existed.
        resolved = os.path.join(
            os.path.realpath(os.path.dirname(location)), os.path.basename(location)
        )
        if not filtered.issym():
            resolved = os.path.realpath(location)
        if not any(_within(resolved, root) for root in cache_roots):
            raise RejectedArchive(f"member {member.name!r} would land outside the cache dirs")
        return filtered

    return _filter


@contextlib.contextmanager
def _zstd_tar_stream(archive: Path) -> Iterator[tarfile.TarFile]:
    """A streaming TarFile over ``zstd -dc``.

    The image's Python is 3.12, which has no ``compression.zstd``, so the zstd CLI decompresses
    and Python's tarfile does the member handling — decompressed straight from the pipe rather
    than to disk, because a node_modules tree can be gigabytes uncompressed.
    """
    process = subprocess.Popen(  # noqa: S603 - fixed argv, no shell  # nosec B603 B607
        ["zstd", "-dcq", "--", str(archive)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    stream: IO[bytes] | None = process.stdout
    if stream is None:  # pragma: no cover - PIPE always yields a stream
        process.kill()
        raise RejectedArchive("zstd produced no output stream")
    completed = False
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            yield tar
        # Drain the end-of-archive padding so zstd exits cleanly instead of on EPIPE.
        while stream.read(1 << 16):
            pass
        completed = True
    finally:
        stream.close()
        try:
            returncode = process.wait(timeout=600)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
    if completed and returncode != 0:
        raise RejectedArchive(f"zstd exited {returncode}")


def _safe_extract(
    tar: tarfile.TarFile,
    destination: Path,
    *,
    members: list[tarfile.TarInfo] | None = None,
) -> None:
    """Extract rejecting any member that would escape ``destination``.

    The archive is fetched from object storage and expanded with the container's privileges, so
    a path-traversal member is treated as hostile rather than trusted.
    """
    root = destination.resolve()
    selected = tar.getmembers() if members is None else members
    for member in selected:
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
    tar.extractall(destination, members=selected, filter="data")  # noqa: S202 - members validated above


def _content_type(name: str) -> str:
    if name.endswith(".json"):
        return "application/json"
    if name.endswith(".jsonl"):
        return "application/x-ndjson"
    if name.endswith(".patch") or name.endswith(".diff"):
        return "text/x-diff"
    return "text/plain; charset=utf-8"
