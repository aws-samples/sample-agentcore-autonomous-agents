# SPDX-License-Identifier: MIT-0
"""``forge.artifacts.ArtifactStore`` against a real S3 bucket (moto).

Two properties matter more than the happy path:

* **Path safety.** ``sessionKey`` is caller-supplied (CONTRACT §3), so it is hashed rather than
  interpolated into a key. A key that could escape its prefix would let one job read or
  overwrite another harness's session state.
* **Best-effort, never fatal.** A job that produced a correct branch and PR must not be reported
  as failed because its log upload or its cache restore did not land (ADR-0003).
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import pytest
from forge.artifacts import ArtifactStore, _content_type, _safe_extract
from moto import mock_aws

REGION = "us-east-1"
BUCKET = "agent-forge-test-artifacts"
JOB_ID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def _aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def s3() -> Iterator[Any]:
    with mock_aws():
        client = boto3.client("s3", region_name=REGION)
        client.create_bucket(Bucket=BUCKET)
        yield client


class _SameRepoLookup:
    """Stands in for JobLookup: confirms JOB_ID as a job of owner/name (the writer)."""

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        if job_id == JOB_ID:
            return {"jobId": JOB_ID, "repo": "owner/name", "sessionKey": "owner/name"}
        return None


@pytest.fixture
def store(s3: Any) -> ArtifactStore:
    return ArtifactStore(BUCKET, "claude", client=s3, job_id=JOB_ID, lookup=_SameRepoLookup())


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def _keys(s3: Any) -> list[str]:
    response = s3.list_objects_v2(Bucket=BUCKET)
    return sorted(obj["Key"] for obj in response.get("Contents", []))


# ---------------------------------------------------------- key layout (§3)


def test_job_prefix_matches_the_contract_layout(store: ArtifactStore) -> None:
    # CONTRACT §3: `jobs/<jobId>/`
    assert store.job_prefix(JOB_ID) == f"jobs/{JOB_ID}/"


def test_session_prefix_matches_the_contract_layout(store: ArtifactStore) -> None:
    # CONTRACT §3: `sessions/<harness>/<sessionKey>/`, with the key hashed.
    assert store.session_prefix("owner/name") == f"sessions/claude/{_digest('owner/name')}/"


def test_cache_prefix_matches_the_contract_layout(store: ArtifactStore) -> None:
    # CONTRACT §3: `caches/<harness>/<repoHash>/`
    assert store.cache_prefix("owner/name") == f"caches/claude/{_digest('owner/name')}/"


def test_session_and_cache_prefixes_are_namespaced_per_harness(s3: Any) -> None:
    # ADR-0005 rationale 3: "a Codex runtime cannot ... read another harness's session state".
    # The role grant is scoped to `sessions/<harness>/*`, which only holds if the key layout
    # actually puts the harness name there.
    claude = ArtifactStore(BUCKET, "claude", client=s3)
    codex = ArtifactStore(BUCKET, "codex", client=s3)
    assert claude.session_prefix("k").startswith("sessions/claude/")
    assert codex.session_prefix("k").startswith("sessions/codex/")
    assert claude.session_prefix("k") != codex.session_prefix("k")
    assert claude.cache_prefix("r") != codex.cache_prefix("r")


@pytest.mark.parametrize(
    "session_key",
    [
        "../../etc/passwd",
        "/absolute/key",
        "..",
        "../sibling-harness",
        "owner/../../../other",
        "a/b/../../../..",
        "//double",
        "x/./y",
    ],
)
def test_session_key_cannot_escape_its_prefix(store: ArtifactStore, session_key: str) -> None:
    # CONTRACT §3: sessionKey is caller-supplied, so it is hashed. The hash is hex, which means
    # the resulting key has exactly four segments and no `..` or leading `/` can survive.
    prefix = store.session_prefix(session_key)
    assert prefix.startswith("sessions/claude/")
    assert ".." not in prefix
    assert not prefix.startswith("/")
    assert prefix.count("/") == 3
    digest = prefix.removeprefix("sessions/claude/").rstrip("/")
    assert len(digest) == 32
    assert all(character in "0123456789abcdef" for character in digest)


@pytest.mark.parametrize("repo", ["../../etc", "/abs", "owner/../..", ".."])
def test_cache_key_cannot_escape_its_prefix(store: ArtifactStore, repo: str) -> None:
    prefix = store.cache_prefix(repo)
    assert prefix.startswith("caches/claude/")
    assert ".." not in prefix and prefix.count("/") == 3


def test_distinct_session_keys_get_distinct_prefixes(store: ArtifactStore) -> None:
    assert store.session_prefix("owner/a") != store.session_prefix("owner/b")
    assert store.session_prefix("owner/a") == store.session_prefix("owner/a")


# ------------------------------------------------------------- job artifacts


@pytest.mark.parametrize(
    ("name", "content_type"),
    [
        ("result.json", "application/json"),
        ("harness.jsonl", "application/x-ndjson"),
        ("diff.patch", "text/x-diff"),
        ("changes.diff", "text/x-diff"),
        ("notes.txt", "text/plain; charset=utf-8"),
    ],
)
def test_put_text_writes_the_contract_artifact_with_its_content_type(
    store: ArtifactStore, s3: Any, name: str, content_type: str
) -> None:
    # CONTRACT §3: jobs/<jobId>/{request.json,harness.jsonl,result.json,diff.patch}
    key = store.put_text(JOB_ID, name, "payload")
    assert key == f"jobs/{JOB_ID}/{name}"
    obj = s3.get_object(Bucket=BUCKET, Key=key)
    assert obj["Body"].read() == b"payload"
    assert obj["ContentType"] == content_type
    assert _content_type(name) == content_type


def test_put_json_round_trips_through_the_bucket(store: ArtifactStore, s3: Any) -> None:
    key = store.put_json(JOB_ID, "result.json", {"prUrl": "https://example.invalid/pr/1", "n": 3})
    assert key is not None
    assert json.loads(s3.get_object(Bucket=BUCKET, Key=key)["Body"].read()) == {
        "prUrl": "https://example.invalid/pr/1",
        "n": 3,
    }


def test_put_text_returns_none_and_does_not_raise_when_the_upload_fails(s3: Any) -> None:
    # ADR-0003: artifact writes are best effort. A missing bucket must not fail the job.
    store = ArtifactStore("agent-forge-no-such-bucket-xyz", "claude", client=s3)
    assert store.put_text(JOB_ID, "harness.jsonl", "lines") is None
    assert store.put_json(JOB_ID, "result.json", {"a": 1}) is None


def test_put_text_requests_kms_encryption(store: ArtifactStore, s3: Any) -> None:
    # Security invariant 6 / CONTRACT §3: the artifacts bucket is SSE-KMS; the writer asks for it
    # explicitly rather than relying on the bucket default.
    key = store.put_text(JOB_ID, "harness.jsonl", "x")
    assert key is not None
    assert s3.head_object(Bucket=BUCKET, Key=key)["ServerSideEncryption"] == "aws:kms"


# ---------------------------------------------------------- session checkpoints


def _make_state_dir(root: Path) -> Path:
    state = root / "state"
    (state / "projects" / "owner-name").mkdir(parents=True)
    (state / "config.json").write_text(json.dumps({"sessionId": "s-1"}))
    (state / "projects" / "owner-name" / "transcript.jsonl").write_text('{"turn":1}\n')
    (state / "projects" / "owner-name" / "nested").mkdir()
    (state / "projects" / "owner-name" / "nested" / "deep.txt").write_text("deep")
    return state


def test_save_session_then_restore_session_round_trips_a_directory_tree(
    store: ArtifactStore, tmp_path: Path
) -> None:
    # ADR-0003 rationale 4: one tarball per harness state dir is what makes `--resume` work on an
    # ephemeral filesystem.
    state = _make_state_dir(tmp_path)
    metadata = {
        "harness": "claude",
        "sessionId": "s-1",
        "createdAt": "2026-01-01T00:00:00Z",
        "jobId": JOB_ID,
        # The branch the prior job's work landed on. Its round-trip is what lets a resumed job
        # check out and continue that branch — and thereby update the existing PR — instead of
        # opening a new one (CONTRACT §3).
        "workBranch": "forge/11111111",
    }
    assert store.save_session("owner/name", state, metadata) is True

    restored_root = tmp_path / "restored"
    manifest = store.restore_session("owner/name", restored_root)
    # CONTRACT §3: manifest.json records {harness, sessionId, createdAt, jobId, workBranch}.
    assert manifest == metadata
    assert manifest["workBranch"] == "forge/11111111"
    # Only the harness's transcript subpaths travel (T006): a root-level config file is neither
    # checkpointed nor restored.
    assert not (restored_root / "config.json").exists()
    assert (
        restored_root / "projects" / "owner-name" / "transcript.jsonl"
    ).read_text() == '{"turn":1}\n'
    assert (restored_root / "projects" / "owner-name" / "nested" / "deep.txt").read_text() == "deep"


def test_save_session_writes_both_the_tarball_and_the_manifest(
    store: ArtifactStore, s3: Any, tmp_path: Path
) -> None:
    state = _make_state_dir(tmp_path)
    store.save_session("owner/name", state, {"harness": "claude"})
    # Writer provenance: checkpoints live under the writing job's id (T006).
    prefix = f"{store.session_prefix('owner/name')}{JOB_ID}/"
    assert _keys(s3) == [f"{prefix}manifest.json", f"{prefix}state.tar.gz"]


def test_save_session_returns_false_when_there_is_no_state_directory(
    store: ArtifactStore, tmp_path: Path
) -> None:
    assert store.save_session("owner/name", tmp_path / "absent", {}) is False


def test_save_session_returns_false_instead_of_raising_when_the_upload_fails(
    s3: Any, tmp_path: Path
) -> None:
    store = ArtifactStore("agent-forge-no-such-bucket-xyz", "claude", client=s3)
    assert store.save_session("owner/name", _make_state_dir(tmp_path), {}) is False


def test_restore_session_returns_none_on_a_miss_rather_than_raising(
    store: ArtifactStore, tmp_path: Path
) -> None:
    # A miss is the normal first-job case; the harness simply starts without prior context.
    assert store.restore_session("never-seen-before", tmp_path / "state") is None


def test_restore_session_returns_none_when_the_archive_is_unreadable(
    store: ArtifactStore, s3: Any, tmp_path: Path
) -> None:
    prefix = f"{store.session_prefix('owner/name')}{JOB_ID}/"
    s3.put_object(Bucket=BUCKET, Key=f"{prefix}manifest.json", Body=b'{"harness":"claude"}')
    s3.put_object(Bucket=BUCKET, Key=f"{prefix}state.tar.gz", Body=b"not a gzip stream")
    assert store.restore_session("owner/name", tmp_path / "state") is None


def test_restore_session_returns_none_when_only_the_tarball_exists(
    store: ArtifactStore, s3: Any, tmp_path: Path
) -> None:
    prefix = f"{store.session_prefix('owner/name')}{JOB_ID}/"
    s3.put_object(Bucket=BUCKET, Key=f"{prefix}state.tar.gz", Body=b"x")
    assert store.restore_session("owner/name", tmp_path / "state") is None


def test_restore_cache_returns_false_on_a_miss(store: ArtifactStore, tmp_path: Path) -> None:
    # A cache miss costs time only, never correctness.
    assert store.restore_cache("owner/name", tmp_path) is False


def test_save_cache_returns_false_when_no_requested_path_is_present(
    store: ArtifactStore, tmp_path: Path
) -> None:
    assert store.save_cache("owner/name", tmp_path, ["node_modules", ".venv"]) is False


# -------------------------------------------------- _safe_extract path safety


def _tar_with(members: list[tuple[tarfile.TarInfo, bytes | None]], path: Path) -> Path:
    """Write a tar containing exactly the given members, bypassing any path normalisation."""
    with tarfile.open(path, "w") as tar:
        for info, payload in members:
            if payload is None:
                tar.addfile(info)
            else:
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    return path


@pytest.mark.parametrize(
    "member_name",
    [
        "../escaped.txt",
        "../../escaped.txt",
        "nested/../../escaped.txt",
        "/absolute/escaped.txt",
    ],
)
def test_safe_extract_refuses_a_member_whose_path_escapes_the_destination(
    tmp_path: Path, member_name: str
) -> None:
    # The archive is one we wrote, but it comes back from object storage and is expanded with the
    # container's privileges, so a traversal member is treated as hostile rather than trusted.
    info = tarfile.TarInfo(member_name)
    info.type = tarfile.REGTYPE
    archive = _tar_with([(info, b"pwned")], tmp_path / "evil.tar")
    destination = tmp_path / "dest"
    destination.mkdir()

    with tarfile.open(archive) as tar, pytest.raises(ValueError, match="refusing to extract"):
        _safe_extract(tar, destination)
    assert list(destination.iterdir()) == []
    assert not (tmp_path / "escaped.txt").exists()


@pytest.mark.parametrize("link_target", ["../../outside.txt", "/etc/passwd", "../sibling"])
def test_safe_extract_refuses_a_symlink_pointing_outside_the_destination(
    tmp_path: Path, link_target: str
) -> None:
    # A symlink whose own path is innocent but whose target escapes would turn a later write
    # inside the state dir into a write anywhere on the container filesystem.
    info = tarfile.TarInfo("innocent-looking-link")
    info.type = tarfile.SYMTYPE
    info.linkname = link_target
    archive = _tar_with([(info, None)], tmp_path / "evil-link.tar")
    destination = tmp_path / "dest"
    destination.mkdir()

    with tarfile.open(archive) as tar, pytest.raises(ValueError, match="pointing outside"):
        _safe_extract(tar, destination)
    assert list(destination.iterdir()) == []


def test_safe_extract_refuses_a_hard_link_pointing_outside_the_destination(
    tmp_path: Path,
) -> None:
    info = tarfile.TarInfo("innocent-looking-link")
    info.type = tarfile.LNKTYPE
    info.linkname = "../../outside.txt"
    archive = _tar_with([(info, None)], tmp_path / "evil-hardlink.tar")
    destination = tmp_path / "dest"
    destination.mkdir()

    with tarfile.open(archive) as tar, pytest.raises(ValueError, match="pointing outside"):
        _safe_extract(tar, destination)


def test_safe_extract_accepts_a_well_formed_archive(tmp_path: Path) -> None:
    source = tmp_path / "src"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "file.txt").write_text("ok")
    archive = tmp_path / "good.tar"
    with tarfile.open(archive, "w") as tar:
        tar.add(source, arcname=".")

    destination = tmp_path / "dest"
    destination.mkdir()
    with tarfile.open(archive) as tar:
        _safe_extract(tar, destination)
    assert (destination / "sub" / "file.txt").read_text() == "ok"


def test_safe_extract_accepts_a_relative_symlink_that_stays_inside(tmp_path: Path) -> None:
    payload = tarfile.TarInfo("real.txt")
    payload.type = tarfile.REGTYPE
    link = tarfile.TarInfo("alias.txt")
    link.type = tarfile.SYMTYPE
    link.linkname = "real.txt"
    archive = _tar_with([(payload, b"data"), (link, None)], tmp_path / "ok-link.tar")

    destination = tmp_path / "dest"
    destination.mkdir()
    with tarfile.open(archive) as tar:
        _safe_extract(tar, destination)
    assert (destination / "real.txt").read_text() == "data"
