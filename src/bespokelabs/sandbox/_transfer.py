"""Directory-transfer helpers shared by the sync and async Sandbox.

Backends expose only single-file primitives (``write_file`` /
``upload_file`` / ``read_file`` / ``download_file``) plus
``execute_command``.  These functions build *directory*-level transfer
on top of those primitives, so one implementation works across every
backend without per-backend code.

``upload_dir`` / ``download_dir`` move a whole tree to or from a *live*
sandbox.  By default they pack the tree into a single ``.tar.gz`` and
unpack it on the far side: one transfer that restores the directory
layout and the unix executable bits.  When ``tar`` is unavailable they
fall back to a file-by-file loop.  ``build_files_map`` serves the
different, pre-boot case of seeding ``Sandbox(files=...)`` before the
sandbox exists.

Paths are kept relative where the caller passes them relative, so they
resolve under the workdir on the local backend and under the home dir
on cloud backends.
"""

from __future__ import annotations

import errno
import fnmatch
import gzip
import io
import os
import shlex
import stat
import tarfile
import tempfile
import uuid
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath
from typing import Protocol

from bespokelabs.sandbox.exceptions import WorkspaceError
from bespokelabs.sandbox.types import SandboxResult

_METHODS = ("auto", "tar", "per_file")
_COPY_CHUNK_SIZE = 65536

# PEP 706 added the "data" extraction filter and exposed ``tarfile.data_filter``.
# It ships on 3.12+ and was backported to 3.8.17+, 3.9.17+, 3.10.12+, 3.11.4+ —
# so probe the attribute rather than the (major, minor) version, which would
# miss the patched 3.10 / 3.11 interpreters that *do* have the filter.
_HAS_DATA_FILTER = hasattr(tarfile, "data_filter")


class _Transferable(Protocol):
    """The slice of the Sandbox surface the transfer helpers rely on."""

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        ...

    def write_file(self, path: str, content: bytes | str) -> None:
        ...

    def upload_file(self, local_path: str, remote_path: str) -> None:
        ...

    def download_file(self, remote_path: str, local_path: str) -> None:
        ...


def _normalize_exclude(exclude: Iterable[str]) -> tuple[str, ...]:
    """Normalize *exclude* glob patterns, rejecting a bare string or bytes."""
    if isinstance(exclude, (str, bytes)):
        raise TypeError(
            "exclude must be an iterable of glob pattern strings, "
            f"got {type(exclude).__name__}"
        )
    return tuple(p.rstrip("/") for p in exclude if p.rstrip("/"))


def _is_excluded(rel_posix: str, patterns: tuple[str, ...]) -> bool:
    """Return True if *rel_posix* matches any glob pattern in *patterns*.

    Each pattern is matched case-sensitively with :func:`fnmatch.fnmatchcase`
    against both the full POSIX relative path (e.g. ``sub/secret.txt``) and
    each individual path segment / basename (e.g. ``.env``, ``*.pyc``,
    ``__pycache__``, ``.git``, ``node_modules``).
    """
    parts = PurePosixPath(rel_posix).parts
    for pattern in patterns:
        if fnmatch.fnmatchcase(rel_posix, pattern) or any(
            fnmatch.fnmatchcase(part, pattern) for part in parts
        ):
            return True
    return False


def _validate_limits(max_entries: int | None, max_bytes: int | None) -> None:
    """Validate optional download safety limits."""
    if max_entries is not None and (
        isinstance(max_entries, bool)
        or not isinstance(max_entries, int)
        or max_entries <= 0
    ):
        raise ValueError(
            f"max_entries must be a positive int, got {max_entries!r}"
        )
    if max_bytes is not None and (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or max_bytes < 0
    ):
        raise ValueError(
            f"max_bytes must be a non-negative int, got {max_bytes!r}"
        )


def _iter_files(
    local_dir: Path, exclude: tuple[str, ...] = ()
) -> Iterator[tuple[Path, str]]:
    """Yield ``(abs_local_path, relative_posix_path)`` for every regular file under *local_dir*.

    Symlinks are skipped — both symlinked files and symlinked directories.
    The walk therefore never follows a link out of *local_dir*, so a tree
    that happens to contain a symlink to ``/etc/passwd`` (or any other host
    path) cannot smuggle that file's contents into the sandbox.  Directories
    matching *exclude* are pruned in place so they are never traversed.
    Directories themselves are not yielded (empty dirs are skipped); the
    relative path uses forward slashes so it is identical on every host.
    """
    matches: list[tuple[Path, str]] = []
    # os.walk(followlinks=False) does not descend into symlinked directories;
    # prune them (and excluded dirs) from `dirs` as well so nothing *under*
    # them is considered, then drop symlinked or excluded file entries.
    for root, dirs, files in os.walk(local_dir, followlinks=False):
        rel_root = Path(root).relative_to(local_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if os.path.islink(os.path.join(root, d)):
                continue
            rel_dir = (rel_root / d).as_posix() if rel_root != Path(".") else d
            if exclude and _is_excluded(rel_dir, exclude):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for name in sorted(files):
            abs_path = Path(root) / name
            if abs_path.is_symlink():
                continue
            rel = abs_path.relative_to(local_dir).as_posix()
            if exclude and _is_excluded(rel, exclude):
                continue
            matches.append((abs_path, rel))
    matches.sort(key=lambda pair: pair[1])
    yield from matches


def _check_method(method: str) -> None:
    if method not in _METHODS:
        raise ValueError(f"method must be one of {_METHODS}, got {method!r}")


def _has_tar(sb: _Transferable) -> bool:
    """Return True if ``tar`` is on PATH inside the sandbox."""
    res = sb.execute_command(
        "sh", ["-c", "command -v tar >/dev/null 2>&1 && echo yes || echo no"]
    )
    return res.stdout.strip() == "yes"


def build_files_map(local_dir: str | Path, remote_dir: str) -> dict[str, bytes]:
    """Build a ``{remote_path: bytes}`` map for ``Sandbox(files=...)``.

    Use this to seed a directory tree *at creation* — the files land
    before preset setup commands run, so setup or an agent boots with
    them already in place.  For a live sandbox, prefer
    :meth:`Sandbox.upload_dir`.

    Note: ``files=`` writes go through ``write_file`` and do **not**
    preserve the unix executable bit; use ``upload_dir`` if that matters.
    Symlinks in the tree are skipped (links are never followed off-tree).
    """
    base = _normalize(local_dir, remote_dir)
    return {
        f"{base[1]}/{rel}": abs_path.read_bytes()
        for abs_path, rel in _iter_files(base[0])
    }


def upload_dir(
    sb: _Transferable,
    local_dir: str | Path,
    remote_dir: str,
    *,
    method: str = "auto",
    exclude: Iterable[str] = (),
    deterministic: bool = False,
) -> int:
    """Upload a local directory tree into a live sandbox; return the file count.

    See :meth:`Sandbox.upload_dir` for the user-facing contract.
    """
    _check_method(method)
    patterns = _normalize_exclude(exclude)
    src, base = _normalize(local_dir, remote_dir)
    files = list(_iter_files(src, exclude=patterns))
    if not files:
        return 0
    use_tar = method == "tar" or (method == "auto" and _has_tar(sb))
    if use_tar:
        return _upload_tar(sb, base, files, deterministic=deterministic)
    return _upload_per_file(sb, base, files)


def download_dir(
    sb: _Transferable,
    remote_dir: str,
    local_dir: str | Path,
    *,
    method: str = "auto",
    allow_links: bool = False,
    max_entries: int | None = None,
    max_bytes: int | None = None,
) -> int:
    """Download a directory tree out of a live sandbox; return the file count.

    See :meth:`Sandbox.download_dir` for the user-facing contract.
    """
    _check_method(method)
    _validate_limits(max_entries, max_bytes)
    base = remote_dir.rstrip("/")
    dest = Path(local_dir).expanduser()
    use_tar = method == "tar" or (method == "auto" and _has_tar(sb))
    if use_tar:
        return _download_tar(
            sb,
            base,
            dest,
            allow_links=allow_links,
            max_entries=max_entries,
            max_bytes=max_bytes,
        )
    return _download_per_file(
        sb, base, dest, max_entries=max_entries, max_bytes=max_bytes
    )


# -- internals ----------------------------------------------------------------


def _normalize(local_dir: str | Path, remote_dir: str) -> tuple[Path, str]:
    """Validate *local_dir* is a directory and strip a trailing slash off *remote_dir*."""
    src = Path(local_dir).expanduser()
    if not src.is_dir():
        raise NotADirectoryError(f"local_dir is not a directory: {src}")
    return src, remote_dir.rstrip("/")


def _upload_per_file(
    sb: _Transferable, base: str, files: list[tuple[Path, str]]
) -> int:
    """Upload each file with upload_file, then restore the executable bit.

    upload_file is bytes-only on several backends (it carries no mode), so any
    source file that is executable would land non-executable. The tar path gets
    this for free via tar; here we re-apply ``chmod +x`` in one command for the
    executable files, keeping the per-file fallback consistent with the tar path
    and the documented contract.  Files that vanish mid-walk are skipped.
    """
    exec_paths: list[str] = []
    uploaded = 0
    for abs_path, rel in files:
        remote = f"{base}/{rel}"
        try:
            is_exec = bool(abs_path.stat().st_mode & 0o111)
            sb.upload_file(str(abs_path), remote)
        except FileNotFoundError:
            continue
        uploaded += 1
        if is_exec:
            exec_paths.append(remote)
    if exec_paths:
        quoted = " ".join(shlex.quote(p) for p in exec_paths)
        res = sb.execute_command("sh", ["-c", f"chmod +x {quoted}"])
        if res.exit_code is not None and res.exit_code != 0:
            raise WorkspaceError(
                f"failed to restore executable bits after per-file upload (exit {res.exit_code})",
                backend=getattr(sb, "backend_name", None),
                op="upload_dir",
                context={"dest": base, "exit_code": res.exit_code},
            )
    return uploaded


def _upload_tar(
    sb: _Transferable,
    base: str,
    files: list[tuple[Path, str]],
    *,
    deterministic: bool = False,
) -> int:
    """Pack *files* into one gzipped tar, upload it, and extract it under *base*."""
    ordered = (
        sorted(files, key=lambda pair: pair[1]) if deterministic else files
    )
    open_flags = (
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    )
    buf = io.BytesIO()
    uploaded = 0
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=buf, mtime=0 if deterministic else None
    ) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for abs_path, rel in ordered:
                try:
                    fd = os.open(abs_path, open_flags)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOENT):
                        continue
                    raise
                try:
                    st = os.fstat(fd)
                except OSError as exc:
                    os.close(fd)
                    if exc.errno == errno.ENOENT:
                        continue
                    raise
                if not stat.S_ISREG(st.st_mode):
                    os.close(fd)
                    continue
                try:
                    fh = os.fdopen(fd, "rb")
                except BaseException:
                    os.close(fd)
                    raise
                try:
                    with fh:
                        info = tar.gettarinfo(fileobj=fh, arcname=rel)
                        if not info.isreg():
                            continue
                        if deterministic:
                            info.uid = 0
                            info.gid = 0
                            info.uname = ""
                            info.gname = ""
                            info.mtime = 0
                            info.mode = 0o755 if (info.mode & 0o111) else 0o644
                            info.pax_headers = {}
                        tar.addfile(info, fh)
                        uploaded += 1
                except FileNotFoundError:
                    continue
    if uploaded == 0:
        return 0

    archive = f".sbx_upload_{uuid.uuid4().hex}.tar.gz"
    sb.write_file(archive, buf.getvalue())
    qd, qa = shlex.quote(base), shlex.quote(archive)
    # Always remove the staged archive, then propagate the extract's exit code.
    script = (
        f"mkdir -p {qd} && tar -xzf {qa} -C {qd}; rc=$?; rm -f {qa}; exit $rc"
    )
    res = sb.execute_command("sh", ["-c", script])
    if res.exit_code is not None and res.exit_code != 0:
        raise WorkspaceError(
            f"tar extract failed (exit {res.exit_code}): {res.stderr.strip()}",
            backend=getattr(sb, "backend_name", None),
            op="upload_dir",
            context={"dest": base, "exit_code": res.exit_code},
        )
    return uploaded


def _download_tar(
    sb: _Transferable,
    base: str,
    dest: Path,
    *,
    allow_links: bool = False,
    max_entries: int | None = None,
    max_bytes: int | None = None,
) -> int:
    """Tar the remote tree, download the one archive, and extract it into *dest*."""
    archive = f".sbx_download_{uuid.uuid4().hex}.tar.gz"
    qd, qa = shlex.quote(base), shlex.quote(archive)
    res = sb.execute_command("sh", ["-c", f"tar -czf {qa} -C {qd} ."])
    if res.exit_code is not None and res.exit_code != 0:
        raise WorkspaceError(
            f"tar pack of '{base}' failed (exit {res.exit_code}): {res.stderr.strip()}",
            backend=getattr(sb, "backend_name", None),
            op="download_dir",
            context={"source": base, "exit_code": res.exit_code},
        )

    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sbx_dl_") as tmp:
        local_archive = os.path.join(tmp, "archive.tar.gz")
        sb.download_file(archive, local_archive)
        sb.execute_command("sh", ["-c", f"rm -f {qa}"])
        with tarfile.open(local_archive, "r:gz") as tar:
            members = [m for m in tar.getmembers() if m.isfile()]
            _safe_extract(
                tar,
                dest,
                allow_links=allow_links,
                max_entries=max_entries,
                max_bytes=max_bytes,
            )
    return len(members)


def _download_per_file(
    sb: _Transferable,
    base: str,
    dest: Path,
    *,
    max_entries: int | None = None,
    max_bytes: int | None = None,
) -> int:
    """Fallback: enumerate remote files with ``find`` and download each one."""
    res = sb.execute_command("sh", ["-c", f"find {shlex.quote(base)} -type f"])
    if res.exit_code is not None and res.exit_code != 0:
        raise WorkspaceError(
            f"listing '{base}' failed (exit {res.exit_code}): {res.stderr.strip()}",
            backend=getattr(sb, "backend_name", None),
            op="download_dir",
            context={"source": base, "exit_code": res.exit_code},
        )
    count = 0
    total_bytes = 0
    for line in res.stdout.splitlines():
        remote_path = line.strip()
        if not remote_path:
            continue
        if max_entries is not None and count + 1 > max_entries:
            raise WorkspaceError(
                f"download entry count exceeds max_entries={max_entries}",
                backend=getattr(sb, "backend_name", None),
                op="download_dir",
                context={"source": base, "max_entries": max_entries},
            )
        rel = remote_path[len(base) :].lstrip("/")
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        sb.download_file(remote_path, str(target))
        if max_bytes is not None:
            total_bytes += target.stat().st_size
            if total_bytes > max_bytes:
                target.unlink(missing_ok=True)
                raise WorkspaceError(
                    f"downloaded bytes exceed max_bytes={max_bytes}",
                    backend=getattr(sb, "backend_name", None),
                    op="download_dir",
                    context={"source": base, "max_bytes": max_bytes},
                )
        count += 1
    return count


def _safe_extract(
    tar: tarfile.TarFile,
    dest: Path,
    *,
    allow_links: bool = False,
    max_entries: int | None = None,
    max_bytes: int | None = None,
) -> None:
    """Extract *tar* into *dest*, refusing unsafe members and over-limit archives.

    By default (``allow_links=False``), symlinks and hardlinks are refused
    outright with :class:`WorkspaceError`.  When ``allow_links=True`` and the
    interpreter provides the PEP 706 ``data`` filter, links are validated by
    :func:`tarfile.data_filter` so they cannot escape *dest*.  On older
    interpreters without the filter, links and device/special members are
    always rejected.  Optional *max_entries* and *max_bytes* bound the total
    archive entry count and extracted byte count (checked both against headers
    and while streaming file contents).
    """
    _validate_limits(max_entries, max_bytes)
    dest_resolved = dest.resolve()
    members = tar.getmembers()
    if max_entries is not None and len(members) > max_entries:
        raise WorkspaceError(
            f"archive entry count {len(members)} exceeds max_entries={max_entries}",
            op="extract",
            context={"entries": len(members), "max_entries": max_entries},
        )

    validated: list[tuple[tarfile.TarInfo, tarfile.TarInfo]] = []
    declared_bytes = 0
    for member in members:
        if member.issym() or member.islnk():
            if not allow_links or not _HAS_DATA_FILTER:
                raise WorkspaceError(
                    f"refusing link member in archive: {member.name!r}",
                    op="extract",
                )
        if member.isdev() or member.isfifo():
            raise WorkspaceError(
                f"refusing device/special member in archive: {member.name!r}",
                op="extract",
            )
        if _HAS_DATA_FILTER:
            filtered = tarfile.data_filter(member, str(dest))
            if filtered is None:
                continue
        else:
            target = (dest_resolved / member.name).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise WorkspaceError(
                    f"refusing path-traversal in archive member: {member.name!r}",
                    op="extract",
                )
            filtered = member
        if filtered.isreg():
            if filtered.size < 0:
                raise WorkspaceError(
                    f"refusing archive member with negative size: {filtered.name!r}",
                    op="extract",
                )
            declared_bytes += filtered.size
            if max_bytes is not None and declared_bytes > max_bytes:
                raise WorkspaceError(
                    f"archive size exceeds max_bytes={max_bytes}",
                    op="extract",
                    context={"bytes": declared_bytes, "max_bytes": max_bytes},
                )
        validated.append((member, filtered))

    if max_bytes is None:
        raw_members = [member for member, _ in validated]
        if _HAS_DATA_FILTER:
            tar.extractall(dest, members=raw_members, filter="data")
        else:
            tar.extractall(dest, members=raw_members)
        return

    extracted_bytes = 0
    for member, filtered in validated:
        if filtered.isreg():
            target = (dest_resolved / filtered.name).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise WorkspaceError(
                    f"refusing path-traversal in archive member: {filtered.name!r}",
                    op="extract",
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                target.unlink()
            src_stream = tar.extractfile(member)
            if src_stream is None:
                target.touch()
            else:
                try:
                    with src_stream, open(target, "wb") as out_fh:
                        while True:
                            chunk = src_stream.read(_COPY_CHUNK_SIZE)
                            if not chunk:
                                break
                            extracted_bytes += len(chunk)
                            if extracted_bytes > max_bytes:
                                raise WorkspaceError(
                                    f"extracted archive bytes exceed max_bytes={max_bytes}",
                                    op="extract",
                                    context={
                                        "bytes": extracted_bytes,
                                        "max_bytes": max_bytes,
                                    },
                                )
                            out_fh.write(chunk)
                except WorkspaceError:
                    target.unlink(missing_ok=True)
                    raise
            try:
                os.chmod(target, filtered.mode)
            except OSError:
                pass
        elif _HAS_DATA_FILTER:
            tar.extract(member, dest, filter="data")
        else:
            tar.extract(member, dest)
