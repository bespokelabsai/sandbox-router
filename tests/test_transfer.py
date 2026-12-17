"""Tests for directory transfer: Sandbox.upload_dir / download_dir / build_files_map.

All run against the local backend, which needs no external services.
"""

from __future__ import annotations

import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandbox,
    Sandbox,
    WorkspaceError,
    _transfer,
    build_files_map,
)
from bespokelabs.sandbox.exceptions import SandboxError
from bespokelabs.sandbox.types import SandboxResult


def _make_tree(root: Path) -> Path:
    """Create a small tree with a nested dir and one executable file."""
    src = root / "skill"
    (src / "scripts").mkdir(parents=True)
    (src / "reference").mkdir(parents=True)
    (src / "SKILL.md").write_text("---\nname: demo\n---\n")
    greet = src / "scripts" / "greet.sh"
    greet.write_text("#!/usr/bin/env bash\necho hi\n")
    greet.chmod(0o755)
    (src / "reference" / "notes.md").write_text("notes\n")
    return src


class UploadDirTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.src = _make_tree(Path(self._tmp.name))

    def _assert_uploaded(
        self, sb: Sandbox, dest: str, *, expect_exec: bool
    ) -> None:
        listing = sb.execute_command(
            "sh", ["-c", f"find {dest} -type f | sort"]
        )
        rels = sorted(
            line[len(dest) :].lstrip("/")
            for line in listing.stdout.splitlines()
            if line.strip()
        )
        self.assertEqual(
            rels, ["SKILL.md", "reference/notes.md", "scripts/greet.sh"]
        )
        self.assertEqual(
            sb.read_file(f"{dest}/SKILL.md").decode(), "---\nname: demo\n---\n"
        )
        xbit = sb.execute_command(
            "sh",
            ["-c", f"test -x {dest}/scripts/greet.sh && echo yes || echo no"],
        )
        self.assertEqual(xbit.stdout.strip(), "yes" if expect_exec else "no")

    def test_upload_dir_tar_preserves_tree_and_exec_bit(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        n = sb.upload_dir(self.src, "dest/tar", method="tar")
        self.assertEqual(n, 3)
        self._assert_uploaded(sb, "dest/tar", expect_exec=True)

    def test_upload_dir_per_file_preserves_tree(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        n = sb.upload_dir(self.src, "dest/loop", method="per_file")
        self.assertEqual(n, 3)
        self._assert_uploaded(sb, "dest/loop", expect_exec=True)

    def test_upload_dir_auto_defaults_to_tar(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        n = sb.upload_dir(self.src, "dest/auto")
        self.assertEqual(n, 3)
        self._assert_uploaded(sb, "dest/auto", expect_exec=True)

    def test_trailing_slash_on_remote_dir_is_normalized(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        sb.upload_dir(self.src, "dest/slash/", method="tar")
        # No double-slash dir was created.
        self.assertEqual(
            sb.read_file("dest/slash/SKILL.md").decode().splitlines()[0], "---"
        )

    def test_empty_source_is_a_noop(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        empty = Path(self._tmp.name) / "empty"
        empty.mkdir()
        self.assertEqual(sb.upload_dir(empty, "dest/empty"), 0)

    def test_missing_source_raises(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        with self.assertRaises(NotADirectoryError):
            sb.upload_dir(Path(self._tmp.name) / "nope", "dest/x")

    def test_invalid_method_raises(self) -> None:
        sb = Sandbox("local")
        self.addCleanup(sb.destroy)
        with self.assertRaises(ValueError):
            sb.upload_dir(self.src, "dest/x", method="bogus")

    def test_upload_after_destroy_raises(self) -> None:
        sb = Sandbox("local")
        sb.destroy()
        with self.assertRaises(SandboxError):
            sb.upload_dir(self.src, "dest/x")


class DownloadDirTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.src = _make_tree(Path(self._tmp.name))

    def _roundtrip(self, method: str) -> None:
        out = Path(self._tmp.name) / f"out_{method}"
        with Sandbox("local") as sb:
            sb.upload_dir(self.src, "rt", method="tar")
            n = sb.download_dir("rt", out, method=method)
        rels = sorted(
            p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()
        )
        self.assertEqual(
            rels, ["SKILL.md", "reference/notes.md", "scripts/greet.sh"]
        )
        self.assertEqual(n, 3)
        self.assertEqual(
            (out / "reference" / "notes.md").read_text(), "notes\n"
        )

    def test_download_dir_tar_roundtrip(self) -> None:
        self._roundtrip("tar")
        # tar preserves the exec bit on the way back out.
        out = Path(self._tmp.name) / "out_tar"
        self.assertTrue(os.access(out / "scripts" / "greet.sh", os.X_OK))

    def test_download_dir_per_file_roundtrip(self) -> None:
        self._roundtrip("per_file")

    def test_download_creates_local_parent(self) -> None:
        with Sandbox("local") as sb:
            sb.upload_dir(self.src, "rt2", method="tar")
            nested = (
                Path(self._tmp.name) / "a" / "b" / "c"
            )  # does not exist yet
            n = sb.download_dir("rt2", nested, method="tar")
        self.assertEqual(n, 3)
        self.assertTrue((nested / "SKILL.md").is_file())


class BuildFilesMapTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.src = _make_tree(Path(self._tmp.name))

    def test_keys_and_bytes(self) -> None:
        fm = build_files_map(self.src, "remote/dir")
        self.assertEqual(
            sorted(fm),
            [
                "remote/dir/SKILL.md",
                "remote/dir/reference/notes.md",
                "remote/dir/scripts/greet.sh",
            ],
        )
        self.assertEqual(fm["remote/dir/reference/notes.md"], b"notes\n")

    def test_seeds_sandbox_at_creation(self) -> None:
        fm = build_files_map(self.src, "seeded")
        with Sandbox("local", files=fm) as sb:
            self.assertEqual(
                sb.read_file("seeded/SKILL.md").decode().splitlines()[0], "---"
            )

    def test_missing_source_raises(self) -> None:
        with self.assertRaises(NotADirectoryError):
            build_files_map(Path(self._tmp.name) / "nope", "remote")


class AsyncTransferTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_upload_download_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = _make_tree(Path(tmp))
            out = Path(tmp) / "out"
            async with await AsyncSandbox.create("local") as sb:
                n_up = await sb.upload_dir(src, "rt", method="tar")
                n_down = await sb.download_dir("rt", out, method="tar")
            self.assertEqual(n_up, 3)
            self.assertEqual(n_down, 3)
            self.assertTrue((out / "scripts" / "greet.sh").is_file())


class SymlinkSourceTests(unittest.TestCase):
    """A symlink in the source tree must never pull a host file into the sandbox."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        # A "secret" host file living OUTSIDE the directory being moved.
        self.secret = self.root / "secret.txt"
        self.secret.write_text("TOPSECRET")
        self.src = self.root / "src"
        self.src.mkdir()
        (self.src / "real.txt").write_text("ok")

    def test_iter_files_skips_symlinked_file(self) -> None:
        (self.src / "link.txt").symlink_to(self.secret)
        rels = [rel for _, rel in _transfer._iter_files(self.src)]
        self.assertEqual(rels, ["real.txt"])

    def test_iter_files_does_not_descend_symlinked_dir(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "host.txt").write_text("host-only")
        (self.src / "linkdir").symlink_to(outside, target_is_directory=True)
        rels = [rel for _, rel in _transfer._iter_files(self.src)]
        self.assertEqual(rels, ["real.txt"])

    def test_build_files_map_skips_symlink(self) -> None:
        (self.src / "link.txt").symlink_to(self.secret)
        fm = build_files_map(self.src, "remote")
        self.assertEqual(sorted(fm), ["remote/real.txt"])

    def test_upload_dir_does_not_smuggle_symlinked_file(self) -> None:
        (self.src / "link.txt").symlink_to(self.secret)
        for method in ("tar", "per_file"):
            with Sandbox("local") as sb:
                n = sb.upload_dir(self.src, f"d/{method}", method=method)
                listing = sb.execute_command(
                    "sh", ["-c", f"find d/{method} -type f | sort"]
                ).stdout
            self.assertEqual(n, 1, method)
            self.assertIn(f"d/{method}/real.txt", listing)
            self.assertNotIn("link.txt", listing)
            self.assertNotIn("secret", listing)


class SafeExtractTests(unittest.TestCase):
    """download_dir's local extraction must reject members that escape the destination."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.dest = self.root / "out"
        self.dest.mkdir()

    def _symlink_archive(self, linkname: str) -> Path:
        archive = self.root / "evil.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("evil")
            info.type = tarfile.SYMTYPE
            info.linkname = linkname
            tar.addfile(info)
        return archive

    def test_rejects_absolute_symlink_member(self) -> None:
        target = self.root / "pwned.txt"  # outside dest
        archive = self._symlink_archive(str(target))
        with tarfile.open(archive, "r:gz") as tar:
            with self.assertRaises((tarfile.TarError, WorkspaceError)):
                _transfer._safe_extract(tar, self.dest)
        self.assertFalse(target.exists())

    def test_rejects_parent_traversal_member(self) -> None:
        archive = self.root / "evil2.tar.gz"
        payload = b"x"
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("../escape.txt")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        with tarfile.open(archive, "r:gz") as tar:
            with self.assertRaises((tarfile.TarError, WorkspaceError)):
                _transfer._safe_extract(tar, self.dest)
        self.assertFalse((self.root / "escape.txt").exists())

    def test_manual_fallback_rejects_links_without_data_filter(self) -> None:
        # Force the pre-PEP-706 path (interpreters lacking tarfile.data_filter):
        # the manual policy must reject link members outright, even relative ones.
        archive = self._symlink_archive("anything")
        with mock.patch.object(_transfer, "_HAS_DATA_FILTER", False):
            with tarfile.open(archive, "r:gz") as tar:
                with self.assertRaises(WorkspaceError):
                    _transfer._safe_extract(tar, self.dest)

    def test_extracts_normal_members(self) -> None:
        archive = self.root / "good.tar.gz"
        payload = b"hello"
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("sub/file.txt")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        with tarfile.open(archive, "r:gz") as tar:
            _transfer._safe_extract(tar, self.dest)
        self.assertEqual((self.dest / "sub" / "file.txt").read_bytes(), payload)


class _UploadOnlySandbox:
    """A backend whose upload_file carries bytes only, without mode information.

    This matches several cloud backends and differs from the local backend's
    mode-preserving shutil.copy2 implementation.
    """

    backend_name = "fake"

    def __init__(self, exit_code: int = 0) -> None:
        self.uploaded: list[tuple[str, str]] = []
        self.commands: list[tuple[str, list | None]] = []
        self._exit_code = exit_code

    def upload_file(self, local: str, remote: str) -> None:
        self.uploaded.append((local, remote))

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        self.commands.append((command, args))
        return SandboxResult(
            stdout="",
            stderr="boom" if self._exit_code else "",
            exit_code=self._exit_code,
        )

    def write_file(
        self, path: str, content
    ) -> None:  # pragma: no cover - unused here
        pass

    def download_file(
        self, remote: str, local: str
    ) -> None:  # pragma: no cover - unused here
        pass


class UploadDirExecBitTests(unittest.TestCase):
    """The per-file fallback must restore executable bits on bytes-only backends."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.src = _make_tree(Path(self._tmp.name))  # scripts/greet.sh is 0o755

    def _chmod_cmds(self, sb: _UploadOnlySandbox) -> list[str]:
        return [
            args[1]
            for cmd, args in sb.commands
            if cmd == "sh" and args and "chmod +x" in args[1]
        ]

    def test_per_file_restores_exec_bit(self) -> None:
        sb = _UploadOnlySandbox()
        n = _transfer.upload_dir(sb, self.src, "dest", method="per_file")
        self.assertEqual(n, 3)
        self.assertEqual(len(sb.uploaded), 3)
        chmods = self._chmod_cmds(sb)
        self.assertEqual(len(chmods), 1, sb.commands)
        self.assertIn("dest/scripts/greet.sh", chmods[0])
        # Plain files are not made executable.
        self.assertNotIn("SKILL.md", chmods[0])
        self.assertNotIn("notes.md", chmods[0])

    def test_per_file_no_chmod_without_executables(self) -> None:
        plain = Path(self._tmp.name) / "plain"
        plain.mkdir()
        (plain / "a.txt").write_text("a")
        sb = _UploadOnlySandbox()
        _transfer.upload_dir(sb, plain, "dest", method="per_file")
        self.assertEqual(self._chmod_cmds(sb), [])

    def test_per_file_chmod_failure_raises_workspace_error(self) -> None:
        sb = _UploadOnlySandbox(exit_code=1)
        with self.assertRaises(WorkspaceError):
            _transfer.upload_dir(sb, self.src, "dest", method="per_file")


class _ArchiveCaptureSandbox(_UploadOnlySandbox):
    """Fake sandbox that records raw uploaded archives for byte-level inspection."""

    def __init__(self) -> None:
        super().__init__()
        self.archives: list[bytes] = []

    def write_file(self, path: str, content) -> None:
        self.archives.append(
            content if isinstance(content, bytes) else content.encode()
        )


class UploadDirSafetyTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_exclude_patterns_and_trailing_slash(self) -> None:
        src = self.root / "proj"
        (src / "sub").mkdir(parents=True)
        (src / "other" / "sub").mkdir(parents=True)
        (src / "__pycache__").mkdir()
        (src / ".git" / "objects").mkdir(parents=True)
        (src / "web" / "node_modules" / "pkg").mkdir(parents=True)

        (src / "app.py").write_text("print(1)\n")
        (src / "app.pyc").write_bytes(b"\x00")
        (src / ".env").write_text("SECRET=1\n")
        (src / "sub" / ".env").write_text("SECRET=2\n")
        (src / "sub" / "secret.txt").write_text("nope\n")
        (src / "sub" / "keep.txt").write_text("ok\n")
        (src / "other" / "sub" / "secret.txt").write_text("keep-nested\n")
        (src / "__pycache__" / "app.cpython.pyc").write_bytes(b"\x00")
        (src / ".git" / "objects" / "ab").write_bytes(b"\x01")
        (src / "web" / "node_modules" / "pkg" / "index.js").write_text("")

        patterns = (
            ".env",
            "*.pyc",
            "__pycache__",
            ".git",
            "node_modules/",
            "sub/secret.txt",
        )
        expected = ["app.py", "other/sub/secret.txt", "sub/keep.txt"]

        for method in ("tar", "per_file"):
            with Sandbox("local") as sb:
                n = sb.upload_dir(
                    src, f"out_{method}", method=method, exclude=patterns
                )
                listing = sb.execute_command(
                    "sh", ["-c", f"find out_{method} -type f | sort"]
                ).stdout
            rels = [
                line[len(f"out_{method}") :].lstrip("/")
                for line in listing.splitlines()
                if line.strip()
            ]
            self.assertEqual(n, 3, method)
            self.assertEqual(rels, expected, method)

    def test_exclude_prunes_directories_without_traversing(self) -> None:
        src = self.root / "prune"
        (src / "keep").mkdir(parents=True)
        (src / "node_modules" / "deep").mkdir(parents=True)
        (src / "keep" / "a.txt").write_text("a")
        (src / "node_modules" / "deep" / "b.js").write_text("b")

        visited: list[str] = []
        real_walk = os.walk

        def tracking_walk(top, *args, **kwargs):
            for entry in real_walk(top, *args, **kwargs):
                visited.append(entry[0])
                yield entry

        with mock.patch("os.walk", side_effect=tracking_walk):
            rels = [
                rel
                for _, rel in _transfer._iter_files(
                    src, exclude=("node_modules",)
                )
            ]
        self.assertEqual(rels, ["keep/a.txt"])
        self.assertFalse(any("node_modules" in path for path in visited))

    def test_exclude_rejects_bare_string(self) -> None:
        src = self.root / "bare"
        src.mkdir()
        sb = _ArchiveCaptureSandbox()
        with self.assertRaises(TypeError):
            _transfer.upload_dir(sb, src, "dest", method="tar", exclude="*.pyc")

    def test_deterministic_tar_is_byte_identical_across_mtimes_and_modes(
        self,
    ) -> None:
        src = self.root / "det"
        (src / "bin").mkdir(parents=True)
        plain = src / "data.txt"
        script = src / "bin" / "run.sh"
        plain.write_text("hello\n")
        script.write_text("#!/bin/sh\necho hi\n")

        plain.chmod(0o640)
        script.chmod(0o750)
        os.utime(plain, (1_600_000_000, 1_600_000_000))
        os.utime(script, (1_600_000_100, 1_600_000_100))

        sb1 = _ArchiveCaptureSandbox()
        _transfer.upload_dir(sb1, src, "dest", method="tar", deterministic=True)

        # Mutate timestamps and minor mode bits while keeping content & exec bit.
        plain.chmod(0o644)
        script.chmod(0o755)
        os.utime(plain, (1_700_000_000, 1_700_000_000))
        os.utime(script, (1_700_000_500, 1_700_000_500))

        sb2 = _ArchiveCaptureSandbox()
        _transfer.upload_dir(sb2, src, "dest", method="tar", deterministic=True)

        self.assertEqual(len(sb1.archives), 1)
        self.assertEqual(sb1.archives[0], sb2.archives[0])

        with tarfile.open(
            fileobj=io.BytesIO(sb1.archives[0]), mode="r:gz"
        ) as tar:
            members = tar.getmembers()
            self.assertEqual(
                [m.name for m in members], ["bin/run.sh", "data.txt"]
            )
            for member in members:
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.pax_headers, {})
            self.assertEqual(members[0].mode, 0o755)
            self.assertEqual(members[1].mode, 0o644)

    def test_upload_tar_skips_vanishing_file(self) -> None:
        src = self.root / "vanish_tar"
        src.mkdir()
        keep = src / "keep.txt"
        gone = src / "gone.txt"
        keep.write_text("stay")
        gone.write_text("bye")

        real_os_open = os.open

        def flaky_open(path, *args, **kwargs):
            if Path(path) == gone:
                raise FileNotFoundError(path)
            return real_os_open(path, *args, **kwargs)

        sb = _ArchiveCaptureSandbox()
        with mock.patch("os.open", side_effect=flaky_open):
            n = _transfer.upload_dir(sb, src, "dest", method="tar")
        self.assertEqual(n, 1)
        with tarfile.open(
            fileobj=io.BytesIO(sb.archives[0]), mode="r:gz"
        ) as tar:
            self.assertEqual([m.name for m in tar.getmembers()], ["keep.txt"])

    def test_upload_tar_skips_symlink_swap_toctou(self) -> None:
        outside = self.root / "outside_secret.txt"
        outside.write_text("TOPSECRET")
        src = self.root / "toctou"
        src.mkdir()
        keep = src / "keep.txt"
        swapped = src / "swapped.txt"
        keep.write_text("ok")
        swapped.symlink_to(outside)

        sb = _ArchiveCaptureSandbox()
        n = _transfer._upload_tar(
            sb, "dest", [(keep, "keep.txt"), (swapped, "swapped.txt")]
        )
        self.assertEqual(n, 1)
        with tarfile.open(
            fileobj=io.BytesIO(sb.archives[0]), mode="r:gz"
        ) as tar:
            self.assertEqual([m.name for m in tar.getmembers()], ["keep.txt"])

    def test_upload_tar_returns_zero_when_all_files_vanish(self) -> None:
        src = self.root / "vanish_all"
        src.mkdir()
        gone = src / "gone.txt"
        gone.write_text("bye")

        sb = _ArchiveCaptureSandbox()
        with mock.patch("os.open", side_effect=FileNotFoundError(gone)):
            n = _transfer.upload_dir(sb, src, "dest", method="tar")
        self.assertEqual(n, 0)
        self.assertEqual(sb.archives, [])

    def test_upload_per_file_skips_vanishing_file(self) -> None:
        src = self.root / "vanish_pf"
        src.mkdir()
        keep = src / "keep.txt"
        gone = src / "gone.txt"
        keep.write_text("stay")
        gone.write_text("bye")

        class _FlakyUploadSandbox(_UploadOnlySandbox):

            def upload_file(self, local: str, remote: str) -> None:
                if Path(local) == gone:
                    raise FileNotFoundError(local)
                super().upload_file(local, remote)

        sb = _FlakyUploadSandbox()
        n = _transfer.upload_dir(sb, src, "dest", method="per_file")
        self.assertEqual(n, 1)
        self.assertEqual(sb.uploaded, [(str(keep), "dest/keep.txt")])


class DownloadDirSafetyTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.dest = self.root / "out"
        self.dest.mkdir()

    def _build_archive(
        self, entries: list[tuple[tarfile.TarInfo, bytes | None]]
    ) -> Path:
        archive = self.root / "test.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for info, data in entries:
                if data is not None:
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                else:
                    tar.addfile(info)
        return archive

    def test_rejects_in_tree_symlink_and_hardlink_by_default(self) -> None:
        target = tarfile.TarInfo("target.txt")
        sym = tarfile.TarInfo("sym.txt")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "target.txt"
        archive_sym = self._build_archive([(target, b"hi"), (sym, None)])

        with tarfile.open(archive_sym, "r:gz") as tar:
            with self.assertRaises(WorkspaceError):
                _transfer._safe_extract(tar, self.dest)

        lnk = tarfile.TarInfo("lnk.txt")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "target.txt"
        archive_lnk = self._build_archive([(target, b"hi"), (lnk, None)])

        with tarfile.open(archive_lnk, "r:gz") as tar:
            with self.assertRaises(WorkspaceError):
                _transfer._safe_extract(tar, self.dest)

    def test_allows_in_tree_links_when_enabled_and_blocks_escaping_links(
        self,
    ) -> None:
        target = tarfile.TarInfo("target.txt")
        sym = tarfile.TarInfo("sym.txt")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "target.txt"
        lnk = tarfile.TarInfo("lnk.txt")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "target.txt"
        archive = self._build_archive(
            [(target, b"hi"), (sym, None), (lnk, None)]
        )

        with tarfile.open(archive, "r:gz") as tar:
            if hasattr(tarfile, "data_filter"):
                _transfer._safe_extract(tar, self.dest, allow_links=True)
            else:
                with self.assertRaises(WorkspaceError):
                    _transfer._safe_extract(tar, self.dest, allow_links=True)
        if hasattr(tarfile, "data_filter"):
            self.assertTrue((self.dest / "sym.txt").is_symlink())
            self.assertEqual((self.dest / "sym.txt").read_bytes(), b"hi")
            self.assertEqual((self.dest / "lnk.txt").read_bytes(), b"hi")

        # Escaping symlink is still rejected even when allow_links=True.
        esc_dest = self.root / "out_esc"
        esc_dest.mkdir()
        esc_sym = tarfile.TarInfo("escape")
        esc_sym.type = tarfile.SYMTYPE
        esc_sym.linkname = "../outside.txt"
        esc_archive = self._build_archive([(esc_sym, None)])
        with tarfile.open(esc_archive, "r:gz") as tar:
            with self.assertRaises((tarfile.TarError, WorkspaceError)):
                _transfer._safe_extract(tar, esc_dest, allow_links=True)

    def test_download_dir_rejects_symlink_by_default_and_allows_when_enabled(
        self,
    ) -> None:
        with Sandbox("local") as sb:
            sb.execute_command(
                "sh",
                [
                    "-c",
                    "mkdir -p src && echo ok > src/a.txt && ln -s a.txt src/b.txt",
                ],
            )
            with self.assertRaises(WorkspaceError):
                sb.download_dir("src", self.root / "dl_blocked", method="tar")
            if hasattr(tarfile, "data_filter"):
                n = sb.download_dir(
                    "src", self.root / "dl_ok", method="tar", allow_links=True
                )
                self.assertEqual(n, 1)
                self.assertTrue((self.root / "dl_ok" / "b.txt").is_symlink())
            else:
                with self.assertRaises(WorkspaceError):
                    sb.download_dir(
                        "src",
                        self.root / "dl_ok",
                        method="tar",
                        allow_links=True,
                    )

    def test_max_entries_enforced(self) -> None:
        archive = self._build_archive(
            [
                (tarfile.TarInfo("a.txt"), b"1"),
                (tarfile.TarInfo("b.txt"), b"2"),
                (tarfile.TarInfo("c.txt"), b"3"),
            ]
        )
        with tarfile.open(archive, "r:gz") as tar:
            with self.assertRaises(WorkspaceError):
                _transfer._safe_extract(tar, self.dest, max_entries=2)
        with tarfile.open(archive, "r:gz") as tar:
            _transfer._safe_extract(tar, self.dest, max_entries=3)
        self.assertTrue((self.dest / "c.txt").is_file())

    def test_max_bytes_header_and_zero_and_exec_bit(self) -> None:
        script = tarfile.TarInfo("run.sh")
        script.mode = 0o755
        archive = self._build_archive(
            [(tarfile.TarInfo("a.txt"), b"123"), (script, b"45")]
        )
        with tarfile.open(archive, "r:gz") as tar:
            with self.assertRaises(WorkspaceError):
                _transfer._safe_extract(tar, self.dest, max_bytes=4)
        with tarfile.open(archive, "r:gz") as tar:
            _transfer._safe_extract(tar, self.dest, max_bytes=5)
        self.assertEqual((self.dest / "a.txt").read_bytes(), b"123")
        self.assertTrue(os.access(self.dest / "run.sh", os.X_OK))

        # max_bytes=0 permits empty files and rejects non-empty ones.
        empty_dest = self.root / "empty_out"
        empty_dest.mkdir()
        empty_archive = self._build_archive([(tarfile.TarInfo("e.txt"), b"")])
        with tarfile.open(empty_archive, "r:gz") as tar:
            _transfer._safe_extract(tar, empty_dest, max_bytes=0)
        self.assertEqual((empty_dest / "e.txt").read_bytes(), b"")

        nonempty_archive = self._build_archive(
            [(tarfile.TarInfo("x.txt"), b"a")]
        )
        with tarfile.open(nonempty_archive, "r:gz") as tar:
            with self.assertRaises(WorkspaceError):
                _transfer._safe_extract(tar, empty_dest, max_bytes=0)

    def test_max_bytes_streaming_check_catches_underreported_header(
        self,
    ) -> None:
        info = tarfile.TarInfo("lie.txt")
        archive = self._build_archive([(info, b"12")])
        with tarfile.open(archive, "r:gz") as tar:
            with mock.patch.object(
                tar, "extractfile", return_value=io.BytesIO(b"1234567890")
            ):
                with self.assertRaises(WorkspaceError):
                    _transfer._safe_extract(tar, self.dest, max_bytes=5)
        self.assertFalse((self.dest / "lie.txt").exists())

    def test_invalid_limits_raise_value_error(self) -> None:
        for bad in (0, -1, True, False, 1.5):
            with self.assertRaises(ValueError):
                _transfer._validate_limits(bad, None)  # type: ignore[arg-type]
        for bad in (-1, True, False, 1.5):
            with self.assertRaises(ValueError):
                _transfer._validate_limits(None, bad)  # type: ignore[arg-type]

    def test_per_file_download_enforces_limits(self) -> None:
        with Sandbox("local") as sb:
            sb.execute_command(
                "sh",
                [
                    "-c",
                    "mkdir -p pf && printf '1234' > pf/a.txt && printf '5678' > pf/b.txt",
                ],
            )
            with self.assertRaises(WorkspaceError):
                sb.download_dir(
                    "pf", self.root / "pf_e", method="per_file", max_entries=1
                )
            with self.assertRaises(WorkspaceError):
                sb.download_dir(
                    "pf", self.root / "pf_b", method="per_file", max_bytes=5
                )
            n = sb.download_dir(
                "pf",
                self.root / "pf_ok",
                method="per_file",
                max_entries=2,
                max_bytes=8,
            )
        self.assertEqual(n, 2)


class AsyncTransferSafetyForwardingTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_forwards_safety_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "keep.txt").write_text("hi")
            (src / ".env").write_text("SECRET=1")
            out = root / "out"
            async with await AsyncSandbox.create("local") as sb:
                with (
                    mock.patch.object(
                        sb._sandbox, "upload_dir", wraps=sb._sandbox.upload_dir
                    ) as mock_up,
                    mock.patch.object(
                        sb._sandbox,
                        "download_dir",
                        wraps=sb._sandbox.download_dir,
                    ) as mock_down,
                ):
                    n_up = await sb.upload_dir(
                        src,
                        "rt",
                        method="tar",
                        exclude=[".env"],
                        deterministic=True,
                    )
                    n_down = await sb.download_dir(
                        "rt",
                        out,
                        method="tar",
                        allow_links=True,
                        max_entries=10,
                        max_bytes=1024,
                    )
                mock_up.assert_called_once_with(
                    src,
                    "rt",
                    method="tar",
                    exclude=(".env",),
                    deterministic=True,
                )
                mock_down.assert_called_once_with(
                    "rt",
                    out,
                    method="tar",
                    allow_links=True,
                    max_entries=10,
                    max_bytes=1024,
                )
                with self.assertRaises(TypeError):
                    await sb.upload_dir(src, "rt2", exclude="*.pyc")
                with self.assertRaises(WorkspaceError):
                    await sb.download_dir(
                        "rt", root / "out_tiny", method="tar", max_bytes=1
                    )
            self.assertEqual(n_up, 1)
            self.assertEqual(n_down, 1)
            self.assertFalse((out / ".env").exists())


if __name__ == "__main__":
    unittest.main()
