"""``node_modules/.bin`` CLI links survive the builder as shim scripts, so the verifier's
``npm test`` can run a test script like ``"test": "mocha"`` (dvws-node: ``mocha: not found``)."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from ono.executor._builder import _strip_node_modules_symlinks
from ono.executor.archive import pack_workspace, validate_archive

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _node_modules(tmp_path: Path) -> Path:
    nm = tmp_path / "site" / "node_modules"
    (nm / "cli-pkg" / "bin").mkdir(parents=True)
    (nm / "cli-pkg" / "bin" / "cli.js").write_text(
        "#!/usr/bin/env node\nconsole.log('cli ran ' + process.argv.slice(2).join(' '));\n"
    )
    (nm / "sh-pkg").mkdir()
    script = nm / "sh-pkg" / "run.sh"
    script.write_text('#!/bin/sh\necho "sh ran $1"\n')
    script.chmod(0o755)
    (nm / "nested" / "node_modules" / ".bin").mkdir(parents=True)
    (nm / "nested" / "node_modules" / ".bin" / "x").symlink_to("../../../cli-pkg/bin/cli.js")
    (tmp_path / "outside.js").write_text("console.log('escaped')\n")
    bin_dir = nm / ".bin"
    bin_dir.mkdir()
    (bin_dir / "cli").symlink_to("../cli-pkg/bin/cli.js")
    (bin_dir / "shtool").symlink_to("../sh-pkg/run.sh")
    (bin_dir / "escape").symlink_to("../../../outside.js")
    (bin_dir / "dangling").symlink_to("../missing/bin.js")
    return nm


def test_bin_links_become_executable_shims_and_nothing_else_survives(tmp_path: Path) -> None:
    nm = _node_modules(tmp_path)
    _strip_node_modules_symlinks(str(nm))

    links = [p for p in nm.rglob("*") if p.is_symlink()]
    assert links == []
    assert sorted(p.name for p in (nm / ".bin").iterdir()) == ["cli", "shtool"]
    assert not (nm / "nested" / "node_modules" / ".bin").exists()
    cli = nm / ".bin" / "cli"
    assert cli.stat().st_mode & 0o777 == 0o755
    assert cli.read_text() == (
        '#!/bin/sh\nd=$(dirname "$0")\nexec node "$d/../cli-pkg/bin/cli.js" "$@"\n'
    )
    assert 'exec "$d/../sh-pkg/run.sh" "$@"' in (nm / ".bin" / "shtool").read_text()


@needs_node
def test_shims_run_after_the_archive_moves_them_elsewhere(tmp_path: Path) -> None:
    """Packed and re-extracted under another root (as into the jail's /deps): the shims keep
    their exec bit, pass the archive's no-symlink check, and run via PATH like npm does."""
    nm = _node_modules(tmp_path)
    _strip_node_modules_symlinks(str(nm))
    data = pack_workspace(nm.parent, max_bytes=10_000_000)
    validate_archive(data, max_bytes=10_000_000)
    deps = tmp_path / "deps"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(deps, filter="data")

    env = {**os.environ, "PATH": f"{deps}/node_modules/.bin:{os.environ['PATH']}"}
    out = subprocess.run(
        "cli a 'b c' && shtool x", shell=True, env=env, capture_output=True, text=True, cwd=tmp_path
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ["cli ran a b c", "sh ran x"]


def test_unsafe_names_are_dropped_not_interpolated(tmp_path: Path) -> None:
    nm = tmp_path / "node_modules"
    (nm / 'we"ird').mkdir(parents=True)
    (nm / 'we"ird' / "cli.js").write_text("#!/usr/bin/env node\n")
    (nm / ".bin").mkdir()
    (nm / ".bin" / "q").symlink_to('../we"ird/cli.js')
    (nm / ".bin" / "$(id)").symlink_to('../we"ird/cli.js')
    _strip_node_modules_symlinks(str(nm))
    assert list((nm / ".bin").iterdir()) == []
