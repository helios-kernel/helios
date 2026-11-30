"""The baseline worktree shares what must not differ between the columns."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from helios_bench import baseline


def test_the_baseline_worktree_reads_the_candidates_profile_store(tmp_path, monkeypatch):
    """Both x86-64 release kernels of a pairing read one profile record
    (#321): the worktree's store is a link to the candidate's, never a
    fetch of its own."""
    candidate = tmp_path / "candidate"
    (candidate / baseline.PROFILE_STORE).mkdir(parents=True)
    (candidate / baseline.PROFILE_STORE / "fetched.json").write_text("{}\n")
    monkeypatch.setattr(baseline, "REPO_ROOT", candidate)
    monkeypatch.setattr(baseline, "WORKTREES", candidate / "target" / "perf-baselines" / "worktrees")
    sha = "081e6f4c56aed629b0a09e6dc48e6a96e9c5719a"
    checkout = tmp_path / f"candidate-baseline-{sha[:12]}"
    checkout.mkdir(parents=True)
    baseline.link_build_dir(sha, checkout)

    baseline.link_profile_store(checkout)

    store = checkout / baseline.PROFILE_STORE
    assert store.is_symlink()
    assert store.readlink() == candidate / baseline.PROFILE_STORE
    assert (store / "fetched.json").read_text() == "{}\n"
    # The store link lives in the cached build directory, reached
    # through the checkout's `target/` link.
    assert (baseline.build_dir(sha) / "profiles").is_symlink()
    # Preparing the same worktree again keeps the link rather than refusing it.
    baseline.link_profile_store(checkout)
    assert store.readlink() == candidate / baseline.PROFILE_STORE


def test_a_real_store_in_the_worktree_is_refused_rather_than_replaced(tmp_path, monkeypatch):
    candidate = tmp_path / "candidate"
    (candidate / baseline.PROFILE_STORE).mkdir(parents=True)
    monkeypatch.setattr(baseline, "REPO_ROOT", candidate)
    monkeypatch.setattr(baseline, "WORKTREES", candidate / "target" / "perf-baselines" / "worktrees")
    sha = "081e6f4c56aed629b0a09e6dc48e6a96e9c5719a"
    checkout = tmp_path / f"candidate-baseline-{sha[:12]}"
    checkout.mkdir(parents=True)
    baseline.link_build_dir(sha, checkout)
    own_store = checkout / baseline.PROFILE_STORE
    own_store.mkdir(parents=True)

    try:
        baseline.link_profile_store(checkout)
    except SystemExit as refused:
        assert str(own_store) in str(refused)
    else:
        raise AssertionError("a store the worktree fetched itself is not silently replaced")
    assert Path(own_store).is_dir() and not own_store.is_symlink()


def git(*arguments: str, cwd: Path) -> str:
    return subprocess.run(
        ["git", *arguments], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout.strip()


BASE_FORK = "2fb47b20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CANDIDATE_FORK = "3f143bacbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def pin_wasmtime(root: Path, revision: str) -> None:
    """Writes the Wasmtime git lock entry the way `Cargo.lock` records it."""
    lockfile = root / baseline.CARGO_LOCK
    lockfile.write_text(
        "version = 4\n\n"
        "[[package]]\n"
        'name = "wasmtime"\n'
        'version = "52.0.0-dev"\n'
        f'source = "git+https://github.com/helios-kernel/wasmtime?branch=helios%2Fsync-main-52-2026-11#{revision}"\n'
    )


def repository_with_two_commits(root: Path, candidate_fork: str = BASE_FORK) -> tuple[str, str]:
    """A base and a candidate commit; the candidate moves the fork pin
    to `candidate_fork` when that differs from the base's."""
    root.mkdir()
    git("init", "-q", "-b", "main", cwd=root)
    git("config", "user.email", "bench@helios.test", cwd=root)
    git("config", "user.name", "bench", cwd=root)
    git("config", "commit.gpgsign", "false", cwd=root)
    (root / "a.txt").write_text("base\n")
    pin_wasmtime(root, BASE_FORK)
    git("add", "-A", cwd=root)
    git("commit", "-q", "-m", "base", cwd=root)
    base = git("rev-parse", "HEAD", cwd=root)
    (root / "a.txt").write_text("candidate\n")
    pin_wasmtime(root, candidate_fork)
    git("commit", "-q", "-am", "candidate", cwd=root)
    return base, git("rev-parse", "HEAD", cwd=root)


def test_the_baseline_checkout_is_the_candidates_sibling(tmp_path, monkeypatch):
    """The baseline worktree sits beside the candidate and needs no sibling
    `../wasmtime` checkout: Cargo resolves each commit's Wasmtime git
    dependency directly from its own `Cargo.lock`."""
    repo = tmp_path / "helios"
    base, _candidate = repository_with_two_commits(repo)
    monkeypatch.setattr(baseline, "REPO_ROOT", repo)
    monkeypatch.setattr(baseline, "WORKTREES", repo / "target" / "perf-baselines" / "worktrees")
    (repo / baseline.ARTIFACTS).mkdir()
    (repo / baseline.ARTIFACTS / "python3-root").mkdir()

    resolved = baseline.resolve(base)
    checkout = baseline.prepare(resolved)

    assert checkout == resolved.worktree
    assert checkout.parent == repo.parent
    assert checkout.name == f"helios-baseline-{base[:12]}"
    assert not checkout.is_symlink()
    assert not any(part.is_symlink() for part in [checkout, *checkout.parents])
    assert git("rev-parse", "HEAD", cwd=checkout) == base
    assert (checkout / "target").is_symlink()
    assert (checkout / "target").readlink() == baseline.build_dir(base)
    assert (checkout / baseline.ARTIFACTS / "python3-root").is_symlink()


def test_a_baseline_pinning_another_fork_resolves_its_own_lock_entry(tmp_path, monkeypatch):
    """A baseline commit whose `Cargo.lock` locks another Wasmtime revision
    records that revision without requiring a sibling `../wasmtime` tree."""
    repo = tmp_path / "helios"
    base, _candidate = repository_with_two_commits(repo, candidate_fork=CANDIDATE_FORK)
    monkeypatch.setattr(baseline, "REPO_ROOT", repo)
    monkeypatch.setattr(baseline, "WORKTREES", repo / "target" / "perf-baselines" / "worktrees")
    (repo / baseline.ARTIFACTS).mkdir()

    resolved = baseline.resolve(base)

    assert resolved.wasmtime == baseline.WasmtimePin(repository="helios-kernel/wasmtime", revision=BASE_FORK)
    assert resolved.worktree == tmp_path / f"helios-baseline-{base[:12]}"
    checkout = baseline.prepare(resolved)
    assert git("rev-parse", "HEAD", cwd=checkout) == base


def test_the_fork_a_commit_pins_is_read_from_that_commit(tmp_path, monkeypatch):
    repo = tmp_path / "helios"
    base, candidate = repository_with_two_commits(repo, candidate_fork=CANDIDATE_FORK)
    monkeypatch.setattr(baseline, "REPO_ROOT", repo)

    assert baseline.pinned_wasmtime(base).revision == BASE_FORK
    assert baseline.pinned_wasmtime(candidate).revision == CANDIDATE_FORK


def test_a_cached_build_directory_is_reused_by_a_fresh_checkout(tmp_path, monkeypatch):
    """The runner cache brings `target/` back — the baseline's warm build
    directory under it included — into a job whose repository never
    registered the previous run's checkout (#328). The checkout is
    recreated at the baseline commit and its `target/` link lands on the
    build the cache carried, which is what made caching it worthwhile."""
    repo = tmp_path / "helios"
    base, _candidate = repository_with_two_commits(repo)
    monkeypatch.setattr(baseline, "REPO_ROOT", repo)
    monkeypatch.setattr(baseline, "WORKTREES", repo / "target" / "perf-baselines" / "worktrees")

    checkout = baseline.resolve(base).worktree
    baseline.ensure_worktree(base, checkout)
    baseline.link_build_dir(base, checkout)
    assert git("rev-parse", "HEAD", cwd=checkout) == base
    warm = checkout / "target" / "x86_64-unknown-none" / "release" / "helios"
    warm.parent.mkdir(parents=True)
    warm.write_bytes(b"warm kernel")

    # A fresh runner: the checkout is gone and so is its registration;
    # the cache restored `target/` with the build directory in it.
    shutil.rmtree(checkout)
    for registration in (repo / ".git" / "worktrees").iterdir():
        for entry in sorted(registration.rglob("*"), reverse=True):
            entry.unlink() if entry.is_file() else entry.rmdir()
        registration.rmdir()
    cached = baseline.build_dir(base) / "x86_64-unknown-none" / "release" / "helios"
    assert cached.read_bytes() == b"warm kernel"

    again = baseline.ensure_worktree(base, checkout)
    baseline.link_build_dir(base, checkout)

    assert again == checkout
    assert git("rev-parse", "HEAD", cwd=checkout) == base
    assert git("rev-parse", "--show-toplevel", cwd=checkout) == str(checkout.resolve())
    assert warm.read_bytes() == b"warm kernel", "the build the cache carried is still there"
    assert (checkout / "a.txt").read_text() == "base\n"


def test_a_directory_this_repository_did_not_register_is_never_touched(tmp_path, monkeypatch):
    """The checkout path is beside the candidate, outside the repository.
    Whatever is there that this repository does not list as its worktree
    — a repository of someone else's, which would answer
    `--show-toplevel` with itself, or a plain file — stops the run naming
    the path and is left exactly as found (§9)."""
    repo = tmp_path / "helios"
    base, _candidate = repository_with_two_commits(repo)
    monkeypatch.setattr(baseline, "REPO_ROOT", repo)
    monkeypatch.setattr(baseline, "WORKTREES", repo / "target" / "perf-baselines" / "worktrees")
    other = baseline.resolve(base).worktree
    git("init", "-q", str(other), cwd=tmp_path)
    (other / "theirs.txt").write_text("not ours\n")

    with pytest.raises(SystemExit, match=str(other)):
        baseline.ensure_worktree(base, other)
    assert (other / "theirs.txt").read_text() == "not ours\n"

    shutil.rmtree(other)
    other.write_text("a file\n")
    with pytest.raises(SystemExit, match=str(other)):
        baseline.ensure_worktree(base, other)
    assert other.read_text() == "a file\n"


def test_a_registered_worktree_at_another_commit_is_still_refused(tmp_path, monkeypatch):
    repo = tmp_path / "helios"
    base, candidate = repository_with_two_commits(repo)
    monkeypatch.setattr(baseline, "REPO_ROOT", repo)
    monkeypatch.setattr(baseline, "WORKTREES", repo / "target" / "perf-baselines" / "worktrees")
    checkout = baseline.ensure_worktree(base, baseline.resolve(base).worktree)
    git("checkout", "-q", "--detach", candidate, cwd=checkout)

    try:
        baseline.ensure_worktree(base, checkout)
    except SystemExit as refused:
        assert candidate in str(refused) and base in str(refused)
    else:
        raise AssertionError("a worktree the repository knows at another commit is not silently reused")
