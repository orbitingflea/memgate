"""Verify that the @rattle module is a clean checkout at the pinned upstream revision."""

PINNED_COMMIT = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
PINNED_FILES = {
    "MODULE.bazel": "3a0aa74d3aebc43908b6ce079e8110bbd97dda94850a49afda685dd328b68e84",
    "bazel/rules.bzl": "3d00293faee8817744c4a83e73daf2c01646e1b562a913e0c9623bbff8c2bd32",
    "build/rattle": "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0",
}


def _rattle_pin_impl(rctx):
    rattle_root = rctx.path(Label("@rattle//:BUILD.bazel")).dirname.realpath
    repo_root = rattle_root.dirname
    git_dir = repo_root.get_child(".git")
    if not git_dir.exists:
        fail(
            "Rattle checkout at %s is missing .git; clone pinned commit %s via ./rattle/setup.sh"
            % (repo_root, PINNED_COMMIT)
        )

    # Watch git metadata and pinned files so checkout or compiler changes trigger re-evaluation.
    head_file = git_dir.get_child("HEAD")
    if head_file.exists:
        head_text = rctx.read(head_file).strip()
        if head_text.startswith("ref: "):
            ref_path = git_dir
            for part in head_text[5:].strip().split("/"):
                ref_path = ref_path.get_child(part)
            if ref_path.exists:
                rctx.watch(ref_path)
    packed_refs = git_dir.get_child("packed-refs")
    if packed_refs.exists:
        rctx.watch(packed_refs)
    git_index = git_dir.get_child("index")
    if git_index.exists:
        rctx.watch(git_index)

    git_res = rctx.execute(
        ["git", "-c", "safe.directory=*", "-C", str(repo_root), "rev-parse", "HEAD"]
    )
    if git_res.return_code != 0:
        fail("Failed to verify git HEAD at %s: %s" % (repo_root, git_res.stderr))
    head = git_res.stdout.strip()
    if head != PINNED_COMMIT:
        fail(
            "Rattle checkout at %s is at %s, expected pinned commit %s"
            % (repo_root, head, PINNED_COMMIT)
        )

    diff_res = rctx.execute(
        ["git", "-c", "safe.directory=*", "-C", str(repo_root), "diff", "--quiet", "HEAD"]
    )
    if diff_res.return_code != 0:
        fail(
            "Rattle checkout at %s has modified tracked files; expected clean commit %s"
            % (repo_root, PINNED_COMMIT)
        )

    for rel, expected in PINNED_FILES.items():
        target = rattle_root
        for part in rel.split("/"):
            target = target.get_child(part)
        if not target.exists:
            fail(
                "Required Rattle file missing at %s; run ./rattle/setup.sh"
                % target
            )
        rctx.watch(target)
        res = rctx.execute(["sha256sum", str(target)])
        if res.return_code != 0:
            fail("Failed to hash %s: %s" % (target, res.stderr))
        actual = res.stdout.strip().split(" ")[0]
        if actual != expected:
            fail(
                "Rattle file %s has sha256 %s, expected %s (commit %s)"
                % (rel, actual, expected, PINNED_COMMIT)
            )

    rctx.file("BUILD.bazel", 'exports_files(["pin.bzl"])\n', executable = False)
    rctx.file(
        "pin.bzl",
        'RATTLE_PINNED_COMMIT = "%s"\n' % PINNED_COMMIT,
        executable = False,
    )


_rattle_pin_repo = repository_rule(
    implementation = _rattle_pin_impl,
    local = True,
)


def _rattle_pin_ext_impl(_mctx):
    _rattle_pin_repo(name = "rattle_pin")


rattle_pin = module_extension(implementation = _rattle_pin_ext_impl)
