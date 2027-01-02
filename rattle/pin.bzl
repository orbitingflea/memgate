"""Verify that the @rattle module matches the pinned upstream revision."""

PINNED_COMMIT = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
PINNED_FILES = {
    "MODULE.bazel": "3a0aa74d3aebc43908b6ce079e8110bbd97dda94850a49afda685dd328b68e84",
    "bazel/rules.bzl": "3d00293faee8817744c4a83e73daf2c01646e1b562a913e0c9623bbff8c2bd32",
}


def _rattle_pin_impl(rctx):
    rattle_root = rctx.path(Label("@rattle//:BUILD.bazel")).dirname.realpath
    repo_root = rattle_root.dirname
    if repo_root.get_child(".git").exists:
        git_res = rctx.execute(["git", "-C", str(repo_root), "rev-parse", "HEAD"])
        if git_res.return_code == 0:
            head = git_res.stdout.strip()
            if head != PINNED_COMMIT:
                fail(
                    "Rattle checkout at %s is at %s, expected pinned commit %s"
                    % (repo_root, head, PINNED_COMMIT)
                )

    for rel, expected in PINNED_FILES.items():
        target = rattle_root
        for part in rel.split("/"):
            target = target.get_child(part)
        res = rctx.execute(["sha256sum", str(target)])
        if res.return_code != 0:
            fail("Failed to hash %s: %s" % (target, res.stderr))
        actual = res.stdout.strip().split(" ")[0]
        if actual != expected:
            fail(
                "Rattle file %s has sha256 %s, expected %s (commit %s)"
                % (rel, actual, expected, PINNED_COMMIT)
            )

    rctx.file("BUILD.bazel", 'exports_files(["verified.txt"])\n', executable = False)
    rctx.file("verified.txt", "rattle_commit=%s\n" % PINNED_COMMIT, executable = False)


_rattle_pin_repo = repository_rule(
    implementation = _rattle_pin_impl,
    local = True,
)


def _rattle_pin_ext_impl(_mctx):
    _rattle_pin_repo(name = "rattle_pin")


rattle_pin = module_extension(implementation = _rattle_pin_ext_impl)
