"""Detect what kind of infrastructure file an upload is, from its name and content."""

from __future__ import annotations

import re

import yaml

from app.models.enums import ArtifactKind

_GITLAB_KEYWORDS = {"stages", "variables", "include", "default", "workflow", "image", "services", "before_script"}


def _yaml_docs(text: str) -> list:
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        return []


def _is_github_workflow(doc) -> bool:
    # PyYAML (YAML 1.1) parses the bare key `on` as the boolean True.
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict) or not ("on" in doc or True in doc):
        return False
    return any(isinstance(j, dict) and ("runs-on" in j or "uses" in j or "steps" in j) for j in doc["jobs"].values())


def detect_kind(filename: str, text: str) -> ArtifactKind:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()

    if name in {"dockerfile", "containerfile"} or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return ArtifactKind.DOCKERFILE
    if name.endswith(".tf") or name.endswith(".tf.json"):
        return ArtifactKind.TERRAFORM
    if name in {".gitlab-ci.yml", ".gitlab-ci.yaml"} or name.endswith(".gitlab-ci.yml"):
        return ArtifactKind.GITLAB_CI

    path = filename.replace("\\", "/").lower()
    if "/.github/workflows/" in f"/{path}" and name.endswith((".yml", ".yaml")):
        return ArtifactKind.GITHUB_ACTIONS

    if name.endswith((".yml", ".yaml", ".json")):
        docs = _yaml_docs(text)
        if any(_is_github_workflow(d) for d in docs):
            return ArtifactKind.GITHUB_ACTIONS
        if any(isinstance(d, dict) and "apiVersion" in d and "kind" in d for d in docs):
            return ArtifactKind.KUBERNETES
        for d in docs:
            if not isinstance(d, dict):
                continue
            if _GITLAB_KEYWORDS & d.keys() and any(
                isinstance(v, dict) and ("script" in v or "trigger" in v or "extends" in v) for v in d.values()
            ):
                return ArtifactKind.GITLAB_CI
            if any(isinstance(v, dict) and "script" in v and "stage" in v for v in d.values()):
                return ArtifactKind.GITLAB_CI

    # Content sniffing for files without a conventional name
    if re.search(r"(?im)^\s*FROM\s+\S+", text) and re.search(r"(?im)^\s*(RUN|CMD|ENTRYPOINT|COPY)\s", text):
        return ArtifactKind.DOCKERFILE
    if re.search(r'(?m)^\s*(resource|provider|module|data)\s+"[\w-]+"', text):
        return ArtifactKind.TERRAFORM
    return ArtifactKind.UNKNOWN


ALLOWED_EXTENSIONS = (".yml", ".yaml", ".json", ".tf", ".dockerfile", ".zip")
ALLOWED_BARE_NAMES = {"dockerfile", "containerfile"}


def is_allowed_filename(filename: str) -> bool:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in ALLOWED_BARE_NAMES or name.startswith("dockerfile.") or name.endswith(ALLOWED_EXTENSIONS)


# Package manifests / lockfiles that `trivy fs` understands (CLI only: never uploaded).
_DEPENDENCY_FILES = {
    "requirements.txt", "pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "go.mod", "go.sum", "cargo.lock", "gemfile.lock", "composer.lock",
    "pom.xml", "gradle.lockfile", "packages.lock.json", "mix.lock", "pubspec.lock",
}


def is_dependency_file(filename: str) -> bool:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in _DEPENDENCY_FILES or (name.startswith("requirements") and name.endswith(".txt"))
