"""YAML loading that remembers the source line of every mapping."""

from __future__ import annotations

import yaml


class LineDict(dict):
    line: int = 0


class _LineLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader: _LineLoader, node: yaml.MappingNode, deep: bool = False) -> LineDict:
    mapping = LineDict(loader.construct_mapping(node, deep=deep))
    mapping.line = node.start_mark.line + 1
    # remember the line of each key so findings can point at the exact field
    mapping.key_lines = {}  # type: ignore[attr-defined]
    for key_node, _ in node.value:
        if isinstance(key_node, yaml.ScalarNode):
            mapping.key_lines[key_node.value] = key_node.start_mark.line + 1  # type: ignore[attr-defined]
    return mapping


_LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def load_all_with_lines(text: str) -> list:
    """Parse every YAML document. Raises yaml.YAMLError on invalid YAML."""
    return [d for d in yaml.load_all(text, Loader=_LineLoader) if d is not None]  # noqa: S506 - SafeLoader subclass


def line_of(mapping, key: str | None = None) -> int | None:
    if not isinstance(mapping, dict):
        return None
    if key is not None:
        kl = getattr(mapping, "key_lines", {})
        if key in kl:
            return kl[key]
    return getattr(mapping, "line", None)


def plain(obj):
    """Convert LineDicts back into plain structures (for dumping)."""
    if isinstance(obj, dict):
        return {k: plain(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [plain(v) for v in obj]
    return obj
