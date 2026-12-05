"""OSV Git ancestry with an explicit local repository and installed commit.

No tags are guessed and no repository is fetched. Artifact/version-to-commit
association is a caller declaration; repository origin and commit graph are checked.
"""

import os
import pathlib
import re
import subprocess
import urllib.parse


def repository_key(raw):
    if not isinstance(raw, str):
        raise ValueError("repository URL is required")
    if raw.startswith("git@") and ":" in raw:
        host, path = raw[4:].split(":", 1)
        raw = "https://" + host + "/" + path
    parsed = urllib.parse.urlsplit(raw)
    if not parsed.hostname or not parsed.path:
        raise ValueError("repository URL must identify a host and project")
    path = parsed.path.rstrip("/").removesuffix(".git")
    return parsed.hostname.lower(), (
        path.casefold() if parsed.hostname.lower() == "github.com" else path
    )


class Graph:
    def __init__(self, context, expected_repo):
        if not isinstance(context, dict):
            raise ValueError("Git ranges need explicit repository/commit context")
        if not isinstance(context.get("repository"), str) or not context["repository"]:
            raise ValueError("an explicit local Git repository path is required")
        self.path = pathlib.Path(context.get("repository", "")).resolve()
        self.environment = dict(
            os.environ,
            GIT_NO_LAZY_FETCH="1",
            GIT_NO_REPLACE_OBJECTS="1",
            GIT_TERMINAL_PROMPT="0",
            GIT_OPTIONAL_LOCKS="0",
        )
        self.ancestors = {}
        if self.run("rev-parse", "--is-shallow-repository") != "false":
            raise ValueError("Git ancestry needs a complete, non-shallow commit graph")
        if repository_key(self.run("remote", "get-url", "origin")) != repository_key(
            expected_repo
        ):
            raise ValueError(
                "local repository origin does not match the advisory repository"
            )
        graft = pathlib.Path(self.run("rev-parse", "--git-path", "info/grafts"))
        if not graft.is_absolute():
            graft = self.path / graft
        if graft.exists():
            raise ValueError("grafted commit graphs are not accepted")

    def run(self, *arguments, predicate=False):
        command = ["git", "-c", "protocol.allow=never"]
        for protocol in ["http", "https", "ssh", "git", "file", "ext"]:
            command += ["-c", "protocol." + protocol + ".allow=never"]
        result = subprocess.run(
            command + ["-C", str(self.path), *arguments],
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if predicate and result.returncode in [0, 1]:
            return result.returncode == 0
        if result.returncode:
            raise ValueError(
                "Git graph evidence is unavailable; no fetch was attempted"
            )
        return result.stdout.strip()

    def commit(self, value):
        if not isinstance(value, str) or not re.fullmatch(
            r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value
        ):
            raise ValueError(
                "Git assessment requires full commit hashes, not tags or prefixes"
            )
        if self.run("cat-file", "-t", value) != "commit":
            raise ValueError("Git object is not a commit")
        return value.lower()

    def ancestor(self, before, after):
        key = before, after
        if key not in self.ancestors:
            self.ancestors[key] = self.run(
                "merge-base", "--is-ancestor", before, after, predicate=True
            )
        return self.ancestors[key]


def evaluate(record, context):
    try:
        if context is None:
            raise ValueError(
                "Git ranges need explicit local repository and installed commit"
            )
        graph = Graph(context, record.get("repo"))
        installed = graph.commit(context.get("commit"))
        boundaries = {
            key: [] for key in ["introduced", "fixed", "last_affected", "limit"]
        }
        events = record.get("events", [])
        if not isinstance(events, list) or len(events) > 10000:
            raise ValueError("invalid Git event list")
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                raise ValueError("Git events require one boundary")
            kind, value = next(iter(event.items()))
            if kind not in boundaries:
                raise ValueError("unsupported Git event")
            if not (
                kind == "introduced"
                and value == "0"
                or kind == "limit"
                and value == "*"
            ):
                value = graph.commit(value)
            boundaries[kind].append(value)
        if (
            not boundaries["introduced"]
            or boundaries["fixed"]
            and boundaries["last_affected"]
        ):
            raise ValueError("invalid Git introduction/closing events")
        reached = [
            value
            for value in boundaries["introduced"]
            if value == "0" or graph.ancestor(value, installed)
        ]
        limited = not boundaries["limit"] or any(
            value == "*" or installed != value and graph.ancestor(installed, value)
            for value in boundaries["limit"]
        )
        fixes = [
            value for value in boundaries["fixed"] if graph.ancestor(value, installed)
        ]
        below_last = not boundaries["last_affected"] or any(
            graph.ancestor(installed, value) for value in boundaries["last_affected"]
        )
        # Two readings of a GIT range exist. Globally, any fix reachable from the
        # installed commit closes the range. Per introduction, only a fix that
        # descends from that introduction closes it, so a later re-introduction
        # is affected again. They differ only for re-introductions and fixes on
        # unrelated branches; report unknown rather than pick one.
        globally = bool(reached) and not fixes
        paired = any(
            not any(
                start == "0" or graph.ancestor(start, fix) for fix in fixes
            )
            for start in reached
        )
        if globally != paired:
            raise ValueError(
                "ambiguous GIT range: a fix and a later introduction both reach "
                "the installed commit"
            )
        return (
            globally and limited and below_last,
            "evaluated OSV GIT ancestry with caller-declared version-to-commit association",
        )
    except (ValueError, OSError, subprocess.SubprocessError, TypeError) as error:
        return None, str(error)
