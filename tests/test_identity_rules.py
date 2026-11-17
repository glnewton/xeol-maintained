import datetime
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from core import parse_purl, parse_cpe
from identity_rules import load, verified


class ReviewedIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        (self.root / "identity-evidence").mkdir()
        self.records = {}

    def tearDown(self):
        self.temp.cleanup()

    def fixture(self, slug, substitutions=None):
        rule = (
            next(r for r in load() if r["slug"] == slug)
            if isinstance(slug, str)
            else slug
        )
        slug = rule["slug"]
        path = parse_purl(rule["purl"])["path"]
        version, repo = rule["version"], rule.get("repository")
        bodies = {}
        if rule["kind"] == "github":
            bodies[rule["repository_file"]] = json.dumps(
                {"id": 123, "full_name": path, "html_url": repo}
            )
            for alias in rule.get("repository_alias_files", []):
                bodies[alias] = bodies[rule["repository_file"]]
            for release in [
                {
                    "version": version,
                    "ref_file": rule["ref_file"],
                    "annotated_file": rule.get("annotated_file"),
                }
            ] + rule.get("additional_releases", []):
                annotated = release.get("annotated_file")
                object_url = (
                    "https://api.github.com/repos/"
                    + path
                    + "/git/"
                    + ("tags/" if annotated else "commits/")
                    + "a" * 40
                )
                bodies[release["ref_file"]] = json.dumps(
                    {
                        "ref": "refs/tags/" + release["version"],
                        "url": "https://api.github.com/repos/"
                        + path
                        + "/git/refs/tags/"
                        + release["version"],
                        "object": {
                            "sha": "a" * 40,
                            "type": "tag" if annotated else "commit",
                            "url": object_url,
                        },
                    }
                )
                if annotated:
                    bodies[annotated] = json.dumps(
                        {
                            "sha": "a" * 40,
                            "tag": release["version"],
                            "url": object_url,
                            "object": {"type": "commit", "sha": "b" * 40},
                        }
                    )
            if rule.get("policy_binding"):
                b = rule["policy_binding"]
                value = path if b["key"] == "github_releases" else repo + ".git"
                bodies[b["file"]] = (
                    "---\nauto:\n  methods:\n    - "
                    + b["key"]
                    + ": "
                    + value
                    + "\n---\n"
                )
        for e in rule["evidence"]:
            name = e["name"]
            if rule["kind"] == "github":
                body = bodies.get(name, "Publisher project context")
            elif name.endswith(".mod"):
                body = "module " + path + "\n\ngo 1.25\n"
            elif name.endswith(".info"):
                body = json.dumps(
                    {
                        "Version": version,
                        "Origin": {
                            "VCS": "git",
                            "URL": repo,
                            "Ref": "refs/tags/" + version,
                            "Hash": "a" * 40,
                        },
                    }
                )
            elif name == "thumbor.json":
                body = json.dumps(
                    {
                        "info": {"name": "thumbor", "version": version},
                        "urls": [{"filename": "thumbor.tar.gz"}],
                    }
                )
            elif name.endswith(".toml"):
                body = (
                    '[project]\nname="thumbor"\n[project.urls]\nHomepage="'
                    + repo
                    + '"\n'
                )
            elif name == "twig.json":
                body = json.dumps(
                    {
                        "packages": {
                            "twig/twig": [
                                {
                                    "version": "v" + version,
                                    "source": {"url": repo + ".git"},
                                }
                            ]
                        }
                    }
                )
            elif name == "metallb-page.md":
                body = "- git: " + repo + ".git\n"
            elif name.endswith(".pom"):
                group, artifact = path.split("/")
                if name == "hop-parent.pom":
                    artifact = "hop"
                coords = f"<groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"
                if name == "apache-hop.pom":
                    coords = f"<parent><groupId>{group}</groupId><artifactId>hop</artifactId><version>{version}</version></parent><artifactId>{artifact}</artifactId>"
                body = (
                    '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                    + coords
                    + (
                        "<scm><url>" + repo + "</url></scm>"
                        if repo
                        else "<url>" + rule["publisher"] + "</url>"
                    )
                    + "</project>"
                )
            else:
                raise AssertionError(name)
            bodies[name] = body
        bodies.update(substitutions or {})
        for e in rule["evidence"]:
            name = "identity-evidence/" + e["name"]
            body = bodies[e["name"]].encode()
            (self.root / name).write_bytes(body)
            self.records[name] = {
                "status": 200,
                "url": e["url"],
                "sha256": hashlib.sha256(body).hexdigest(),
                "retrieved_at": "2026-11-15T00:00:00Z",
            }
        release = {
            "name": version.removeprefix("v"),
            "latest": {"link": (repo or rule["publisher"]) + "/releases/" + version},
        }
        releases = [release] + [
            {
                "name": r["version"].removeprefix("v"),
                "latest": {"link": repo + "/releases/" + r["version"]},
            }
            for r in rule.get("additional_releases", [])
        ]
        return rule, [{"name": slug, "releases": releases}]

    def check(self, rule, policies):
        return verified(self.root, policies, self.records, [rule])

    def test_all_reviewed_rules_accept_their_declared_publisher_artifacts(self):
        for rule in load():
            with self.subTest(rule=rule["purl"]):
                r, p = self.fixture(rule)
                result = self.check(r, p)
                self.assertEqual(
                    result[0]["oldest_evidence_at"], "2026-11-15T00:00:00+00:00"
                )
                self.assertTrue(result[0]["proofs"])

    def test_golang_module_and_publication_origin_must_both_match(self):
        for body in [
            {
                "Version": "v1.21.3",
                "Origin": {
                    "VCS": "git",
                    "URL": "https://github.com/unrelated/client",
                    "Ref": "refs/tags/v1.21.3",
                    "Hash": "a" * 40,
                },
            },
            {
                "Version": "v1.21.2",
                "Origin": {
                    "VCS": "git",
                    "URL": "https://github.com/cert-manager/cert-manager",
                    "Ref": "refs/tags/v1.21.3",
                    "Hash": "a" * 40,
                },
            },
        ]:
            r, p = self.fixture("cert-manager", {"cert-manager.info": json.dumps(body)})
            with self.assertRaisesRegex(ValueError, "origin differs"):
                self.check(r, p)
        r, p = self.fixture(
            "cert-manager",
            {"cert-manager.mod": "module github.com/cert-manager/client\n"},
        )
        with self.assertRaisesRegex(ValueError, "module declaration differs"):
            self.check(r, p)

    def test_python_manifest_does_not_accept_similarly_named_client(self):
        r, p = self.fixture(
            "thumbor",
            {
                "thumbor-pyproject.toml": '[project]\nname="thumbor-client"\n[project.urls]\nHomepage="https://github.com/thumbor/thumbor"\n'
            },
        )
        with self.assertRaisesRegex(ValueError, "project identity differs"):
            self.check(r, p)

    def test_composer_tag_alone_cannot_establish_project_identity(self):
        r, p = self.fixture(
            "twig",
            {
                "twig.json": json.dumps(
                    {
                        "packages": {
                            "twig/twig": [
                                {
                                    "version": "v3.30.0",
                                    "source": {
                                        "url": "https://github.com/unrelated/twig-client"
                                    },
                                }
                            ]
                        }
                    }
                )
            },
        )
        with self.assertRaisesRegex(ValueError, "Composer version/source differs"):
            self.check(r, p)

    def test_maven_child_cannot_inherit_an_unrelated_publisher(self):
        r, p = self.fixture("apache-hop")
        f = self.root / "identity-evidence/hop-parent.pom"
        body = f.read_text().replace(
            "<artifactId>hop</artifactId>", "<artifactId>other</artifactId>"
        )
        f.write_text(body)
        self.records["identity-evidence/hop-parent.pom"]["sha256"] = hashlib.sha256(
            body.encode()
        ).hexdigest()
        with self.assertRaisesRegex(ValueError, "parent/publisher differs"):
            self.check(r, p)

    def test_policy_migration_and_missing_cycle_require_review(self):
        r, p = self.fixture("dapr")
        p[0]["releases"][0]["latest"][
            "link"
        ] = "https://github.com/other/project/releases/tag/v2.0.0"
        with self.assertRaisesRegex(ValueError, "different project"):
            self.check(r, p)
        r, p = self.fixture("dapr")
        p[0]["releases"][0]["name"] = "2.0"
        with self.assertRaisesRegex(ValueError, "no policy cycle"):
            self.check(r, p)

    def test_changed_source_url_hash_or_missing_bytes_block_mapping(self):
        r, p = self.fixture("kotlin")
        self.records["identity-evidence/kotlin.pom"][
            "url"
        ] = "https://example.org/unrelated"
        with self.assertRaisesRegex(ValueError, "URL changed"):
            self.check(r, p)
        r, p = self.fixture("kotlin")
        (self.root / "identity-evidence/kotlin.pom").write_text("changed")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.check(r, p)
        r, p = self.fixture("kotlin")
        self.records["identity-evidence/kotlin.pom"]["status"] = 404
        with self.assertRaisesRegex(ValueError, "evidence missing"):
            self.check(r, p)

    def test_github_tag_cannot_borrow_another_repository_or_version(self):
        r, p = self.fixture("meilisearch")
        body = json.loads((self.root / "identity-evidence" / r["ref_file"]).read_text())
        for change, reason in [
            ({"ref": "refs/tags/v1.55.1"}, "declared version"),
            (
                {
                    "url": "https://api.github.com/repos/unrelated/client/git/refs/tags/v1.56.2"
                },
                "different repository",
            ),
        ]:
            changed = dict(body)
            changed.update(change)
            r, p = self.fixture("meilisearch", {r["ref_file"]: json.dumps(changed)})
            with self.assertRaisesRegex(ValueError, reason):
                self.check(r, p)

    def test_annotated_tags_and_repository_redirects_are_verified(self):
        r, p = self.fixture("dbt-core")
        name = r["annotated_file"]
        body = json.loads((self.root / "identity-evidence" / name).read_text())
        body["object"]["type"] = "tree"
        r, p = self.fixture("dbt-core", {name: json.dumps(body)})
        with self.assertRaisesRegex(ValueError, "annotated tag"):
            self.check(r, p)
        r, p = self.fixture(
            "dbt-core",
            {
                "dbt-core-old-repository.json": json.dumps(
                    {"id": 999, "full_name": "dbt-labs/dbt"}
                )
            },
        )
        with self.assertRaisesRegex(ValueError, "alias identity"):
            self.check(r, p)

    def test_repository_mentions_outside_curator_metadata_do_not_approve_a_mapping(
        self,
    ):
        r, p = self.fixture("bitcoin-core")
        body = (
            "---\nauto:\n  methods:\n    - github_releases: unrelated/client\n---\nCorrect repository: "
            + r["repository"]
        )
        r, p = self.fixture("bitcoin-core", {r["policy_binding"]["file"]: body})
        with self.assertRaisesRegex(ValueError, "binding differs"):
            self.check(r, p)


class LiteralIdentityTests(unittest.TestCase):
    def test_github_repository_case_is_insensitive_and_tags_remain_literal(self):
        p = parse_purl("pkg:github/PowerDNS/Weakforced@V3.2.0?arch=ARM#Source")
        self.assertEqual(p["bare"], "pkg:github/powerdns/weakforced")
        self.assertEqual(p["version"], "V3.2.0")
        self.assertEqual(p["qualifiers"], {"arch": "ARM"})
        self.assertEqual(p["subpath"], "Source")

    def test_go_versioned_module_path(self):
        for path, version in [
            ("github.com/kumahq/kuma/v3", "v2.14.7"),
            ("github.com/example/x/v12", "2.0.0"),
            ("github.com/example/x/v2", "v0.1.0"),
        ]:
            with self.assertRaisesRegex(ValueError, "module path major"):
                parse_purl("pkg:golang/" + path + "@" + version)
        self.assertEqual(
            parse_purl("pkg:golang/github.com/kumahq/kuma/v3@v3.0.1")["version"],
            "v3.0.1",
        )
        self.assertIsNone(parse_purl("pkg:golang/github.com/kumahq/kuma/v3")["version"])

    def test_cpe_literal_punctuation_and_escaped_delimiters(self):
        for raw in [
            r"cpe:2.3:a:erlang:erlang\/otp:29.1.2:*:*:*:*:*:*:*",
            r"cpe:2.3:a:joomla:joomla\!:6.2.0:*:*:*:*:*:*:*",
            r"cpe:2.3:a:example:thing\:other:1.2.3:*:*:*:*:*:*:*",
        ]:
            parsed = parse_cpe(raw)
            self.assertEqual(parsed["identities"][0], raw.rsplit(":", 8)[0])
            self.assertIn(parsed["version"], ["29.1.2", "6.2.0", "1.2.3"])
        for raw in [
            r"cpe:2.3:a:example:thing\*",
            r"cpe:2.3:a:example:thing\?",
            r"cpe:2.3:a:example:thing\x",
            "cpe:2.3:a:example:thing\\",
            r"cpe:2.3:a:example:thing\!:1:*:enterprise",
        ]:
            with self.assertRaises(ValueError):
                parse_cpe(raw)
