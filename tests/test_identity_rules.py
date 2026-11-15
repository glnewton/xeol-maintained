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
        for e in rule["evidence"]:
            name = e["name"]
            if name.endswith(".mod"):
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
        return rule, [{"name": slug, "releases": [release]}]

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


class LiteralIdentityTests(unittest.TestCase):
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
