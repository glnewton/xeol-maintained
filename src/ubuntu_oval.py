"""Three-valued evaluation of retained Canonical OVAL criteria and test graphs.

Unknown inventory, kernel facts, unsupported tests and stale sources remain
unknown. A caller must explicitly declare a complete inventory to infer absence.
"""

import functools
import itertools
import re
import subprocess
import xml.etree.ElementTree as ET

SUPPORTED_TEST_TYPES = {
    "family_test",
    "textfilecontent54_test",
    "dpkginfo_test",
    "uname_test",
    "variable_test",
}
SUPPORTED_NODE_KINDS = {
    kind.removesuffix("_test") + suffix
    for kind in SUPPORTED_TEST_TYPES
    for suffix in ["_test", "_object", "_state"]
} | {"constant_variable", "local_variable"}


def local(node):
    return node.tag.rsplit("}", 1)[-1]


def combine(values, operator="AND"):
    values = list(values)
    if not values:
        return None
    if operator == "AND":
        return False if False in values else (None if None in values else True)
    if operator == "OR":
        return True if True in values else (None if None in values else False)
    if operator == "XOR":
        return None if None in values else sum(values) % 2 == 1
    if operator == "ONE":
        return (
            False
            if sum(v is True for v in values) > 1
            else (None if None in values else sum(values) == 1)
        )
    return None


@functools.lru_cache(maxsize=4096)
def debian_compare(installed, operation, boundary):
    operators = {
        "equals": "eq",
        "not equal": "ne",
        "less than": "lt",
        "less than or equal": "le",
        "greater than": "gt",
        "greater than or equal": "ge",
    }
    if operation not in operators:
        return None
    try:
        for version in [installed, boundary]:
            if not isinstance(version, str) or not version or len(version) > 512:
                return None
            if (
                subprocess.run(
                    ["dpkg", "--validate-version", version],
                    capture_output=True,
                    timeout=5,
                ).returncode
                != 0
            ):
                return None
        code = subprocess.run(
            ["dpkg", "--compare-versions", installed, operators[operation], boundary],
            capture_output=True,
            timeout=5,
        ).returncode
        return True if code == 0 else (False if code == 1 else None)
    except (OSError, subprocess.SubprocessError):
        return None


def match(value, operation, expected, datatype="string"):
    if value is None or expected is None:
        return None
    if datatype == "debian_evr_string":
        return debian_compare(value, operation, expected)
    if datatype not in ["string", "int", "version", "boolean"]:
        return None
    if operation == "equals":
        return value == expected
    if operation == "not equal":
        return value != expected
    if operation == "pattern match":
        try:
            # Canonical's retained patterns use this Python-compatible subset.
            if len(expected) > 2048 or any(
                x in expected for x in ["(?", "[[:", "\\p", "\\P"]
            ):
                return None
            return re.search(expected, value) is not None
        except (re.error, TypeError):
            return None
    return None


class Evaluator:
    def __init__(self, database, suite, context):
        if not isinstance(context, dict):
            raise ValueError("host context must be an object")
        self.db, self.suite, self.context = database, suite, context
        self.complete = context.get("complete_inventory") is True
        self.packages = {}
        self.errors = set()
        self.cache = {}
        self.nodes = {}
        self.active = set()
        self.test_results = {}
        if (
            not isinstance(context.get("packages", []), list)
            or not isinstance(context.get("kernel", {}), dict)
            or not isinstance(context.get("complete_inventory", False), bool)
        ):
            raise ValueError("invalid inventory, kernel or completeness context")
        for item in context.get("packages", []):
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("version"), str)
            ):
                raise ValueError("inventory packages require string name/version")
            self.packages.setdefault(item["name"], []).append(item)
        if context.get("distribution") != "ubuntu:" + suite:
            raise ValueError(
                "OVAL inventory distribution conflicts with selected suite"
            )

    def unknown(self, reason):
        self.errors.add(reason)
        return None

    def node(self, identifier):
        if identifier in self.nodes:
            return self.nodes[identifier]
        row = self.db.execute(
            "select xml from ubuntu_oval_nodes where suite=? and id=?",
            (self.suite, identifier),
        ).fetchone()
        self.nodes[identifier] = ET.fromstring(row[0]) if row else None
        return self.nodes[identifier]

    def definition(self, identifier):
        key = ("definition", identifier)
        if key in self.cache:
            return (
                self.cache[key]
                if self.cache[key] is not None
                else self.unknown(
                    "additional context required by definition " + str(identifier)
                )
            )
        if key in self.active or len(self.active) > 64:
            return self.unknown("cyclic or excessively deep definition graph")
        row = self.db.execute(
            "select criteria_xml from ubuntu_oval where suite=? and id=?",
            (self.suite, identifier),
        ).fetchone()
        if not row:
            return self.unknown("missing definition: " + str(identifier))
        self.active.add(key)
        try:
            node = ET.fromstring(row[0])
            criteria = [x for x in node if local(x) == "criteria"]
            result = (
                self.criteria(criteria[0])
                if len(criteria) == 1
                else self.unknown("definition requires one criteria tree")
            )
            self.cache[key] = result
            return result
        finally:
            self.active.remove(key)

    def criteria(self, node, depth=0):
        if depth > 64:
            return self.unknown("criteria tree exceeds depth bound")
        kind = local(node)
        if kind == "criterion":
            result = self.test(node.attrib.get("test_ref"))
        elif kind == "extend_definition":
            result = self.definition(node.attrib.get("definition_ref"))
        elif kind == "criteria":
            result = combine(
                [self.criteria(x, depth + 1) for x in node],
                node.attrib.get("operator", "AND"),
            )
        else:
            return self.unknown("unsupported criteria element: " + kind)
        if node.attrib.get("negate", "false") in ["true", "1"]:
            result = not result if result is not None else None
        return result

    def variable(self, identifier):
        key = ("variable", identifier)
        if key in self.active:
            return None
        node = self.node(identifier)
        if node is None:
            return None
        self.active.add(key)
        try:
            if local(node) == "constant_variable":
                return [x.text for x in node if local(x) == "value"]
            if local(node) == "local_variable" and len(node) == 1:
                return self.component(node[0])
            return None
        finally:
            self.active.remove(key)

    def component(self, node):
        kind = local(node)
        if kind == "literal_component":
            return [node.text or ""]
        if kind == "variable_component":
            return self.variable(node.attrib.get("var_ref"))
        if kind == "object_component":
            obj = self.node(node.attrib.get("object_ref"))
            if obj is not None and local(obj) == "uname_object":
                field = {"os_release": "release", "machine_class": "machine"}.get(
                    node.attrib.get("item_field")
                )
                value = self.context.get("kernel", {}).get(field)
                return [value] if isinstance(value, str) else None
            return None
        if kind == "concat":
            children = [self.component(x) for x in node]
            if any(x is None for x in children):
                return None
            if not children or any(len(x) > 1024 for x in children):
                return None
            if __import__("math").prod(len(x) for x in children) > 1024:
                return None
            return ["".join(parts) for parts in itertools.product(*children)]
        if kind == "regex_capture" and len(node) == 1:
            values = self.component(node[0])
            if values is None:
                return None
            try:
                pattern = node.attrib["pattern"]
                if len(pattern) > 2048 or "(?" in pattern:
                    return None
                matches = [re.search(pattern, value) for value in values]
                if any(m is None or not m.lastindex for m in matches):
                    return None
                return [m[1] for m in matches]
            except (re.error, KeyError):
                return None
        return None

    def items(self, obj):
        kind = local(obj)
        if kind == "family_object":
            return [{"family": "unix"}], False
        if kind == "textfilecontent54_object":
            fields = {local(x): x.text for x in obj}
            if fields == {
                "filepath": "/etc/lsb-release",
                "pattern": r"^[\s\S]*DISTRIB_CODENAME=([a-z]+)$",
                "instance": "1",
            }:
                return [{"subexpression": self.suite}], False
            return [], True
        if kind == "uname_object":
            kernel = self.context.get("kernel", {})
            if not isinstance(kernel, dict) or not kernel:
                return [], True
            return [
                {
                    "os_release": kernel.get("release"),
                    "machine_class": kernel.get("machine"),
                }
            ], False
        if kind == "variable_object":
            refs = [x.text for x in obj if local(x) == "var_ref"]
            if len(refs) != 1:
                return [], True
            values = self.variable(refs[0])
            return (
                ([{"value": x} for x in values], False)
                if values is not None
                else ([], True)
            )
        if kind != "dpkginfo_object":
            return [], True
        if any(
            local(x) != "name" or x.attrib.get("operation", "equals") != "equals"
            for x in obj
        ):
            return [], True
        names = []
        for x in obj:
            values = (
                self.variable(x.attrib["var_ref"])
                if x.attrib.get("var_ref")
                else [x.text]
            )
            if values is None:
                return [], True
            if len(values) > 1 and x.attrib.get("var_check", "all") != "at least one":
                return [], True
            names.extend(values)
        found, incomplete = [], False
        for name in names:
            known = self.packages.get(name, [])
            if not known and not self.complete:
                incomplete = True
            for package in known:
                found.append(
                    {
                        "name": name,
                        "evr": package["version"],
                        "arch": package.get("architecture"),
                    }
                )
        return found, incomplete

    def state(self, item, node):
        if node is None:
            return self.unknown("missing state")
        values = []
        for field in node:
            expected = (
                self.variable(field.attrib["var_ref"])
                if field.attrib.get("var_ref")
                else [field.text]
            )
            if expected is None:
                values.append(None)
                continue
            checks = [
                match(
                    item.get(local(field)),
                    field.attrib.get("operation", "equals"),
                    value,
                    field.attrib.get("datatype", "string"),
                )
                for value in expected
            ]
            check = field.attrib.get("var_check", "all")
            result = combine(
                checks,
                {"all": "AND", "at least one": "OR"}.get(
                    check, "OR" if check == "none satisfy" else "UNKNOWN"
                ),
            )
            values.append(
                not result if check == "none satisfy" and result is not None else result
            )
        return combine(values, node.attrib.get("operator", "AND"))

    def test(self, identifier):
        if identifier in self.test_results:
            return (
                self.test_results[identifier]
                if self.test_results[identifier] is not None
                else self.unknown(
                    "additional context required by test " + str(identifier)
                )
            )
        node = self.node(identifier)
        if node is None:
            return self.unknown("missing test: " + str(identifier))
        kind = local(node)
        if kind not in SUPPORTED_TEST_TYPES:
            return self.unknown("unsupported test type: " + kind)
        objects = [x.attrib.get("object_ref") for x in node if local(x) == "object"]
        if len(objects) != 1:
            return self.unknown("test requires one object")
        obj = self.node(objects[0])
        if obj is None:
            return self.unknown("missing object")
        if local(obj) != kind.removesuffix("_test") + "_object":
            return self.unknown("test/object types disagree")
        items, unknown_items = self.items(obj)
        existence = node.attrib.get("check_existence", "at_least_one_exists")
        if existence == "none_exist":
            result = False if items else (None if unknown_items else True)
        elif existence in ["at_least_one_exists", "all_exist", "only_one_exists"]:
            if not items:
                result = None if unknown_items else False
            elif existence == "only_one_exists" and len(items) > 1:
                result = False
            else:
                states = [
                    self.node(x.attrib.get("state_ref"))
                    for x in node
                    if local(x) == "state"
                ]
                checks = [
                    (
                        combine(
                            [self.state(item, state) for state in states],
                            node.attrib.get("state_operator", "AND"),
                        )
                        if states
                        else True
                    )
                    for item in items
                ]
                if unknown_items:
                    checks.append(None)
                check = node.attrib.get("check", "all")
                if check == "none satisfy":
                    value = combine(checks, "OR")
                    result = not value if value is not None else None
                else:
                    result = combine(
                        checks,
                        {"all": "AND", "at least one": "OR", "only one": "ONE"}.get(
                            check, "UNKNOWN"
                        ),
                    )
                if (
                    existence in ["all_exist", "only_one_exists"]
                    and unknown_items
                    and result is not False
                ):
                    result = None
        else:
            result = self.unknown("unsupported existence check: " + existence)
        if result is None:
            self.errors.add(
                "missing context or unsupported condition in " + str(identifier)
            )
        self.test_results[identifier] = result
        return result

    def assess(self, identifier):
        self.errors.clear()
        value = self.definition(identifier)
        return {
            "definition": identifier,
            "status": (
                "affected"
                if value is True
                else ("not_affected" if value is False else "unknown")
            ),
            "unknown_reasons": sorted(self.errors)[:20],
            "scope": "OVAL vulnerability conditions in the declared host inventory; not EOL or exploitability",
        }
