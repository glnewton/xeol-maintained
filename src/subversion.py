"""Review Apache Subversion release-line status and its upstream application CPE."""

import datetime
import json
import re
from urllib.parse import urlsplit

from adapters import Tables
from core import parse_cpe, sha

POLICY = "subversion/release-notes.html"
DICTIONARY = "subversion/nvd-cpes.json"
URLS = {
    POLICY: "https://subversion.apache.org/docs/release-notes/",
    DICTIONARY: "https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=cpe%3A2.3%3Aa%3Aapache%3Asubversion&resultsPerPage=2000",
}
CPE = "cpe:2.3:a:apache:subversion"
ANCHORS = {
    "1.14.5": "FFB96CA5-44B1-4678-89C5-0EC6CF4484F8",
    "1.12.2": "33680AA3-62CE-4E58-9955-0586D7612B2D",
}
ENDED = "No longer supported"
PHASES = {"Full support", "Security-only support and critical bugfixes", ENDED}


def collect(collector):
    # The Apache table is required. NVD is often rate limited or down; without
    # it the CPE mapping is withheld rather than failing the whole refresh.
    collector.parallel(
        [(name, url, name == POLICY) for name, url in URLS.items()]
    )
    collector.save()


def retained(sources, resources, name):
    record = resources.get(name, {})
    if record.get("url") != URLS[name]:
        raise ValueError("unexpected Subversion source URL: " + name)
    if record.get("status") != 200 or record.get("error"):
        if record.get("file") or record.get("sha256"):
            raise ValueError("failed Subversion request claims a retained file: " + name)
        return False
    if record.get("file") != name or sha(sources / name) != record.get("sha256"):
        raise ValueError("Subversion source path or hash mismatch: " + name)
    return True


def support_phases(body, cycles):
    parser = Tables()
    parser.feed(body)
    matches = [
        table
        for table in parser.tables
        if table and table[0] == ["Version", "Type of support"]
    ]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous Apache support table")
    phases = {}
    for label, phase in matches[0][1:]:
        match = re.fullmatch(r"(\d+)\.(\d+)\.x( and earlier)?", label)
        if not match or phase not in PHASES or (match[3] and phase != ENDED):
            raise ValueError("unrecognized Apache release support scope: " + label)
        boundary = (int(match[1]), int(match[2]))
        for cycle in cycles:
            if not re.fullmatch(r"\d+\.\d+", cycle):
                raise ValueError("unexpected Subversion catalog cycle: " + cycle)
            version = tuple(map(int, cycle.split(".")))
            if version == boundary or (match[3] and version < boundary):
                if cycle in phases:
                    raise ValueError("overlapping Apache support rows: " + cycle)
                phases[cycle] = phase
    if set(phases) != set(cycles):
        raise ValueError("Apache table does not cover every catalog cycle")
    return phases


def verify_dictionary(data):
    entries = data["products"]
    if data["startIndex"] != 0 or data["totalResults"] != len(entries):
        raise ValueError("incomplete NVD Subversion dictionary response")
    seen = set()
    for item in entries:
        record = item["cpe"]
        name = record["cpeName"]
        if not name.startswith(CPE + ":"):
            raise ValueError("NVD response includes another product")
        version = name.split(":")[5]
        if version not in ANCHORS or name != CPE + ":" + version + ":*:*:*:*:*:*:*":
            continue
        if (
            record.get("deprecated") is not False
            or record["cpeNameId"].upper() != ANCHORS[version]
            or not any(
                urlsplit(ref["ref"]).netloc == "subversion.apache.org"
                for ref in record.get("refs", [])
            )
        ):
            raise ValueError(
                "NVD Subversion anchor no longer establishes upstream identity: "
                + version
            )
        seen.add(version)
    if seen != set(ANCHORS):
        raise ValueError("missing NVD upstream Subversion CPE anchors")


def apply(db, sources, resources, products, product_ids, insert):
    """Keep earlier snapshots reproducible and require both proofs for new ones."""
    if not resources.keys() & URLS.keys():
        return None
    if not retained(sources, resources, POLICY):
        raise ValueError("missing or invalid Subversion source: " + POLICY)
    # An absent record means a partial snapshot; an attempted, failed request
    # only withholds the CPE mapping.
    if DICTIONARY not in resources:
        raise ValueError("missing or invalid Subversion source: " + DICTIONARY)
    dictionary = retained(sources, resources, DICTIONARY)
    slug = "apache-subversion"
    product = next((p for p in products if p["name"] == slug), None)
    if product is None:
        raise ValueError("Subversion is no longer in the lifecycle catalog")
    if (
        product["links"].get("releasePolicy")
        != "https://subversion.apache.org/roadmap.html"
    ):
        raise ValueError("Subversion catalog policy authority changed")
    if dictionary:
        verify_dictionary(json.loads((sources / DICTIONARY).read_bytes()))
    pid = product_ids[slug]
    rows = db.execute(
        "SELECT id, release_cycle, eol, eol_bool FROM cycles WHERE product_id=? ORDER BY id",
        (pid,),
    ).fetchall()
    phases = support_phases((sources / POLICY).read_text(), [row[1] for row in rows])
    observed = datetime.datetime.fromisoformat(resources[POLICY]["retrieved_at"])
    if observed.tzinfo is None:
        raise ValueError("Subversion policy timestamp requires a time zone")
    changed = []
    for row_id, cycle, date, flag in rows:
        phase = phases[cycle]
        ended = phase == ENDED
        # A compatible date remains attributed to the original dated catalog row.
        # Apache's status table gives no day from which to manufacture a deadline.
        if date and (datetime.date.fromisoformat(date) <= observed.date()) == ended:
            continue
        if date or flag != int(ended):
            changed.append(cycle)
        db.execute(
            "UPDATE cycles SET eol=NULL,eol_bool=?,support=? WHERE id=?",
            (ended, not ended, row_id),
        )
        db.execute(
            "UPDATE row_provenance SET source=?,as_of=?,reason=? WHERE table_name='cycles' AND row_id=?",
            (POLICY, resources[POLICY]["retrieved_at"], phase, row_id),
        )
    owners = set()
    for cpe_name, owner in db.execute("SELECT cpe,product_id FROM cpes"):
        try:
            normalized = parse_cpe(cpe_name)["identities"][0]
        except ValueError:
            continue
        if normalized == CPE:
            owners.add(owner)
    if not dictionary:
        mapping = "withheld: NVD dictionary unavailable"
    elif owners - {pid}:
        mapping = "withheld: competing product owner"
    elif db.execute(
        "SELECT 1 FROM cpes WHERE cpe=? AND product_id=?", (CPE, pid)
    ).fetchone():
        mapping = "existing catalog mapping"
    else:
        insert(
            "cpes",
            {"product_id": pid, "cpe": CPE},
            DICTIONARY,
            resources[DICTIONARY]["retrieved_at"],
            "NVD upstream anchors " + ", ".join(ANCHORS.values()),
        )
        mapping = "reviewed upstream application CPE"
    return {
        "policy": POLICY,
        "dictionary": DICTIONARY,
        "changed_cycles": changed,
        "release_line_phases": phases,
        "cpe": CPE,
        "mapping": mapping,
        "nvd_anchors": ANCHORS,
    }
