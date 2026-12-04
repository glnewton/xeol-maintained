"""Parse official lifecycle resources without inferring absent support dates."""

import datetime, html.parser, json, pathlib, re, zipfile, xml.etree.ElementTree as ET

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
MAX_SPAN = 1000
MAX_XLSX_PART = 64 * 1024 * 1024


def span(value):
    """Lenient HTML span: leading digits ("2px" -> 2), clamped to 1..MAX_SPAN."""
    match = re.match(r"\s*(\d+)", value or "")
    return min(max(int(match[1]), 1), MAX_SPAN) if match else 1


class Tables(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tables = []
        self.depth = 0
        self.rows = []
        self.row = None
        self.cell = None
        self.spans = {}
        self.col = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.rows = []
                self.spans = {}
        if self.depth != 1:
            return
        if tag == "tr":
            self.row = []
            self.col = 0
        if tag in ["td", "th"] and self.row is not None:
            self.cell = {
                "text": [],
                "rowspan": span(a.get("rowspan")),
                "colspan": span(a.get("colspan")),
            }
        if tag == "br" and self.cell is not None:
            self.cell["text"].append(" ")

    def handle_data(self, text):
        if self.cell is not None:
            self.cell["text"].append(text)

    def carry(self):
        while self.col in self.spans:
            left, text = self.spans[self.col]
            self.row.append(text)
            if left == 1:
                del self.spans[self.col]
            else:
                self.spans[self.col] = (left - 1, text)
            self.col += 1

    def handle_endtag(self, tag):
        if self.depth == 1:
            if tag in ["td", "th"] and self.cell is not None:
                self.carry()
                t = " ".join("".join(self.cell["text"]).split())
                for _ in range(self.cell["colspan"]):
                    self.row.append(t)
                    if self.cell["rowspan"] > 1:
                        self.spans[self.col] = (self.cell["rowspan"] - 1, t)
                    self.col += 1
                self.cell = None
            if tag == "tr" and self.row is not None:
                self.carry()
                self.rows.append(self.row)
                self.row = None
        if tag == "table":
            if self.depth == 1:
                self.tables.append(self.rows)
            self.depth -= 1


def tables(p):
    t = Tables()
    t.feed(pathlib.Path(p).read_text(errors="replace"))
    return t.tables


def excel_date(value):
    if not value:
        return None
    try:
        return (
            datetime.date(1899, 12, 30) + datetime.timedelta(days=float(value))
        ).isoformat()
    except (ValueError, OverflowError):
        return None


def read_part(archive, name, limit=None):
    """Read one OOXML part, refusing oversized declared or actual content."""
    limit = MAX_XLSX_PART if limit is None else limit
    info = archive.getinfo(name)
    if info.file_size > limit:
        raise ValueError("spreadsheet part exceeds size limit: " + name)
    with archive.open(info) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("spreadsheet part exceeds size limit: " + name)
    return data


def column_index(letters):
    index = 0
    for letter in letters:
        index = index * 26 + ord(letter) - ord("A") + 1
    return index


def column_letters(index):
    letters = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        letters = chr(ord("A") + remainder) + letters
    return letters


def microsoft(path):
    with zipfile.ZipFile(path) as z:
        strings = read_part(z, "xl/sharedStrings.xml")
        sheet = read_part(z, "xl/worksheets/sheet1.xml")
    ss = ["".join(x.itertext()) for x in ET.fromstring(strings)]
    rows = []
    for row in ET.fromstring(sheet).findall(".//m:row", NS):
        r = {}
        column = 0
        for cell in row:
            # A cell without an "r" reference follows the previous cell.
            reference = re.match(r"([A-Z]+)", cell.attrib.get("r", ""))
            column = column_index(reference[1]) if reference else column + 1
            v = cell.find("m:v", NS)
            if v is None:
                continue
            raw = v.text
            v = ss[int(raw)] if cell.attrib.get("t") == "s" else raw
            r[column_letters(column)] = v
        if r.get("A") == "Product Listing Name" or not r.get("A"):
            continue
        rows.append(
            {
                "vendor": "Microsoft",
                "product": r["A"],
                "edition": r.get("B"),
                "release": r.get("C"),
                "policy": r.get("E"),
                "start": excel_date(r.get("F")),
                "mainstream_end": excel_date(r.get("G")),
                "extended_end": excel_date(r.get("H")),
                "retirement": excel_date(r.get("I")),
                "release_start": excel_date(r.get("J")),
                "release_end": excel_date(r.get("K")),
                "url": r.get("L"),
                "publisher_status": r.get("M"),
                "raw": r,
            }
        )
    if len(rows) < 100:
        raise ValueError("Microsoft export layout changed")
    return rows


def parse_date(s):
    s = s.strip().replace("\xa0", " ")
    for fmt in [
        "%m/%d/%Y",
        "%m/%d/%y",
        "%d-%b-%Y",
        "%b %d, %Y",
        "%B %d, %Y",
        "%Y-%m-%d",
        "%d/%m/%Y",
    ]:
        try:
            return datetime.datetime.strptime(s, fmt).date().isoformat()
        except ValueError:
            pass
    return None


def debian_support(text):
    """Parse Debian 13's combined support file without losing supported exceptions."""
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split(None, 2)
        if len(fields) < 2 or fields[1] not in [
            "non-supported",
            "limited",
            "supported",
        ]:
            raise ValueError(
                "Debian combined support format changed at line " + str(number)
            )
        pattern, status = fields[:2]
        re.compile(pattern)
        remainder = fields[2] if len(fields) == 3 else ""
        version = date = None
        reason = remainder
        if status == "non-supported":
            values = remainder.split(None, 2)
            if len(values) < 2:
                raise ValueError("Debian ended record needs version and date")
            version, date = values[:2]
            datetime.date.fromisoformat(date)
            reason = values[2] if len(values) > 2 else ""
            status = "ended"
        rows.append(
            {
                "package_pattern": pattern,
                "status": status,
                "version": version,
                "end_date": date,
                "reason": reason,
            }
        )
    if not rows:
        raise ValueError("empty Debian combined support file")
    return rows


def debian_source(fields):
    """Keep an explicit source version when a binNMU differs from its source."""
    value = fields.get("Source", fields["Package"])
    parsed = re.fullmatch(r"([a-z0-9][a-z0-9+.-]*)(?:\s+\(([^)]+)\))?", value)
    if not parsed:
        raise ValueError("invalid Debian Source field")
    return parsed[1], parsed[2] or fields["Version"]


if __name__ == "__main__":
    import sys

    p = pathlib.Path(sys.argv[1])
    print("Microsoft", len(microsoft(p / "microsoft/lifecycle.xlsx")))
    for n in ["broadcom/all-product-dates.html", "adobe/eol.html"]:
        t = tables(p / n)
        print(n, len(t))
        print(t[:1][0][:8] if t else None)


def broadcom(path):
    rows = []
    for table in tables(path):
        if not table or table[0][:2] != ["Product Name", "Release"]:
            continue
        for r in table[1:]:
            if len(r) < 7:
                continue
            rows.append(
                {
                    "vendor": "Broadcom",
                    "product": r[0],
                    "release": r[1],
                    "edition": None,
                    "start": parse_date(r[2]),
                    "service_end": parse_date(r[3]),
                    "product_eol": parse_date(r[4]),
                    "source_updated": parse_date(r[6]),
                    "url": "https://ftpdocs.broadcom.com/WebInterface/phpdocs/0/MSPSaccount/COMPAT/AllProdDates.HTML",
                    "raw": r,
                }
            )
    if len(rows) < 100:
        raise ValueError("Broadcom table layout changed")
    return rows


def adobe(path):
    rows = []
    for table in tables(path):
        if not table or table[0][:2] != ["Product name", "Version"]:
            continue
        for r in table[1:]:
            if len(r) != 6:
                continue
            rows.append(
                {
                    "vendor": "Adobe",
                    "product": r[0],
                    "release": r[1],
                    "edition": r[2],
                    "start": parse_date(r[3]),
                    "core_end": parse_date(r[4]),
                    "extended_end": parse_date(r[5]),
                    "url": "https://www.adobe.com/support/products/enterprise/eol/eol_matrix.html",
                    "raw": r,
                }
            )
    if len(rows) < 50:
        raise ValueError("Adobe table layout changed")
    return rows


def redhat(path):
    result = []
    for table in tables(path):
        if not table or table[0][:3] != [
            "Application Stream",
            "Release Date",
            "Retirement Date",
        ]:
            continue
        for row in table[1:]:
            if len(row) < 4:
                continue
            # Month precision is deliberately retained; do not invent a day.
            result.append(
                {
                    "vendor": "Red Hat",
                    "product": row[0],
                    "release": row[3],
                    "retirement_month": row[2],
                    "release_month": row[1],
                    "url": "https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle",
                    "raw": row,
                }
            )
    return result


def dlp(path):
    components = [
        "Data Loss Prevention",
        "Data Loss Prevention API Detection for Developer Apps Virtual Appliance",
        "Data Loss Prevention API Detection Virtual Appliance",
        "Data Loss Prevention Endpoint Discover",
        "Data Loss Prevention Endpoint Prevent",
        "Data Loss Prevention Enforce",
        "Data Loss Prevention Network Discover",
        "Data Loss Prevention Network Monitor",
        "Data Loss Prevention Network Prevent for Email",
        "Data Loss Prevention Network Prevent for Web Virtual Appliance",
    ]
    rows = []
    for table in tables(path):
        if not table or table[0][:1] != ["DLP Version"]:
            continue
        for raw in table[1:]:
            if len(raw) != 4:
                continue
            dates = re.findall(r"\d{1,2}/\d{1,2}/\d{2,4}", raw[3])
            start = re.findall(r"\d{1,2}/\d{1,2}/\d{2,4}", raw[2])
            end = parse_date(dates[0]) if dates else None
            if end is None:
                raise ValueError("DLP EOS date parse failed")
            for component in components:
                rows.append(
                    {
                        "vendor": "Broadcom",
                        "product": component,
                        "release": raw[0],
                        "edition": None,
                        "start": parse_date(start[0]) if start else None,
                        "service_end": end,
                        "url": "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/ProductAdvisories/End-of-Service-dates-for-Symantec-Data-Loss-Prevention/16164",
                        "scope": "version EOS including maintenance packs; companion ITA dates are separate",
                        "raw": raw,
                    }
                )
    if len(rows) < 140 or len(rows) % 10:
        raise ValueError("DLP table incomplete; review before publishing")
    return rows


def import_ubuntu_oval(db, path, suite, source, asof):
    import bz2
    import collections
    from ubuntu_oval import SUPPORTED_NODE_KINDS

    local = lambda tag: tag.rsplit("}", 1)[-1]
    objects = {}
    tests = {}
    variables = {}
    variable_refs = {}
    ids, references, kinds = set(), set(), collections.Counter()
    db.execute(
        "create table if not exists ubuntu_oval_nodes(suite TEXT,id TEXT,kind TEXT,xml TEXT,primary key(suite,id))"
    )
    db.execute(
        "create table if not exists ubuntu_oval_graph_coverage(suite TEXT primary key,definitions INTEGER,node_counts TEXT,missing_references TEXT,unsupported_kinds TEXT)"
    )
    # Resolve package names first. Conditions are retained, not guessed from their titles.
    with bz2.open(path, "rb") as f:
        for _, node in ET.iterparse(f, events=["end"]):
            tag = local(node.tag)
            if node.attrib.get("id"):
                ids.add(node.attrib["id"])
                for descendant in node.iter():
                    references.update(
                        value
                        for key, value in descendant.attrib.items()
                        if key
                        in [
                            "test_ref",
                            "object_ref",
                            "state_ref",
                            "var_ref",
                            "definition_ref",
                        ]
                    )
                    if local(descendant.tag) == "var_ref" and descendant.text:
                        references.add(descendant.text)
            if node.attrib.get("id") and (
                tag.endswith(("_test", "_object", "_state", "_variable"))
            ):
                kinds[tag] += 1
                db.execute(
                    "insert into ubuntu_oval_nodes values (?,?,?,?)",
                    (
                        suite,
                        node.attrib["id"],
                        tag,
                        ET.tostring(node, encoding="unicode"),
                    ),
                )
            if tag == "dpkginfo_object":
                names = [
                    x.text
                    for x in node
                    if local(x.tag) == "name"
                    and x.attrib.get("operation", "equals") == "equals"
                    and x.text
                ]
                objects[node.attrib.get("id")] = names
                variable_refs[node.attrib.get("id")] = [
                    x.attrib["var_ref"]
                    for x in node
                    if local(x.tag) == "name" and x.attrib.get("var_ref")
                ]
            if tag == "constant_variable":
                variables[node.attrib.get("id")] = [
                    x.text for x in node if local(x.tag) == "value" and x.text
                ]
            if tag == "dpkginfo_test":
                tests[node.attrib.get("id")] = [
                    x.attrib.get("object_ref") for x in node if local(x.tag) == "object"
                ]
            if tag == "definition" or node.attrib.get("id"):
                node.clear()
    for oid, refs in variable_refs.items():
        for ref in refs:
            objects[oid].extend(variables.get(ref, []))
    count = 0
    with bz2.open(path, "rb") as f:
        for _, node in ET.iterparse(f, events=["end"]):
            if local(node.tag) != "definition":
                continue
            id = node.attrib.get("id")
            title = next((x.text for x in node.iter() if local(x.tag) == "title"), None)
            refs = [
                x.attrib.get("ref_id")
                for x in node.iter()
                if local(x.tag) == "reference" and x.attrib.get("source") == "CVE"
            ]
            package_names = set()
            for x in node.iter():
                if local(x.tag) == "criterion":
                    for objectid in tests.get(x.attrib.get("test_ref"), []):
                        package_names.update(objects.get(objectid, []))
            db.execute(
                "insert into ubuntu_oval values (?,?,?,?,?,?,?)",
                (
                    suite,
                    id,
                    title,
                    json.dumps(refs),
                    ET.tostring(node, encoding="unicode"),
                    source,
                    asof,
                ),
            )
            for name in sorted(package_names):
                db.execute(
                    "insert into ubuntu_oval_packages values (?,?,?)", (suite, id, name)
                )
            count += 1
            node.clear()
    db.execute(
        "insert into ubuntu_oval_graph_coverage values (?,?,?,?,?)",
        (
            suite,
            count,
            json.dumps(dict(sorted(kinds.items()))),
            json.dumps(sorted(references - ids)),
            json.dumps(sorted(set(kinds) - SUPPORTED_NODE_KINDS)),
        ),
    )
    return count
