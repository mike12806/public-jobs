#!/usr/bin/env python3
"""Email report on vulnerabilities in the images the cluster runs.

Harbor (harbor.mfaherty.net) rescans everything it caches at 00:00 UTC. This
reads those results, for the images in use (pods and CronJobs). The images the
cluster and Harbor need to start are pulled directly instead, so Harbor never
sees them: Trivy scans those here, on the GitHub runner. Neither part adds load
to the cluster. An issue is one of:
  - a critical vulnerability that has a fixed version
  - any vulnerability on CISA's known-exploited list, fixed or not
  - an image that couldn't be scanned, or whose Harbor result is older than
    MAX_SCAN_AGE_DAYS. Harbor 2.16 can lose queued scans, and then skips those
    images every night without an error.

An email is written only when there is an issue that wasn't in an earlier one.
What was already reported is remembered as keyed hashes in the state file, and
nothing but counts is printed, because public-jobs' logs and caches are public.

It also writes an overview of everything open, grouped by app (namespace), which
the workflow emails once a week.
"""
import concurrent.futures as cf
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HOST = "harbor.mfaherty.net"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
REPORT_TYPE = "application/vnd.security.vulnerability.report; version=1.1"
MANIFESTS = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
MAX_SCAN_AGE_DAYS = 3
# Third-party code: it gets no secrets, and the workflow blocks containers from
# the home network. 0.69.4 was a compromised release, so keep the digest.
TRIVY = os.environ.get("TRIVY_IMAGE", "")
# A missing scan is reported on the second day it is seen: an image pulled
# minutes ago hasn't been scanned yet.
UNSCANNED_GRACE_DAYS = 1
FORGET_AFTER_DAYS = 30


def get_json(url, headers=None):
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", **(headers or {})})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code < 500 or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(5)


def parse_image(image):
    """'host/project/repo:tag@digest' -> (project, repo, tag, digest)."""
    path, _, digest = image.split("/", 1)[1].partition("@")
    match = re.fullmatch(r"([^/]+)/(.+?)(?::([^:/]+))?", path)
    return match[1], match[2], match[3] or ("" if digest else "latest"), digest


def images_in_use(pods, cronjobs):
    """{image: namespaces that run it}"""
    specs = [(p["metadata"]["namespace"], p["spec"]) for p in pods]
    specs += [(c["metadata"]["namespace"], c["spec"]["jobTemplate"]["spec"]["template"]["spec"]) for c in cronjobs]
    images = {}
    for namespace, spec in specs:
        for container in (spec.get("initContainers") or []) + spec["containers"]:
            images.setdefault(container["image"], set()).add(namespace)
    return images


def artifact_url(project, repo, ref):
    # Harbor wants a repository name with slashes encoded twice.
    name = urllib.parse.quote(urllib.parse.quote(repo, safe=""), safe="")
    return f"https://{HOST}/api/v2.0/projects/{project}/repositories/{name}/artifacts/{ref}"


def find_artifact(project, repo, ref):
    """Harbor's record of an image, or None. Harbor doesn't always keep the
    multi-arch index a tag or digest names, only the amd64 image inside it."""
    try:
        return get_json(artifact_url(project, repo, ref) + "?with_scan_overview=true")
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    scope = urllib.parse.quote(f"repository:{project}/{repo}:pull")
    token = get_json(f"https://{HOST}/service/token?service=harbor-registry&scope={scope}")["token"]
    try:
        index = get_json(f"https://{HOST}/v2/{project}/{repo}/manifests/{ref}",
                         {"Authorization": f"Bearer {token}", "Accept": MANIFESTS})
        for child in index.get("manifests", []):
            platform = child.get("platform", {})
            if (platform.get("os"), platform.get("architecture")) == ("linux", "amd64"):
                return get_json(artifact_url(project, repo, child["digest"]) + "?with_scan_overview=true")
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    return None


def scan_problem(artifact, now):
    """Why an artifact has no usable recent scan, or None when it has one."""
    if artifact is None:
        return "Harbor has no record of it"
    scans = list((artifact.get("scan_overview") or {}).values())
    if not scans:
        return "never scanned"
    if scans[0]["scan_status"] != "Success":
        return f"last scan is {scans[0]['scan_status'].lower()}"
    ended = dt.datetime.fromisoformat(scans[0]["end_time"].replace("Z", "+00:00"))
    age = (now - ended).days
    return f"last scanned {age} days ago" if age > MAX_SCAN_AGE_DAYS else None


def check_image(image, now):
    project, repo, tag, digest = parse_image(image)
    artifact = find_artifact(project, repo, digest or tag)
    result = {"name": f"{project}/{repo}", "tag": tag or digest[:19],
              "problem": scan_problem(artifact, now), "vulns": []}
    if result["problem"] is None:
        reports = get_json(artifact_url(project, repo, artifact["digest"]) + "/additions/vulnerabilities",
                           {"X-Accept-Vulnerabilities": REPORT_TYPE})
        if not reports:
            result["problem"] = "scan finished without a report"
        result["vulns"] = [v for r in reports.values() for v in (r.get("vulnerabilities") or [])]
    return result


def image_name(image):
    """An image reference without its tag or digest."""
    return re.sub(r":[^:/]+$", "", image.partition("@")[0])


def trivy(cache, *args):
    return subprocess.run(
        ["docker", "run", "--rm", "--dns", "1.1.1.1", "--cap-drop", "ALL",
         "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-v", f"{cache}:/cache", TRIVY, "--quiet", "--cache-dir", "/cache", *args],
        capture_output=True, text=True, timeout=900)


def parse_trivy(report):
    """Trivy's JSON report -> vulnerabilities in the shape Harbor uses."""
    return [{"id": v["VulnerabilityID"], "severity": v.get("Severity", "UNKNOWN").capitalize(),
             "package": v["PkgName"], "version": v.get("InstalledVersion", ""),
             "fix_version": v.get("FixedVersion", "")}
            for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []]


def scan_directly(image, cache):
    tag = image[len(image_name(image)):].lstrip(":@")[:40]
    result = {"name": image_name(image), "tag": tag, "problem": None, "vulns": []}
    for attempt in range(2):
        try:
            # The databases are shared and read-only here; the scan cache is in
            # memory, because Trivy locks an on-disk one.
            done = trivy(cache, "image", "--image-src", "remote", "--platform", "linux/amd64",
                         "--scanners", "vuln", "--format", "json", "--timeout", "10m",
                         "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update", image)
            if done.returncode == 0:
                result["vulns"] = parse_trivy(json.loads(done.stdout))
                return result
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            pass
        time.sleep(20)
    result["problem"] = "could not be scanned"
    return result


def scan_all_directly(images):
    with tempfile.TemporaryDirectory() as cache:
        for database in ("--download-db-only", "--download-java-db-only"):
            for attempt in range(3):
                if trivy(cache, "image", database).returncode == 0:
                    break
                time.sleep(20)
            else:
                sys.exit(f"Trivy {database} failed")
        with cf.ThreadPoolExecutor(4) as pool:
            return list(pool.map(lambda i: scan_directly(i, cache), images))


def open_vulns(results, kev):
    """(result, vulnerability) for everything worth reporting, one per image and CVE."""
    seen = set()
    for r in results:
        for v in r["vulns"]:
            if v["id"] not in kev and not (v["severity"] == "Critical" and v.get("fix_version")):
                continue
            if (r["name"], v["id"]) not in seen:
                seen.add((r["name"], v["id"]))
                yield r, v


def where(v):
    fix = v.get("fix_version")
    return f"{v['package']} {v['version']}, " + (f"fixed in {fix}" if fix else "no fix yet")


def collect_issues(results, kev):
    """{(image name, issue id): description}, one entry per image and CVE."""
    issues = {(r["name"], "unscanned"): f"{r['tag']}: {r['problem']}" for r in results if r["problem"]}
    for r, v in open_vulns(results, kev):
        text = f"{v['id']} ({v['severity'].lower()}) in {where(v)}"
        issues[r["name"], v["id"]] = ("EXPLOITED IN THE WILD: " if v["id"] in kev else "") + text
    return issues


def update_state(state, issues, key, today):
    """Record today's issues. Returns (new state, issues to report as new)."""
    def digest(issue):
        return hmac.new(key, "\0".join(issue).encode(), hashlib.sha256).hexdigest()

    cutoff = (today - dt.timedelta(days=FORGET_AFTER_DAYS)).isoformat()
    state = {k: dict(v) for k, v in state.items() if v["last"] >= cutoff}
    new = []
    for issue in issues:
        entry = state.setdefault(digest(issue), {"first": today.isoformat(), "mailed": False})
        # A scan problem that went away and came back starts its grace again.
        if issue[1] == "unscanned" and "last" in entry:
            if (today - dt.date.fromisoformat(entry["last"])).days > 1:
                entry.update(first=today.isoformat(), mailed=False)
        entry["last"] = today.isoformat()
        waited = (today - dt.date.fromisoformat(entry["first"])).days
        if not entry["mailed"] and (issue[1] != "unscanned" or waited >= UNSCANNED_GRACE_DAYS):
            entry["mailed"] = True
            new.append(issue)
    return state, new


def section(title, keys, issues):
    lines, last = [title, "-" * len(title)], None
    for name, issue in sorted(keys):
        if name != last:
            lines += ["", name]
            last = name
        lines.append(f"  - {issues[name, issue]}")
    return lines + [""]


def coverage(issues, results, through_harbor):
    no_fix = sum(1 for n, i in {(r["name"], v["id"]) for r in results for v in r["vulns"]
                                if v["severity"] == "Critical"} if (n, i) not in issues)
    return ["Coverage", "--------",
            f"All {len(results)} images the cluster runs: {through_harbor} through Harbor, "
            f"{len(results) - through_harbor} pulled directly and scanned by this job.",
            f"{no_fix} other critical findings have no fixed version yet and are not listed."]


def render_overview(issues, results, kev, through_harbor, notes):
    """Everything open, by app. A package that is outdated in several of an
    app's images is one entry, because one update usually fixes them all."""
    apps, exploited = {}, {}
    for r, v in open_vulns(results, kev):
        app = ", ".join(sorted(r["apps"]))
        for group in [apps] + [exploited] * (v["id"] in kev):
            cves, images = group.setdefault(app, {}).setdefault(where(v), (set(), set()))
            cves.add(v["id"])
            images.add(f"{r['name']}:{r['tag']}")

    def entries(packages):
        lines = []
        for package, (cves, images) in sorted(packages.items(), key=lambda p: (-len(p[1][0]), p[0])):
            lines += [f"  - {package}", f"      {', '.join(sorted(cves))}"]
            lines += [f"      in {image}" for image in sorted(images)]
        return lines

    lines = [f"{len(issues)} open issues in the images the cluster runs: criticals with a fix, "
             "anything known to be exploited, and images without a recent scan.", ""]
    if exploited:
        lines += ["Known to be exploited in the wild", "---------------------------------"]
        for app in sorted(exploited):
            lines += ["", app] + entries(exploited[app])
        lines.append("")
    unscanned = [key for key in issues if key[1] == "unscanned"]
    if unscanned:
        lines += section("No recent scan", unscanned, issues)
    if apps:
        lines += ["By app", "------"]
        # Apps with something exploited first, then the most vulnerabilities.
        for app in sorted(apps, key=lambda a: (a not in exploited, -len(set().union(*(c for c, _ in apps[a].values()))), a)):
            count = len(set().union(*(cves for cves, _ in apps[app].values())))
            lines += ["", f"{app} ({count})"] + entries(apps[app])
        lines.append("")
    return "\n".join(lines + coverage(issues, results, through_harbor) + notes) + "\n"


def render(new, issues, results, through_harbor, notes):
    new, old = set(new), set(issues) - set(new)
    lines = section("New since the last email", new, issues)
    if old:
        lines += section("Also open", old, issues)
    return "\n".join(lines + coverage(issues, results, through_harbor) + notes) + "\n"


def kubectl(kind):
    return json.loads(subprocess.check_output(["kubectl", "get", kind, "-A", "-o", "json"]))["items"]


def main():
    state_file, body_file, overview_file = sys.argv[1:4]
    key = os.environ["STATE_KEY"].encode()
    if not key:
        sys.exit("STATE_KEY is empty")
    now = dt.datetime.now(dt.timezone.utc)
    notes = []
    try:
        kev = {v["cveID"] for v in get_json(KEV_URL)["vulnerabilities"]}
    except Exception as error:  # the scan results are still worth reporting
        print(f"::warning::CISA known-exploited list unavailable: {type(error).__name__}")
        kev = set()
        notes.append("CISA's known-exploited list could not be read, so that check was skipped.")
    images = images_in_use(kubectl("pods"), kubectl("cronjobs"))
    through_harbor = sorted(i for i in images if i.startswith(HOST + "/"))
    if not through_harbor:
        sys.exit("No running image comes through Harbor; expected some")
    with cf.ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda i: check_image(i, now), through_harbor))
    direct = sorted(set(images) - set(through_harbor))
    results += scan_all_directly(direct)
    for image, result in zip(through_harbor + direct, results):
        result["apps"] = images[image]
    issues = collect_issues(results, kev)
    try:
        with open(state_file) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}
    state, new = update_state(state, issues, key, now.date())
    with open(state_file, "w") as f:
        json.dump(state, f)
    with open(body_file, "w") as f:
        f.write(render(new, issues, results, len(through_harbor), notes))
    with open(overview_file, "w") as f:
        f.write(render_overview(issues, results, kev, len(through_harbor), notes))
    print(f"{len(results)} images checked ({len(direct)} directly, {sum(bool(r['problem']) for r in results)} without a result), {len(issues)} open issues, {len(new)} new")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"new={len(new)}\nopen={len(issues)}\n")


if __name__ == "__main__":
    main()
