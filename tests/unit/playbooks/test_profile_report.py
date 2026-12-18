"""Consumer-visible rendering checks for the published fleet HTML."""

from pathlib import Path
import re

from jinja2 import Environment, FileSystemLoader, StrictUndefined


TEMPLATES = Path(__file__).resolve().parents[3] / "playbooks" / "templates"


def _finding(role="", category="certificates", title="Classical key"):
    return {
        "rule_id": "pqc.key",
        "title": title,
        "category": category,
        "severity": "high",
        "evidence": {"message": "Classical algorithm observed"},
        "fix_text": "Replace the key",
        "remediation": {"available": bool(role), "role": role},
    }


def _host(name, os_id="", pretty="", passed=1, findings=(), verdicts=("allow",)):
    failed = len(findings)
    return {
        "host": {
            "name": name,
            "os": {"id": os_id, "pretty_name": pretty} if os_id else {},
            "summary": {
                "pass": passed, "fail": failed, "error": 0, "not_checked": 0,
                "total": passed + failed,
                "compliance_score": round(100 * passed / (passed + failed), 1)
                if passed + failed else 0,
            },
            "findings": list(findings),
            "groups": [], "policy": "DEFAULT", "fips_enabled": False,
            "first_kex": {}, "backends": [], "cbom_file": f"{name}.cbom.json",
        },
        "decisions": [{"verdict": verdict, "profile": "example", "as_of": "2026-12-18",
                       "allow_now": verdict == "allow", "current_milestone": "current",
                       "milestones": [], "controls": [], "expiring": []}
                      for verdict in verdicts],
    }


def _render(hosts):
    counts = {key: sum(decision["verdict"] == key
                       for host in hosts for decision in host["decisions"])
              for key in ("allow", "deprecated", "deny", "not_applicable")}
    counts["hosts"] = len(hosts)
    report = {"generated_at": "2026-12-18", "as_of": "", "profiles": ["example"],
              "counts": counts, "hosts": hosts}
    env = Environment(loader=FileSystemLoader(TEMPLATES), undefined=StrictUndefined)
    return env.get_template("profile_report.html.j2").render(pqc_profile_report=report)


def _mixed_hosts():
    role = "pqc.ansible.remediate_sshd"
    return [
        _host("rhel8", "rhel", "Red Hat Enterprise Linux 8", 2,
              [_finding(role), _finding(role), _finding()], ("allow", "deny")),
        _host("rhel9", "rhel", "Red Hat Enterprise Linux 9"),
        _host("rhel10", "rhel", "Red Hat Enterprise Linux 10"),
        _host("sles6", "sles", "SUSE Linux Enterprise Server 15 SP6", 1,
              [_finding(role)], ("deprecated",)),
        _host("sles7", "sles", "SUSE Linux Enterprise Server 15 SP7", 0,
              [_finding()], ("not_applicable",)),
        _host("ubuntu22", "ubuntu", "Ubuntu 22.04", 3,
              [_finding(category="tls")]),
        _host("ubuntu24", "ubuntu", "Ubuntu 24.04"),
        _host("ubuntu26", "ubuntu", "Ubuntu 26.04"),
        _host("unknown"),
    ]


def test_fleet_posture_os_and_remediation_across_mixed_inventory():
    html = _render(_mixed_hosts())
    for os_name in ("Red Hat Enterprise Linux 8", "Red Hat Enterprise Linux 9",
                    "Red Hat Enterprise Linux 10", "SUSE Linux Enterprise Server 15 SP6",
                    "SUSE Linux Enterprise Server 15 SP7", "Ubuntu 22.04",
                    "Ubuntu 24.04", "Ubuntu 26.04", "Unknown OS"):
        assert os_name in html
    assert 'data-name="rhel8" data-os="rhel" data-verdict="deny"' in html
    assert 'data-name="sles7" data-os="sles" data-verdict="not_applicable"' in html
    assert '<span class="os-mark ubuntu" aria-hidden="true">U</span>' in html
    assert 'class="num">9</div><div class="lbl">Endpoints' in html
    assert 'class="num">6</div><div class="lbl">Failed crypto checks' in html
    assert re.search(r'<td>pqc\.ansible\.remediate_sshd</td>\s*<td>Ansible role</td>\s*<td>2</td>\s*<td>3</td>', html)
    assert re.search(r'<td>Manual: certificates</td>\s*<td>Manual review</td>\s*<td>2</td>\s*<td>2</td>', html)
    assert 'Failed cryptographic findings' in html


def test_no_evaluated_checks_and_untrusted_finding_text():
    host = _host("host<unsafe>", passed=0, findings=(), verdicts=("not_applicable",))
    html = _render([host])
    assert '0%</div><div class="lbl">Evaluated checks passing' in html
    assert 'No failed findings with remediation opportunities.' in html
    assert 'host&lt;unsafe&gt;' in html
    assert 'host<unsafe>' not in html
    host["host"]["findings"] = [_finding(title="<script>alert(1)</script>")]
    html = _render([host])
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html
    assert '<script>alert(1)</script>' not in html
