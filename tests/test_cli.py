import json

from blindspots.cli import main

RULE = """title: {title}
id: {rid}
status: test
level: high
logsource:
    product: windows
    category: {category}
detection:
    selection:
{selection}
    condition: selection
"""

CONFIG = r"""<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <ParentImage condition="end with">\updater.exe</ParentImage>
      </ProcessCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ImageLoad onmatch="include"/>
    </RuleGroup>
  </EventFiltering>
</Sysmon>"""


def write_rule(root, name, **kw):
    d = root / "rules" / "windows" / kw["category"]
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(RULE.format(**kw), encoding="utf-8")


def test_check_lists_dead_rules_and_writes_a_patch(tmp_path, capsys):
    sigma = tmp_path / "sigma"
    write_rule(sigma, "a.yml", title="Shell from updater", rid="00000000-0000-0000-0000-000000000001",
               category="process_creation",
               selection="        ParentImage|endswith: '\\\\updater.exe'\n        Image|endswith: '\\\\cmd.exe'")
    write_rule(sigma, "b.yml", title="Odd DLL", rid="00000000-0000-0000-0000-000000000002", category="image_load",
               selection="        ImageLoaded|endswith: '\\\\odd.dll'")
    write_rule(sigma, "c.yml", title="Whoami", rid="00000000-0000-0000-0000-000000000003",
               category="process_creation", selection="        Image|endswith: '\\\\whoami.exe'")
    cfg = tmp_path / "config.xml"
    cfg.write_text(CONFIG, encoding="utf-8")
    patched, js = tmp_path / "patched.xml", tmp_path / "v.json"
    assert main(["check", str(cfg), "--sigma", str(sigma), "--min-level", "low", "--patch", str(patched),
                 "--json", str(js)]) == 0
    out = capsys.readouterr().out
    assert "Shell from updater" in out and "Odd DLL" in out and "Whoami" not in out.split("Dead rules")[1]
    report = json.loads(js.read_text())
    assert report["verdicts"]["00000000-0000-0000-0000-000000000001"] == "dead:exclude"
    assert report["verdicts"]["00000000-0000-0000-0000-000000000002"] == "dead:disabled"
    assert report["verdicts"]["00000000-0000-0000-0000-000000000003"] == "partial:exposed"
    assert report["repair"]["dead_before"] == 2 and report["repair"]["dead_after"] == 0
    text = patched.read_text()
    assert 'condition="not end with">\\cmd.exe<' in text and "\\odd.dll" in text
