from blindspots.sysmon import parse

CONFIG = r"""<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude">
        <Image condition="end with">\backup.exe</Image>
        <Rule groupRelation="and">
          <ParentImage condition="image">svchost.exe</ParentImage>
          <CommandLine condition="contains any">-k netsvcs;-k dcomlaunch</CommandLine>
        </Rule>
      </ProcessCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="include">
        <Image condition="contains">\Temp\</Image>
        <Image condition="image">certutil.exe</Image>
      </ProcessCreate>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <ImageLoad onmatch="include"/>
    </RuleGroup>
    <RuleGroup name="" groupRelation="or">
      <DnsQuery onmatch="exclude"/>
    </RuleGroup>
    <FileCreateStreamHash onmatch="include">
      <TargetFilename condition="end with">.exe</TargetFilename>
      <TargetFilename condition="end with">.dll</TargetFilename>
      <Image condition="begin with">C:\Users\</Image>
    </FileCreateStreamHash>
  </EventFiltering>
</Sysmon>"""


def test_semantics(tmp_path):
    p = tmp_path / "c.xml"
    p.write_text(CONFIG)
    cfg = parse(p)
    pc = {"EventID": 1}
    assert cfg.logged({**pc, "Image": "C:\\Windows\\Temp\\x.exe"})                    # included
    assert cfg.logged({**pc, "Image": "C:\\Windows\\System32\\CERTUTIL.EXE"})          # image: name, any case
    assert not cfg.logged({**pc, "Image": "C:\\Tools\\x.exe"})                         # matches no include
    assert not cfg.logged({**pc, "Image": "C:\\Temp\\backup.exe"})                     # exclude wins
    assert not cfg.logged({**pc, "Image": "C:\\Temp\\a.exe", "ParentImage": "C:\\Windows\\svchost.exe",
                           "CommandLine": "svchost -k netsvcs"})                      # compound exclusion
    assert cfg.logged({**pc, "Image": "C:\\Temp\\a.exe", "ParentImage": "C:\\Windows\\svchost.exe",
                       "CommandLine": "svchost -k other"})
    assert not cfg.logged({"EventID": 7, "ImageLoaded": "x.dll"})                     # empty include: nothing
    assert cfg.logged({"EventID": 22, "QueryName": "example.org"})                     # empty exclude: everything
    assert not cfg.logged({"EventID": 11, "TargetFilename": "x.exe"})                  # not configured
    assert cfg.logged({"EventID": 16}) and cfg.logged({"EventID": 4})                  # cannot be filtered
    # outside a rule group (schema > 4.1): OR on one field, AND across fields
    assert cfg.logged({"EventID": 15, "TargetFilename": "a.dll", "Image": "C:\\Users\\u\\x.exe"})
    assert not cfg.logged({"EventID": 15, "TargetFilename": "a.dll", "Image": "C:\\Windows\\x.exe"})
    ok, why = cfg.explain({**pc, "Image": "C:\\Temp\\backup.exe"})
    assert not ok and why == ["ProcessCreate/exclude#1"]
