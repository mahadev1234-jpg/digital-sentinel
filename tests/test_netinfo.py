from sentinel import netinfo

def test_classify():
    assert netinfo.classify("10.0.0.5") == "private"
    assert netinfo.classify("100.64.1.1").startswith("shared")
    assert netinfo.classify("8.8.8.8") == "public"
    assert netinfo.classify("nonsense") == "invalid"

def test_unknown_is_not_a_change(tmp_path):
    db = str(tmp_path / "n.db")
    for value in ("8.8.8.8", None, "8.8.8.8"):
        assert netinfo.record({"public IP": value}, db) == []
    assert len(netinfo.record({"public IP": "1.1.1.1"}, db)) == 1
