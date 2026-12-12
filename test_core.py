# Created and owned by Shoukhin.
import unittest,json,copy,tempfile
from pathlib import Path
from unittest.mock import patch,MagicMock
from core import run
E=json.loads(Path(__file__).with_name("example.json").read_text())
class Tests(unittest.TestCase):
    def test_interface(self):
        self.assertEqual(run(E)["interfaces"]["types"],{"ether":1})
    def test_route(self):
        self.assertEqual(run(E)["routes"]["active"],1)
    def test_filters(self):
        self.assertEqual(run(E)["filter"]["disabled"],1)
    def test_redaction(self):
        s=json.dumps(run(E));self.assertNotIn("192.0.2",s);self.assertNotIn("synthetic",s);self.assertNotIn("demo",s)
    def test_custom_chain(self):
        d=copy.deepcopy(E);d["filter"][0]["chain"]="private-chain";self.assertEqual(run(d)["filter"]["chains"]["other"],1)
    def test_collect(self):
        from core import collect
        with patch("core.router_auth",return_value="Basic synthetic"),patch("core.get",side_effect=[E[k] for k in ("interfaces","routes","filter")]) as q:self.assertEqual(collect("https://example.test"),run(E));self.assertEqual(q.call_count,3)
