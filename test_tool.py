# Created and owned by Shoukhin.
import unittest
from tool import audit
def r(name,source="192.0.2.0/24",destination="198.51.100.0/24",protocol="tcp",action="allow",ports=None):
    return dict(id=name,source=source,destination=destination,protocol=protocol,action=action,ports=ports)
class Tests(unittest.TestCase):
    def test_conflict(self):
        result=audit([r("a"),r("b",source="192.0.2.0/25",action="deny",ports=[443,443])])
        self.assertEqual(result["fully_shadowed"],[{"rule":"b","covered_by":"a","conflicting_actions":True}])
    def test_same_action(self):
        self.assertFalse(audit([r("a"),r("b")])["fully_shadowed"][0]["conflicting_actions"])
    def test_partial_port(self):
        self.assertEqual(audit([r("a",ports=[100,200]),r("b",ports=[150,250])])["fully_shadowed"],[])
    def test_any_protocol(self):
        self.assertEqual(len(audit([r("a",protocol="any"),r("b",protocol="udp")])["fully_shadowed"]),1)
    def test_protocol_distinct(self):
        self.assertEqual(audit([r("a"),r("b",protocol="udp")])["fully_shadowed"],[])
    def test_ipv6(self):
        a=r("a",source="2001:db8::/32",destination="2001:db8:1::/48",protocol="any")
        b=r("b",source="2001:db8:2::/48",destination="2001:db8:1::/64",protocol="icmp")
        self.assertEqual(len(audit([a,b])["fully_shadowed"]),1)
        self.assertEqual(audit([r("c"),a])["fully_shadowed"],[])
    def test_union_not_modeled(self):
        self.assertEqual(audit([r("a",source="192.0.2.0/25"),r("b",source="192.0.2.128/25"),r("c")])["fully_shadowed"],[])
    def test_invalid(self):
        for rules in (None,[r("a",ports=[10,9])],[r("a",protocol="any",ports=[1,2])],[r("a"),r("a")],[r("a",source="192.0.2.1/24")],[r("a",source="2001:db8::/32")]):
            with self.assertRaises(ValueError): audit(rules)
