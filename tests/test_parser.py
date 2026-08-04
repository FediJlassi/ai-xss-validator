import unittest
from src.parser import parse_zap_report

class TestParser(unittest.TestCase):
    def test_parse_zap_report(self):
        # Fake ZAP JSON with one real XSS and one unrelated alert
        fake_data = {
            "site": [
                {
                    "alerts": [
                        {
                            "name": "Cross Site Scripting (Reflected)",
                            "cweid": "79",
                            "pluginid": "40012",
                            "riskdesc": "High (Medium)",
                            "confidence": "2",
                            "instances": [
                                {"uri": "http://test.com", "method": "GET", "param": "id", "evidence": "<script>"}
                            ]
                        },
                        {
                            "name": "SQL Injection",
                            "cweid": "89",
                            "pluginid": "40018",
                            "instances": []
                        }
                    ]
                }
            ]
        }
        
        results = parse_zap_report(fake_data)
        
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].name, "Cross Site Scripting (Reflected)")
        self.assertEqual(results[0].risk, "High")
        self.assertEqual(results[0].cweid, "79")
        self.assertEqual(results[0].instances[0].param, "id")

if __name__ == '__main__':
    unittest.main()