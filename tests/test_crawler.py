import unittest
from unittest.mock import MagicMock
from src.crawler import discover_dvwa_parameters

class TestCrawler(unittest.TestCase):
    def test_discover_dvwa_parameters(self):
        mock_session = MagicMock()
        
        # 1. Page containing sample DVWA links and forms
        page_with_links = MagicMock()
        page_with_links.text = """
            <a href="vulnerabilities/xss_r/?name=test">Link</a>
            <form action="vulnerabilities/sqli/" method="GET">
                <input type="text" name="id">
                <input type="submit" name="Submit">
            </form>
        """
        
        # 2. Blank page for subsequent requests
        empty_page = MagicMock()
        empty_page.text = "<html></html>"
        
        # 3. Return 'page_with_links' on the 1st request, empty page after
        call_count = 0
        def fake_get(url, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return page_with_links
            return empty_page
            
        mock_session.get.side_effect = fake_get
        
        target_url = "http://fake-dvwa.local"
        endpoints = discover_dvwa_parameters(mock_session, target_url)
        
        # Verify the crawler extracted endpoints successfully
        self.assertTrue(len(endpoints) >= 1)

if __name__ == '__main__':
    unittest.main()