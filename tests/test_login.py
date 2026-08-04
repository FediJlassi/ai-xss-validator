import unittest
from unittest.mock import patch, MagicMock

# Import the login function from where it actually lives!
from src.zap_orchestrator import login_and_get_session

class TestLogin(unittest.TestCase):
    # Notice we patch 'src.zap_orchestrator.requests.Session' to match the new import path
    @patch('src.zap_orchestrator.requests.Session')
    def test_login_and_get_session(self, mock_session_class):
        mock_session_instance = MagicMock()
        mock_session_class.return_value = mock_session_instance
        
        # Fake responses to bypass the login sequence
        mock_setup_res = MagicMock()
        mock_setup_res.text = '<input name="user_token" value="fake_token">'
        
        mock_index_res = MagicMock()
        mock_index_res.text = 'Welcome admin! Logout' # Simulates successful login
        
        # Assign fake responses to the mock session's get()
        mock_session_instance.get.side_effect = [
            mock_setup_res,  # setup.php
            mock_setup_res,  # login.php
            mock_index_res,  # index.php check
            mock_setup_res   # security.php
        ]
        
        # Fake the cookie assignment
        mock_session_instance.cookies.get.return_value = "fake_php_sess_id_123"
        
        phpsessid = login_and_get_session("http://fake.local", "admin", "password")
        
        self.assertEqual(phpsessid, "fake_php_sess_id_123")
        self.assertEqual(mock_session_instance.post.call_count, 3)

if __name__ == '__main__':
    unittest.main()