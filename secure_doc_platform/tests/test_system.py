import io
import unittest

import app


class SecureDocSystemTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = app.app.test_client()

    def login(self, username: str, password: str):
        return self.client.post(
            '/login',
            data={'username': username, 'password': password},
            follow_redirects=True,
        )

    def enable_document_access(self, username: str, password: str):
        self.login(username, password)
        self.client.post('/sso/request-document-ticket', follow_redirects=True)

    def test_admin_full_flow(self):
        response = self.login('admin', 'admin123')
        self.assertEqual(response.status_code, 200)
        self.assertIn('TGT', response.get_data(as_text=True))

        response = self.client.post('/sso/request-document-ticket', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('Xác thực hai chiều', response.get_data(as_text=True))

        response = self.client.get('/documents', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('Document Server', response.get_data(as_text=True))

    def test_role_based_visibility(self):
        self.enable_document_access('sinhvien', 'sv123')
        response = self.client.get('/documents', follow_redirects=True)
        body = response.get_data(as_text=True)
        self.assertIn('Huong dan noi bo', body)
        self.assertNotIn('Bao cao quan tri', body)

    def test_upload_document(self):
        self.enable_document_access('giangvien', 'gv123')
        response = self.client.post(
            '/documents/upload',
            data={
                'title': 'Bai giang demo',
                'classification': 'restricted',
                'file': (io.BytesIO(b'Noi dung bai giang'), 'bai_giang.txt'),
            },
            content_type='multipart/form-data',
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('Bai giang demo', response.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
