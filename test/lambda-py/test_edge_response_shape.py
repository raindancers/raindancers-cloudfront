"""#80: the refresh and logout viewer-request handlers must answer in the Lambda@Edge shape.

CloudFront rejects a viewer-request response that uses `statusCode` or flat header values
and answers the viewer with 502. Each branch of each handler is run with a CloudFront event
and its response is checked against the shape CloudFront accepts. A Function URL event keeps
the `statusCode` shape.

Pure-stdlib `unittest`. Run by `test/lambda-edge-response-shape.test.ts`, or directly:
    python3 -m unittest discover -s test/lambda-py -p 'test_*.py'
"""

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import sys
import time
import types
import unittest
from unittest.mock import MagicMock

# The handler folders are bundled as Lambda assets, so never leave __pycache__ in them.
sys.dont_write_bytecode = True

LAMBDA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'src', 'cloudfront', 'lambda')
HMAC_KEY = 'test-hmac-key'


def _load(name, config):
    """Import one handler with boto3 and its generated config stubbed out."""
    sys.modules['boto3'] = types.SimpleNamespace(client=lambda *a, **k: MagicMock())
    sys.modules['config_generated'] = types.SimpleNamespace(get_config=lambda: dict(config))
    spec = importlib.util.spec_from_file_location(f'handler_{name.replace("-", "_")}',
                                                  os.path.join(LAMBDA_DIR, name, 'index.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.get_config_cached()
    return module


def _b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


def _session_jwt(claims):
    header = _b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())
    payload = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(HMAC_KEY.encode(), f'{header}.{payload}'.encode(), hashlib.sha256).digest())
    return f'{header}.{payload}.{sig}'


def _edge_event(method='GET', cookie=None, querystring=''):
    headers = {'host': [{'key': 'Host', 'value': 'shop.example.com'}]}
    if cookie:
        headers['cookie'] = [{'key': 'Cookie', 'value': cookie}]
    return {'Records': [{'cf': {'request': {'method': method, 'uri': '/oauth2/x',
                                            'querystring': querystring, 'headers': headers}}}]}


class EdgeShape(unittest.TestCase):
    def assert_edge_shape(self, response, status):
        self.assertNotIn('statusCode', response)
        self.assertNotIn('multiValueHeaders', response)
        self.assertEqual(response['status'], str(status))
        self.assertIsInstance(response['status'], str)
        self.assertIsInstance(response.get('statusDescription', ''), str)
        for name, entries in response['headers'].items():
            self.assertEqual(name, name.lower(), f'header name {name} must be lower case')
            self.assertIsInstance(entries, list, f'header {name} must be a list')
            for entry in entries:
                self.assertEqual(set(entry), {'key', 'value'})
                self.assertEqual(entry['key'].lower(), name)
                self.assertIsInstance(entry['value'], str)
        if 'body' in response:
            self.assertIsInstance(response['body'], str)

    def header(self, response, name):
        return [e['value'] for e in response['headers'].get(name, [])]


class CustomUiRefresh(EdgeShape):
    CONFIG = {'hmac_key': HMAC_KEY, 'dynamodb_table_name': 'sessions', 'cognito_client_id': 'client',
              'login_redirect_path': '/login', 'allowed_domains': '[]'}

    def setUp(self):
        self.h = _load('cognito-customui-refresh', self.CONFIG)
        self.h.dynamodb = MagicMock()
        self.h.cognito_idp = MagicMock()
        self.cookie = '__Host-auth_session=' + _session_jwt({'jti': 'sess_old', 'sub': 'u1', 'exp': 1})

    def test_no_cookie_redirects_to_login(self):
        r = self.h.lambda_handler(_edge_event(), None)
        self.assert_edge_shape(r, 302)
        self.assertEqual(self.header(r, 'location'), ['/login?returnTo=/'])

    def test_bad_cookie_clears_session(self):
        r = self.h.lambda_handler(_edge_event(cookie='__Host-auth_session=not.a.jwt'), None)
        self.assert_edge_shape(r, 302)
        self.assertTrue(self.header(r, 'set-cookie')[0].startswith('__Host-auth_session=;'))

    def test_no_stored_refresh_token(self):
        self.h.dynamodb.get_item.return_value = {}
        r = self.h.lambda_handler(_edge_event(cookie=self.cookie), None)
        self.assert_edge_shape(r, 302)

    def test_store_failure_is_503(self):
        self.h.dynamodb.get_item.side_effect = RuntimeError('down')
        r = self.h.lambda_handler(_edge_event(cookie=self.cookie), None)
        self.assert_edge_shape(r, 503)
        self.assertEqual(r['body'], 'Service temporarily unavailable')

    def test_cognito_failure_redirects(self):
        self.h.dynamodb.get_item.return_value = {'Item': {'refresh_token': {'S': 'rt'}}}
        self.h.cognito_idp.initiate_auth.side_effect = RuntimeError('invalid')
        r = self.h.lambda_handler(_edge_event(cookie=self.cookie), None)
        self.assert_edge_shape(r, 302)

    def test_success_sets_new_session(self):
        self.h.dynamodb.get_item.return_value = {'Item': {'refresh_token': {'S': 'rt'}}}
        self.h.cognito_idp.initiate_auth.return_value = {'AuthenticationResult': {'ExpiresIn': 3600}}
        r = self.h.lambda_handler(_edge_event(cookie=self.cookie, querystring='return_to=%2Fuk%2Faccount'), None)
        self.assert_edge_shape(r, 302)
        self.assertEqual(self.header(r, 'location'), ['/uk/account'])
        self.assertTrue(self.header(r, 'set-cookie')[0].startswith('__Host-auth_session=ey'))

    def test_refresh_keeps_auth_time_and_resets_iat(self):
        old = _session_jwt({'jti': 'sess_old', 'sub': 'u1', 'exp': 1, 'iat': 1000, 'auth_time': 1000})
        self.h.dynamodb.get_item.return_value = {'Item': {'refresh_token': {'S': 'rt'}}}
        self.h.cognito_idp.initiate_auth.return_value = {'AuthenticationResult': {'ExpiresIn': 3600}}
        r = self.h.lambda_handler(_edge_event(cookie='__Host-auth_session=' + old), None)
        new = self.header(r, 'set-cookie')[0].split(';')[0].split('=', 1)[1]
        seg = new.split('.')[1]
        claims = json.loads(base64.urlsafe_b64decode(seg + '=' * (-len(seg) % 4)))
        self.assertEqual(claims['auth_time'], 1000)
        self.assertGreater(claims['iat'], 1000)

    def test_function_url_event_keeps_status_code(self):
        r = self.h.lambda_handler({'rawQueryString': '', 'cookies': []}, None)
        self.assertEqual(r['statusCode'], 302)
        self.assertNotIn('status', r)


class CustomUiLogout(EdgeShape):
    CONFIG = {'hmac_key': HMAC_KEY, 'dynamodb_table_name': 'sessions', 'kvs_arn': 'arn:kvs',
              'cognito_client_id': 'client', 'post_logout_redirect_path': '/'}

    def setUp(self):
        self.h = _load('cognito-customui-logout', self.CONFIG)
        self.h.dynamodb = MagicMock()
        self.h.kvs_client = MagicMock()
        self.h.cognito_idp = MagicMock()

    def test_get_is_405(self):
        r = self.h.lambda_handler(_edge_event('GET'), None)
        self.assert_edge_shape(r, 405)
        self.assertEqual(self.header(r, 'allow'), ['POST'])

    def test_post_without_session_is_400(self):
        r = self.h.lambda_handler(_edge_event('POST'), None)
        self.assert_edge_shape(r, 400)

    def test_post_with_session_clears_cookie_and_redirects(self):
        self.h.dynamodb.get_item.return_value = {}
        cookie = '__Host-auth_session=' + _session_jwt({'jti': 'sess_1', 'sub': 'u1', 'exp': int(time.time())})
        r = self.h.lambda_handler(_edge_event('POST', cookie=cookie), None)
        self.assert_edge_shape(r, 302)
        self.assertEqual(self.header(r, 'location'), ['/'])
        self.assertEqual(len(self.header(r, 'set-cookie')), 1)


class EntraRefresh(EdgeShape):
    CONFIG = {'hmac_key': HMAC_KEY, 'dynamodb_table_name': 'sessions', 'allowed_domains': '[]',
              'azure_tenant_id': 'tenant', 'azure_client_id': 'client', 'redirect_uri': 'https://a.example.com/oauth2/callback'}

    def setUp(self):
        self.h = _load('refresh', self.CONFIG)
        self.h.dynamodb = MagicMock()

    def test_no_cookie_redirects(self):
        r = self.h.lambda_handler(_edge_event(), None)
        self.assert_edge_shape(r, 302)

    def test_bad_cookie_clears_session(self):
        r = self.h.lambda_handler(_edge_event(cookie='__Host-auth_session=not.a.jwt'), None)
        self.assert_edge_shape(r, 302)
        self.assertEqual(len(self.header(r, 'set-cookie')), 1)

    def test_error_response_shape(self):
        r = self.h._to_edge_response(self.h.error_response(503, 'Service temporarily unavailable'))
        self.assert_edge_shape(r, 503)


class EntraLogout(EdgeShape):
    CONFIG = {'hmac_key': HMAC_KEY, 'dynamodb_table_name': 'sessions', 'azure_tenant_id': 'tenant',
              'post_logout_redirect_uri': 'https://a.example.com/'}

    def setUp(self):
        self.h = _load('logout', self.CONFIG)
        self.h.dynamodb = MagicMock()
        self.h.kvs_client = MagicMock()

    def test_get_is_405(self):
        r = self.h.lambda_handler(_edge_event('GET'), None)
        self.assert_edge_shape(r, 405)

    def test_post_without_session_is_400(self):
        r = self.h.lambda_handler(_edge_event('POST'), None)
        self.assert_edge_shape(r, 400)

    def test_post_with_bad_session_clears_both_cookies(self):
        r = self.h.lambda_handler(_edge_event('POST', cookie='__Host-auth_session=not.a.jwt'), None)
        self.assert_edge_shape(r, 302)
        cookies = self.header(r, 'set-cookie')
        self.assertEqual(len(cookies), 2)
        self.assertTrue(any(c.startswith('__Host-auth_session=;') for c in cookies))
        self.assertTrue(any(c.startswith('__Host-azure_token=;') for c in cookies))


class Converter(EdgeShape):
    def test_multi_value_headers_and_body(self):
        h = _load('cognito-customui-logout', CustomUiLogout.CONFIG)
        r = h._to_edge_response({'statusCode': 302, 'headers': {'Location': '/'},
                                 'multiValueHeaders': {'Set-Cookie': ['a=1', 'b=2']}, 'body': ''})
        self.assert_edge_shape(r, 302)
        self.assertEqual(r['statusDescription'], 'Found')
        self.assertEqual(self.header(r, 'set-cookie'), ['a=1', 'b=2'])


if __name__ == '__main__':
    unittest.main()
