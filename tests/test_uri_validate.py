from datetime import datetime
import unittest

from oauthlib.uri_validate import is_absolute_uri

from tests.unittest import TestCase


class UriValidateTest(TestCase):

    def test_is_absolute_uri(self):
        self.assertIsNotNone(is_absolute_uri('schema://example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://example.com'))
        self.assertIsNotNone(is_absolute_uri('https://example.com:443/path'))
        self.assertIsNotNone(is_absolute_uri('https://example.com:443/'))
        self.assertIsNotNone(is_absolute_uri('https://example.com:443'))
        self.assertIsNotNone(is_absolute_uri('http://example.com'))
        self.assertIsNotNone(is_absolute_uri('http://example.com/path'))
        self.assertIsNotNone(is_absolute_uri('http://example.com:80/path'))

    def test_userinfo(self):
        # userinfo = *( unreserved / pct-encoded / sub-delims / ":" )  (RFC 3986 §3.2.1)
        # multi-character userinfo
        self.assertIsNotNone(is_absolute_uri('https://ab@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://user@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://user:pass@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://user:@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://user:pass@example.com:443/path?foo=bar'))
        # unreserved characters: "-" / "." / "_" / "~" plus alphanumerics
        self.assertIsNotNone(is_absolute_uri('https://user-name_1.~@example.com/path'))
        # sub-delims in userinfo
        self.assertIsNotNone(is_absolute_uri('https://u$er+name@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://user;name@example.com/path'))
        self.assertIsNotNone(is_absolute_uri("https://user!name'()*=@example.com/path"))
        # percent-encoded triplets, alone and mixed with plain characters
        self.assertIsNotNone(is_absolute_uri('https://%75ser@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://user%41name@example.com/path'))
        self.assertIsNotNone(is_absolute_uri('https://us%65r:p%40ss@example.com/path'))

    def test_userinfo_invalid(self):
        # malformed percent-encoding in userinfo must still fail
        self.assertIsNone(is_absolute_uri('https://user%4@example.com/path'))
        self.assertIsNone(is_absolute_uri('https://user%zz@example.com/path'))
        # characters outside the userinfo production must still fail
        self.assertIsNone(is_absolute_uri('https://us er@example.com/path'))
        self.assertIsNone(is_absolute_uri('https://user[name@example.com/path'))
        self.assertIsNone(is_absolute_uri('https://user@@example.com/path'))

    def test_query(self):
        self.assertIsNotNone(is_absolute_uri('http://example.com:80/path?foo'))
        self.assertIsNotNone(is_absolute_uri('http://example.com:80/path?foo=bar'))
        self.assertIsNotNone(is_absolute_uri('http://example.com:80/path?foo=bar&fruit=banana'))

    def test_fragment_forbidden(self):
        self.assertIsNone(is_absolute_uri('http://example.com:80/path#foo'))
        self.assertIsNone(is_absolute_uri('http://example.com:80/path#foo=bar'))
        self.assertIsNone(is_absolute_uri('http://example.com:80/path#foo=bar&fruit=banana'))

    def test_combined_forbidden(self):
        self.assertIsNone(is_absolute_uri('http://example.com:80/path?foo#bar'))
        self.assertIsNone(is_absolute_uri('http://example.com:80/path?foo&bar#fruit'))
        self.assertIsNone(is_absolute_uri('http://example.com:80/path?foo=1&bar#fruit=banana'))
        self.assertIsNone(is_absolute_uri('http://example.com:80/path?foo=1&bar=2#fruit=banana&bar=foo'))

    def test_custom_scheme(self):
        self.assertIsNotNone(is_absolute_uri('com.example.bundle.id://'))

    def test_ipv6_bracket(self):
        self.assertIsNotNone(is_absolute_uri('http://[::1]:38432/path'))
        self.assertIsNotNone(is_absolute_uri('http://[::1]/path'))
        self.assertIsNotNone(is_absolute_uri('http://[fd01:0001::1]/path'))
        self.assertIsNotNone(is_absolute_uri('http://[fd01:1::1]/path'))
        self.assertIsNotNone(is_absolute_uri('http://[0123:4567:89ab:cdef:0123:4567:89ab:cdef]/path'))
        self.assertIsNotNone(is_absolute_uri('http://[0123:4567:89ab:cdef:0123:4567:89ab:cdef]:8080/path'))

    @unittest.skip("ipv6 edge-cases not supported")
    def test_ipv6_edge_cases(self):
        self.assertIsNotNone(is_absolute_uri('http://2001:db8::'))
        self.assertIsNotNone(is_absolute_uri('http://::1234:5678'))
        self.assertIsNotNone(is_absolute_uri('http://2001:db8::1234:5678'))
        self.assertIsNotNone(is_absolute_uri('http://2001:db8:3333:4444:5555:6666:7777:8888'))
        self.assertIsNotNone(is_absolute_uri('http://2001:db8:3333:4444:CCCC:DDDD:EEEE:FFFF'))
        self.assertIsNotNone(is_absolute_uri('http://0123:4567:89ab:cdef:0123:4567:89ab:cdef/path'))
        self.assertIsNotNone(is_absolute_uri('http://::'))
        self.assertIsNotNone(is_absolute_uri('http://2001:0db8:0001:0000:0000:0ab9:C0A8:0102'))

    @unittest.skip("ipv6 dual ipv4 not supported")
    def test_ipv6_dual(self):
        self.assertIsNotNone(is_absolute_uri('http://2001:db8:3333:4444:5555:6666:1.2.3.4'))
        self.assertIsNotNone(is_absolute_uri('http://::11.22.33.44'))
        self.assertIsNotNone(is_absolute_uri('http://2001:db8::123.123.123.123'))
        self.assertIsNotNone(is_absolute_uri('http://::1234:5678:91.123.4.56'))
        self.assertIsNotNone(is_absolute_uri('http://::1234:5678:1.2.3.4'))
        self.assertIsNotNone(is_absolute_uri('http://2001:db8::1234:5678:5.6.7.8'))

    def test_ipv4(self):
        self.assertIsNotNone(is_absolute_uri('http://127.0.0.1:38432/'))
        self.assertIsNotNone(is_absolute_uri('http://127.0.0.1:38432/'))
        self.assertIsNotNone(is_absolute_uri('http://127.1:38432/'))

    def test_failures(self):
        self.assertIsNone(is_absolute_uri('http://example.com:notaport/path'))
        self.assertIsNone(is_absolute_uri('wrong'))
        self.assertIsNone(is_absolute_uri('http://[:1]:38432/path'))
        self.assertIsNone(is_absolute_uri('http://[abcd:efgh::1]/'))

    def test_recursive_regex(self):
        t0 = datetime.now()
        is_absolute_uri('http://[::::::::::::::::::::::::::]/path')
        t1 = datetime.now()
        spent = t1 - t0
        self.assertGreater(0.1, spent.total_seconds(), "possible recursive loop detected")
