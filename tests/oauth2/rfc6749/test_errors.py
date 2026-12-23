# -*- coding: utf-8 -*-
from oauthlib.oauth2.rfc6749 import errors

from tests.unittest import TestCase


class RaiseFromErrorTest(TestCase):

    def test_invalid_request_raises_invalid_request_error(self):
        with self.assertRaises(errors.InvalidRequestFatalError) as cm:
            errors.raise_from_error('invalid_request', {})
        self.assertIs(type(cm.exception), errors.InvalidRequestFatalError)

    def test_description_is_passed_on(self):
        params = {'error_description': 'Missing refresh_token'}
        with self.assertRaises(errors.InvalidRequestFatalError) as cm:
            errors.raise_from_error('invalid_request', params)
        self.assertEqual(cm.exception.description, 'Missing refresh_token')

    def test_other_codes_keep_their_class(self):
        with self.assertRaises(errors.InvalidClientError):
            errors.raise_from_error('invalid_client', {})
        with self.assertRaises(errors.AccessDeniedError):
            errors.raise_from_error('access_denied', {})

    def test_unknown_code_raises_custom_error(self):
        with self.assertRaises(errors.CustomOAuth2Error):
            errors.raise_from_error('something_new', {})
