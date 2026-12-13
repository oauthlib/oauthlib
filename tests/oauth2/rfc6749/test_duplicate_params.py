from unittest.mock import MagicMock

import pytest

from oauthlib.common import Request
from oauthlib.oauth2 import (
    AuthorizationCodeGrant,
    ClientCredentialsGrant,
    InvalidRequestError,
    ResourceOwnerPasswordCredentialsGrant,
)
from oauthlib.oauth2.rfc6749.endpoints.introspect import IntrospectEndpoint
from oauthlib.oauth2.rfc6749.endpoints.revocation import RevocationEndpoint
from oauthlib.oauth2.rfc8628.grant_types.device_code import DeviceCodeGrant

HEADERS = {'Content-Type': 'application/x-www-form-urlencoded'}


def make_validator():
    validator = MagicMock()
    validator.client_authentication_required.return_value = False
    validator.authenticate_client.return_value = True
    validator.authenticate_client_id.return_value = True
    return validator


def make_request(body):
    return Request('https://example.com/token', http_method='POST',
                   body=body, headers=HEADERS)


@pytest.mark.parametrize(('grant', 'body'), [
    (AuthorizationCodeGrant,
     'grant_type=authorization_code&code=a&code=b&client_id=c1'),
    (AuthorizationCodeGrant,
     'grant_type=authorization_code&code=a&code_verifier=x&code_verifier=y&client_id=c1'),
    (ClientCredentialsGrant,
     'grant_type=client_credentials&client_id=a&client_id=b'),
    (ResourceOwnerPasswordCredentialsGrant,
     'grant_type=password&username=u&password=p&client_id=a&client_id=b'),
    (DeviceCodeGrant,
     'grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=a&device_code=b&client_id=c1'),
    (DeviceCodeGrant,
     'grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=a&client_id=x&client_id=y'),
])
def test_duplicate_grant_parameters_rejected(grant, body):
    with pytest.raises(InvalidRequestError, match='Duplicate'):
        grant(make_validator()).validate_token_request(make_request(body))


@pytest.mark.parametrize(('endpoint', 'method'), [
    (IntrospectEndpoint, 'validate_introspect_request'),
    (RevocationEndpoint, 'validate_revocation_request'),
])
@pytest.mark.parametrize('body', [
    'token=a&token=b&client_id=c1',
    'token=a&token_type_hint=access_token&token_type_hint=refresh_token&client_id=c1',
    'token=a&client_id=x&client_id=y',
])
def test_duplicate_endpoint_parameters_rejected(endpoint, method, body):
    with pytest.raises(InvalidRequestError, match='Duplicate'):
        getattr(endpoint(make_validator()), method)(make_request(body))
