# Copyright (c) 2026, Google Inc.
# GNU General Public License v3.0+ https://www.gnu.org/licenses/gpl-3.0.txt

from __future__ import annotations

import base64
import unittest
from unittest import mock

from ansible.plugins.loader import lookup_loader
from ansible.utils.display import Display
from ansible_collections.google.cloud.plugins.lookup import gcp_secret_manager
from ansible_collections.google.cloud.plugins.module_utils import gcp_utils

TOKEN = "ya29.not-a-real-token"
SA_CONTENTS = '{"type": "service_account", "private_key": "not-a-real-key"}'
SECRET = "TOPSECRET-value"
SECRET_B64 = base64.b64encode(SECRET.encode("utf-8")).decode("ascii")


def _response(status_code, body, url):
    response = mock.Mock()
    response.status_code = status_code
    response.json.return_value = body
    response.request.url = url
    return response


class FakeSession(object):
    """Stands in for GcpSession and answers the list and access calls."""

    def __init__(self, module, product):
        self.module = module

    def get(self, url):
        if url.endswith(":access"):
            return _response(
                200,
                {"name": "projects/p/secrets/s/versions/2", "payload": {"data": SECRET_B64}},
                url,
            )
        return _response(
            200,
            {"versions": [{"name": "projects/p/secrets/s/versions/1"}, {"name": "projects/p/secrets/s/versions/2"}]},
            url,
        )


class TestSecretManagerLogging(unittest.TestCase):
    def _run(self, **kwargs):
        lookup = lookup_loader.get("google.cloud.gcp_secret_manager")
        with mock.patch.object(gcp_secret_manager, "GcpSession", FakeSession), mock.patch.object(Display, "vvv") as vvv:
            result = lookup.run([], None, key="s", project="p", **kwargs)
        logged = "\n".join(str(c) for c in vvv.call_args_list)
        return result, logged

    def test_access_token_and_secret_not_logged(self):
        result, logged = self._run(auth_kind="accesstoken", access_token=TOKEN)

        self.assertEqual(result, [SECRET])
        self.assertIn("Module Parameters", logged)
        self.assertIn(":access", logged)
        self.assertNotIn(TOKEN, logged)
        self.assertNotIn(SECRET_B64, logged)
        self.assertNotIn(SECRET, logged)

    def test_service_account_contents_not_logged(self):
        result, logged = self._run(auth_kind="serviceaccount", service_account_contents=SA_CONTENTS)

        self.assertEqual(result, [SECRET])
        self.assertNotIn("not-a-real-key", logged)
        self.assertNotIn(SECRET_B64, logged)

    def test_error_response_is_still_logged(self):
        class ErrorSession(FakeSession):
            def get(self, url):
                if url.endswith(":access"):
                    return _response(403, {"error": {"message": "permission denied"}}, url)
                return super(ErrorSession, self).get(url)

        lookup = lookup_loader.get("google.cloud.gcp_secret_manager")
        with (
            mock.patch.object(gcp_secret_manager, "GcpSession", ErrorSession),
            mock.patch.object(Display, "vvv") as vvv,
            mock.patch.object(Display, "warning"),
        ):
            lookup.run([], None, key="s", project="p", auth_kind="accesstoken", access_token=TOKEN, on_error="warn")
        logged = "\n".join(str(c) for c in vvv.call_args_list)

        self.assertIn("permission denied", logged)
        self.assertNotIn(TOKEN, logged)


class TestRedactParams(unittest.TestCase):
    def test_masks_only_set_credentials(self):
        params = {"key": "s", "access_token": TOKEN, "service_account_contents": None, "project": "p"}

        redacted = gcp_utils.redact_params(params)

        self.assertEqual(redacted["access_token"], gcp_utils.REDACTED)
        self.assertIsNone(redacted["service_account_contents"])
        self.assertEqual(redacted["key"], "s")
        # the params used for the API calls are left alone
        self.assertEqual(params["access_token"], TOKEN)
