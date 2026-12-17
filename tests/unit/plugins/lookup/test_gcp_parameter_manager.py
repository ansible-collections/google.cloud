# Copyright (c) 2026, Google Inc.
# GNU General Public License v3.0+ https://www.gnu.org/licenses/gpl-3.0.txt

from __future__ import annotations

import base64
import unittest
from unittest import mock

from ansible.plugins.loader import lookup_loader
from ansible.utils.display import Display
from ansible_collections.google.cloud.plugins.lookup import gcp_parameter_manager

TOKEN = "ya29.not-a-real-token"
SA_INFO = {"type": "service_account", "private_key": "not-a-real-key"}
VALUE = "db_password: TOPSECRET-value"
VALUE_B64 = base64.b64encode(VALUE.encode("utf-8")).decode("ascii")


def _response(status_code, body, url):
    response = mock.Mock()
    response.status_code = status_code
    response.json.return_value = body
    response.request.url = url
    return response


class FakeSession(object):
    """Stands in for GcpSession and answers the list and render calls."""

    def __init__(self, module, product):
        self.module = module

    def get(self, url):
        if url.endswith(":render"):
            return _response(
                200,
                {
                    "parameterVersion": "projects/p/locations/global/parameters/s/versions/v1",
                    "payload": {"data": VALUE_B64},
                    "renderedPayload": VALUE_B64,
                },
                url,
            )
        return _response(
            200,
            {"parameterVersions": [{"name": "projects/p/locations/global/parameters/s/versions/v1"}]},
            url,
        )


class TestParameterManagerLogging(unittest.TestCase):
    def _run(self, **kwargs):
        lookup = lookup_loader.get("google.cloud.gcp_parameter_manager")
        with (
            mock.patch.object(gcp_parameter_manager, "GcpSession", FakeSession),
            mock.patch.object(Display, "vvv") as vvv,
        ):
            result = lookup.run([], None, key="s", project="p", **kwargs)
        logged = "\n".join(str(c) for c in vvv.call_args_list)
        return result, logged

    def test_access_token_and_value_not_logged(self):
        result, logged = self._run(auth_kind="accesstoken", access_token=TOKEN)

        self.assertEqual(result, [VALUE.encode("utf-8")])
        self.assertIn("Module Parameters", logged)
        self.assertIn(":render", logged)
        self.assertNotIn(TOKEN, logged)
        self.assertNotIn(VALUE_B64, logged)
        self.assertNotIn("TOPSECRET", logged)

    def test_service_account_info_not_logged(self):
        result, logged = self._run(auth_kind="serviceaccount", service_account_info=SA_INFO)

        self.assertEqual(result, [VALUE.encode("utf-8")])
        self.assertNotIn("not-a-real-key", logged)
        self.assertNotIn(VALUE_B64, logged)
