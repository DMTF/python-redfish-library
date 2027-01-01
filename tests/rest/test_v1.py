# Copyright Notice:
# Copyright 2016-2021 DMTF. All rights reserved.
# License: BSD 3-Clause License. For full text see link:
# https://github.com/DMTF/python-redfish-library/blob/main/LICENSE.md

# -*- encoding: utf-8 -*-
import json
import unittest
from unittest import mock

from redfish.rest.v1 import HttpClient, RetriesExhaustedError, redfish_client


class TestRedFishClient(unittest.TestCase):
    def setUp(self) -> None:
        self.base_url = "http://foo.bar"
        self.username = "rstallman"
        self.password = "123456"
        self.default_prefix = "/custom/redfish/v1/"
        self.sessionkey = "fg687glgkf56vlgkf"
        self.capath = "/path/to/the/dir"
        self.cafile = "filename.test"
        self.timeout = 666
        self.max_retry = 42

    def test_redfish_client(self) -> None:
        # NOTE(hberaud) the client try to connect when we initialize the
        # http client object so we need to catch the retries exception first.
        # In a second time we need to mock the six.http_client to simulate
        # server responses and do some other tests
        with self.assertRaises(RetriesExhaustedError):
            client = redfish_client(base_url=self.base_url)
            # Check the object type
            self.assertTrue(isinstance(client, HttpClient))
            # Check the object attributes values.
            # Here we check if the client object is properly initialized
            self.assertEqual(client.base_url, self.base_url)
            self.assertEqual(client.username, self.username)
            self.assertEqual(client.password, self.password)
            self.assertEqual(client.default_prefix, self.default_prefix)
            self.assertEqual(client.sessionkey, self.sessionkey)
            self.assertEqual(client.capath, self.capath)
            self.assertEqual(client.cafile, self.cafile)
            self.assertEqual(client.timeout, self.timeout)
            self.assertEqual(client.max_retry, self.max_retry)

    def test_redfish_client_no_root_resp(self) -> None:
        client = redfish_client(base_url=self.base_url, check_connectivity=False)
        self.assertIsNone(getattr(client, "root_resp", None))

    @mock.patch("requests.Session.request")
    def test_redfish_client_root_object_initialized_after_login(
        self, mocked_request: mock.Mock
    ) -> None:
        dummy_root_data = '{"Links": {"Sessions": {"@data.id": "/redfish/v1/SessionService/Sessions"}}}'
        dummy_session_response = (
            '{"@odata.type": "#Session.v1_1_2.Session", '
            '"@odata.id": "/redfish/v1/SessionService/Sessions/1", '
            '"Id": "1", "Name": "User Session", "Description": "Manager User Session", '
            '"UserName": "user", "Oem": {}}'
        )
        root_resp = mock.Mock(content=dummy_root_data, status_code=200)
        auth_resp = mock.Mock(
            content=dummy_session_response,
            status_code=200,
            headers={"location": "fake", "x-auth-token": "fake"},
        )
        mocked_request.side_effect = [
            root_resp,
            auth_resp,
        ]
        client = redfish_client(base_url=self.base_url, check_connectivity=False)
        client.login()

        self.assertEqual(client.root, json.loads(dummy_root_data))

    @mock.patch("requests.Session.request")
    def test_put_to_gzip_encoded_resource(self, mocked_request: mock.Mock) -> None:
        # The resource is served with "Content-Encoding: gzip"; requests has already decoded the content
        mocked_request.return_value = mock.Mock(
            content=b'{"Value": 1}', status_code=200, headers={"content-encoding": "gzip"}
        )
        client = redfish_client(base_url=self.base_url, check_connectivity=False)
        response = client.put("/redfish/v1/Resource", body={"Value": 2})
        self.assertEqual(response.status, 200)
        self.assertEqual(mocked_request.call_args[0][0], "PUT")
        self.assertEqual(mocked_request.call_args[1]["data"], '{"Value": 2}')

    @mock.patch("requests.Session.request")
    def test_string_body(self, mocked_request: mock.Mock) -> None:
        mocked_request.return_value = mock.Mock(content=b"", status_code=204, headers={})
        client = redfish_client(base_url=self.base_url, check_connectivity=False)
        response = client.post("/redfish/v1/Oem/Action", body="unstructured text")
        self.assertEqual(response.status, 204)
        self.assertEqual(mocked_request.call_args[1]["data"], b"unstructured text")
        self.assertEqual(mocked_request.call_args[1]["headers"]["Content-Type"], "text/plain")
        client.post("/redfish/v1/Oem/Action", body="a=b", headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(mocked_request.call_args[1]["data"], b"a=b")
        self.assertEqual(
            mocked_request.call_args[1]["headers"]["Content-Type"], "application/x-www-form-urlencoded"
        )


if __name__ == "__main__":
    unittest.main()
