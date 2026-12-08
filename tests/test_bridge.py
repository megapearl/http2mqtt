#!/usr/bin/env python3
"""Bridge checks with a stand-in MQTT client: python3 -m unittest discover -s tests

The module connects to its broker on import, so paho is replaced before the
import and the HTTP server runs on a free local port.
"""
import http.client
import json
import logging
import os
import sys
import threading
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeClient:
    published = []
    rc = 0

    def __init__(self, *args, **kwargs):
        pass

    def username_pw_set(self, *args):
        pass

    def reconnect_delay_set(self, **kwargs):
        pass

    def connect(self, host, port):
        pass

    def loop_start(self):
        pass

    def publish(self, topic, payload, qos=0, retain=False):
        FakeClient.published.append((topic, payload, qos, retain))
        return types.SimpleNamespace(rc=FakeClient.rc)


def load_bridge():
    client = types.ModuleType("paho.mqtt.client")
    client.Client = FakeClient
    client.MQTTv5, client.MQTTv31, client.MQTTv311 = 5, 3, 4
    client.MQTT_ERR_SUCCESS = 0
    client.CallbackAPIVersion = types.SimpleNamespace(VERSION2=2)
    paho, mqtt = types.ModuleType("paho"), types.ModuleType("paho.mqtt")
    paho.mqtt, mqtt.client = mqtt, client
    sys.modules.update({"paho": paho, "paho.mqtt": mqtt, "paho.mqtt.client": client})
    os.environ.update({"TOPIC_PREFIX": "test/", "MQTT_RETAIN": "0", "LOG_REPEAT_SECONDS": "60"})
    os.environ.pop("API_KEY", None)
    sys.path.insert(0, ROOT)
    import http2mqtt
    return http2mqtt


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append((record.levelname, record.getMessage()))


class BridgeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bridge = load_bridge()
        cls.server = cls.bridge.ThreadedHTTPServer(("127.0.0.1", 0), cls.bridge.HTTPHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.access = []
        cls.bridge.HTTPHandler.log_message = lambda self, fmt, *args: cls.access.append(fmt % args)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.log = Capture()
        self.bridge.logger.addHandler(self.log)
        self.bridge.logger.setLevel(logging.INFO)
        self.bridge._LOG_STATE.clear()
        FakeClient.published.clear()
        FakeClient.rc = 0
        self.access.clear()

    def tearDown(self):
        self.bridge.logger.removeHandler(self.log)

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def published_lines(self):
        return [m for level, m in self.log.records if level == "INFO" and m.startswith("Published")]

    def test_device_upload_publishes_the_counter_and_answers_201(self):
        status, data = self.request("POST", "/v1/topics/cupboard-watermeter/messages",
                                    "payload=1613760&d=1765200000&unit=l")
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(data)["topic"], "test/cupboard-watermeter")
        self.assertEqual(FakeClient.published, [("test/cupboard-watermeter", "1613760", 1, False)])

    def test_legacy_get_still_publishes(self):
        status, data = self.request("GET", "/v1/messages?topic=cam/motion&payload=ON&format=json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["topic"], "test/cam/motion")
        self.assertEqual(FakeClient.published, [("test/cam/motion", "ON", 1, False)])
        self.assertEqual(self.published_lines(), ["Published to test/cam/motion: ON"])

    def test_identical_repeats_are_published_but_logged_once(self):
        for _ in range(5):
            self.assertEqual(self.request("POST", "/v1/topics/meter/messages", "payload=7")[0], 201)
        self.assertEqual(len(FakeClient.published), 5)
        self.assertEqual(self.published_lines(), ["Published to test/meter: 7"])
        self.assertEqual(self.access, [])

    def test_a_new_value_is_logged_at_once_with_the_repeat_count(self):
        for payload in ("7", "7", "7", "8", "7"):
            self.request("POST", "/v1/topics/meter/messages", "payload=" + payload)
        self.assertEqual(self.published_lines(), [
            "Published to test/meter: 7",
            "Published to test/meter: 8 (2 repeats not logged)",
            "Published to test/meter: 7",
        ])

    def test_the_same_value_is_logged_again_after_the_interval(self):
        self.request("POST", "/v1/topics/meter/messages", "payload=7")
        self.request("POST", "/v1/topics/meter/messages", "payload=7")
        payload, logged, skipped = self.bridge._LOG_STATE["test/meter"]
        self.bridge._LOG_STATE["test/meter"] = (payload, logged - 61, skipped)
        self.request("POST", "/v1/topics/meter/messages", "payload=7")
        self.assertEqual(self.published_lines(), [
            "Published to test/meter: 7",
            "Published to test/meter: 7 (1 repeats not logged)",
        ])

    def test_topics_do_not_share_a_repeat_counter(self):
        self.request("POST", "/v1/topics/a/messages", "payload=1")
        self.request("POST", "/v1/topics/b/messages", "payload=1")
        self.assertEqual(self.published_lines(), ["Published to test/a: 1", "Published to test/b: 1"])

    def test_debug_level_shows_repeats_and_access_lines(self):
        self.bridge.logger.setLevel(logging.DEBUG)
        self.request("POST", "/v1/topics/meter/messages", "payload=7")
        self.request("POST", "/v1/topics/meter/messages", "payload=7")
        self.assertIn(("DEBUG", "Published to test/meter: 7"), self.log.records)
        self.assertEqual(len(self.access), 2)

    def test_errors_keep_their_access_line(self):
        self.assertEqual(self.request("GET", "/nothing-here")[0], 404)
        self.assertEqual(self.request("POST", "/v1/topics/meter/messages", "d=1")[0], 400)
        FakeClient.rc = 4
        self.assertEqual(self.request("POST", "/v1/topics/meter/messages", "payload=7")[0], 500)
        self.assertEqual([line.split('" ')[1].split()[0] for line in self.access], ["404", "400", "500"])
        self.assertIn(("ERROR", "Failed to publish (4) to test/meter"), self.log.records)

    def test_exporter_is_served_under_one_name(self):
        status, data = self.request("GET", "/energy-export.js")
        self.assertEqual(status, 200)
        with open(os.path.join(ROOT, "energy-export.js"), "rb") as fh:
            self.assertEqual(data, fh.read())
        self.assertEqual(self.request("GET", "/youless-export.js")[0], 404)

    def test_page_documents_usage_with_the_address_and_prefix_in_use(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/", headers={"Host": "bridge.example:5001", "X-Forwarded-Proto": "https"})
        response = conn.getresponse()
        page = response.read().decode("utf-8")
        conn.close()
        self.assertEqual(response.status, 200)
        self.assertIn("https://bridge.example:5001/v1/messages?topic=frontdoor/motion&amp;payload=ON", page)
        self.assertIn("state_topic: test/frontdoor/motion", page)
        self.assertIn("/v1/topics/watermeter/messages", page)
        self.assertIn("<strong>not required</strong>", page)
        self.assertNotIn("<script", page)

    def test_page_escapes_the_host_header(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/", headers={"Host": "<b>x</b>"})
        page = conn.getresponse().read().decode("utf-8")
        conn.close()
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("http://&lt;b&gt;x&lt;/b&gt;/v1/messages", page)

    def test_config_lists_limits_and_auth(self):
        status, data = self.request("GET", "/v1/config")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"topic_prefix": "test/", "qos_default": 1, "retain_default": False,
                                            "auth_required": False, "max_topic_len": 512,
                                            "max_payload_len": 4096})

    def test_health(self):
        status, data = self.request("GET", "/v1/health")
        self.assertEqual((status, json.loads(data)), (200, {"status": "ok"}))
        self.assertEqual(self.access, [])


if __name__ == "__main__":
    unittest.main()
