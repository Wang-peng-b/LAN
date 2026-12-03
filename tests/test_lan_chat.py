import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

import server


class LanChatApiTests(unittest.TestCase):
    def test_default_ports_avoid_chromium_unsafe_range(self):
        self.assertEqual(server.FALLBACK_PORTS[0], 42873)
        self.assertTrue(set(server.FALLBACK_PORTS).isdisjoint(range(6665, 6670)))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.shared_dir = Path(self.temporary.name) / "shared"
        self.shared_dir.mkdir()
        self._start_server()

    def tearDown(self):
        self._stop_server()
        self.temporary.cleanup()

    def _start_server(self):
        self.httpd = server.LanFileServer(
            ("127.0.0.1", 0), server.RequestHandler, self.shared_dir, "127.0.0.1"
        )
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def _stop_server(self):
        if getattr(self, "httpd", None) is None:
            return
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.httpd = None

    def request(self, ip, method, path, body=None, auth_token=None):
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        if auth_token:
            headers["Cookie"] = f"{server.AUTH_COOKIE}={auth_token}"
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.httpd.server_port, source_address=(ip, 0), timeout=3
        )
        try:
            connection.request(method, path, payload, headers)
            response = connection.getresponse()
            content = response.read()
            return response.status, json.loads(content) if content else {}
        finally:
            connection.close()

    def add_user(self, ip, nickname, presence_id):
        status, profile = self.request(ip, "PATCH", "/api/profile", {"nickname": nickname})
        self.assertEqual(status, 200, profile)
        status, _ = self.request(ip, "POST", "/api/presence", {
            "id": presence_id,
            "nickname": nickname,
        })
        self.assertEqual(status, 200)

    def test_group_direct_read_visibility_and_persistence(self):
        alice_ip, bob_ip, carol_ip = "127.0.0.2", "127.0.0.3", "127.0.0.4"
        self.add_user(alice_ip, "Alice", "alice001")
        self.add_user(bob_ip, "Bob", "bob00001")
        self.add_user(carol_ip, "Carol", "carol001")

        status, snapshot = self.request(alice_ip, "GET", "/api/chat/nodes")
        self.assertEqual(status, 200)
        self.assertEqual(snapshot["onlineCount"], 2)
        peers = {item["nickname"]: item["nodeId"] for item in snapshot["nodes"]}

        status, group_message = self.request(alice_ip, "POST", "/api/chat/send", {
            "scope": "ALL",
            "text": "组内消息",
        })
        self.assertEqual(status, 200)
        self.assertEqual(group_message["status"], "DELIVERED")
        self.assertEqual(len(group_message["deliveries"]), 2)
        for index in range(50):
            status, _ = self.request(alice_ip, "POST", "/api/chat/send", {
                "scope": "ALL",
                "text": f"翻页 {index}",
            })
            self.assertEqual(status, 200)

        status, bob_snapshot = self.request(bob_ip, "GET", "/api/chat/nodes")
        self.assertEqual(status, 200)
        self.assertEqual(bob_snapshot["unreadCount"], 51)
        status, first_group_page = self.request(
            bob_ip, "GET", "/api/chat/history?conversationId=ALL&limit=50"
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(first_group_page["items"]), 50)
        self.assertIsNotNone(first_group_page["nextBefore"])
        status, older_group_page = self.request(
            bob_ip, "GET",
            f"/api/chat/history?conversationId=ALL&limit=50&before={first_group_page['nextBefore']}"
        )
        self.assertEqual(status, 200)
        self.assertEqual([item["text"] for item in older_group_page["items"]], ["组内消息"])
        self.assertTrue(older_group_page["items"][0]["incoming"])

        status, direct_message = self.request(alice_ip, "POST", "/api/chat/send", {
            "scope": "DIRECT",
            "targetNodeId": peers["Bob"],
            "text": "只给 Bob",
        })
        self.assertEqual(status, 200)
        conversation_id = direct_message["conversationId"]
        status, bob_direct = self.request(
            bob_ip, "GET", f"/api/chat/history?conversationId={conversation_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(bob_direct["items"][0]["text"], "只给 Bob")
        status, _ = self.request(
            carol_ip, "GET", f"/api/chat/history?conversationId={conversation_id}"
        )
        self.assertEqual(status, 400)

        status, read_result = self.request(bob_ip, "POST", "/api/chat/read", {
            "conversationId": conversation_id,
        })
        self.assertEqual(status, 200)
        self.assertEqual(read_result["unreadCount"], 51)
        status, read_result = self.request(bob_ip, "POST", "/api/chat/read", {
            "conversationId": "ALL",
        })
        self.assertEqual(status, 200)
        self.assertEqual(read_result["unreadCount"], 0)

        self.request(bob_ip, "POST", "/api/presence", {"id": "bob00001", "leave": True})
        status, offline_message = self.request(alice_ip, "POST", "/api/chat/send", {
            "scope": "DIRECT",
            "targetNodeId": peers["Bob"],
            "text": "离线时不补发",
        })
        self.assertEqual(status, 200)
        self.assertEqual(offline_message["status"], "FAILED")

        self._stop_server()
        self._start_server()
        status, persisted = self.request(
            bob_ip, "GET", f"/api/chat/history?conversationId={conversation_id}"
        )
        self.assertEqual(status, 200)
        self.assertEqual([item["text"] for item in persisted["items"]], ["只给 Bob"])

    def test_guest_cannot_send_chat(self):
        guest_ip = "127.0.0.5"
        self.httpd.access_pin = "owner-pin"
        self.httpd.guest_pin = "guest-pin"
        self.httpd.account_for_ip(guest_ip)
        self.httpd.auth_tokens["guest-token"] = {
            "expiry": time.time() + 60,
            "role": "guest",
            "sid": "guest-session",
            "ip": guest_ip,
            "lastActive": time.time(),
        }

        status, response = self.request(
            guest_ip,
            "POST",
            "/api/chat/send",
            {"scope": "ALL", "text": "访客不能发送"},
            auth_token="guest-token",
        )
        self.assertEqual(status, 403)
        self.assertEqual(response["code"], "guest_readonly")


if __name__ == "__main__":
    unittest.main()
