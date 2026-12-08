import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as scam  # noqa: E402

KYC = "Your SBI account will be BLOCKED today. Update KYC: http://sbi-kyc-update.xyz/login share OTP"
GOOD_JSON = {"candidates": [{"content": {"parts": [{"text":
    '{"score": 92, "category": "Fake KYC / bank", "scam_type": "Fake KYC", "summary": "Fake bank alert",'
    ' "extracted_text": "", "red_flags": [{"phrase": "BLOCKED today", "reason": "Threat"}],'
    ' "advice": ["Call 1930"]}'}]}}]}


def fake_response(status, payload=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = payload or {}
    return r


class ScamCheckTests(unittest.TestCase):
    def setUp(self):
        scam.app.config["TESTING"] = True
        scam.HITS.clear()
        self.client = scam.app.test_client()
        os.environ["GEMINI_API_KEY"] = "test-key"

    def post(self, **body):
        return self.client.post("/api/analyze", json=body)

    def test_home_and_health(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/health").get_json()["status"], "ok")

    def test_empty_message_rejected(self):
        self.assertEqual(self.post(message="  ").status_code, 400)

    def test_too_long_rejected(self):
        self.assertEqual(self.post(message="a" * 2001).status_code, 400)

    def test_bad_image_rejected(self):
        self.assertEqual(self.post(message="hi", image="data:text/html;base64,AAAA").status_code, 400)

    @patch("app.requests.post")
    def test_gemini_success(self, post):
        post.return_value = fake_response(200, GOOD_JSON)
        data = self.post(message=KYC, language="Telugu").get_json()
        self.assertEqual(data["source"], "gemini")
        self.assertEqual(data["verdict"], "Likely scam")
        self.assertTrue(data["links"][0]["risk"] >= 50)

    @patch("app.requests.post")
    def test_model_fallback_on_404(self, post):
        post.side_effect = [fake_response(404), fake_response(200, GOOD_JSON)]
        data = self.post(message=KYC).get_json()
        self.assertEqual(data["source"], "gemini")
        self.assertEqual(data["model"], scam.model_chain()[1])

    @patch("app.requests.post")
    def test_offline_fallback_when_api_down(self, post):
        post.return_value = fake_response(503)
        data = self.post(message=KYC).get_json()
        self.assertEqual(data["source"], "offline")
        self.assertGreaterEqual(data["score"], 60)

    @patch("app.requests.post")
    def test_markdown_fenced_json_is_parsed(self, post):
        fenced = {"candidates": [{"content": {"parts": [{"text": "```json\n"
                  + GOOD_JSON["candidates"][0]["content"]["parts"][0]["text"] + "\n```"}]}}]}
        post.return_value = fake_response(200, fenced)
        self.assertEqual(self.post(message=KYC).get_json()["source"], "gemini")

    def test_missing_key_uses_offline(self):
        os.environ["GEMINI_API_KEY"] = ""
        data = self.post(message=KYC).get_json()
        self.assertEqual(data["source"], "offline")

    def test_safe_message_stays_low_offline(self):
        os.environ["GEMINI_API_KEY"] = ""
        data = self.post(message="Your Amazon order has been delivered. Thanks!").get_json()
        self.assertEqual(data["verdict"], "Looks safe")

    def test_screenshot_without_ai_returns_503(self):
        os.environ["GEMINI_API_KEY"] = ""
        img = "data:image/jpeg;base64,/9j/4AAQ"
        self.assertEqual(self.post(image=img).status_code, 503)

    def test_rate_limit(self):
        os.environ["GEMINI_API_KEY"] = ""
        os.environ["RATE_LIMIT_PER_MIN"] = "2"
        try:
            codes = [self.post(message="hello").status_code for _ in range(3)]
        finally:
            del os.environ["RATE_LIMIT_PER_MIN"]
        self.assertEqual(codes, [200, 200, 429])

    def test_link_checker(self):
        links = scam.analyse_links("see https://bit.ly/abc and http://192.168.1.1/x and https://www.sbi.co.in/")
        by_host = {l["host"]: l["risk"] for l in links}
        self.assertGreater(by_host["bit.ly"], 0)
        self.assertGreaterEqual(by_host["192.168.1.1"], 35)
        self.assertEqual(by_host["www.sbi.co.in"], 0)

    @patch("app.requests.post")
    def test_all_languages_reach_the_prompt(self, post):
        post.return_value = fake_response(200, GOOD_JSON)
        for lang in scam.LANGUAGES:
            scam.HITS.clear()
            self.assertEqual(self.post(message=KYC, language=lang).status_code, 200)
            sent = post.call_args.kwargs["json"]["contents"][0]["parts"][0]["text"]
            self.assertIn(lang, sent)
        self.assertEqual(len(scam.LANGUAGES), 13)

    def test_qr_upi(self):
        d = self.client.post("/api/qr", json={"payload": "upi://pay?pa=shop@bank&pn=Shop&am=500"}).get_json()
        self.assertEqual(d["kind"], "upi")
        self.assertIn("Amount: Rs 500", d["details"])
        self.assertEqual(d["verdict"], "Check carefully")

    def test_qr_dangerous_link(self):
        d = self.client.post("/api/qr", json={"payload": "http://sbi-kyc-update.xyz/login"}).get_json()
        self.assertEqual(d["verdict"], "Dangerous")

    def test_qr_empty_rejected(self):
        self.assertEqual(self.client.post("/api/qr", json={"payload": " "}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
