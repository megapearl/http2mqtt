#!/usr/bin/env python3
import os
import sys
import signal
import logging
import threading
import time
import json
import urllib.parse
import http.server
import socketserver
from typing import Tuple, Dict, Any, Optional

import paho.mqtt.client as mqtt
try:
    # Paho ≥ 2.0
    from paho.mqtt.client import CallbackAPIVersion  # noqa: F401
except Exception:
    CallbackAPIVersion = None  # Paho < 2.0 fallback

# =========================
# Configuration (env vars)
# =========================
MQTT_BROKER          = os.environ.get("MQTT_BROKER", "localhost")
MQTT_PORT            = int(os.environ.get("MQTT_PORT", "1883"))
TOPIC_PREFIX         = os.environ.get("TOPIC_PREFIX", "http2mqtt/")
MQTT_CLIENT_ID       = os.environ.get("MQTT_CLIENT_ID", "http2mqtt")
MQTT_USERNAME        = os.environ.get("MQTT_USERNAME")
MQTT_PASSWORD        = os.environ.get("MQTT_PASSWORD")
MQTT_RETAIN          = bool(int(os.environ.get("MQTT_RETAIN", "1")))
MQTT_QOS             = int(os.environ.get("MQTT_QOS", "1"))
MQTT_PROTOCOL        = os.environ.get("MQTT_PROTOCOL", "3.1.1")
HTTP_IP_ADDRESS      = os.environ.get("HTTP_IP_ADDRESS", "0.0.0.0")
HTTP_PORT            = int(os.environ.get("HTTP_PORT", "8080"))
HTTP_PAYLOAD_HEADER  = os.environ.get("HTTP_PAYLOAD_HEADER", "x-payload")
API_KEY              = os.environ.get("API_KEY")  # optional; if set, require auth
EXPORT_JS_PATH       = os.path.join(os.path.dirname(os.path.abspath(__file__)), "energy-export.js")

# Limits (basic sanity guardrails; optional)
MAX_TOPIC_LEN        = int(os.environ.get("MAX_TOPIC_LEN", "512"))
MAX_PAYLOAD_LEN      = int(os.environ.get("MAX_PAYLOAD_LEN", "4096"))

# Logging: a client that posts the same value every second would otherwise
# write two lines per second into a container log that is never rotated.
LOG_LEVEL            = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
LOG_REPEAT_SECONDS   = float(os.environ.get("LOG_REPEAT_SECONDS", "60"))

# Logging setup
_level = getattr(logging, LOG_LEVEL, logging.INFO)
logging.basicConfig(
    level=_level if isinstance(_level, int) else logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("http2mqtt")

# Determine MQTT protocol version constant
_proto = (MQTT_PROTOCOL or "").strip().lower()
if _proto in ("5", "5.0", "v5", "mqttv5"):
    MQTT_PROTOCOL_CONST = mqtt.MQTTv5
elif _proto in ("3.1", "3.10", "v3.1", "mqttv31"):
    MQTT_PROTOCOL_CONST = mqtt.MQTTv31
else:
    MQTT_PROTOCOL_CONST = mqtt.MQTTv311

logger.info("Using MQTT protocol version: %s", MQTT_PROTOCOL_CONST)

# Initialize persistent MQTT client
if CallbackAPIVersion is not None:  # Paho ≥ 2.0
    mqtt_client = mqtt.Client(
        client_id=MQTT_CLIENT_ID,
        protocol=MQTT_PROTOCOL_CONST,
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
    )
else:  # Paho < 2.0
    mqtt_client = mqtt.Client(client_id=MQTT_CLIENT_ID, protocol=MQTT_PROTOCOL_CONST)

if MQTT_USERNAME and MQTT_PASSWORD:
    mqtt_client.username_pw_set(MQTT_USERNAME, MQTT_PASSWORD)

# Helpful reconnect backoff for flaky links
try:
    mqtt_client.reconnect_delay_set(min_delay=1, max_delay=30)
except Exception:
    pass

mqtt_client.connect(MQTT_BROKER, MQTT_PORT)
mqtt_client.loop_start()

# Naive in-memory idempotency store
_IDEMP_STORE: Dict[str, Dict[str, Any]] = {}

# Last "Published" line per topic: payload, time it was logged, repeats since.
_LOG_LOCK = threading.Lock()
_LOG_STATE: Dict[str, Tuple[str, float, int]] = {}
_LOG_STATE_MAX = 1024

# =========================
# Helpers
# =========================
def log_published(full_topic: str, payload: str) -> None:
    """
    Log a publish. A new value is logged at once; the same value on the same
    topic at most once per LOG_REPEAT_SECONDS (0 logs every message). The next
    line for the topic says how many repeats were left out; LOG_LEVEL=DEBUG
    shows them all.
    """
    now = time.monotonic()
    with _LOG_LOCK:
        last = _LOG_STATE.get(full_topic)
        if (last is not None and LOG_REPEAT_SECONDS > 0 and last[0] == payload
                and now - last[1] < LOG_REPEAT_SECONDS):
            _LOG_STATE[full_topic] = (payload, last[1], last[2] + 1)
            skipped = None
        else:
            skipped = last[2] if last is not None else 0
            if last is None and len(_LOG_STATE) >= _LOG_STATE_MAX:
                _LOG_STATE.clear()
            _LOG_STATE[full_topic] = (payload, now, 0)
    if skipped is None:
        logger.debug("Published to %s: %s", full_topic, payload)
    elif skipped:
        logger.info("Published to %s: %s (%d repeats not logged)", full_topic, payload, skipped)
    else:
        logger.info("Published to %s: %s", full_topic, payload)

def publish_message(topic: str, payload: str, qos: int = MQTT_QOS, retain: bool = MQTT_RETAIN) -> None:
    """
    Publish a message to MQTT with the configured prefix.
    """
    if not topic or len(topic) > MAX_TOPIC_LEN:
        raise ValueError(f"Topic invalid/too long (max {MAX_TOPIC_LEN})")
    if payload is None or len(str(payload)) > MAX_PAYLOAD_LEN:
        raise ValueError(f"Payload missing/too long (max {MAX_PAYLOAD_LEN})")

    full_topic = f"{TOPIC_PREFIX}{topic.lstrip('/')}"
    result = mqtt_client.publish(full_topic, payload, qos=qos, retain=retain)
    if result.rc == mqtt.MQTT_ERR_SUCCESS:
        log_published(full_topic, payload)
    else:
        logger.error("Failed to publish (%s) to %s", result.rc, full_topic)
        raise RuntimeError(f"MQTT publish error: {result.rc}")

def coerce_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    s = str(val).strip().lower()
    return s in ("1", "true", "yes", "on")

def coerce_int(val: Any, default: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default

def make_msg_response(topic: str, payload: str, qos: int, retain: bool,
                      msg_id: Optional[str] = None, success: bool = True) -> Dict[str, Any]:
    return {
        "id": msg_id or "",
        "topic": TOPIC_PREFIX + topic.lstrip("/"),
        "payload": payload,
        "qos": qos,
        "retain": retain,
        "result": {"success": bool(success)},
    }

def require_api_key(handler: "HTTPHandler", qs: Optional[Dict[str, Any]] = None) -> bool:
    """
    Enforce API key when configured.
    - Preferred: header X-API-Key
    - Legacy GET fallback: query param 'apikey' (only for GET /v1/messages)
    """
    if not API_KEY:
        return True

    provided = handler.headers.get("X-API-Key")

    # Fallback only for GET and only via query string (legacy devices)
    if not provided and handler.command == "GET" and isinstance(qs, dict):
        provided = qs.get("apikey")

    if provided == API_KEY:
        return True

    wants_json = True
    try:
        wants_json = handler._wants_json(qs or {})
    except Exception:
        pass

    handler._set_error(401, "Unauthorized", as_json=wants_json)
    return False

def parse_json_or_form(handler: "HTTPHandler", raw_body: str):
    """
    Parse body as JSON or form; returns (data, how) where how in {"json","form"}.
    """
    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype == "application/json":
        try:
            return json.loads(raw_body or "{}"), "json"
        except json.JSONDecodeError:
            handler._set_error(400, "Invalid JSON body", as_json=True)
            return None, None
    elif ctype in ("application/x-www-form-urlencoded", "multipart/form-data", ""):
        data = urllib.parse.parse_qs(raw_body or "", keep_blank_values=True)
        flat = {k: (v[-1] if isinstance(v, list) else v) for k, v in data.items()}
        return flat, "form"
    else:
        handler._set_error(415, f"Unsupported Content-Type: {ctype}", as_json=True)
        return None, None

def _html_escape(s: Any) -> str:
    return (str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))

def _pre(text: str) -> str:
    return f"<pre><code>{_html_escape(text)}</code></pre>"

def render_usage(base: str) -> str:
    """
    The usage guide on the main page. `base` is the URL the browser used to
    reach the bridge, so the examples can be copied as they are.
    """
    p = TOPIC_PREFIX
    auth = ("<strong>required</strong>: send header <code>X-API-Key</code>; "
            "only the GET form also accepts <code>&amp;apikey=…</code>"
            if API_KEY else "<strong>not required</strong> (no <code>API_KEY</code> configured)")
    key_get = "&apikey=SECRET" if API_KEY else ""
    key_hdr = " \\\n  -H 'X-API-Key: SECRET'" if API_KEY else ""

    get_example = f"{base}/v1/messages?topic=frontdoor/motion&payload=ON{key_get}"
    post_json = (f"curl -X POST {base}/v1/messages{key_hdr} \\\n"
                 "  -H 'Content-Type: application/json' \\\n"
                 "  -d '{\"topic\":\"frontdoor/motion\",\"payload\":\"ON\",\"qos\":1,\"retain\":false}'")
    post_topic = (f"curl -X POST {base}/v1/topics/watermeter/messages{key_hdr} \\\n"
                  "  -d 'payload=1613760'")
    post_header = (f"curl -X POST {base}/v1/topics/doorbell/messages{key_hdr} \\\n"
                   f"  -H '{HTTP_PAYLOAD_HEADER}: pressed'")
    answer = json.dumps({"id": "3f2a9c1e5b7d4a60", "topic": f"{p}frontdoor/motion", "payload": "ON",
                         "qos": 1, "retain": False, "result": {"success": True}}, indent=2)
    ha_yaml = (
        "mqtt:\n"
        "  binary_sensor:\n"
        "    - name: Front door motion\n"
        f"      state_topic: {p}frontdoor/motion\n"
        "      payload_on: \"ON\"\n"
        "      off_delay: 30\n"
        "      device_class: motion\n"
        "  sensor:\n"
        "    - name: Water meter\n"
        f"      state_topic: {p}watermeter\n"
        "      unit_of_measurement: L\n"
        "      device_class: water\n"
        "      state_class: total_increasing")
    ha_rest = (
        "rest_command:\n"
        "  bridge_publish:\n"
        f"    url: {base}/v1/messages\n"
        "    method: POST\n"
        "    content_type: application/json\n"
        "    payload: '{\"topic\":\"{{ topic }}\",\"payload\":\"{{ payload }}\"}'")
    subscribe = f"mosquitto_sub -h <broker> -v -t '{p}#'"

    return f"""
    <h2>How to use this bridge</h2>
    <p>Every request publishes one MQTT message. The topic you send is placed under the prefix
      <code>{_html_escape(p)}</code>: <code>topic=frontdoor/motion</code> becomes
      <code>{_html_escape(p)}frontdoor/motion</code>. Authentication is {auth}.</p>

    <details open>
      <summary>1. GET with a query string &mdash; cameras, SIP phones, simple webhooks</summary>
      <p>For devices that can only call a URL. Paste it as the device's webhook, alarm or action URL.</p>
      {_pre(get_example)}
      <p>Optional: <code>&amp;qos=0..2</code>, <code>&amp;retain=0|1</code>, <code>&amp;format=json</code>
        for a JSON answer instead of this page. URL-encode spaces and special characters
        (<code>%20</code>, <code>%26</code> for <code>&amp;</code>). A stray second <code>?</code>
        is read as <code>&amp;</code>.</p>
    </details>

    <details>
      <summary>2. POST JSON &mdash; scripts, Home Assistant, Node-RED</summary>
      {_pre(post_json)}
      <p>Answer: <code>201 Created</code></p>
      {_pre(answer)}
      <p>Add header <code>Idempotency-Key: &lt;uuid&gt;</code> to make a retry safe: the same key
        returns the first answer and does not publish again.</p>
    </details>

    <details>
      <summary>3. POST to a topic path &mdash; devices whose URL may not contain ? &amp; =</summary>
      <p>The topic is in the path, the payload in a form or JSON body. Energy meters such as the
        LS110 use this upload form.</p>
      {_pre(post_topic)}
      <p>Or put the payload in the <code>{_html_escape(HTTP_PAYLOAD_HEADER)}</code> header, with no body:</p>
      {_pre(post_header)}
    </details>

    <details>
      <summary>Parameters</summary>
      <table>
        <tr><th>Name</th><th>Where</th><th>Default</th><th>Meaning</th></tr>
        <tr><td><code>topic</code></td><td>query, body or path</td><td>&mdash;</td>
            <td>Topic below the prefix, at most {MAX_TOPIC_LEN} characters. No <code>+</code> or <code>#</code>.</td></tr>
        <tr><td><code>payload</code></td><td>query, body or header</td><td>&mdash;</td>
            <td>Message text, at most {MAX_PAYLOAD_LEN} characters. Not empty.</td></tr>
        <tr><td><code>qos</code></td><td>query or body</td><td>{MQTT_QOS}</td>
            <td>0 at most once, 1 at least once, 2 exactly once.</td></tr>
        <tr><td><code>retain</code></td><td>query or body</td><td>{int(MQTT_RETAIN)}</td>
            <td>1 keeps the last value on the broker for new subscribers (states, meter readings);
                0 for events such as a doorbell press.</td></tr>
        <tr><td><code>format=json</code></td><td>GET query</td><td>&mdash;</td>
            <td>Answer in JSON; <code>Accept: application/json</code> does the same.</td></tr>
        <tr><td><code>X-API-Key</code></td><td>header</td><td>&mdash;</td>
            <td>Needed when the bridge has an <code>API_KEY</code>.</td></tr>
      </table>
    </details>

    <details>
      <summary>Status codes</summary>
      <table>
        <tr><th>Code</th><th>Meaning</th></tr>
        <tr><td>200</td><td>Published through GET or this form.</td></tr>
        <tr><td>201</td><td>Published through POST; the body holds the message.</td></tr>
        <tr><td>400</td><td>Topic or payload missing, too long, or invalid JSON.</td></tr>
        <tr><td>401</td><td>API key missing or wrong.</td></tr>
        <tr><td>404</td><td>Unknown path. A GET to <code>/v1/messages</code> needs both <code>topic</code> and <code>payload</code>.</td></tr>
        <tr><td>415</td><td>Body is not JSON or form data.</td></tr>
        <tr><td>500</td><td>The MQTT client refused the message.</td></tr>
      </table>
    </details>

    <details>
      <summary>Home Assistant</summary>
      <p>Read the messages with the MQTT integration:</p>
      {_pre(ha_yaml)}
      <p>Or publish from an automation through this bridge:</p>
      {_pre(ha_rest)}
      <p>Watch everything that passes the bridge:</p>
      {_pre(subscribe)}
    </details>

    <details>
      <summary>Other endpoints</summary>
      <table>
        <tr><td><code>GET /v1/health</code></td><td>Liveness check, <code>{{"status":"ok"}}</code>.</td></tr>
        <tr><td><code>GET /v1/config</code></td><td>Prefix, defaults, limits and whether a key is required.</td></tr>
        <tr><td><code>GET /energy-export.js</code></td><td>History exporter loaded by the patched Energy LS110 Data page.</td></tr>
      </table>
    </details>"""

def render_page(status: Optional[Dict[str, Any]] = None, base: str = "") -> bytes:
    """
    Return the HTML for the main page, optionally with a status banner.
    status example:
      {"ok": True/False, "title": "...", "details": {...}}
    """
    banner = ""
    if status is not None:
        cls = "ok" if status.get("ok") else "err"
        title = _html_escape(status.get("title", ""))
        details = status.get("details", {})
        items = "".join(
            f"<li><strong>{_html_escape(k)}:</strong> <code>{_html_escape(v)}</code></li>"
            for k, v in details.items()
        )
        banner = f"""
        <div class="banner {cls}">
          <div class="banner-title">{title}</div>
          <ul class="details">{items}</ul>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>HTTP → MQTT Bridge</title>
  <style>
    :root {{ --bg:#f4f4f4; --card:#fff; --fg:#333; --muted:#555; --line:#ddd; --code:#f2f2f2;
             --accent:#007BFF; --accent-hover:#0056b3; --ok:#e8f5e9; --ok-line:#c8e6c9; --err:#ffebee; --err-line:#ffcdd2; }}
    @media (prefers-color-scheme: dark) {{
      :root {{ --bg:#16181c; --card:#1f2228; --fg:#e4e6ea; --muted:#a9adb5; --line:#353a42; --code:#2a2e35;
               --accent:#3d8bfd; --accent-hover:#6ea8fe; --ok:#1c3324; --ok-line:#2e5a3a; --err:#3a1f22; --err-line:#6b2f35; }}
    }}
    body {{ font-family: Arial, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 0 16px; }}
    .container {{ max-width: 760px; margin: 32px auto; background: var(--card); padding: 22px; border-radius: 10px; box-shadow: 0 2px 5px rgba(0,0,0,0.08); }}
    h1 {{ text-align: center; font-size: 1.6em; margin-top: 0; }}
    h2 {{ font-size: 1.25em; margin-top: 28px; border-top: 1px solid var(--line); padding-top: 18px; }}
    label {{ display: block; margin-top: 14px; font-weight: 600; }}
    input[type=text], input[type=number] {{ width: 100%; padding: 9px; margin-top: 6px; box-sizing: border-box; border:1px solid var(--line); border-radius:8px; background: var(--card); color: var(--fg); }}
    input[type=checkbox] {{ margin-top: 10px; }}
    button {{ margin-top: 20px; width: 100%; padding: 12px; background: var(--accent); color: #fff; border: none; border-radius: 8px; font-size: 1em; cursor: pointer; }}
    button:hover {{ background: var(--accent-hover); }}
    .info {{ font-size: 0.9em; color: var(--muted); margin-bottom: 10px; }}
    .banner {{ border-radius: 10px; padding: 12px 14px; margin-bottom: 12px; }}
    .banner.ok {{ background: var(--ok); border: 1px solid var(--ok-line); }}
    .banner.err {{ background: var(--err); border: 1px solid var(--err-line); }}
    .banner-title {{ font-weight: 700; margin-bottom: 6px; }}
    .details {{ margin: 0; padding-left: 18px; }}
    details {{ border: 1px solid var(--line); border-radius: 8px; padding: 8px 12px; margin: 10px 0; }}
    summary {{ cursor: pointer; font-weight: 600; }}
    details p {{ line-height: 1.45; }}
    table {{ border-collapse: collapse; width: 100%; font-size: .92em; margin: 8px 0; }}
    th, td {{ text-align: left; vertical-align: top; padding: 6px 8px; border-bottom: 1px solid var(--line); }}
    code {{ background: var(--code); padding: 2px 5px; border-radius: 6px; overflow-wrap: anywhere; }}
    pre {{ background: var(--code); padding: 10px 12px; border-radius: 8px; overflow-x: auto; }}
    pre code {{ background: none; padding: 0; white-space: pre; overflow-wrap: normal; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>HTTP → MQTT Bridge</h1>
    <p class="info">Topic prefix: <code>{_html_escape(TOPIC_PREFIX)}</code> &middot;
      default QoS {MQTT_QOS} &middot; retain {'on' if MQTT_RETAIN else 'off'} by default</p>
    {banner}
    <form method="post" action="/publish">
      <label>Topic:<input type="text" name="topic" placeholder="e.g. home/sensor/temp" required></label>
      <label>Payload:<input type="text" name="payload" placeholder="e.g. 23.5" required></label>
      <label>QoS:<input type="number" name="qos" min="0" max="2" value="{MQTT_QOS}" required></label>
      <label><input type="checkbox" name="retain" {'checked' if MQTT_RETAIN else ''}> Retain message</label>
      <button type="submit">Publish</button>
    </form>
    {render_usage(base)}
  </div>
</body>
</html>"""
    return html.encode("utf-8")

SECURE_DEFAULT_HEADERS = {
    # Basic security hygiene for a simple app
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    # Minimal CSP: allow inline styles (since CSS is inline here); no scripts
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'self'",
}

# =========================
# HTTP server
# =========================
class HTTPHandler(http.server.BaseHTTPRequestHandler):
    server_version = "http2mqtt/1.0"
    sys_version = ""  # don’t leak Python version

    def log_request(self, code="-", size="-"):
        # A successful publish has its own "Published" line; keep the access
        # line for errors and for LOG_LEVEL=DEBUG.
        if isinstance(code, int) and code < 400 and not logger.isEnabledFor(logging.DEBUG):
            return
        super().log_request(code, size)

    # --- utility responses ---
    def _set_response(self, status: int = 200, headers: Optional[Dict[str, str]] = None, body: bytes = b""):
        self.send_response(status)
        hdrs = dict(SECURE_DEFAULT_HEADERS)
        if headers:
            hdrs.update(headers)
        for k, v in hdrs.items():
            self.send_header(k, v)
        if "Content-Length" not in hdrs:
            self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
        except ConnectionResetError:
            return
        if body:
            try:
                self.wfile.write(body)
            except ConnectionResetError:
                pass

    def _set_error(self, status: int, message: str, as_json: bool = False):
        if as_json:
            payload = json.dumps({"error": message}).encode("utf-8")
            self._set_response(status, {"Content-Type": "application/json; charset=utf-8"}, payload)
        else:
            body = self._page({"ok": False, "title": f"Error {status}", "details": {"message": message}})
            self._set_response(status, {"Content-Type": "text/html; charset=utf-8"}, body)

    def _page(self, status: Optional[Dict[str, Any]] = None) -> bytes:
        # Examples on the page use the address the browser used, behind a proxy too.
        host = self.headers.get("Host") or f"{HTTP_IP_ADDRESS}:{HTTP_PORT}"
        scheme = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip()
        if scheme not in ("http", "https"):
            scheme = "http"
        return render_page(status, f"{scheme}://{host}")

    def _wants_json(self, container: Dict[str, Any]) -> bool:
        # If query/form has format=json OR Accept header asks for JSON
        if "format" in container and str(container["format"]).lower() == "json":
            return True
        accept = self.headers.get("Accept", "")
        return "application/json" in accept and "text/html" not in accept

    def _parse_query(self, path: str) -> Tuple[urllib.parse.ParseResult, Dict[str, Any]]:
        """
        Tolerant query parsing: converts extra '?' to '&' so buggy URLs like
        /?topic=foo?payload=bar become /?topic=foo&payload=bar
        """
        parsed = urllib.parse.urlparse(path)
        q = parsed.query.replace("?", "&")
        qs = urllib.parse.parse_qs(q, keep_blank_values=True)
        flat = {k: (v[0] if isinstance(v, list) and v else "") for k, v in qs.items()}
        return parsed, flat

    # --- GET ---
    def do_GET(self):
        parsed, qs = self._parse_query(self.path)
        path = parsed.path

        # HTML UI
        if path == "/":
            self._set_response(200, {"Content-Type": "text/html; charset=utf-8"}, self._page())
            return

        # Health
        if path == "/v1/health":
            self._set_response(200, {"Content-Type": "application/json; charset=utf-8"},
                               json.dumps({"status": "ok"}).encode("utf-8"))
            return

        # Config
        if path == "/v1/config":
            cfg = {"topic_prefix": TOPIC_PREFIX, "qos_default": MQTT_QOS, "retain_default": MQTT_RETAIN,
                   "auth_required": bool(API_KEY), "max_topic_len": MAX_TOPIC_LEN,
                   "max_payload_len": MAX_PAYLOAD_LEN}
            self._set_response(200, {"Content-Type": "application/json; charset=utf-8"},
                               json.dumps(cfg).encode("utf-8"))
            return

        # Favicon
        if path == "/favicon.ico":
            self._set_response(204)
            return

        # Static exporter used by the LS110 Data page. It runs in the device's
        # origin and reads the device's own V?…&f=j endpoints.
        if path == "/energy-export.js":
            try:
                with open(EXPORT_JS_PATH, "rb") as fh:
                    body = fh.read()
            except OSError:
                self._set_error(404, "Not found", as_json=True)
                return
            self._set_response(200, {"Content-Type": "application/javascript; charset=utf-8",
                                     "Cache-Control": "no-cache"}, body)
            return

        # Legacy GET publish (for old SIP phones)
        if path == "/v1/messages" and "topic" in qs and "payload" in qs:
            if not require_api_key(self, qs):
                return
            topic   = (qs.get("topic") or "").strip()
            payload = qs.get("payload")
            qos     = coerce_int(qs.get("qos"), MQTT_QOS)
            retain  = coerce_bool(qs.get("retain"), MQTT_RETAIN)

            if not topic or payload is None or payload == "":
                self._set_error(400, "Fields 'topic' and 'payload' are required.", as_json=self._wants_json(qs))
                return

            try:
                publish_message(topic, str(payload), qos, retain)
                response = make_msg_response(topic, str(payload), qos, retain, success=True)
                if self._wants_json(qs):
                    self._set_response(200, {"Content-Type": "application/json; charset=utf-8"},
                                       json.dumps(response).encode("utf-8"))
                else:
                    status = {"ok": True, "title": "MQTT publish succeeded (via GET)", "details": response}
                    self._set_response(200, {"Content-Type": "text/html; charset=utf-8"}, self._page(status))
            except Exception as e:
                self._set_error(500, str(e), as_json=self._wants_json(qs))
            return

        # Not found
        self._set_error(404, "Not found", as_json=True)

    # --- POST ---
    def do_POST(self):
        # For POST, header auth only (no query fallback)
        if not require_api_key(self, None):
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8")

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # Idempotency
        idem_key = self.headers.get("Idempotency-Key")
        if idem_key and idem_key in _IDEMP_STORE:
            prior = _IDEMP_STORE[idem_key]
            self._set_response(201, {"Content-Type": "application/json; charset=utf-8"},
                               json.dumps(prior).encode("utf-8"))
            return

        data, how = parse_json_or_form(self, raw)
        if data is None:
            return  # error already returned

        # Allow payload via header override
        header_payload = self.headers.get(HTTP_PAYLOAD_HEADER)
        if header_payload is not None:
            data["payload"] = header_payload

        # Route: POST /v1/messages
        if path == "/v1/messages":
            topic = (str(data.get("topic") or "")).strip()
            payload = data.get("payload")
            qos = coerce_int(data.get("qos"), MQTT_QOS)
            retain = coerce_bool(data.get("retain"), MQTT_RETAIN)

            if not topic or payload is None or str(payload) == "":
                self._set_error(400, "Fields 'topic' and 'payload' are required.", as_json=True)
                return

            try:
                publish_message(topic, str(payload), qos, retain)
                msg_id = os.urandom(8).hex()
                result = make_msg_response(topic, str(payload), qos, retain, msg_id=msg_id, success=True)
                if idem_key:
                    _IDEMP_STORE[idem_key] = result
                self._set_response(201, {"Content-Type": "application/json; charset=utf-8"},
                                   json.dumps(result).encode("utf-8"))
            except Exception as e:
                self._set_error(500, str(e), as_json=True)
            return

        # Route: POST /v1/topics/{topic}/messages
        prefix = "/v1/topics/"
        suffix = "/messages"
        if path.startswith(prefix) and path.endswith(suffix) and len(path) > len(prefix) + len(suffix):
            topic_enc = path[len(prefix):-len(suffix)]
            topic = urllib.parse.unquote(topic_enc).strip("/")
            payload = data.get("payload")
            qos = coerce_int(data.get("qos"), MQTT_QOS)
            retain = coerce_bool(data.get("retain"), MQTT_RETAIN)

            if not topic or payload is None or str(payload) == "":
                self._set_error(400, "Path topic and body 'payload' are required.", as_json=True)
                return

            try:
                publish_message(topic, str(payload), qos, retain)
                msg_id = os.urandom(8).hex()
                result = make_msg_response(topic, str(payload), qos, retain, msg_id=msg_id, success=True)
                if idem_key:
                    _IDEMP_STORE[idem_key] = result
                # REST-correct 201; the LS110 accepts 200 and 201 in 1.2.3-cb.
                self._set_response(201, {"Content-Type": "application/json; charset=utf-8"},
                                   json.dumps(result).encode("utf-8"))
            except Exception as e:
                self._set_error(500, str(e), as_json=True)
            return

        # UI convenience: /publish from HTML form (renders banner)
        if path == "/publish":
            topic = (str(data.get("topic") or "")).strip()
            payload = data.get("payload")
            qos = coerce_int(data.get("qos"), MQTT_QOS)
            retain = ("retain" in data) if how == "form" else coerce_bool(data.get("retain"), MQTT_RETAIN)

            if not topic or payload is None or str(payload) == "":
                self._set_response(
                    400,
                    {"Content-Type": "text/html; charset=utf-8"},
                    self._page({"ok": False, "title": "Validation error", "details": {"topic": topic, "payload": payload}}),
                )
                return
            try:
                publish_message(topic, str(payload), qos, retain)
                status = {"ok": True, "title": "MQTT publish succeeded",
                          "details": make_msg_response(topic, str(payload), qos, retain)}
                self._set_response(200, {"Content-Type": "text/html; charset=utf-8"}, self._page(status))
            except Exception as e:
                self._set_response(500, {"Content-Type": "text/html; charset=utf-8"},
                                   self._page({"ok": False, "title": "Publish failed", "details": {"error": str(e)}}))
            return

        # Not found
        self._set_error(404, "Not found", as_json=True)

class ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

def run():
    server = ThreadedHTTPServer((HTTP_IP_ADDRESS, HTTP_PORT), HTTPHandler)
    logger.info(f"HTTP server is running on {HTTP_IP_ADDRESS}:{HTTP_PORT}")

    def shutdown_handler(signum, frame):
        logger.info("Shutting down server and MQTT client...")
        try:
            server.shutdown()
        except Exception:
            pass
        mqtt_client.loop_stop()
        try:
            mqtt_client.disconnect()
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)
    server.serve_forever()

if __name__ == "__main__":
    run()
