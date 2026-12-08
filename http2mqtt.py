#!/usr/bin/env python3
import hmac
import os
import re
import sys
import signal
import logging
import threading
import time
import json
import urllib.parse
import http.server
import socketserver
from collections import OrderedDict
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
# A POST body holds topic, payload and a few short fields; anything larger is refused unread.
MAX_BODY_LEN         = MAX_TOPIC_LEN + MAX_PAYLOAD_LEN + 4096
IDEMP_MAX            = 1024
IDEMP_TTL_SECONDS    = 24 * 3600
# GET is what cameras and SIP phones call: events, not states. Empty means MQTT_RETAIN.
_legacy_retain       = os.environ.get("LEGACY_GET_RETAIN", "").strip()
LEGACY_GET_RETAIN    = bool(int(_legacy_retain)) if _legacy_retain else None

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

# connect_async: a broker that is down at start must not crash the bridge; the
# loop keeps retrying and /v1/health reports the state meanwhile.
mqtt_client.connect_async(MQTT_BROKER, MQTT_PORT)
mqtt_client.loop_start()
STARTED = time.time()

class Unavailable(Exception):
    """The broker is not connected; answered with 503."""

# Idempotency-Key -> (time stored, answer); oldest first, bounded in size and age.
_IDEMP_LOCK = threading.Lock()
_IDEMP_STORE: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()

# Per topic: last payload, wall-clock time and message count, for the page and /v1/stats.
_STATS_LOCK = threading.Lock()
_STATS: "OrderedDict[str, Tuple[str, float, int]]" = OrderedDict()
_STATS_MAX = 1024
_TOTAL = {"published": 0, "failed": 0}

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
    if re.search(r"[+#\x00]", topic):
        raise ValueError("Topic may not contain '+', '#' or NUL")
    if payload is None or len(str(payload)) > MAX_PAYLOAD_LEN:
        raise ValueError(f"Payload missing/too long (max {MAX_PAYLOAD_LEN})")
    if qos not in (0, 1, 2):
        raise ValueError("qos must be 0, 1 or 2")

    full_topic = f"{TOPIC_PREFIX}{topic.lstrip('/')}"
    # Without a connection paho would queue QoS 1/2 messages and report success;
    # the client is told instead, and nothing stale is delivered on reconnect.
    if not mqtt_client.is_connected():
        _count(full_topic, payload, ok=False)
        logger.error("Not connected to the broker; not published to %s", full_topic)
        raise Unavailable("MQTT broker not connected")
    result = mqtt_client.publish(full_topic, payload, qos=qos, retain=retain)
    if result.rc == mqtt.MQTT_ERR_SUCCESS:
        _count(full_topic, payload, ok=True)
        log_published(full_topic, payload)
    else:
        _count(full_topic, payload, ok=False)
        logger.error("Failed to publish (%s) to %s", result.rc, full_topic)
        raise RuntimeError(f"MQTT publish error: {result.rc}")

def _count(full_topic: str, payload: str, ok: bool) -> None:
    with _STATS_LOCK:
        if not ok:
            _TOTAL["failed"] += 1
            return
        _TOTAL["published"] += 1
        last = _STATS.pop(full_topic, None)
        _STATS[full_topic] = (payload, time.time(), (last[2] if last else 0) + 1)
        while len(_STATS) > _STATS_MAX:
            _STATS.popitem(last=False)

def stats() -> Dict[str, Any]:
    with _STATS_LOCK:
        topics = [{"topic": t, "payload": p, "last": round(ts), "count": n}
                  for t, (p, ts, n) in reversed(_STATS.items())]
        totals = dict(_TOTAL)
    return {"mqtt_connected": mqtt_client.is_connected(), "broker": f"{MQTT_BROKER}:{MQTT_PORT}",
            "uptime_seconds": round(time.time() - STARTED), **totals, "topics": topics}

def idempotent_get(key: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    with _IDEMP_LOCK:
        while _IDEMP_STORE:
            oldest = next(iter(_IDEMP_STORE.values()))
            if now - oldest[0] < IDEMP_TTL_SECONDS:
                break
            _IDEMP_STORE.popitem(last=False)
        hit = _IDEMP_STORE.get(key)
        return hit[1] if hit else None

def idempotent_put(key: str, answer: Dict[str, Any]) -> None:
    with _IDEMP_LOCK:
        _IDEMP_STORE[key] = (time.time(), answer)
        while len(_IDEMP_STORE) > IDEMP_MAX:
            _IDEMP_STORE.popitem(last=False)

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

def api_key_ok(provided: Optional[str]) -> bool:
    return not API_KEY or (provided is not None and hmac.compare_digest(provided.encode(), API_KEY.encode()))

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

    if api_key_ok(provided):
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
    elif ctype in ("application/x-www-form-urlencoded", ""):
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
        <tr><td><code>retain</code></td><td>query or body</td><td>{int(MQTT_RETAIN) if LEGACY_GET_RETAIN is None else f"GET {int(LEGACY_GET_RETAIN)}, POST {int(MQTT_RETAIN)}"}</td>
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
        <tr><td>400</td><td>Topic or payload missing or too long, <code>+</code>/<code>#</code> in the topic, qos not 0..2, or invalid JSON.</td></tr>
        <tr><td>401</td><td>API key missing or wrong.</td></tr>
        <tr><td>404</td><td>Unknown path.</td></tr>
        <tr><td>413</td><td>Body larger than {MAX_BODY_LEN} bytes.</td></tr>
        <tr><td>415</td><td>Body is not JSON or form data.</td></tr>
        <tr><td>500</td><td>The MQTT client refused the message.</td></tr>
        <tr><td>503</td><td>Not connected to the broker; nothing was published or queued.</td></tr>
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
        <tr><td><code>GET /v1/health</code></td><td><code>200 {{"status":"ok","mqtt":"connected"}}</code>, or 503 with <code>degraded</code> while the broker is down.</td></tr>
        <tr><td><code>GET /v1/stats</code></td><td>Connection, counters and every topic's last payload, time and count (needs the key when one is set).</td></tr>
        <tr><td><code>GET /v1/config</code></td><td>Prefix, defaults, limits and whether a key is required.</td></tr>
        <tr><td><code>GET /energy-export.js</code></td><td>History exporter loaded by the patched Energy LS110 Data page.</td></tr>
      </table>
    </details>"""

def _ago(seconds: float) -> str:
    seconds = max(0, int(seconds))
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{seconds // size} {unit} ago"
    return f"{seconds} s ago"

def render_activity(limit: int = 25) -> str:
    """
    Connection state and the most recent topics. With an API key the topics
    stay behind it (/v1/stats), as publishing does.
    """
    st = stats()
    state = ('<span class="dot up"></span> connected' if st["mqtt_connected"]
             else '<span class="dot down"></span> <strong>not connected</strong>')
    head = (f"<p class=\"info\">Broker <code>{_html_escape(st['broker'])}</code>: {state} &middot; "
            f"up {_ago(st['uptime_seconds']).replace(' ago', '')} &middot; "
            f"{st['published']} published, {st['failed']} failed since start</p>")
    if API_KEY:
        return head
    rows = st["topics"][:limit]
    if not rows:
        return head + "<p class=\"info\">No messages since start.</p>"
    now = time.time()
    body = "".join(
        f"<tr><td><code>{_html_escape(r['topic'])}</code></td>"
        f"<td><code>{_html_escape(r['payload'][:80])}{'…' if len(r['payload']) > 80 else ''}</code></td>"
        f"<td>{r['count']}</td><td>{_ago(now - r['last'])}</td></tr>"
        for r in rows)
    more = (f"<p class=\"info\">{len(st['topics']) - limit} more in <code>/v1/stats</code>.</p>"
            if len(st["topics"]) > limit else "")
    return (head + "<details><summary>Recent topics</summary><table>"
            "<tr><th>Topic</th><th>Last payload</th><th>Count</th><th>Last</th></tr>"
            f"{body}</table>{more}</details>")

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
    input[type=text], input[type=number], input[type=password] {{ width: 100%; padding: 9px; margin-top: 6px; box-sizing: border-box; border:1px solid var(--line); border-radius:8px; background: var(--card); color: var(--fg); }}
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
    .dot {{ display: inline-block; width: .6em; height: .6em; border-radius: 50%; vertical-align: middle; }}
    .dot.up {{ background: #2e9d4f; }} .dot.down {{ background: #d33; }}
    pre code {{ background: none; padding: 0; white-space: pre; overflow-wrap: normal; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>HTTP → MQTT Bridge</h1>
    <p class="info">Topic prefix: <code>{_html_escape(TOPIC_PREFIX)}</code> &middot;
      default QoS {MQTT_QOS} &middot; retain {'on' if MQTT_RETAIN else 'off'} by default</p>
    {render_activity()}
    {banner}
    <form method="post" action="/publish">
      <label>Topic:<input type="text" name="topic" placeholder="e.g. home/sensor/temp" required></label>
      <label>Payload:<input type="text" name="payload" placeholder="e.g. 23.5" required></label>
      <label>QoS:<input type="number" name="qos" min="0" max="2" value="{MQTT_QOS}" required></label>
      <label><input type="checkbox" name="retain" {'checked' if MQTT_RETAIN else ''}> Retain message</label>
      {'<label>API key:<input type="password" name="apikey" autocomplete="off" required></label>' if API_KEY else ''}
      <button type="submit">Publish</button>
    </form>
    {render_usage(base)}
  </div>
</body>
</html>"""
    return html.encode("utf-8")

_APIKEY_IN_URL = re.compile(r"([?&]apikey=)[^&\s]*", re.IGNORECASE)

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
        # An old device sends its key in the URL; keep it out of the log.
        self.log_message('"%s" %s %s', _APIKEY_IN_URL.sub(r"\1***", self.requestline), str(code), str(size))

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

    # --- publishing, shared by every route ---
    def _publish(self, topic: str, payload: Any, qos: int, retain: bool, as_json: bool,
                 status: int, html_title: str, idem_key: Optional[str] = None) -> None:
        if not topic or payload is None or str(payload) == "":
            self._set_error(400, "Fields 'topic' and 'payload' are required.", as_json=as_json)
            return
        try:
            publish_message(topic, str(payload), qos, retain)
        except ValueError as e:
            self._set_error(400, str(e), as_json=as_json)
            return
        except Unavailable as e:
            self._set_error(503, str(e), as_json=as_json)
            return
        except Exception as e:
            self._set_error(500, str(e), as_json=as_json)
            return
        msg_id = os.urandom(8).hex() if status == 201 else None
        answer = make_msg_response(topic, str(payload), qos, retain, msg_id=msg_id, success=True)
        if idem_key:
            idempotent_put(idem_key, answer)
        if as_json:
            self._set_response(status, {"Content-Type": "application/json; charset=utf-8"},
                               json.dumps(answer).encode("utf-8"))
        else:
            page = self._page({"ok": True, "title": html_title, "details": answer})
            self._set_response(status, {"Content-Type": "text/html; charset=utf-8"}, page)

    def _json(self, status: int, obj: Any) -> None:
        self._set_response(status, {"Content-Type": "application/json; charset=utf-8"},
                           json.dumps(obj).encode("utf-8"))

    # --- GET ---
    def do_GET(self):
        parsed, qs = self._parse_query(self.path)
        path = parsed.path

        # HTML UI
        if path == "/":
            self._set_response(200, {"Content-Type": "text/html; charset=utf-8"}, self._page())
            return

        # Health: 503 while the broker is not connected, so a probe sees it.
        if path == "/v1/health":
            up = mqtt_client.is_connected()
            self._json(200 if up else 503, {"status": "ok" if up else "degraded",
                                            "mqtt": "connected" if up else "disconnected"})
            return

        if path == "/v1/config":
            self._json(200, {"topic_prefix": TOPIC_PREFIX, "qos_default": MQTT_QOS,
                             "retain_default": MQTT_RETAIN,
                             "legacy_get_retain": MQTT_RETAIN if LEGACY_GET_RETAIN is None else LEGACY_GET_RETAIN,
                             "auth_required": bool(API_KEY), "max_topic_len": MAX_TOPIC_LEN,
                             "max_payload_len": MAX_PAYLOAD_LEN})
            return

        # Recent topics; behind the API key when one is set, like publishing.
        if path == "/v1/stats":
            if not require_api_key(self, qs):
                return
            self._json(200, stats())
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

        # Legacy GET publish (cameras, SIP phones)
        if path == "/v1/messages":
            as_json = self._wants_json(qs)
            if "topic" not in qs or "payload" not in qs:
                self._set_error(400, "GET /v1/messages needs topic and payload: "
                                     "/v1/messages?topic=...&payload=...", as_json=as_json)
                return
            if not require_api_key(self, qs):
                return
            default_retain = MQTT_RETAIN if LEGACY_GET_RETAIN is None else LEGACY_GET_RETAIN
            self._publish((qs.get("topic") or "").strip(), qs.get("payload"),
                          coerce_int(qs.get("qos"), MQTT_QOS), coerce_bool(qs.get("retain"), default_retain),
                          as_json, 200, "MQTT publish succeeded (via GET)")
            return

        # Not found
        self._set_error(404, "Not found", as_json=True)

    # --- POST ---
    def _read_body(self) -> Optional[str]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._set_error(400, "Invalid Content-Length", as_json=True)
            return None
        if length < 0 or length > MAX_BODY_LEN:
            self.close_connection = True
            self._set_error(413, f"Body too large (max {MAX_BODY_LEN} bytes)", as_json=True)
            return None
        try:
            return self.rfile.read(length).decode("utf-8")
        except UnicodeDecodeError:
            self._set_error(400, "Body is not valid UTF-8", as_json=True)
            return None

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        form_page = path == "/publish"

        # The HTML form cannot send a header, so /publish checks a form field after parsing.
        if not form_page and not require_api_key(self, None):
            return

        raw = self._read_body()
        if raw is None:
            return

        idem_key = self.headers.get("Idempotency-Key")
        if idem_key and not form_page:
            prior = idempotent_get(idem_key)
            if prior is not None:
                self._json(201, prior)
                return

        data, how = parse_json_or_form(self, raw)
        if data is None:
            return  # error already returned
        if not isinstance(data, dict):
            self._set_error(400, "JSON body must be an object", as_json=True)
            return

        # Allow payload via header override
        header_payload = self.headers.get(HTTP_PAYLOAD_HEADER)
        if header_payload is not None:
            data["payload"] = header_payload

        qos = coerce_int(data.get("qos"), MQTT_QOS)
        retain = coerce_bool(data.get("retain"), MQTT_RETAIN)

        # Route: POST /v1/messages
        if path == "/v1/messages":
            self._publish(str(data.get("topic") or "").strip(), data.get("payload"), qos, retain,
                          True, 201, "", idem_key)
            return

        # Route: POST /v1/topics/{topic}/messages
        prefix = "/v1/topics/"
        suffix = "/messages"
        if path.startswith(prefix) and path.endswith(suffix) and len(path) > len(prefix) + len(suffix):
            topic = urllib.parse.unquote(path[len(prefix):-len(suffix)]).strip("/")
            # REST-correct 201; the LS110 accepts 200 and 201 in 1.2.3-cb.
            self._publish(topic, data.get("payload"), qos, retain, True, 201, "", idem_key)
            return

        # UI convenience: /publish from HTML form (renders banner)
        if form_page:
            if API_KEY and not api_key_ok(self.headers.get("X-API-Key") or data.get("apikey")):
                self._set_error(401, "Unauthorized: fill in the API key", as_json=False)
                return
            if how == "form":
                retain = "retain" in data
            self._publish(str(data.get("topic") or "").strip(), data.get("payload"), qos, retain,
                          False, 200, "MQTT publish succeeded")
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
        # The handler runs in the thread of serve_forever(); calling shutdown()
        # here would wait for that loop forever, so it runs in its own thread.
        logger.info("Shutting down server and MQTT client...")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)
    server.serve_forever()
    server.server_close()
    try:
        mqtt_client.disconnect()
    except Exception:
        pass
    mqtt_client.loop_stop()

if __name__ == "__main__":
    run()
