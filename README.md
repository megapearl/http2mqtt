# HTTP → MQTT Bridge

A lightweight bridge that exposes a REST-style HTTP API (with legacy GET support) to publish messages to an MQTT broker.  
Perfect for IoT integrations, webhooks, SIP phones, or simple testing.

---

## 🚀 Features

- **REST API** for clean integrations (`/v1/messages`, `/v1/topics/{topic}/messages`)
- **Legacy GET fallback** for devices that cannot send POST (e.g. SIP phones)
- **HTML Web UI** at `/` with a publish form and a usage guide filled in with the bridge's address and prefix
- **Built-in security headers** (CSP, X-Content-Type-Options, Referrer-Policy, X-Frame-Options)
- **Configurable maximum topic/payload length** for safety
- **Persistent MQTT client** with reconnect backoff; starts without a broker and answers 503 instead of queueing while disconnected
- **Threaded HTTP server** for concurrent requests
- **Health, config and stats endpoints** for monitoring; the web UI shows the broker state and recent topics
- **Optional API key & idempotency support**
- **Docker-ready**: small Alpine image with a `HEALTHCHECK`

---

## 🛠️ Installation

### Prerequisites

- Python **3.8+**
- MQTT broker accessible on your network
- Docker & Docker Compose (optional)

### From Source

```bash
git clone https://github.com/megapearl/http2mqtt.git
cd http2mqtt
pip install --upgrade pip
pip install -r requirements.txt
python http2mqtt.py
```

---

## 🐳 Docker

### Build & Run

```bash
# Build image
docker build -t http2mqtt .

# Run container
docker run -d --name http2mqtt -p 8080:8080 \
  -e MQTT_BROKER=yourmqttbroker.local -e MQTT_PORT=1883 -e TOPIC_PREFIX=http2mqtt/ \
  http2mqtt:latest
```

### Docker Compose

```bash
docker-compose up -d
# Stop
docker-compose down
```

Service is then available on `http://localhost:8080/`.

---

## ⚙️ Configuration

| Variable              | Default         | Description                               |
|-----------------------|-----------------|-------------------------------------------|
| `MQTT_BROKER`         | `localhost`     | MQTT broker host or IP                     |
| `MQTT_PORT`           | `1883`          | MQTT broker port                           |
| `TOPIC_PREFIX`        | `http2mqtt/`    | MQTT topic prefix                          |
| `MQTT_CLIENT_ID`      | `http2mqtt`     | MQTT client identifier                     |
| `MQTT_USERNAME`       | *(empty)*       | MQTT auth username (if required)           |
| `MQTT_PASSWORD`       | *(empty)*       | MQTT auth password (if required)           |
| `MQTT_RETAIN`         | `1`             | Default retain flag (0 or 1)               |
| `MQTT_QOS`            | `1`             | Default QoS level (0, 1, or 2)             |
| `MQTT_PROTOCOL`       | `3.1.1`         | MQTT protocol version (`3.1.1` or `5`)     |
| `HTTP_IP_ADDRESS`     | `0.0.0.0`       | HTTP server bind address                   |
| `HTTP_PORT`           | `8080`          | HTTP server port                           |
| `HTTP_PAYLOAD_HEADER` | `x-payload`     | Header name to override payload            |
| `API_KEY`             | *(empty)*       | Optional API key for auth (`X-API-Key`)    |
| `MAX_TOPIC_LEN`       | `512`           | Maximum allowed topic length (characters)  |
| `MAX_PAYLOAD_LEN`     | `4096`          | Maximum allowed payload length (characters)|
| `LOG_LEVEL`           | `INFO`          | `DEBUG` also logs every request and repeat |
| `LOG_REPEAT_SECONDS`  | `60`            | Log an unchanged value on a topic at most once per this many seconds (`0` logs every message) |
| `LEGACY_GET_RETAIN`   | *(empty)*       | Retain default for the GET form only (`0` or `1`); empty uses `MQTT_RETAIN`. Cameras and phones send events, which are better not retained |

---

## 🔐 Authentication

If `API_KEY` is set, requests must authenticate.

- **Preferred (modern clients):** send header `X-API-Key: <value>`.
- **Legacy GET fallback (only for `/v1/messages` GET):** append `&apikey=<value>` to the URL.  
  This is accepted **only** when `API_KEY` is configured and **only** on the GET endpoint to support old devices that cannot set headers.

- **Web form:** shows an API key field; `/v1/stats` and the topic list on the page need the key too.

The bridge masks `apikey=` in its own access log lines and compares keys in
constant time.

> ⚠️ Use HTTPS. Query-string API keys can still appear in proxy logs or referrers.

Examples:

```text
GET /v1/messages?topic=frontdoor-voip&payload=ip_changed&apikey=SECRET123
```

```bash
curl -X POST http://localhost:8080/v1/messages \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: SECRET123' \
  -d '{"topic":"frontdoor-voip","payload":"ip_changed"}'
```

---

## 📝 Usage

Every request publishes one MQTT message. The topic you send goes under
`TOPIC_PREFIX`: with prefix `home/`, `topic=frontdoor/motion` is published as
`home/frontdoor/motion`. The web UI at `/` shows the same guide with the
bridge's own address, prefix and defaults filled in, ready to copy.

### Which form to use

| Client | Form | Example |
|---|---|---|
| Camera, SIP phone, anything that only calls a URL | GET with query string | `GET /v1/messages?topic=frontdoor/motion&payload=ON` |
| Scripts, Home Assistant, Node-RED | POST JSON | `POST /v1/messages` `{"topic":"…","payload":"…"}` |
| Devices whose URL may not contain `?`, `&` or `=` (energy meters) | POST to a topic path | `POST /v1/topics/watermeter/messages` body `payload=1613760` |
| Clients that can set a header but not a body | POST with payload header | `POST /v1/topics/doorbell/messages` + `x-payload: pressed` |

### 1. GET with a query string (legacy devices)

```text
GET /v1/messages?topic=frontdoor/motion&payload=ON[&qos=0..2][&retain=0|1][&format=json][&apikey=SECRET]
```

The answer is the web page with a result banner, or JSON with `format=json` or
`Accept: application/json`. URL-encode spaces and special characters. A stray
second `?` (`?topic=a?payload=b`) is read as `&`.

### 2. POST JSON

```bash
curl -X POST http://localhost:8080/v1/messages \
  -H 'Content-Type: application/json' \
  -d '{"topic":"frontdoor/motion","payload":"ON","qos":1,"retain":false}'
```

Answer `201 Created`:

```json
{"id":"3f2a9c1e5b7d4a60","topic":"home/frontdoor/motion","payload":"ON","qos":1,"retain":false,"result":{"success":true}}
```

A form body (`application/x-www-form-urlencoded`) works the same way.

### 3. POST to a topic path

```bash
curl -X POST http://localhost:8080/v1/topics/watermeter/messages -d 'payload=1613760'
curl -X POST http://localhost:8080/v1/topics/doorbell/messages -H 'x-payload: pressed'
```

The topic in the path is URL-decoded, so `/v1/topics/garden%2Fpump/messages`
publishes to `<prefix>garden/pump`. Extra form fields are ignored.

### Parameters

| Name | Where | Default | Meaning |
|---|---|---|---|
| `topic` | query, body or path | — | Topic below the prefix, at most `MAX_TOPIC_LEN` characters; no `+` or `#` |
| `payload` | query, body or `HTTP_PAYLOAD_HEADER` header | — | Message text, at most `MAX_PAYLOAD_LEN` characters, not empty |
| `qos` | query or body | `MQTT_QOS` | 0 at most once, 1 at least once, 2 exactly once |
| `retain` | query or body | `MQTT_RETAIN` (GET: `LEGACY_GET_RETAIN`) | `1` keeps the last value on the broker (states, readings); `0` for events |
| `format=json` | GET query | — | JSON answer instead of HTML |
| `X-API-Key` | header | — | Required when `API_KEY` is set |
| `Idempotency-Key` | POST header | — | A repeat with the same key returns the first answer and does not publish again |

### Status codes

| Code | Meaning |
|---|---|
| 200 | Published through GET or the web form |
| 201 | Published through POST; the body holds the message |
| 400 | Topic or payload missing or too long, `+`/`#` in the topic, `qos` not 0..2, or invalid JSON |
| 401 | API key missing or wrong |
| 404 | Unknown path |
| 415 | Body is neither JSON nor form data |
| 413 | Body larger than topic + payload limits plus 4 KiB |
| 500 | The MQTT client refused the message |
| 503 | Not connected to the broker; nothing was published or queued, so the client can retry |

### Other endpoints

| Endpoint | Answer |
|---|---|
| `GET /` | Web UI: publish form and usage guide |
| `GET /v1/health` | `200 {"status":"ok","mqtt":"connected"}`, or `503 {"status":"degraded","mqtt":"disconnected"}`; the image's `HEALTHCHECK` uses it |
| `GET /v1/config` | `{"topic_prefix":"home/","qos_default":1,"retain_default":true,"legacy_get_retain":true,"auth_required":false,"max_topic_len":512,"max_payload_len":4096}` |
| `GET /v1/stats` | Broker connection, uptime, published/failed counters and per topic the last payload, time and count (needs the key when `API_KEY` is set) |
| `GET /energy-export.js` | Energy LS110 history exporter, see below |

### Home Assistant

Read what the bridge publishes with the MQTT integration:

```yaml
mqtt:
  binary_sensor:
    - name: Front door motion
      state_topic: home/frontdoor/motion
      payload_on: "ON"
      off_delay: 30
      device_class: motion
  sensor:
    - name: Water meter
      state_topic: home/watermeter
      unit_of_measurement: L
      device_class: water
      state_class: total_increasing
```

Watch all traffic: `mosquitto_sub -h <broker> -v -t 'home/#'`.

### Energy LS110 history export

`GET /energy-export.js` serves the script that the Data page of the patched
Energy LS110 firmware loads. It runs in the browser, in the device's origin,
reads the device's history pages one request at a time and saves them as
`energy-history.csv` or `energy-history.json`. The bridge only serves the file;
the history itself never passes through it.

---

## 🪵 Logging

A publish is logged as `Published to <topic>: <payload>`. A new value is logged
at once. A client that repeats the same value on the same topic, such as a
meter that posts its counter every second, is logged once per
`LOG_REPEAT_SECONDS`; the next line for that topic ends with
`(N repeats not logged)`. Requests answered with a status below 400 have no
access line; errors keep theirs. Set `LOG_LEVEL=DEBUG` to see everything.

---

## 🧪 Tests

```bash
python3 -m unittest discover -s tests   # bridge, with a stand-in MQTT client
node tests/test_export.js               # exporter, against a model of the device
```

Neither needs a broker, a device or an extra package.

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).  
Feel free to use and adapt it for your own projects!
