# Prometheus Metrics

The stack can expose an opt-in `GET /metrics` endpoint in Prometheus text format on the same HTTPS listener as the Roborock protocol (`network.https_port`). It is **disabled by default**.

## When to use it

Use this when you want alerts such as “vacuum X has not sent MQTT traffic for 15 minutes” without putting the admin password into your monitoring stack or scraping JSON endpoints that include secrets (`local_key`, session material).

The route works with `--core-only` (standalone admin routes are not required).

## Configuration

```toml
[metrics]
enabled = true
bearer_token_file = "/run/secrets/metrics_token"
```

Or set `bearer_token` inline. If both are set, the inline value wins. `load_config` requires a token when `enabled = true`.

Scrapers must send:

```http
Authorization: Bearer <your-token>
```

### Prometheus scrape example

```yaml
scrape_configs:
  - job_name: roborock-local-server
    scheme: https
    tls_config:
      insecure_skip_verify: false
    authorization:
      type: Bearer
      credentials: your-metrics-token
    metrics_path: /metrics
    static_configs:
      - targets: ["api-roborock.example.com:555"]
```

Behind a reverse proxy on port 443, point at the public hostname/port; the server still listens on `https_port` internally.

## Metrics overview

Device identity (`duid`, `did`, `name`, `model`) is exported. **Never** exported: `local_key`, protocol auth data, client IPs, or MQTT payload previews.

| Metric | Notes |
|--------|--------|
| `roborock_device_connected{duid}` | MQTT session flag, or recent MQTT within 180s |
| `roborock_device_last_mqtt_timestamp_seconds{duid}` | Omitted until first MQTT message |
| `roborock_service_up{service}` | Supervisor `running` flags for enabled services |
| `roborock_tls_certificate_expiry_timestamp_seconds` | Only when `listener_mode = "local_tls"` |

## Suggested alert

Silence-based MQTT alert (more reliable than `connected` immediately after restart):

```promql
time() - roborock_device_last_mqtt_timestamp_seconds{duid="your-inventory-duid"} > 900
```

Vacuums that never sent MQTT have no `last_mqtt` series; use `roborock_device_info` or `absent()` for those cases.

## Limitations

- `roborock_device_last_mqtt_disconnect_timestamp_seconds` is not persisted across server restarts.
- With `listener_mode = "external_tls"`, the TLS certificate expiry metric is omitted (the proxy holds the certificate).
- `roborock_service_up{service="https_server"}` is 1 on any successful scrape, because the HTTP listener responded.