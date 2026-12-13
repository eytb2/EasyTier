# Optional MQTT endpoint discovery for easytier-core

The default build includes `mqtt-map`. Networking is unchanged until the Core
process receives an `EASYTIER_MQTT_CONFIG` environment variable with a path to a
private JSON file. No helper daemon or local HTTP listener is needed. The
publisher still runs at the NAT gateway.

## Configure one subscriber per process

Use an absolute path in a private directory writable by the service account.
Use mode 0600 on Unix, or a user-only ACL on Windows. Keep credentials out of
arguments, shared network configuration and source control.

```json
{
  "host": "broker.example.net",
  "port": 8883,
  "client_id": "unique-client-id",
  "username": "REPLACE",
  "password": "REPLACE",
  "topic": "home/map",
  "key": "REPLACE_WITH_64_HEX_DIGITS",
  "node": "config.example.net",
  "conf": "peer.example.net"
}
```

Use MQTT 3.1.1 over TLS with a publicly trusted server certificate. Omit
username and password together if unused. Subscribe to one exact topic.
Use different client IDs on different devices. A standard broker should retain
the latest encrypted message so a new subscriber can recover after downtime.

For Bemfa use your assigned host, TLS port 9503 and the exact existing topic.
For private-key authentication set client_id to the UID and omit username and
password. Do not run another subscriber with the same client ID. For separate
client IDs use the platform's appID and secretKey as username and password if
available. Verify simultaneous sessions before rolling out multiple clients.
Optionally add `"bemfa_uid": "REPLACE"` to enable a single HTTPS latest-value
read after SUBACK, limited to once per 30 seconds. This is useful when the
publisher uses the Bemfa HTTP API. It only applies to bemfa.com subdomains or
bemfa.com. A GET with the UID is sent to apis.bemfa.com over TLS. The generic
MQTT mode never calls this API.

Keep using TXT URLs. For this publisher, node maps the configuration server
(`txt://config.example.net/<token>`) and conf maps the peer
(`txt://peer.example.net`). Web-managed peers are configured in the network's
peer list. Only the two named TXT hosts are eligible. All networks in this
Core process share the same two mappings.

## Operation and recovery

* The subscriber runs independently of the overlay. Use a broker reachable
  through the underlay. After subscribing it probes every 5 seconds for up to
  30 seconds, then uses a 120-second MQTT keepalive. Reconnects back off
  separately with jitter. A missing PINGRESP times out after 5 seconds.
* An authenticated change may shorten an existing retry wait once per 5 seconds
  per destination. The usual dial timeout and retry budgets remain in effect.
  Healthy sessions are never interrupted. If the selected mapping fails, the
  next scheduled attempt uses normal TXT resolution before trying it again.
  A new connection may initially use DNS while MQTT is starting.
* The adjacent `.etb1` checkpoint contains the encrypted envelope. It must be
  writable for new addresses to be accepted. Expired entries still protect
  against replay. Use a new path for a new topic or key. Invalid configuration
  or a corrupt checkpoint disables this feature, preserving normal DNS.
* To disable, unset EASYTIER_MQTT_CONFIG and restart the client when safe.
  Deploy on a noncritical client first. Keep the normal TXT publisher running.

## ETB1 format

The exact topic is part of the authentication data. Payload is ASCII `ETB1.`
followed by padded URL-safe Base64 of a 12-byte random nonce, 24 bytes of
AES-256-GCM ciphertext and a 16-byte tag. Additional authenticated data is the
UTF-8 topic followed by `/ETB1.`. The plaintext in network byte order is
revision (u64, increasing), Unix seconds (u64), public IPv4 (4 bytes), node
port (u16), conf port (u16). Ports must be distinct and nonzero. Maximum age
is 24 hours with up to 60 seconds of future skew. Refresh before expiry.
All holders of the shared key can generate valid messages. Restrict key
distribution and use broker access controls. Normal ET authentication and
secure-mode policy remain in force.
