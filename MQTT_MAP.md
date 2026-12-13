# Optional MQTT endpoint discovery for easytier-core

The default build includes `mqtt-map`. A subscription starts only after a Web
grant or an explicit local configuration. The publisher still runs at the NAT
gateway. No helper daemon or additional listener is needed.

## Configure through Web

1. Back up the Web database. Upgrade the Web binary and dashboard together
   (or use `easytier-web-embed`). Keep an independent route to the management
   server. Upgrade a noncritical Core first.
2. Start Core with `-w txt://config.example.net/<token> --secure-mode true`.
   The first connection needs working DNS. Leave `EASYTIER_MQTT_CONFIG` unset.
   An explicit local path takes priority even if the file cannot be opened.
3. Open the embedded dashboard over same-origin HTTPS or a localhost SSH
   forward. Preserve the Host header behind a reverse proxy. Make sure the
   API address on the login page matches the page origin.
4. Sign in, open MQTT and save the account defaults once. The Bemfa UID
   supplies the client ID and enables HTTPS readback. Generic brokers get a
   device-specific client ID suffix. Updating defaults updates all trusted
   devices without re-enabling disabled devices. You can import an existing
   local JSON configuration in the browser. Check the topic and endpoint
   before saving. A generic client ID becomes a prefix.
5. Keep existing `-w` scripts and persistent Core state. Upgrade the Core,
   compare the full public key with its log, select the new device and click
   Trust. The account name only selects the account. The device proves
   possession of its local X25519 key over the current Noise session. Web
   pins that key for the account and machine ID. Trust provisions MQTT only.
   Use device management separately to assign and enable networks. Verify
   each device before batch approval. Allow one 60-second heartbeat for
   delivery and another for status. TLS and DNS fallback stay enabled.
6. Disable pauses delivery and removes the Core's cached profile on the next
   encrypted heartbeat. Enable reuses the sealed copy on Web. Remove also
   deletes the server copy. Offline devices keep their last profile until
   reconnecting. Rotate shared credentials if a device has been lost.

Existing per-device profiles keep working independently until explicitly
trusted. They cannot be converted to account defaults without entering the
original credentials once. A trusted machine ID requires the same private key
and a proof-capable Core on reconnect. Before reverting a trusted device to an
old build, changing its Web URL, enabling a manual file or wiping its state,
remove trust over a separate management connection. Removing MQTT trust
does not disable any ET network. Disable the network separately first when
retiring a device. Unenrolled legacy network configurations retain their prior
behavior. This feature does not provide a network-wide admission policy.

Web stores public settings and an X25519/HKDF/AES-GCM envelope per device.
Credentials are write-only. The account defaults and TOTP secrets use
AES-256-GCM with a separate random key in `<database>.web-key`. Back up the
database consistently, including WAL changes, and protect the key separately.
Keep the DB, sidecars and directory private to the service account. Ensure
the key is writable at first startup and mode 0600 on Unix. Never replace
the key with a new one when restoring a database containing encrypted data.

## Optional two-factor login

Use the account menu to open 2FA. Sign in via the same secure origin,
confirm the local password, scan the locally generated QR code, enter
the 6-digit code and save the eight single-use recovery codes offline.
The setup ticket expires after ten minutes. Verification uses 30-second
TOTP periods, accepts adjacent periods for clock drift and consumes each
code once. Wait for a fresh code after enrollment. Five failed attempts
in a five-minute window temporarily block verification. Enabling or removing
2FA invalidates old sessions. A recovery code can replace the second factor
with the password. Disabling requires a separate unused code and password.
Enrolled accounts use local credentials. With `--home-web`, serve the embedded
dashboard on the API port and point the HTTPS tunnel directly at loopback.
Omit `--api-host` and `--web-server-port`. No Nginx or forwarded headers are
needed. This mode accepts connections only from loopback and the two private
IPv4 subnets 192.168.1.0/24 and 10.10.10.0/24. Direct HTTP sign-in requires a
matching page and API origin on one of those subnets, with the usual password
and second factor. Use HTTP only on trusted networks: anyone who can observe
the traffic may capture credentials or session cookies. Manage 2FA and MQTT
settings through the HTTPS tunnel or an SSH localhost forward.
OIDC cannot bypass 2FA. Existing
internal token APIs are independent of browser login. Core reconnection
requires no interactive factor.

## Web identity and cache

The first encrypted management connection to a supporting Web server pins its
Ed25519 key (trust on first use). Establish it on a trusted path. The signing
key lives in the Web database. Preserve it across upgrades. Changing it requires
deliberately resetting the corresponding Core pin after verifying the new server.
The pin applies only to these MQTT updates.

Core stores `device.key`, `web.pub`, `profile.sealed` and encrypted checkpoints
under `mqtt/<scope>/` in its machine-ID data directory, scoped by the exact
Web URL and explicit machine ID. Protect and persist that directory. Never
clone it to another client. On Linux it normally lives under
`$XDG_DATA_HOME/easytier`, `$HOME/.local/share/easytier` or `/var/lib/easytier`.
Reboots can restore MQTT and the last valid map before contacting Web.
An older Web sends no updates. Disabling on Web before downgrade avoids
leaving a cached subscription active.

## Configure one subscriber per process with a local file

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
* To switch from manual to Web management, unset EASYTIER_MQTT_CONFIG and restart when safe.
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
