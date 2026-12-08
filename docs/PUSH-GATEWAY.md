# Push gateway

A phone that has the app closed can only be woken through Apple's and Google's push services,
and those accept a push only from whoever published the app. A server run by someone else,
used with the published Dialog apps, therefore cannot send pushes itself. The push gateway
closes that gap: the server asks the gateway, and the gateway sends the wake-up.

```
your server ──POST /v1/push──▶ push gateway ──▶ Firebase (FCM) ──▶ the phone
                                                                     │
your server ◀──────────── the app connects and fetches ◀─────────────┘
```

The apps do not change and need no setting: the push token a phone registers with its
server is the same one the gateway sends to.

A call for an iPhone takes a second road, so that it rings full screen even when the app is
closed: `POST /v1/push/voip`, which the gateway sends to Apple as a VoIP push.

## What the gateway learns

A push is only a wake-up (see [PUSH-SETUP.md](PUSH-SETUP.md), "How it works"). A request to
the gateway carries exactly what the push carries:

| Sent to the gateway | Not sent |
|---|---|
| the device's push token (for an iPhone call: its VoIP token) | the account, the phone number, the username |
| "message" or "call" (with the call id) | who wrote or who calls |
| the device's opaque tag | the conversation, the message, its size |

The gateway also sees which server asks (its key and address) and when. It has no database:
a push token is used for the one request and forgotten, and is never written to the log. The
log holds, per key and per hour, how many pushes were sent, failed or were over the quota.

Messages stay end-to-end encrypted and never pass through the gateway: after the wake-up the
app talks to its own server.

## For a self-hosted server

Ask the gateway's operator for a key (for the official gateway: write to the address on
<https://dialog.pm>), then set in `.env`:

```
CHATAPP_PUSH_GATEWAY_URL=https://push.dialog.pm
CHATAPP_PUSH_GATEWAY_KEY=dpg_...
```

and restart the server. The log says `push notifications enabled provider="gateway"` and
`GET /v1/info` reports `"push_enabled": true`. Leave `CHATAPP_FCM_CREDENTIALS_FILE` unset: a
server sends its pushes either itself or through a gateway. The URL must be `https://`.

Incoming calls ring on an iPhone with the full-screen call screen of iOS, as with the
official server: the server sends them to the gateway as VoIP pushes by itself, and its log
says `VoIP call pushes enabled provider="gateway"`. Leave `CHATAPP_APNS_KEY_FILE` unset (it
is for a server with an Apple key of its own). A gateway that sends no VoIP pushes says so
with the first call; the calls then arrive as an "Incoming call" notification.

Limits of the gateway, today:

- Each key has a quota (by default 120 pushes a minute and 20 000 a day). The server already
  sends at most one message push per device every ten seconds, so a server of a few hundred
  people stays far below it. Over the quota, pushes are dropped until the minute or day ends.
- The official gateway is a free service without a guarantee of availability. A key that is
  misused is turned off.

## Running a gateway

Only whoever holds the Firebase credentials of the apps can run one (the publisher of the
official apps, or you for apps you built and published yourself). The gateway is the server
binary started with `push-gateway`; it needs neither MySQL nor the object storage.

| Variable | |
|---|---|
| `CHATAPP_FCM_CREDENTIALS_FILE` | required: the Firebase service account JSON |
| `CHATAPP_PUSH_GATEWAY_KEYS_FILE` | required: the file that holds the servers' keys |
| `CHATAPP_APNS_KEY_FILE`, `CHATAPP_APNS_KEY_ID`, `CHATAPP_APNS_TEAM_ID` | optional: the apps' APNs key, for the calls of iPhones as VoIP pushes |
| `CHATAPP_APNS_TOPIC`, `CHATAPP_APNS_SANDBOX` | as for the server ([PUSH-SETUP.md](PUSH-SETUP.md)) |
| `CHATAPP_LISTEN_ADDR` | default `:8080` |
| `CHATAPP_LOG_LEVEL`, `CHATAPP_LOG_FORMAT` | as for the server |

With docker compose (the directory `./push-gateway` must be writable by UID 65532):

```
docker compose --profile push-gateway up -d push-gateway
```

It listens on `127.0.0.1:8090`; put it behind the reverse proxy on a name of its own, with
TLS. Run it apart from the chat server, so that a flood on one does not reach the other.

### Keys

```
chatserver push-gateway keys add <name> [--per-minute N] [--per-day N]
chatserver push-gateway keys list
chatserver push-gateway keys disable <name>
chatserver push-gateway keys enable <name>
chatserver push-gateway keys remove <name>
```

With docker compose: `docker compose --profile push-gateway run --rm push-gateway push-gateway keys add chris`.

`add` prints the key once; the file keeps only its SHA-256. The running gateway follows the
file: a key that is added, turned off or removed takes effect with the next request, without
a restart. A name is 1 to 40 lowercase letters, digits, `-`, `_` and `.`.

### The request

```
POST /v1/push
Authorization: Bearer <key>
Content-Type: application/json

{"token": "<push token>", "tag": "<tag, optional>", "type": "message"}
{"token": "<push token>", "tag": "<tag, optional>", "type": "call", "call_id": "<id>"}
```

A call for an iPhone, as a VoIP push (the token is the device's VoIP token, hex; only
`"type": "call"`). It counts against the same quota:

```
POST /v1/push/voip
{"token": "<VoIP token>", "tag": "<tag, optional>", "type": "call", "call_id": "<id>"}
```

| Answer | Meaning | The server |
|---|---|---|
| 204 | sent | |
| 400 | malformed request | |
| 401 | unknown key | |
| 403 | the key is turned off | |
| 410 | the push service no longer knows the token | forgets the token |
| 429 | over the key's quota (`Retry-After`) | drops the push |
| 501 | (`/v1/push/voip`) the gateway sends no VoIP pushes | sends the call through `/v1/push`, and asks again in an hour |
| 502 | the push service refused the gateway | |
| 503 | temporary failure (`Retry-After`) | tries again, up to 4 times |

`GET /healthz` answers `ok` (for a monitor). `GET /` is a short page for a person: that the
gateway is online and what it does, nothing about its keys or its traffic.
