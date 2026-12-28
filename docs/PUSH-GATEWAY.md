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
| "message" (and whether it was sent without sound) or "call" (with the call id) | who wrote or who calls |
| the device's opaque tag | the conversation, the message, its size |

The gateway also sees which server asks (its key and address) and when. It has no database:
a push token is used for the one request and forgotten, and is never written to the log. The
log holds, per key and per hour, how many pushes were sent, failed or were over the quota.

Messages stay end-to-end encrypted and never pass through the gateway: after the wake-up the
app talks to its own server.

## For a self-hosted server

Ask the gateway's operator for a key. On the official gateway: open
<https://push.dialog.pm/register>, name your server and write a few words about who will use
it. The page shows a **management code**, once: keep it. The operator reads every request
and accepts it by hand; nobody writes to you, so come back to <https://push.dialog.pm/manage>
with the code after a day or two. Once the request is accepted you create the key there
yourself. It is shown once, and the gateway keeps only its fingerprint, so its operator never
has it. With the same code you replace the key later (the old one stops at once) or end the
entry. A lost code cannot be recovered: ask again.

Then set in `.env`:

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
| `CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN` | optional: turns on the pages where keys are asked for (below); at least 24 characters |
| `CHATAPP_PUSH_GATEWAY_SMTP_URL`, `CHATAPP_PUSH_GATEWAY_MAIL_FROM`, `CHATAPP_PUSH_GATEWAY_NOTIFY_TO` | optional, together: an e-mail to the operator for each request |
| `CHATAPP_LISTEN_ADDR` | default `:8080` |
| `CHATAPP_MAX_CONNECTIONS` | default `2000`: HTTP connections served at once (16 to 1000000) |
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
chatserver push-gateway keys approve <name>
chatserver push-gateway keys reject <name>
```

With docker compose: `docker compose --profile push-gateway run --rm push-gateway push-gateway keys add chris`.

`add` prints the key once; the file keeps only its SHA-256. The running gateway follows the
file: a key that is added, turned off or removed takes effect with the next request, without
a restart. A name is 1 to 40 lowercase letters, digits, `-`, `_` and `.`.

### Keys people ask for

With `CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN` set (a long random text, for example from
`openssl rand -base64 32`), the gateway also serves three pages:

| Page | For | Opens with |
|---|---|---|
| `/register` | whoever runs a server: names it, writes a few words, gets a management code | nothing |
| `/manage` | the same person: the state of the request, then the key, a new key, or the end of the entry | the management code |
| `/admin` | the operator: accepts, refuses, turns a key off and on, sets its quota, removes it | the admin token |

Nothing works for a request until the operator accepted it, on `/admin` or with
`keys approve <name>`. The name of an entry comes from the server the person named
(`chat.example.org`, then `chat.example.org-2`). Its owner creates the key after that, so
the operator never sees it. A key that was turned off cannot be replaced by its owner, and a
refused request loses its key.

What the gateway keeps for such an entry, in the keys file: what the person wrote (the
server, the note, the contact if they gave one), the day, the quota, and the SHA-256 of the
management code and of the key. No address, no cookie, no account. The entry is removed by
its owner or by the operator, and with it everything it held. Keys made on the command line
stay as they were; they have no management code and are changed only there or on `/admin`.

The pages are plain forms without scripts. A secret travels in the body of a request, never
in an address. To keep the operator's reading light, the gateway takes at most 5 requests an
hour from everyone together and lets at most 50 wait; after 10 wrong admin tokens in a
minute it answers nobody on `/admin` for the rest of that minute.

For an e-mail with each request, set the three mail variables: the URL of an SMTP server
(`smtps://user:password@smtp.example.org:465`, or `smtp://...:587?tls=required`), the sender
and your address. The e-mail holds what the person wrote and nothing else. Without them the
requests wait on `/admin` until you look.

Put the token in `.env` next to the compose file, not in the compose file. Whoever has it
decides who may use the gateway.

### The request

```
POST /v1/push
Authorization: Bearer <key>
Content-Type: application/json

{"token": "<push token>", "tag": "<tag, optional>", "type": "message"}
{"token": "<push token>", "tag": "<tag, optional>", "type": "message", "quiet": true}
{"token": "<push token>", "tag": "<tag, optional>", "type": "call", "call_id": "<id>"}
```

`quiet` (optional) asks for a push without sound: the sender chose to send the message silently. A
gateway that does not know it sends an ordinary push.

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
