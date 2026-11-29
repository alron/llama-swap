---
title: API keys, access control, and keeping secrets out of your config
summary: apiKeys or the auth block; named keys can be limited to models with auth.access; auth.use form gives browsers a login page; auth.throttle slows down guessing.
category: guides
tags: [security, api-keys, auth, secrets, env, rate-limit, users, permissions, access-control, login, password-manager, session, cookie, per-key, model-access, audit, fail2ban, logging]
config_keys: [apiKeys, auth, auth.use, auth.settings.basic, auth.access, auth.access.*.models, auth.access.*.load, auth.access.*.ui, auth.throttle, auth.throttle.failures, auth.throttle.window, auth.throttle.delay, auth.settings.form.keys, auth.settings.form.sessionTTL, auth.settings.form.sessionMaxLifetime, auth.settings.form.sessionSecret, macros, peers.*.apiKey, models.*.env]
updated: 2026-11-27
---

# API keys and keeping secrets out of your config

## Requiring a key

By default llama-swap is unauthenticated. Add `apiKeys` and every request needs
one:

```yaml
apiKeys:
  - "sk-hunter2"
```

Clients may present it as `Authorization: Bearer <key>`, `x-api-key: <key>`, or
HTTP Basic. The web UI and everything under `/api/` are covered too.

A handful of static files stay reachable without a key regardless:
`/favicon.ico`, `/ui/site.webmanifest`, and the two icons it references
(`/ui/web-app-manifest-192x192.png`, `/ui/web-app-manifest-512x512.png`).
Browsers fetch all of these themselves — the favicon for the tab, the
manifest and its icons to decide whether to offer installing llama-swap as a
PWA — and have no way to attach your API key to those requests.

Generate a real one:

```console
$ printf "sk-%s\n" "$(head -c 48 /dev/urandom | base64)"
```

Multiple keys are allowed, which is how you rotate without downtime: add the
new key, move clients over, remove the old one.

`apiKeys` is shorthand for the `auth` block, which names the ways a request
may authenticate (`use`) and holds each one's settings. This is the same
config:

```yaml
auth:
  use: [basic]
  settings:
    basic:
      - "sk-hunter2"
```

`basic` is one handler; `form` (below) is the other. A config sets `apiKeys`
or `auth`, not both; with both, it fails to load. Leaving `auth.use` empty
allows every request, like an empty `apiKeys`, but keys set under
`auth.settings` with an empty `auth.use` fail the config rather than leave it
open. So does a misspelled setting under `auth`. `use: [deny]` on its own
denies every request.

Quote keys that YAML could read as something else, such as numbers:
`"0123456789"` stays a key, while unquoted it loads as `1.23456789e+08`.

The keys in `apiKeys` are equivalent. Named keys in the `auth` block can be
limited to some models (see below), but llama-swap has no per-key rate
limiting, user accounts or roles. Put a reverse proxy or API gateway in
front of llama-swap when you need those controls.

**`apiKeys` is not a substitute for a firewall.** llama-swap starts processes
on your machine. Do not expose it to the internet on the strength of a bearer
token alone.

## Basic auth is refused on cross-site requests

When you log in to the UI through the browser's password prompt, the browser
remembers that Basic login and sends it with every request to llama-swap,
including ones another web page starts (an image tag or a form post). So that
another site can't unload models or start generations with your login,
llama-swap answers `403 forbidden: cross-site request with browser
credentials` when a Basic-authenticated request is marked cross-site or
same-site by the browser (`Sec-Fetch-Site`), or, for browsers without that
header, carries an `Origin` whose host differs from `Host` on a non-GET
request. A plain link from another site to `/ui/` still works.

Bearer and `x-api-key` credentials are not affected, nor are non-browser
clients. If a browser app on another origin gets that 403, have it send
`Authorization: Bearer <key>` instead of relying on the browser's Basic login.
With `form` (below) a browser's Basic login is ignored altogether.

## Logging in from a browser

By default a browser without a key gets a Basic auth challenge and shows its
native login dialog; the key goes in the password field. Password managers
often fail to fill that dialog. The `form` handler replaces it with a login
page:

```yaml
auth:
  use: [form]
  settings:
    form:
      keys:
        - "${env.LLAMA_SWAP_KEY}"
      sessionTTL: 604800          # idle timeout, default 7 days; 0 = 200 days
      sessionMaxLifetime: 2592000 # cap from login, default 30 days; 0 = no cap
```

Opening the UI now redirects to `/ui/login`. Enter one of the `keys` as the
API key. A successful login sets a session cookie, and the sidebar gets a
logout button.

API clients are unaffected: `Authorization: Bearer`, `x-api-key` and Basic auth
keep working, and a request without a key still gets the Basic challenge.
Browsers never see the Basic dialog in form mode, not even from an upstream or
peer, and Basic credentials a browser sends are ignored. Otherwise a browser
that cached them, say from before you switched to form mode, would stay logged
in after logging out.

A request counts as a browser's when it carries `Sec-Fetch-*`, `Origin` or
`Referer` headers or a session cookie, or asks for HTML. A script that sends
Basic auth along with such headers is treated as a browser too; give it
`Authorization: Bearer` instead.

Things to know:

- **`form` replaces `basic`.** List one or the other in `auth.use`; with both
  the config fails to load, since a browser's cached Basic login would keep it
  logged in after logging out. `form` needs at least one key, and its keys go
  in `settings.form.keys`: `apiKeys` cannot be combined with `auth`.
- **A login decides for its browser.** While a browser's session counts, a
  key it sends in `Authorization` or `x-api-key` is not checked and passes
  through to the upstream, so a web UI under `/upstream/` may send its own
  server's key. Access is the login's: a key sent beside a limited login
  does not widen it. Where the session does not count, with no cookie, from
  another site or on `/unload`, a key is judged on its own.
- **Failed attempts are not throttled by default.** Neither the login page
  nor the API, which accepts the same keys, slows down guessing unless
  `auth.throttle` is set (see below). Use a long random key either way.
- **A session lasts while it is used.** Loading a page, or doing something such
  as sending a chat, unloading a model or switching profiles, renews it for a
  full `sessionTTL`. So `sessionTTL` is how long a browser stays logged in after
  it was last used. Renewal stops at `sessionMaxLifetime` after login (`0`
  removes the cap). `sessionTTL` is at most 200 days, since browsers keep a
  cookie at most 400, and `0` means that maximum: `sessionTTL: 0` with
  `sessionMaxLifetime: 0` keeps a browser logged in indefinitely as long as it
  is used at least every 200 days. Background requests do not count: a tab left
  open on a page that polls, such as llama-server's own UI under `/upstream/`,
  still logs out. Neither does only reading pages without reloading. A proxied
  UI that writes on its own, say by POSTing on a timer, does count. When a
  session ends, any request still running is cut off and the UI returns to the
  login page.
- **A restart logs browsers out; a config reload does not.** Sessions are
  signed with a secret generated at startup. Set `sessionSecret` (32+
  characters, ideally `${env.*}`) to keep them across restarts. Changing it, or
  removing the key a browser logged in with, logs that browser out without
  affecting API clients. Lowering `sessionTTL` ends sessions with more than
  the new value left; one with less keeps it, even if it has been idle for
  longer. Logging out only clears that browser's cookie, and logging in
  replaces any other session it held.
- **Each instance has its own login.** Cookies ignore the port, so instances on
  one host see each other's cookies, but each accepts only its own. Instances
  share a login only when they share both `sessionSecret` and the key. Running
  several llama-swap processes behind one address, such as behind a load
  balancer? Give them all the same `sessionSecret` and `sessionTTL`, and keep
  their clocks in sync to within a few minutes, or a browser stays logged in
  only on the process that issued its cookie.
- **The session only works from this instance's own pages.** Requests that a
  page on another site or port makes the browser send get a 403, and
  `/unload` always needs an API key in a header. Links from elsewhere still
  open the UI, and a link to `/upstream/<model>/` still loads that model. Over
  plain HTTP, a GET that asks for HTML looks like a page load, so a page on
  another port of the same host can also send one, for example to load a
  model. It cannot read the response or keep the session alive.
- **Over plain HTTP, typing the address does not renew a session.** Browsers
  send their `Sec-Fetch-*` headers only over HTTPS and to localhost. Without
  them llama-swap checks `Origin` and `Referer` instead, and a typed address or
  a reload looks the same as a page load another port could trigger, so it is
  accepted but does not renew. Opening the UI, or doing anything in it, still
  does.
- **A peer that wants a login gives an error, not its login page.** When a
  peer is another llama-swap in form mode, a missing `peers.<id>.apiKey` makes
  its pages answer with a 502 naming that setting, and a wrong one with the
  peer's 401 "invalid API key".
- **Behind a plain-HTTP reverse proxy, pass the host through.** Those checks
  compare `Origin`/`Referer` with `Host` or `X-Forwarded-Host`. A proxy that
  rewrites `Host` and sets neither (nginx's default) makes login fail with a
  403; with nginx, add `proxy_set_header Host $http_host;`.
- **The login does not stick over plain HTTP if the proxy says HTTPS.** The
  cookie is marked `Secure` when llama-swap serves TLS itself or a proxy sends
  `X-Forwarded-Proto: https`, and browsers then refuse to send it over plain
  HTTP.
- **No other site can frame llama-swap in form mode.** Its pages, `/upstream/`
  ones included, send `frame-ancestors 'self'` and
  `X-Frame-Options: SAMEORIGIN`, replacing an upstream's own
  `X-Frame-Options`. So a dashboard cannot embed the UI or a model's page; open
  it in a tab instead.

## Limiting a key to some models

Name the keys, and an `access` entry limits a named key to the models it
lists:

```yaml
auth:
  use: [basic]               # or form
  settings:
    basic:
      admin: "${env.ADMIN_KEY}"
      alice: "${env.ALICE_KEY}"
  access:
    alice:
      models: [llama, qwen-coder]
```

`admin` has no entry, so it has full access. `alice` may use `llama` and
`qwen-coder` for inference, sees only those two in `/v1/models`, and gets a
403 everywhere else: the web UI, everything under `/api/`, `/upstream/`,
`/unload`, `/logs`. Every key with an entry is API-only, for the models it
lists, unless it also has `ui: true` (below); `models: ["*"]` makes an
API-only key for every model.

Things to know:

- **Models go by any name a client can send.** A model ID, alias, selector,
  profile pin or `peerID/model`. An alias counts as its model. A selector or
  profile pin is checked by the name the client sent, so granting it grants
  whatever model it picks. A name a selector or pin routes elsewhere must be
  granted by that name: a grant on a model does not cover an alias of it that
  a profile pins to another model.
- **A request must be plain enough to read only one way.** llama-swap checks
  the model it reads, and the upstream or peer reads the request again. So a
  limited key's request gets a 400 when another reader could find a
  different model: a second `model` key in any case, a `?model=` that differs
  from the body, a body that is not one valid JSON object or a form, a form
  sent to a JSON endpoint (filters such as `stripParams` only rewrite JSON),
  an encoded body, or a `;` in the query. Form bodies are rebuilt from what
  llama-swap parsed before they are sent on.
- **`/upstream/` and `/v1/realtime` are closed to limited keys, and their
  connections are not upgraded.** `/upstream/` passes requests to the
  upstream's, or a peer's, whole HTTP API, and a realtime session names
  models in events llama-swap does not check. An offer to upgrade the
  connection, such as to h2c, is dropped and the request served as it is,
  since after an upgrade llama-swap would see nothing more of it.
- **Form names and filenames must be valid UTF-8 without control
  characters.** A line break decoded from such a name could start a header of
  its own in the part the upstream reads, and some parsers drop a whole form
  over an invalid byte.
- **Other fields that pick a model are not checked.** Some APIs take more than
  `model`, such as OpenRouter's `models` fallback list. For a peer like that,
  remove the field with `peers.<id>.filters.stripParams`. A gateway that picks
  the model from a request header cannot be guarded this way; do not give
  limited keys a peer like that.
- **`load: false` makes a read-only consumer.** The key may use its models
  only while they are running: a request for a stopped one gets `409` rather
  than starting it and swapping others out, also when the model stops, or
  another request is swapping it out, just as this one arrives. It applies
  after selectors and profiles pick a model, and only to this instance's
  models; a peer loads by its own rules. With `models: ["*"]` it may use
  whatever happens to be loaded.
- **`ui: true` opens the web UI to a limited key, scoped to it.** Its Models
  and Playground pages show only its models, and Activity only its own
  requests and their captures, since captures hold whole prompts. Logs, other
  keys' requests, config, the Help agent, `/upstream/` and every control
  (unload, pause, switching profiles) stay closed. Without `ui`, a limited key
  is for API clients only and the UI answers it with 403. Request ids count
  every key's requests, though, so the gap between two of its own shows how
  many others made in between.
- **Name every key or none.** A list of keys is anonymous: those keys have
  full access and `access` cannot refer to them. `apiKeys` cannot be named and
  cannot be combined with `auth`, so move the keys into `auth.settings`.
- **A name `access` does not know fails the config.** A typo would otherwise
  leave the key you meant to limit with full access.
- **Entries split across config files combine.** With `-config-dir`, models
  listed for a key in two files add up, so a file can widen a key's access but
  not narrow it.
- **With `form`, a login counts as the key used.** A limited key can log in,
  but without `ui: true` the UI then answers 403.

## Seeing who made a request, and failed attempts

With named keys, the HTTP request log line ends with `key=<name>`, and an
activity row records the name in its metadata as `key`. Unnamed keys add
nothing, so the log line keeps its format.

The proxy log, which reaches stdout by default, gets one line per auth event:

```
[WARN] auth: rejected key addr=192.0.2.7 method="POST" path="/v1/chat/completions"
[WARN] auth: login failed addr=192.0.2.7 method="POST" path="/ui/login"
[INFO] auth: login addr=192.0.2.7 key=alice method="POST" path="/ui/login"
[INFO] auth: logout addr=192.0.2.7 key=alice method="POST" path="/ui/logout"
[WARN] auth: access denied addr=192.0.2.7 key=alice model="m2" method="POST" path="/v1/chat/completions"
[WARN] auth: refused cross-site request addr=192.0.2.7 key=alice method="POST" path="/api/models/unload"
[WARN] auth: refused unclear model addr=192.0.2.7 key=alice method="POST" path="/v1/chat/completions"
```

A key itself is never logged, only its name. A request without any key is not
logged as a failure, and neither is a browser's stale Basic login under
`form`, which is ignored rather than rejected.

Each line is one event and keeps its format, so a tool such as fail2ban can
match the failures. Match from the start of the line: the quoted fields hold
text clients chose, values a client sent are cut at 200 bytes, and line breaks
in llama-swap's own messages are escaped. Model servers' output is written as
they printed it, so where `logToStdout` mixes it in, a server that echoes
client text can write a line of its own.

`addr` is always the address of the connection. Behind a reverse proxy that is
the proxy, so act on the proxy's own log there instead. A `forwarded="..."`
field shows the address an `X-Forwarded-For` or `X-Real-IP` header claims;
anyone can send those headers, so do not trust it unless your proxy replaces
them.

## Slowing down guessing

`auth.throttle` slows down an address that keeps sending wrong keys, at the
API or the login page:

```yaml
auth:
  throttle:
    failures: 10   # wrong keys allowed within the window; 0 (default) = off
    window: 60     # seconds counted over, and the time slowed; default 60
    delay: 1       # seconds between a slowed address's key checks; default 1
```

After 10 wrong keys within a minute, that address's requests carrying a key
wait their turn until the minute is up, one key check per second, a right key
included: answering every guess at once would not slow guessing down. Nothing
is refused, only held, unless more than 32 of the address's requests are
waiting for a turn, which gets a `429 Too Many Requests` with `Retry-After`.
Guesses sent all at once get no more checks than the tries left, a login is
held only once its form has arrived, and a request that gives up waiting
keeps no turn. It works with `apiKeys` as well as the `auth` block,
and logs `auth: throttled address addr=...` once each time it starts.

Things to know:

- **Only requests carrying a key wait.** A browser logged in through `form`
  sends its session cookie instead, so it is never held. Under `basic` every
  browser request carries the key, so a browser on a slowed address waits
  its turn too, and a page with many files loads slowly.
- **Other web pages can slow you down.** By default any site may send keys
  through a visitor's browser (see [CORS](cors.md)), so a page can send wrong
  ones and slow the visitor's address. Set `security.cors.allowedOrigins` to
  the sites that need the API to stop that.
- **It counts by the connection's address, and IPv6 by `/64`.** Behind a
  reverse proxy every client has the proxy's address, so one client guessing
  slows all of them. There, rate-limit in the proxy instead.
- **It is not a firewall.** Many addresses can each guess at their own pace,
  and a restart or config reload forgets the counts. A long random key is
  what actually makes guessing hopeless.

## Keep the keys out of the file

Use env macros so the config itself is safe to commit:

```yaml
apiKeys:
  - "${env.LLAMA_SWAP_KEY}"
  - "${env.LLAMA_SWAP_KEY_ROTATE}"
```

`${env.VAR}` is substituted before anything else. **If the variable is not set,
config loading fails with an error** — which is what you want. A typo becomes a
startup failure rather than an instance running with an empty key list.

The same applies anywhere a secret appears:

```yaml
peers:
  openrouter:
    proxy: https://openrouter.ai/api
    apiKey: ${env.OPENROUTER_API_KEY}
    models: [z-ai/glm-4.7, moonshotai/kimi-k2-0905]

models:
  hf-model:
    env:
      - "HF_TOKEN=${env.HF_TOKEN}"
    cmd: llama-server --port ${PORT} -hf some/repo
```

## How peer keys are used

`peers.*.apiKey` is injected into outgoing requests to that peer, as **both**
`Authorization: Bearer <key>` and `x-api-key: <key>`. Leave it blank and no key
is added. It accepts a macro, so use `${env.*}`.

This is the key llama-swap presents *to* the peer. It is unrelated to the
`apiKeys` clients present *to* llama-swap.

## What ends up in your config file

Worth being aware of, because config files get pasted into issues and chats:

- `apiKeys` — literal keys, unless you used env macros
- `auth.settings.basic`, `auth.settings.form.keys` and `sessionSecret` — same
- `peers.*.apiKey` — literal peer keys, same
- `models.*.env` — literal `NAME=value` pairs
- `models.*.cmd` / `cmdStop` — full command lines, which often carry
  `--api-key` flags and absolute paths
- `macros` — **after** env substitution has already run

That last one is the non-obvious one: a macro like
`llama: "llama-server --api-key ${env.KEY}"` holds the resolved secret once the
config is loaded.

Before sharing a config, strip those. Redact rather than delete so the shape of
the problem survives.

## Related

- `reference/config/apiKeys`, `reference/config/peers`
- `guides/configuration/macros` — how env macros resolve
