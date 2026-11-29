---
title: Running llama-swap behind a reverse proxy
summary: Serve llama-swap under a subpath by having the proxy strip the prefix, and list the proxy in security.trustedProxies so logs and the throttle see each client.
category: guides
tags: [reverse-proxy, base-path, subpath, nginx, caddy, prefix, ui, x-forwarded-for, real-ip, client-ip, trusted-proxies]
config_keys: [security.trustedProxies, security.clientIPHeader]
updated: 2026-11-29
---

# Running llama-swap behind a reverse proxy

## Serving it under a subpath

llama-swap serves everything from its own root (`/ui`, `/v1`, `/api`, ...) and
has no base-path setting. To reach it at `https://host/asubpath/llama-swap/`,
configure the proxy to **strip** the prefix before forwarding. The UI requests
its assets and API endpoints relative to the page, so it follows the prefix
automatically.

### nginx

```nginx
location /asubpath/llama-swap/ {
    proxy_pass http://127.0.0.1:8080/;   # trailing slash strips the prefix
    proxy_read_timeout 3600s;            # streams are long-lived
}
```

The trailing slash on `proxy_pass` is what does the rewrite; without it
llama-swap receives `/asubpath/llama-swap/...` and answers 404.

### Caddy

```caddy
handle_path /asubpath/llama-swap/* {
    reverse_proxy localhost:8080
}
```

`handle_path` strips the matched prefix; plain `handle` does not.

### What breaks without stripping

If the prefix is forwarded instead of stripped, llama-swap answers 404 for
everything, because it only registers routes at its own root. Do not "fix"
this by routing `/ui` and `/api` at the proxy root too; the prefix must be
stripped on the way in and re-added by the browser on the way back, which is
exactly what a strip rewrite does.

Also always include the trailing slash in client URLs
(`https://host/asubpath/llama-swap/`, not `.../llama-swap`): redirects on
server responses are emitted relative to that URL, and a missing slash lets
the browser resolve them one directory up.

## Seeing each client's address

Behind a proxy every request comes from the proxy's address. List the proxy in
`security.trustedProxies` and llama-swap takes the client's address from the
headers it adds:

```yaml
security:
  trustedProxies: [127.0.0.1]      # addresses or CIDR ranges, e.g. 10.0.0.0/24
```

```nginx
proxy_set_header Host              $http_host;
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Host  $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
```

For a request from a listed address, llama-swap walks `X-Forwarded-For` from
the right, past every listed address, and the first one that is not listed is
the client. So a chain such as a CDN, then nginx, then llama-swap works when
every proxy in it is listed. The request log, activity, the auth log (`addr=`
the client, `proxy=` the proxy) and `auth.throttle` all use that address, so
each client is throttled on its own. `X-Forwarded-Host` and
`X-Forwarded-Proto`, which form login reads, count only from a listed proxy
too.

If your proxy puts the client's address in another header, name it, as with
nginx's `real_ip_header`:

```yaml
security:
  trustedProxies: [127.0.0.1]
  clientIPHeader: X-Real-IP        # nginx: proxy_set_header X-Real-IP $remote_addr;
```

Only the named header is read. Any header but `X-Forwarded-For` holds one
address, the last if a request carries it twice, so a chain of proxies needs
`X-Forwarded-For`.

Things to know:

- **Headers from anywhere else are dropped, not refused.** A request from an
  address that is not listed is handled as coming from that address, and its
  forwarded headers are removed before anything reads them or they reach an
  upstream. To make llama-swap reachable only through the proxy, bind it to
  an address only the proxy can reach, or firewall it.
- **A listed proxy must set or remove each header llama-swap reads**: the
  client-address header, `X-Forwarded-Host` and `X-Forwarded-Proto`. One it
  passes through is believed as the client sent it, so a proxy that sets
  `X-Real-IP` but passes `X-Forwarded-For` on needs `clientIPHeader:
  X-Real-IP`. `Forwarded` is not read, and is always removed.
- **List the proxies, not the whole LAN.** A client whose own address is in a
  listed range is walked past like a proxy, so it could claim any address.
- **`[]` trusts no proxy**, and every forwarded header is dropped.
- **Leaving it out keeps the old reading.** The request log and activity then
  take the first `X-Forwarded-For` entry from anyone, which any client can
  set, while the auth log and the throttle use the connection's address.
