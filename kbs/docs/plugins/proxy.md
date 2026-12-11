# HTTP proxy plugin

The in-tree `proxy` plugin lets an attested guest call named HTTP services
through KBS. It forwards `GET`, `POST`, `PUT`, and `DELETE` requests from
`/kbs/v0/proxy/{name}/{path}` to `/{path}` on the selected upstream,
preserving the method and body. The KBS router returns `405 Method Not Allowed`
for other methods.

To migrate from the standalone proxy, point clients at this route on the KBS
listener, configure signing trust under `[attestation_token]`, and move the
proxy's authorization rules into the KBS resource policy, scoped to the
`proxy` plugin.

```mermaid
sequenceDiagram
    participant C as Guest client
    participant K as KBS
    participant P as Proxy plugin inside KBS
    participant U as Upstream service
    C->>K: Attest with guest evidence
    K-->>C: Signed attestation result from AS
    C->>K: POST /kbs/v0/proxy/api/echo with bearer token and body
    K->>K: Verify token and evaluate resource policy
    alt Access allowed
        K->>P: Handle authorized request
        P->>U: POST /echo with request body
        U-->>P: Response body
        P-->>K: Body bytes
        K-->>C: Response
    else Access denied
        K-->>C: KBS error
    end
```

## Configure the upstreams

From the workspace root, build KBS with `make -C kbs PROXY_PLUGIN=true build`.
For container builds, pass `--build-arg PROXY_PLUGIN=true`. Then register the
plugin in `kbs.toml` and define its upstreams.

```toml
[[plugins]]
name = "proxy"
upstreams = [
  { name = "web", endpoint = "https://web.example.com" },
  { name = "api", endpoint = "https://api.example.com" },
]
upstream_timeout_seconds = 30
max_response_bytes = 8388608
encrypt_response = false
```

Configure at least one entry in `upstreams`. Each name must be a unique, nonempty
path segment. Each endpoint is an HTTP(S)
origin with a host and an optional port. For example, `GET /kbs/v0/proxy/web/index.html`
forwards to `https://web.example.com/index.html`. A request to `/kbs/v0/proxy/web`
fetches the upstream root. An authorized request with a missing or unknown name
receives `404`. HTTPS uses certificate verification. The timeout and response
size limit apply to every upstream.

Restrict direct access to each upstream when KBS enforces its access policy.

## Authorize and call the route

The default KBS resource policy denies access to the proxy. Add an allow rule
to your resource policy that checks `data.plugin == "proxy"`, the permitted
`data["resource-path"]`, and the signed attestation claims required by your
deployment. With named upstreams the first segment is the upstream name. For
example, `data["resource-path"] == ["web", "index.html"]` matches only that
page on `web`. A proxy allow rule that omits the method also permits writes to
matching paths. For read-only access, include `data.method == "GET"`
in that rule.

With a trusted KBS certificate and a policy permitting `POST` to `/echo` on `api`,
an attested guest can send a body through the proxy.

```sh
KBS_URL=https://kbs.example.com
TOKEN=$(kbs-client --url "$KBS_URL" attest)
curl -H "Authorization: Bearer $TOKEN" --data-binary 'hello' "$KBS_URL/kbs/v0/proxy/api/echo"
```

The upstream receives `POST /echo` with the body `hello`. KBS supplies the
parsed path and query parameters, with one value per query key. The plugin
makes a fresh request and omits caller headers, including `Authorization`,
`Cookie`, and `Content-Type`. The KBS `http_server.payload_request_size`
setting limits incoming bodies. The plugin handles buffered HTTP exchanges,
without tunneling, protocol upgrades, or following upstream redirects.

## Server-side request forgery (SSRF)

KBS sends each authorized request from its own network. The guest can select
only a configured upstream, and the proxy does not follow redirects. If an
upstream grants extra access to requests from the KBS network, an overly broad
KBS policy could let a guest read or change sensitive data through the proxy.

Give KBS only the access it needs on each upstream. In the KBS resource policy,
allow only the paths and HTTP methods the guest needs.

## Encrypt responses

By default the caller receives the upstream response body directly. Set
`encrypt_response = true` in the proxy's `[[plugins]]` entry to have KBS return
successful responses as JSON Web Encryption (JWE) objects. This applies to every
configured upstream and all four supported methods. KBS uses the public key in
the verified attestation token. The guest decrypts the response with the
matching private key.

For a GET, `kbs-client` handles attestation and decryption and prints the
result as base64. To display the original page, run:

```sh
kbs-client --url "$KBS_URL" get-resource --plugin proxy --path web/index.html | base64 -d
```
