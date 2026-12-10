# Plex Proxy

Plex Proxy is an application-layer firewall for your Plex Media Server, helping to secure it from the internet by mediating remote access requests.

## Architecture

The proxy runs as three processes in order to separate privileges:

1. Supervisor. The main process which starts the next two. It writes the token, certificate, and log files. This process will normally run as root[^1], allowing it to run the other processes as separate unprivileged users.

2. Fetcher. Periodically, the supervisor runs the fetcher to retrieve various information on its behalf:

   - Every minute:

      1. Fetch client tokens from `plex.tv` and returned their hashed values.
      2. Read the server's custom certificate file (`*.pfx`) and return its contents in PEM format.

   - Every hour or when a new shared token appears, fetch account names from `plex.tv`. This is so that the `access.log` may record the token owner for each request.

   These tasks require reading Plex's `Preferences.xml`, so the supervisor runs the fetcher as the same UID that owns the `Preferences.xml` file. The supervisor stores the returned information under the `-run-dir <dir>` as `tokens.txt` and `certificate.pem` files, where they are able to be read by the proxy process.

3. Proxy. This process performs the actual request validation and proxying. The supervisor runs this process as the specified `-user <user>`. This process needs only to read the TLS and token files. It does not hold (and should not be able to access) the PMS server credential.

[^1]: Though `plexproxy` is designed to be started as root, it may be run as an unprivileged user. In this case, all three processes will run as that same unprivileged user which must be able to read `Preferences.xml`. This is less secure.

### Startup

1. The supervisor waits for the token and certificate files, then starts the proxy.
2. The proxy checks that PMS enforces authorization for requests that pass through the proxy[^2].
3. The proxy fetches `/identity`, caches the public fields, and starts listening.

[^2]: Otherwise, the proxy exits with "PMS served a proxied request without a token". This should not normally happen, but could possibly be due to an overly broad "List of IP addresses and networks that are allowed without auth" setting. In any case, the check is to ensure that the proxy itself can't be used to bypass PMS's own auth.

## Request handling

To browse a library, a Plex client sends its token in the `X-Plex-Token` header or query parameter. The proxy checks the token against its cached token hashes and the request path against the Plex API paths it recognizes. If both checks pass, it forwards the request to PMS. PMS still performs its normal authorization and access checks.

The proxy rejects malformed query strings, repeated or conflicting tokens, alternate spellings of `X-Plex-Token`, and requests to malformed or unknown paths. The proxy strips client-supplied `Forwarded`, `X-Forwarded-*` and `X-Real-IP` headers and sets `X-Forwarded-For` to the client's address.

Without a token, non-playback requests (see [Playback without a token](#playback-without-a-token)) are forbidden except for three kinds of requests the proxy answers itself:

- `GET` or `HEAD` on `/identity` return the cached identity document or its HTTP headers. Restart the proxy after upgrading PMS so it reports the new server version.
- `GET` or `HEAD` on `/`, `/web`, `/web/`, or `/web/index.html` redirect to `https://app.plex.tv/desktop/`.
- `OPTIONS` returns CORS headers for `https://app.plex.tv` and pages on the proxy's own HTTPS origin.

### Playback without a token

When PMS transcodes a movie or a song, the player sends its token and a session ID to start playback. Some players then request the playlist and media chunks without sending the token again. Once PMS accepts the start request, the proxy remembers the session so those requests can get through.

The player must use the same IP address and request files from the same audio or video session. If its IP address changes, it must restart playback to continue without a token. Only `GET` and `HEAD` are allowed, and any query parameters must be `X-Plex-*` client parameters. The proxy rejects paths with empty segments, `.` or `..` segments, encoded slashes, backslashes, or non-ASCII characters.

The proxy remembers up to 1,024 sessions. It forgets a session after 10 minutes of inactivity, after 12 hours total, or when the token used to start it is removed. If all slots are in use or another token already has that session ID, the player can still start playback, but it must send its token with the playlist and media requests too.

## Token cache

The token cache is refreshed from `plex.tv` once a minute. New clients may have to wait that long to access the server. If a token refresh fails, the proxy keeps using the previously stored tokens, logging an error message hourly until refresh succeeds.

## Deployment

See [deploy-alpine.sh](deploy-alpine.sh) for an example of how to deploy to an Alpine Linux host.

## Custom Hostname and Certificate

Use your own hostname and certificate, configured in PMS under Settings → Network ("Custom certificate location", "Custom certificate encryption key" and "Custom certificate domain"). The proxy serves that same certificate. It finds the certificate file via `Preferences.xml`, so the path must be the same for the proxy as it is for PMS (e.g. if PMS runs in a container and the proxy does not). The proxy automatically reloads a renewed certificate within a couple of minutes.

The proxy does NOT support [`*.plex.direct` addresses and certificates](https://words.filippo.io/how-plex-is-doing-https-for-all-its-users/).

## Network Configuration

Ensure your PMS is reachable remotely only through the proxy:

1. Under Settings → Remote Access, disable Remote Access to prevent PMS from mapping port 32400 on your router (UPnP/NAT-PMP).
2. Under Settings → Network, disable "Enable Relay"
3. Under Settings → Network, set "Custom server access URLs" to the `plexproxy` public URL such as `https://plex.example.org:32443`. PMS publishes this address to your clients even with Remote Access disabled. The certificate must be valid for that hostname.
4. On your router, forward public URL port (32443) to the proxy's internal IP and port (also 32443 by default). Remove any forward to PMS itself.

PMS will report "Not available outside your network". That status describes its own Remote Access feature and is expected.

## Run directory

The supervisor writes `tokens.txt` and `certificate.pem` to `-run-dir`. Both are replaced atomically and need not survive a reboot, so a `tmpfs` such as `/run/plexproxy` is a good choice. When started as `root`, the supervisor makes the files readable only by itself and the `-user <user>`'s group. The directory itself should be similarly restricted.

## Logs

Use `-log-dir <path>` to have `plexproxy` write `access.log` and `error.log`, each rotated at 10 MiB with three backups. Otherwise log messages go to stderr.

Use `-log-only` to forward requests without restriction while logging the requests. This mode is intended only for development and debugging.

`access.log` has one line per request, written when the request ends:

```
time=… id=7 client=203.0.113.1 host=plex.example.org:32443 method=GET path=/library/sections status=200 result=forwarded token=shared token_ref=d3046ecc8dd3242a user=example-user device="Living Room TV" app="Plex for Amazon FireTV" ms=14 plex_ms=12 bytes=3561
```

| Field | Meaning |
|---|---|
| `id` | Request number since startup; `error.log` uses it to refer to a request |
| `client` | Source address |
| `host` | Client-requested hostname and optional port; identifies the URL used, not the incoming WAN interface |
| `method`, `path` | The request, without its query string, which carries the token |
| `status` | Status sent to the client; `499` means the client left before any response |
| `result` | `forwarded` to PMS, `answered` by the proxy itself, or `rejected` |
| `reason` | Why a request was rejected (see below) |
| `token` | `owner`, `shared`, `none`, `unknown`, `ambiguous` or `malformed` |
| `token_ref` | Short hash of the token: the same for every request using that token |
| `user` | Account associated with the token, when available from the owner's Plex preferences or the server's sharing list. An account without a username appears as `id:<number>` |
| `device` | Friendly name supplied by the client in the `X-Plex-Device-Name` header or query parameter, when unambiguous |
| `app` | The client's `X-Plex-Product`, when it sent one |
| `session`, `grant` | On a playback start: the session it named and whether tokenless access was `created` or `declined` |
| `ms`, `plex_ms` | Total time, and time until PMS's response headers |
| `bytes` | Response body bytes sent to the client; absent for WebSockets |
| `error` | Present only when the response did not complete: `client_closed`, `plex_timeout`, `plex_connection_refused`, `plex_interrupted`, … |

Rejection reasons:

| `reason` | Meaning |
|---|---|
| `no_token` | No token, and not a playback session request |
| `unknown_token` | A token that is not in the token list |
| `ambiguous`, `malformed` | Repeated or conflicting tokens; unparseable query string |
| `invalid_path` | Valid token, but the path is outside Plex's documented API |
| `path_traversal` | Valid token, but the path has a `.` or `..` segment |
| `invalid_session` | Playback start without a usable session ID |
| `session_…` | Tokenless session request with a disallowed method, query, encoding, ID, depth or file name |
| `no_grant`, `grant_expired`, `grant_pending` | No live playback session with that ID |
| `grant_address`, `grant_media_type`, `grant_token_revoked` | The session exists but was started from another address, for another media type, or with a token since revoked |

`error.log` has everything that is not a request: startup (`msg=listening`), waiting for PMS, token reloads and refresh failures, certificate reloads, TLS handshake errors, failures to reach PMS, and shutdown.

Tokens are never logged.

## Usage

```
Usage: plexproxy [options]

Options:
  -listen string
    	TLS listen address (default ":32443")
  -log-dir string
    	Log directory (default stderr)
  -log-only
    	Forward requests without access checks
  -preferences string
    	Path to Plex Preferences.xml file (default "Preferences.xml")
  -run-dir string
    	Run directory (default ".")
  -upstream string
    	Plex Media Server URL (default "http://127.0.0.1:32400")
  -user string
    	Proxy process user; required when started as root
```

## License

[MIT](./LICENSE)
