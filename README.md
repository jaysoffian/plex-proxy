# plexproxy

`plexproxy` helps secure your Plex Media Server (PMS) by pre-validating requests from the internet before they are allowed to reach your server.

## Architecture

The proxy runs as three processes in order to separate privileges:

1. Supervisor. The main process which starts the next two. It writes the token and log files. This process will normally run as root, allowing it to run the other processes as separate unprivileged users.
2. Token fetcher. Started by the supervisor once a minute. It fetches client tokens from `plex.tv` and passes their hashes back to the supervisor, then exits. It requires your PMS server credential (`PlexOnlineToken`) which it reads from PMS's `Preferences.xml`. The supervisor runs this process as the same UID that owns the `Preferences.xml` file.
3. Proxy. This process performs the actual request validation and proxying. The supervisor runs this process as the specified `-user <user>`. This process needs only to read the TLS and token files. It does not hold (and should not be able to access) the PMS server credential.

Though `plexproxy` is designed to be started as root, it may be run as an unprivileged user. In this case, all three processes will run as that same unprivileged user which must be able to read `Preferences.xml`. This is less secure.

## Request handling

For a normal request, such as browsing a library, the client sends its credential as `X-Plex-Token` in a header or URL query parameter. The proxy hashes the token and compares it with the list of locally cached client token hashes. A valid token allows the request to be proxied to your PMS which still performs all its normal authentication and authorization checks. Otherwise, the proxy blocks the request. The proxy also rejects malformed query strings, repeated or conflicting token values, and token parameters spelled any way other than the literal `X-Plex-Token`.

The proxy replies to certain tokenless requests directly (i.e. w/o proxying to the server):

- `GET` or `HEAD` requests to `/identity`. The proxy fetches `/identity` from PMS once at startup and makes a copy retaining only the public fields, which it uses to reply to `/identity` requests. Restart the proxy after upgrading PMS so the proxy reports the correct server version.
- `GET` and `HEAD` requests to `/`, `/web`, `/web/`, or `/web/index.html` are redirected to `https://app.plex.tv/desktop/`.
- `OPTIONS` preflight requests. These ask whether a browser may send a follow-up request. The proxy sets CORS headers for `https://app.plex.tv` and pages on the same HTTPS origin as itself.
- All other requests receive `403 Forbidden` from the proxy unless they qualify for the playback exception discussed next.

Playback has one forwarding exception. When PMS converts video or audio for playback (transcoding), a client can start playback with a token and a session ID, then fetch the playlist and chunks of media without resending the token. Once PMS accepts an authenticated start, the proxy grants temporary access to those requests. It forwards only `GET` and `HEAD` requests for files inside the playback session's own transcoding directory, from the same source IP and for the same video or audio type. Any path that could leave the directory (`.` or `..` segments, empty segments, encoded slashes, backslashes or non-ASCII characters) is refused. The query string may hold only `X-Plex-*` client parameters. (A client whose IP address changes loses access until it restarts playback.)

The proxy keeps up to 1,024 playback grants in memory. A grant expires after 10 minutes of inactivity or 12 hours total, or if the token is removed from the proxy's token list. Transfers and WebSockets that are already open continue. A request with a valid token is always forwarded; when the table is full or another token holds the session, only the tokenless follow-up access is blocked.

## Path restrictions

The proxy rejects otherwise valid requests to unknown paths with `404 Not Found` (see `policy.go`). Such rejected requests appear in the access log with `reason=invalid_path`. A path containing a `.` or `..` segment, literal or percent-encoded, is rejected with `400 Bad Request` and `reason=path_traversal`.

## IP address restrictions

The proxy requires PMS to enforce authorization for requests that pass through the proxy. Before it listens, the proxy sends PMS a tokenless request for `/library/sections` and expects `401 Unauthorized`. While PMS is unreachable or still starting, the proxy waits and retries every five seconds. If PMS doesn't reply 401, the proxy exits with an error: "PMS served a proxied request without a token". (This should not normally happen, but could possibly be due to an overly broad "List of IP addresses and networks that are allowed without auth" setting. In any case, the check is to ensure that the proxy itself can't be used to bypass PMS's own auth.)

The proxy replaces `X-Forwarded-For` with the client's address and removes client-supplied `Forwarded`, `X-Forwarded-*` and `X-Real-IP` headers.

## Token freshness

The token cache is refreshed from `plex.tv` once a minute. New clients may have to wait that long to access the server. Revoked tokens may continue to work as long. If a token refresh fails, the proxy keeps using the previously stored tokens, and `error.log` repeats the failure hourly until it recovers.

## Log only mode

Use `-log-only` to forward requests without restriction while logging the requests. This mode is intended only for development and debugging.

## Logs

Use `-log-dir <path>` to have `plexproxy`so a write an `access.log` and `error.log`, each rotated at 10 MiB with three backups. Otherwise log messages go to stderr.

`access.log` has one line per request, written when the request ends:

```
time=… id=7 client=203.0.113.1 method=GET path=/library/sections status=200 result=forwarded token=shared token_ref=d3046ecc8dd3242a app="Plex for iOS" ms=14 plex_ms=12 bytes=3561
```

| Field | Meaning |
|---|---|
| `id` | Request number since startup; `error.log` uses it to refer to a request |
| `client` | Source address |
| `method`, `path` | The request, without its query string, which carries the token |
| `status` | Status sent to the client; `499` means the client left before any response |
| `result` | `forwarded` to PMS, `answered` by the proxy itself, or `rejected` |
| `reason` | Why a request was rejected (see below) |
| `token` | `owner`, `shared`, `none`, `unknown`, `ambiguous` or `malformed` |
| `token_ref` | Short hash of the token: the same for every request using that token |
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
  -cert string
    	TLS certificate (default "fullchain.pem")
  -key string
    	TLS key (default "privkey.pem")
  -listen string
    	TLS listen address (default ":32443")
  -log-dir string
    	Directory for access.log and error.log (each rotated at 10 MiB, three backups); default stderr
  -log-only
    	Forward requests without access checks
  -preferences string
    	Plex preferences file containing the server credential (default "Preferences.xml")
  -tokens string
    	Token cache file, updated once a minute from plex.tv (default "tokens.txt")
  -upstream string
    	Plex upstream (default "http://127.0.0.1:32400")
  -user string
    	Run proxy process as this unprivileged user; required when started as root
```

## Deployment example (Alpine Linux with OpenRC)

[deploy-alpine.sh](deploy-alpine.sh) builds the Linux binary locally and installs it and [plexproxy.initd](plexproxy.initd) over one SSH connection. Use a hostname or SSH alias that logs in as root. The build defaults to x86-64. For ARM64, set `ARCH=arm64` or pass `arm64` after the hostname. The positional argument takes precedence.

The supplied OpenRC script listens on port 32443 and forwards to PMS at `http://127.0.0.1:32400`. The main process starts as root, runs the proxy as the `plexproxy` user and fetches tokens as the owner of `Preferences.xml`. Before deploying, adjust `-preferences`, `-upstream` and the `plex` service dependency in the repository’s init script to match your installation. Each deployment installs that copy.

For initial setup, replace `plex` with your SSH destination and run:

```sh
./deploy-alpine.sh setup plex
```

This creates the service account and `/etc/plexproxy`, installs the binary at `/usr/local/bin/plexproxy` and the init script at `/etc/init.d/plexproxy`, and enables the service at boot. Place `fullchain.pem` and `privkey.pem` in `/etc/plexproxy` with ownership `root:plexproxy` and mode `0640`. The certificate must be valid for the advertised PMS hostname. OpenRC creates `/var/log/plexproxy` at service start. With PMS running, start the proxy on the host with `rc-service plexproxy start` and check for `msg=listening mode=enforcing` in `/var/log/plexproxy/error.log`.

For subsequent updates, run:

```sh
./deploy-alpine.sh deploy plex
```

This replaces both files, restarts the proxy so its supervisor and children use the new binary, and checks the OpenRC service status. Restarting briefly interrupts active proxy connections.

## Network Configuration

Ensure your PMS is reachable only through the proxy:

1. Under Settings → Remote Access, disable Remote Access to prevent PMS from mapping port 32400 on your router (UPnP/NAT-PMP).
2. Under Settings → Network, disable "Enable Relay"
3. Under Settings → Network, set "Custom server access URLs" to the `plexproxy` public URL such as `https://plex.example.org:32443`. PMS publishes this address to your clients even with Remote Access disabled. The certificate `plexproxy` uses must be valid for that hostname.
4. On your router, forward public URL port (32443) to the proxy's internal IP and port (also 32443 by default). Remove any forward to PMS itself.

PMS will report "Not available outside your network". That status describes its own Remote Access feature and is expected.

The proxy has not been tested using Plex's `*.plex.direct` certificates and addresses. Use your own hostname and certificate. The proxy picks up a renewed certificate within a minute, without a restart.
