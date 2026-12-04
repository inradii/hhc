# hhc

Tool to inspect and analyze HTTP response headers. It fetches one or more
URLs and displays every response header with color-coded categories, a
security-header coverage summary and optional JSON or text output.

## What it does

HTTP response headers reveal a lot: missing security headers leave clients
unprotected, server headers leak technology stacks and cache headers affect
both performance and correctness. `hhc` fetches a URL and surfaces all
headers at a glance, highlights security-relevant ones and flags headers
that leak server information.

## Install

### Build from source

Requires a Rust toolchain and a C linker (`gcc`).

```sh
git clone <repo>
cd hhc
cargo build --release
./target/release/hhc --help
```

### Nix flake

```sh
nix build          # produces result/bin/hhc
nix run . -- -u https://example.com
nix develop        # dev shell with cargo + gcc
```

## Testing

Run the unit tests inside the Nix dev shell (provides `gcc` required
by the `aws-lc-rs` dependency):

```sh
nix develop
cargo test
```

Or run them entirely through Nix without entering a shell:

```sh
nix flake check
```

## Usage

```sh
hhc -u <URL> [OPTIONS]
hhc -f <FILE> [OPTIONS]
```

### Options

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-u, --url` | *(required)* | Target URL, repeatable for multiple targets |
| `-f, --file` | - | File with one target URL per line (`#` for comments) |
| `-m, --method` | `HEAD` | HTTP method to use |
| `-H, --header` | - | Custom request header, repeatable (`"Name: Value"`) |
| `-c, --cookie` | - | Cookie string (`"name=value; name2=value2"`) |
| `--proxy` | - | Proxy URL (`http://...` or `socks5://...`) |
| `-k, --insecure` | - | Accept invalid/self-signed TLS certificates |
| `-L, --follow-redirects` | - | Follow redirects |
| `-T, --timeout` | `10` | Request timeout in seconds |
| `--filter` | - | Show only headers with these names (comma-separated) |
| `--exclude` | - | Hide headers with these names (comma-separated) |
| `-s, --sort` | - | Sort response headers alphabetically |
| `-o, --output` | - | Save results to a plain-text file |
| `-j, --json` | - | Save results to a JSON file |
| `-q, --quiet` | - | Suppress banner and summary output |

## Header categories

| Color | Category |
| ----- | -------- |
| Green | Security headers (HSTS, CSP, X-Frame-Options, ...) |
| Magenta | Info-leaking headers (Server, X-Powered-By, Via, ...) |
| Cyan | Cache headers (Cache-Control, ETag, Vary, ...) |
| Yellow | Cookie headers (Set-Cookie) |
| White | All other headers |

## Examples

Inspect a single URL with default HEAD request:

```sh
hhc -u https://example.com
```

Use GET instead of HEAD (returns a body, so servers often send more headers):

```sh
hhc -u https://example.com -m GET
```

Check multiple targets at once:

```sh
hhc -u https://example.com -u https://api.example.com
```

Show only security-relevant and server headers:

```sh
hhc -u https://example.com --filter strict-transport-security,server,x-powered-by
```

Inspect with auth header, save JSON:

```sh
hhc -u https://api.example.com/v1/users \
  -H "Authorization: Bearer <token>" \
  -j headers.json
```

Through Burp Suite, ignore TLS errors:

```sh
hhc -u https://target.local -k --proxy http://127.0.0.1:8080
```

Sort headers alphabetically and save plain text:

```sh
hhc -u https://example.com -s -o headers.txt
```

Scan a list of targets from a file:

```sh
hhc -f targets.txt
```

Combine a file with additional inline targets:

```sh
hhc -f targets.txt -u https://extra.example.com
```

A targets file looks like:

```txt
# production
https://example.com
https://api.example.com

# staging
staging.example.com
```

## Output

```sh
HEAD https://inradii.tech  200 OK
Time: 140 ms

Header                     Value
───────────────────────────────────────────────────────────────────────────────────────
server                     nginx
date                       Fri, 04 Dec 2026 21:29:18 GMT
content-type               text/html
content-length             18548
connection                 keep-alive
last-modified              Fri, 06 Nov 2026 01:02:34 GMT
etag                       "4874-65f912adcef46"
accept-ranges              bytes
vary                       Accept-Encoding
strict-transport-security  max-age=63072000

────────────────────────────────────────────────────────────

Summary


─ https://inradii.tech
  Security headers : 1/15 present
  Missing          : content-security-policy, ...
  Info-leaking     : server

Legend:
  ■  security headers
  ■  info-leaking headers
  ■  cache headers
  ■  cookie headers
```

When `-f` is used, the summary also shows `Targets checked : N` with the total count of URLs processed.

## License

MIT
