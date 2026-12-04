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
  HEAD https://example.com  200 OK
  time: 42ms

  Header                         Value
  ────────────────────────────────────────────────────────────────────
  content-type                   text/html; charset=UTF-8
  strict-transport-security      max-age=31536000; includeSubDomains
  x-frame-options                SAMEORIGIN
  x-content-type-options         nosniff
  server                         nginx/1.24.0
  cache-control                  max-age=3600
  set-cookie                     session=abc123; Secure; HttpOnly

  ────────────────────────────────────────────────────────────────────
  Summary

  Targets checked : 1

  → https://example.com
    Security headers : 3 / 15 present
    Missing          : content-security-policy, ...
    Info-leaking     : server

  Legend:
  ■  security headers
  ■  info-leaking headers
  ■  cache headers
  ■  cookie headers
```

## License

MIT
