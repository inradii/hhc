use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use clap::Parser;
use colored::{ColoredString, Colorize};
use reqwest::{Client, Proxy, header::HeaderMap};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

const BANNER: &str = concat!(
    "\nHTTP Header Checker (hhc) ",
    env!("CARGO_PKG_VERSION"),
    " - (c) https://affolter-engineering.ch\n"
);

/// Security-related HTTP headers to check for
const SECURITY_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "expect-ct",
    "feature-policy",
    "nel",
    "report-to",
];

/// Headers that may leak information about the server or application
const INFO_LEAK_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-wordpress-id",
    "via",
    "x-varnish",
    "x-cache",
    "x-cache-hits",
    "x-served-by",
    "x-timer",
    "x-runtime",
    "x-request-id",
];

/// Headers related to caching behavior
const CACHE_HEADERS: &[&str] = &[
    "cache-control",
    "etag",
    "last-modified",
    "expires",
    "age",
    "vary",
    "pragma",
    "surrogate-control",
    "cdn-cache-control",
];

/// Headers related to cookies
const COOKIE_HEADERS: &[&str] = &["set-cookie", "cookie"];

#[derive(Parser, Debug)]
#[command(
    name = "hhc",
    about = "Tool to inspect and analyze HTTP response headers",
    version,
    after_help = "Examples:\n  hhc -u https://example.com\n  hhc -u https://example.com -m GET\n  hhc -u https://example.com --filter server,x-powered-by\n  hhc -u https://example.com -j headers.json\n  hhc -u https://a.com -u https://b.com\n  hhc -f targets.txt"
)]
struct Args {
    /// Target URL(s) to inspect (repeatable)
    #[arg(short, long, action = clap::ArgAction::Append, required_unless_present = "file")]
    url: Vec<String>,

    /// File with one target URL per line (lines starting with '#' are ignored)
    #[arg(short, long)]
    file: Option<String>,

    /// HTTP method to use
    #[arg(short, long, default_value = "HEAD")]
    method: String,

    /// Add a custom request header, e.g., 'Authorization: Bearer token' (repeatable)
    #[arg(short = 'H', long = "header", action = clap::ArgAction::Append)]
    headers: Option<Vec<String>>,

    /// Add a Cookie request header
    #[arg(short, long)]
    cookie: Option<String>,

    /// HTTP proxy URL (e.g., http://127.0.0.1:8080)
    #[arg(long)]
    proxy: Option<String>,

    /// Accept invalid or self-signed TLS certificates
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Request timeout in seconds
    #[arg(short = 'T', long, default_value = "10")]
    timeout: u64,

    /// Follow HTTP redirects
    #[arg(short = 'L', long)]
    follow_redirects: bool,

    /// Show only headers with these names (comma-separated)
    #[arg(long, value_delimiter = ',')]
    filter: Option<Vec<String>>,

    /// Exclude headers with these names (comma-separated)
    #[arg(long, value_delimiter = ',')]
    exclude: Option<Vec<String>>,

    /// Sort response headers alphabetically
    #[arg(short, long)]
    sort: bool,

    /// Save results as JSON to this file path
    #[arg(short, long)]
    json: Option<String>,

    /// Save results as plain text to this file path
    #[arg(short, long)]
    output: Option<String>,

    /// Suppress banner and informational output
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct HeaderEntry {
    name: String,
    value: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct TargetResult {
    url: String,
    method: String,
    status: u16,
    headers: Vec<HeaderEntry>,
    time_ms: u128,
    error: Option<String>,
}

/// Determine the color for a header based on its type (security, info leak, cache, cookie or other)
fn header_color(name: &str, value: &str) -> (ColoredString, ColoredString) {
    let lower = name.trim().to_lowercase();
    if SECURITY_HEADERS.contains(&lower.as_str()) {
        (name.green().bold(), value.green())
    } else if INFO_LEAK_HEADERS.contains(&lower.as_str()) {
        (name.magenta().bold(), value.magenta())
    } else if CACHE_HEADERS.contains(&lower.as_str()) {
        (name.cyan().bold(), value.cyan())
    } else if COOKIE_HEADERS.contains(&lower.as_str()) {
        (name.yellow().bold(), value.yellow())
    } else {
        (name.white().bold(), value.white())
    }
}

/// Get the standard text description for an HTTP status code
fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// Fetch the HTTP response for a given URL and method, returning a TargetResult with details
async fn fetch(client: Arc<Client>, url: String, method: String) -> TargetResult {
    let req_method = match reqwest::Method::from_bytes(method.as_bytes()) {
        Ok(m) => m,
        Err(e) => {
            return TargetResult {
                url,
                method,
                status: 0,
                headers: vec![],
                time_ms: 0,
                error: Some(format!("invalid method: {e}")),
            };
        }
    };

    let start = Instant::now();
    let result = client.request(req_method, &url).send().await;
    let elapsed = start.elapsed().as_millis();

    match result {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let headers: Vec<HeaderEntry> = resp
                .headers()
                .iter()
                .map(|(name, value)| HeaderEntry {
                    name: name.to_string(),
                    value: value.to_str().unwrap_or("<binary>").to_string(),
                })
                .collect();
            TargetResult {
                url,
                method,
                status,
                headers,
                time_ms: elapsed,
                error: None,
            }
        }
        Err(e) => TargetResult {
            url,
            method,
            status: 0,
            headers: vec![],
            time_ms: elapsed,
            error: Some(e.to_string()),
        },
    }
}

/// Apply header filters based on include and exclude lists, returning only the headers that match the criteria
fn apply_filters<'a>(
    headers: &'a [HeaderEntry],
    filter: &Option<Vec<String>>,
    exclude: &Option<Vec<String>>,
) -> Vec<&'a HeaderEntry> {
    headers
        .iter()
        .filter(|h| {
            let lower = h.name.to_lowercase();
            if let Some(f) = filter {
                return f.iter().any(|x| x.to_lowercase() == lower);
            }
            if let Some(e) = exclude {
                return !e.iter().any(|x| x.to_lowercase() == lower);
            }
            true
        })
        .collect()
}

/// Print the result of an HTTP request, applying filters, sorting, and displaying status, time and errors
fn print_result(
    result: &TargetResult,
    filter: &Option<Vec<String>>,
    exclude: &Option<Vec<String>>,
    sort: bool,
) {
    println!();
    let text = status_text(result.status);
    let status_display = if result.status > 0 {
        let full = if text.is_empty() {
            result.status.to_string()
        } else {
            format!("{} {}", result.status, text)
        };
        match result.status {
            200..=299 => full.green().bold(),
            300..=399 => full.cyan(),
            400..=499 => full.yellow(),
            500..=599 => full.red().bold(),
            _ => full.normal(),
        }
    } else {
        "ERR".red().bold()
    };

    println!(
        "{} {}  {}",
        result.method.bold(),
        result.url.bold(),
        status_display
    );

    if let Some(ref e) = result.error {
        println!("{}: {}", "error".red().bold(), e);
        return;
    }

    println!("{} {} ms", "Time:".dimmed(), result.time_ms);
    println!();

    let mut visible = apply_filters(&result.headers, filter, exclude);

    if sort {
        visible.sort_by(|a, b| a.name.cmp(&b.name));
    }

    if visible.is_empty() {
        println!("{}", "(no headers to display)".dimmed());
        return;
    }

    let max_len = visible
        .iter()
        .map(|h| h.name.len())
        .max()
        .unwrap_or(0)
        .max(8);

    println!(
        "{}  {}",
        format!("{:<width$}", "Header", width = max_len).bold(),
        "Value".bold()
    );
    println!("{}", "─".repeat(max_len + 62).dimmed());

    for h in &visible {
        let padded = format!("{:<width$}", h.name, width = max_len);
        let (n, v) = header_color(&padded, &h.value);
        println!("{}  {}", n, v);
    }
}

/// Print a summary of the results, including the number of targets checked, errors and security header coverage
fn print_summary(results: &[TargetResult], from_file: bool) {
    println!();
    println!("{}", "─".repeat(60).dimmed());
    println!("{}", "\nSummary".bold());
    println!();
    if from_file {
        println!("Targets checked : {}", results.len().to_string().bold());
    }

    let errors: usize = results.iter().filter(|r| r.error.is_some()).count();
    if errors > 0 {
        println!("Errors          : {}", errors.to_string().red().bold());
    }

    for r in results {
        if r.error.is_some() {
            continue;
        }
        let present_count = SECURITY_HEADERS
            .iter()
            .filter(|&&h| r.headers.iter().any(|rh| rh.name.to_lowercase() == h))
            .count();
        let missing: Vec<&str> = SECURITY_HEADERS
            .iter()
            .filter(|&&h| !r.headers.iter().any(|rh| rh.name.to_lowercase() == h))
            .copied()
            .collect();
        let leaking: Vec<&str> = INFO_LEAK_HEADERS
            .iter()
            .filter(|&&h| r.headers.iter().any(|rh| rh.name.to_lowercase() == h))
            .copied()
            .collect();

        println!();
        println!("{} {}", "─".bold(), r.url.bold());
        println!(
            "  Security headers : {}/{} present",
            present_count.to_string().green().bold(),
            SECURITY_HEADERS.len()
        );
        if !missing.is_empty() {
            println!("  Missing          : {}", missing.join(", ").yellow());
        }
        if !leaking.is_empty() {
            println!("  Info-leaking     : {}", leaking.join(", ").magenta());
        }
    }
    println!();
}

/// Print the legend for the different header types and their corresponding colors
fn print_legend() {
    println!("{}", "Legend:".bold());
    println!("  {}  security headers", "■".green());
    println!("  {}  info-leaking headers", "■".magenta());
    println!("  {}  cache headers", "■".cyan());
    println!("  {}  cookie headers", "■".yellow());
    println!();
}

struct Analysis {
    security_present: Vec<String>,
    security_missing: Vec<String>,
    info_leaking: Vec<String>,
}

fn analyze(r: &TargetResult) -> Analysis {
    Analysis {
        security_present: SECURITY_HEADERS
            .iter()
            .filter(|&&h| r.headers.iter().any(|rh| rh.name.to_lowercase() == h))
            .map(|s| s.to_string())
            .collect(),
        security_missing: SECURITY_HEADERS
            .iter()
            .filter(|&&h| !r.headers.iter().any(|rh| rh.name.to_lowercase() == h))
            .map(|s| s.to_string())
            .collect(),
        info_leaking: INFO_LEAK_HEADERS
            .iter()
            .filter(|&&h| r.headers.iter().any(|rh| rh.name.to_lowercase() == h))
            .map(|s| s.to_string())
            .collect(),
    }
}

#[derive(Serialize)]
struct JsonEntry {
    url: String,
    method: String,
    status: u16,
    time_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    headers: Vec<HeaderEntry>,
    security_present: Vec<String>,
    security_missing: Vec<String>,
    info_leaking: Vec<String>,
}

impl JsonEntry {
    fn build(r: &TargetResult) -> Self {
        let a = analyze(r);
        JsonEntry {
            url: r.url.clone(),
            method: r.method.clone(),
            status: r.status,
            time_ms: r.time_ms,
            error: r.error.clone(),
            headers: r.headers.clone(),
            security_present: a.security_present,
            security_missing: a.security_missing,
            info_leaking: a.info_leaking,
        }
    }
}

/// Save the results to a text file at the specified path
fn save_text(results: &[TargetResult], path: &str) -> Result<()> {
    let sep = "=".repeat(60);
    let mut out = format!("hhc - HTTP Header Checker\n{sep}\n");
    for r in results {
        out.push_str(&format!(
            "\n{} {}\nStatus : {}\nTime   : {}ms\n\n",
            r.method, r.url, r.status, r.time_ms
        ));
        if let Some(ref e) = r.error {
            out.push_str(&format!("Error: {e}\n"));
        } else {
            let max_len = r.headers.iter().map(|h| h.name.len()).max().unwrap_or(0);
            for h in &r.headers {
                out.push_str(&format!(
                    "  {:<width$}  {}\n",
                    h.name,
                    h.value,
                    width = max_len
                ));
            }
            let a = analyze(r);
            out.push_str(&format!(
                "\nSecurity headers : {}/{} present\n",
                a.security_present.len(),
                SECURITY_HEADERS.len()
            ));
            if !a.security_missing.is_empty() {
                out.push_str(&format!(
                    "Missing          : {}\n",
                    a.security_missing.join(", ")
                ));
            }
            if !a.info_leaking.is_empty() {
                out.push_str(&format!(
                    "Info-leaking     : {}\n",
                    a.info_leaking.join(", ")
                ));
            }
        }
    }
    fs::write(path, out).with_context(|| format!("failed to write output to {path}"))
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("Error: {e}");
        for cause in e.chain().skip(1) {
            eprintln!("Caused by: {cause}");
        }
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let args = Args::parse();

    if !args.quiet {
        print!("{}", BANNER);
    }

    // Build request header map
    let mut header_map = HeaderMap::new();
    header_map.insert(
        reqwest::header::USER_AGENT,
        format!("hhc/{}", env!("CARGO_PKG_VERSION"))
            .parse()
            .unwrap(),
    );

    if let Some(ref c) = args.cookie {
        header_map.insert(
            reqwest::header::COOKIE,
            c.parse().context("invalid cookie value")?,
        );
    }

    if let Some(ref hdrs) = args.headers {
        for h in hdrs {
            let (name, value) = h
                .split_once(':')
                .with_context(|| format!("invalid header '{h}': expected 'Name: Value'"))?;
            let name = name.trim();
            let value = value.trim();
            let hname: reqwest::header::HeaderName = name
                .parse()
                .with_context(|| format!("invalid header name '{name}'"))?;
            let hvalue: reqwest::header::HeaderValue = value
                .parse()
                .with_context(|| format!("invalid header value '{value}'"))?;
            header_map.insert(hname, hvalue);
        }
    }

    // Build HTTP client
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(args.timeout))
        .danger_accept_invalid_certs(args.insecure)
        .default_headers(header_map);

    if !args.follow_redirects {
        builder = builder.redirect(reqwest::redirect::Policy::none());
    }

    if let Some(ref proxy_url) = args.proxy {
        builder = builder.proxy(Proxy::all(proxy_url).context("invalid proxy URL")?);
    }

    let client = Arc::new(builder.build()?);
    let method = args.method.to_uppercase();

    // Collect URLs from -u flags and optional -f file
    let mut urls = args.url.clone();
    if let Some(ref path) = args.file {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read targets file '{path}'"))?;
        for line in content.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                urls.push(line.to_string());
            }
        }
    }
    if urls.is_empty() {
        anyhow::bail!("no targets provided — use -u or -f");
    }

    // Spawn one task per URL, all concurrent
    let semaphore = Arc::new(Semaphore::new(urls.len()));
    let mut handles = Vec::with_capacity(urls.len());

    for url in &urls {
        let client = Arc::clone(&client);
        let sem = Arc::clone(&semaphore);
        let url = if url.starts_with("http://") || url.starts_with("https://") {
            url.clone()
        } else {
            format!("https://{url}")
        };
        let method = method.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.unwrap();
            fetch(client, url, method).await
        }));
    }

    let mut results: Vec<TargetResult> = Vec::with_capacity(handles.len());
    for handle in handles {
        match handle.await {
            Ok(r) => results.push(r),
            Err(e) => eprintln!("{} task panicked: {e}", "error:".red()),
        }
    }

    // Display
    for r in &results {
        print_result(r, &args.filter, &args.exclude, args.sort);
    }

    if !args.quiet {
        print_summary(&results, args.file.is_some());
        print_legend();
    }

    // File outputs
    if let Some(ref path) = args.json {
        let entries: Vec<JsonEntry> = results.iter().map(JsonEntry::build).collect();
        let json = serde_json::to_string_pretty(&entries)?;
        fs::write(path, json).with_context(|| format!("failed to write JSON to {path}"))?;
        if !args.quiet {
            println!("  JSON saved to: {path}");
        }
    }

    if let Some(ref path) = args.output {
        save_text(&results, path)?;
        if !args.quiet {
            println!("  Output saved to: {path}");
        }
    }

    Ok(())
}

/// Unit tests for the application, covering status text, header filters and TargetResult error state
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_text_known() {
        assert_eq!(status_text(200), "OK");
        assert_eq!(status_text(404), "Not Found");
        assert_eq!(status_text(500), "Internal Server Error");
    }

    #[test]
    fn status_text_unknown() {
        assert_eq!(status_text(999), "");
    }

    #[test]
    fn security_headers_non_empty() {
        assert!(!SECURITY_HEADERS.is_empty());
    }

    #[test]
    fn info_leak_headers_non_empty() {
        assert!(!INFO_LEAK_HEADERS.is_empty());
    }

    #[test]
    fn filter_keeps_matching_headers() {
        let headers = vec![
            HeaderEntry {
                name: "Server".into(),
                value: "nginx".into(),
            },
            HeaderEntry {
                name: "Content-Type".into(),
                value: "text/html".into(),
            },
        ];
        let filter = Some(vec!["server".into()]);
        let result = apply_filters(&headers, &filter, &None);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "Server");
    }

    #[test]
    fn exclude_removes_matching_headers() {
        let headers = vec![
            HeaderEntry {
                name: "Server".into(),
                value: "nginx".into(),
            },
            HeaderEntry {
                name: "Content-Type".into(),
                value: "text/html".into(),
            },
        ];
        let exclude = Some(vec!["server".into()]);
        let result = apply_filters(&headers, &None, &exclude);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, "Content-Type");
    }

    #[test]
    fn target_result_error_state() {
        let r = TargetResult {
            url: "https://example.com".into(),
            method: "HEAD".into(),
            status: 0,
            headers: vec![],
            time_ms: 0,
            error: Some("connection refused".into()),
        };
        assert!(r.error.is_some());
        assert_eq!(r.status, 0);
        assert!(r.headers.is_empty());
    }
}
