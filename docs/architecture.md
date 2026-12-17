# Architecture — Web Security Misconfiguration Scanner v4.4

This diagram reflects the current implementation in `scanner.py`.

```mermaid
flowchart TD
    A["CLI input: target URL, timeout, output directory"] --> B["Validate target URL"]
    B --> C["HTTP session"]
    C --> D["Single GET request<br/>TLS verification enabled<br/>redirects followed"]
    D --> E["Final HTTP response"]
    E --> F["Security header checks"]
    E --> G["Cookie attribute checks"]
    E --> H{"Final URL uses HTTPS?"}
    H -- Yes --> I["TLS certificate inspection<br/>verified socket connection"]
    H -- No --> J["Skip TLS certificate inspection"]
    F --> K["Aggregate findings"]
    G --> K
    I --> K
    J --> K
    K --> L["Severity ordering<br/>summary and interpretation"]
    L --> M["JSON report"]
    L --> N["HTML report"]
    L --> O["PDF report"]
    L --> P["Append scan summary<br/>to history.jsonl"]
    Q["Unit tests"] -. "validate scanner behavior" .-> B
    Q -.-> F
    Q -.-> G
    Q -.-> I
    Q -.-> M
```

## Processing stages

1. **Input and validation:** the command-line interface accepts an HTTP(S) URL, a timeout, and an output directory. URL validation rejects unsupported schemes, missing hostnames, embedded credentials, and whitespace.
2. **HTTP collection:** a Requests session sends one GET request with certificate verification enabled and follows redirects. The scanner inspects the final response.
3. **Configuration checks:** response headers are checked against the configured security-header rules; cookies from the final response are reviewed for Secure, HttpOnly, and SameSite attributes.
4. **TLS inspection:** for an HTTPS final URL, the scanner opens a verified TLS connection and collects certificate metadata. Expiry and inspection failures can create findings.
5. **Finding evaluation:** findings are severity-sorted and summarized. The report includes evidence, recommendations, scan metadata, and assessment limitations.
6. **Output:** JSON, HTML, and PDF reports are written, and a compact record is appended to `history.jsonl`.

## Trust and scope boundaries

- Intended only for systems the operator owns or is explicitly authorized to assess.
- Low-impact behavior: one ordinary GET request; redirects may be followed.
- No crawling, fuzzing, exploitation, brute force, or high-volume scanning.
- Cookie inspection is limited to cookies from the final response.
- Findings are heuristic and require manual validation; the scanner does not establish that a target is secure.
