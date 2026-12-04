# Local HTTP audit

Local HTTP Audit is a reverse proxy for applications you control. The client sends HTTP/1.1 over HTTP or HTTPS to the Polymorph listener, which relays requests to the single service port selected for the session. Both sockets use IPv4 loopback. The service and client can run as normal users.

```mermaid
flowchart LR
    Client[Configured HTTP client] --> Audit[Polymorph loopback listener]
    Audit --> Service[Fixed loopback service]
    Audit --> Report[Exchange inspector and redacted report]
```

## Audit a development service

1. Start your service on `127.0.0.1` and note its HTTP port.
2. Open **Intercept → Local HTTP Audit**. Enter the service port and choose **Start local audit**. An automatic listener port is assigned by the operating system.
3. Set your client's base URL to the displayed loopback URL. Use **Copy token** and configure the client to include it in the `X-Polymorph-Audit-Token` request header. The client must use that exact URL authority.
4. Send sample requests and inspect status, timing, sizes and header names in the exchange table. Select an exchange to see its details. Before starting a session, enable body previews if you need to inspect up to the first 4 KiB of a request or response body in memory.
5. Use **Export redacted report** to keep the retained metadata. **Stop immediately** closes the listener and cancels in-flight exchanges. **Clear history** discards retained records and previews after stopping.

## Configure TLS

- For HTTPS between your client and Polymorph, enable **Use HTTPS for the audit listener**, select a certificate valid for `localhost` and provide its unencrypted PEM key. Configure your test client to trust the issuing CA and use the displayed `https://localhost` URL with its assigned port and token. Polymorph loads the supplied files for that session.
- For HTTPS between Polymorph and your service, enable **Verify TLS to the local service**. The service must present a certificate with a DNS subject alternative name of `localhost`. Use the system trust store or select a PEM file for your development CA. Polymorph verifies the certificate and identity before forwarding. The two options are independent. [Python TLS client settings](https://docs.python.org/3.13/library/ssl.html#ssl.PROTOCOL_TLS_CLIENT)

## Find the captured TCP packets

Start a passive capture on loopback before sending the requests, or open a PCAP or PCAPNG recorded during the same audit. Select an exchange, choose the client connection, the service connection or both, and click **Find TCP packets**. The packet table shows candidates and opens the first visible frame. Existing search filters still apply. Use **Clear analysis filter** to remove the audit selection.

The search compares both TCP addresses and ports with the captured timestamps. It includes a 250 ms margin around each observed connection to account for timing near socket open and close. The result identifies candidate frames, including control packets and retransmissions. It depends on the clocks being aligned and on the relevant packets being present in the capture. A TCP frame without a capture timestamp is skipped. Socket endpoints exist in the active audit history. They are excluded from redacted JSON, so the search requires the audit exchange to remain in memory.

The **Capture evidence** tab shows the frame, offset and size for start lines, individual headers, framing and body bytes. **Open verified bytes** highlights that span. Verification compares a digest of a complete, successful cleartext request or response with the reconstructed TCP bytes for that direction. Gaps, conflicting overlaps, additional bytes and mismatched contents leave the direction unverified. For ordinary chunked messages, the tab separates chunk data from framing. Other verified layouts remain available as complete wire bytes. Verification covers up to 2 MiB per direction. Encrypted connections can still have candidate TCP frames. [HTTP/1.1 framing](https://www.rfc-editor.org/rfc/rfc9112.html#name-chunked-transfer-coding)

Separate PCAP or PCAPNG exports retain the original traffic bytes. For cleartext HTTP, those bytes can include the audit token, application headers and bodies.

The audit dock below shows a real loopback session with a development fixture. The session token is available through the clipboard control. [Local audit screenshot](images/local-http-audit.png)

## Behavior and bounds

- The listener uses a fresh random token per session. It strips that token and incoming forwarding identity headers before contacting the service. It sets the upstream `Host` to the configured loopback authority and normalizes message framing. The client-facing exchange and the upstream exchange each use a fresh HTTP connection.
- HTTP/1.1 origin-form requests for GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS are supported. The proxy buffers request and response bodies up to 1 MiB each. Tunnels, protocol upgrades, trailers, `Expect` negotiation and transparent routing are outside this implementation. Redirects are passed through as responses for the client to handle.
- At most eight exchanges run concurrently. The deadline covers the entire request and response. The pending log and the GUI history are bounded. The counter shows unretained records from queue pressure and history rotation.
- The report retains HTTP status, duration, body sizes, bounded previews of header names, TLS modes and a service certificate failure flag. Socket endpoints, HTTP digests, certificate paths, URLs, header values, the token and body previews stay out of JSON and project files. Body sizes describe buffered HTTP message bodies. The default does not keep any preview bytes.
- The stop operation cancels proxy connections. Any effect a service already performed remains the service's responsibility.

See [HTTP gateway and intermediary semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-3.7) and the [h11 API](https://h11.readthedocs.io/en/stable/api.html).
