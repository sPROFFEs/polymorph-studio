# Local HTTP audit

Local HTTP Audit is a reverse proxy for applications you control. The client sends HTTP/1.1 requests to the Polymorph listener and the listener relays them to the single service port selected for the session. Both sockets use IPv4 loopback. The service and client can run as normal users.

```mermaid
flowchart LR
    Client[Configured HTTP client] --> Audit[Polymorph loopback listener]
    Audit --> Service[Fixed loopback service]
    Audit --> Report[Exchange inspector and redacted report]
```

## Audit a development service

1. Start your service on `127.0.0.1` and note its HTTP port.
2. Open **Intercept → Local HTTP Audit**. Enter the service port and choose **Start local audit**. An automatic listener port is assigned by the operating system.
3. Set your client's HTTP base URL to the displayed loopback URL. Use **Copy token** and configure the client to include it in the `X-Polymorph-Audit-Token` request header. The client must use that exact URL authority.
4. Send sample requests and inspect status, timing, sizes and header names in the exchange table. Select an exchange to see its details. Before starting a session, enable body previews if you need to inspect up to the first 4 KiB of a request or response body in memory.
5. Use **Export redacted report** to keep the retained metadata. **Stop immediately** closes the listener and cancels in-flight exchanges. **Clear history** discards retained records and previews after stopping.

The audit shows HTTP messages. A passive loopback capture can run alongside it when you need TCP frames or original packet bytes. They appear in the independent packet workspace. The current version has no automatic message-to-packet correlation.

The audit dock below shows a real loopback session with a development fixture. The session token is available through the clipboard control. [Local audit screenshot](images/local-http-audit.png)

## Behavior and bounds

- The listener uses a fresh random token per session. It strips that token and incoming forwarding identity headers before contacting the service. It sets the upstream `Host` to the configured loopback authority and normalizes message framing. The client-facing exchange and the upstream exchange each use a fresh HTTP connection.
- HTTP/1.1 origin-form requests for GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS are supported. The proxy buffers request and response bodies up to 1 MiB each. Tunnels, protocol upgrades, trailers, `Expect` negotiation and transparent routing are outside this implementation. Redirects are passed through as responses for the client to handle.
- At most eight exchanges run concurrently. The deadline covers the entire request and response. The pending log and the GUI history are bounded. The counter shows unretained records from queue pressure and history rotation.
- The report retains HTTP status, duration, body sizes and bounded previews of header names. URLs, header values, the token and body previews stay out of JSON and project files. Body sizes describe buffered HTTP message bodies. The default does not keep any preview bytes.
- The stop operation cancels proxy connections. Any effect a service already performed remains the service's responsibility.

See [HTTP gateway and intermediary semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-3.7) and the [h11 API](https://h11.readthedocs.io/en/stable/api.html).

## Proposed extensions

Correlate audit exchanges to captures using connection endpoints and timestamps, then open the corresponding frame ranges in Packet Inspector. Expose optional, verified TLS legs for services that explicitly configure their own certificates and trust settings. Keep the listener client-configured and record audit decisions without adding transparent redirection, certificate substitution or firewall rules.
