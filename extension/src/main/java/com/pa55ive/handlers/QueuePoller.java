package com.pa55ive.handlers;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.pa55ive.api.BackendClient;

import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * QueuePoller – polls the backend for requests queued by the dashboard's
 * "Send to Repeater" / "Send to Intruder" buttons, then dispatches them
 * to the appropriate Burp tool via the Montoya API.
 *
 * The poll interval is deliberately longer than the health-check poll (10 s)
 * to keep background overhead minimal.
 */
public class QueuePoller {

    private static final Logger LOG          = Logger.getLogger(QueuePoller.class.getName());
    private static final int    POLL_SECS    = 5;

    private final MontoyaApi    api;
    private final BackendClient client;

    public QueuePoller(MontoyaApi api, BackendClient client) {
        this.api    = api;
        this.client = client;
    }

    public void start() {
        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "Pa55ive-QueuePoller");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleAtFixedRate(this::poll, 3, POLL_SECS, TimeUnit.SECONDS);
    }

    // -----------------------------------------------------------------------

    private void poll() {
        drainRepeater();
        drainIntruder();
    }

    private void drainRepeater() {
        String json = client.drainRepeaterQueue();
        processItems(json, "repeater");
    }

    private void drainIntruder() {
        String json = client.drainIntruderQueue();
        processItems(json, "intruder");
    }

    /**
     * Minimal JSON parsing for the queue payload:
     * {"items":[{"host":"..","port":443,"https":true,"method":"GET","path":"/foo",
     *            "headers":{"X-H":"v"},"body":""},...]}
     */
    private void processItems(String json, String dest) {
        if (json == null || json.contains("\"items\":[]")) return;

        // Split on item boundaries – simple but sufficient for our known-shape payload.
        // Each item is delimited by {…} inside the items array.
        int arrayStart = json.indexOf('[');
        int arrayEnd   = json.lastIndexOf(']');
        if (arrayStart < 0 || arrayEnd < 0) return;

        String array   = json.substring(arrayStart + 1, arrayEnd).trim();
        if (array.isEmpty()) return;

        // Walk through top-level { } objects
        int depth = 0;
        int start = -1;
        for (int i = 0; i < array.length(); i++) {
            char c = array.charAt(i);
            if (c == '{') {
                if (depth == 0) start = i;
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0 && start >= 0) {
                    String obj = array.substring(start, i + 1);
                    try {
                        dispatch(obj, dest);
                    } catch (Exception ex) {
                        LOG.warning("Pa55ive QueuePoller dispatch error: " + ex.getMessage());
                    }
                    start = -1;
                }
            }
        }
    }

    private void dispatch(String itemJson, String dest) {
        String host   = extractString(itemJson, "host");
        int    port   = extractInt   (itemJson, "port");
        boolean https = extractBool  (itemJson, "https");
        String method = extractString(itemJson, "method");
        String path   = extractString(itemJson, "path");
        String body   = extractString(itemJson, "body");

        if (host == null || host.isEmpty() || path == null) return;
        if (port <= 0) port = https ? 443 : 80;

        // Build raw HTTP request bytes
        StringBuilder raw = new StringBuilder();
        raw.append(method != null ? method : "GET").append(" ").append(path).append(" HTTP/1.1\r\n");
        raw.append("Host: ").append(host).append("\r\n");

        // Inject headers from the "headers" object
        int hStart = itemJson.indexOf("\"headers\"");
        if (hStart >= 0) {
            int hOpen = itemJson.indexOf('{', hStart);
            int hClose = -1;
            if (hOpen >= 0) {
                int d = 0;
                for (int i = hOpen; i < itemJson.length(); i++) {
                    if (itemJson.charAt(i) == '{') d++;
                    else if (itemJson.charAt(i) == '}') {
                        d--;
                        if (d == 0) { hClose = i; break; }
                    }
                }
            }
            if (hClose >= 0) {
                String headersJson = itemJson.substring(hOpen + 1, hClose);
                // Parse "Key":"Value" pairs
                java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("\"([^\"]+)\"\\s*:\\s*\"([^\"]*)\"")
                    .matcher(headersJson);
                while (m.find()) {
                    String k = m.group(1);
                    String v = m.group(2);
                    // Skip host header (already added) and content-length (recalculated)
                    if (!k.equalsIgnoreCase("host") && !k.equalsIgnoreCase("content-length")) {
                        raw.append(k).append(": ").append(v).append("\r\n");
                    }
                }
            }
        }

        if (body != null && !body.isEmpty()) {
            byte[] bodyBytes = body.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            raw.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
            raw.append("\r\n");
            raw.append(body);
        } else {
            raw.append("\r\n");
        }

        HttpService service = HttpService.httpService(host, port, https);
        HttpRequest  req    = HttpRequest.httpRequest(service,
            burp.api.montoya.core.ByteArray.byteArray(
                raw.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)));

        if ("repeater".equals(dest)) {
            api.repeater().sendToRepeater(req, host);
        } else {
            api.intruder().sendToIntruder(req);
        }

        LOG.info("Pa55ive: sent to " + dest + " → " + method + " " + host + path);
    }

    // ── Minimal JSON extractors ──────────────────────────────────────────────

    private static String extractString(String json, String key) {
        String token = "\"" + key + "\"";
        int idx = json.indexOf(token);
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + token.length());
        if (colon < 0) return null;
        int quote1 = json.indexOf('"', colon + 1);
        if (quote1 < 0) return null;
        int quote2 = quote1 + 1;
        while (quote2 < json.length()) {
            if (json.charAt(quote2) == '"' && json.charAt(quote2 - 1) != '\\') break;
            quote2++;
        }
        return json.substring(quote1 + 1, quote2)
                   .replace("\\\"", "\"").replace("\\\\", "\\")
                   .replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t");
    }

    private static int extractInt(String json, String key) {
        String token = "\"" + key + "\":";
        int idx = json.indexOf(token);
        if (idx < 0) return 0;
        int start = idx + token.length();
        while (start < json.length() && json.charAt(start) == ' ') start++;
        int end = start;
        while (end < json.length() && Character.isDigit(json.charAt(end))) end++;
        try { return Integer.parseInt(json.substring(start, end)); } catch (Exception e) { return 0; }
    }

    private static boolean extractBool(String json, String key) {
        String token = "\"" + key + "\":";
        int idx = json.indexOf(token);
        if (idx < 0) return false;
        int start = idx + token.length();
        while (start < json.length() && json.charAt(start) == ' ') start++;
        return json.startsWith("true", start);
    }
}
