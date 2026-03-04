package com.pa55ive.api;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.logging.Logger;

/**
 * BackendClient
 *
 * Lightweight HTTP client for sending data to the local FastAPI backend.
 * All sends are fire-and-forget: they run on a provided ExecutorService
 * so the Burp proxy thread is never blocked.
 */
public class BackendClient {

    private static final Logger LOG = Logger.getLogger(BackendClient.class.getName());

    private final String baseUrl;
    private final ExecutorService executor;

    public BackendClient(String baseUrl, ExecutorService executor) {
        this.baseUrl  = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.executor = executor;
    }

    // -----------------------------------------------------------------------
    // Health data – returned by getHealth()
    // -----------------------------------------------------------------------

    public static class HealthData {
        public int     traffic;
        public int     findings;
        public int     sqliResults;
        public int     jsFindings;
        public int     domFindings;
        public int     paramResults;
        public int     connections;
    }

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    /**
     * Asynchronously POST a JSON payload to /api/traffic.
     * Returns immediately; the caller's thread is never blocked.
     */
    public void postTrafficAsync(String jsonPayload) {
        executor.submit(() -> post("/api/traffic", jsonPayload));
    }

    /**
     * Synchronously fetch /api/health and parse the JSON response.
     * Returns null if the backend is unreachable.
     * Called from the health-poller daemon thread.
     */
    public HealthData getHealth() {
        try {
            URL url = URI.create(baseUrl + "/api/health").toURL();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2_000);
            conn.setReadTimeout(3_000);
            conn.setRequestProperty("Accept", "application/json");

            int code = conn.getResponseCode();
            if (code != 200) return null;

            BufferedReader br = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            conn.disconnect();

            return parseHealth(sb.toString());
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Asynchronously DELETE /api/traffic to clear all session data.
     */
    public void clearSessionAsync() {
        executor.submit(() -> {
            try {
                URL url = URI.create(baseUrl + "/api/traffic").toURL();
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("DELETE");
                conn.setConnectTimeout(3_000);
                conn.setReadTimeout(5_000);
                conn.getResponseCode();
                conn.disconnect();
            } catch (Exception e) {
                LOG.fine("Pa55ive clearSession failed: " + e.getMessage());
            }
        });
    }

    /**
     * Drain the Repeater queue. Returns raw JSON string or empty array on failure.
     * Called synchronously from the poller thread.
     */
    public String drainRepeaterQueue() {
        return drainQueue("/api/queue/repeater");
    }

    /**
     * Drain the Intruder queue. Returns raw JSON string or empty array on failure.
     */
    public String drainIntruderQueue() {
        return drainQueue("/api/queue/intruder");
    }

    private String drainQueue(String path) {
        try {
            URL url = URI.create(baseUrl + path).toURL();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2_000);
            conn.setReadTimeout(3_000);
            conn.setRequestProperty("Accept", "application/json");
            if (conn.getResponseCode() != 200) return "{\"items\":[]}";
            BufferedReader br = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            conn.disconnect();
            return sb.toString();
        } catch (Exception e) {
            return "{\"items\":[]}";
        }
    }

    /**
     * POST a scope entry to the backend. Runs asynchronously.
     */
    public void addScopeAsync(String host) {
        executor.submit(() -> post("/api/scope",
            "{\"host\":\"" + jsonEscape(host) + "\"}"));
    }

    /**
     * DELETE a scope entry from the backend. Runs asynchronously.
     */
    public void removeScopeAsync(String host) {
        executor.submit(() -> {
            try {
                URL url = URI.create(baseUrl + "/api/scope").toURL();
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("DELETE");
                conn.setDoOutput(true);
                conn.setConnectTimeout(3_000);
                conn.setReadTimeout(5_000);
                conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
                String body = "{\"host\":\"" + jsonEscape(host) + "\"}";
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body.getBytes(StandardCharsets.UTF_8));
                }
                conn.getResponseCode();
                conn.disconnect();
            } catch (Exception e) {
                LOG.fine("Pa55ive removeScope failed: " + e.getMessage());
            }
        });
    }

    /**
     * GET /api/scope — returns the JSON body or null on failure.
     * Called synchronously from the UI thread that refreshes the scope list.
     */
    public String getScope() {
        try {
            URL url = URI.create(baseUrl + "/api/scope").toURL();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2_000);
            conn.setReadTimeout(3_000);
            conn.setRequestProperty("Accept", "application/json");
            if (conn.getResponseCode() != 200) return null;
            BufferedReader br = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            conn.disconnect();
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    // -----------------------------------------------------------------------
    // Minimal JSON parser for the health response
    // -----------------------------------------------------------------------

    private HealthData parseHealth(String json) {
        HealthData h = new HealthData();
        h.traffic     = parseInt(json, "traffic");
        h.findings    = parseInt(json, "findings");
        h.sqliResults = parseInt(json, "sqli_results");
        h.jsFindings  = parseInt(json, "js_findings");
        h.domFindings = parseInt(json, "dom_findings");
        h.paramResults= parseInt(json, "param_results");
        h.connections = parseInt(json, "connections");
        return h;
    }

    private int parseInt(String json, String key) {
        // Simple extraction: "key": 123
        String token = "\"" + key + "\":";
        int idx = json.indexOf(token);
        if (idx < 0) return 0;
        int start = idx + token.length();
        while (start < json.length() && (json.charAt(start) == ' ' || json.charAt(start) == '\t')) start++;
        int end = start;
        while (end < json.length() && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) end++;
        if (start == end) return 0;
        try { return Integer.parseInt(json.substring(start, end)); } catch (NumberFormatException e) { return 0; }
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    private void post(String path, String jsonBody) {
        HttpURLConnection conn = null;
        try {
            URL url = URI.create(baseUrl + path).toURL();
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setConnectTimeout(3_000);   // 3 s connect timeout
            conn.setReadTimeout(5_000);      // 5 s read timeout
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            conn.setRequestProperty("Accept", "application/json");

            byte[] body = jsonBody.getBytes(StandardCharsets.UTF_8);
            conn.setRequestProperty("Content-Length", String.valueOf(body.length));

            try (OutputStream os = conn.getOutputStream()) {
                os.write(body);
            }

            // Read the response code to ensure the connection completes
            int code = conn.getResponseCode();
            if (code >= 400) {
                LOG.warning("Pa55ive backend returned HTTP " + code + " for " + path);
            }
        } catch (Exception e) {
            // Backend not running – log quietly and continue
            LOG.fine("Pa55ive backend unreachable: " + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // -----------------------------------------------------------------------
    // JSON escaping helper (no external dependencies)
    // -----------------------------------------------------------------------

    /**
     * Escape a raw string so it can be safely embedded inside a JSON string value.
     */
    public static String jsonEscape(String raw) {
        if (raw == null) return "";
        StringBuilder sb = new StringBuilder(raw.length() + 32);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }
}
