package com.pa55ive.handlers;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import com.pa55ive.api.BackendClient;
import com.pa55ive.ui.Pa55iveTab;

import java.util.List;

/**
 * ProxyHandler
 *
 * Passive listener that receives every proxied HTTP response and forwards
 * the full request/response pair to the local Pa55ive backend.
 *
 * This handler NEVER modifies requests or responses. It is read-only.
 * It NEVER blocks: the serialisation and network call happen immediately
 * in handleResponseReceived because BackendClient uses an async executor.
 */
public class ProxyHandler implements ProxyResponseHandler {

    private final MontoyaApi   api;
    private final BackendClient client;
    private final Pa55iveTab    tab;      // may be null in tests

    // Maximum size (bytes) of request/response body we forward.
    // Larger bodies are truncated to keep the JSON payload manageable.
    private static final int MAX_BODY_BYTES = 512 * 1024;  // 512 KB

    public ProxyHandler(MontoyaApi api, BackendClient client, Pa55iveTab tab) {
        this.api    = api;
        this.client = client;
        this.tab    = tab;
    }

    // -----------------------------------------------------------------------
    // ProxyResponseHandler implementation
    // -----------------------------------------------------------------------

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(
            InterceptedResponse interceptedResponse) {

        try {
            HttpRequest  request  = interceptedResponse.initiatingRequest();
            HttpResponse response = interceptedResponse;

            String host        = request.httpService().host();
            String method      = request.method();
            String url         = request.url();
            String path        = extractPath(url);
            int    status      = response.statusCode();
            String contentType = extractHeader(response.headers(), "content-type");

            // Serialise headers as JSON objects
            String reqHeadersJson  = headersToJson(request.headers());
            String respHeadersJson = headersToJson(response.headers());

            // Extract bodies (with size cap)
            String reqBody  = safeBody(request.bodyToString(),  MAX_BODY_BYTES);
            String respBody = safeBody(response.bodyToString(), MAX_BODY_BYTES);

            // Build the JSON payload for the FastAPI /api/traffic endpoint
            String json = buildJson(
                    host, method, url, path, status, contentType,
                    reqHeadersJson, respHeadersJson, reqBody, respBody
            );

            // Fire-and-forget – never blocks this thread
            client.postTrafficAsync(json);

            // Update the tab's traffic counter immediately (no HTTP round-trip)
            if (tab != null) tab.incrementTraffic();

        } catch (Exception e) {
            // Swallow all exceptions so Burp is never disrupted
            api.logging().logToError("Pa55ive ProxyHandler error: " + e.getMessage());
        }

        // Always pass through unchanged
        return ProxyResponseReceivedAction.continueWith(interceptedResponse);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(
            InterceptedResponse interceptedResponse) {
        // We never intercept outbound responses
        return ProxyResponseToBeSentAction.continueWith(interceptedResponse);
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private String extractPath(String url) {
        try {
            java.net.URI uri = java.net.URI.create(url);
            String p = uri.getPath();
            return (p == null || p.isEmpty()) ? "/" : p;
        } catch (Exception e) {
            return "/";
        }
    }

    private String extractHeader(List<HttpHeader> headers, String name) {
        for (HttpHeader h : headers) {
            if (h.name().equalsIgnoreCase(name)) {
                return h.value();
            }
        }
        return "";
    }

    private String headersToJson(List<HttpHeader> headers) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (HttpHeader h : headers) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(BackendClient.jsonEscape(h.name())).append("\":");
            sb.append("\"").append(BackendClient.jsonEscape(h.value())).append("\"");
        }
        sb.append("}");
        return sb.toString();
    }

    private String safeBody(String body, int maxBytes) {
        if (body == null) return "";
        // Truncate by character count as a proxy for byte count
        if (body.length() > maxBytes) {
            return body.substring(0, maxBytes);
        }
        return body;
    }

    /**
     * Build the JSON payload expected by the FastAPI TrafficEntry model.
     * Manual construction avoids pulling in a JSON library dependency.
     */
    private String buildJson(
            String host, String method, String url, String path,
            int status, String contentType,
            String reqHeadersJson, String respHeadersJson,
            String reqBody, String respBody) {

        return "{"
            + "\"host\":"             + "\"" + BackendClient.jsonEscape(host)        + "\","
            + "\"method\":"           + "\"" + BackendClient.jsonEscape(method)      + "\","
            + "\"url\":"              + "\"" + BackendClient.jsonEscape(url)         + "\","
            + "\"path\":"             + "\"" + BackendClient.jsonEscape(path)        + "\","
            + "\"status\":"           +        status                                 + ","
            + "\"content_type\":"     + "\"" + BackendClient.jsonEscape(contentType) + "\","
            + "\"request_headers\":"  +        reqHeadersJson                         + ","
            + "\"response_headers\":" +        respHeadersJson                        + ","
            + "\"request_body\":"     + "\"" + BackendClient.jsonEscape(reqBody)     + "\","
            + "\"response_body\":"    + "\"" + BackendClient.jsonEscape(respBody)    + "\""
            + "}";
    }
}
