package com.pa55ive;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.pa55ive.api.BackendClient;
import com.pa55ive.handlers.ProxyHandler;
import com.pa55ive.handlers.QueuePoller;
import com.pa55ive.ui.Pa55iveTab;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pa55ive Burp Extension – Entry Point
 *
 * Registers the extension with Burp Suite using the Montoya API.
 * Installs a passive proxy response handler that forwards every
 * intercepted request/response pair to the local FastAPI backend.
 *
 * The extension:
 *  - Never modifies traffic
 *  - Never blocks the proxy thread (all I/O is async)
 *  - Requires the Pa55ive backend running on localhost:8765
 *  - Adds a custom "Pa55ive" tab to the Burp UI with live stats
 */
public class Pa55iveExtension implements BurpExtension {

    // The FastAPI backend URL. Must match uvicorn's bind address.
    private static final String BACKEND_URL = "http://127.0.0.1:8765";

    // Thread pool for async HTTP calls to the backend.
    // A single dedicated thread prevents overwhelming the backend.
    private ExecutorService executor;

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Pa55ive");

        // Dedicated single-thread executor for non-blocking backend calls
        executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "Pa55ive-BackendSender");
            t.setDaemon(true);   // Don't prevent JVM shutdown
            return t;
        });

        // Build the backend client
        BackendClient backendClient = new BackendClient(BACKEND_URL, executor);

        // Register the Pa55ive tab in the Burp UI
        Pa55iveTab tab = new Pa55iveTab(api, backendClient);
        api.userInterface().registerSuiteTab("Pa55ive", tab.getComponent());

        // Install the passive proxy handler (passes tab for traffic counting)
        ProxyHandler proxyHandler = new ProxyHandler(api, backendClient, tab);
        api.proxy().registerResponseHandler(proxyHandler);

        // Start queue poller (sends queued requests to Repeater / Intruder)
        QueuePoller queuePoller = new QueuePoller(api, backendClient);
        queuePoller.start();

        // Register an unload callback to clean up resources
        api.extension().registerUnloadingHandler(() -> {
            executor.shutdownNow();
            api.logging().logToOutput("Pa55ive unloaded.");
        });

        api.logging().logToOutput(
            "Pa55ive loaded. Forwarding traffic to " + BACKEND_URL
            + "  |  Dashboard: http://localhost:5173"
        );
    }
}
