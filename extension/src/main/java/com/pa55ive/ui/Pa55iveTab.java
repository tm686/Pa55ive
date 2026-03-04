package com.pa55ive.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.pa55ive.api.BackendClient;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Pa55iveTab – Custom Burp Suite UI tab panel.
 *
 * Shows:
 *  - Backend connection status (live polling /api/health)
 *  - Traffic, findings, SQLi, JS, DOM, and param result counts
 *  - Quick-open dashboard link / Clear session button
 *  - Scope editor: add/remove hosts, load from proxy history, paste URLs
 *
 * All UI updates happen on the Swing EDT. Background tasks run on a
 * dedicated daemon scheduler to avoid blocking Burp.
 */
public class Pa55iveTab {

    private static final String DASHBOARD_URL = "http://localhost:5173";
    private static final int    POLL_INTERVAL = 5;   // seconds

    private final MontoyaApi    api;
    private final BackendClient client;
    private final JPanel        panel;

    // Status labels
    private final JLabel statusDot   = new JLabel("●");
    private final JLabel statusText  = new JLabel("Checking…");
    private final JLabel lblTraffic  = counter();
    private final JLabel lblFindings = counter();
    private final JLabel lblSqli     = counter();
    private final JLabel lblJs       = counter();
    private final JLabel lblDom      = counter();
    private final JLabel lblParams   = counter();

    // Traffic counter updated directly from ProxyHandler
    private final AtomicInteger trafficCount = new AtomicInteger(0);

    // Scope editor components
    private final DefaultListModel<String> scopeModel = new DefaultListModel<>();
    private final JList<String>            scopeList  = new JList<>(scopeModel);
    private final JTextField               scopeInput = new JTextField(20);

    public Pa55iveTab(MontoyaApi api, BackendClient client) {
        this.api    = api;
        this.client = client;
        this.panel  = buildPanel();
        startPolling();
    }

    public Component getComponent() { return panel; }

    // -----------------------------------------------------------------------
    // Public helpers
    // -----------------------------------------------------------------------

    public void incrementTraffic() {
        int n = trafficCount.incrementAndGet();
        SwingUtilities.invokeLater(() -> lblTraffic.setText(String.valueOf(n)));
    }

    // -----------------------------------------------------------------------
    // Panel construction
    // -----------------------------------------------------------------------

    private JPanel buildPanel() {
        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(Color.decode("#0d1117"));

        // Header
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 10));
        header.setBackground(Color.decode("#161b22"));
        header.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Color.decode("#30363d")));

        JLabel title = new JLabel("Pa55ive");
        title.setFont(new Font("Monospaced", Font.BOLD, 18));
        title.setForeground(Color.decode("#58a6ff"));
        header.add(title);

        JLabel tagline = new JLabel("Bug Bounty Toolkit");
        tagline.setFont(new Font("SansSerif", Font.PLAIN, 12));
        tagline.setForeground(Color.decode("#8b949e"));
        header.add(tagline);

        root.add(header, BorderLayout.NORTH);

        // Centre (scrollable to fit scope editor)
        JPanel centre = new JPanel();
        centre.setLayout(new BoxLayout(centre, BoxLayout.Y_AXIS));
        centre.setBackground(Color.decode("#0d1117"));
        centre.setBorder(new EmptyBorder(16, 24, 16, 24));

        centre.add(buildStatusRow());
        centre.add(Box.createVerticalStrut(16));
        centre.add(buildStatsPanel());
        centre.add(Box.createVerticalStrut(16));
        centre.add(buildButtons());
        centre.add(Box.createVerticalStrut(20));
        centre.add(buildScopePanel());

        JScrollPane scroll = new JScrollPane(centre,
            JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
            JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setBorder(null);
        scroll.getViewport().setBackground(Color.decode("#0d1117"));
        root.add(scroll, BorderLayout.CENTER);

        // Footer
        JLabel footer = new JLabel(
            "  All session data is in-memory only and cleared on shutdown.",
            SwingConstants.LEFT);
        footer.setFont(new Font("SansSerif", Font.PLAIN, 11));
        footer.setForeground(Color.decode("#8b949e"));
        footer.setBorder(new EmptyBorder(6, 0, 6, 0));
        root.add(footer, BorderLayout.SOUTH);

        return root;
    }

    private JPanel buildStatusRow() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        row.setBackground(Color.decode("#0d1117"));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));

        statusDot.setFont(new Font("SansSerif", Font.BOLD, 14));
        statusDot.setForeground(Color.decode("#f85149"));
        row.add(statusDot);

        statusText.setForeground(Color.decode("#8b949e"));
        statusText.setFont(new Font("SansSerif", Font.PLAIN, 12));
        row.add(statusText);

        return row;
    }

    private JPanel buildStatsPanel() {
        JPanel grid = new JPanel(new GridLayout(2, 3, 12, 12));
        grid.setBackground(Color.decode("#0d1117"));
        grid.setMaximumSize(new Dimension(480, 120));
        grid.setAlignmentX(Component.LEFT_ALIGNMENT);

        grid.add(statCard("Traffic",  lblTraffic,  "#58a6ff"));
        grid.add(statCard("Findings", lblFindings, "#f85149"));
        grid.add(statCard("SQLi",     lblSqli,     "#d29922"));
        grid.add(statCard("JS",       lblJs,       "#a371f7"));
        grid.add(statCard("DOM",      lblDom,      "#fb8f44"));
        grid.add(statCard("Params",   lblParams,   "#3fb950"));

        return grid;
    }

    private JPanel statCard(String title, JLabel valueLabel, String hex) {
        JPanel card = new JPanel(new BorderLayout(4, 2));
        card.setBackground(Color.decode("#161b22"));
        card.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Color.decode("#30363d"), 1),
            new EmptyBorder(8, 10, 8, 10)));

        JLabel t = new JLabel(title);
        t.setFont(new Font("SansSerif", Font.PLAIN, 10));
        t.setForeground(Color.decode("#8b949e"));
        card.add(t, BorderLayout.NORTH);

        valueLabel.setFont(new Font("Monospaced", Font.BOLD, 20));
        valueLabel.setForeground(Color.decode(hex));
        card.add(valueLabel, BorderLayout.CENTER);

        return card;
    }

    private JPanel buildButtons() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        row.setBackground(Color.decode("#0d1117"));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        row.setAlignmentX(Component.LEFT_ALIGNMENT);

        JButton dashBtn = styledButton("Open Dashboard", "#238636", "#ffffff");
        dashBtn.addActionListener((ActionEvent e) -> {
            try {
                Desktop.getDesktop().browse(new java.net.URI(DASHBOARD_URL));
            } catch (Exception ex) {
                api.logging().logToError("Could not open browser: " + ex.getMessage());
            }
        });
        row.add(dashBtn);

        JButton clearBtn = styledButton("Clear Session", "#30363d", "#8b949e");
        clearBtn.addActionListener((ActionEvent e) -> {
            int confirm = JOptionPane.showConfirmDialog(
                panel,
                "Clear all in-memory session data?\nThis cannot be undone.",
                "Pa55ive – Confirm Clear",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
            if (confirm == JOptionPane.YES_OPTION) {
                client.clearSessionAsync();
                trafficCount.set(0);
                resetCounters();
            }
        });
        row.add(clearBtn);

        return row;
    }

    // -----------------------------------------------------------------------
    // Scope editor panel
    // -----------------------------------------------------------------------

    private JPanel buildScopePanel() {
        JPanel outer = new JPanel();
        outer.setLayout(new BoxLayout(outer, BoxLayout.Y_AXIS));
        outer.setBackground(Color.decode("#0d1117"));
        outer.setAlignmentX(Component.LEFT_ALIGNMENT);

        // Section label
        JLabel lbl = new JLabel("Scope");
        lbl.setFont(new Font("Monospaced", Font.BOLD, 13));
        lbl.setForeground(Color.decode("#58a6ff"));
        lbl.setAlignmentX(Component.LEFT_ALIGNMENT);
        outer.add(lbl);
        outer.add(Box.createVerticalStrut(6));

        JLabel hint = new JLabel("Active modules only fire against in-scope hosts.");
        hint.setFont(new Font("SansSerif", Font.PLAIN, 11));
        hint.setForeground(Color.decode("#8b949e"));
        hint.setAlignmentX(Component.LEFT_ALIGNMENT);
        outer.add(hint);
        outer.add(Box.createVerticalStrut(8));

        // Scope list
        scopeList.setBackground(Color.decode("#161b22"));
        scopeList.setForeground(Color.decode("#e6edf3"));
        scopeList.setFont(new Font("Monospaced", Font.PLAIN, 12));
        scopeList.setSelectionBackground(Color.decode("#1f6feb"));
        scopeList.setSelectionForeground(Color.white);
        scopeList.setFixedCellHeight(22);

        JScrollPane listScroll = new JScrollPane(scopeList,
            JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
            JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        listScroll.setPreferredSize(new Dimension(460, 120));
        listScroll.setMaximumSize(new Dimension(500, 120));
        listScroll.setBorder(BorderFactory.createLineBorder(Color.decode("#30363d"), 1));
        listScroll.setAlignmentX(Component.LEFT_ALIGNMENT);
        outer.add(listScroll);
        outer.add(Box.createVerticalStrut(8));

        // Input row (paste or type a URL/host)
        JPanel inputRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        inputRow.setBackground(Color.decode("#0d1117"));
        inputRow.setAlignmentX(Component.LEFT_ALIGNMENT);

        scopeInput.setBackground(Color.decode("#161b22"));
        scopeInput.setForeground(Color.decode("#e6edf3"));
        scopeInput.setFont(new Font("Monospaced", Font.PLAIN, 12));
        scopeInput.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Color.decode("#30363d"), 1),
            new EmptyBorder(3, 6, 3, 6)));
        scopeInput.setCaretColor(Color.decode("#e6edf3"));
        inputRow.add(scopeInput);

        JButton addBtn = styledButton("Add", "#1f6feb", "#ffffff");
        addBtn.addActionListener(e -> addScopeFromInput());
        inputRow.add(addBtn);

        // Allow Enter in the text field
        scopeInput.addActionListener(e -> addScopeFromInput());

        JButton removeBtn = styledButton("Remove selected", "#30363d", "#f85149");
        removeBtn.addActionListener(e -> removeSelectedScope());
        inputRow.add(removeBtn);

        outer.add(inputRow);
        outer.add(Box.createVerticalStrut(6));

        // History button row
        JPanel histRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        histRow.setBackground(Color.decode("#0d1117"));
        histRow.setAlignmentX(Component.LEFT_ALIGNMENT);

        JButton histBtn = styledButton("Load from Proxy History", "#30363d", "#58a6ff");
        histBtn.addActionListener(e -> loadFromProxyHistory());
        histRow.add(histBtn);

        JButton targetBtn = styledButton("Load from Target", "#30363d", "#58a6ff");
        targetBtn.addActionListener(e -> loadFromTarget());
        histRow.add(targetBtn);

        JButton refreshBtn = styledButton("↺ Refresh", "#30363d", "#8b949e");
        refreshBtn.addActionListener(e -> refreshScopeList());
        histRow.add(refreshBtn);

        outer.add(histRow);

        return outer;
    }

    private void addScopeFromInput() {
        String raw = scopeInput.getText().trim();
        if (raw.isEmpty()) return;
        String host = extractHost(raw);
        if (host == null || host.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "Could not parse host from: " + raw,
                "Pa55ive", JOptionPane.WARNING_MESSAGE);
            return;
        }
        client.addScopeAsync(host);
        if (!scopeModel.contains(host)) {
            scopeModel.addElement(host);
        }
        scopeInput.setText("");
    }

    private void removeSelectedScope() {
        List<String> selected = scopeList.getSelectedValuesList();
        if (selected.isEmpty()) return;
        for (String h : selected) {
            client.removeScopeAsync(h);
            scopeModel.removeElement(h);
        }
    }

    private void loadFromProxyHistory() {
        Set<String> hosts = new HashSet<>();
        try {
            for (HttpRequestResponse rr : api.proxy().history()) {
                if (rr.request() != null && rr.request().httpService() != null) {
                    hosts.add(rr.request().httpService().host());
                }
            }
        } catch (Exception ex) {
            api.logging().logToError("Pa55ive: loadFromProxyHistory error: " + ex.getMessage());
        }
        addHostsToScope(hosts, "proxy history");
    }

    private void loadFromTarget() {
        Set<String> hosts = new HashSet<>();
        try {
            api.siteMap().requestResponses().forEach(rr -> {
                if (rr.request() != null && rr.request().httpService() != null) {
                    hosts.add(rr.request().httpService().host());
                }
            });
        } catch (Exception ex) {
            api.logging().logToError("Pa55ive: loadFromTarget error: " + ex.getMessage());
        }
        addHostsToScope(hosts, "target");
    }

    private void addHostsToScope(Set<String> hosts, String source) {
        if (hosts.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "No hosts found in " + source + ".",
                "Pa55ive", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Show selection dialog
        String[] arr = hosts.stream().sorted().toArray(String[]::new);
        JList<String> picker = new JList<>(arr);
        picker.setSelectionInterval(0, arr.length - 1);
        picker.setFont(new Font("Monospaced", Font.PLAIN, 12));
        JScrollPane sp = new JScrollPane(picker);
        sp.setPreferredSize(new Dimension(400, 200));

        int res = JOptionPane.showConfirmDialog(panel,
            new Object[]{ "Select hosts to add to Pa55ive scope:", sp },
            "Pa55ive – Add from " + source,
            JOptionPane.OK_CANCEL_OPTION);

        if (res != JOptionPane.OK_OPTION) return;

        for (String h : picker.getSelectedValuesList()) {
            client.addScopeAsync(h);
            if (!scopeModel.contains(h)) {
                scopeModel.addElement(h);
            }
        }
    }

    private void refreshScopeList() {
        new Thread(() -> {
            String json = client.getScope();
            if (json == null) return;
            // Parse ["host1","host2",...] from {"scope":[...]}
            int start = json.indexOf('[');
            int end   = json.lastIndexOf(']');
            if (start < 0 || end < 0) return;
            String arr = json.substring(start + 1, end).trim();
            SwingUtilities.invokeLater(() -> {
                scopeModel.clear();
                if (!arr.isEmpty()) {
                    for (String tok : arr.split(",")) {
                        String h = tok.trim().replaceAll("^\"|\"$", "");
                        if (!h.isEmpty()) scopeModel.addElement(h);
                    }
                }
            });
        }, "Pa55ive-ScopeRefresh").start();
    }

    /** Extract the hostname from a URL or bare host string. */
    private static String extractHost(String input) {
        try {
            String s = input;
            if (!s.contains("://")) s = "https://" + s;
            java.net.URL u = new java.net.URL(s);
            return u.getHost();
        } catch (Exception e) {
            // Fall back: return as-is if it looks like a bare hostname
            if (input.matches("[a-zA-Z0-9._*-]+")) return input;
            return null;
        }
    }

    // -----------------------------------------------------------------------
    // Button helper
    // -----------------------------------------------------------------------

    private JButton styledButton(String text, String bgHex, String fgHex) {
        JButton btn = new JButton(text);
        btn.setBackground(Color.decode(bgHex));
        btn.setForeground(Color.decode(fgHex));
        btn.setFocusPainted(false);
        btn.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Color.decode("#30363d"), 1),
            new EmptyBorder(5, 14, 5, 14)));
        btn.setFont(new Font("SansSerif", Font.PLAIN, 12));
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return btn;
    }

    private static JLabel counter() {
        JLabel l = new JLabel("–");
        l.setFont(new Font("Monospaced", Font.BOLD, 20));
        return l;
    }

    // -----------------------------------------------------------------------
    // Health polling
    // -----------------------------------------------------------------------

    private void startPolling() {
        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "Pa55ive-HealthPoller");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleAtFixedRate(this::pollHealth, 1, POLL_INTERVAL, TimeUnit.SECONDS);
    }

    private void pollHealth() {
        BackendClient.HealthData h = client.getHealth();
        SwingUtilities.invokeLater(() -> updateStatus(h));
    }

    private void updateStatus(BackendClient.HealthData h) {
        if (h == null) {
            statusDot.setForeground(Color.decode("#f85149"));
            statusText.setText("Backend offline – start backend with: bash start.sh");
            resetCounters();
        } else {
            statusDot.setForeground(Color.decode("#3fb950"));
            statusText.setText("Backend connected  ·  " + h.connections + " dashboard connection(s)");
            lblTraffic.setText(String.valueOf(h.traffic));
            lblFindings.setText(String.valueOf(h.findings));
            lblSqli.setText(String.valueOf(h.sqliResults));
            lblJs.setText(String.valueOf(h.jsFindings));
            lblDom.setText(String.valueOf(h.domFindings));
            lblParams.setText(String.valueOf(h.paramResults));
            trafficCount.set(h.traffic);
        }
    }

    private void resetCounters() {
        for (JLabel l : new JLabel[]{ lblTraffic, lblFindings, lblSqli, lblJs, lblDom, lblParams }) {
            l.setText("–");
        }
    }
}
