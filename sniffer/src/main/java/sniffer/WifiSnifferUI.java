package sniffer;

import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/**
 * Simple and attractive Java Swing UI for live Wi-Fi & network packet sniffing.
 */
public class WifiSnifferUI extends JFrame {

    private static final int MAX_UI_PACKETS = 3000;
    private static final int UI_REFRESH_MS = 150;

    private final WifiCaptureEngine engine = new WifiCaptureEngine();
    private final ConcurrentLinkedQueue<SniffedPacket> pendingQueue = new ConcurrentLinkedQueue<>();
    private final PacketTableModel tableModel = new PacketTableModel();

    private final UiTheme.PillBadge statusBadge = new UiTheme.PillBadge("IDLE", UiTheme.BG_SURFACE, UiTheme.TEXT_MUTED);
    private final JLabel statusBarLabel = new JLabel("Ready. Wi-Fi adapter is auto-selected when available.");

    private final JLabel totalPacketsValue = new JLabel("0");
    private final JLabel totalBytesValue = new JLabel("0 B");
    private final JLabel rateValue = new JLabel("0 pkt/s");
    private final JPanel protocolPillsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));

    private final JComboBox<WifiCaptureEngine.AdapterOption> adapterCombo = new JComboBox<>();
    private final UiTheme.StyledTextField bpfFilterField = new UiTheme.StyledTextField("BPF filter (e.g. tcp, udp port 53, icmp)", 18);
    private final UiTheme.StyledTextField searchField = new UiTheme.StyledTextField("Search IP, port, protocol, info...", 18);

    private final JCheckBox savePcapCheck = new JCheckBox("Save capture.pcap", false);
    private final JCheckBox autoScrollCheck = new JCheckBox("Auto-scroll", true);

    private final UiTheme.PillButton refreshBtn = new UiTheme.PillButton("Refresh", UiTheme.BG_SURFACE, UiTheme.TEXT_MAIN);
    private final UiTheme.PillButton startStopBtn = new UiTheme.PillButton("Start Sniffing", UiTheme.GREEN, new Color(5, 46, 22));
    private final UiTheme.PillButton clearBtn = new UiTheme.PillButton("Clear", UiTheme.BG_SURFACE, UiTheme.TEXT_MAIN);
    private final UiTheme.PillButton exportBtn = new UiTheme.PillButton("Export CSV", UiTheme.BG_SURFACE, UiTheme.TEXT_MAIN);

    private final JTable packetTable = new JTable(tableModel);
    private final JTextArea detailsArea = new JTextArea("Click any sniffed packet above to inspect its decoded layers.");
    private final JTextArea hexArea = new JTextArea("Raw hex & ASCII payload dump will appear here.");

    private final Timer uiTimer;
    private long lastRateSampleTimeMs = System.currentTimeMillis();
    private long lastRatePacketCount = 0;

    public WifiSnifferUI() {
        super("Wi-Fi Packet Sniffer");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(1080, 720));
        setSize(1260, 820);
        setLocationRelativeTo(null);

        JPanel root = new JPanel(new BorderLayout(12, 12));
        root.setBackground(UiTheme.BG_APP);
        root.setBorder(new EmptyBorder(14, 16, 12, 16));
        setContentPane(root);

        JPanel topSection = new JPanel();
        topSection.setOpaque(false);
        topSection.setLayout(new BoxLayout(topSection, BoxLayout.Y_AXIS));
        topSection.add(buildHeaderPanel());
        topSection.add(Box.createVerticalStrut(10));
        topSection.add(buildControlBar());
        topSection.add(Box.createVerticalStrut(10));
        topSection.add(buildMetricsRow());

        root.add(topSection, BorderLayout.NORTH);
        root.add(buildMainSplitPane(), BorderLayout.CENTER);
        root.add(buildFooterBar(), BorderLayout.SOUTH);

        wireActions();
        loadAdaptersAsync();

        uiTimer = new Timer(UI_REFRESH_MS, e -> flushPendingPacketsAndRefreshStats());
        uiTimer.start();

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                uiTimer.stop();
                engine.stopCapture();
            }
        });
    }

    public static void launch() {
        WifiCaptureEngine.configureWindowsNpcapPath();
        try {
            UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
        } catch (Exception ignored) {
        }
        SwingUtilities.invokeLater(() -> {
            WifiSnifferUI ui = new WifiSnifferUI();
            ui.setVisible(true);
        });
    }

    public static void main(String[] args) {
        launch();
    }

    private JPanel buildHeaderPanel() {
        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        left.setOpaque(false);
        JLabel title = new JLabel("Wi-Fi Packet Sniffer");
        title.setFont(UiTheme.FONT_TITLE);
        title.setForeground(UiTheme.TEXT_MAIN);
        left.add(title);
        left.add(statusBadge);

        JLabel subtitle = new JLabel("Live Pcap4J Traffic Monitor");
        subtitle.setFont(UiTheme.FONT_UI);
        subtitle.setForeground(UiTheme.TEXT_MUTED);

        header.add(left, BorderLayout.WEST);
        header.add(subtitle, BorderLayout.EAST);
        return header;
    }

    private JPanel buildControlBar() {
        UiTheme.RoundedCard bar = new UiTheme.RoundedCard(new BorderLayout(10, 8));
        bar.setBorder(new EmptyBorder(10, 12, 10, 12));

        JPanel inputs = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        inputs.setOpaque(false);

        JLabel ifaceLbl = new JLabel("Interface:");
        ifaceLbl.setFont(UiTheme.FONT_UI_BOLD);
        ifaceLbl.setForeground(UiTheme.TEXT_MUTED);

        styleComboBox(adapterCombo);
        adapterCombo.setPreferredSize(new Dimension(280, 32));

        bpfFilterField.setPreferredSize(new Dimension(210, 32));
        bpfFilterField.setToolTipText("Optional BPF capture filter (e.g. tcp, udp port 53, icmp)");

        searchField.setPreferredSize(new Dimension(200, 32));
        searchField.setToolTipText("Filter displayed rows in real time");

        inputs.add(ifaceLbl);
        inputs.add(adapterCombo);
        inputs.add(refreshBtn);
        inputs.add(bpfFilterField);
        inputs.add(searchField);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        actions.setOpaque(false);

        styleCheckbox(savePcapCheck);
        styleCheckbox(autoScrollCheck);

        actions.add(savePcapCheck);
        actions.add(autoScrollCheck);
        actions.add(startStopBtn);
        actions.add(clearBtn);
        actions.add(exportBtn);

        bar.add(inputs, BorderLayout.CENTER);
        bar.add(actions, BorderLayout.EAST);
        return bar;
    }

    private static void styleCheckbox(JCheckBox checkBox) {
        checkBox.setOpaque(false);
        checkBox.setForeground(UiTheme.TEXT_MUTED);
        checkBox.setFont(UiTheme.FONT_UI);
        checkBox.setFocusPainted(false);
    }

    private JPanel buildMetricsRow() {
        JPanel row = new JPanel(new GridBagLayout());
        row.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.BOTH;
        gbc.gridy = 0;
        gbc.weighty = 1.0;

        gbc.gridx = 0;
        gbc.weightx = 0.17;
        gbc.insets = new Insets(0, 0, 0, 10);
        row.add(buildStatCard("TOTAL PACKETS", totalPacketsValue, UiTheme.ACCENT), gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.17;
        row.add(buildStatCard("TRAFFIC VOLUME", totalBytesValue, UiTheme.GREEN), gbc);

        gbc.gridx = 2;
        gbc.weightx = 0.16;
        row.add(buildStatCard("THROUGHPUT", rateValue, UiTheme.AMBER), gbc);

        gbc.gridx = 3;
        gbc.weightx = 0.50;
        gbc.insets = new Insets(0, 0, 0, 0);
        UiTheme.RoundedCard protoCard = new UiTheme.RoundedCard(new BorderLayout(0, 4));
        protoCard.setBorder(new EmptyBorder(10, 14, 10, 14));
        JLabel protoTitle = new JLabel("PROTOCOL BREAKDOWN");
        protoTitle.setFont(UiTheme.FONT_SMALL);
        protoTitle.setForeground(UiTheme.TEXT_MUTED);
        protocolPillsPanel.setOpaque(false);
        protocolPillsPanel.add(new UiTheme.PillBadge("Waiting for packets", UiTheme.BG_SURFACE, UiTheme.TEXT_MUTED));
        protoCard.add(protoTitle, BorderLayout.NORTH);
        protoCard.add(protocolPillsPanel, BorderLayout.CENTER);
        row.add(protoCard, gbc);

        return row;
    }

    private JPanel buildStatCard(String title, JLabel valueLabel, Color accentColor) {
        UiTheme.RoundedCard card = new UiTheme.RoundedCard(new BorderLayout(0, 4));
        card.setBorder(new EmptyBorder(10, 14, 10, 14));
        JLabel titleLbl = new JLabel(title);
        titleLbl.setFont(UiTheme.FONT_SMALL);
        titleLbl.setForeground(UiTheme.TEXT_MUTED);

        valueLabel.setFont(new Font("Segoe UI", Font.BOLD, 22));
        valueLabel.setForeground(accentColor);

        card.add(titleLbl, BorderLayout.NORTH);
        card.add(valueLabel, BorderLayout.CENTER);
        return card;
    }

    private JSplitPane buildMainSplitPane() {
        configurePacketTable();
        JScrollPane tableScroll = new JScrollPane(packetTable);
        UiTheme.styleScrollPane(tableScroll);

        UiTheme.RoundedCard tableCard = new UiTheme.RoundedCard(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(1, 1, 1, 1));
        tableCard.add(tableScroll, BorderLayout.CENTER);

        JPanel inspectorPanel = buildInspectorPanel();

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableCard, inspectorPanel);
        split.setResizeWeight(0.70);
        split.setDividerSize(6);
        split.setBorder(null);
        split.setBackground(UiTheme.BG_APP);
        return split;
    }

    private void configurePacketTable() {
        packetTable.setBackground(UiTheme.BG_CARD);
        packetTable.setForeground(UiTheme.TEXT_MAIN);
        packetTable.setGridColor(new Color(34, 46, 68));
        packetTable.setRowHeight(28);
        packetTable.setShowVerticalLines(false);
        packetTable.setIntercellSpacing(new Dimension(0, 1));
        packetTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packetTable.setFillsViewportHeight(true);

        JTableHeader header = packetTable.getTableHeader();
        header.setBackground(new Color(17, 24, 39));
        header.setForeground(UiTheme.TEXT_MUTED);
        header.setFont(UiTheme.FONT_SMALL);
        header.setPreferredSize(new Dimension(0, 32));
        header.setReorderingAllowed(false);
        ((DefaultTableCellRenderer) header.getDefaultRenderer()).setHorizontalAlignment(SwingConstants.LEFT);

        int[] widths = {55, 100, 84, 185, 185, 78, 430};
        for (int i = 0; i < widths.length; i++) {
            packetTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        DefaultTableCellRenderer textRenderer = new PacketCellRenderer(false);
        DefaultTableCellRenderer monoRenderer = new PacketCellRenderer(true);
        DefaultTableCellRenderer rightMonoRenderer = new PacketCellRenderer(true);
        rightMonoRenderer.setHorizontalAlignment(SwingConstants.RIGHT);

        packetTable.getColumnModel().getColumn(0).setCellRenderer(rightMonoRenderer);
        packetTable.getColumnModel().getColumn(1).setCellRenderer(monoRenderer);
        packetTable.getColumnModel().getColumn(2).setCellRenderer(new ProtocolBadgeRenderer());
        packetTable.getColumnModel().getColumn(3).setCellRenderer(monoRenderer);
        packetTable.getColumnModel().getColumn(4).setCellRenderer(monoRenderer);
        packetTable.getColumnModel().getColumn(5).setCellRenderer(rightMonoRenderer);
        packetTable.getColumnModel().getColumn(6).setCellRenderer(textRenderer);
    }

    private JPanel buildInspectorPanel() {
        UiTheme.RoundedCard detailsCard = new UiTheme.RoundedCard(new BorderLayout(0, 6));
        detailsCard.setBorder(new EmptyBorder(10, 12, 10, 12));
        JLabel detailsTitle = new JLabel("DECODED PACKET DETAILS");
        detailsTitle.setFont(UiTheme.FONT_SMALL);
        detailsTitle.setForeground(UiTheme.TEXT_MUTED);

        styleReadOnlyTextArea(detailsArea, UiTheme.FONT_MONO);
        JScrollPane detailsScroll = new JScrollPane(detailsArea);
        UiTheme.styleScrollPane(detailsScroll);
        detailsScroll.setBorder(null);
        detailsCard.add(detailsTitle, BorderLayout.NORTH);
        detailsCard.add(detailsScroll, BorderLayout.CENTER);

        UiTheme.RoundedCard hexCard = new UiTheme.RoundedCard(new BorderLayout(0, 6));
        hexCard.setBorder(new EmptyBorder(10, 12, 10, 12));
        JLabel hexTitle = new JLabel("RAW HEX & ASCII PAYLOAD");
        hexTitle.setFont(UiTheme.FONT_SMALL);
        hexTitle.setForeground(UiTheme.TEXT_MUTED);

        styleReadOnlyTextArea(hexArea, UiTheme.FONT_MONO);
        JScrollPane hexScroll = new JScrollPane(hexArea);
        UiTheme.styleScrollPane(hexScroll);
        hexScroll.setBorder(null);
        hexCard.add(hexTitle, BorderLayout.NORTH);
        hexCard.add(hexScroll, BorderLayout.CENTER);

        JPanel container = new JPanel(new GridLayout(1, 2, 10, 0));
        container.setOpaque(false);
        container.add(detailsCard);
        container.add(hexCard);
        return container;
    }

    private JPanel buildFooterBar() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        statusBarLabel.setFont(UiTheme.FONT_UI);
        statusBarLabel.setForeground(UiTheme.TEXT_MUTED);
        footer.add(statusBarLabel, BorderLayout.WEST);
        return footer;
    }

    private void wireActions() {
        refreshBtn.addActionListener(e -> loadAdaptersAsync());

        startStopBtn.addActionListener(e -> {
            if (engine.isRunning()) {
                stopSniffing();
            } else {
                startSniffing();
            }
        });

        clearBtn.addActionListener(e -> clearAllPackets());
        exportBtn.addActionListener(e -> exportCsv());

        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                tableModel.setSearchQuery(searchField.getText());
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                tableModel.setSearchQuery(searchField.getText());
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                tableModel.setSearchQuery(searchField.getText());
            }
        });

        packetTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int row = packetTable.getSelectedRow();
                SniffedPacket rec = tableModel.getRecordAt(row);
                if (rec != null) {
                    detailsArea.setText(rec.getDetails());
                    detailsArea.setCaretPosition(0);
                    hexArea.setText(PacketDecoder.formatHexDump(rec.getRawBytes(), 512));
                    hexArea.setCaretPosition(0);
                }
            }
        });
    }

    private void loadAdaptersAsync() {
        refreshBtn.setEnabled(false);
        statusBarLabel.setText("Scanning network interfaces...");

        SwingWorker<List<WifiCaptureEngine.AdapterOption>, Void> worker = new SwingWorker<>() {
            @Override
            protected List<WifiCaptureEngine.AdapterOption> doInBackground() throws Exception {
                return engine.listAdapters();
            }

            @Override
            protected void done() {
                refreshBtn.setEnabled(!engine.isRunning());
                try {
                    List<WifiCaptureEngine.AdapterOption> adapters = get();
                    adapterCombo.removeAllItems();
                    int preferredIndex = 0;
                    for (int i = 0; i < adapters.size(); i++) {
                        WifiCaptureEngine.AdapterOption option = adapters.get(i);
                        adapterCombo.addItem(option);
                        if (option.isWifiPreferred() && preferredIndex == 0) {
                            preferredIndex = i;
                        }
                    }
                    if (!adapters.isEmpty()) {
                        adapterCombo.setSelectedIndex(preferredIndex);
                        statusBarLabel.setText("Detected " + adapters.size() + " interface(s). Ready to capture.");
                    } else {
                        statusBadge.updateBadge("NO ADAPTER", UiTheme.AMBER, Color.BLACK);
                        statusBarLabel.setText("No interfaces found. Install Npcap (WinPcap compatible mode) and run as Administrator.");
                    }
                } catch (Exception ex) {
                    statusBadge.updateBadge("NPCAP ERROR", UiTheme.RED, Color.WHITE);
                    statusBarLabel.setText("Adapter error: " + ex.getMessage() + " (Ensure Npcap is installed & run as Admin)");
                }
            }
        };
        worker.execute();
    }

    private void startSniffing() {
        WifiCaptureEngine.AdapterOption selected = (WifiCaptureEngine.AdapterOption) adapterCombo.getSelectedItem();
        if (selected == null) {
            JOptionPane.showMessageDialog(this,
                    "No network interface selected.\nEnsure Npcap is installed and click Refresh.",
                    "No Interface", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String filter = bpfFilterField.getText().trim();
        boolean savePcap = savePcapCheck.isSelected();
        setCapturingUiState(true);
        statusBadge.updateBadge("\u25CF LIVE", UiTheme.GREEN, new Color(5, 46, 22));
        statusBarLabel.setText("Capturing on " + selected.getLabel()
                + (filter.isEmpty() ? "" : "  |  BPF: " + filter)
                + (savePcap ? "  |  Writing capture.pcap" : ""));

        engine.startCapture(
                selected,
                filter,
                savePcap,
                "capture.pcap",
                pendingQueue::offer,
                errMsg -> SwingUtilities.invokeLater(() -> {
                    statusBadge.updateBadge("ERROR", UiTheme.RED, Color.WHITE);
                    statusBarLabel.setText("Capture error: " + errMsg);
                    JOptionPane.showMessageDialog(this,
                            "Could not capture packets:\n" + errMsg
                                    + "\n\nTips:\n\u2022 Check BPF filter syntax\n\u2022 Run IntelliJ IDEA as Administrator\n\u2022 Ensure Npcap is installed",
                            "Capture Error", JOptionPane.ERROR_MESSAGE);
                }),
                () -> SwingUtilities.invokeLater(() -> {
                    setCapturingUiState(false);
                    if (!"ERROR".equals(statusBadge.getText())) {
                        statusBadge.updateBadge("IDLE", UiTheme.BG_SURFACE, UiTheme.TEXT_MUTED);
                        statusBarLabel.setText("Capture stopped. Showing " + tableModel.getRowCount() + " packet(s).");
                    }
                })
        );
    }

    private void stopSniffing() {
        statusBarLabel.setText("Stopping capture...");
        engine.stopCapture();
    }

    private void setCapturingUiState(boolean capturing) {
        adapterCombo.setEnabled(!capturing);
        refreshBtn.setEnabled(!capturing);
        bpfFilterField.setEnabled(!capturing);
        savePcapCheck.setEnabled(!capturing);
        if (capturing) {
            startStopBtn.setText("Stop Capture");
            startStopBtn.setColors(UiTheme.RED, Color.WHITE);
        } else {
            startStopBtn.setText("Start Sniffing");
            startStopBtn.setColors(UiTheme.GREEN, new Color(5, 46, 22));
        }
    }

    private void clearAllPackets() {
        pendingQueue.clear();
        tableModel.clear();
        engine.resetStats();
        lastRatePacketCount = 0;
        lastRateSampleTimeMs = System.currentTimeMillis();
        totalPacketsValue.setText("0");
        totalBytesValue.setText("0 B");
        rateValue.setText("0 pkt/s");
        updateProtocolPills();
        detailsArea.setText("Click any sniffed packet above to inspect its decoded layers.");
        hexArea.setText("Raw hex & ASCII payload dump will appear here.");
        statusBarLabel.setText("Cleared packet buffer.");
    }

    private void exportCsv() {
        List<SniffedPacket> rows = tableModel.snapshotFiltered();
        if (rows.isEmpty()) {
            JOptionPane.showMessageDialog(this, "No packets to export yet.", "Export CSV", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("sniffed_packets.csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File outFile = chooser.getSelectedFile();
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outFile, StandardCharsets.UTF_8))) {
            writer.write("No,Time,Protocol,Source,Destination,Length,Info\n");
            for (SniffedPacket r : rows) {
                writer.write(String.format("%d,%s,%s,%s,%s,%d,\"%s\"%n",
                        r.getNumber(),
                        r.getTimestamp(),
                        r.getProtocol(),
                        escapeCsv(r.getSource()),
                        escapeCsv(r.getDestination()),
                        r.getLength(),
                        escapeCsv(r.getInfo())));
            }
            statusBarLabel.setText("Exported " + rows.size() + " packet(s) to " + outFile.getAbsolutePath());
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Failed to export CSV: " + ex.getMessage(), "Export Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private static String escapeCsv(String value) {
        return value == null ? "" : value.replace("\"", "\"\"");
    }

    private void flushPendingPacketsAndRefreshStats() {
        List<SniffedPacket> batch = new ArrayList<>();
        SniffedPacket item;
        while ((item = pendingQueue.poll()) != null) {
            batch.add(item);
        }

        if (!batch.isEmpty()) {
            tableModel.appendBatch(batch);
            if (autoScrollCheck.isSelected() && tableModel.getRowCount() > 0) {
                int lastRow = tableModel.getRowCount() - 1;
                Rectangle rect = packetTable.getCellRect(lastRow, 0, true);
                packetTable.scrollRectToVisible(rect);
            }
        }

        long totalPkts = engine.getTotalPackets();
        totalPacketsValue.setText(String.format("%,d", totalPkts));
        totalBytesValue.setText(UiTheme.formatBytes(engine.getTotalBytes()));

        long now = System.currentTimeMillis();
        long elapsedMs = now - lastRateSampleTimeMs;
        if (elapsedMs >= 1000) {
            long deltaPkts = Math.max(0, totalPkts - lastRatePacketCount);
            long rate = Math.round((deltaPkts * 1000.0) / elapsedMs);
            rateValue.setText(rate + " pkt/s");
            lastRateSampleTimeMs = now;
            lastRatePacketCount = totalPkts;
            updateProtocolPills();
        } else if (!batch.isEmpty()) {
            updateProtocolPills();
        }
    }

    private void updateProtocolPills() {
        protocolPillsPanel.removeAll();
        Map<String, AtomicLong> counts = engine.getProtocolCounts();
        if (counts.isEmpty()) {
            protocolPillsPanel.add(new UiTheme.PillBadge("Waiting for packets", UiTheme.BG_SURFACE, UiTheme.TEXT_MUTED));
        } else {
            List<Map.Entry<String, AtomicLong>> top = counts.entrySet().stream()
                    .sorted(Comparator.comparingLong((Map.Entry<String, AtomicLong> e) -> e.getValue().get()).reversed())
                    .limit(7)
                    .collect(Collectors.toList());
            for (Map.Entry<String, AtomicLong> entry : top) {
                Color color = UiTheme.protocolColor(entry.getKey());
                protocolPillsPanel.add(new UiTheme.PillBadge(
                        entry.getKey() + ": " + entry.getValue().get(),
                        color,
                        Color.WHITE
                ));
            }
        }
        protocolPillsPanel.revalidate();
        protocolPillsPanel.repaint();
    }

    private static void styleReadOnlyTextArea(JTextArea area, Font font) {
        area.setEditable(false);
        area.setFont(font);
        area.setBackground(UiTheme.BG_CARD);
        area.setForeground(UiTheme.TEXT_MAIN);
        area.setCaretColor(UiTheme.ACCENT);
        area.setLineWrap(false);
        area.setBorder(new EmptyBorder(4, 4, 4, 4));
    }

    private static void styleComboBox(JComboBox<WifiCaptureEngine.AdapterOption> combo) {
        combo.setBackground(UiTheme.BG_INPUT);
        combo.setForeground(UiTheme.TEXT_MAIN);
        combo.setFont(UiTheme.FONT_UI);
        combo.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                          boolean isSelected, boolean cellHasFocus) {
                JLabel lbl = (JLabel) super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                lbl.setBorder(new EmptyBorder(4, 8, 4, 8));
                lbl.setBackground(isSelected ? UiTheme.BG_ROW_SEL : UiTheme.BG_INPUT);
                lbl.setForeground(UiTheme.TEXT_MAIN);
                return lbl;
            }
        });
    }

    private static class PacketTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"#", "Time", "Protocol", "Source", "Destination", "Length", "Info"};
        private final List<SniffedPacket> all = new ArrayList<>();
        private final List<SniffedPacket> visible = new ArrayList<>();
        private String searchQuery = "";

        public void appendBatch(List<SniffedPacket> batch) {
            all.addAll(batch);
            boolean trimmed = false;
            while (all.size() > MAX_UI_PACKETS) {
                all.remove(0);
                trimmed = true;
            }
            if (trimmed) {
                rebuildVisible();
                fireTableDataChanged();
                return;
            }

            int startRow = visible.size();
            for (SniffedPacket rec : batch) {
                if (rec.matchesQuery(searchQuery)) {
                    visible.add(rec);
                }
            }
            if (visible.size() > startRow) {
                fireTableRowsInserted(startRow, visible.size() - 1);
            }
        }

        public void setSearchQuery(String query) {
            this.searchQuery = query == null ? "" : query;
            rebuildVisible();
            fireTableDataChanged();
        }

        public void clear() {
            all.clear();
            visible.clear();
            fireTableDataChanged();
        }

        public SniffedPacket getRecordAt(int row) {
            if (row < 0 || row >= visible.size()) {
                return null;
            }
            return visible.get(row);
        }

        public List<SniffedPacket> snapshotFiltered() {
            return new ArrayList<>(visible);
        }

        private void rebuildVisible() {
            visible.clear();
            for (SniffedPacket rec : all) {
                if (rec.matchesQuery(searchQuery)) {
                    visible.add(rec);
                }
            }
        }

        @Override
        public int getRowCount() {
            return visible.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            SniffedPacket r = visible.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return r.getNumber();
                case 1:
                    return r.getTimestamp();
                case 2:
                    return r.getProtocol();
                case 3:
                    return r.getSource();
                case 4:
                    return r.getDestination();
                case 5:
                    return r.getLength() + " B";
                case 6:
                    return r.getInfo();
                default:
                    return "";
            }
        }
    }

    private static class PacketCellRenderer extends DefaultTableCellRenderer {
        private final boolean monospace;

        PacketCellRenderer(boolean monospace) {
            this.monospace = monospace;
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            JLabel lbl = (JLabel) super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            lbl.setFont(monospace ? UiTheme.FONT_MONO : UiTheme.FONT_UI);
            lbl.setBorder(new EmptyBorder(0, 8, 0, 8));
            if (isSelected) {
                lbl.setBackground(UiTheme.BG_ROW_SEL);
                lbl.setForeground(UiTheme.TEXT_MAIN);
            } else {
                lbl.setBackground(row % 2 == 0 ? UiTheme.BG_CARD : UiTheme.BG_ROW_ALT);
                lbl.setForeground(column == 0 ? UiTheme.TEXT_MUTED : UiTheme.TEXT_MAIN);
            }
            return lbl;
        }
    }

    private static class ProtocolBadgeRenderer implements TableCellRenderer {
        private final JPanel wrapper = new JPanel(new GridBagLayout());
        private final UiTheme.PillBadge badge = new UiTheme.PillBadge("", UiTheme.BG_SURFACE, Color.WHITE);

        ProtocolBadgeRenderer() {
            wrapper.add(badge);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            String proto = value == null ? "OTHER" : value.toString();
            badge.updateBadge(proto, UiTheme.protocolColor(proto), Color.WHITE);
            wrapper.setBackground(isSelected
                    ? UiTheme.BG_ROW_SEL
                    : (row % 2 == 0 ? UiTheme.BG_CARD : UiTheme.BG_ROW_ALT));
            return wrapper;
        }
    }
}
