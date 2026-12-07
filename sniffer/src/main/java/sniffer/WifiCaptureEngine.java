package sniffer;

import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapAddress;
import org.pcap4j.core.PcapDumper;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;

import java.io.File;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Manages Npcap configuration, Wi-Fi adapter detection, and live background packet capture.
 */
public class WifiCaptureEngine {

    public static final class AdapterOption {
        private final PcapNetworkInterface nif;
        private final String label;
        private final boolean wifiPreferred;

        public AdapterOption(PcapNetworkInterface nif, String label, boolean wifiPreferred) {
            this.nif = nif;
            this.label = label;
            this.wifiPreferred = wifiPreferred;
        }

        public PcapNetworkInterface getNif() {
            return nif;
        }

        public String getLabel() {
            return label;
        }

        public boolean isWifiPreferred() {
            return wifiPreferred;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final ConcurrentHashMap<String, AtomicLong> protocolCounts = new ConcurrentHashMap<>();

    private volatile PcapHandle activeHandle;

    public static void configureWindowsNpcapPath() {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            return;
        }
        String systemRoot = System.getenv("SystemRoot");
        if (systemRoot == null || systemRoot.isBlank()) {
            systemRoot = "C:\\Windows";
        }
        File npcapDir = new File(systemRoot, "System32\\Npcap");
        if (npcapDir.isDirectory()) {
            String dir = npcapDir.getAbsolutePath();
            String current = System.getProperty("jna.library.path");
            if (current == null || current.isBlank()) {
                System.setProperty("jna.library.path", dir);
            } else if (!current.contains(dir)) {
                System.setProperty("jna.library.path", dir + File.pathSeparator + current);
            }
        }
    }

    public List<AdapterOption> listAdapters() throws Exception {
        configureWindowsNpcapPath();
        List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
        List<AdapterOption> options = new ArrayList<>();
        if (devs == null) {
            return options;
        }

        for (PcapNetworkInterface dev : devs) {
            String name = dev.getName() == null ? "" : dev.getName().toLowerCase(Locale.ROOT);
            String rawDesc = dev.getDescription() != null && !dev.getDescription().isBlank()
                    ? dev.getDescription().trim()
                    : dev.getName();
            String descLower = rawDesc.toLowerCase(Locale.ROOT);

            boolean wifi = descLower.contains("wi-fi") || descLower.contains("wifi")
                    || descLower.contains("wireless") || descLower.contains("802.11")
                    || name.startsWith("wlan") || name.startsWith("wlp") || name.startsWith("wlo");
            boolean virtual = descLower.contains("virtual") || descLower.contains("loopback")
                    || descLower.contains("bluetooth") || descLower.contains("vmware")
                    || descLower.contains("hyper-v");
            boolean preferred = wifi && !virtual && !dev.getAddresses().isEmpty();

            String ip = firstIpAddress(dev);
            String label = ip.isEmpty() ? rawDesc : rawDesc + " (" + ip + ")";
            if (preferred) {
                label = "[Wi-Fi] " + label;
            }
            options.add(new AdapterOption(dev, label, preferred));
        }
        return options;
    }

    private static String firstIpAddress(PcapNetworkInterface dev) {
        for (PcapAddress addr : dev.getAddresses()) {
            if (addr.getAddress() != null) {
                String host = addr.getAddress().getHostAddress();
                if (!host.contains(":")) {
                    return host;
                }
            }
        }
        for (PcapAddress addr : dev.getAddresses()) {
            if (addr.getAddress() != null) {
                return addr.getAddress().getHostAddress();
            }
        }
        return "";
    }

    public void startCapture(
            AdapterOption adapter,
            String bpfFilter,
            boolean savePcapFile,
            String pcapOutputPath,
            Consumer<SniffedPacket> onPacket,
            Consumer<String> onError,
            Runnable onStopped
    ) {
        if (adapter == null || running.getAndSet(true)) {
            return;
        }

        Thread worker = new Thread(() -> {
            PcapDumper dumper = null;
            try (PcapHandle handle = adapter.getNif().openLive(65536, PromiscuousMode.PROMISCUOUS, 50)) {
                activeHandle = handle;
                if (bpfFilter != null && !bpfFilter.isBlank()) {
                    handle.setFilter(bpfFilter.trim(), BpfProgram.BpfCompileMode.OPTIMIZE);
                }
                if (savePcapFile && pcapOutputPath != null && !pcapOutputPath.isBlank()) {
                    dumper = handle.dumpOpen(pcapOutputPath);
                }

                final PcapDumper activeDumper = dumper;
                handle.loop(-1, (Packet packet) -> {
                    long num = totalPackets.incrementAndGet();
                    totalBytes.addAndGet(packet.length());
                    Timestamp ts = handle.getTimestamp();
                    if (activeDumper != null) {
                        try {
                            activeDumper.dump(packet, ts);
                        } catch (Exception ignored) {
                        }
                    }
                    SniffedPacket decoded = PacketDecoder.decode(num, packet, ts);
                    protocolCounts.computeIfAbsent(decoded.getProtocol(), k -> new AtomicLong(0)).incrementAndGet();
                    onPacket.accept(decoded);
                });
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } catch (Throwable t) {
                String msg = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
                if (running.get()) {
                    onError.accept(msg);
                }
            } finally {
                if (dumper != null) {
                    try {
                        dumper.close();
                    } catch (Exception ignored) {
                    }
                }
                activeHandle = null;
                running.set(false);
                onStopped.run();
            }
        }, "WifiSniffer-CaptureThread");

        worker.setDaemon(true);
        worker.start();
    }

    public void stopCapture() {
        running.set(false);
        PcapHandle handle = activeHandle;
        if (handle != null && handle.isOpen()) {
            try {
                handle.breakLoop();
            } catch (Exception ignored) {
            }
        }
    }

    public void resetStats() {
        totalPackets.set(0);
        totalBytes.set(0);
        protocolCounts.clear();
    }

    public boolean isRunning() {
        return running.get();
    }

    public long getTotalPackets() {
        return totalPackets.get();
    }

    public long getTotalBytes() {
        return totalBytes.get();
    }

    public Map<String, AtomicLong> getProtocolCounts() {
        return protocolCounts;
    }
}
