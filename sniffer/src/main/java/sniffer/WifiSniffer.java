package sniffer;

import org.pcap4j.core.*;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.packet.*;

import java.io.File;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

public class WifiSniffer {

    private static final AtomicLong total = new AtomicLong();
    private static final AtomicLong bytes = new AtomicLong();
    private static final Map<String, AtomicLong> protoCount = new ConcurrentHashMap<>();

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || "--cli".equalsIgnoreCase(args[0])) {
          WifiSnifferUI.launch();
            return;
        }

        // CLI mode: [--cli] [interfaceIndex|auto] [bpfFilter] [outputFile]
        int offset = "--cli".equalsIgnoreCase(args[0]) ? 1 : 0;
        String ifArg  = args.length > offset ? args[offset] : "auto";
        String filter = args.length > offset + 1 ? args[offset + 1] : "";
        String outFile = args.length > offset + 2 ? args[offset + 2] : "capture.pcap";

        configureWindowsNpcapPath();

        List<PcapNetworkInterface> devs;
        try {
            devs = Pcaps.findAllDevs();
        } catch (UnsatisfiedLinkError e) {
            System.err.println("Failed to load native packet capture library (wpcap.dll).");
            System.err.println("Install Npcap from https://npcap.com/ (enable 'Install Npcap in WinPcap API-compatible Mode') and restart.");
            return;
        }
        if (devs == null || devs.isEmpty()) {
            System.err.println("No interfaces found. Is Npcap/libpcap installed and are you running as admin/root?");
            return;
        }

        System.out.println("Available interfaces:");
        for (int i = 0; i < devs.size(); i++) {
            PcapNetworkInterface d = devs.get(i);
            System.out.printf("  [%d] %s | %s | %s%n", i, d.getName(),
                    d.getDescription() == null ? "-" : d.getDescription(),
                    d.getAddresses());
        }

        PcapNetworkInterface nif = ifArg.equalsIgnoreCase("auto")
                ? autoDetectWifi(devs)
                : devs.get(Integer.parseInt(ifArg));

        if (nif == null) {
            System.err.println("Wi-Fi interface not auto-detected. Re-run with the index, e.g. java -jar wifi-sniffer.jar 3");
            return;
        }
        System.out.println("\nUsing: " + nif.getName() + " (" + nif.getDescription() + ")");

        final int snaplen = 65536;
        final int timeoutMs = 50;
        final PcapHandle handle = nif.openLive(snaplen, PromiscuousMode.PROMISCUOUS, timeoutMs);

        if (!filter.isBlank()) {
            handle.setFilter(filter, BpfProgram.BpfCompileMode.OPTIMIZE);
            System.out.println("Filter: " + filter);
        }

        final PcapDumper dumper = handle.dumpOpen(outFile);
        System.out.println("Saving to: " + outFile);
        System.out.println("Press Ctrl+C to stop.\n");

        ScheduledExecutorService stats = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r); t.setDaemon(true); return t;
        });
        stats.scheduleAtFixedRate(() ->
                        System.out.printf("--- stats: %d packets, %d bytes ---%n", total.get(), bytes.get()),
                10, 10, TimeUnit.SECONDS);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try { handle.breakLoop(); } catch (Exception ignored) {}
            try { Thread.sleep(200); } catch (InterruptedException ignored) {}
            try { dumper.close(); } catch (Exception ignored) {}
            try { handle.close(); } catch (Exception ignored) {}
            System.out.println("\n===== Summary =====");
            System.out.println("Packets: " + total.get() + ", Bytes: " + bytes.get());
            protoCount.forEach((k, v) -> System.out.println("  " + k + ": " + v.get()));
        }));

        PacketListener listener = packet -> {
            total.incrementAndGet();
            bytes.addAndGet(packet.length());
            try {
                dumper.dump(packet, handle.getTimestamp());
            } catch (Exception e) {
                System.err.println("Dump error: " + e.getMessage());
            }
            print(packet, handle.getTimestamp());
        };

        try {
            handle.loop(-1, listener);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static PcapNetworkInterface autoDetectWifi(List<PcapNetworkInterface> devs) {
        for (PcapNetworkInterface d : devs) {
            String name = d.getName().toLowerCase();
            String desc = d.getDescription() == null ? "" : d.getDescription().toLowerCase();
            boolean wifi = desc.contains("wi-fi") || desc.contains("wifi")
                    || desc.contains("wireless") || desc.contains("802.11")
                    || name.startsWith("wlan") || name.startsWith("wlp") || name.startsWith("wlo");
            boolean virtual = desc.contains("virtual") || desc.contains("loopback")
                    || desc.contains("bluetooth") || desc.contains("vmware") || desc.contains("hyper-v");
            if (wifi && !virtual && !d.getAddresses().isEmpty()) return d;
        }
        return null;
    }

    private static void print(Packet packet, java.sql.Timestamp ts) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("[%tT.%<tL] %5d B ", ts, packet.length()));

        if (packet.contains(ArpPacket.class)) {
            ArpPacket.ArpHeader a = packet.get(ArpPacket.class).getHeader();
            count("ARP");
            sb.append("ARP ").append(a.getOperation()).append(' ')
                    .append(a.getSrcProtocolAddr()).append(" -> ").append(a.getDstProtocolAddr());
            System.out.println(sb);
            return;
        }

        String src = "?", dst = "?", l3 = "OTHER";
        if (packet.contains(IpV4Packet.class)) {
            IpV4Packet.IpV4Header h = packet.get(IpV4Packet.class).getHeader();
            src = h.getSrcAddr().getHostAddress();
            dst = h.getDstAddr().getHostAddress();
            l3 = "IPv4";
        } else if (packet.contains(IpV6Packet.class)) {
            IpV6Packet.IpV6Header h = packet.get(IpV6Packet.class).getHeader();
            src = h.getSrcAddr().getHostAddress();
            dst = h.getDstAddr().getHostAddress();
            l3 = "IPv6";
        } else {
            count("OTHER");
            sb.append("Non-IP frame");
            if (packet.contains(EthernetPacket.class)) {
                EthernetPacket.EthernetHeader e = packet.get(EthernetPacket.class).getHeader();
                sb.append(" ").append(e.getSrcAddr()).append(" -> ").append(e.getDstAddr())
                        .append(" type=").append(e.getType());
            }
            System.out.println(sb);
            return;
        }

        if (packet.contains(TcpPacket.class)) {
            TcpPacket.TcpHeader t = packet.get(TcpPacket.class).getHeader();
            String flags = (t.getSyn() ? "S" : "") + (t.getAck() ? "A" : "") + (t.getFin() ? "F" : "")
                    + (t.getRst() ? "R" : "") + (t.getPsh() ? "P" : "");
            count("TCP");
            sb.append(l3).append(" TCP ").append(src).append(':').append(t.getSrcPort().valueAsInt())
                    .append(" -> ").append(dst).append(':').append(t.getDstPort().valueAsInt())
                    .append(" [").append(flags).append("]");
            int port = Math.min(t.getSrcPort().valueAsInt(), t.getDstPort().valueAsInt());
            if (t.getDstPort().valueAsInt() == 443 || t.getSrcPort().valueAsInt() == 443) sb.append(" (HTTPS/TLS)");
            else if (t.getDstPort().valueAsInt() == 80 || t.getSrcPort().valueAsInt() == 80) sb.append(" (HTTP)");
        } else if (packet.contains(UdpPacket.class)) {
            UdpPacket.UdpHeader u = packet.get(UdpPacket.class).getHeader();
            count("UDP");
            sb.append(l3).append(" UDP ").append(src).append(':').append(u.getSrcPort().valueAsInt())
                    .append(" -> ").append(dst).append(':').append(u.getDstPort().valueAsInt());
            if (packet.contains(DnsPacket.class)) {
                DnsPacket dns = packet.get(DnsPacket.class);
                count("DNS");
                for (DnsQuestion q : dns.getHeader().getQuestions()) {
                    sb.append(" DNS ").append(q.getQName()).append(' ').append(q.getQType());
                }
            }
        } else if (packet.contains(IcmpV4CommonPacket.class)) {
            count("ICMPv4");
            sb.append(l3).append(" ICMP ").append(src).append(" -> ").append(dst);
        } else {
            count(l3);
            sb.append(l3).append(' ').append(src).append(" -> ").append(dst);
        }
        System.out.println(sb);
    }

    private static void configureWindowsNpcapPath() {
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

    private static void count(String proto) {
        protoCount.computeIfAbsent(proto, k -> new AtomicLong()).incrementAndGet();
    }
}