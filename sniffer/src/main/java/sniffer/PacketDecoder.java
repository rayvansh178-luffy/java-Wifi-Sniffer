package sniffer;

import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.DnsPacket;
import org.pcap4j.packet.DnsQuestion;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Decodes Pcap4J packets into structured {@link SniffedPacket} instances and hex dumps.
 */
public final class PacketDecoder {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS")
            .withZone(ZoneId.systemDefault());

    private PacketDecoder() {
    }

    public static SniffedPacket decode(long packetNo, Packet packet, Timestamp ts) {
        Instant instant = (ts != null) ? ts.toInstant() : Instant.now();
        String timeStr = TIME_FMT.format(instant);

        String proto = "OTHER";
        String src = "Unknown";
        String dst = "Unknown";
        String info = "";

        StringBuilder details = new StringBuilder();
        details.append("Packet #").append(packetNo)
                .append("  |  Time: ").append(timeStr)
                .append("  |  Length: ").append(packet.length()).append(" bytes\n");

        if (packet.contains(ArpPacket.class)) {
            ArpPacket arp = packet.get(ArpPacket.class);
            ArpPacket.ArpHeader a = arp.getHeader();
            proto = "ARP";
            src = a.getSrcProtocolAddr().getHostAddress();
            dst = a.getDstProtocolAddr().getHostAddress();
            info = a.getOperation().name() + " (MAC " + a.getSrcHardwareAddr() + ")";
            details.append("Layer 2/3 [ARP]: ").append(a.getOperation())
                    .append("  ").append(src).append(" -> ").append(dst)
                    .append("  Sender MAC=").append(a.getSrcHardwareAddr()).append("\n");
            return new SniffedPacket(packetNo, timeStr, proto, src, dst, packet.length(), info,
                    details.toString(), packet.getRawData());
        }

        String l3 = "OTHER";
        if (packet.contains(IpV4Packet.class)) {
            IpV4Packet.IpV4Header h = packet.get(IpV4Packet.class).getHeader();
            src = h.getSrcAddr().getHostAddress();
            dst = h.getDstAddr().getHostAddress();
            l3 = "IPv4";
            proto = "IPv4";
            info = "TTL=" + h.getTtlAsInt();
            details.append("Layer 3 [IPv4]: ").append(src).append(" -> ").append(dst)
                    .append("  TTL=").append(h.getTtlAsInt())
                    .append("  Protocol=").append(h.getProtocol().name()).append("\n");
        } else if (packet.contains(IpV6Packet.class)) {
            IpV6Packet.IpV6Header h = packet.get(IpV6Packet.class).getHeader();
            src = h.getSrcAddr().getHostAddress();
            dst = h.getDstAddr().getHostAddress();
            l3 = "IPv6";
            proto = "IPv6";
            details.append("Layer 3 [IPv6]: ").append(src).append(" -> ").append(dst)
                    .append("  NextHeader=").append(h.getNextHeader().name()).append("\n");
        } else if (packet.contains(EthernetPacket.class)) {
            EthernetPacket.EthernetHeader e = packet.get(EthernetPacket.class).getHeader();
            src = e.getSrcAddr().toString();
            dst = e.getDstAddr().toString();
            info = "Non-IP frame type=" + e.getType();
            details.append("Layer 2 [Ethernet]: ").append(src).append(" -> ").append(dst)
                    .append("  EtherType=").append(e.getType()).append("\n");
            return new SniffedPacket(packetNo, timeStr, proto, src, dst, packet.length(), info,
                    details.toString(), packet.getRawData());
        }

        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);
            TcpPacket.TcpHeader t = tcp.getHeader();
            int sp = t.getSrcPort().valueAsInt();
            int dp = t.getDstPort().valueAsInt();
            src = src + ":" + sp;
            dst = dst + ":" + dp;
            proto = "TCP";

            String flags = tcpFlags(t);
            info = l3 + " [" + flags + "] seq=" + t.getSequenceNumberAsLong();
            details.append("Layer 4 [TCP]: ").append(sp).append(" -> ").append(dp)
                    .append("  Flags=[").append(flags).append("]")
                    .append("  Seq=").append(t.getSequenceNumberAsLong())
                    .append("  Ack=").append(t.getAcknowledgmentNumberAsLong()).append("\n");

            String http = httpPreview(tcp);
            if (!http.isEmpty()) {
                proto = "HTTP";
                info = http;
                details.append("Layer 7 [HTTP]: ").append(http).append("\n");
            } else if (sp == 443 || dp == 443) {
                info = "HTTPS/TLS  " + info;
            } else if (sp == 80 || dp == 80) {
                info = "HTTP  " + info;
            }
        } else if (packet.contains(UdpPacket.class)) {
            UdpPacket udp = packet.get(UdpPacket.class);
            UdpPacket.UdpHeader u = udp.getHeader();
            int sp = u.getSrcPort().valueAsInt();
            int dp = u.getDstPort().valueAsInt();
            src = src + ":" + sp;
            dst = dst + ":" + dp;
            proto = "UDP";
            info = l3 + " len=" + u.getLengthAsInt();
            details.append("Layer 4 [UDP]: ").append(sp).append(" -> ").append(dp)
                    .append("  Length=").append(u.getLengthAsInt()).append("\n");

            if (packet.contains(DnsPacket.class)) {
                DnsPacket dns = packet.get(DnsPacket.class);
                proto = "DNS";
                String kind = dns.getHeader().isResponse() ? "Response" : "Query";
                StringBuilder qBuilder = new StringBuilder();
                for (DnsQuestion q : dns.getHeader().getQuestions()) {
                    if (qBuilder.length() > 0) {
                        qBuilder.append(", ");
                    }
                    qBuilder.append(q.getQName().getName()).append(" (").append(q.getQType().name()).append(")");
                }
                info = kind + (qBuilder.length() > 0 ? ": " + qBuilder : "");
                details.append("Layer 7 [DNS]: ").append(info).append("\n");
            }
        } else if (packet.contains(IcmpV4CommonPacket.class)) {
            IcmpV4CommonPacket icmp = packet.get(IcmpV4CommonPacket.class);
            proto = "ICMP";
            info = l3 + " " + icmp.getHeader().getType().name();
            details.append("Layer 4 [ICMP]: Type=").append(icmp.getHeader().getType().name()).append("\n");
        }

        return new SniffedPacket(packetNo, timeStr, proto, src, dst, packet.length(), info,
                details.toString(), packet.getRawData());
    }

    private static String tcpFlags(TcpPacket.TcpHeader t) {
        StringBuilder sb = new StringBuilder();
        if (t.getSyn()) sb.append("SYN ");
        if (t.getAck()) sb.append("ACK ");
        if (t.getFin()) sb.append("FIN ");
        if (t.getRst()) sb.append("RST ");
        if (t.getPsh()) sb.append("PSH ");
        if (t.getUrg()) sb.append("URG ");
        String result = sb.toString().trim();
        return result.isEmpty() ? "NONE" : result;
    }

    private static String httpPreview(TcpPacket tcp) {
        Packet payload = tcp.getPayload();
        if (payload == null) {
            return "";
        }
        byte[] data = payload.getRawData();
        if (data == null || data.length < 4) {
            return "";
        }
        StringBuilder line = new StringBuilder();
        for (int i = 0; i < Math.min(data.length, 120); i++) {
            char c = (char) (data[i] & 0xFF);
            if (c == '\r' || c == '\n') {
                break;
            }
            if (c < 32 || c > 126) {
                return "";
            }
            line.append(c);
        }
        String candidate = line.toString();
        String[] prefixes = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/"};
        for (String prefix : prefixes) {
            if (candidate.startsWith(prefix)) {
                return candidate;
            }
        }
        return "";
    }

    public static String formatHexDump(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) {
            return "(no payload bytes)";
        }
        int limit = Math.min(data.length, maxBytes);
        StringBuilder out = new StringBuilder();
        for (int offset = 0; offset < limit; offset += 16) {
            out.append(String.format("%04X  ", offset));
            StringBuilder ascii = new StringBuilder();
            for (int i = 0; i < 16; i++) {
                if (offset + i < limit) {
                    int b = data[offset + i] & 0xFF;
                    out.append(String.format("%02X ", b));
                    ascii.append((b >= 32 && b <= 126) ? (char) b : '.');
                } else {
                    out.append("   ");
                    ascii.append(' ');
                }
                if (i == 7) {
                    out.append(' ');
                }
            }
            out.append(" |").append(ascii).append("|\n");
        }
        if (data.length > limit) {
            out.append("... (").append(data.length - limit).append(" more bytes truncated)");
        }
        return out.toString();
    }
}
