package sniffer;

/**
 * Immutable model representing a captured and decoded packet for the Swing UI.
 */
public final class SniffedPacket {

    private final long number;
    private final String timestamp;
    private final String protocol;
    private final String source;
    private final String destination;
    private final int length;
    private final String info;
    private final String details;
    private final byte[] rawBytes;

    public SniffedPacket(
            long number,
            String timestamp,
            String protocol,
            String source,
            String destination,
            int length,
            String info,
            String details,
            byte[] rawBytes
    ) {
        this.number = number;
        this.timestamp = timestamp;
        this.protocol = protocol;
        this.source = source;
        this.destination = destination;
        this.length = length;
        this.info = info;
        this.details = details;
        this.rawBytes = rawBytes;
    }

    public long getNumber() {
        return number;
    }

    public String getTimestamp() {
        return timestamp;
    }

    public String getProtocol() {
        return protocol;
    }

    public String getSource() {
        return source;
    }

    public String getDestination() {
        return destination;
    }

    public int getLength() {
        return length;
    }

    public String getInfo() {
        return info;
    }

    public String getDetails() {
        return details;
    }

    public byte[] getRawBytes() {
        return rawBytes;
    }

    public boolean matchesQuery(String query) {
        if (query == null || query.isBlank()) {
            return true;
        }
        String q = query.trim().toLowerCase();
        return protocol.toLowerCase().contains(q)
                || source.toLowerCase().contains(q)
                || destination.toLowerCase().contains(q)
                || info.toLowerCase().contains(q);
    }
}
