package sniffer;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.border.EmptyBorder;
import javax.swing.plaf.basic.BasicScrollBarUI;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.LayoutManager;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.Map;

/**
 * Color palette and lightweight custom-painted Swing components for a clean dark UI.
 */
public final class UiTheme {

    public static final Color BG_APP = new Color(19, 27, 43);
    public static final Color BG_CARD = new Color(47, 74, 99);
    public static final Color BG_SURFACE = new Color(91, 145, 163);
    public static final Color BG_INPUT = new Color(15, 23, 42);
    public static final Color BG_ROW_ALT = new Color(20, 29, 47);
    public static final Color BG_ROW_SEL = new Color(29, 53, 109);
    public static final Color BORDER = new Color(51, 65, 85);

    public static final Color TEXT_MAIN = new Color(248, 250, 252);
    public static final Color TEXT_MUTED = new Color(148, 163, 184);
    public static final Color ACCENT = new Color(56, 189, 248);
    public static final Color GREEN = new Color(207, 234, 224);
    public static final Color RED = new Color(194, 62, 115);
    public static final Color AMBER = new Color(237, 247, 189);

    public static final Font FONT_TITLE = new Font("Segoe UI", Font.BOLD, 18);
    public static final Font FONT_UI = new Font("Segoe UI", Font.PLAIN, 13);
    public static final Font FONT_UI_BOLD = new Font("Segoe UI", Font.BOLD, 13);
    public static final Font FONT_SMALL = new Font("Segoe UI", Font.BOLD, 11);
    public static final Font FONT_MONO = new Font("Consolas", Font.PLAIN, 12);

    private static final Map<String, Color> PROTOCOL_COLORS = Map.of(
            "TCP", new Color(2, 132, 199),
            "UDP", new Color(18, 52, 88),
            "DNS", new Color(13, 148, 136),
            "HTTP", new Color(25, 67, 80),
            "ARP", new Color(255, 136, 130),
            "ICMP", new Color(255, 194, 180),
            "IPv4", new Color(71, 85, 105),
            "IPv6", new Color(79, 70, 229)
    );

    private UiTheme() {
    }

    public static Color protocolColor(String protocol) {
        return PROTOCOL_COLORS.getOrDefault(protocol, new Color(71, 85, 105));
    }

    public static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double val = bytes / 1024.0;
        int idx = 0;
        while (val >= 1024.0 && idx < units.length - 1) {
            val /= 1024.0;
            idx++;
        }
        return String.format("%.2f %s", val, units[idx]);
    }

    public static class RoundedCard extends JPanel {
        private final int radius;
        private final Color fillColor;
        private final Color borderColor;

        public RoundedCard(LayoutManager layout, int radius, Color fillColor, Color borderColor) {
            super(layout);
            this.radius = radius;
            this.fillColor = fillColor;
            this.borderColor = borderColor;
            setOpaque(false);
        }

        public RoundedCard(LayoutManager layout) {
            this(layout, 12, BG_CARD, BORDER);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(fillColor);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, radius, radius);
            g2.setColor(borderColor);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, radius, radius);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    public static class PillButton extends JButton {
        private Color baseColor;
        private Color hoverColor;
        private boolean hovered = false;

        public PillButton(String text, Color baseColor, Color textColor) {
            super(text);
            this.baseColor = baseColor;
            this.hoverColor = baseColor.brighter();
            setForeground(textColor);
            setFont(FONT_UI_BOLD);
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setBorder(new EmptyBorder(7, 14, 7, 14));

            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent e) {
                    hovered = true;
                    repaint();
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    hovered = false;
                    repaint();
                }
            });
        }

        public void setColors(Color baseColor, Color textColor) {
            this.baseColor = baseColor;
            this.hoverColor = baseColor.brighter();
            setForeground(textColor);
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Color fill = !isEnabled() ? BG_SURFACE : (hovered ? hoverColor : baseColor);
            g2.setColor(fill);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    public static class PillBadge extends JLabel {
        private Color pillColor;

        public PillBadge(String text, Color pillColor, Color textColor) {
            super(text);
            this.pillColor = pillColor;
            setForeground(textColor);
            setFont(FONT_SMALL);
            setOpaque(false);
            setBorder(new EmptyBorder(3, 10, 3, 10));
        }

        public void updateBadge(String text, Color pillColor, Color textColor) {
            setText(text);
            this.pillColor = pillColor;
            setForeground(textColor);
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(pillColor);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), getHeight(), getHeight());
            g2.dispose();
            super.paintComponent(g);
        }
    }

    public static class StyledTextField extends JTextField {
        private final String placeholder;

        public StyledTextField(String placeholder, int columns) {
            super(columns);
            this.placeholder = placeholder;
            setBackground(BG_INPUT);
            setForeground(TEXT_MAIN);
            setCaretColor(ACCENT);
            setFont(FONT_UI);
            setOpaque(false);
            setBorder(new EmptyBorder(6, 10, 6, 10));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(BG_INPUT);
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
            g2.setColor(isFocusOwner() ? ACCENT : BORDER);
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
            g2.dispose();
            super.paintComponent(g);

            if (getText().isEmpty() && placeholder != null) {
                Graphics2D gHint = (Graphics2D) g.create();
                gHint.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                gHint.setColor(TEXT_MUTED);
                gHint.setFont(FONT_UI);
                Insets ins = getInsets();
                FontMetrics fm = gHint.getFontMetrics();
                int y = (getHeight() - fm.getHeight()) / 2 + fm.getAscent();
                gHint.drawString(placeholder, ins.left, y);
                gHint.dispose();
            }
        }
    }

    public static void styleScrollPane(JScrollPane scrollPane) {
        scrollPane.setBorder(BorderFactory.createLineBorder(BORDER, 1));
        scrollPane.getViewport().setBackground(BG_CARD);
        scrollPane.setBackground(BG_CARD);
        scrollPane.getVerticalScrollBar().setUI(new DarkScrollBarUI());
        scrollPane.getHorizontalScrollBar().setUI(new DarkScrollBarUI());
    }

    private static class DarkScrollBarUI extends BasicScrollBarUI {
        @Override
        protected void configureScrollBarColors() {
            this.thumbColor = new Color(71, 85, 105);
            this.trackColor = BG_INPUT;
        }

        @Override
        protected JButton createDecreaseButton(int orientation) {
            return zeroButton();
        }

        @Override
        protected JButton createIncreaseButton(int orientation) {
            return zeroButton();
        }

        private static JButton zeroButton() {
            JButton btn = new JButton();
            btn.setPreferredSize(new Dimension(0, 0));
            return btn;
        }
    }
}
