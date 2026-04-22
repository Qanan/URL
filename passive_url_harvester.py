"""
Passive URL Harvester - Burp Suite Extension
=============================================
Passively collects in-scope URLs from HTML and JavaScript responses.
Resolves relative/partial paths against the in-scope HTTPS base domain.
Deduplicates results and displays them in a dedicated Burp tab.

Install: Extender > Extensions > Add > Extension Type: Python > Select this file
Requires: Jython 2.7 standalone JAR configured in Burp's Python environment
"""

from burp import IBurpExtender, ITab, IScannerListener, IHttpListener
from javax.swing import (
    JPanel, JScrollPane, JTextArea, JButton, JLabel,
    JSplitPane, JTextField, BorderFactory, SwingUtilities, JCheckBox, Box
)
from javax.swing.border import EmptyBorder
from java.awt import BorderLayout, FlowLayout, Color, Font, Dimension, GridBagLayout, GridBagConstraints, Insets
from java.awt.datatransfer import StringSelection
from java.awt import Toolkit
import re
import threading


# ---------------------------------------------------------------------------
# Font / asset extensions to ignore
# ---------------------------------------------------------------------------
IGNORE_EXTENSIONS = {
    '.woff', '.woff2', '.ttf', '.eot', '.otf',   # fonts
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.avif',  # images
    '.mp4', '.mp3', '.webm', '.ogg', '.wav',       # media
    '.pdf', '.zip', '.tar', '.gz',                 # archives/docs
    '.map',                                        # source maps
}

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------
# Matches href, src, action, url(...), import "...", fetch("..."), axios(...)
# Also matches bare /path style strings in JS
URL_PATTERNS = [
    # HTML attributes: href="...", src="...", action="..."
    re.compile(r'''(?:href|src|action|data-src|data-href)\s*=\s*["']([^"'#\s]{2,})["']''', re.IGNORECASE),
    # CSS / JS url(...) and url("...")
    re.compile(r'''url\(\s*["']?([^"')#\s]{2,})["']?\s*\)''', re.IGNORECASE),
    # JS fetch / axios / XMLHttpRequest strings
    re.compile(r'''(?:fetch|axios(?:\.\w+)?|XMLHttpRequest|open)\s*\(\s*["']([^"'#\s]{2,})["']''', re.IGNORECASE),
    # JS import / require
    re.compile(r'''(?:import\s+.*?\s+from|require)\s*\(\s*["']([^"'#\s]{2,})["']\s*\)''', re.IGNORECASE),
    # Generic quoted strings that look like paths (start with / or ./)
    re.compile(r'''["'](\/{1,2}[^"'#\s?]{2,}|\.{1,2}\/[^"'#\s?]{2,})["']'''),
    # Full http/https URLs anywhere in the response
    re.compile(r'''https?://[^\s"'<>\])}{,;]{4,}''', re.IGNORECASE),
]

IGNORED_SCHEMES = {'javascript:', 'mailto:', 'tel:', 'data:', '#', 'about:'}


def should_ignore(url):
    """Return True if this URL should be filtered out."""
    low = url.lower()
    # Ignore non-http schemes
    for scheme in IGNORED_SCHEMES:
        if low.startswith(scheme):
            return True
    # Ignore font / image / media extensions
    for ext in IGNORE_EXTENSIONS:
        if low.split('?')[0].split('#')[0].endswith(ext):
            return True
    return False


def resolve_url(raw, base_scheme, base_host):
    """
    Resolve a raw extracted string to a full URL.
    Returns None if it cannot be resolved meaningfully.
    """
    raw = raw.strip().rstrip('.,;')
    if not raw or len(raw) < 2:
        return None
    if should_ignore(raw):
        return None

    # Already a full URL
    if re.match(r'^https?://', raw, re.IGNORECASE):
        return raw.split('#')[0]  # strip fragments

    # Protocol-relative  //example.com/path
    if raw.startswith('//'):
        return 'https:' + raw.split('#')[0]

    # Absolute path on same host
    if raw.startswith('/'):
        return '{}://{}{}'.format(base_scheme, base_host, raw.split('#')[0])

    # Relative path — resolve from root (simple heuristic; Burp gives us the full path if needed)
    if raw.startswith('./') or raw.startswith('../'):
        # Strip leading ./ — more complex traversal is uncommon in recon use cases
        clean = re.sub(r'^(\.\./)+', '', raw).lstrip('./')
        return '{}://{}/{}'.format(base_scheme, base_host, clean.split('#')[0])

    # Bare word with no scheme or slash — skip (likely a variable name or filename fragment)
    return None


# ---------------------------------------------------------------------------
# Main extension class
# ---------------------------------------------------------------------------
class BurpExtender(IBurpExtender, ITab, IHttpListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Passive URL Harvester")

        self._lock = threading.Lock()
        self._seen_urls = set()

        self._build_ui()

        callbacks.addSuiteTab(self)
        callbacks.registerHttpListener(self)

        print("[Passive URL Harvester] Extension loaded successfully.")
        print("[Passive URL Harvester] Listening for in-scope responses...")

    # ------------------------------------------------------------------
    # ITab
    # ------------------------------------------------------------------
    def getTabCaption(self):
        return "URL Harvester"

    def getUiComponent(self):
        return self._panel

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self):
        self._panel = JPanel(BorderLayout(0, 0))
        self._panel.setBackground(Color(0x1e, 0x1e, 0x2e))

        # ---- Top toolbar ----
        toolbar = JPanel(FlowLayout(FlowLayout.LEFT, 8, 8))
        toolbar.setBackground(Color(0x18, 0x18, 0x28))
        toolbar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Color(0x44, 0x44, 0x66)))

        title_lbl = JLabel("\u26f3  Passive URL Harvester")
        title_lbl.setForeground(Color(0xc0, 0xd0, 0xff))
        title_lbl.setFont(Font("Monospaced", Font.BOLD, 13))
        toolbar.add(title_lbl)

        self._count_label = JLabel("  |  0 unique URLs")
        self._count_label.setForeground(Color(0x88, 0x99, 0xcc))
        self._count_label.setFont(Font("Monospaced", Font.PLAIN, 12))
        toolbar.add(self._count_label)

        # Spacer
        spacer = Box.createHorizontalStrut(20)
        toolbar.add(spacer)

        # Filter checkbox
        self._filter_js = JCheckBox("JS only")
        self._filter_js.setForeground(Color(0xaa, 0xbb, 0xdd))
        self._filter_js.setBackground(Color(0x18, 0x18, 0x28))
        self._filter_js.setFont(Font("Monospaced", Font.PLAIN, 11))
        toolbar.add(self._filter_js)

        self._filter_html = JCheckBox("HTML only")
        self._filter_html.setForeground(Color(0xaa, 0xbb, 0xdd))
        self._filter_html.setBackground(Color(0x18, 0x18, 0x28))
        self._filter_html.setFont(Font("Monospaced", Font.PLAIN, 11))
        toolbar.add(self._filter_html)

        # Search box
        search_lbl = JLabel("  Filter:")
        search_lbl.setForeground(Color(0x88, 0x99, 0xcc))
        search_lbl.setFont(Font("Monospaced", Font.PLAIN, 11))
        toolbar.add(search_lbl)

        self._search_field = JTextField(20)
        self._search_field.setBackground(Color(0x2a, 0x2a, 0x3e))
        self._search_field.setForeground(Color(0xdd, 0xee, 0xff))
        self._search_field.setCaretColor(Color(0xdd, 0xee, 0xff))
        self._search_field.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._search_field.setBorder(BorderFactory.createLineBorder(Color(0x44, 0x44, 0x66)))
        toolbar.add(self._search_field)

        filter_btn = JButton("Apply")
        filter_btn.setBackground(Color(0x33, 0x44, 0x88))
        filter_btn.setForeground(Color(0xdd, 0xee, 0xff))
        filter_btn.setFont(Font("Monospaced", Font.BOLD, 11))
        filter_btn.setFocusPainted(False)
        filter_btn.addActionListener(lambda e: self._apply_filter())
        toolbar.add(filter_btn)

        copy_btn = JButton("Copy All")
        copy_btn.setBackground(Color(0x22, 0x55, 0x44))
        copy_btn.setForeground(Color(0xdd, 0xff, 0xee))
        copy_btn.setFont(Font("Monospaced", Font.BOLD, 11))
        copy_btn.setFocusPainted(False)
        copy_btn.addActionListener(lambda e: self._copy_all())
        toolbar.add(copy_btn)

        clear_btn = JButton("Clear")
        clear_btn.setBackground(Color(0x55, 0x22, 0x22))
        clear_btn.setForeground(Color(0xff, 0xdd, 0xdd))
        clear_btn.setFont(Font("Monospaced", Font.BOLD, 11))
        clear_btn.setFocusPainted(False)
        clear_btn.addActionListener(lambda e: self._clear())
        toolbar.add(clear_btn)

        self._panel.add(toolbar, BorderLayout.NORTH)

        # ---- Main text area ----
        self._text_area = JTextArea()
        self._text_area.setEditable(False)
        self._text_area.setBackground(Color(0x12, 0x12, 0x1e))
        self._text_area.setForeground(Color(0x88, 0xff, 0xcc))
        self._text_area.setCaretColor(Color(0x88, 0xff, 0xcc))
        self._text_area.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._text_area.setBorder(EmptyBorder(8, 12, 8, 12))
        self._text_area.setLineWrap(False)
        self._text_area.setText("# Waiting for in-scope HTTPS responses...\n# URLs will appear here as they are discovered.\n")

        scroll = JScrollPane(self._text_area)
        scroll.setBorder(BorderFactory.createLineBorder(Color(0x33, 0x33, 0x55)))
        self._panel.add(scroll, BorderLayout.CENTER)

        # ---- Status bar ----
        self._status_bar = JLabel("  Ready — passive scanning active")
        self._status_bar.setForeground(Color(0x66, 0x77, 0x99))
        self._status_bar.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._status_bar.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Color(0x33, 0x33, 0x55)))
        self._status_bar.setBackground(Color(0x14, 0x14, 0x22))
        self._status_bar.setOpaque(True)
        status_panel = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        status_panel.setBackground(Color(0x14, 0x14, 0x22))
        status_panel.add(self._status_bar)
        self._panel.add(status_panel, BorderLayout.SOUTH)

        # Internal full URL list (for filter/redraw)
        self._all_urls = []   # list of (url, source_type) where source_type = 'js' or 'html'

    # ------------------------------------------------------------------
    # IHttpListener
    # ------------------------------------------------------------------
    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest:
            return

        # Only process in-scope requests
        url_obj = self._helpers.analyzeRequest(messageInfo).getUrl()
        if not self._callbacks.isInScope(url_obj):
            return

        # Only care about HTTP responses
        response = messageInfo.getResponse()
        if response is None:
            return

        analyzed = self._helpers.analyzeResponse(response)
        headers = analyzed.getHeaders()
        content_type = ''
        for h in headers:
            if h.lower().startswith('content-type:'):
                content_type = h.lower()
                break

        # Determine if this is JS or HTML
        is_js   = 'javascript' in content_type or 'ecmascript' in content_type
        is_html = 'html' in content_type

        if not is_js and not is_html:
            return

        source_type = 'js' if is_js else 'html'

        # Extract base domain for relative URL resolution
        base_scheme = 'https'  # always upgrade to https
        base_host   = url_obj.getHost()
        port = url_obj.getPort()
        if port != -1 and port != 443 and port != 80:
            base_host = '{}:{}'.format(base_host, port)

        # Decode body
        body_offset = analyzed.getBodyOffset()
        body_bytes  = response[body_offset:]
        try:
            body = self._helpers.bytesToString(body_bytes)
        except Exception:
            return

        # Extract URLs
        found = set()
        for pattern in URL_PATTERNS:
            for match in pattern.finditer(body):
                raw = match.group(1) if match.lastindex else match.group(0)
                resolved = resolve_url(raw, base_scheme, base_host)
                if resolved:
                    found.add((resolved, source_type))

        if not found:
            return

        # Deduplicate and update UI
        new_urls = []
        with self._lock:
            for url, src in found:
                if url not in self._seen_urls:
                    self._seen_urls.add(url)
                    self._all_urls.append((url, src))
                    new_urls.append((url, src))

        if new_urls:
            SwingUtilities.invokeLater(lambda: self._append_urls(new_urls))

    # ------------------------------------------------------------------
    # UI helpers
    # ------------------------------------------------------------------
    def _append_urls(self, new_urls):
        current = self._text_area.getText()
        if current.startswith('#'):
            self._text_area.setText('')

        buf = []
        for url, src in sorted(new_urls, key=lambda x: x[0]):
            buf.append(url)

        self._text_area.append('\n'.join(buf) + '\n')
        total = len(self._all_urls)
        self._count_label.setText('  |  {} unique URLs'.format(total))
        self._status_bar.setText('  Last discovered: {}'.format(new_urls[-1][0][:80]))

    def _apply_filter(self):
        """Redraw the text area with filter applied."""
        keyword = self._search_field.getText().strip().lower()
        js_only   = self._filter_js.isSelected()
        html_only = self._filter_html.isSelected()

        with self._lock:
            urls = list(self._all_urls)

        filtered = []
        for url, src in urls:
            if js_only and src != 'js':
                continue
            if html_only and src != 'html':
                continue
            if keyword and keyword not in url.lower():
                continue
            filtered.append(url)

        filtered.sort()
        self._text_area.setText('\n'.join(filtered) + ('\n' if filtered else ''))
        self._status_bar.setText('  Filter applied: {} / {} URLs shown'.format(len(filtered), len(urls)))

    def _copy_all(self):
        content = self._text_area.getText()
        sel = StringSelection(content)
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, None)
        self._status_bar.setText('  Copied {} characters to clipboard'.format(len(content)))

    def _clear(self):
        with self._lock:
            self._seen_urls.clear()
            self._all_urls = []
        self._text_area.setText('# Cleared. Waiting for new in-scope responses...\n')
        self._count_label.setText('  |  0 unique URLs')
        self._status_bar.setText('  Cleared.')
