# -*- coding: utf-8 -*-


from burp import IBurpExtender, IContextMenuFactory, ITab

from javax.swing import JMenuItem
from java.awt.event import ActionListener
from java.util import ArrayList
from java.io import PrintWriter

import sys
import os
import re
import inspect

# Add extension directory to path
try:
    _frame = inspect.currentframe()
    if _frame and hasattr(_frame, 'f_code'):
        ext_dir = os.path.dirname(os.path.abspath(_frame.f_code.co_filename))
    else:
        ext_dir = os.getcwd()
except:
    ext_dir = os.getcwd()

if ext_dir and ext_dir not in sys.path:
    sys.path.insert(0, ext_dir)

from ui.results_panel import ResultsPanel


# ==================== ENDPOINT PATTERNS ====================

ENDPOINT_PATTERNS = [
    re.compile(r'["\']((?:https?:)?//[^"\']+/api/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
    re.compile(r'["\'](/api/v?\d*/[a-zA-Z0-9/_-]{2,})["\']', re.IGNORECASE),
    re.compile(r'["\'](/v\d+/[a-zA-Z0-9/_-]{2,})["\']', re.IGNORECASE),
    re.compile(r'["\'](/rest/[a-zA-Z0-9/_-]{2,})["\']', re.IGNORECASE),
    re.compile(r'["\'](/graphql[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/oauth[0-9]*/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
    re.compile(r'["\'](/auth[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/login[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/logout[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/token[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/admin[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/dashboard[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/internal[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/debug[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/config[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/backup[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/private[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/upload[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/download[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/\.well-known/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
    re.compile(r'["\'](/idp/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
]

URL_PATTERNS = [
    re.compile(r'["\'](https?://[^\s"\'<>]{10,})["\']'),
    re.compile(r'["\'](wss?://[^\s"\'<>]{10,})["\']'),
    re.compile(r'["\'](sftp://[^\s"\'<>]{10,})["\']'),
    re.compile(r'(https?://[a-zA-Z0-9.-]+\.s3[a-zA-Z0-9.-]*\.amazonaws\.com[^\s"\'<>]*)'),
    re.compile(r'(https?://[a-zA-Z0-9.-]+\.blob\.core\.windows\.net[^\s"\'<>]*)'),
    re.compile(r'(https?://storage\.googleapis\.com/[^\s"\'<>]*)'),
]

SECRET_PATTERNS = [
    (re.compile(r'(AIza[0-9A-Za-z\-_]{35})'), "Google API Key"),
    (re.compile(r'(6L[0-9A-Za-z\-_]{38})'), "Google reCAPTCHA"),
    (re.compile(r'(ya29\.[0-9A-Za-z\-_]+)'), "Google OAuth Token"),
    (re.compile(r'(A[SK]IA[0-9A-Z]{16})'), "AWS Access Key"),
    (re.compile(r'(amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'), "AWS MWS Token"),
    (re.compile(r'(EAACEdEose0cBA[0-9A-Za-z]+)'), "Facebook Access Token"),
    (re.compile(r'(key-[0-9a-zA-Z]{32})'), "Mailgun API Key"),
    (re.compile(r'(SK[0-9a-fA-F]{32})'), "Twilio API Key"),
    (re.compile(r'(AC[a-zA-Z0-9_\-]{32})'), "Twilio Account SID"),
    (re.compile(r'(sk_live_[0-9a-zA-Z]{24,})'), "Stripe Live Key"),
    (re.compile(r'(ghp_[0-9a-zA-Z]{36})'), "GitHub PAT"),
    (re.compile(r'(xox[baprs]-[0-9a-zA-Z\-]{10,48})'), "Slack Token"),
    (re.compile(r'(basic\s+[a-zA-Z0-9=:_\+\/-]{20,})', re.IGNORECASE), "Basic Auth"),
    (re.compile(r'(bearer\s+[a-zA-Z0-9_\-\.=:_\+\/]{20,})', re.IGNORECASE), "Bearer Token"),
    (re.compile(r'(api[key|\s+]+[a-zA-Z0-9_\-]{20,})', re.IGNORECASE), "Generic API Key"),
    (re.compile(r'(-----BEGIN RSA PRIVATE KEY-----)'), "RSA Private Key"),
    (re.compile(r'(-----BEGIN DSA PRIVATE KEY-----)'), "DSA Private Key"),
    (re.compile(r'(-----BEGIN EC PRIVATE KEY-----)'), "EC Private Key"),
    (re.compile(r'(-----BEGIN PGP PRIVATE KEY BLOCK-----)'), "PGP Private Key"),
    (re.compile(r'(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.?[A-Za-z0-9_\-\.+/=]*)'), "JWT Token"),
    (re.compile(r'(mongodb(?:\+srv)?://[^\s"\'<>]+)'), "MongoDB Connection"),
    (re.compile(r'(postgres(?:ql)?://[^\s"\'<>]+)'), "PostgreSQL Connection"),
    (re.compile(r'(mysql://[^\s"\'<>]+)'), "MySQL Connection"),
    (re.compile(r'(?:password|passwd|pwd|token|secret|key)\s*[=:]\s*[\'"]?([a-zA-Z0-9_\-]{8,})[\'"]?', re.IGNORECASE), "Password/Secret/Token"),
    (re.compile(r'(?:api[_-]?key|access[_-]?token|secret[_-]?key)\s*[=:]\s*[\'"]?([a-zA-Z0-9_\-]{20,})[\'"]?', re.IGNORECASE), "API Key/Access Token"),
    (re.compile(r'[A-Z_]+(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|PWD)[A-Z_]*\s*=\s*[\'"]([a-zA-Z0-9_\-]{16,})[\'"]'), "Secret/Key Variable"),
    (re.compile(r'([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})'), "UUID"),
]

EMAIL_PATTERN = re.compile(r'([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,6})')

FILE_PATTERNS = re.compile(
    r'["\']([a-zA-Z0-9_/.-]+\.(?:sql|csv|xlsx|xls|json|xml|yaml|yml|txt|log|conf|config|cfg|ini|env|bak|backup|old|orig|copy|key|pem|crt|cer|p12|pfx|doc|docx|pdf|zip|tar|gz|rar|7z|sh|bat|ps1|py|rb|pl))["\']',
    re.IGNORECASE
)

NOISE_DOMAINS = {
    'www.w3.org', 'schemas.openxmlformats.org', 'schemas.microsoft.com',
    'purl.org', 'purl.oclc.org', 'openoffice.org', 'docs.oasis-open.org',
    'sheetjs.openxmlformats.org', 'ns.adobe.com', 'www.xml.org',
    'example.com', 'test.com', 'localhost', '127.0.0.1',
    'fusioncharts.com', 'jspdf.default.namespaceuri',
    'npmjs.org', 'registry.npmjs.org',
    'github.com/indutny', 'github.com/crypto-browserify',
    'jqwidgets.com', 'ag-grid.com',
}

NOISE_PATTERNS = [
    re.compile(r'^\.\.?/'),
    re.compile(r'^[a-z]{2}(-[a-z]{2})?\.js$'),
    re.compile(r'^[a-z]{2}(-[a-z]{2})?$'),
    re.compile(r'-xform$'),
    re.compile(r'^sha\d*$'),
    re.compile(r'^aes$|^des$|^md5$'),
    re.compile(r'^/[A-Z][a-z]+\s'),
    re.compile(r'^/[A-Z][a-z]+$'),
    re.compile(r'^\d+ \d+ R$'),
    re.compile(r'^xl/'),
    re.compile(r'^docProps/'),
    re.compile(r'^_rels/'),
    re.compile(r'^META-INF/'),
    re.compile(r'\.xml$'),
    re.compile(r'^worksheets/'),
    re.compile(r'^theme/'),
    re.compile(r'^webpack'),
    re.compile(r'^zone\.js$'),
    re.compile(r'^readable-stream/'),
    re.compile(r'^process/'),
    re.compile(r'^stream/'),
    re.compile(r'^buffer$'),
    re.compile(r'^events$'),
    re.compile(r'^util$'),
    re.compile(r'^path$'),
    re.compile(r'^\+'),
    re.compile(r'^\$\{'),
    re.compile(r'^#'),
    re.compile(r'^\?\ref='),
    re.compile(r'^/[a-z]$'),
    re.compile(r'^/[A-Z]$'),
    re.compile(r'^http://$'),
    re.compile(r'_ngcontent'),
]

NOISE_STRINGS = {
    'http://', 'https://', '/a', '/P', '/R', '/V', '/W',
    'zone.js', 'bn.js', 'hash.js', 'md5.js', 'sha.js', 'des.js',
    'asn1.js', 'declare.js', 'elliptic.js',
}


class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()

        callbacks.setExtensionName("JS Analyzer Extended")

        self._stdout = PrintWriter(callbacks.getStdout(), True)
        self._stderr = PrintWriter(callbacks.getStderr(), True)

        self.all_findings = []
        self.seen_values = set()

        self.panel = ResultsPanel(callbacks, self)

        callbacks.registerContextMenuFactory(self)
        callbacks.addSuiteTab(self)

    def _log(self, msg):
        self._stdout.println("[JS Analyzer] " + str(msg))

    def getTabCaption(self):
        return "JS Analyzer"

    def getUiComponent(self):
        return self.panel

    def createMenuItems(self, invocation):
        menu = ArrayList()
        try:
            messages = invocation.getSelectedMessages()
            if messages and len(messages) > 0:
                item = JMenuItem("Analyze JS with JS Analyzer")
                item.addActionListener(AnalyzeAction(self, invocation))
                menu.add(item)
        except Exception as e:
            self._log("Menu error: " + str(e))
        return menu

    def analyze_response(self, message_info):
        response = message_info.getResponse()
        if not response:
            return

        try:
            req_info = self._helpers.analyzeRequest(message_info)
            url = str(req_info.getUrl())
            source_name = url.split('/')[-1].split('?')[0] if '/' in url else url
            if len(source_name) > 40:
                source_name = source_name[:40] + "..."
        except:
            source_name = "Unknown"

        resp_info = self._helpers.analyzeResponse(response)
        body_offset = resp_info.getBodyOffset()
        body = self._helpers.bytesToString(response[body_offset:])

        if len(body) < 50:
            return

        new_findings = []

        for pattern in ENDPOINT_PATTERNS:
            for match in pattern.finditer(body):
                value = match.group(1).strip()
                if self._is_valid_endpoint(value):
                    finding = self._add_finding("endpoints", value, source_name)
                    if finding:
                        new_findings.append(finding)

        for pattern in URL_PATTERNS:
            for match in pattern.finditer(body):
                value = match.group(1).strip() if match.lastindex else match.group(0).strip()
                if self._is_valid_url(value):
                    finding = self._add_finding("urls", value, source_name)
                    if finding:
                        new_findings.append(finding)

        for pattern, secret_type in SECRET_PATTERNS:
            for match in pattern.finditer(body):
                value = match.group(1).strip()
                if self._is_valid_secret(value):
                    masked = value[:10] + "..." + value[-4:] if len(value) > 20 else value
                    display_value = "[%s] %s" % (secret_type, masked)
                    finding = self._add_finding("secrets", display_value, source_name)
                    if finding:
                        new_findings.append(finding)

        for match in EMAIL_PATTERN.finditer(body):
            value = match.group(1).strip()
            if self._is_valid_email(value):
                finding = self._add_finding("emails", value, source_name)
                if finding:
                    new_findings.append(finding)

        for match in FILE_PATTERNS.finditer(body):
            value = match.group(1).strip()
            if self._is_valid_file(value):
                finding = self._add_finding("files", value, source_name)
                if finding:
                    new_findings.append(finding)

        if new_findings:
            self.panel.add_findings(new_findings, source_name)

    def _add_finding(self, category, value, source):
        key = category + ":" + value
        if key in self.seen_values:
            return None
        self.seen_values.add(key)
        finding = {"category": category, "value": value, "source": source}
        self.all_findings.append(finding)
        return finding

    def _is_valid_endpoint(self, value):
        if not value or len(value) < 3:
            return False
        if value in NOISE_STRINGS:
            return False
        for pattern in NOISE_PATTERNS:
            if pattern.search(value):
                return False
        if not value.startswith('/'):
            return False
        parts = value.split('/')
        if len(parts) < 2 or all(len(p) < 2 for p in parts if p):
            return False
        return True

    def _is_valid_url(self, value):
        if not value or len(value) < 15:
            return False
        val_lower = value.lower()
        for domain in NOISE_DOMAINS:
            if domain in val_lower:
                return False
        if '{' in value or 'undefined' in val_lower or 'null' in val_lower:
            return False
        if val_lower.startswith('data:'):
            return False
        if any(val_lower.endswith(ext) for ext in ['.css', '.png', '.jpg', '.gif', '.svg', '.woff', '.ttf']):
            return False
        return True

    def _is_valid_secret(self, value):
        if not value or len(value) < 8:
            return False
        val_lower = value.lower()
        if any(x in val_lower for x in ['example', 'placeholder', 'your_', 'xxxx', 'test123', 'sample']):
            return False
        if re.match(r'^[0-]+$', value.replace('-', '')):
            return False
        return True

    def _is_valid_email(self, value):
        if not value or '@' not in value:
            return False
        val_lower = value.lower()
        domain = value.split('@')[-1].lower()
        if domain in {'example.com', 'test.com', 'domain.com', 'placeholder.com'}:
            return False
        if any(x in val_lower for x in ['example', 'test', 'placeholder', 'noreply']):
            return False
        return True

    def _is_valid_file(self, value):
        if not value or len(value) < 3:
            return False
        val_lower = value.lower()
        if any(x in val_lower for x in [
            'package.json', 'tsconfig.json', 'webpack', 'babel',
            'eslint', 'prettier', 'node_modules', '.min.',
            'polyfill', 'vendor', 'chunk', 'bundle'
        ]):
            return False
        if val_lower.endswith('.map'):
            return False
        if val_lower.endswith('.json') and len(value.split('/')[-1]) <= 7:
            return False
        return True

    def clear_results(self):
        self.all_findings = []
        self.seen_values = set()

    def get_all_findings(self):
        return self.all_findings


class AnalyzeAction(ActionListener):
    def __init__(self, extender, invocation):
        self.extender = extender
        self.invocation = invocation

    def actionPerformed(self, event):
        messages = self.invocation.getSelectedMessages()
        for msg in messages:
            self.extender.analyze_response(msg)
