#!/usr/bin/env python3

"""
Scan a list of files for secrets/tokens/keys from a list of URLs.
Including client-side js bundles unpacking through map files.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from pathlib import Path

import requests
from urllib.parse import urlparse, urljoin, ParseResult

# ANSI color codes
class LogColors:
    RED = '\033[91m'
    CYAN = '\033[96m'
    YELLOW = '\033[33m'
    BLUE = '\033[94m'
    RESET = '\033[0m'


class ColoredFormatter(logging.Formatter):
    """Custom formatter with colors for different log levels."""
    
    COLORS = {
        'ERROR': LogColors.RED,
        'WARNING': LogColors.YELLOW,
        'INFO': LogColors.CYAN,
        'DEBUG': LogColors.BLUE,
    }
    
    def format(self, record):
        levelname = record.levelname
        color = self.COLORS.get(levelname, LogColors.RESET)
        record.levelname = f"[{levelname}]"
        formatted = super().format(record)
        return f"{color}{formatted}{LogColors.RESET}"


# Configure logging with custom format and colors
console_handler = logging.StreamHandler()
console_handler.setFormatter(ColoredFormatter('%(levelname)s %(message)s'))

# File handler for ERROR logs only
error_file_handler = logging.FileHandler('error_logs.txt', mode='a', encoding='utf-8')
error_file_handler.setLevel(logging.ERROR)
error_file_handler.setFormatter(logging.Formatter('%(asctime)s - [%(levelname)s] %(message)s'))

warn_file_handler = logging.FileHandler('warn_logs.txt', mode='a', encoding='utf-8')
warn_file_handler.setLevel(logging.WARNING)
warn_file_handler.setFormatter(logging.Formatter('%(asctime)s - [%(levelname)s] %(message)s'))

logging.basicConfig(level=logging.INFO, handlers=[console_handler, warn_file_handler, error_file_handler], force=True)
logger = logging.getLogger(__name__)



# TODO configurable with spcecific arguments
OUTPUT_DIR_RAWFILES_CONTENT = Path("hv_files_content_raw")
# OUTPUT_DIR_JSFILES_SOURCEMAPS = Path("js_files_sourcemaps")
OUTPUT_DIR_JSFILES_UNPACKED = Path("js_files_unpacked")

# Track processed sourcemaps to avoid duplicates
_processed_sourcemaps = set()

# Track content hashes to avoid saving duplicate files
_content_hashes = set()



# ============================================================================
# REGEX-BASED SECRET PATTERNS
# Extracted from semgrep rules and gitleaks patterns
# ============================================================================

SECRET_PATTERNS = [
    # ==================== AWS ====================
    ("AWS Access Key ID", r"(A3T[A-Z0-9]|AKIA|ACCA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|ASCA|APKA)[A-Z0-9]{16}"),
    ("AWS Secret Access Key", r'(?i)aws(.{0,20})?[\'"][0-9a-zA-Z/+]{40}[\'"]'),
    ("AWS Session Token", r"(?i)(AWS_SESSION_TOKEN)\s*(:|=>|=)\s*[A-Za-z0-9/+=]{16,}"),
    ("AWS Bedrock API Key", r"ABSK[A-Za-z0-9+/]{109,269}={0,2}"),
    ("AWS MWS Key", r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    ("AWS Cognito Pool", r"(us-east-1|us-east-2|us-west-1|us-west-2|sa-east-1|eu-west-1|eu-central-1|ap-northeast-1|ap-southeast-1|ap-southeast-2):[0-9A-Za-z]{8}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{12}"),
    ("AWS S3 Bucket", r"(?i)(?:[a-zA-Z0-9_-]+s3\.amazonaws\.com|s3://[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+\.s3\.amazonaws\.com)"),
    ("Amazon SNS Topic", r"arn:aws:sns:[a-z0-9-]+:[0-9]+:[A-Za-z0-9_-]+"),

    # ==================== Google ====================
    ("Google API Key", r"AIza[0-9A-Za-z_-]{35}"),
    ("Google OAuth Access Token", r"ya29\.[0-9A-Za-z_-]+"),
    ("Google OAuth URL", r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"),
    ("Google GCP Service Account", r'"type":\s*"service_account"'),
    ("Firebase Database", r"[a-z0-9.-]+\.firebaseio\.com|[a-z0-9.-]+\.firebaseapp\.com"),

    # ==================== GitHub ====================
    ("GitHub Personal Access Token", r"ghp_[A-Za-z0-9_]{36,}"),
    ("GitHub OAuth Access Token", r"gho_[A-Za-z0-9_]{36,}"),
    ("GitHub App Token", r"(?:ghu|ghs)_[A-Za-z0-9_]{36,}"),
    ("GitHub Refresh Token", r"ghr_[A-Za-z0-9_]{76,}"),

    # ==================== GitLab ====================
    ("GitLab Personal Access Token", r"glpat-[\w-]{20}"),
    ("GitLab Pipeline Trigger Token", r"glptt-[0-9a-f]{40}"),
    ("GitLab Runner Token", r"glrt-[0-9a-zA-Z_-]{20}"),
    ("GitLab Deploy Token", r"gldt-[0-9a-zA-Z_-]{20}"),
    ("GitLab CI/CD Job Token", r"glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}"),
    ("GitLab Feed Token", r"glft-[0-9a-zA-Z_-]{20}"),
    ("GitLab K8s Agent Token", r"glagent-[0-9a-zA-Z_-]{50}"),
    ("GitLab OIDC Secret", r"gloas-[0-9a-zA-Z_-]{64}"),
    ("GitLab Incoming Mail Token", r"glimt-[0-9a-zA-Z_-]{25}"),
    ("GitLab Feature Flag Token", r"glffct-[0-9a-zA-Z_-]{20}"),
    ("GitLab SCIM Token", r"glsoat-[0-9a-zA-Z_-]{20}"),

    # ==================== Slack ====================
    ("Slack Token", r"xox[baprs]-[0-9a-zA-Z]{10,48}"),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,10}/B[a-zA-Z0-9_]{8,10}/[a-zA-Z0-9_]{24}"),

    # ==================== Discord ====================
    ("Discord Webhook", r"https://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"),
    ("Discord Bot Token", r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}"),

    # ==================== AI/ML ====================
    ("OpenAI API Key", r"sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}"),
    ("OpenAI API Key v2", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{58,}T3BlbkFJ[A-Za-z0-9_-]{58,}"),
    ("Anthropic API Key", r"sk-ant-api03-[a-zA-Z0-9_-]{93}AA"),
    ("Anthropic Admin API Key", r"sk-ant-admin01-[a-zA-Z0-9_-]{93}AA"),
    ("Perplexity API Key", r"pplx-[a-zA-Z0-9]{48}"),

    # ==================== Payment ====================
    ("Stripe API Key", r"(?:sk|rk)_live_[0-9a-zA-Z]{24,}"),
    ("Square Access Token", r"sq0atp-[0-9A-Za-z_-]{22}|EAAAE[a-zA-Z0-9_-]{59}"),
    ("Square OAuth Secret", r"sq0csp-[0-9A-Za-z_-]{43}"),
    ("PayPal Braintree Token", r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"),
    ("Shopify Shared Secret", r"shpss_[a-fA-F0-9]{32}"),
    ("Shopify Access Token", r"shpat_[a-fA-F0-9]{32}"),
    ("Shopify Custom App Token", r"shpca_[a-fA-F0-9]{32}"),
    ("Shopify Private App Token", r"shppa_[a-fA-F0-9]{32}"),

    # ==================== Communication ====================
    ("Twilio API Key", r"SK[0-9a-fA-F]{32}"),
    ("SendGrid API Key", r"SG\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9_-]{43}"),
    ("Mailgun API Key", r"key-[0-9a-zA-Z]{32}"),
    ("MailChimp API Key", r"[0-9a-f]{32}-us[0-9]{1,2}"),
    ("Telegram Bot API Key", r"[0-9]+:AA[0-9A-Za-z_-]{33}"),
    ("Microsoft Teams Webhook", r"https://outlook\.office\.com/webhook/[A-Za-z0-9_@-]+/IncomingWebhook/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+"),

    # ==================== Cloud Providers ====================
    ("Heroku API Key", r"(?i)heroku.{0,20}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    ("Heroku API Key v2", r"HRKU-AA[0-9a-zA-Z_-]{58}"),
    ("DigitalOcean Access Token", r"doo_v1_[a-f0-9]{64}"),
    ("DigitalOcean Personal Token", r"dop_v1_[a-f0-9]{64}"),
    ("DigitalOcean Refresh Token", r"dor_v1_[a-f0-9]{64}"),
    ("Cloudflare Origin CA Key", r"v1\.0-[a-f0-9]{24}-[a-f0-9]{146}"),
    ("Alibaba Access Key ID", r"LTAI[a-z0-9]{20}"),
    ("Alibaba OSS Bucket", r"[a-zA-Z0-9._-]+\.oss-[a-zA-Z0-9._-]+\.aliyuncs\.com"),
    ("Azure Blob Storage", r"(?i)https?://[a-z0-9]{3,24}\.(?:blob|dfs)\.core\.windows\.net"),
    ("Google Cloud Storage", r"(?i)(?:https?://storage\.googleapis\.com/[a-z0-9._-]+|gs://[a-z0-9._-]+)"),
    ("DigitalOcean Spaces", r"(?i)https?://[a-z0-9._-]+\.digitaloceanspaces\.com"),

    # ==================== DevOps/CI ====================
    ("Artifactory Token", r"\bAKC[a-zA-Z0-9]{10,}"),
    ("Databricks API Token", r"dapi[a-h0-9]{32}"),
    ("Snyk API Key", r"(?i)snyk.{0,50}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    ("Dynatrace Token", r"dt0[a-zA-Z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}"),
    ("Grafana Service Account Token", r"glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}"),
    ("Bugsnag API Key", r"(?i)(?:bs|bugsnag).{0,20}[0-9a-f]{32}"),

    # ==================== Social/OAuth ====================
    ("Facebook Access Token", r"EAACEdEose0cBA[0-9A-Za-z]+"),
    ("Facebook Secret Key", r"(?i)(?:facebook|fb).{0,20}['\"][0-9a-f]{32}['\"]"),

    # ==================== Other Services ====================
    ("Atlassian API Token", r"(?i)(?:atlassian|confluence|jira)[0-9a-z_-]{0,20}['\"]?\s*(?::|=>|=)\s*['\"]?[a-z0-9]{24}"),
    ("Airtable API Key", r"(?i)airtable[0-9a-z_-]{0,20}['\"]?\s*(?::|=>|=)\s*['\"]?[a-z0-9]{17}"),
    ("Algolia API Key", r"(?i)algolia[0-9a-z_-]{0,20}['\"]?\s*(?::|=>|=)\s*['\"]?[a-z0-9]{32}"),
    ("Beamer API Token", r"b_[a-z0-9=_-]{44}"),
    ("Mapbox Token", r"(?:pk|sk)\.eyJ1Ijoi\w+\.[\w-]*"),
    ("Postman API Key", r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}"),
    ("Adobe Client Secret", r"(?i)p8e-[a-z0-9]{32}"),
    ("Age Secret Key", r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"),

    # ==================== Package Managers ====================
    ("NPM Token", r"npm_[a-zA-Z0-9]{36}"),
    ("PyPI Upload Token", r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}"),
    ("Rubygems API Key", r"rubygems_[a-f0-9]{48}"),

    # ==================== Tokens & Keys ====================
    ("JWT Token", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"),
    ("Bearer Token", r"(?i)bearer\s+[a-zA-Z0-9_.-]{20,}"),

    # ==================== Private Keys ====================
    ("Private Key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("PGP Private Key", r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),

    # ==================== Hashes ====================
    ("Bcrypt Hash", r"\$2[aby]?\$[0-9]{2}\$[./A-Za-z0-9]{53}"),

    # ==================== URLs with Credentials ====================
    ("URL with Credentials", r"[a-zA-Z]+://[^:\s]+:[^@\s]+@[a-zA-Z0-9.-]+"),
    ("Cloudinary URL", r"cloudinary://[0-9]{15}:[0-9A-Za-z_-]+@[0-9A-Za-z_-]+"),

    # ==================== Generic Patterns ====================
    ("Generic API Key", r"(?i)(?:api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][a-zA-Z0-9_-]{16,}['\"]"),
    ("Generic Secret", r"(?i)(?:secret|password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    ("Generic Token", r"(?i)(?:token|auth[_-]?token|access[_-]?token)['\"]?\s*[:=]\s*['\"][a-zA-Z0-9_.-]{16,}['\"]"),
]

# Compile patterns for better performance
COMPILED_PATTERNS = [(name, re.compile(pattern)) for name, pattern in SECRET_PATTERNS]


@dataclass
class SecretFinding:
    """Represents a secret finding from regex scanning."""
    pattern_name: str
    file_path: str
    line_number: int
    line_content: str
    match: str


@dataclass
class ContentItem:
    """Represents content to be scanned (either from file or in-memory)."""
    identifier: str  # URL or file path
    content: str


def scan_content_for_secrets(item: ContentItem) -> list[SecretFinding]:
    """Scan a ContentItem for secret patterns. Returns list of findings."""
    findings = []
    lines = item.content.splitlines()
    
    for line_num, line in enumerate(lines, 1):
        for pattern_name, compiled_pattern in COMPILED_PATTERNS:
            for match in compiled_pattern.finditer(line):
                findings.append(SecretFinding(
                    pattern_name=pattern_name,
                    file_path=item.identifier,
                    line_number=line_num,
                    line_content=line.strip()[:200],
                    match=match.group()[:100]
                ))
    
    return findings


class SecretsCollector:
    """Collects secret findings, deduplicates, and persists to file."""
    
    def __init__(self, output_path: Path = None):
        self.output_path = output_path or Path("grep_secrets_detected.jsonl")
        self.findings: list[SecretFinding] = []
        self._seen_hashes: set[str] = set()
    
    def _hash_finding(self, finding: SecretFinding) -> str:
        """Create hash for deduplication based on pattern + match content."""
        key = f"{finding.pattern_name}:{finding.match}"
        return hashlib.md5(key.encode()).hexdigest()
    
    def add(self, finding: SecretFinding) -> bool:
        """Add finding if not duplicate. Returns True if added."""
        h = self._hash_finding(finding)
        if h in self._seen_hashes:
            return False
        self._seen_hashes.add(h)
        self.findings.append(finding)
        return True
    
    def add_all(self, findings: list[SecretFinding]) -> int:
        """Add multiple findings. Returns count of new (non-duplicate) findings."""
        added = 0
        for f in findings:
            if self.add(f):
                added += 1
        return added
    
    def persist(self):
        """Write all findings to JSONL file."""
        self.output_path.unlink(missing_ok=True)
        with self.output_path.open('w', encoding='utf-8') as f:
            for finding in self.findings:
                f.write(json.dumps(asdict(finding)) + '\n')
        
        # Log summary
        logger.info("=" * 60)
        logger.info("Regex secret scan complete")
        logger.info(f"Unique findings: {len(self.findings)}")
        logger.info(f"Duplicates filtered: {len(self._seen_hashes) - len(self.findings)}")
        logger.info(f"Results saved to: {self.output_path}")
        
        # Group by pattern type
        pattern_counts: dict[str, int] = {}
        for f in self.findings:
            pattern_counts[f.pattern_name] = pattern_counts.get(f.pattern_name, 0) + 1
        
        if pattern_counts:
            logger.info("Findings by type:")
            for name, count in sorted(pattern_counts.items(), key=lambda x: -x[1]):
                logger.info(f"  {name}: {count}")
        logger.info("=" * 60)


# Global collector instance
_secrets_collector = SecretsCollector()


def grep_scan_secrets(item: ContentItem) -> list[SecretFinding]:
    """
    Scan a ContentItem for secrets and add to global collector.
    Returns list of findings (including duplicates for caller reference).
    """
    findings = scan_content_for_secrets(item)
    added = _secrets_collector.add_all(findings)
    if added > 0:
        logger.debug(f"Found {added} secrets in {item.identifier}")
    return findings


def get_directory_size(path: Path) -> int:
    """Calculate total size of a directory in bytes."""
    if not path.exists():
        return 0
    
    total = 0
    for entry in path.rglob('*'):
        if entry.is_file():
            total += entry.stat().st_size
    return total


def parse_headers(header_string: str | None) -> dict:
    """
    Parse headers provided like:
      "Authorization: Bearer XXX; Cookie: a=b; User-Agent: test"
    """
    headers = {}

    if not header_string:
        return headers

    parts = header_string.split(";")
    for part in parts:
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        headers[key.strip()] = value.strip()

    return headers


def read_urls(file_path: Path) -> list[str]:
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    urls = []
    with file_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            urls.append(line)

    return urls

# domain+urlpath readbale filename from url 
def filename_from_url(parsed_url: ParseResult) -> str:

    # build full path starting from domain, excluding scheme + query
    full = parsed_url.netloc.replace(".", "_") + parsed_url.path.replace("/", "_")

    # strip trailing slash
    full = full.rstrip("/")

    # fallback if everything disappeared (edge case)
    if not full:
        full = "root"

    return full


def extract_sourcemap_url(js_content: bytes, base_url: str) -> str | None:
    """
    Extract sourceMappingURL from JS file content.
    Looks for patterns like: //# sourceMappingURL=file.js.map
    Returns absolute URL or None if not found.
    """
    try:
        # Decode content to string
        content_str = js_content.decode('utf-8', errors='ignore')
        
        # Search for sourceMappingURL pattern
        # Common patterns: //# sourceMappingURL=, //@ sourceMappingURL=
        # Capture URL up to and including .map extension
        pattern = r'//[#@]\s*sourceMappingURL=(.+?\.map)'
        match = re.search(pattern, content_str)
        
        if match:
            map_url = match.group(1).strip()
            # Resolve relative URL against base URL
            return urljoin(base_url, map_url)
        
        return None
    except Exception as e:
        logger.warning(f"Error extracting sourcemap URL: {e}")
        return None


def sanitize_source_path(source_path: str) -> Path:
    """
    Clean and normalize source paths from sourcemaps.
    Removes webpack:// prefixes and other protocol prefixes.
    Returns a safe filesystem path.
    """
    # Remove webpack:// or similar protocol prefixes
    cleaned = re.sub(r'^webpack://[^/]*/', '', source_path)
    cleaned = re.sub(r'^[a-z]+://', '', cleaned)
    
    # Remove leading dots and slashes
    cleaned = cleaned.lstrip('./')

    # Strip query parameters and metadata (e.g., index.tsx?9550 -> index.tsx)
    if '?' in cleaned:
        cleaned = cleaned.split('?')[0]
    
    # Convert to Path and normalize
    path = Path(cleaned)
    
    # Ensure the path doesn't escape the output directory
    parts = []
    for part in path.parts:
        if part not in ('..', '.', ''):
            parts.append(part)
    
    return Path(*parts) if parts else Path('unknown')


def fetch_sourcemap(map_url: str, headers: dict) -> dict | None:
    """
    Fetch and parse a sourcemap file.
    Returns parsed JSON dict or None on failure.
    """
    try:
        logger.info(f"Fetching sourcemap: {map_url}")
        resp = requests.get(map_url, headers=headers, timeout=15)
        
        if not resp.ok:
            logger.warning(f"Failed to fetch sourcemap: HTTP {resp.status_code} --> try with session cookies")
            return None

        if resp.headers['content-type'] == 'text/html':
            logger.error(fr"failed to fetch sourcemap with {map_url} - returned index HTML page --> try with session cookies")
            return None
        # Parse JSON
        sourcemap_data = json.loads(resp.content)
        
        return sourcemap_data
        
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse sourcemap JSON from {map_url}: {e}")
        return None
    except requests.RequestException as e:
        logger.warning(f"Network error fetching sourcemap {map_url}: {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error fetching sourcemap {map_url}: {e}")
        return None

def is_noise(source_path: str) -> bool:
    """
    Heuristics-based filter to exclude third-party dependencies and non-essential files.
    Returns True if the source should be skipped.
    """
    # Skip sources ending with specific extensions
    # TODO : integrate with no extension --> check <ANON>
    if re.search(r'\.(css|scss|png|jpg|jpeg|gif|svg|map)$', source_path, re.IGNORECASE):
        return True
    
    # Skip webpack runtime / bootstrap internal modules
    # Filter paths without extensions or containing runtime/bootstrap
    if source_path.rfind('/webpack/') != -1:
        return True
    
    
    # Skip node_modules unless it also contains 'internal'
    if '/node_modules/' in source_path and '/internal/' not in source_path:
        return True
    

    return False


def is_duplicated_source(content: str|bytes) -> bool:
    """
    Check if content is a duplicate by comparing its hash against previously seen content.
    Returns True if duplicate (hash already exists), False if new content.
    Automatically adds new content hash to the tracking set.
    """
    
    # Convert string to bytes if needed
    if isinstance(content, str):
        content_bytes = content.encode('utf-8')
    else:
        content_bytes = content
    
    # Compute MD5 hash (fast and sufficient for deduplication)
    content_hash = hashlib.md5(content_bytes).hexdigest()
    
    # Check if hash already exists
    if content_hash in _content_hashes:
        return True
    
    # Add new hash to set
    _content_hashes.add(content_hash)
    return False


def persist_source_content(parsed_original: str, source_path: str, content: str|bytes) -> None:
    """
    Persist source content to the output directory.
    """
    safe_path = sanitize_source_path(source_path)
    output_path = OUTPUT_DIR_JSFILES_UNPACKED / (parsed_original.netloc.replace(".", "_") + parsed_original.path.replace("/", "_")).strip("/") / safe_path
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Write as text if string, binary if bytes
    if isinstance(content, str):
        with output_path.open("w", encoding="utf-8") as f:
            f.write(content)
    else:
        with output_path.open("wb") as f:
            f.write(content)


@dataclass
class SourceEntry:
    """Intermediate structure for source processing."""
    path: str
    content: str | bytes | None
    source_type: str  # 'embedded', 'fetched', 'missing'


def build_source_entries(sourcemap_data: dict) -> list[SourceEntry]:
    """
    Map sources to their content by index.
    Returns list of SourceEntry with embedded content or None.
    """
    sources = sourcemap_data.get('sources', [])
    sources_content = sourcemap_data.get('sourcesContent', [])
    
    entries = []
    for i, path in enumerate(sources):
        if i < len(sources_content) and sources_content[i] is not None:
            entries.append(SourceEntry(path=path, content=sources_content[i], source_type='embedded'))
        else:
            entries.append(SourceEntry(path=path, content=None, source_type='missing'))
    
    return entries


def filter_source_entries(entries: list[SourceEntry]) -> list[SourceEntry]:
    """Filter out noise paths from source entries."""
    return [e for e in entries if not is_noise(e.path)]


def fetch_missing_content(entry: SourceEntry, base_url: str, headers: dict) -> SourceEntry:
    """Fetch content for entries without embedded content."""
    if entry.content is not None:
        return entry
    
    try:
        if entry.path.startswith('http://') or entry.path.startswith('https://'):
            source_url = entry.path
        elif entry.path.startswith('webpack://'):
            cleaned = re.sub(r'^webpack://[^/]*/', '', entry.path)
            source_url = urljoin(base_url + '/', cleaned)
        else:
            source_url = urljoin(base_url + '/', entry.path.lstrip('/'))
        
        logger.info(f"Fetching source: {source_url}")
        resp = requests.get(source_url, headers=headers, timeout=10)
        
        if resp.ok:
            return SourceEntry(path=entry.path, content=resp.content, source_type='fetched')
        else:
            logger.warning(f"Failed to fetch {source_url}: HTTP {resp.status_code}")
    except Exception as e:
        logger.error(f"Error fetching {entry.path}: {e}")
    
    return entry  # Return unchanged (content still None)


def yield_sources_from_sourcemap(sourcemap_data: dict, original_url: str, headers: dict):
    """
    Generator that yields ContentItem for each source in a sourcemap.
    
    Pipeline:
    1. Map sources to content by index
    2. Filter noise paths
    3. Fetch missing content
    4. Filter duplicates
    5. Yield ContentItem
    """
    parsed_original = urlparse(original_url)
    base_url = f"{parsed_original.scheme}://{parsed_original.netloc}"
    
    # Step 1: Build source entries (map path -> content by index)
    entries = build_source_entries(sourcemap_data)
    
    if not entries:
        logger.warning("No sources found in sourcemap")
        return
    
    # Step 2: Filter noise paths
    entries = filter_source_entries(entries)
    logger.info(f"Processing {len(entries)} source files from sourcemap (after noise filter)")
    
    # Step 3 & 4 & 5: Fetch, dedupe, yield
    for entry in entries:
        # Fetch if missing
        entry = fetch_missing_content(entry, base_url, headers)
        
        # Skip if no content
        if entry.content is None:
            logger.debug(f"No content for {entry.path}")
            continue
        
        # Check duplicate
        if is_duplicated_source(entry.content) and args.skip_sources_duplicates:
            logger.info(f"Skipping duplicate: {entry.path}")
            continue
        
        
        identifier = f"{parsed_original.netloc}{parsed_original.path}::{entry.path}"
        yield ContentItem(identifier=identifier, content=bytes_to_string(entry.content))

def bytes_to_string(content: bytes|str) -> str:
    # Convert bytes to string
    if isinstance(content, bytes):
        content = content.decode('utf-8', errors='ignore')
    return content

def persist_sources_from_sourcemap(sourcemap_data: dict, original_url: str, headers: dict) -> None:
    """
    Extract and save source files from a sourcemap to disk.
    Consumes the yield_sources_from_sourcemap generator.
    """
    parsed_original = urlparse(original_url)
    
    for item in yield_sources_from_sourcemap(sourcemap_data, original_url, headers):
        try:
            # Extract source_path from identifier
            source_path = item.identifier.split("::", 1)[1] if "::" in item.identifier else item.identifier
            persist_source_content(parsed_original, source_path, item.content)
        except Exception as e:
            logger.error(f"Error saving {item.identifier}: {e}")

def ensure_output_dir():
    OUTPUT_DIR_RAWFILES_CONTENT.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR_JSFILES_UNPACKED.mkdir(parents=True, exist_ok=True)


def fetch_content(url: str, headers: dict = {}):
    logger.info(f"Fetching: {url}")
    map_data = None
    map_url = None

    try:
        resp = requests.get(url, headers=headers, timeout=15)

        # Raise exception for 4xx / 5xx
        if not resp.ok:
            raise requests.HTTPError(
                f"HTTP {resp.status_code} for {url}",
                response=resp,
            )

        parsed_url = urlparse(url)
        filename = filename_from_url(parsed_url)
        output_path = OUTPUT_DIR_RAWFILES_CONTENT / filename

        # Process sourcemaps for .map and .js files
        if parsed_url.path.endswith(".map"):
            logger.info(f"Direct sourcemap file detected: {url}")
            try:
                map_data = json.loads(resp.content)
                if map_data and not map_url in _processed_sourcemaps:
                    _processed_sourcemaps.add(map_url)
                    map_url = url
                elif map_data:
                    logger.info(f"Skipping duplicate sourcemap: {url}")
                    return
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse sourcemap JSON: {e}")
                
        elif parsed_url.path.endswith(".js"):
            logger.info(f"JS file detected: {url}")
            
            # Try to find sourceMappingURL in content
            map_url = extract_sourcemap_url(resp.content, url)
            
            if map_url:
                logger.info(f"Found sourceMappingURL: {map_url}")
                map_data = fetch_sourcemap(map_url, headers)
                if map_data and not (map_url in _processed_sourcemaps):
                    _processed_sourcemaps.add(map_url)

                elif map_data:
                    logger.info(f"Skipping duplicate sourcemap: {map_url}")
                    return
            else:
                # Try postfixing .map to the URL
                map_url = url + ".map"
                logger.info(f"No sourceMappingURL found, trying {map_url}")
                map_data = fetch_sourcemap(map_url, headers)
                if map_data and not map_url in _processed_sourcemaps:
                    _processed_sourcemaps.add(map_url)

                elif map_data:
                    logger.info(f"Skipping duplicate sourcemap: {map_url}")
                    return
        else:
            logger.info(f"Skipping source fetching for non-js/map file: {url}")
            return

        # Persist content if semgrep is enabled
        if args.semgrep:
            with output_path.open("wb") as f:
                f.write(resp.content)
            logger.info(f"Saved to {output_path}")
            persist_sources_from_sourcemap(map_data, map_url, headers)
        else:
            for source in yield_sources_from_sourcemap(map_data, map_url, headers):
                grep_scan_secrets(source)
            # Scan raw file with grep
            grep_scan_secrets(ContentItem(identifier=url, content=bytes_to_string(resp.content)))

    except requests.HTTPError as e:
        logger.error(f"HTTP error: {e}")

    except requests.ConnectionError:
        logger.error(f"Connection error while requesting {url}")

    except requests.Timeout:
        logger.error(f"Timeout while requesting {url}")

    except Exception as e:
        logger.error(f"Unexpected error for {url}: {e}")


def check_semgrep_installation() -> bool:
    """
    Check if semgrep is installed and available in PATH.
    Returns True if semgrep is available, False otherwise.
    """
    if not shutil.which('semgrep'):
        logger.error("Semgrep is not installed or not found in PATH")
        logger.error("Install semgrep: pip install semgrep or brew install semgrep")
        return False

    return True


def check_semgrep_login() -> bool:
    """
    Check if user is logged in to Semgrep platform (required for Pro rules).
    Returns True if logged in, False otherwise.
    parse $HOME/.semgrep/settings.yml or 
    check for environment variable SEMGREP_APP_TOKEN
    """
    # TODO : implement + handle semgrep settings not under $HOME
    try:
        pass
    except subprocess.TimeoutExpired:
        logger.error("Semgrep login check timed out")
        return False
    except Exception as e:
        logger.warning(f"Could not verify Semgrep login: {e}")
        logger.warning("Continuing with available rules...")
        return False


def semgrep_secrets_scan_content(args: argparse.Namespace):
    """
    Run semgrep scan on each target individually for better semantic analysis.
    Uses a single shell subprocess with jq to extract results as JSONL.
    Output: semgrep_secrets_detected.jsonl (one JSON object per line, parseable with jsonlines library)
    """
    
    logger.info("Starting semgrep secret scanning...")
    
    # Collect all scan targets
    scan_targets: list[Path] = []
    
    # Add all subdirectories from unpacked JS files
    if OUTPUT_DIR_JSFILES_UNPACKED.exists():
        for item in OUTPUT_DIR_JSFILES_UNPACKED.iterdir():
            if item.is_dir() or item.is_file():
                scan_targets.append(item)
    
    # Add all files from raw content
    if OUTPUT_DIR_RAWFILES_CONTENT.exists():
        for item in OUTPUT_DIR_RAWFILES_CONTENT.iterdir():
            if item.is_file():
                scan_targets.append(item)
    
    if not scan_targets:
        logger.warning("No targets found to scan")
        return
    
    logger.info(f"Found {len(scan_targets)} targets to scan individually")
    
    # Check jq is available (needed to extract .results[] from semgrep output)
    if not shutil.which('jq'):
        logger.error("jq is required for extracting results. Install with: brew install jq")
        return
    
    # Write targets to temp file (handles many targets, avoids command line limits)
    targets_file = Path(".semgrep_targets.txt")
    results_jsonl = Path("semgrep_secrets_detected.jsonl")
    
    with targets_file.open("w", encoding="utf-8") as f:
        for target in scan_targets:
            f.write(f"{target}\n")
    
    # Clear any previous results
    results_jsonl.unlink(missing_ok=True)
    
    # Build shell script:
    # 1. Loop over each target from file
    # 2. Run semgrep, pipe to jq to extract .results[] as compact JSONL
    # 3. Append to results file (JSONL format - one JSON object per line)
    home_dir = str(Path.home())
    results_file = str(results_jsonl.resolve())
    targets_path = str(targets_file.resolve())
    
    shell_script = f'''
set -e
count=0
total=$(wc -l < "{targets_path}" | tr -d ' ')

while IFS= read -r target; do
    count=$((count + 1))
    echo "[semgrep] [$count/$total] Scanning: $target"
    
    semgrep scan --config=p/secrets --no-git-ignore --max-target-bytes={args.semgrep_max_file_size} --timeout=90 --config="{home_dir}/.semgrep/general_secrets_rules/" --json -- "$target" 2>/dev/null | jq -c '.results[]' >> "{results_file}" || true
        
done < "{targets_path}"
'''
    
    try:
        result = subprocess.run(
            shell_script,
            shell=True,
            executable='/bin/bash',
            capture_output=True,
            text=True
        )
        
        # Print shell output to logger
        for line in result.stdout.strip().split('\n'):
            if line:
                logger.info(line.replace('[semgrep] ', ''))
        
        if result.returncode != 0:
            logger.error(f"Shell script failed: {result.stderr}")
        else:
            # Count findings
            if results_jsonl.exists():
                with results_jsonl.open() as f:
                    findings_count = sum(1 for _ in f)
                logger.info(f"Total findings: {findings_count}")
            logger.info(f"Results saved to: {results_jsonl}")
            
    except Exception as e:
        logger.error(f"Error running semgrep scan: {e}")
    finally:
        # Cleanup temp targets file only (keep results_jsonl for later parsing)
        targets_file.unlink(missing_ok=True)

def main():

    parser = argparse.ArgumentParser(
        description="Download remote web files listed in a file"
    )

    parser.add_argument(
        "-i",
        "--input",
        required=True,
        help="Absolute path to file containing URLs (one per line)",
    )

    parser.add_argument(
        "-s",
        "--semgrep",
        help='Scan or secrets with semgrep, requires local cli module. For platform rules, login is required. Default False',
        default=False,
    )

    parser.add_argument(
        "-H",
        "--headers",
        help='Optional headers string, e.g. "Authorization: Bearer x; Cookie: a=b"',
    )

    parser.add_argument(
        "-scf",
        "--skip-content-fetching",
        help='Skip content fetching and only scan semgrep rules',
        default=False,
    )

    parser.add_argument(
        "-smfs",
        "--semgrep-max-file-size",
        help='max files size in bytes used to configure semgrep. Default 1 MB. Be careful, setting high values will likely cause semgrep to use a lot of memory ',
        default=1000000,
    )

    parser.add_argument(
        "-ssd",
        "--skip-sources-duplicates",
        help='skip saving duplicated bundle sources. If all sources are scanned together, will be forced to true to prevent misleading semantic analysis. If sources are scanned singularly, it may dimish semantic analysis, but reduce drastically used space. Default True',
        default=True,
    )

    parser.add_argument(
        "-gj",
        "--grep-jobs",
        type=int,
        help='Number of parallel workers for regex scanning. Default 10.',
        default=10,
    )

    global args
    args = parser.parse_args()
    
    # Check semgrep installation and login status
    if args.semgrep and not check_semgrep_installation():
        logger.error("Semgrep is required for secret scanning. Exiting.")
        sys.exit(1)
    
    # Check login (warning only, not fatal)
    # check_semgrep_login()

    input_path = Path(args.input).expanduser().resolve()

    try:
        urls = read_urls(input_path)
    except Exception as e:
        logger.error(f"Failed to read input file: {e}")
        sys.exit(1)

    if not args.skip_content_fetching:

        headers = parse_headers(args.headers)
        
        if args.semgrep:
            ensure_output_dir()
            logger.info(f"Output directory for all files content: {OUTPUT_DIR_RAWFILES_CONTENT.resolve()}")
            logger.info(f"Output directory for js files unpacked: {OUTPUT_DIR_JSFILES_UNPACKED.resolve()}")

        logger.info(f"Loaded {len(urls)} URLs")

        # Start timing
        start_time = time.time()

        for url in urls:
            fetch_content(url, headers)

        # Calculate elapsed time
        elapsed_time = time.time() - start_time

        logger.info("=" * 60)
        logger.info("Fetching completed - Summary")
        logger.info("=" * 60)
        logger.info(f"Time taken: {elapsed_time:.2f} seconds")
        
        # Log directory sizes (in MB)
        if args.semgrep:
            raw_size = get_directory_size(OUTPUT_DIR_RAWFILES_CONTENT)
            unpacked_size = get_directory_size(OUTPUT_DIR_JSFILES_UNPACKED)
            logger.info(f"Size of {OUTPUT_DIR_RAWFILES_CONTENT}: {raw_size / 1024 / 1024:.2f} MB")
            logger.info(f"Size of {OUTPUT_DIR_JSFILES_UNPACKED}: {unpacked_size / 1024 / 1024:.2f} MB")
            logger.info(f"Total size: {(raw_size + unpacked_size) / 1024 / 1024:.2f} MB")
            logger.info("=" * 60)

    if args.semgrep:
        semgrep_secrets_scan_content()
    else:
        # Persist grep findings collected during fetch
        _secrets_collector.persist()

    logger.info("Scan completed")


if __name__ == "__main__":
    main()
