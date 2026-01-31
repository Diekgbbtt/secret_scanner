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
import requests
from urllib.parse import urlparse, urljoin, ParseResult
from pathlib import Path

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

# Counters for skipped duplicates
_skipped_duplicate_sources = 0
_skipped_duplicate_maps = 0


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
        
        # # Save to file
        # parsed_url = urlparse(map_url)
        # filename = filename_from_url(parsed_url)
        # output_path = OUTPUT_DIR_JSFILES_SOURCEMAPS / filename
        
        # with output_path.open("w", encoding="utf-8") as f:
        #     json.dump(sourcemap_data, f, indent=2)
        
        # logger.info(f"Sourcemap saved to {output_path}")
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
    global _skipped_duplicate_sources
    
    # Convert string to bytes if needed
    if isinstance(content, str):
        content_bytes = content.encode('utf-8')
    else:
        content_bytes = content
    
    # Compute MD5 hash (fast and sufficient for deduplication)
    content_hash = hashlib.md5(content_bytes).hexdigest()
    
    # Check if hash already exists
    if content_hash in _content_hashes:
        _skipped_duplicate_sources += 1
        return True
    
    # Add new hash to set
    _content_hashes.add(content_hash)
    return False


def extract_sources_from_sourcemap(sourcemap_data: dict, original_url: str, headers: dict) -> None:
    """
    Extract and save source files from a sourcemap.
    Handles both embedded sourcesContent and remote source fetching.
    For each source, saves embedded content if available, otherwise attempts to fetch from URL.
    """
    sources = sourcemap_data.get('sources', [])
    sources_content = sourcemap_data.get('sourcesContent', [])
    
    if not sources:
        logger.warning("No sources found in sourcemap")
        return
    
    logger.info(f"Processing {len(sources)} source files from sourcemap")
    
    # Prepare base URL for fetching remote sources
    parsed_original = urlparse(original_url)
    base_url = f"{parsed_original.scheme}://{parsed_original.netloc}"
    
    # Process each source by index
    for i, source_path in enumerate(sources):
        # Filter out third-party dependencies and non-essential files
        if is_noise(source_path):
            logger.info(f"Skipping filtered source: {source_path}")
            continue
        
        content = None
        content_source = None
        
        # Try to get content from sourcesContent first
        if i < len(sources_content) and sources_content[i] is not None:
            content = sources_content[i]
            content_source = "embedded"
        else:
            # No embedded content, try to fetch from URL
            try:
                # Reconstruct URL using multiple strategies
                if source_path.startswith('http://') or source_path.startswith('https://'):
                    source_url = source_path
                elif source_path.startswith('webpack://'):
                    cleaned = re.sub(r'^webpack://[^/]*/', '', source_path)
                    source_url = urljoin(base_url + '/', cleaned)
                else:
                    source_url = urljoin(base_url + '/', source_path.lstrip('/'))
                
                logger.info(f"Attempting to fetch source: {source_url}")
                resp = requests.get(source_url, headers=headers, timeout=10)
                
                if resp.ok:
                    content = resp.content
                    content_source = "fetched"
                else:
                    logger.warning(f"Failed to fetch source {source_url}: HTTP {resp.status_code}")
                    
            except Exception as e:
                logger.error(f"Error fetching source {source_path}: {e}")
        
        if is_duplicated_source(content) and not args.skip_sources_duplicates:
            logger.info(f"Skipping duplicated source with path {source_path} of {parsed_original.netloc + parsed_original.path}")
            continue
        if content is None:
            logger.info(f"No fetched content for {source_path}")
            continue

        try:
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
            
            logger.info(f"Saved {content_source} source: {output_path}")
            
        except Exception as e:
            logger.error(f"Error saving source {source_path}: {e}")


def process_sourcemap_if_new(map_url: str, sourcemap_data: dict, headers: dict) -> bool:
    """
    Process a sourcemap only if it hasn't been processed before.
    Returns True if processed, False if it was a duplicate.
    """
    global _skipped_duplicate_maps
    
    if map_url in _processed_sourcemaps:
        _skipped_duplicate_maps += 1
        logger.info(f"Skipping duplicate sourcemap: {map_url}")
        return False
    
    _processed_sourcemaps.add(map_url)
    extract_sources_from_sourcemap(sourcemap_data, map_url, headers)
    return True


def ensure_output_dir():
    OUTPUT_DIR_RAWFILES_CONTENT.mkdir(parents=True, exist_ok=True)
    #OUTPUT_DIR_JSFILES_SOURCEMAPS.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR_JSFILES_UNPACKED.mkdir(parents=True, exist_ok=True)


def fetch_and_save_content(url: str, headers: dict = {}):
    logger.info(f"Fetching: {url}")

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

        with output_path.open("wb") as f:
            f.write(resp.content)

        logger.info(f"Saved to {output_path}")

        # Process sourcemaps for .map and .js files
        if parsed_url.path.endswith(".map"):
            logger.info(f"Direct sourcemap file detected: {url}")
            try:
                sourcemap_data = json.loads(resp.content)
                process_sourcemap_if_new(url, sourcemap_data, headers)
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse sourcemap JSON: {e}")
                
        elif parsed_url.path.endswith(".js"):
            logger.info(f"JS file detected: {url}")
            
            # Try to find sourceMappingURL in content
            map_url = extract_sourcemap_url(resp.content, url)
            
            if map_url:
                logger.info(f"Found sourceMappingURL: {map_url}")
                map_data = fetch_sourcemap(map_url, headers)
                if map_data:
                    process_sourcemap_if_new(map_url, map_data, headers)
            else:
                # Try postfixing .map to the URL
                map_url = url + ".map"
                logger.info(f"No sourceMappingURL found, trying {map_url}")
                map_data = fetch_sourcemap(map_url, headers)
                if map_data:
                    process_sourcemap_if_new(map_url, map_data, headers) 
            

    except requests.HTTPError as e:
        logger.error(f"HTTP error: {e}")

    except requests.ConnectionError:
        logger.error(f"Connection error while requesting {url}")

    except requests.Timeout:
        logger.error(f"Timeout while requesting {url}")

    except Exception as e:
        logger.error(f"Unexpected error for {url}: {e}")

def iter_scan_targets():
    """Yield all files/dirs to scan."""
    yield from OUTPUT_DIR_RAWFILES_CONTENT.iterdir()
    yield from OUTPUT_DIR_JSFILES_UNPACKED.iterdir()


def check_semgrep_installation() -> bool:
    """
    Check if semgrep is installed and available in PATH.
    Returns True if semgrep is available, False otherwise.
    """
    if not shutil.which('semgrep'):
        logger.error("Semgrep is not installed or not found in PATH")
        logger.error("Install semgrep: pip install semgrep or brew install semgrep")
        return False
    
    # Check semgrep version
    try:
        result = subprocess.run(
            ['semgrep', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            version = result.stdout.strip()
            logger.info(f"Semgrep found: {version}")
            return True
        else:
            logger.error("Semgrep command failed")
            return False
    except subprocess.TimeoutExpired:
        logger.error("Semgrep version check timed out")
        return False
    except Exception as e:
        logger.error(f"Error checking semgrep: {e}")
        return False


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
    shell_script = f"""
set -e
count=0
total=$(wc -l < "{targets_file}" | tr -d ' ')

while IFS= read -r target; do
    count=$((count + 1))
    echo "[semgrep] [$count/$total] Scanning: $target"
    
    semgrep scan \\
        --config=p/secrets \\
        --no-git-ignore \\
        --scan-unknown-extensions \\
        --max-target-bytes={args.semgrep_max_file_size} \\
        --timeout=90 \\
        --config="{Path.home()}/.semgrep/general_secrets_rules/" \\
        --json \\
        "$target" 2>/dev/null | jq -c '.results[]' >> "{results_jsonl}" || true
        
done < "{targets_file}"

"""
    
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
    # Check semgrep installation and login status
    if not check_semgrep_installation():
        logger.error("Semgrep is required for secret scanning. Exiting.")
        sys.exit(1)
    
    # Check login (warning only, not fatal)
    check_semgrep_login()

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
        "-H",
        "--headers",
        help='Optional headers string, e.g. "Authorization: Bearer x; Cookie: a=b"',
    )

    parser.add_argument(
        "-scf",
        "--skip-content-fetch",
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

    global args
    args = parser.parse_args()

    input_path = Path(args.input).expanduser().resolve()

    try:
        urls = read_urls(input_path)
    except Exception as e:
        logger.error(f"Failed to read input file: {e}")
        sys.exit(1)

    if not args.skip_content_fetch:

        headers = parse_headers(args.headers)

        ensure_output_dir()

        logger.info(f"Loaded {len(urls)} URLs")
        logger.info(f"Output directory for all files content: {OUTPUT_DIR_RAWFILES_CONTENT.resolve()}")
        # logger.info(f"Output directory for js files sourcemaps: {OUTPUT_DIR_JSFILES_SOURCEMAPS.resolve()}")
        logger.info(f"Output directory for js files unpacked: {OUTPUT_DIR_JSFILES_UNPACKED.resolve()}")

        # Start timing
        start_time = time.time()

        for url in urls:
            fetch_and_save_content(url, headers)

        # Calculate elapsed time
        elapsed_time = time.time() - start_time

        logger.info("=" * 60)
        logger.info("Fetching completed - Summary")
        logger.info("=" * 60)
        logger.info(f"Time taken: {elapsed_time:.2f} seconds")
        logger.info(f"Duplicated sources skipped: {_skipped_duplicate_sources}")
        logger.info(f"Duplicated sourcemaps skipped: {_skipped_duplicate_maps}")
        logger.info(f"Unique sources saved: {len(_content_hashes)}")
        logger.info(f"Unique sourcemaps processed: {len(_processed_sourcemaps)}")
        
        # Log directory sizes (in MB)
        raw_size = get_directory_size(OUTPUT_DIR_RAWFILES_CONTENT)
        unpacked_size = get_directory_size(OUTPUT_DIR_JSFILES_UNPACKED)
        logger.info(f"Size of {OUTPUT_DIR_RAWFILES_CONTENT}: {raw_size / 1024 / 1024:.2f} MB")
        logger.info(f"Size of {OUTPUT_DIR_JSFILES_UNPACKED}: {unpacked_size / 1024 / 1024:.2f} MB")
        logger.info(f"Total size: {(raw_size + unpacked_size) / 1024 / 1024:.2f} MB")
        logger.info("=" * 60)

    # semgrep_secrets_scan_content(args)

    # logger.info(f"semgrep secrets scan completed")


if __name__ == "__main__":
    main()
