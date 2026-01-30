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
import subprocess
import sys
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
    if re.search(r'\.(css|scss|png|jpg|jpeg|gif|svg|map)$', source_path, re.IGNORECASE):
        return True
    
    # Skip webpack runtime / bootstrap internal modules
    # Filter paths without extensions or containing runtime/bootstrap
    if source_path.rfind('/webpack/') != -1:
        return True
    
    
    # Skip node_modules unless it also contains 'internal'
    if 'node_modules' in source_path and 'internal' not in source_path:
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
        logger.info(f"Detected duplicated source with hash {content_hash}")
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
        
        # Write content if we successfully obtained it
        # TODO 
        if is_duplicated_source(content):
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
    if map_url in _processed_sourcemaps:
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


def semgrep_secrets_scan_content():
    
    # TODO : refactor spawn child process and make it run iteratively semgrep targetting single sources directories and bundles directory
    for item in iter_scan_targets():
        subprocess.run(["semgrep", "scan", "--config=p/secrets", "--config=$HOME/.semgrep/general_secrets_rules/*.yaml", "--json", "--json-output=semgrep_secrets_detedted_sources.json", item])


def main():
    # TODO
    # check for semgrep intallation and usabiility
    # check for login to semgrep platform - necessarry to run pro rules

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

        for url in urls:
            fetch_and_save_content(url, headers)

        logger.info(f"files and unpacked sources fetching completed")

    # TODO
    # log number of duplicated sources and maps skipped
    # log time taken
    # log size of output directories similar to du -sh

    semgrep_secrets_scan_content()

    logger.info(f"semgrep secrets scan completed")


if __name__ == "__main__":
    main()
