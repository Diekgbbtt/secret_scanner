#!/usr/bin/env python3

import argparse
import os
import sys
import requests
from urllib.parse import urlparse, parse_qs
from pathlib import Path


OUTPUT_DIR = Path("hv_files_content")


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


def filename_from_url(url: str) -> str:
    parsed = urlparse(url)

    # remove query params
    path = parsed.path.rstrip("/")

    name = os.path.basename(path)

    if not name:
        # fallback for URLs like https://example.com/
        name = parsed.netloc.replace(".", "_")

    return name


def ensure_output_dir():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def fetch_and_save(url: str, headers: dict = {}):
    print(f"[+] Fetching: {url}")

    try:
        resp = requests.get(url, headers=headers, timeout=15)

        # Raise exception for 4xx / 5xx
        if not resp.ok:
            raise requests.HTTPError(
                f"HTTP {resp.status_code} for {url}",
                response=resp,
            )

        filename = filename_from_url(url)
        output_path = OUTPUT_DIR / filename

        with output_path.open("wb") as f:
            f.write(resp.content)

        print(f"    -> saved to {output_path}")

    except requests.HTTPError as e:
        print(f"[!] HTTP error: {e}")

    except requests.ConnectionError:
        print(f"[!] Connection error while requesting {url}")

    except requests.Timeout:
        print(f"[!] Timeout while requesting {url}")

    except Exception as e:
        print(f"[!] Unexpected error for {url}: {e}")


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
        "-H",
        "--headers",
        help='Optional headers string, e.g. "Authorization: Bearer x; Cookie: a=b"',
    )

    args = parser.parse_args()

    input_path = Path(args.input).expanduser().resolve()

    try:
        urls = read_urls(input_path)
    except Exception as e:
        print(f"[!] Failed to read input file: {e}")
        sys.exit(1)

    headers = parse_headers(args.headers)

    ensure_output_dir()

    print(f"[*] Loaded {len(urls)} URLs")
    print(f"[*] Output directory: {OUTPUT_DIR.resolve()}")

    for url in urls:
        fetch_and_save(url, headers)


if __name__ == "__main__":
    main()
