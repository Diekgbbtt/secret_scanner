#!/usr/bin/env python3

"""
Scan a list of files for secrets/tokens/keys from a list of URLs.
Including client-side js bundles unpacking through map files.
"""

import argparse
import os
import sys
import requests
from urllib.parse import urlparse, ParseResult
from pathlib import Path


# TODO configurable with spcecific arguments
OUTPUT_DIR_ALLFILES_CONTENT = Path("hv_files_content")
OUTPUT_DIR_JSFILES_SOURCEMAPS = Path("js_files_sourcemaps")
OUTPUT_DIR_JSFILES_UNPACKED = Path("js_files_unpacked")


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
    full = parsed_url.netloc + parsed_url.path

    # strip trailing slash
    full = full.rstrip("/")

    # replace separators to make it filesystem-safe + readable
    full = full.replace("/", "_").replace(".", "_")

    # fallback if everything disappeared (edge case)
    if not full:
        full = "root"

    return full


def ensure_output_dir():
    OUTPUT_DIR_ALLFILES_CONTENT.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR_JSFILES_SOURCEMAPS.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR_JSFILES_UNPACKED.mkdir(parents=True, exist_ok=True)


def fetch_and_save_content(url: str, headers: dict = {}):
    print(f"[+] Fetching: {url}")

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
        output_path = OUTPUT_DIR_ALLFILES_CONTENT / filename

        with output_path.open("wb") as f:
            f.write(resp.content)

        print(f"    -> saved to {output_path}")

        # detect if JS file looking for .js extension in the url path - parse url string with urlparse() and remove any url query
        if parsed_url.path.endswith(".js"):
            print(f"[+] JS file detected: {url}")
            # if so try to parse from the content sourceMappingURL keyword and get value after = (.map url)
            if resp.content.find(b"sourceMappingURL=") != -1: # probably decode utf-8 required here
                pass
            # if sourceMappingURL kw is not found, postfix .map to the url and fetch the built or retrieved .map file
            else:
                # fetch the built or retrieved .map file
                    # if successful response save body to a specific file with js bundle file name in the proper directory, prefixed with 'map_' 
                        # parse file for sources and sourcesContent fields
                            # if both are found, traverse symmetrically both lists and save the content of each source file, in the proper directory OUTPUT_DIR_JSFILES_UNPACKED, from this base direcotry build dinamically the paths to soruce files replicating source file paths
                            # if sourcesContent is empty, try to fetch each source.
                                # handle url schema, replace with https:// and add original url domain name to reconstruct as much as possible a potential valid path in the target file system - consdering the scenario of local build directly in prod environment
                                # request the built url
                                # save body to a specific file with js bundle file name in the proper directory, prefixed with 'map_' 
            

    except requests.HTTPError as e:
        print(f"[!] HTTP error: {e}")

    except requests.ConnectionError:
        print(f"[!] Connection error while requesting {url}")

    except requests.Timeout:
        print(f"[!] Timeout while requesting {url}")

    except Exception as e:
        print(f"[!] Unexpected error for {url}: {e}")



def scan_retrieved_hv_files_content():
    pass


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
    print(f"[*] Output directory for all files content: {OUTPUT_DIR_ALLFILES_CONTENT.resolve()}")
    print(f"[*] Output directory for js files sourcemaps: {OUTPUT_DIR_JSFILES_SOURCEMAPS.resolve()}")
    print(f"[*] Output directory for js files unpacked: {OUTPUT_DIR_JSFILES_UNPACKED.resolve()}")

    for url in urls:
        fetch_and_save_content(url, headers)

    # scan_retrieved_hv_files_content()

if __name__ == "__main__":
    main()
