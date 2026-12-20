"""Offline HTML PEM-link inventory. Does not fetch URLs or validate certificates."""
import argparse
from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_BYTES = 1024 * 1024
MAX_ANCHORS = 10000


def parts(value):
    if (not isinstance(value, str) or not value or len(value) > 2048
            or any(ord(c) <= 32 or ord(c) >= 127 for c in value) or '\\' in value
            or re.search(r'%(?![0-9A-Fa-f]{2})', value)):
        raise ValueError('URL must be nonblank ASCII without whitespace, controls or invalid escapes')
    p = urlsplit(value)
    if p.netloc.endswith(':'):
        raise ValueError('explicit port must not be empty')
    if p.scheme not in ('http', 'https') or not p.hostname or p.username is not None or p.password is not None:
        raise ValueError('HTTP(S) URL without credentials required')
    host = p.hostname.lower()
    if len(host) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                              for label in host.split('.')):
        raise ValueError('ASCII DNS or IPv4-style host required')
    port = p.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError('port out of range')
    return p, (p.scheme, host, port or (443 if p.scheme == 'https' else 80))


def inventory(html, base_url, *, reject_query=False):
    if type(reject_query) is not bool:
        raise ValueError('reject_query must be boolean')
    if (not isinstance(html, str) or len(html) > MAX_BYTES
            or len(html.encode('utf-8')) > MAX_BYTES):
        raise ValueError('HTML must be text at most 1 MiB UTF-8')
    base, origin = parts(base_url)
    if '?' in base_url or '#' in base_url:
        raise ValueError('base URL must omit query and fragment')

    class Parser(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.urls = set()
            self.anchors = 0
            self.rejected = 0
            self.reasons = dict.fromkeys(('missing_href', 'duplicate_href', 'invalid_url',
                                         'outside_origin', 'non_pem_suffix'), 0)
            if reject_query:
                self.reasons['query_disallowed'] = 0

        def reject(self, reason):
            self.rejected += 1
            self.reasons[reason] += 1

        def handle_starttag(self, tag, attrs):
            if tag != 'a':
                return
            self.anchors += 1
            if self.anchors > MAX_ANCHORS:
                raise ValueError('more than 10000 anchors')
            hrefs = [value for key, value in attrs if key == 'href']
            if not hrefs:
                self.reject('missing_href')
                return
            if len(hrefs) > 1:
                self.reject('duplicate_href')
                return
            try:
                href = hrefs[0]
                if not isinstance(href, str) or not href or any(ord(c) <= 32 or ord(c) >= 127 for c in href) or '\\' in href:
                    raise ValueError('invalid href text')
                # Validate before joining can discard malformed path segments.
                if re.search(r'%(?![0-9A-Fa-f]{2})', href):
                    raise ValueError('invalid href percent escape')
                reference = urlsplit(href)
                if reference.scheme or href.startswith('//'):
                    # Joining can conceal a missing authority or an empty port.
                    parts(href if reference.scheme else base.scheme + ':' + href)
                p, target = parts(urljoin(base_url, href))
            except ValueError:
                self.reject('invalid_url')
                return
            if target != origin:
                self.reject('outside_origin')
                return
            # Joining/reconstruction can erase an explicit empty query delimiter.
            if reject_query and '?' in href.split('#', 1)[0]:
                self.reject('query_disallowed')
                return
            if not p.path.lower().endswith('.pem'):
                self.reject('non_pem_suffix')
                return
            scheme, host, port = target
            authority = host if port == (443 if scheme == 'https' else 80) else host + ':' + str(port)
            self.urls.add(urlunsplit((scheme, authority, p.path, p.query, '')))

    parser = Parser()
    parser.feed(html)
    parser.close()
    return {'base_url': base_url, 'urls': sorted(parser.urls), 'anchors_seen': parser.anchors,
            'rejected_anchors': parser.rejected, 'rejection_reasons': parser.reasons, 'network_requests': 0,
            'certificate_contents_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('html_file', help='local UTF-8 HTML, maximum 1 MiB')
    parser.add_argument('--base-url', required=True)
    parser.add_argument('--reject-query', action='store_true', help='reject href query delimiters, including empty queries')
    args = parser.parse_args()
    try:
        with open(args.html_file, 'rb') as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError('HTML exceeds 1 MiB')
        result = inventory(data.decode('utf-8'), args.base_url, reject_query=args.reject_query)
    except (OSError, ValueError):
        parser.exit(2, 'error: invalid or unreadable HTML input\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
