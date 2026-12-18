"""Offline strict CERTIFICATE-envelope inventory. Original MIT; no X.509 validation."""
import argparse
import base64
import binascii
import hashlib
import json
import re

MAX_BYTES = 1024 * 1024
MAX_BLOCKS = 100
MAX_DECODED_BYTES = 65536
BEGIN = '-----BEGIN CERTIFICATE-----'
END = '-----END CERTIFICATE-----'


def inventory(raw, *, fingerprints=False):
    if type(fingerprints) is not bool:
        raise ValueError('fingerprints must be boolean')
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise ValueError('input must be bytes at most1MiB')
    try:
        text = raw.decode('ascii').replace('\r\n', '\n')
    except UnicodeDecodeError:
        raise ValueError('ASCII envelope input required') from None
    if '\r' in text:
        raise ValueError('bare CR unsupported')
    blocks, pending = [], None
    begin_line = None
    for number, line in enumerate(text.split('\n'), 1):
        if pending is None:
            if line == '':
                continue
            if line != BEGIN or len(blocks) >= MAX_BLOCKS:
                raise ValueError('invalid boundary, outside text or block limit')
            pending, begin_line = [], number
        elif line == END:
            if not pending:
                raise ValueError('empty envelope')
            encoded = ''.join(pending).encode('ascii')
            try:
                decoded = base64.b64decode(encoded, validate=True)
            except binascii.Error:
                raise ValueError('invalid base64') from None
            if not 1 <= len(decoded) <= MAX_DECODED_BYTES or base64.b64encode(decoded) != encoded:
                raise ValueError('noncanonical base64 or decoded limit')
            blocks.append(dict(index=len(blocks)+1, begin_line=begin_line,
                               end_line=number, decoded_bytes=len(decoded)))
            if fingerprints:
                blocks[-1]['sha256'] = hashlib.sha256(decoded).hexdigest()
            pending = None
        else:
            if (not 1 <= len(line) <= 64 or not re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', line)
                    or (pending and len(pending[-1]) != 64)):
                raise ValueError('invalid base64 line or wrapping')
            pending.append(line)
    if pending is not None or not blocks:
        raise ValueError('truncated input or no envelopes')
    result = dict(schema_version=1, blocks=blocks, envelope_only=True,
                x509_verified=False, trust_verified=False, network_requests=0)
    if fingerprints:
        groups = {}
        for block in blocks:
            groups.setdefault(block['sha256'], []).append(block['index'])
        result['duplicate_groups'] = [dict(sha256=digest, block_indices=indices)
                                      for digest, indices in groups.items() if len(indices) > 1]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', help='local ASCII PEM envelope file, maximum1MiB')
    parser.add_argument('--fingerprints', action='store_true', help='SHA-256 of decoded bytes and digest-matching block groups; no trust validation')
    args = parser.parse_args(argv)
    try:
        with open(args.input, 'rb') as stream:
            raw = stream.read(MAX_BYTES+1)
        result = inventory(raw, fingerprints=args.fingerprints)
    except (OSError, ValueError):
        parser.exit(2, 'error: invalid or unreadable PEM envelope input\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
