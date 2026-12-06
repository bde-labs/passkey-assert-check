import json
import sys
from . import SchemaError, replay, validate

USAGE = 'usage: python3 -B -m passkey_assert_check [--json] FILE...'


def _text_message(message: str) -> str:
    # These are all the characters Python recognizes as line boundaries.
    breaks = '\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029'
    return ''.join(char.encode('unicode_escape').decode('ascii') if char in breaks or 0xd800 <= ord(char) <= 0xdfff else char for char in message)


def main(args: list[str]) -> int:
    paths = []
    json_output = False
    options = True
    for arg in args:
        if options and arg == '--':
            options = False
        elif options and arg == '--json':
            json_output = True
        elif options and arg in ('-h', '--help'):
            print(USAGE)
            return 0
        elif options and arg.startswith('-'):
            print(_text_message(f'unknown option: {arg}'), file=sys.stderr)
            return 2
        else:
            paths.append(arg)
    if not paths:
        print('at least one file is required', file=sys.stderr)
        return 2
    documents = []
    for path in paths:
        try:
            with open(path, encoding='utf-8') as source:
                documents.append(validate(json.load(source)))
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            print(_text_message(f'{path}: {exc}'), file=sys.stderr)
            return 2
    findings = []
    for path, doc in zip(paths, documents):
        try:
            findings.extend(replay(doc, path))
        except SchemaError as exc:
            print(_text_message(f'{path}: {exc}'), file=sys.stderr)
            return 2
    errors = sum(f['severity'] == 'error' for f in findings)
    if json_output:
        print(json.dumps({'findings': findings, 'summary': {'files': len(paths), 'events': sum(len(d['events']) for d in documents), 'errors': errors, 'warnings': sum(f['severity'] == 'warning' for f in findings), 'infos': sum(f['severity'] == 'info' for f in findings)}}, indent=2))
    else:
        for f in findings:
            print(f"{_text_message(f['file'])}:{f['event_index']} {f['check_id']} {f['severity']}: {_text_message(f['message'])}")
    return 1 if errors else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:])


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
