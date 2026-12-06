# passkey-assert-check

Check that your server's logged passkey sign-in decisions follow WebAuthn Level 3 rules: rpIdHash, clientData, UP/UV/BE/BS flags, and signature counters.

[![Checks](https://github.com/bde-labs/passkey-assert-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/passkey-assert-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

Replay synthetic passkey sign-in logs offline with Python 3.10 or newer.

This tool checks logged server decisions against WebAuthn Level 3. It does not verify cryptographic signatures and is not a replacement for a WebAuthn verification library. Use synthetic data only.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/passkey-assert-check passkey-assert-check signins.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/passkey-assert-check
passkey-assert-check --json signins.json

# Or clone the repository and run the module on bundled samples
git clone https://github.com/bde-labs/passkey-assert-check.git && cd passkey-assert-check
python3 -B -m passkey_assert_check samples/valid.json
python3 -B -m passkey_assert_check --json samples/fail.json
bash check
```

Example output for `python3 -B -m passkey_assert_check samples/fail.json` (exit status 1; `samples/valid.json` prints nothing and exits 0):

```text
samples/fail.json:0 authdata error: rpIdHash mismatch for example.com (expected=a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947, stated=0c6ca0839c3a5683557833f618a2556665df2a088964787d53850b4ad4d3bedc)
samples/fail.json:2 client-data error: invalid clientData type (expected=webauthn.get, stated=webauthn.create)
samples/fail.json:4 client-data error: clientData origin not allowed (expected=https://example.com, stated=https://example.com:8443)
samples/fail.json:6 flags-policy error: UP flag must be set (expected=UP=true, stated=UP=false)
samples/fail.json:8 flags-policy error: BS cannot be set when BE is clear (expected=BS=false when BE=false, stated=BE=false,BS=true)
samples/fail.json:10 counter-and-record error: clone_signal event must be rejected under counter_policy=reject (expected=accepted=false, stated=accepted=true)
...
```

## Usage and exit codes

```sh
python3 -B -m passkey_assert_check [--json] FILE...
```

Each JSON file contains RP policy, initial credential records, and sequential assertion events with stated decisions and records. Files are validated before replay and have independent state. Text output lists one finding per line; line breaks and lone surrogates in file names, messages, and error text are shown as escapes such as `\n` and `\u2028`. `--json` adds structured findings and summary counts. Exit codes are 0 for no errors, 1 for findings with errors, and 2 for invalid input or invocation.

## Contributing

Bug reports and new synthetic replay cases are welcome. Open an issue at https://github.com/bde-labs/passkey-assert-check/issues or start a conversation at https://github.com/bde-labs/passkey-assert-check/discussions. Run `bash check` before you send a pull request.
