"""Replay synthetic WebAuthn assertion decisions."""

import hashlib
import re
from typing import Any, Iterable


class SchemaError(ValueError):
    pass


def _object(value: Any, required: Iterable[str], optional: Iterable[str] = ()) -> None:
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise SchemaError('invalid object keys')
    if any(v is None for v in value.values()):
        raise SchemaError('null is not allowed')


def _type(value: Any, kind: type) -> None:
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise SchemaError('invalid field type')


def _uint(value: Any) -> None:
    _type(value, int)
    if not 0 <= value <= 4294967295:
        raise SchemaError('counter out of range')


def validate(data: Any) -> dict[str, Any]:
    _object(data, ('rp', 'credentials', 'events'))
    rp = data['rp']
    _object(rp, ('id', 'origins', 'allow_cross_origin', 'top_origins', 'uv_required', 'counter_policy', 'uses_backup_state'))
    _type(rp['id'], str)
    if not rp['id'].strip():
        raise SchemaError('empty RP id')
    for key in ('origins', 'top_origins'):
        _type(rp[key], list)
        for item in rp[key]:
            _type(item, str)
            if not item:
                raise SchemaError('empty origin')
    for key in ('allow_cross_origin', 'uv_required', 'uses_backup_state'):
        _type(rp[key], bool)
    _type(rp['counter_policy'], str)
    if rp['counter_policy'] not in ('reject', 'flag'):
        raise SchemaError('invalid counter policy')
    _type(data['credentials'], list)
    ids = set()
    for cred in data['credentials']:
        _object(cred, ('id', 'sign_count', 'backup_eligible', 'backup_state', 'uv_initialized'))
        _type(cred['id'], str)
        if not cred['id'].strip() or cred['id'] in ids:
            raise SchemaError('empty or duplicate credential id')
        ids.add(cred['id'])
        _uint(cred['sign_count'])
        for key in ('backup_eligible', 'backup_state', 'uv_initialized'):
            _type(cred[key], bool)
    _type(data['events'], list)
    for event in data['events']:
        _object(event, ('credential', 'expected_challenge_b64url', 'client_data', 'authenticator_data_hex', 'uv_init_authorized', 'stated'))
        _type(event['credential'], str)
        if event['credential'] not in ids:
            raise SchemaError('unknown credential')
        _type(event['expected_challenge_b64url'], str)
        if not re.fullmatch(r'[A-Za-z0-9_-]+', event['expected_challenge_b64url']):
            raise SchemaError('invalid challenge')
        raw = event['authenticator_data_hex']
        _type(raw, str)
        if len(raw) % 2 or not re.fullmatch(r'[0-9a-fA-F]+', raw):
            raise SchemaError('invalid authenticator data hex')
        _type(event['uv_init_authorized'], bool)
        client = event['client_data']
        _object(client, ('type', 'challenge', 'origin'), ('crossOrigin', 'topOrigin'))
        for key in ('type', 'challenge', 'origin'):
            _type(client[key], str)
        if 'crossOrigin' in client:
            _type(client['crossOrigin'], bool)
        if 'topOrigin' in client:
            _type(client['topOrigin'], str)
        stated = event['stated']
        _object(stated, ('accepted', 'clone_signal', 'record'))
        _type(stated['accepted'], bool)
        _type(stated['clone_signal'], bool)
        record = stated['record']
        _object(record, ('sign_count', 'backup_state', 'uv_initialized'))
        _uint(record['sign_count'])
        _type(record['backup_state'], bool)
        _type(record['uv_initialized'], bool)
    return data


def _string(value: Any) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


def replay(data: dict[str, Any], filename: str) -> list[dict[str, Any]]:
    rp = data['rp']
    states = {c['id']: c.copy() for c in data['credentials']}
    findings = []
    for index, event in enumerate(data['events']):
        prior = states[event['credential']]
        stated = event['stated']
        accepted = stated['accepted']
        raw = bytes.fromhex(event['authenticator_data_hex'])
        failed = False

        def add(check: str, severity: str, message: str, expected: Any, actual: Any) -> None:
            expected, actual = _string(expected), _string(actual)
            findings.append(dict(file=filename, event_index=index, credential=event['credential'], check_id=check,
                                 severity=severity, message=f'{message} (expected={expected}, stated={actual})',
                                 expected=expected, stated=actual))

        def failure(check: str, message: str, expected: Any, actual: Any) -> None:
            nonlocal failed
            failed = True
            if accepted:
                add(check, 'error', message, expected, actual)

        if len(raw) < 37:
            failure('authdata', 'authenticator data too short', '>=37 bytes', f'{len(raw)} bytes')
        else:
            flags = raw[32]
            count = int.from_bytes(raw[33:37], 'big')
            names = ','.join(name for bit, name in ((0x40, 'AT'), (0x80, 'ED')) if flags & bit)
            if names:
                add('authdata', 'info', 'AT or ED data not parsed', 'AT=0,ED=0 or external parser', f'flags=0x{flags:02x} ({names}), length={len(raw)} bytes')
            elif len(raw) != 37:
                failure('authdata', 'unexpected authenticator data length with AT=0 and ED=0', '37 bytes', f'{len(raw)} bytes')
            names = ','.join(name for bit, name in ((0x02, 'RFU1'), (0x20, 'RFU2')) if flags & bit)
            if names:
                add('authdata', 'warning', 'reserved RFU flag bit(s) set', '0', names)
            try:
                rp_id_bytes = rp['id'].encode('utf-8')
            except UnicodeEncodeError as exc:
                raise SchemaError('RP id is not valid UTF-8') from exc
            expected_hash = hashlib.sha256(rp_id_bytes).hexdigest()
            if raw[:32].hex() != expected_hash:
                failure('authdata', f"rpIdHash mismatch for {rp['id']}", expected_hash, raw[:32].hex())
        client = event['client_data']
        if client['type'] != 'webauthn.get':
            failure('client-data', 'invalid clientData type', 'webauthn.get', client['type'])
        if client['challenge'] != event['expected_challenge_b64url']:
            failure('client-data', 'clientData challenge mismatch', event['expected_challenge_b64url'], client['challenge'])
        if client['origin'] not in rp['origins']:
            failure('client-data', 'clientData origin not allowed', ','.join(rp['origins']), client['origin'])
        cross = client.get('crossOrigin', False)
        if cross and not rp['allow_cross_origin']:
            failure('client-data', 'crossOrigin assertion not allowed', False, True)
        if 'topOrigin' in client:
            if not (cross and rp['allow_cross_origin'] and client['topOrigin'] in rp['top_origins']):
                failure('client-data', 'topOrigin not allowed', ','.join(rp['top_origins']), client['topOrigin'])
        elif cross and rp['allow_cross_origin']:
            failure('client-data', 'topOrigin required for crossOrigin assertion', ','.join(rp['top_origins']), '')
        if len(raw) >= 37:
            up, uv, be, bs = (bool(flags & bit) for bit in (1, 4, 8, 16))
            if not up:
                failure('flags-policy', 'UP flag must be set', 'UP=true', 'UP=false')
            if rp['uv_required'] and not uv:
                failure('flags-policy', 'UV flag required by RP policy', 'UV=true', 'UV=false')
            if bs and not be:
                failure('flags-policy', 'BS cannot be set when BE is clear', 'BS=false when BE=false', 'BE=false,BS=true')
            if rp['uses_backup_state'] and be != prior['backup_eligible']:
                failure('flags-policy', 'BE flag changed from stored backup_eligible', prior['backup_eligible'], be)
            clone = (prior['sign_count'] > 0 or count > 0) and count <= prior['sign_count']
            if not failed and not clone and not accepted:
                add('flags-policy', 'info', 'passing event stated rejected', 'accepted or signature-rejected', 'rejected')
            expected_clone = False if failed and not accepted else clone
        else:
            expected_clone = False
        if stated['clone_signal'] != expected_clone:
            add('counter-and-record', 'error', 'clone_signal mismatch', expected_clone, stated['clone_signal'])
        if len(raw) >= 37 and clone and rp['counter_policy'] == 'reject' and accepted:
            add('counter-and-record', 'error', 'clone_signal event must be rejected under counter_policy=reject', 'accepted=false', 'accepted=true')
        should_accept = not failed and not (len(raw) >= 37 and clone and rp['counter_policy'] == 'reject')
        if len(raw) >= 37 and should_accept and accepted:
            expected_record = dict(sign_count=count, backup_state=bs, uv_initialized=prior['uv_initialized'] or (uv and event['uv_init_authorized']))
            states[event['credential']] = dict(prior, **expected_record)
        else:
            expected_record = prior
        for key in ('sign_count', 'backup_state', 'uv_initialized'):
            if stated['record'][key] != expected_record[key]:
                add('counter-and-record', 'error', f'record {key} mismatch', expected_record[key], stated['record'][key])
    return findings
