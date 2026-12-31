#!/usr/bin/env python3
"""Unified Token Monitor collectors and shared implementation."""

from __future__ import annotations

# ===== token_monitor_ua_exporter.py =====
import argparse
import concurrent.futures
import copy
import datetime as dt
import fnmatch
import glob
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterable
ua_SCRIPT_DIR = Path(__file__).resolve().parent
ua_REPO_ROOT = ua_SCRIPT_DIR.parent
ua_DEFAULT_CONFIG_PATH = ua_SCRIPT_DIR / 'token_monitor_ua_exporter.json'
ua_DEFAULT_LOG_GLOB = ua_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'request-logs' / 'requests-*.jsonl'
ua_DEFAULT_STATE_FILE = ua_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'token-monitor-ua-state.json'
ua_DEFAULT_PRICING_BINARY = ua_REPO_ROOT.parent / 'Token Monitor' / 'resources' / 'app.asar.unpacked' / 'node_modules' / '@tokscale' / 'cli-win32-x64-msvc' / 'bin' / 'tokscale.exe'
ua_PAYLOAD_MAX_BYTES = 900000
ua_STATE_VERSION = 2
ua_HEAD_SAMPLE_BYTES = 256
ua_DEFAULT_MAPPINGS: tuple[dict[str, Any], ...] = ({'name': 'codex', 'pattern': '^codex(?:[\\s/_-]|$)'}, {'name': 'claude', 'pattern': '^claude(?:[\\s/_-]|$)'}, {'name': 'curl', 'pattern': '^curl/'}, {'name': 'python-requests', 'pattern': '^python-requests/'}, {'name': 'python-urllib', 'pattern': '^python-urllib/'}, {'name': 'go-http-client', 'pattern': '^go-http-client/'}, {'name': 'node-fetch', 'pattern': '^(?:node-fetch|undici)/'}, {'name': 'axios', 'pattern': '^axios/'}, {'name': 'okhttp', 'pattern': '^okhttp/'}, {'name': 'wget', 'pattern': '^wget/'}, {'name': 'java', 'pattern': '^java/'}, {'name': 'browser', 'pattern': '^(?:mozilla|chrome|crios|firefox|safari|edg|edge)/'})
ua_DEFAULT_CONFIG: dict[str, Any] = {
    'hub_url': 'http://127.0.0.1:17321',
    'log_glob': str(ua_DEFAULT_LOG_GLOB),
    'state_file': str(ua_DEFAULT_STATE_FILE),
    'secret_file': '%APPDATA%\\Token Monitor\\credentials.json',
    'device_id': 'wb2api-ua-gateway',
    'hostname': '',
    'interval_seconds': 60,
    'utc_offset_minutes': 480,
    'time_zone_name': 'Asia/Shanghai',
    'exclude_clients': ['codex'],
    'legacy_missing_ua_client': 'codex',
    # ARTEX 与 Ghoul 不再使用独立 SSH/DB 采集器，统一按网关请求日志的 UA 归类。
    'mappings': [
        {'name': 'artex', 'pattern': '^Go-http-client/1\\.1$'},
        {'name': 'ghoul', 'pattern': '^Go-http-client/6\\.9$'},
        {'name': 'cobble', 'pattern': '^Cobble/0\\.1\\.0$'},
    ],
    # client_labels 在推送前会把客户端 key 重命名为映射值，Token Monitor 的内置图标和名称
    # 按规范 id（如 dsh、claude）匹配，因此默认保留原始 id，不要改成显示名。
    'client_labels': {},
    'history_daily_max_days': 370,
    'payload_max_bytes': ua_PAYLOAD_MAX_BYTES,
    'http_timeout_seconds': 15,
    'retry_attempts': 5,
    'pricing_binary': str(ua_DEFAULT_PRICING_BINARY),
    'pricing_cache_ttl_seconds': 86400,
    'pricing_failure_cache_ttl_seconds': 300,
    'pricing_timeout_seconds': 12,
    'pricing_min_model_tokens': 0,
    'pricing_max_lookups_per_run': 32,
    'pricing_concurrency': 6,
    'pricing_offline': True,
}

class ua_ConfigError(RuntimeError):
    """Configuration or persisted-state error."""

class ua_PushAuthError(RuntimeError):
    """The Hub rejected authentication."""

class ua_PushPayloadError(RuntimeError):
    """The Hub rejected the payload shape or size."""

class ua_PushRetryError(RuntimeError):
    """All retryable HTTP attempts failed."""

class ua_UAClassifier:

    def __init__(self, mappings: Iterable[dict[str, Any]]=(), exclude_clients: Iterable[str]=('codex',), legacy_missing_ua_client: str='codex') -> None:
        self.rules: list[tuple[str, re.Pattern[str], bool]] = []
        for item in list(mappings) + list(ua_DEFAULT_MAPPINGS):
            if not isinstance(item, dict):
                raise ua_ConfigError('mapping entries must be JSON objects')
            name = ua_sanitize_client_name(item.get('name'))
            pattern = str(item.get('pattern') or '')
            if not name or not pattern:
                raise ua_ConfigError('each mapping requires a non-empty name and pattern')
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise ua_ConfigError(f'invalid UA mapping regex {pattern!r}: {exc}') from exc
            self.rules.append((name, compiled, item.get('exclude') is True))
        self.exclude_clients = {ua_sanitize_client_name(value) for value in exclude_clients if ua_sanitize_client_name(value)}
        self.legacy_missing_ua_client = ua_sanitize_client_name(legacy_missing_ua_client) or 'unknown'

    def classify(self, user_agent: Any) -> tuple[str, bool]:
        raw = str(user_agent or '').strip()
        for (name, pattern, rule_excluded) in self.rules:
            if pattern.search(raw):
                return (name, rule_excluded or name in self.exclude_clients)
        name = ua_fallback_client_name(raw)
        return (name, name in self.exclude_clients)

    def classify_record(self, record: dict[str, Any]) -> tuple[str, bool]:
        if 'user_agent' not in record:
            name = self.legacy_missing_ua_client
            return (name, name in self.exclude_clients)
        return self.classify(record.get('user_agent'))

    def fingerprint(self) -> str:
        payload = {'rules': [{'name': name, 'pattern': pattern.pattern, 'exclude': excluded} for (name, pattern, excluded) in self.rules], 'exclude_clients': sorted(self.exclude_clients), 'legacy_missing_ua_client': self.legacy_missing_ua_client}
        raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
        return hashlib.sha256(raw).hexdigest()

def ua_sanitize_client_name(value: Any) -> str:
    raw = str(value or '').strip().lower()
    return re.sub('[^a-z0-9_-]+', '-', raw).strip('-')

def ua_fallback_client_name(user_agent: str) -> str:
    if not user_agent:
        return 'unknown'
    product = re.split('[/\\s;]', user_agent, maxsplit=1)[0]
    return ua_sanitize_client_name(product) or 'unknown'

def ua_parse_args(argv: list[str] | None=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Aggregate wb2api request logs by normalized User-Agent and push to Token Monitor.')
    parser.add_argument('--config', type=Path, help=f'JSON config path (default: {ua_DEFAULT_CONFIG_PATH} when it exists)')
    parser.add_argument('--log-dir', type=Path, help='directory containing requests-*.jsonl')
    parser.add_argument('--log-glob', help='explicit request-log glob')
    parser.add_argument('--state-file', type=Path, help='incremental state JSON path')
    parser.add_argument('--hub-url', help='Token Monitor Hub base URL')
    parser.add_argument('--secret-file', type=Path, help='Token Monitor credentials.json')
    parser.add_argument('--device-id', help='Token Monitor device id')
    parser.add_argument('--interval', type=int, help='loop interval in seconds')
    parser.add_argument('--pricing-binary', type=Path, help='Token Monitor/tokscale pricing executable')
    parser.add_argument('--no-pricing', action='store_true', help='disable model pricing and push zero costs')
    parser.add_argument('--once', action='store_true', help='run one export cycle and exit')
    parser.add_argument('--dry-run', action='store_true', help='parse and aggregate without pushing or persisting state')
    parser.add_argument('--print-payload', action='store_true', help='print the Token Monitor payload without pushing or persisting state')
    parser.add_argument('--rebuild', action='store_true', help='discard state and re-import all retained log files')
    parser.add_argument('--reset-state', action='store_true', help='delete the state file and exit')
    parser.add_argument('--verbose', action='store_true', help='log per-file import details')
    return parser.parse_args(argv)

def ua_deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for (key, value) in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = ua_deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result

def ua_resolve_path(value: Any, base: Path) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value or '')))
    path = Path(expanded)
    if not path.is_absolute():
        path = base / path
    return path.resolve()

def ua_resolve_optional_path(value: Any, base: Path) -> Path | None:
    if value in (None, ''):
        return None
    return ua_resolve_path(value, base)

def ua_load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_path = args.config
    if config_path is None and ua_DEFAULT_CONFIG_PATH.exists():
        config_path = ua_DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise ua_ConfigError(f'config file does not exist: {config_path}')
        try:
            raw = json.loads(config_path.read_text(encoding='utf-8-sig'))
        except (OSError, json.JSONDecodeError) as exc:
            raise ua_ConfigError(f'read config {config_path}: {exc}') from exc
        if not isinstance(raw, dict):
            raise ua_ConfigError('config root must be a JSON object')
        base_dir = config_path.parent
        config = ua_deep_merge(ua_DEFAULT_CONFIG, raw)
    else:
        base_dir = ua_SCRIPT_DIR
        config = copy.deepcopy(ua_DEFAULT_CONFIG)
    cli_base = Path.cwd()
    if args.log_glob:
        config['log_glob'] = str(ua_resolve_path(args.log_glob, cli_base))
        config.pop('log_dir', None)
    elif args.log_dir:
        config['log_dir'] = str(ua_resolve_path(args.log_dir, cli_base))
        config.pop('log_glob', None)
    if args.state_file:
        config['state_file'] = str(ua_resolve_path(args.state_file, cli_base))
    if args.hub_url:
        config['hub_url'] = args.hub_url
    if args.secret_file:
        config['secret_file'] = str(ua_resolve_path(args.secret_file, cli_base))
    if args.device_id:
        config['device_id'] = args.device_id
    if args.interval is not None:
        config['interval_seconds'] = args.interval
    if args.pricing_binary:
        config['pricing_binary'] = str(ua_resolve_path(args.pricing_binary, cli_base))
    if args.no_pricing:
        config['pricing_binary'] = ''
    config['verbose'] = bool(args.verbose)
    if config.get('log_glob'):
        config['log_glob'] = str(ua_resolve_path(config['log_glob'], base_dir))
    elif config.get('log_dir'):
        config['log_dir'] = str(ua_resolve_path(config['log_dir'], base_dir))
        config['log_glob'] = str(Path(config['log_dir']) / 'requests-*.jsonl')
    else:
        raise ua_ConfigError('config requires log_glob or log_dir')
    config['state_file'] = str(ua_resolve_path(config['state_file'], base_dir))
    config['secret_file'] = ua_resolve_optional_path(config.get('secret_file'), base_dir)
    config['hub_url'] = str(config.get('hub_url') or ua_DEFAULT_CONFIG['hub_url']).rstrip('/')
    config['device_id'] = ua_sanitize_client_name(config.get('device_id')) or 'wb2api-ua-gateway'
    config['interval_seconds'] = max(1, int(config.get('interval_seconds') or 60))
    config['utc_offset_minutes'] = int(config.get('utc_offset_minutes') or 0)
    config['time_zone_name'] = str(config.get('time_zone_name') or 'UTC+08:00')
    config['history_daily_max_days'] = max(1, int(config.get('history_daily_max_days') or 370))
    config['payload_max_bytes'] = max(1024, int(config.get('payload_max_bytes') or ua_PAYLOAD_MAX_BYTES))
    config['http_timeout_seconds'] = max(1, int(config.get('http_timeout_seconds') or 15))
    config['retry_attempts'] = max(1, int(config.get('retry_attempts') or 5))
    config['pricing_binary'] = ua_resolve_optional_path(config.get('pricing_binary'), base_dir)
    config['pricing_cache_ttl_seconds'] = max(0, int(config.get('pricing_cache_ttl_seconds') or 0))
    config['pricing_failure_cache_ttl_seconds'] = max(0, int(config.get('pricing_failure_cache_ttl_seconds') or 0))
    config['pricing_timeout_seconds'] = max(1, int(config.get('pricing_timeout_seconds') or 12))
    config['pricing_min_model_tokens'] = max(0, int(config.get('pricing_min_model_tokens') or 0))
    config['pricing_max_lookups_per_run'] = max(0, int(config.get('pricing_max_lookups_per_run') or 0))
    config['pricing_concurrency'] = max(1, int(config.get('pricing_concurrency') or 6))
    config['pricing_offline'] = config.get('pricing_offline') is not False
    if not isinstance(config.get('exclude_clients'), list):
        raise ua_ConfigError('exclude_clients must be a JSON array')
    config['legacy_missing_ua_client'] = ua_sanitize_client_name(config.get('legacy_missing_ua_client')) or 'unknown'
    if not isinstance(config.get('mappings'), list):
        raise ua_ConfigError('mappings must be a JSON array')
    if not isinstance(config.get('client_labels'), dict):
        raise ua_ConfigError('client_labels must be a JSON object')
    config['client_labels'] = {str(key).strip(): str(value).strip() for (key, value) in config['client_labels'].items() if str(key).strip() and str(value).strip()}
    return config

def ua_empty_period() -> dict[str, Any]:
    return {'totalTokens': 0, 'cacheReadTokens': 0, 'cacheWriteTokens': 0, 'outputTokens': 0, 'unclassifiedTokens': 0, 'timedTokens': 0, 'timedOutputTokens': 0, 'timedDurationMs': 0, 'messageCount': 0, 'clients': {}, 'clientMessages': {}, 'clientCacheReads': {}, 'clientCacheWrites': {}, 'clientOutputs': {}, 'clientUnclassifiedTokens': {}, 'models': {}, 'modelCacheReads': {}, 'modelCacheWrites': {}, 'modelOutputs': {}, 'modelUnclassifiedTokens': {}, 'clientModels': {}}
ua_PERIOD_SCALARS = ('totalTokens', 'cacheReadTokens', 'cacheWriteTokens', 'outputTokens', 'unclassifiedTokens', 'timedTokens', 'timedOutputTokens', 'timedDurationMs', 'messageCount')
ua_PERIOD_MAPS = ('clients', 'clientMessages', 'clientCacheReads', 'clientCacheWrites', 'clientOutputs', 'clientUnclassifiedTokens', 'models', 'modelCacheReads', 'modelCacheWrites', 'modelOutputs', 'modelUnclassifiedTokens')

def ua_clone_period(period: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(period)

def ua_add_number_map(target: dict[str, Any], source: dict[str, Any]) -> None:
    for (key, value) in source.items():
        target[key] = int(target.get(key, 0)) + int(value)

def ua_add_nested_number_map(target: dict[str, Any], source: dict[str, Any]) -> None:
    for (outer, values) in source.items():
        if not isinstance(values, dict):
            continue
        bucket = target.setdefault(outer, {})
        ua_add_number_map(bucket, values)

def ua_add_period(target: dict[str, Any], source: dict[str, Any]) -> None:
    for key in ua_PERIOD_SCALARS:
        target[key] = int(target.get(key, 0)) + int(source.get(key, 0))
    for key in ua_PERIOD_MAPS:
        ua_add_number_map(target.setdefault(key, {}), source.get(key, {}))
    ua_add_nested_number_map(target.setdefault('clientModels', {}), source.get('clientModels', {}))

def ua_display_client(client: Any, client_labels: dict[str, str] | None=None) -> str:
    raw = str(client or '')
    labels = client_labels or {}
    return labels.get(raw, raw)

def ua_relabel_number_map(values: dict[str, Any] | None, client_labels: dict[str, str] | None=None) -> dict[str, int]:
    out: dict[str, int] = {}
    for (client, value) in (values or {}).items():
        label = ua_display_client(client, client_labels)
        out[label] = int(out.get(label, 0)) + int(value)
    return dict(sorted(out.items()))

def ua_relabel_nested_number_map(values: dict[str, Any] | None, client_labels: dict[str, str] | None=None) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for (client, models) in (values or {}).items():
        if not isinstance(models, dict):
            continue
        label = ua_display_client(client, client_labels)
        bucket = out.setdefault(label, {})
        for (model, value) in models.items():
            bucket[str(model)] = int(bucket.get(str(model), 0)) + int(value)
    return {client: dict(sorted(models.items())) for (client, models) in sorted(out.items())}

def ua_nonnegative_int(value: Any) -> int:
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return 0
    return max(0, number)

def ua_parse_log_time(value: Any, offset_minutes: int) -> dt.datetime | None:
    text = str(value or '').strip()
    if not text:
        return None
    match = re.match('^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2})(?:\\.(\\d+))?(.*)$', text)
    if match:
        (base, fraction, suffix) = match.groups()
        if fraction:
            text = f"{base}.{fraction[:6].ljust(6, '0')}{suffix}"
        else:
            text = base + suffix
    try:
        parsed = dt.datetime.fromisoformat(text.replace('Z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone(dt.timedelta(minutes=offset_minutes)))
    return parsed.astimezone(dt.timezone.utc)

def ua_local_date_key(instant: dt.datetime, offset_minutes: int) -> str:
    local_zone = dt.timezone(dt.timedelta(minutes=offset_minutes))
    return instant.astimezone(local_zone).date().isoformat()

def ua_split_token_components(total: int, prompt_tokens: int, completion_tokens: int, cache_hit_tokens: int) -> tuple[int, int, int, int]:
    """Return Token Monitor components: unclassified, cacheRead, output, cacheMiss."""
    total = max(0, int(total))
    prompt_tokens = max(0, int(prompt_tokens))
    completion_tokens = max(0, int(completion_tokens))
    cache_hit_tokens = max(0, int(cache_hit_tokens))
    unclassified = min(total, max(0, total - prompt_tokens - completion_tokens))
    classified = total - unclassified
    cache_read = min(classified, cache_hit_tokens)
    output = min(classified - cache_read, completion_tokens)
    cache_miss = max(0, classified - cache_read - output)
    return (unclassified, cache_read, output, cache_miss)

def ua_add_record_to_period(period: dict[str, Any], record: dict[str, Any], classifier: ua_UAClassifier) -> tuple[str, str, bool]:
    egress = str(record.get('egress') or '').strip()
    if egress:
        client = ua_sanitize_client_name(egress) or 'mobile-cloud'
        excluded = client in classifier.exclude_clients
    else:
        (client, excluded) = classifier.classify_record(record)
    prompt = ua_nonnegative_int(record.get('prompt_tokens'))
    completion = ua_nonnegative_int(record.get('completion_tokens'))
    explicit_total = ua_nonnegative_int(record.get('total_tokens'))
    total = explicit_total if explicit_total > 0 else prompt + completion
    if total <= 0:
        return (client, '', excluded)
    if excluded:
        return (client, '', True)
    model = str(record.get('model') or '').strip().lower() or 'unknown'
    (unclassified, cache_read, output, _) = ua_split_token_components(total, prompt, completion, ua_nonnegative_int(record.get('cache_hit_tokens')))
    duration_ms = ua_nonnegative_int(record.get('duration_ms'))
    period['totalTokens'] += total
    period['cacheReadTokens'] += cache_read
    period['outputTokens'] += output
    period['unclassifiedTokens'] += unclassified
    period['timedTokens'] += total
    period['timedOutputTokens'] += output
    period['timedDurationMs'] += duration_ms
    period['messageCount'] += 1
    ua_add_number_map(period['clients'], {client: total})
    ua_add_number_map(period['clientMessages'], {client: 1})
    ua_add_number_map(period['clientCacheReads'], {client: cache_read})
    ua_add_number_map(period['clientOutputs'], {client: output})
    ua_add_number_map(period['clientUnclassifiedTokens'], {client: unclassified})
    ua_add_number_map(period['models'], {model: total})
    ua_add_number_map(period['modelCacheReads'], {model: cache_read})
    ua_add_number_map(period['modelOutputs'], {model: output})
    ua_add_number_map(period['modelUnclassifiedTokens'], {model: unclassified})
    client_models = period['clientModels'].setdefault(client, {})
    ua_add_number_map(client_models, {model: total})
    return (client, model, False)

def ua_empty_state() -> dict[str, Any]:
    return {'version': ua_STATE_VERSION, 'mappingFingerprint': '', 'files': {}, 'pricing': {}, 'updatedAt': ''}

def ua_migrate_state_v1(state: dict[str, Any]) -> None:
    for file_state in state.get('files', {}).values():
        if not isinstance(file_state, dict):
            continue
        for period in (file_state.get('days') or {}).values():
            if not isinstance(period, dict):
                continue
            period['unclassifiedTokens'] = 0
            period['clientUnclassifiedTokens'] = {}
            period['modelUnclassifiedTokens'] = {}
    state['version'] = ua_STATE_VERSION

def ua_load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return ua_empty_state()
    try:
        state = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise ua_ConfigError(f'read state {path}: {exc}') from exc
    if not isinstance(state, dict):
        raise ua_ConfigError(f'unsupported state version in {path}')
    if state.get('version') == 1:
        ua_migrate_state_v1(state)
    elif state.get('version') != ua_STATE_VERSION:
        raise ua_ConfigError(f'unsupported state version in {path}')
    if not isinstance(state.get('files'), dict):
        raise ua_ConfigError(f'invalid state files map in {path}')
    if not isinstance(state.get('pricing'), dict):
        state['pricing'] = {}
    return state

def ua_parse_pricing_output(raw: str) -> dict[str, float] | None:
    start = raw.find('{')
    if start < 0:
        return None
    try:
        payload = json.loads(raw[start:])
    except json.JSONDecodeError:
        return None
    pricing = payload.get('pricing') if isinstance(payload, dict) else None
    if not isinstance(pricing, dict):
        return None

    def price(name: str) -> float | None:
        value = pricing.get(name)
        if value is None:
            return None
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        return number if number >= 0 else None
    input_cost = price('inputCostPerToken')
    output_cost = price('outputCostPerToken')
    if input_cost is None and output_cost is None:
        return None
    return {'inputCostPerToken': input_cost or 0.0, 'outputCostPerToken': output_cost or 0.0, 'cacheReadInputTokenCost': price('cacheReadInputTokenCost') or 0.0, 'cacheCreationInputTokenCost': price('cacheCreationInputTokenCost') or 0.0, 'cacheCreationInputTokenCostAbove1hr': price('cacheCreationInputTokenCostAbove1hr') or 0.0}

def ua_pricing_model_candidates(model: str) -> list[str]:
    candidates: list[str] = []
    if ':' in model:
        stripped = model.split(':', 1)[1].strip()
        if stripped:
            candidates.append(stripped)
    if model not in candidates:
        candidates.append(model)
    return candidates

class ua_PricingProvider:

    def __init__(self, config: dict[str, Any], cache: dict[str, Any], now: dt.datetime, log_prefix: str='[ua-export]') -> None:
        binary = config.get('pricing_binary')
        self.binary = Path(binary) if binary else None
        self.cache = cache
        self.now = now
        self.log_prefix = log_prefix
        self.ttl_seconds = int(config.get('pricing_cache_ttl_seconds') or 0)
        self.failure_ttl_seconds = int(config.get('pricing_failure_cache_ttl_seconds') or 0)
        self.timeout_seconds = int(config.get('pricing_timeout_seconds') or 12)
        self.min_model_tokens = int(config.get('pricing_min_model_tokens') or 0)
        self.max_lookups_per_run = int(config.get('pricing_max_lookups_per_run') or 0)
        self.concurrency = max(1, int(config.get('pricing_concurrency') or 6))
        self.offline = config.get('pricing_offline', True) is not False
        self.warned_missing = False
        self.binary_available = bool(self.binary and self.binary.exists())

    def _cache_valid(self, entry: Any) -> bool:
        if not isinstance(entry, dict):
            return False
        rates = entry.get('rates')
        if not (isinstance(rates, dict) and rates) and entry.get('binaryAvailable') is not True:
            return False
        ttl_seconds = self.ttl_seconds if isinstance(rates, dict) and rates else self.failure_ttl_seconds
        fetched = entry.get('fetchedAt')
        if not isinstance(fetched, str):
            return False
        try:
            fetched_at = dt.datetime.fromisoformat(fetched.replace('Z', '+00:00'))
        except ValueError:
            return False
        if fetched_at.tzinfo is None:
            fetched_at = fetched_at.replace(tzinfo=dt.timezone.utc)
        age = (self.now - fetched_at.astimezone(dt.timezone.utc)).total_seconds()
        return age >= 0 and age <= ttl_seconds

    def _lookup(self, model: str) -> dict[str, float] | None:
        if not self.binary:
            return None
        if not self.binary.exists():
            if not self.warned_missing:
                print(f'{self.log_prefix} pricing disabled: missing {self.binary}', file=sys.stderr)
                self.warned_missing = True
            return None
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0
        for candidate in ua_pricing_model_candidates(model):
            command = [str(self.binary), 'pricing', candidate, '--json', '--no-spinner']
            if self.offline:
                command.append('--offline')
            try:
                completed = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=self.timeout_seconds, check=False, creationflags=creationflags)
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f'{self.log_prefix} pricing lookup failed for {candidate}: {exc}', file=sys.stderr)
                continue
            rates = ua_parse_pricing_output(completed.stdout or '')
            if rates:
                return rates
        return None

    def resolve_models(self, models: Iterable[str], model_totals: dict[str, int] | None=None) -> dict[str, dict[str, float]]:
        resolved: dict[str, dict[str, float]] = {}
        cached_count = 0
        pending: list[str] = []
        skipped_low_tokens = 0
        seen: set[str] = set()
        model_totals = model_totals or {}
        for raw_model in models:
            model = str(raw_model or '').strip().lower()
            if not model or model == 'unknown' or model in seen:
                continue
            seen.add(model)
            if not model or model == 'unknown':
                continue
            entry = self.cache.get(model)
            if self._cache_valid(entry):
                cached_count += 1
                rates = entry.get('rates')
                if isinstance(rates, dict):
                    resolved[model] = {str(key): float(value) for (key, value) in rates.items() if isinstance(value, (int, float))}
                continue
            total_tokens = int(model_totals.get(model, 0))
            if self.min_model_tokens > 0 and total_tokens < self.min_model_tokens:
                skipped_low_tokens += 1
                continue
            pending.append(model)
        deferred = 0
        if self.max_lookups_per_run > 0 and len(pending) > self.max_lookups_per_run:
            deferred = len(pending) - self.max_lookups_per_run
            pending = pending[:self.max_lookups_per_run]
        if pending and not self.binary_available:
            if not self.warned_missing:
                print(f'{self.log_prefix} pricing disabled: missing {self.binary}', file=sys.stderr)
                self.warned_missing = True
            return resolved
        if pending:
            print(f'{self.log_prefix} pricing start: cached={cached_count} lookups={len(pending)} deferred={deferred} low_token_skipped={skipped_low_tokens}', flush=True)
        if pending:
            workers = min(self.concurrency, len(pending))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(self._lookup, model): model for model in pending}
                for (completed_count, future) in enumerate(concurrent.futures.as_completed(futures), 1):
                    model = futures[future]
                    try:
                        rates = future.result()
                    except Exception as exc:
                        print(f'{self.log_prefix} pricing lookup failed for {model}: {exc}', file=sys.stderr)
                        rates = None
                    self.cache[model] = {'fetchedAt': ua_iso_z(self.now), 'rates': rates, 'binaryAvailable': self.binary_available}
                    if rates:
                        resolved[model] = rates
                    print(f"{self.log_prefix} pricing {completed_count}/{len(pending)} {model}: {('ok' if rates else 'not found')}", flush=True)
        if deferred:
            print(f'{self.log_prefix} pricing deferred {deferred} models to the next cycle', flush=True)
        return resolved

def ua_save_state(path: Path, state: dict[str, Any], now: dt.datetime) -> None:
    state['version'] = ua_STATE_VERSION
    state['updatedAt'] = ua_iso_z(now)
    path.parent.mkdir(parents=True, exist_ok=True)
    (fd, temp_name) = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(state, handle, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass

def ua_file_head_hash(path: Path) -> str:
    with path.open('rb') as handle:
        sample = handle.read(ua_HEAD_SAMPLE_BYTES)
    return hashlib.sha256(sample).hexdigest()

def ua_process_log_file(path: Path, file_state: dict[str, Any], classifier: ua_UAClassifier, offset_minutes: int) -> dict[str, int]:
    stats = {'new_lines': 0, 'accepted': 0, 'excluded': 0, 'ignored': 0, 'bad_lines': 0, 'reset': 0}
    size = path.stat().st_size
    head_hash = ua_file_head_hash(path)
    offset = max(0, int(file_state.get('offset', 0)))
    if offset > size or (file_state.get('headHash') and file_state.get('headHash') != head_hash):
        file_state['offset'] = 0
        file_state['days'] = {}
        offset = 0
        stats['reset'] = 1
    with path.open('rb') as handle:
        handle.seek(offset)
        chunk = handle.read()
    if not chunk:
        file_state['headHash'] = head_hash
        return stats
    complete_end = chunk.rfind(b'\n')
    if complete_end < 0:
        file_state['headHash'] = head_hash
        return stats
    complete = chunk[:complete_end + 1]
    file_state['offset'] = offset + len(complete)
    file_state['headHash'] = head_hash
    days = file_state.setdefault('days', {})
    for raw_line in complete.splitlines():
        if not raw_line.strip():
            continue
        stats['new_lines'] += 1
        try:
            record = json.loads(raw_line.decode('utf-8-sig'))
        except (UnicodeDecodeError, json.JSONDecodeError):
            stats['bad_lines'] += 1
            continue
        if not isinstance(record, dict):
            stats['bad_lines'] += 1
            continue
        instant = ua_parse_log_time(record.get('time'), offset_minutes)
        if instant is None:
            stats['bad_lines'] += 1
            continue
        day_key = ua_local_date_key(instant, offset_minutes)
        period = days.setdefault(day_key, ua_empty_period())
        (_, model, excluded) = ua_add_record_to_period(period, record, classifier)
        if excluded:
            stats['excluded'] += 1
        elif model:
            stats['accepted'] += 1
        else:
            stats['ignored'] += 1
    return stats

def ua_process_logs(config: dict[str, Any], state: dict[str, Any], classifier: ua_UAClassifier, now: dt.datetime) -> dict[str, int]:
    totals = {'files': 0, 'new_lines': 0, 'accepted': 0, 'excluded': 0, 'ignored': 0, 'bad_lines': 0, 'reset': 0}
    for path_text in sorted(glob.glob(config['log_glob'])):
        path = Path(path_text)
        if not path.is_file():
            continue
        name = path.name
        file_state = state['files'].setdefault(name, {'offset': 0, 'headHash': '', 'days': {}})
        try:
            stats = ua_process_log_file(path, file_state, classifier, int(config['utc_offset_minutes']))
        except OSError as exc:
            print(f'[ua-export] warning: skip {path}: {exc}', file=sys.stderr)
            continue
        totals['files'] += 1
        for (key, value) in stats.items():
            totals[key] += value
        if config.get('verbose'):
            print(f"[ua-export] file {name}: new={stats['new_lines']} accepted={stats['accepted']} excluded={stats['excluded']} ignored={stats['ignored']} bad={stats['bad_lines']}", flush=True)
    state['mappingFingerprint'] = classifier.fingerprint()
    state['updatedAt'] = ua_iso_z(now)
    return totals

def ua_collect_days(state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    days: dict[str, dict[str, Any]] = {}
    for file_state in state.get('files', {}).values():
        if not isinstance(file_state, dict):
            continue
        for (day, period) in (file_state.get('days') or {}).items():
            if not isinstance(period, dict):
                continue
            target = days.setdefault(day, ua_empty_period())
            ua_add_period(target, period)
    return days

def ua_collect_model_totals(state: dict[str, Any]) -> dict[str, int]:
    models: dict[str, int] = {}
    for period in ua_collect_days(state).values():
        for (model, tokens) in period.get('models', {}).items():
            key = str(model)
            models[key] = models.get(key, 0) + int(tokens)
    return models

def ua_aggregate_periods(days: dict[str, dict[str, Any]], predicate: Any=None) -> dict[str, Any]:
    result = ua_empty_period()
    for (day, period) in days.items():
        if predicate is not None and (not predicate(day)):
            continue
        ua_add_period(result, period)
    return result

def ua_iso_z(instant: dt.datetime) -> str:
    return instant.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')

def ua_period_windows(now: dt.datetime, offset_minutes: int, zone_name: str) -> dict[str, Any]:
    local_zone = dt.timezone(dt.timedelta(minutes=offset_minutes))
    local_now = now.astimezone(local_zone)
    today_start = dt.datetime(local_now.year, local_now.month, local_now.day, tzinfo=local_zone)
    month_start = dt.datetime(local_now.year, local_now.month, 1, tzinfo=local_zone)
    if month_start.month == 12:
        next_month = dt.datetime(month_start.year + 1, 1, 1, tzinfo=local_zone)
    else:
        next_month = dt.datetime(month_start.year, month_start.month + 1, 1, tzinfo=local_zone)
    return {'today': {'key': today_start.date().isoformat(), 'endsAt': ua_iso_z(today_start + dt.timedelta(days=1))}, 'month': {'key': f'{month_start.year:04d}-{month_start.month:02d}', 'endsAt': ua_iso_z(next_month)}, 'timeZone': zone_name}

def ua_round_cost(value: float) -> float:
    return float(round(float(value), 12))

def ua_calculate_period_costs(period: dict[str, Any], rates_by_model: dict[str, dict[str, float]] | None) -> tuple[float, dict[str, float], dict[str, float], dict[str, dict[str, float]]]:
    clients = {str(key): int(value) for (key, value) in period.get('clients', {}).items()}
    models = {str(key): int(value) for (key, value) in period.get('models', {}).items()}
    client_models = {str(client): {str(model): int(tokens) for (model, tokens) in (values or {}).items()} for (client, values) in period.get('clientModels', {}).items()}
    model_costs = {model: 0.0 for model in models}
    client_costs = {client: 0.0 for client in clients}
    client_model_costs = {client: {model: 0.0 for model in values} for (client, values) in client_models.items()}
    rates_by_model = rates_by_model or {}
    for (model, total_tokens) in models.items():
        rates = rates_by_model.get(model)
        if not rates or total_tokens <= 0:
            continue
        unclassified = min(total_tokens, max(0, int(period.get('modelUnclassifiedTokens', {}).get(model, 0))))
        cache_read = min(total_tokens - unclassified, max(0, int(period.get('modelCacheReads', {}).get(model, 0))))
        cache_write = min(total_tokens - unclassified - cache_read, max(0, int(period.get('modelCacheWrites', {}).get(model, 0))))
        output = min(total_tokens - unclassified - cache_read - cache_write, max(0, int(period.get('modelOutputs', {}).get(model, 0))))
        input_tokens = max(0, total_tokens - unclassified - cache_read - cache_write - output)
        cost = input_tokens * float(rates.get('inputCostPerToken', 0.0)) + output * float(rates.get('outputCostPerToken', 0.0)) + cache_read * float(rates.get('cacheReadInputTokenCost', 0.0)) + cache_write * float(rates.get('cacheCreationInputTokenCost', 0.0))
        if cost <= 0:
            continue
        cost = ua_round_cost(cost)
        model_costs[model] = cost
        for (client, values) in client_models.items():
            client_tokens = max(0, int(values.get(model, 0)))
            if client_tokens <= 0:
                continue
            share = cost * client_tokens / total_tokens
            client_model_costs.setdefault(client, {})[model] = ua_round_cost(share)
            client_costs[client] = ua_round_cost(client_costs.get(client, 0.0) + share)
    total_cost = ua_round_cost(sum(model_costs.values()))
    return (total_cost, model_costs, client_costs, client_model_costs)

def ua_period_to_payload(period: dict[str, Any], rates_by_model: dict[str, dict[str, float]] | None=None, client_labels: dict[str, str] | None=None) -> dict[str, Any]:
    models = dict(sorted(period.get('models', {}).items()))
    clients = ua_relabel_number_map(period.get('clients', {}), client_labels)
    client_models = ua_relabel_nested_number_map(period.get('clientModels', {}), client_labels)
    (total_cost, model_costs, client_costs, client_model_costs) = ua_calculate_period_costs(period, rates_by_model)
    client_costs_by_label: dict[str, float] = {}
    for (client, value) in client_costs.items():
        label = ua_display_client(client, client_labels)
        client_costs_by_label[label] = ua_round_cost(client_costs_by_label.get(label, 0.0) + float(value))
    client_model_costs_by_label: dict[str, dict[str, float]] = {}
    for (client, values) in client_model_costs.items():
        label = ua_display_client(client, client_labels)
        bucket = client_model_costs_by_label.setdefault(label, {})
        for (model, value) in values.items():
            bucket[model] = ua_round_cost(bucket.get(model, 0.0) + float(value))
    return {'capabilities': {'tokenComponents': True, 'throughput': True}, 'totalTokens': int(period.get('totalTokens', 0)), 'costUsd': total_cost, 'cacheReadTokens': int(period.get('cacheReadTokens', 0)), 'cacheWriteTokens': int(period.get('cacheWriteTokens', 0)), 'outputTokens': int(period.get('outputTokens', 0)), 'unclassifiedTokens': int(period.get('unclassifiedTokens', 0)), 'timedTokens': int(period.get('timedTokens', 0)), 'timedOutputTokens': int(period.get('timedOutputTokens', 0)), 'timedDurationMs': int(period.get('timedDurationMs', 0)), 'clients': clients, 'clientCosts': {client: client_costs_by_label.get(client, 0.0) for client in clients}, 'clientCacheReads': ua_relabel_number_map(period.get('clientCacheReads', {}), client_labels), 'clientCacheWrites': ua_relabel_number_map(period.get('clientCacheWrites', {}), client_labels), 'clientOutputs': ua_relabel_number_map(period.get('clientOutputs', {}), client_labels), 'clientUnclassifiedTokens': ua_relabel_number_map(period.get('clientUnclassifiedTokens', {}), client_labels), 'models': models, 'modelCosts': {model: model_costs.get(model, 0.0) for model in models}, 'modelCacheReads': dict(sorted(period.get('modelCacheReads', {}).items())), 'modelCacheWrites': {}, 'modelOutputs': dict(sorted(period.get('modelOutputs', {}).items())), 'modelUnclassifiedTokens': dict(sorted(period.get('modelUnclassifiedTokens', {}).items())), 'clientModels': client_models, 'clientModelCosts': {client: {model: client_model_costs_by_label.get(client, {}).get(model, 0.0) for model in values} for (client, values) in client_models.items()}, 'projects': {}, 'sessions': {}}

def ua_history_day(day: str, period: dict[str, Any], rates_by_model: dict[str, dict[str, float]] | None=None, client_labels: dict[str, str] | None=None) -> dict[str, Any]:
    (total_cost, model_costs, client_costs, _) = ua_calculate_period_costs(period, rates_by_model)
    per_client: dict[str, Any] = {}
    clients = ua_relabel_number_map(period.get('clients', {}), client_labels)
    for client in clients:
        source_clients = [raw for raw in period.get('clients', {}) if ua_display_client(raw, client_labels) == client]
        item: dict[str, Any] = {'tokens': int(clients.get(client, 0)), 'cost': ua_round_cost(sum((client_costs.get(raw, 0.0) for raw in source_clients))), 'messages': sum((int(period.get('clientMessages', {}).get(raw, 0)) for raw in source_clients))}
        for (key, source) in (('cacheReadTokens', 'clientCacheReads'), ('cacheWriteTokens', 'clientCacheWrites'), ('outputTokens', 'clientOutputs'), ('unclassifiedTokens', 'clientUnclassifiedTokens')):
            value = sum((int(period.get(source, {}).get(raw, 0)) for raw in source_clients))
            if value:
                item[key] = value
        per_client[client] = item
    per_model: dict[str, Any] = {}
    for (model, tokens) in sorted(period.get('models', {}).items()):
        item = {'tokens': int(tokens), 'cost': model_costs.get(model, 0.0)}
        for (key, source) in (('cacheReadTokens', 'modelCacheReads'), ('cacheWriteTokens', 'modelCacheWrites'), ('outputTokens', 'modelOutputs'), ('unclassifiedTokens', 'modelUnclassifiedTokens')):
            value = int(period.get(source, {}).get(model, 0))
            if value:
                item[key] = value
        per_model[model] = item
    return {'date': day, 'tokens': int(period.get('totalTokens', 0)), 'cost': total_cost, 'messages': int(period.get('messageCount', 0)), 'activeTimeMs': int(period.get('timedDurationMs', 0)), 'cacheReadTokens': int(period.get('cacheReadTokens', 0)), 'cacheWriteTokens': int(period.get('cacheWriteTokens', 0)), 'outputTokens': int(period.get('outputTokens', 0)), 'unclassifiedTokens': int(period.get('unclassifiedTokens', 0)), 'tokenComponentsAvailable': True, 'perClient': per_client, 'perModel': per_model}

def ua_monthly_history(days: dict[str, dict[str, Any]], rates_by_model: dict[str, dict[str, float]] | None=None, client_labels: dict[str, str] | None=None) -> list[dict[str, Any]]:
    months: dict[str, dict[str, Any]] = {}
    for (day, period) in sorted(days.items()):
        month = day[:7]
        if len(month) != 7:
            continue
        target = months.setdefault(month, {'month': month, 'tokens': 0, 'cost': 0.0, 'activeTimeMs': 0, 'perClient': {}, 'perModel': {}})
        target['tokens'] += int(period.get('totalTokens', 0))
        target['activeTimeMs'] += int(period.get('timedDurationMs', 0))
        (total_cost, model_costs, client_costs, _) = ua_calculate_period_costs(period, rates_by_model)
        target['cost'] = ua_round_cost(target['cost'] + total_cost)
        for (client, tokens) in period.get('clients', {}).items():
            label = ua_display_client(client, client_labels)
            item = target['perClient'].setdefault(label, {'tokens': 0, 'cost': 0.0, 'messages': 0})
            item['tokens'] += int(tokens)
            item['messages'] += int(period.get('clientMessages', {}).get(client, 0))
            item['cost'] = ua_round_cost(item['cost'] + client_costs.get(client, 0.0))
        for (model, tokens) in period.get('models', {}).items():
            item = target['perModel'].setdefault(model, {'tokens': 0, 'cost': 0.0})
            item['tokens'] += int(tokens)
            item['cost'] = ua_round_cost(item['cost'] + model_costs.get(model, 0.0))
    return [months[key] for key in sorted(months)]

def ua_day_key_add(day: str, delta: int) -> str:
    parsed = dt.date.fromisoformat(day)
    return (parsed + dt.timedelta(days=delta)).isoformat()

def ua_history_summary(days: dict[str, dict[str, Any]], today_key: str, rates_by_model: dict[str, dict[str, float]] | None=None) -> dict[str, Any]:
    active = {day for (day, period) in days.items() if int(period.get('totalTokens', 0)) > 0}
    current_streak = 0
    cursor = today_key
    while cursor in active:
        current_streak += 1
        cursor = ua_day_key_add(cursor, -1)
    longest_streak = 0
    run = 0
    previous: str | None = None
    for day in sorted(active):
        run = run + 1 if previous is not None and day == ua_day_key_add(previous, 1) else 1
        longest_streak = max(longest_streak, run)
        previous = day
    model_totals: dict[str, int] = {}
    total_tokens = 0
    total_messages = 0
    total_active_ms = 0
    total_cost = 0.0
    peak_day_tokens = 0
    for period in days.values():
        total_tokens += int(period.get('totalTokens', 0))
        total_messages += int(period.get('messageCount', 0))
        total_active_ms += int(period.get('timedDurationMs', 0))
        total_cost += ua_calculate_period_costs(period, rates_by_model)[0]
        peak_day_tokens = max(peak_day_tokens, int(period.get('totalTokens', 0)))
        for (model, tokens) in period.get('models', {}).items():
            model_totals[model] = model_totals.get(model, 0) + int(tokens)
    favorite_model = max(model_totals, key=model_totals.get) if model_totals else ''
    return {'totalTokens': total_tokens, 'totalCost': ua_round_cost(total_cost), 'activeDays': len(active), 'currentStreak': current_streak, 'longestStreak': longest_streak, 'peakDayTokens': peak_day_tokens, 'favoriteModel': favorite_model, 'messages': total_messages, 'activeTimeMs': total_active_ms}

def ua_build_history(days: dict[str, dict[str, Any]], windows: dict[str, Any], max_daily_days: int, rates_by_model: dict[str, dict[str, float]] | None=None, client_labels: dict[str, str] | None=None) -> dict[str, Any]:
    daily_days = sorted(days)
    if len(daily_days) > max_daily_days:
        daily_days = daily_days[-max_daily_days:]
    daily = [ua_history_day(day, days[day], rates_by_model, client_labels) for day in daily_days]
    return {'daily': daily, 'monthly': ua_monthly_history(days, rates_by_model, client_labels), 'summary': ua_history_summary(days, windows['today']['key'], rates_by_model)}

def ua_build_payload(state: dict[str, Any], classifier: ua_UAClassifier, config: dict[str, Any], now: dt.datetime | None=None, rates_by_model: dict[str, dict[str, float]] | None=None) -> dict[str, Any]:
    now = now or dt.datetime.now(dt.timezone.utc)
    offset = int(config['utc_offset_minutes'])
    windows = ua_period_windows(now, offset, str(config['time_zone_name']))
    days = ua_collect_days(state)
    month_prefix = windows['month']['key']
    today_key = windows['today']['key']
    today_period = days.get(today_key, ua_empty_period())
    month_period = ua_aggregate_periods(days, lambda day: day.startswith(month_prefix))
    all_time = ua_aggregate_periods(days)
    client_labels = config.get('client_labels') or {}
    all_clients = sorted({ua_display_client(client, client_labels) for client in all_time.get('clients', {})})
    payload = {'deviceId': config['device_id'], 'hostname': str(config.get('hostname') or socket.gethostname()), 'platform': ua_platform_id(), 'agentVersion': '1.0.0', 'agentRuntime': 'script', 'updatedAt': ua_iso_z(now), 'trackedClients': all_clients, 'clientStatus': {client: 'active' for client in all_clients}, 'projectsEnabled': False, 'historyAvailable': True, 'history': ua_build_history(days, windows, int(config['history_daily_max_days']), rates_by_model, client_labels), 'periodWindows': windows, 'periods': {'today': ua_period_to_payload(today_period, rates_by_model, client_labels), 'month': ua_period_to_payload(month_period, rates_by_model, client_labels), 'allTime': ua_period_to_payload(all_time, rates_by_model, client_labels)}}
    return ua_fit_payload(payload, int(config['payload_max_bytes']))

def ua_platform_id() -> str:
    machine = platform.machine().lower()
    if machine in {'amd64', 'x86_64'}:
        machine = 'x64'
    return f"{sys.platform}-{machine or 'unknown'}"

def ua_payload_size(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))

def ua_fit_payload(payload: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    if ua_payload_size(payload) <= max_bytes:
        return payload
    daily = payload.get('history', {}).get('daily', [])
    while len(daily) > 30 and ua_payload_size(payload) > max_bytes:
        daily.pop(0)
    if ua_payload_size(payload) <= max_bytes:
        print(f'[ua-export] warning: payload trimmed history.daily to {len(daily)} days', file=sys.stderr)
        return payload
    raise ua_PushPayloadError(f'payload is still {ua_payload_size(payload)} bytes after history trim; limit is {max_bytes}')

def ua_read_secret(config: dict[str, Any]) -> str:
    env_secret = os.environ.get('TOKEN_MONITOR_SECRET', '').strip()
    if env_secret:
        return env_secret
    secret_file = config.get('secret_file')
    if not secret_file:
        return ''
    path = Path(secret_file)
    if not path.exists():
        return ''
    try:
        data = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise ua_ConfigError(f'read Token Monitor credentials {path}: {exc}') from exc
    secret = data.get('credentials', {}).get('hub', {}).get('hostSecret', '')
    return str(secret or '').strip()

def ua_decode_error_body(error: urllib.error.HTTPError) -> str:
    try:
        return error.read().decode('utf-8', 'replace')[:500]
    except Exception:
        return ''

def ua_post_payload(config: dict[str, Any], payload: dict[str, Any], secret: str) -> dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    headers = {'Content-Type': 'application/json', 'x-token-monitor-response': 'minimal'}
    if secret:
        headers['Authorization'] = f'Bearer {secret}'
    request = urllib.request.Request(f"{config['hub_url']}/api/ingest", data=data, headers=headers, method='POST')
    timeout = int(config['http_timeout_seconds'])
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode('utf-8', 'replace')
            return json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as exc:
        body = ua_decode_error_body(exc)
        if exc.code in (401, 403):
            raise ua_PushAuthError(f'Hub auth failed ({exc.code}): {body}') from exc
        if exc.code in (400, 413):
            raise ua_PushPayloadError(f'Hub rejected payload ({exc.code}): {body}') from exc
        raise ua_PushRetryError(f'Hub HTTP {exc.code}: {body}') from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ua_PushRetryError(f'Hub request failed: {exc}') from exc

def ua_push_with_retry(config: dict[str, Any], payload: dict[str, Any], secret: str) -> dict[str, Any]:
    attempts = int(config['retry_attempts'])
    delay = 2.0
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return ua_post_payload(config, payload, secret)
        except (ua_PushAuthError, ua_PushPayloadError):
            raise
        except ua_PushRetryError as exc:
            last_error = exc
            if attempt >= attempts:
                break
            print(f'[ua-export] push attempt {attempt}/{attempts} failed: {exc}; retrying in {delay:.0f}s', file=sys.stderr)
            time.sleep(delay)
            delay = min(60.0, delay * 2)
    raise ua_PushRetryError(str(last_error or 'push failed'))

def ua_acquire_lock(state_file: Path) -> Any:
    lock_path = state_file.with_name(state_file.name + '.lock')
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open('a+b')
    try:
        if os.name == 'nt':
            import msvcrt
            handle.seek(0)
            if handle.read(1) == b'':
                handle.write(b'1')
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, BlockingIOError) as exc:
        handle.close()
        raise ua_ConfigError(f'another exporter instance holds {lock_path}') from exc
    return handle

def ua_ensure_state_compatible(state: dict[str, Any], classifier: ua_UAClassifier, rebuild: bool) -> bool:
    fingerprint = classifier.fingerprint()
    existing = str(state.get('mappingFingerprint') or '')
    if rebuild:
        return True
    if existing and existing != fingerprint:
        raise ua_ConfigError('UA mapping or exclude_clients changed; rerun with --rebuild to re-import retained logs')
    return False

def ua_run_cycle(config: dict[str, Any], classifier: ua_UAClassifier, args: argparse.Namespace) -> int:
    state_path = Path(config['state_file'])
    if args.rebuild:
        previous = ua_load_state(state_path) if state_path.exists() else ua_empty_state()
        state = ua_empty_state()
        state['pricing'] = previous.get('pricing', {})
    else:
        state = ua_load_state(state_path)
    ua_ensure_state_compatible(state, classifier, args.rebuild)
    now = dt.datetime.now(dt.timezone.utc)
    stats = ua_process_logs(config, state, classifier, now)
    provider = ua_PricingProvider(config, state.setdefault('pricing', {}), now)
    model_totals = ua_collect_model_totals(state)
    models_by_volume = [model for (model, _) in sorted(model_totals.items(), key=lambda item: (-item[1], item[0]))]
    rates_by_model = provider.resolve_models(models_by_volume, model_totals)
    payload = ua_build_payload(state, classifier, config, now, rates_by_model=rates_by_model)
    commit = not (args.dry_run or args.print_payload)
    if commit:
        try:
            ua_save_state(state_path, state, now)
        except OSError as exc:
            raise ua_ConfigError(f'write state {state_path}: {exc}') from exc
    if args.print_payload:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        totals = payload['periods']['allTime']
        print(f"[ua-export] files={stats['files']} new={stats['new_lines']} accepted={stats['accepted']} excluded={stats['excluded']} ignored={stats['ignored']} bad={stats['bad_lines']} clients={len(payload['trackedClients'])} allTimeTokens={totals['totalTokens']} allTimeCostUsd={totals['costUsd']:.6f}", flush=True)
    if args.dry_run or args.print_payload:
        return 0
    secret = ua_read_secret(config)
    result = ua_push_with_retry(config, payload, secret)
    print(f"[ua-export] pushed device={result.get('deviceId', config['device_id'])} bytes={ua_payload_size(payload)}", flush=True)
    return 0

def ua_main(argv: list[str] | None=None) -> int:
    args = ua_parse_args(argv)
    try:
        config = ua_load_config(args)
        classifier = ua_UAClassifier(mappings=config.get('mappings', []), exclude_clients=config.get('exclude_clients', []), legacy_missing_ua_client=config.get('legacy_missing_ua_client', 'codex'))
    except ua_ConfigError as exc:
        print(f'[ua-export] error: {exc}', file=sys.stderr)
        return 2
    lock_handle = None
    try:
        if not (args.dry_run or args.print_payload):
            lock_handle = ua_acquire_lock(Path(config['state_file']))
        if args.reset_state:
            state_path = Path(config['state_file'])
            try:
                state_path.unlink()
            except FileNotFoundError:
                pass
            print(f'[ua-export] reset state {state_path}', flush=True)
            return 0
        while True:
            try:
                ua_run_cycle(config, classifier, args)
            except ua_PushAuthError as exc:
                print(f'[ua-export] error: {exc}', file=sys.stderr)
                return 3
            except ua_PushPayloadError as exc:
                print(f'[ua-export] payload rejected: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            except ua_PushRetryError as exc:
                print(f'[ua-export] push failed: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            except ua_ConfigError as exc:
                print(f'[ua-export] error: {exc}', file=sys.stderr)
                return 2
            if args.once:
                return 0
            time.sleep(int(config['interval_seconds']))
    except KeyboardInterrupt:
        return 0
    finally:
        if lock_handle is not None:
            lock_handle.close()

# ===== cobble_token_monitor_exporter.py =====
import argparse
import copy
import datetime as dt
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable
cobble_SCRIPT_DIR = Path(__file__).resolve().parent
cobble_REPO_ROOT = cobble_SCRIPT_DIR.parent
cobble_DEFAULT_CONFIG_PATH = cobble_SCRIPT_DIR / 'cobble_token_monitor_exporter.json'
cobble_DEFAULT_STATE_FILE = cobble_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'cobble-token-monitor-state.json'
cobble_DEFAULT_PRICING_BINARY = cobble_REPO_ROOT.parent / 'Token Monitor' / 'resources' / 'app.asar.unpacked' / 'node_modules' / '@tokscale' / 'cli-win32-x64-msvc' / 'bin' / 'tokscale.exe'
cobble_STATE_VERSION = 1
cobble_DEFAULT_CONFIG: dict[str, Any] = {'ssh_host': '192.0.2.10', 'ssh_port': 22, 'ssh_user': 'your-user', 'ssh_password': '', 'ssh_password_env': 'COBBLE_SSH_PASSWORD', 'ssh_key_file': '', 'ssh_timeout_seconds': 10, 'remote_globs': ['/home/your-user/Cobble/data/model-calls/model-calls.jsonl', '/home/your-user/Cobble/runs/*/data/model-calls/model-calls.jsonl', '/home/your-user/Desktop/Cobble/data/model-calls/model-calls.jsonl', '/home/your-user/Desktop/Cobble/runs/*/data/model-calls/model-calls.jsonl'], 'remote_sqlite_globs': ['/home/your-user/Cobble/control-plane/data/cairnre.sqlite3', '/home/your-user/Cobble/task/*/data/cairnre.sqlite3', '/home/your-user/Cobble-worktrees/*/control-plane/data/cairnre.sqlite3', '/home/your-user/Desktop/Cobble/control-plane/data/cairnre.sqlite3', '/home/your-user/Desktop/Cobble/task/*/data/cairnre.sqlite3', '/home/your-user/Desktop/Cobble-worktrees/*/control-plane/data/cairnre.sqlite3'], 'allow_empty_snapshot': False, 'hub_url': 'http://127.0.0.1:17321', 'state_file': str(cobble_DEFAULT_STATE_FILE), 'secret_file': '%APPDATA%\\Token Monitor\\credentials.json', 'device_id': 'cobble-vm', 'hostname': 'localhost', 'client_id': 'cobble', 'client_labels': {}, 'interval_seconds': 60, 'utc_offset_minutes': 480, 'time_zone_name': 'Asia/Shanghai', 'history_daily_max_days': 370, 'payload_max_bytes': 900000, 'http_timeout_seconds': 15, 'retry_attempts': 5, 'pricing_binary': str(cobble_DEFAULT_PRICING_BINARY), 'pricing_cache_ttl_seconds': 86400, 'pricing_failure_cache_ttl_seconds': 300, 'pricing_timeout_seconds': 12, 'pricing_min_model_tokens': 0, 'pricing_max_lookups_per_run': 8, 'pricing_concurrency': 6, 'pricing_offline': True}
cobble_REMOTE_COLLECTOR = '\nimport glob\nimport json\nimport os\nimport sqlite3\nimport sys\n\nselection = json.loads(sys.argv[1])\nif isinstance(selection, list):\n    selection = {"globs": selection, "sqlite_globs": []}\npatterns = selection.get("globs") or []\nsqlite_patterns = selection.get("sqlite_globs") or []\nrecords = []\nfiles = []\nerrors = []\nfor pattern in patterns:\n    for path in sorted(glob.glob(pattern)):\n        if not os.path.isfile(path):\n            continue\n        info = {"path": path, "lines": 0, "bytes": os.path.getsize(path)}\n        try:\n            handle = open(path, "r", encoding="utf-8", errors="replace")\n        except OSError as exc:\n            errors.append({"path": path, "error": str(exc)})\n            continue\n        with handle:\n            for line_no, line in enumerate(handle, 1):\n                info["lines"] += 1\n                line = line.strip()\n                if not line:\n                    continue\n                try:\n                    obj = json.loads(line)\n                except Exception as exc:\n                    errors.append({"path": path, "line": line_no, "error": str(exc)})\n                    continue\n                usage = obj.get("usage") or {}\n                if not isinstance(usage, dict):\n                    usage = {}\n                cache_read = (\n                    usage.get("cache_read_input_tokens")\n                    or usage.get("cache_read_tokens")\n                    or 0\n                )\n                cache_write = (\n                    usage.get("cache_creation_input_tokens")\n                    or usage.get("cache_write_tokens")\n                    or 0\n                )\n                if "/runs/" in path:\n                    source = path.split("/runs/", 1)[1].split("/data/model-calls/", 1)[0]\n                elif path.endswith("/data/model-calls/model-calls.jsonl"):\n                    source = "main"\n                else:\n                    source = os.path.dirname(path)\n                records.append({\n                    "id": str(obj.get("call_id") or (path + ":" + str(line_no))),\n                    "timestamp": str(obj.get("timestamp") or ""),\n                    "model": str(obj.get("model") or ""),\n                    "prompt_tokens": int(usage.get("prompt_tokens") or 0),\n                    "completion_tokens": int(usage.get("completion_tokens") or 0),\n                    "total_tokens": int(usage.get("total_tokens") or 0),\n                    "cache_read": int(cache_read or 0),\n                    "cache_write": int(cache_write or 0),\n                    "duration_ms": int(obj.get("duration_ms") or 0),\n                    "attempts": int(obj.get("attempts") or 0),\n                    "error": str(obj.get("error") or ""),\n                    "source": source,\n                })\n        files.append(info)\n\nfor pattern in sqlite_patterns:\n    for path in sorted(glob.glob(pattern)):\n        if not os.path.isfile(path):\n            continue\n        info = {"path": path, "kind": "sqlite", "rows": 0, "bytes": os.path.getsize(path)}\n        try:\n            uri = "file:" + path.replace("?", "%3F") + "?mode=ro"\n            connection = sqlite3.connect(uri, uri=True, timeout=5)\n            connection.row_factory = sqlite3.Row\n        except Exception as exc:\n            errors.append({"path": path, "error": str(exc)})\n            continue\n        try:\n            tables = {\n                row[0]\n                for row in connection.execute(\n                    "SELECT name FROM sqlite_master WHERE type = \'table\'"\n                )\n            }\n            if "llm_calls" not in tables:\n                continue\n            attempt_count = (\n                "(SELECT COUNT(*) FROM llm_attempts a WHERE a.call_id = c.id)"\n                if "llm_attempts" in tables\n                else "0"\n            )\n            query = \'\'\'\n                SELECT c.id, c.created_at, c.model, c.input_tokens,\n                       c.output_tokens, c.total_tokens, c.cache_read_tokens,\n                       c.cache_write_tokens, c.elapsed_ms, c.error_category,\n                       c.error_code, %s AS attempts\n                FROM llm_calls c\n                ORDER BY c.created_at, c.id\n            \'\'\' % attempt_count\n            for row in connection.execute(query):\n                error_parts = [str(value or "") for value in (row[9], row[10])]\n                records.append({\n                    "id": str(row[0] or ""),\n                    "timestamp": str(row[1] or ""),\n                    "model": str(row[2] or ""),\n                    "prompt_tokens": int(row[3] or 0),\n                    "completion_tokens": int(row[4] or 0),\n                    "total_tokens": int(row[5] or 0),\n                    "cache_read": int(row[6] or 0),\n                    "cache_write": int(row[7] or 0),\n                    "duration_ms": int(row[8] or 0),\n                    "attempts": int(row[11] or 0),\n                    "error": ": ".join(value for value in error_parts if value),\n                    "source": "sqlite:" + path,\n                })\n                info["rows"] += 1\n        except Exception as exc:\n            errors.append({"path": path, "error": str(exc)})\n        finally:\n            connection.close()\n        files.append(info)\nprint(json.dumps({"records": records, "files": files, "errors": errors}, ensure_ascii=True))\n'

class cobble_ConfigError(RuntimeError):
    pass

def cobble_parse_args(argv: list[str] | None=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Collect Cobble model-call token metadata over SSH and push to Token Monitor.')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state-file', type=Path)
    parser.add_argument('--ssh-host')
    parser.add_argument('--ssh-port', type=int)
    parser.add_argument('--ssh-user')
    parser.add_argument('--ssh-password')
    parser.add_argument('--ssh-timeout', type=int)
    parser.add_argument('--ssh-key-file', type=Path)
    parser.add_argument('--hub-url')
    parser.add_argument('--secret-file', type=Path)
    parser.add_argument('--device-id')
    parser.add_argument('--interval', type=int)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--print-payload', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--reset-state', action='store_true')
    parser.add_argument('--no-pricing', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    return parser.parse_args(argv)

def cobble_deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for (key, value) in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = cobble_deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result

def cobble_resolve_path(value: Any, base: Path) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value or '')))
    path = Path(expanded)
    return path if path.is_absolute() else (base / path).resolve()

def cobble_resolve_optional_path(value: Any, base: Path) -> Path | None:
    if value in (None, ''):
        return None
    return cobble_resolve_path(value, base)

def cobble_load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_path = args.config
    if config_path is None and cobble_DEFAULT_CONFIG_PATH.exists():
        config_path = cobble_DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise cobble_ConfigError(f'config file does not exist: {config_path}')
        try:
            raw = json.loads(config_path.read_text(encoding='utf-8-sig'))
        except (OSError, json.JSONDecodeError) as exc:
            raise cobble_ConfigError(f'read config {config_path}: {exc}') from exc
        if not isinstance(raw, dict):
            raise cobble_ConfigError('config root must be a JSON object')
        base_dir = config_path.parent
        config = cobble_deep_merge(cobble_DEFAULT_CONFIG, raw)
    else:
        base_dir = cobble_SCRIPT_DIR
        config = copy.deepcopy(cobble_DEFAULT_CONFIG)
    cli_base = Path.cwd()
    if args.state_file:
        config['state_file'] = str(cobble_resolve_path(args.state_file, cli_base))
    if args.ssh_host:
        config['ssh_host'] = args.ssh_host
    if args.ssh_port is not None:
        config['ssh_port'] = args.ssh_port
    if args.ssh_user:
        config['ssh_user'] = args.ssh_user
    if args.ssh_password is not None:
        config['ssh_password'] = args.ssh_password
    if args.ssh_timeout is not None:
        config['ssh_timeout_seconds'] = args.ssh_timeout
    if args.ssh_key_file:
        config['ssh_key_file'] = str(cobble_resolve_path(args.ssh_key_file, cli_base))
    if args.hub_url:
        config['hub_url'] = args.hub_url
    if args.secret_file:
        config['secret_file'] = str(cobble_resolve_path(args.secret_file, cli_base))
    if args.device_id:
        config['device_id'] = args.device_id
    if args.interval is not None:
        config['interval_seconds'] = args.interval
    if args.no_pricing:
        config['pricing_binary'] = ''
    config['state_file'] = str(cobble_resolve_path(config['state_file'], base_dir))
    config['secret_file'] = cobble_resolve_optional_path(config.get('secret_file'), base_dir)
    config['ssh_key_file'] = cobble_resolve_optional_path(config.get('ssh_key_file'), base_dir)
    config['pricing_binary'] = cobble_resolve_optional_path(config.get('pricing_binary'), base_dir)
    config['hub_url'] = str(config.get('hub_url') or cobble_DEFAULT_CONFIG['hub_url']).rstrip('/')
    config['device_id'] = tm.sanitize_client_name(config.get('device_id')) or 'cobble-vm'
    config['client_id'] = tm.sanitize_client_name(config.get('client_id')) or 'cobble'
    if not isinstance(config.get('client_labels'), dict):
        raise cobble_ConfigError('client_labels must be a JSON object')
    config['client_labels'] = {str(key).strip(): str(value).strip() for (key, value) in config['client_labels'].items() if str(key).strip() and str(value).strip()}
    config['ssh_host'] = str(config.get('ssh_host') or '').strip()
    config['ssh_user'] = str(config.get('ssh_user') or '').strip()
    config['ssh_port'] = max(1, int(config.get('ssh_port') or 22))
    config['ssh_timeout_seconds'] = max(1, int(config.get('ssh_timeout_seconds') or 10))
    config['interval_seconds'] = max(1, int(config.get('interval_seconds') or 60))
    config['utc_offset_minutes'] = int(config.get('utc_offset_minutes') or 0)
    config['time_zone_name'] = str(config.get('time_zone_name') or 'UTC+08:00')
    config['history_daily_max_days'] = max(1, int(config.get('history_daily_max_days') or 370))
    config['payload_max_bytes'] = max(1024, int(config.get('payload_max_bytes') or 900000))
    config['http_timeout_seconds'] = max(1, int(config.get('http_timeout_seconds') or 15))
    config['retry_attempts'] = max(1, int(config.get('retry_attempts') or 5))
    config['pricing_cache_ttl_seconds'] = max(0, int(config.get('pricing_cache_ttl_seconds') or 0))
    config['pricing_failure_cache_ttl_seconds'] = max(0, int(config.get('pricing_failure_cache_ttl_seconds') or 0))
    config['pricing_timeout_seconds'] = max(1, int(config.get('pricing_timeout_seconds') or 12))
    config['pricing_min_model_tokens'] = max(0, int(config.get('pricing_min_model_tokens') or 0))
    config['pricing_max_lookups_per_run'] = max(0, int(config.get('pricing_max_lookups_per_run') or 0))
    config['pricing_concurrency'] = max(1, int(config.get('pricing_concurrency') or 6))
    config['pricing_offline'] = config.get('pricing_offline') is not False
    config['allow_empty_snapshot'] = bool(config.get('allow_empty_snapshot'))
    if not config['ssh_host']:
        raise cobble_ConfigError('ssh_host is required')
    if not config['ssh_user']:
        raise cobble_ConfigError('ssh_user is required')
    if not isinstance(config.get('remote_globs'), list):
        raise cobble_ConfigError('remote_globs must be a JSON array')
    if not isinstance(config.get('remote_sqlite_globs'), list):
        raise cobble_ConfigError('remote_sqlite_globs must be a JSON array')
    if not config['remote_globs'] and (not config['remote_sqlite_globs']):
        raise cobble_ConfigError('remote_globs or remote_sqlite_globs must be non-empty')
    return config

def cobble_ssh_password(config: dict[str, Any]) -> str:
    value = str(config.get('ssh_password') or '')
    if value:
        return value
    env_name = str(config.get('ssh_password_env') or 'COBBLE_SSH_PASSWORD')
    return os.environ.get(env_name, '').strip()

def cobble_connect_ssh(config: dict[str, Any]) -> Any:
    try:
        import paramiko
    except ImportError as exc:
        raise cobble_ConfigError('paramiko is required for SSH collection') from exc
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict[str, Any] = {'hostname': config['ssh_host'], 'port': int(config['ssh_port']), 'username': config['ssh_user'], 'timeout': int(config['ssh_timeout_seconds']), 'banner_timeout': int(config['ssh_timeout_seconds']), 'auth_timeout': int(config['ssh_timeout_seconds']), 'look_for_keys': not bool(config.get('ssh_key_file')), 'allow_agent': False}
    if config.get('ssh_key_file'):
        kwargs['key_filename'] = str(config['ssh_key_file'])
        password = cobble_ssh_password(config)
        if password:
            kwargs['passphrase'] = password
    else:
        password = cobble_ssh_password(config)
        if not password:
            raise cobble_ConfigError(f"SSH password is empty; set config.ssh_password or env {config.get('ssh_password_env') or 'COBBLE_SSH_PASSWORD'}")
        kwargs['password'] = password
    client.connect(**kwargs)
    return client

def cobble_collect_remote(config: dict[str, Any]) -> dict[str, Any]:
    client = cobble_connect_ssh(config)
    try:
        selection = {'globs': config['remote_globs'], 'sqlite_globs': config.get('remote_sqlite_globs') or []}
        command = 'python3 - ' + json.dumps(json.dumps(selection))
        (stdin, stdout, stderr) = client.exec_command(command, timeout=60)
        stdin.write(cobble_REMOTE_COLLECTOR)
        stdin.channel.shutdown_write()
        output = stdout.read().decode('utf-8', 'replace')
        error = stderr.read().decode('utf-8', 'replace')
    finally:
        client.close()
    if error.strip():
        print(f'[cobble-export] remote stderr: {error.strip()[:1000]}', file=sys.stderr)
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        raise cobble_ConfigError(f'invalid remote collector output: {exc}') from exc
    if not isinstance(payload, dict):
        raise cobble_ConfigError('remote collector output must be a JSON object')
    return payload

def cobble_normalize_model(value: Any) -> str:
    model = str(value or '').strip().lower()
    if ':' in model:
        stripped = model.split(':', 1)[1].strip()
        if stripped:
            model = stripped
    return model or 'unknown'

def cobble_add_cobble_record(period: dict[str, Any], record: dict[str, Any], client: str) -> bool:
    prompt = max(0, int(record.get('prompt_tokens') or 0))
    completion = max(0, int(record.get('completion_tokens') or 0))
    total = max(0, int(record.get('total_tokens') or 0))
    if total <= 0:
        total = prompt + completion
    if total <= 0:
        return False
    cache_read = min(prompt, max(0, int(record.get('cache_read') or 0)))
    cache_write = min(max(0, prompt - cache_read), max(0, int(record.get('cache_write') or 0)))
    model = cobble_normalize_model(record.get('model'))
    duration_ms = max(0, int(record.get('duration_ms') or 0))
    period['totalTokens'] += total
    period['cacheReadTokens'] += cache_read
    period['cacheWriteTokens'] += cache_write
    period['outputTokens'] += min(total, completion)
    period['timedTokens'] += total
    period['timedOutputTokens'] += min(total, completion)
    period['timedDurationMs'] += duration_ms
    period['messageCount'] += 1
    tm.add_number_map(period['clients'], {client: total})
    tm.add_number_map(period['clientMessages'], {client: 1})
    tm.add_number_map(period['clientCacheReads'], {client: cache_read})
    tm.add_number_map(period['clientCacheWrites'], {client: cache_write})
    tm.add_number_map(period['clientOutputs'], {client: min(total, completion)})
    tm.add_number_map(period['models'], {model: total})
    tm.add_number_map(period['modelCacheReads'], {model: cache_read})
    tm.add_number_map(period['modelCacheWrites'], {model: cache_write})
    tm.add_number_map(period['modelOutputs'], {model: min(total, completion)})
    tm.add_number_map(period['clientModels'].setdefault(client, {}), {model: total})
    return True

def cobble_empty_state() -> dict[str, Any]:
    return {'version': cobble_STATE_VERSION, 'seen': {}, 'days': {}, 'pricing': {}, 'updatedAt': ''}

def cobble_load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return cobble_empty_state()
    try:
        state = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise cobble_ConfigError(f'read state {path}: {exc}') from exc
    if not isinstance(state, dict) or state.get('version') != cobble_STATE_VERSION:
        raise cobble_ConfigError(f'unsupported state version in {path}')
    if not isinstance(state.get('seen'), dict):
        state['seen'] = {}
    if not isinstance(state.get('days'), dict):
        state['days'] = {}
    if not isinstance(state.get('pricing'), dict):
        state['pricing'] = {}
    return state

def cobble_save_state(path: Path, state: dict[str, Any], now: dt.datetime) -> None:
    state['version'] = cobble_STATE_VERSION
    state['updatedAt'] = tm.iso_z(now)
    path.parent.mkdir(parents=True, exist_ok=True)
    (fd, temp_name) = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(state, handle, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass

def cobble_ingest_records(state: dict[str, Any], records: Iterable[dict[str, Any]], config: dict[str, Any]) -> dict[str, int]:
    stats = {'records': 0, 'new': 0, 'duplicates': 0, 'ignored': 0, 'bad_time': 0}
    seen = state['seen']
    days = state['days']
    client = config['client_id']
    offset = int(config['utc_offset_minutes'])
    for record in records:
        if not isinstance(record, dict):
            stats['ignored'] += 1
            continue
        stats['records'] += 1
        call_id = str(record.get('id') or '').strip()
        if not call_id:
            stats['ignored'] += 1
            continue
        if call_id in seen:
            stats['duplicates'] += 1
            continue
        instant = tm.parse_log_time(record.get('timestamp'), offset)
        if instant is None:
            stats['bad_time'] += 1
            continue
        day = tm.local_date_key(instant, offset)
        period = days.setdefault(day, tm.empty_period())
        if not cobble_add_cobble_record(period, record, client):
            stats['ignored'] += 1
            continue
        seen[call_id] = 1
        stats['new'] += 1
    return stats

def cobble_collect_model_totals(state: dict[str, Any]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for period in state['days'].values():
        for (model, tokens) in period.get('models', {}).items():
            totals[str(model)] = totals.get(str(model), 0) + int(tokens)
    return totals

def cobble_aggregate_days(days: dict[str, dict[str, Any]], predicate: Any=None) -> dict[str, Any]:
    result = tm.empty_period()
    for (day, period) in days.items():
        if predicate is not None and (not predicate(day)):
            continue
        tm.add_period(result, period)
    return result

def cobble_build_payload(state: dict[str, Any], config: dict[str, Any], now: dt.datetime, rates_by_model: dict[str, dict[str, float]] | None=None) -> dict[str, Any]:
    offset = int(config['utc_offset_minutes'])
    windows = tm.period_windows(now, offset, str(config['time_zone_name']))
    days = state['days']
    today_key = windows['today']['key']
    month_prefix = windows['month']['key']
    today_period = days.get(today_key, tm.empty_period())
    month_period = cobble_aggregate_days(days, lambda day: day.startswith(month_prefix))
    all_time = cobble_aggregate_days(days)
    labels = config.get('client_labels') or {}
    clients = sorted({tm.display_client(client, labels) for client in all_time.get('clients', {})})
    payload = {'deviceId': config['device_id'], 'hostname': str(config.get('hostname') or config.get('ssh_host') or socket.gethostname()), 'platform': 'linux-x86_64', 'agentVersion': '1.0.0', 'agentRuntime': 'ssh-collector', 'updatedAt': tm.iso_z(now), 'trackedClients': clients, 'clientStatus': {client: 'active' for client in clients}, 'projectsEnabled': False, 'historyAvailable': True, 'history': tm.build_history(days, windows, int(config['history_daily_max_days']), rates_by_model, labels), 'periodWindows': windows, 'periods': {'today': tm.period_to_payload(today_period, rates_by_model, labels), 'month': tm.period_to_payload(month_period, rates_by_model, labels), 'allTime': tm.period_to_payload(all_time, rates_by_model, labels)}}
    return tm.fit_payload(payload, int(config['payload_max_bytes']))

def cobble_run_cycle(config: dict[str, Any], args: argparse.Namespace) -> int:
    state_path = Path(config['state_file'])
    if args.rebuild:
        previous = cobble_load_state(state_path) if state_path.exists() else cobble_empty_state()
        state = cobble_empty_state()
        state['pricing'] = previous.get('pricing', {})
    else:
        state = cobble_load_state(state_path)
    remote = cobble_collect_remote(config)
    records = remote.get('records') or []
    if not records and not state['days'] and (not config['allow_empty_snapshot']):
        raise cobble_ConfigError('remote collector returned no records while local state is empty; set allow_empty_snapshot=true after confirming the source is really empty')
    stats = cobble_ingest_records(state, records, config)
    now = dt.datetime.now(dt.timezone.utc)
    model_totals = cobble_collect_model_totals(state)
    models_by_volume = [model for (model, _) in sorted(model_totals.items(), key=lambda item: (-item[1], item[0]))]
    provider = tm.PricingProvider(config, state.setdefault('pricing', {}), now, log_prefix='[cobble-export]')
    rates_by_model = provider.resolve_models(models_by_volume, model_totals)
    payload = cobble_build_payload(state, config, now, rates_by_model)
    commit = not (args.dry_run or args.print_payload)
    if commit:
        cobble_save_state(state_path, state, now)
    files = remote.get('files') or []
    errors = remote.get('errors') or []
    totals = payload['periods']['allTime']
    if args.print_payload:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"[cobble-export] files={len(files)} remote_records={stats['records']} new={stats['new']} duplicates={stats['duplicates']} ignored={stats['ignored']} bad_time={stats['bad_time']} remote_errors={len(errors)} clients={len(payload['trackedClients'])} allTimeTokens={totals['totalTokens']} allTimeCostUsd={totals['costUsd']:.6f}", flush=True)
        if args.verbose and files:
            for item in files:
                print(f"[cobble-export] file {item.get('path')} kind={item.get('kind', 'jsonl')} lines={item.get('lines', item.get('rows', 0))} bytes={item.get('bytes')}", flush=True)
    if args.dry_run or args.print_payload:
        return 0
    secret = tm.read_secret(config)
    result = tm.push_with_retry(config, payload, secret)
    print(f"[cobble-export] pushed device={result.get('deviceId', config['device_id'])} bytes={tm.payload_size(payload)}", flush=True)
    return 0

def cobble_main(argv: list[str] | None=None) -> int:
    args = cobble_parse_args(argv)
    try:
        config = cobble_load_config(args)
    except cobble_ConfigError as exc:
        print(f'[cobble-export] error: {exc}', file=sys.stderr)
        return 2
    lock_handle = None
    try:
        if not (args.dry_run or args.print_payload):
            lock_handle = tm.acquire_lock(Path(config['state_file']))
        if args.reset_state:
            state_path = Path(config['state_file'])
            try:
                state_path.unlink()
            except FileNotFoundError:
                pass
            print(f'[cobble-export] reset state {state_path}', flush=True)
            return 0
        while True:
            try:
                cobble_run_cycle(config, args)
            except tm.PushAuthError as exc:
                print(f'[cobble-export] error: {exc}', file=sys.stderr)
                return 3
            except (cobble_ConfigError, tm.PushPayloadError, tm.PushRetryError, OSError) as exc:
                print(f'[cobble-export] error: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(int(config['interval_seconds']))
    except KeyboardInterrupt:
        return 0
    finally:
        if lock_handle is not None:
            lock_handle.close()

# ===== artex_mobile_token_monitor_exporter.py =====
import argparse
import copy
import datetime as dt
import json
import os
import socket
import sys
import tempfile
import time
import shlex
from pathlib import Path
from typing import Any, Iterable
artex_SCRIPT_DIR = Path(__file__).resolve().parent
artex_REPO_ROOT = artex_SCRIPT_DIR.parent
artex_DEFAULT_CONFIG_PATH = artex_SCRIPT_DIR / 'artex_mobile_token_monitor_exporter.json'
artex_DEFAULT_STATE_FILE = artex_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'artex-mobile-token-monitor-state.json'
artex_DEFAULT_PRICING_BINARY = artex_REPO_ROOT.parent / 'Token Monitor' / 'resources' / 'app.asar.unpacked' / 'node_modules' / '@tokscale' / 'cli-win32-x64-msvc' / 'bin' / 'tokscale.exe'
artex_STATE_VERSION = 1
artex_DEFAULT_CONFIG: dict[str, Any] = {'ssh_host': '192.0.2.10', 'ssh_port': 22, 'ssh_user': 'your-user', 'ssh_password': '', 'ssh_password_env': 'ARTEX_SSH_PASSWORD', 'ssh_key_file': '', 'ssh_timeout_seconds': 10, 'remote_dir': '/home/your-user/Desktop/ARTEX', 'docker_container': 'artex-postgres-1', 'profile_names': [], 'allow_empty_snapshot': False, 'hub_url': 'http://127.0.0.1:17321', 'state_file': str(artex_DEFAULT_STATE_FILE), 'secret_file': '%APPDATA%\\Token Monitor\\credentials.json', 'device_id': 'artex-mobile-cloud', 'hostname': 'localhost', 'client_id': 'artex', 'client_labels': {'artex-mobile': 'ARTEX', 'artex': 'ARTEX'}, 'interval_seconds': 60, 'utc_offset_minutes': 480, 'time_zone_name': 'Asia/Shanghai', 'history_daily_max_days': 370, 'payload_max_bytes': 900000, 'http_timeout_seconds': 15, 'retry_attempts': 5, 'pricing_binary': str(artex_DEFAULT_PRICING_BINARY), 'pricing_cache_ttl_seconds': 86400, 'pricing_failure_cache_ttl_seconds': 300, 'pricing_timeout_seconds': 12, 'pricing_min_model_tokens': 0, 'pricing_max_lookups_per_run': 8, 'pricing_concurrency': 6, 'pricing_offline': True}

class artex_ConfigError(RuntimeError):
    pass

def artex_parse_args(argv: list[str] | None=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Collect ARTEX llm_usage rows over SSH and push to Token Monitor.')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state-file', type=Path)
    parser.add_argument('--ssh-host')
    parser.add_argument('--ssh-port', type=int)
    parser.add_argument('--ssh-user')
    parser.add_argument('--ssh-password')
    parser.add_argument('--ssh-timeout', type=int)
    parser.add_argument('--ssh-key-file', type=Path)
    parser.add_argument('--hub-url')
    parser.add_argument('--secret-file', type=Path)
    parser.add_argument('--device-id')
    parser.add_argument('--interval', type=int)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--print-payload', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--reset-state', action='store_true')
    parser.add_argument('--no-pricing', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    return parser.parse_args(argv)

def artex_deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for (key, value) in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = artex_deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result

def artex_resolve_path(value: Any, base: Path) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value or '')))
    path = Path(expanded)
    return path if path.is_absolute() else (base / path).resolve()

def artex_resolve_optional_path(value: Any, base: Path) -> Path | None:
    if value in (None, ''):
        return None
    return artex_resolve_path(value, base)

def artex_load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_path = args.config
    if config_path is None and artex_DEFAULT_CONFIG_PATH.exists():
        config_path = artex_DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise artex_ConfigError(f'config file does not exist: {config_path}')
        try:
            raw = json.loads(config_path.read_text(encoding='utf-8-sig'))
        except (OSError, json.JSONDecodeError) as exc:
            raise artex_ConfigError(f'read config {config_path}: {exc}') from exc
        if not isinstance(raw, dict):
            raise artex_ConfigError('config root must be a JSON object')
        base_dir = config_path.parent
        config = artex_deep_merge(artex_DEFAULT_CONFIG, raw)
    else:
        base_dir = artex_SCRIPT_DIR
        config = copy.deepcopy(artex_DEFAULT_CONFIG)
    cli_base = Path.cwd()
    if args.state_file:
        config['state_file'] = str(artex_resolve_path(args.state_file, cli_base))
    if args.ssh_host:
        config['ssh_host'] = args.ssh_host
    if args.ssh_port is not None:
        config['ssh_port'] = args.ssh_port
    if args.ssh_user:
        config['ssh_user'] = args.ssh_user
    if args.ssh_password is not None:
        config['ssh_password'] = args.ssh_password
    if args.ssh_timeout is not None:
        config['ssh_timeout_seconds'] = args.ssh_timeout
    if args.ssh_key_file:
        config['ssh_key_file'] = str(artex_resolve_path(args.ssh_key_file, cli_base))
    if args.hub_url:
        config['hub_url'] = args.hub_url
    if args.secret_file:
        config['secret_file'] = str(artex_resolve_path(args.secret_file, cli_base))
    if args.device_id:
        config['device_id'] = args.device_id
    if args.interval is not None:
        config['interval_seconds'] = args.interval
    if args.no_pricing:
        config['pricing_binary'] = ''
    config['state_file'] = str(artex_resolve_path(config['state_file'], base_dir))
    config['secret_file'] = artex_resolve_optional_path(config.get('secret_file'), base_dir)
    config['ssh_key_file'] = artex_resolve_optional_path(config.get('ssh_key_file'), base_dir)
    config['pricing_binary'] = artex_resolve_optional_path(config.get('pricing_binary'), base_dir)
    config['hub_url'] = str(config.get('hub_url') or artex_DEFAULT_CONFIG['hub_url']).rstrip('/')
    config['device_id'] = tm.sanitize_client_name(config.get('device_id')) or 'artex-mobile-cloud'
    config['client_id'] = tm.sanitize_client_name(config.get('client_id')) or 'artex'
    if not isinstance(config.get('client_labels'), dict):
        raise artex_ConfigError('client_labels must be a JSON object')
    config['client_labels'] = {str(key).strip(): str(value).strip() for (key, value) in config['client_labels'].items() if str(key).strip() and str(value).strip()}
    config['ssh_host'] = str(config.get('ssh_host') or '').strip()
    config['ssh_user'] = str(config.get('ssh_user') or '').strip()
    config['ssh_port'] = max(1, int(config.get('ssh_port') or 22))
    config['ssh_timeout_seconds'] = max(1, int(config.get('ssh_timeout_seconds') or 10))
    config['interval_seconds'] = max(1, int(config.get('interval_seconds') or 60))
    config['utc_offset_minutes'] = int(config.get('utc_offset_minutes') or 0)
    config['time_zone_name'] = str(config.get('time_zone_name') or 'UTC+08:00')
    config['history_daily_max_days'] = max(1, int(config.get('history_daily_max_days') or 370))
    config['payload_max_bytes'] = max(1024, int(config.get('payload_max_bytes') or 900000))
    config['http_timeout_seconds'] = max(1, int(config.get('http_timeout_seconds') or 15))
    config['retry_attempts'] = max(1, int(config.get('retry_attempts') or 5))
    config['pricing_cache_ttl_seconds'] = max(0, int(config.get('pricing_cache_ttl_seconds') or 0))
    config['pricing_failure_cache_ttl_seconds'] = max(0, int(config.get('pricing_failure_cache_ttl_seconds') or 0))
    config['pricing_timeout_seconds'] = max(1, int(config.get('pricing_timeout_seconds') or 12))
    config['pricing_min_model_tokens'] = max(0, int(config.get('pricing_min_model_tokens') or 0))
    config['pricing_max_lookups_per_run'] = max(0, int(config.get('pricing_max_lookups_per_run') or 0))
    config['pricing_concurrency'] = max(1, int(config.get('pricing_concurrency') or 6))
    config['pricing_offline'] = config.get('pricing_offline') is not False
    config['allow_empty_snapshot'] = bool(config.get('allow_empty_snapshot'))
    if not config['ssh_host']:
        raise artex_ConfigError('ssh_host is required')
    if not config['ssh_user']:
        raise artex_ConfigError('ssh_user is required')
    if not config.get('remote_dir'):
        raise artex_ConfigError('remote_dir is required')
    return config

def artex_ssh_password(config: dict[str, Any]) -> str:
    value = str(config.get('ssh_password') or '')
    if value:
        return value
    env_name = str(config.get('ssh_password_env') or 'ARTEX_SSH_PASSWORD')
    return os.environ.get(env_name, '').strip()

def artex_connect_ssh(config: dict[str, Any]) -> Any:
    try:
        import paramiko
    except ImportError as exc:
        raise artex_ConfigError('paramiko is required for SSH collection') from exc
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict[str, Any] = {'hostname': config['ssh_host'], 'port': int(config['ssh_port']), 'username': config['ssh_user'], 'timeout': int(config['ssh_timeout_seconds']), 'banner_timeout': int(config['ssh_timeout_seconds']), 'auth_timeout': int(config['ssh_timeout_seconds']), 'look_for_keys': not bool(config.get('ssh_key_file')), 'allow_agent': False}
    if config.get('ssh_key_file'):
        kwargs['key_filename'] = str(config['ssh_key_file'])
        password = artex_ssh_password(config)
        if password:
            kwargs['passphrase'] = password
    else:
        password = artex_ssh_password(config)
        if not password:
            raise artex_ConfigError(f"SSH password is empty; set config.ssh_password or env {config.get('ssh_password_env') or 'ARTEX_SSH_PASSWORD'}")
        kwargs['password'] = password
    client.connect(**kwargs)
    return client

def artex_remote_query(config: dict[str, Any], last_id: int) -> list[dict[str, Any]]:
    password = artex_ssh_password(config)
    filters = [f'u.id > {int(last_id)}']
    profile_names = config.get('profile_names') or []
    if profile_names:
        quoted_profiles = ', '.join((artex_sql_literal(name) for name in profile_names))
        filters.append(f'u.profile_name IN ({quoted_profiles})')
    where_clause = '\n  AND '.join(filters)
    sql = f"""\nSELECT json_build_object(\n  'id', u.id,\n  'ts', to_char(u.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),\n  'task_id', COALESCE(u.task_id, ''),\n  'exploration_id', COALESCE(u.exploration_id, 0),\n  'worker', COALESCE(u.worker, ''),\n  'model', COALESCE(u.model, ''),\n  'profile_name', COALESCE(u.profile_name, ''),\n  'latency_ms', COALESCE(u.latency_ms, 0),\n  'input_tokens', COALESCE(u.input_tokens, 0),\n  'output_tokens', COALESCE(u.output_tokens, 0),\n  'cache_read', COALESCE(u.cache_read, 0),\n  'cache_write', COALESCE(u.cache_write, 0),\n  'status', COALESCE(u.status, '')\n)::text\nFROM llm_usage u\nWHERE {where_clause}\nORDER BY u.id;\n"""
    remote_dir = shlex.quote(str(config['remote_dir']))
    container = shlex.quote(str(config['docker_container']))
    command = f"""cd {remote_dir} && set -a && . ./.env && set +a && sudo -S -p '' docker exec -e PGPASSWORD="$POSTGRES_PASSWORD" {container} psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c {shlex.quote(sql.strip())}"""
    client = artex_connect_ssh(config)
    try:
        (stdin, stdout, stderr) = client.exec_command(command, timeout=60)
        stdin.write(password + '\n')
        stdin.flush()
        stdin.channel.shutdown_write()
        output = stdout.read().decode('utf-8', 'replace')
        error = stderr.read().decode('utf-8', 'replace')
    finally:
        client.close()
    if error.strip():
        clean = '\n'.join((line for line in error.splitlines() if '[sudo]' not in line and line.strip() != 'Password:')).strip()
        if clean:
            print(f'[artex-export] remote stderr: {clean[:1000]}', file=sys.stderr)
    rows: list[dict[str, Any]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise artex_ConfigError(f'invalid remote JSON row: {exc}: {line[:200]}') from exc
        if isinstance(parsed, dict):
            rows.append(parsed)
    return rows

def artex_sql_literal(value: Any) -> str:
    return "'" + str(value or '').replace("'", "''") + "'"

def artex_normalize_model(value: Any) -> str:
    return str(value or '').strip().lower() or 'unknown'

def artex_add_artex_record(period: dict[str, Any], row: dict[str, Any], client: str) -> bool:
    input_tokens = max(0, int(row.get('input_tokens') or 0))
    output_tokens = max(0, int(row.get('output_tokens') or 0))
    total = input_tokens + output_tokens
    if total <= 0:
        return False
    cache_read = min(input_tokens, max(0, int(row.get('cache_read') or 0)))
    cache_write = min(input_tokens - cache_read, max(0, int(row.get('cache_write') or 0)))
    output = min(output_tokens, total)
    unclassified = 0
    model = artex_normalize_model(row.get('model'))
    duration_ms = max(0, int(row.get('latency_ms') or 0))
    period['totalTokens'] += total
    period['cacheReadTokens'] += cache_read
    period['cacheWriteTokens'] += cache_write
    period['outputTokens'] += output
    period['unclassifiedTokens'] += unclassified
    period['timedTokens'] += total
    period['timedOutputTokens'] += output
    period['timedDurationMs'] += duration_ms
    period['messageCount'] += 1
    tm.add_number_map(period['clients'], {client: total})
    tm.add_number_map(period['clientMessages'], {client: 1})
    tm.add_number_map(period['clientCacheReads'], {client: cache_read})
    tm.add_number_map(period['clientCacheWrites'], {client: cache_write})
    tm.add_number_map(period['clientOutputs'], {client: output})
    tm.add_number_map(period['clientUnclassifiedTokens'], {client: unclassified})
    tm.add_number_map(period['models'], {model: total})
    tm.add_number_map(period['modelCacheReads'], {model: cache_read})
    tm.add_number_map(period['modelCacheWrites'], {model: cache_write})
    tm.add_number_map(period['modelOutputs'], {model: output})
    tm.add_number_map(period['modelUnclassifiedTokens'], {model: unclassified})
    tm.add_number_map(period['clientModels'].setdefault(client, {}), {model: total})
    return True

def artex_empty_state() -> dict[str, Any]:
    return {'version': artex_STATE_VERSION, 'last_id': 0, 'days': {}, 'pricing': {}, 'updatedAt': ''}

def artex_load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return artex_empty_state()
    try:
        state = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise artex_ConfigError(f'read state {path}: {exc}') from exc
    if not isinstance(state, dict) or state.get('version') != artex_STATE_VERSION:
        raise artex_ConfigError(f'unsupported state version in {path}')
    if not isinstance(state.get('last_id'), int):
        state['last_id'] = int(state.get('last_id') or 0)
    if not isinstance(state.get('days'), dict):
        state['days'] = {}
    if not isinstance(state.get('pricing'), dict):
        state['pricing'] = {}
    return state

def artex_save_state(path: Path, state: dict[str, Any], now: dt.datetime) -> None:
    state['version'] = artex_STATE_VERSION
    state['updatedAt'] = tm.iso_z(now)
    path.parent.mkdir(parents=True, exist_ok=True)
    (fd, temp_name) = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(state, handle, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass

def artex_ingest_rows(state: dict[str, Any], rows: Iterable[dict[str, Any]], config: dict[str, Any]) -> dict[str, int]:
    stats = {'rows': 0, 'new': 0, 'ignored': 0, 'bad_time': 0, 'max_id': int(state['last_id'])}
    days = state['days']
    client = config['client_id']
    offset = int(config['utc_offset_minutes'])
    for row in rows:
        if not isinstance(row, dict):
            stats['ignored'] += 1
            continue
        stats['rows'] += 1
        try:
            row_id = int(row.get('id') or 0)
        except (TypeError, ValueError):
            stats['ignored'] += 1
            continue
        if row_id <= int(state['last_id']):
            stats['ignored'] += 1
            continue
        stats['max_id'] = max(stats['max_id'], row_id)
        instant = tm.parse_log_time(row.get('ts'), offset)
        if instant is None:
            stats['bad_time'] += 1
            continue
        day = tm.local_date_key(instant, offset)
        period = days.setdefault(day, tm.empty_period())
        if not artex_add_artex_record(period, row, client):
            stats['ignored'] += 1
            continue
        stats['new'] += 1
    state['last_id'] = max(int(state['last_id']), int(stats['max_id']))
    return stats

def artex_collect_model_totals(state: dict[str, Any]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for period in state['days'].values():
        for (model, tokens) in period.get('models', {}).items():
            totals[str(model)] = totals.get(str(model), 0) + int(tokens)
    return totals

def artex_aggregate_days(days: dict[str, dict[str, Any]], predicate: Any=None) -> dict[str, Any]:
    result = tm.empty_period()
    for (day, period) in days.items():
        if predicate is not None and (not predicate(day)):
            continue
        tm.add_period(result, period)
    return result

def artex_build_payload(state: dict[str, Any], config: dict[str, Any], now: dt.datetime, rates_by_model: dict[str, dict[str, float]] | None=None) -> dict[str, Any]:
    offset = int(config['utc_offset_minutes'])
    windows = tm.period_windows(now, offset, str(config['time_zone_name']))
    days = state['days']
    today_key = windows['today']['key']
    month_prefix = windows['month']['key']
    today_period = days.get(today_key, tm.empty_period())
    month_period = artex_aggregate_days(days, lambda day: day.startswith(month_prefix))
    all_time = artex_aggregate_days(days)
    labels = config.get('client_labels') or {}
    clients = sorted({tm.display_client(client, labels) for client in all_time.get('clients', {})})
    payload = {'deviceId': config['device_id'], 'hostname': str(config.get('hostname') or config.get('ssh_host') or socket.gethostname()), 'platform': 'linux-x86_64', 'agentVersion': '1.0.0', 'agentRuntime': 'artex-ssh-collector', 'updatedAt': tm.iso_z(now), 'trackedClients': clients, 'clientStatus': {client: 'active' for client in clients}, 'projectsEnabled': False, 'historyAvailable': True, 'history': tm.build_history(days, windows, int(config['history_daily_max_days']), rates_by_model, labels), 'periodWindows': windows, 'periods': {'today': tm.period_to_payload(today_period, rates_by_model, labels), 'month': tm.period_to_payload(month_period, rates_by_model, labels), 'allTime': tm.period_to_payload(all_time, rates_by_model, labels)}}
    return tm.fit_payload(payload, int(config['payload_max_bytes']))

def artex_run_cycle(config: dict[str, Any], args: argparse.Namespace) -> int:
    state_path = Path(config['state_file'])
    if args.rebuild:
        previous = artex_load_state(state_path) if state_path.exists() else artex_empty_state()
        state = artex_empty_state()
        state['pricing'] = previous.get('pricing', {})
    else:
        state = artex_load_state(state_path)
    rows = artex_remote_query(config, int(state['last_id']))
    if not rows and not state['days'] and (not config['allow_empty_snapshot']):
        raise artex_ConfigError('remote query returned no rows while local state is empty; set allow_empty_snapshot=true after confirming the source is really empty')
    stats = artex_ingest_rows(state, rows, config)
    now = dt.datetime.now(dt.timezone.utc)
    model_totals = artex_collect_model_totals(state)
    models_by_volume = [model for (model, _) in sorted(model_totals.items(), key=lambda item: (-item[1], item[0]))]
    provider = tm.PricingProvider(config, state.setdefault('pricing', {}), now, log_prefix='[artex-export]')
    rates_by_model = provider.resolve_models(models_by_volume, model_totals)
    payload = artex_build_payload(state, config, now, rates_by_model)
    commit = not (args.dry_run or args.print_payload)
    if commit:
        artex_save_state(state_path, state, now)
    totals = payload['periods']['allTime']
    if args.print_payload:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"[artex-export] rows={stats['rows']} new={stats['new']} ignored={stats['ignored']} bad_time={stats['bad_time']} last_id={state['last_id']} clients={len(payload['trackedClients'])} allTimeTokens={totals['totalTokens']} allTimeCostUsd={totals['costUsd']:.6f}", flush=True)
    if args.dry_run or args.print_payload:
        return 0
    secret = tm.read_secret(config)
    result = tm.push_with_retry(config, payload, secret)
    print(f"[artex-export] pushed device={result.get('deviceId', config['device_id'])} bytes={tm.payload_size(payload)}", flush=True)
    return 0

def artex_main(argv: list[str] | None=None) -> int:
    args = artex_parse_args(argv)
    try:
        config = artex_load_config(args)
    except artex_ConfigError as exc:
        print(f'[artex-export] error: {exc}', file=sys.stderr)
        return 2
    lock_handle = None
    try:
        if not (args.dry_run or args.print_payload):
            lock_handle = tm.acquire_lock(Path(config['state_file']))
        if args.reset_state:
            state_path = Path(config['state_file'])
            try:
                state_path.unlink()
            except FileNotFoundError:
                pass
            print(f'[artex-export] reset state {state_path}', flush=True)
            return 0
        while True:
            try:
                artex_run_cycle(config, args)
            except tm.PushAuthError as exc:
                print(f'[artex-export] error: {exc}', file=sys.stderr)
                return 3
            except (artex_ConfigError, tm.PushPayloadError, tm.PushRetryError, OSError) as exc:
                print(f'[artex-export] error: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(int(config['interval_seconds']))
    except KeyboardInterrupt:
        return 0
    finally:
        if lock_handle is not None:
            lock_handle.close()

# ===== cc_switch_token_monitor_exporter.py =====
import argparse
import copy
import datetime as dt
import fnmatch
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable
cc_SCRIPT_DIR = Path(__file__).resolve().parent
cc_REPO_ROOT = cc_SCRIPT_DIR.parent
cc_DEFAULT_CONFIG_PATH = cc_SCRIPT_DIR / 'cc_switch_token_monitor_exporter.json'
cc_DEFAULT_STATE_FILE = cc_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'cc-switch-token-monitor-state.json'
cc_DEFAULT_PRICING_BINARY = cc_REPO_ROOT.parent / 'Token Monitor' / 'resources' / 'app.asar.unpacked' / 'node_modules' / '@tokscale' / 'cli-win32-x64-msvc' / 'bin' / 'tokscale.exe'
cc_STATE_VERSION = 1
cc_DEFAULT_CONFIG: dict[str, Any] = {
    'ssh_host': '192.0.2.10',
    'ssh_port': 22,
    'ssh_user': 'your-user',
    'ssh_password': '',
    'ssh_password_env': 'CC_SWITCH_SSH_PASSWORD',
    'ssh_key_file': '',
    'ssh_timeout_seconds': 10,
    'remote_db_globs': ['/home/your-user/.cc-switch/cc-switch.db'],
    # cc-switch 同时记录 Claude 代理日志与 DSH 会话用量；两者统一从该库采集。
    'app_types': ['claude', 'dsh'],
    'data_sources': ['proxy', 'dsh_session'],
    'lookback_days': 370,
    'max_rows': 50000,
    'exclude_provider_names': ['wb2api', 'wb2api-*'],
    'unknown_provider_policy': 'exclude',
    'client_prefix': 'cc-switch',
    'client_id': '',
    'app_type_client_ids': {'claude': 'claude', 'dsh': 'dsh'},
    'provider_since': {},
    # 保持规范客户端 id，Token Monitor 会通过 clientCatalog 显示 "DeepSeek Harness" 并使用 dsh.svg。
    'client_labels': {},
    'allow_empty_snapshot': False,
    'hub_url': 'http://127.0.0.1:17321',
    'state_file': str(cc_DEFAULT_STATE_FILE),
    'secret_file': '%APPDATA%\\Token Monitor\\credentials.json',
    'device_id': 'local-cc-switch',
    'hostname': 'localhost',
    'interval_seconds': 60,
    'utc_offset_minutes': 480,
    'time_zone_name': 'Asia/Shanghai',
    'history_daily_max_days': 370,
    'payload_max_bytes': 900000,
    'http_timeout_seconds': 15,
    'retry_attempts': 5,
    'pricing_binary': str(cc_DEFAULT_PRICING_BINARY),
    'pricing_cache_ttl_seconds': 86400,
    'pricing_failure_cache_ttl_seconds': 300,
    'pricing_timeout_seconds': 12,
    'pricing_min_model_tokens': 0,
    'pricing_max_lookups_per_run': 8,
    'pricing_concurrency': 6,
    'pricing_offline': True,
}
cc_REMOTE_COLLECTOR = '\nimport glob\nimport json\nimport os\nimport sqlite3\nimport sys\nimport time\n\nselection = json.loads(sys.argv[1])\npaths = []\nfor pattern in selection.get("db_globs") or []:\n    paths.extend(sorted(glob.glob(pattern)))\npaths = sorted({path for path in paths if os.path.isfile(path)})\n\napp_types = [str(value) for value in selection.get("app_types") or []]\ndata_sources = [str(value) for value in selection.get("data_sources") or []]\nlookback_days = max(1, int(selection.get("lookback_days") or 370))\nmax_rows = max(1, int(selection.get("max_rows") or 50000))\noffset_minutes = int(selection.get("utc_offset_minutes") or 0)\ncutoff = int(time.time()) - lookback_days * 86400\n\nrows = []\nfiles = []\nerrors = []\nfor path in paths:\n    info = {"path": path, "rows": 0, "bytes": os.path.getsize(path)}\n    try:\n        uri = "file:" + path.replace("?", "%3F").replace("#", "%23") + "?mode=ro"\n        connection = sqlite3.connect(uri, uri=True, timeout=8)\n        connection.row_factory = sqlite3.Row\n        connection.execute("PRAGMA busy_timeout = 8000")\n        tables = {\n            row[0]\n            for row in connection.execute(\n                "SELECT name FROM sqlite_master WHERE type = \'table\'"\n            )\n        }\n        if "proxy_request_logs" not in tables:\n            raise RuntimeError("proxy_request_logs table is missing")\n        columns = {\n            row[1]\n            for row in connection.execute("PRAGMA table_info(proxy_request_logs)")\n        }\n        semantics_expr = (\n            "l.input_token_semantics"\n            if "input_token_semantics" in columns\n            else "0"\n        )\n        provider_join = ""\n        provider_expr = "\'\'"\n        if "providers" in tables:\n            provider_join = (\n                "LEFT JOIN providers p "\n                "ON p.id = l.provider_id AND p.app_type = l.app_type"\n            )\n            provider_expr = "COALESCE(p.name, \'\')"\n\n        filters = ["l.created_at >= ?"]\n        params = [cutoff]\n        if data_sources:\n            filters.append(\n                "l.data_source IN (" + ",".join("?" for _ in data_sources) + ")"\n            )\n            params.extend(data_sources)\n        if app_types:\n            filters.append(\n                "l.app_type IN (" + ",".join("?" for _ in app_types) + ")"\n            )\n            params.extend(app_types)\n\n        modifier = f"{offset_minutes:+d} minutes"\n        query = f\'\'\'\n            SELECT date(l.created_at, \'unixepoch\', ?) AS day,\n                   l.app_type,\n                   l.provider_id,\n                   {provider_expr} AS provider_name,\n                   COALESCE(l.model, \'\') AS model,\n                   {semantics_expr} AS input_token_semantics,\n                   COUNT(*) AS request_count,\n                   COALESCE(SUM(l.input_tokens), 0) AS input_tokens,\n                   COALESCE(SUM(l.output_tokens), 0) AS output_tokens,\n                   COALESCE(SUM(l.cache_read_tokens), 0) AS cache_read_tokens,\n                   COALESCE(SUM(l.cache_creation_tokens), 0) AS cache_creation_tokens,\n                   COALESCE(SUM(l.latency_ms), 0) AS latency_ms,\n                   MAX(l.created_at) AS last_created_at\n            FROM proxy_request_logs l\n            {provider_join}\n            WHERE {\' AND \'.join(filters)}\n            GROUP BY day, l.app_type, l.provider_id, provider_name,\n                     l.model, input_token_semantics\n            ORDER BY day, l.app_type, provider_name, l.model\n            LIMIT ?\n        \'\'\'\n        query_params = [modifier] + params + [max_rows]\n        for row in connection.execute(query, query_params):\n            item = dict(row)\n            item["db_path"] = path\n            rows.append(item)\n            info["rows"] += 1\n    except Exception as exc:\n        errors.append({"path": path, "error": str(exc)})\n    finally:\n        try:\n            connection.close()\n        except Exception:\n            pass\n    files.append(info)\n\nprint(json.dumps({"rows": rows, "files": files, "errors": errors}, ensure_ascii=True))\n'

class cc_ConfigError(RuntimeError):
    pass

def cc_parse_args(argv: list[str] | None=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Collect cc-switch proxy usage over SSH and push to Token Monitor.')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state-file', type=Path)
    parser.add_argument('--ssh-host')
    parser.add_argument('--ssh-port', type=int)
    parser.add_argument('--ssh-user')
    parser.add_argument('--ssh-password')
    parser.add_argument('--ssh-timeout', type=int)
    parser.add_argument('--ssh-key-file', type=Path)
    parser.add_argument('--hub-url')
    parser.add_argument('--secret-file', type=Path)
    parser.add_argument('--device-id')
    parser.add_argument('--interval', type=int)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--print-payload', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--reset-state', action='store_true')
    parser.add_argument('--no-pricing', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    return parser.parse_args(argv)

def cc_deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for (key, value) in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = cc_deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result

def cc_resolve_path(value: Any, base: Path) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value or '')))
    path = Path(expanded)
    return path if path.is_absolute() else (base / path).resolve()

def cc_resolve_optional_path(value: Any, base: Path) -> Path | None:
    if value in (None, ''):
        return None
    return cc_resolve_path(value, base)

def cc_load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_path = args.config
    if config_path is None and cc_DEFAULT_CONFIG_PATH.exists():
        config_path = cc_DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise cc_ConfigError(f'config file does not exist: {config_path}')
        try:
            raw = json.loads(config_path.read_text(encoding='utf-8-sig'))
        except (OSError, json.JSONDecodeError) as exc:
            raise cc_ConfigError(f'read config {config_path}: {exc}') from exc
        if not isinstance(raw, dict):
            raise cc_ConfigError('config root must be a JSON object')
        base_dir = config_path.parent
        config = cc_deep_merge(cc_DEFAULT_CONFIG, raw)
    else:
        base_dir = cc_SCRIPT_DIR
        config = copy.deepcopy(cc_DEFAULT_CONFIG)
    cli_base = Path.cwd()
    if args.state_file:
        config['state_file'] = str(cc_resolve_path(args.state_file, cli_base))
    if args.ssh_host:
        config['ssh_host'] = args.ssh_host
    if args.ssh_port is not None:
        config['ssh_port'] = args.ssh_port
    if args.ssh_user:
        config['ssh_user'] = args.ssh_user
    if args.ssh_password is not None:
        config['ssh_password'] = args.ssh_password
    if args.ssh_timeout is not None:
        config['ssh_timeout_seconds'] = args.ssh_timeout
    if args.ssh_key_file:
        config['ssh_key_file'] = str(cc_resolve_path(args.ssh_key_file, cli_base))
    if args.hub_url:
        config['hub_url'] = args.hub_url
    if args.secret_file:
        config['secret_file'] = str(cc_resolve_path(args.secret_file, cli_base))
    if args.device_id:
        config['device_id'] = args.device_id
    if args.interval is not None:
        config['interval_seconds'] = args.interval
    if args.no_pricing:
        config['pricing_binary'] = ''
    config['state_file'] = str(cc_resolve_path(config['state_file'], base_dir))
    config['secret_file'] = cc_resolve_optional_path(config.get('secret_file'), base_dir)
    config['ssh_key_file'] = cc_resolve_optional_path(config.get('ssh_key_file'), base_dir)
    config['pricing_binary'] = cc_resolve_optional_path(config.get('pricing_binary'), base_dir)
    config['hub_url'] = str(config.get('hub_url') or cc_DEFAULT_CONFIG['hub_url']).rstrip('/')
    config['device_id'] = tm.sanitize_client_name(config.get('device_id')) or 'local-cc-switch'
    config['ssh_host'] = str(config.get('ssh_host') or '').strip()
    config['ssh_user'] = str(config.get('ssh_user') or '').strip()
    config['ssh_port'] = max(1, int(config.get('ssh_port') or 22))
    config['ssh_timeout_seconds'] = max(1, int(config.get('ssh_timeout_seconds') or 10))
    config['interval_seconds'] = max(1, int(config.get('interval_seconds') or 60))
    config['utc_offset_minutes'] = int(config.get('utc_offset_minutes') or 0)
    config['time_zone_name'] = str(config.get('time_zone_name') or 'UTC+08:00')
    config['lookback_days'] = max(1, int(config.get('lookback_days') or 370))
    config['max_rows'] = max(1, int(config.get('max_rows') or 50000))
    config['history_daily_max_days'] = max(1, int(config.get('history_daily_max_days') or 370))
    config['payload_max_bytes'] = max(1024, int(config.get('payload_max_bytes') or 900000))
    config['http_timeout_seconds'] = max(1, int(config.get('http_timeout_seconds') or 15))
    config['retry_attempts'] = max(1, int(config.get('retry_attempts') or 5))
    config['pricing_cache_ttl_seconds'] = max(0, int(config.get('pricing_cache_ttl_seconds') or 0))
    config['pricing_failure_cache_ttl_seconds'] = max(0, int(config.get('pricing_failure_cache_ttl_seconds') or 0))
    config['pricing_timeout_seconds'] = max(1, int(config.get('pricing_timeout_seconds') or 12))
    config['pricing_min_model_tokens'] = max(0, int(config.get('pricing_min_model_tokens') or 0))
    config['pricing_max_lookups_per_run'] = max(0, int(config.get('pricing_max_lookups_per_run') or 0))
    config['pricing_concurrency'] = max(1, int(config.get('pricing_concurrency') or 6))
    config['pricing_offline'] = config.get('pricing_offline') is not False
    config['client_prefix'] = tm.sanitize_client_name(config.get('client_prefix')) or 'cc-switch'
    config['client_id'] = tm.sanitize_client_name(config.get('client_id'))
    provider_since_raw = config.get('provider_since') or {}
    if not isinstance(provider_since_raw, dict):
        raise cc_ConfigError('provider_since must be a JSON object')
    provider_since: dict[str, str] = {}
    for (provider, value) in provider_since_raw.items():
        provider_name = str(provider or '').strip()
        since_text = str(value or '').strip()
        if not provider_name or not since_text:
            continue
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', since_text):
            since_day = since_text
        else:
            instant = tm.parse_log_time(since_text, int(config['utc_offset_minutes']))
            if instant is None:
                raise cc_ConfigError(f'invalid provider_since timestamp for {provider_name}: {since_text}')
            since_day = tm.local_date_key(instant, int(config['utc_offset_minutes']))
        provider_since[provider_name.casefold()] = since_day
    config['provider_since'] = provider_since
    config['unknown_provider_policy'] = str(config.get('unknown_provider_policy') or 'exclude').strip().lower()
    if config['unknown_provider_policy'] not in {'exclude', 'include'}:
        raise cc_ConfigError('unknown_provider_policy must be include or exclude')
    if not config['ssh_host']:
        raise cc_ConfigError('ssh_host is required')
    if not config['ssh_user']:
        raise cc_ConfigError('ssh_user is required')
    if not isinstance(config.get('remote_db_globs'), list) or not config['remote_db_globs']:
        raise cc_ConfigError('remote_db_globs must be a non-empty JSON array')
    if not isinstance(config.get('app_types'), list):
        raise cc_ConfigError('app_types must be a JSON array')
    if not isinstance(config.get('data_sources'), list):
        raise cc_ConfigError('data_sources must be a JSON array')
    if not isinstance(config.get('exclude_provider_names'), list):
        raise cc_ConfigError('exclude_provider_names must be a JSON array')
    if not isinstance(config.get('client_labels'), dict):
        raise cc_ConfigError('client_labels must be a JSON object')
    config['client_labels'] = {str(key).strip(): str(value).strip() for (key, value) in config['client_labels'].items() if str(key).strip() and str(value).strip()}
    app_type_client_ids = config.get('app_type_client_ids') or {}
    if not isinstance(app_type_client_ids, dict):
        raise cc_ConfigError('app_type_client_ids must be a JSON object')
    config['app_type_client_ids'] = {
        tm.sanitize_client_name(key): tm.sanitize_client_name(value)
        for (key, value) in app_type_client_ids.items()
        if tm.sanitize_client_name(key) and tm.sanitize_client_name(value)
    }
    config['allow_empty_snapshot'] = bool(config.get('allow_empty_snapshot'))
    config['verbose'] = bool(args.verbose)
    return config

def cc_provider_matches(provider_name: str, patterns: Iterable[str]) -> bool:
    value = str(provider_name or '').strip().casefold()
    if not value:
        return False
    for pattern in patterns:
        candidate = str(pattern or '').strip().casefold()
        if not candidate:
            continue
        if value == candidate or fnmatch.fnmatchcase(value, candidate):
            return True
    return False

def cc_normalize_model(value: Any) -> str:
    model = str(value or '').strip().lower()
    if ':' in model:
        stripped = model.split(':', 1)[1].strip()
        if stripped:
            model = stripped
    return model or 'unknown'

def cc_row_total_tokens(row: dict[str, Any]) -> int:
    input_tokens = max(0, int(row.get('input_tokens') or 0))
    output_tokens = max(0, int(row.get('output_tokens') or 0))
    cache_read = max(0, int(row.get('cache_read_tokens') or 0))
    cache_write = max(0, int(row.get('cache_creation_tokens') or 0))
    semantics = int(row.get('input_token_semantics') or 0)
    prompt_total = input_tokens if semantics == 1 else input_tokens + cache_read + cache_write
    return prompt_total + output_tokens

def cc_client_for_row(row: dict[str, Any], config: dict[str, Any]) -> str:
    if config.get('client_id'):
        return str(config['client_id'])
    app_type = tm.sanitize_client_name(row.get('app_type')) or 'unknown'
    mapped = (config.get('app_type_client_ids') or {}).get(app_type)
    if mapped:
        return str(mapped)
    provider = tm.sanitize_client_name(row.get('provider_name'))
    provider_id = tm.sanitize_client_name(str(row.get('provider_id') or '')[:8])
    suffix = provider or provider_id or 'unknown'
    return tm.sanitize_client_name(f"{config['client_prefix']}-{app_type}-{suffix}") or f"{config['client_prefix']}-unknown"

def cc_add_cc_record(period: dict[str, Any], row: dict[str, Any], config: dict[str, Any]) -> bool:
    request_count = max(0, int(row.get('request_count') or 0))
    input_tokens = max(0, int(row.get('input_tokens') or 0))
    output_tokens = max(0, int(row.get('output_tokens') or 0))
    cache_read = max(0, int(row.get('cache_read_tokens') or 0))
    cache_write = max(0, int(row.get('cache_creation_tokens') or 0))
    semantics = int(row.get('input_token_semantics') or 0)
    prompt_total = input_tokens if semantics == 1 else input_tokens + cache_read + cache_write
    total = prompt_total + output_tokens
    if total <= 0 or request_count <= 0:
        return False
    cache_read = min(prompt_total, cache_read)
    cache_write = min(prompt_total - cache_read, cache_write)
    output = min(total, output_tokens)
    model = cc_normalize_model(row.get('model'))
    client = cc_client_for_row(row, config)
    duration_ms = max(0, int(row.get('latency_ms') or 0))
    period['totalTokens'] += total
    period['cacheReadTokens'] += cache_read
    period['cacheWriteTokens'] += cache_write
    period['outputTokens'] += output
    period['timedTokens'] += total
    period['timedOutputTokens'] += output
    period['timedDurationMs'] += duration_ms
    period['messageCount'] += request_count
    tm.add_number_map(period['clients'], {client: total})
    tm.add_number_map(period['clientMessages'], {client: request_count})
    tm.add_number_map(period['clientCacheReads'], {client: cache_read})
    tm.add_number_map(period['clientCacheWrites'], {client: cache_write})
    tm.add_number_map(period['clientOutputs'], {client: output})
    tm.add_number_map(period['models'], {model: total})
    tm.add_number_map(period['modelCacheReads'], {model: cache_read})
    tm.add_number_map(period['modelCacheWrites'], {model: cache_write})
    tm.add_number_map(period['modelOutputs'], {model: output})
    tm.add_number_map(period['clientModels'].setdefault(client, {}), {model: total})
    return True

def cc_empty_state() -> dict[str, Any]:
    return {'version': cc_STATE_VERSION, 'days': {}, 'pricing': {}, 'updatedAt': ''}

def cc_load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return cc_empty_state()
    try:
        state = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise cc_ConfigError(f'read state {path}: {exc}') from exc
    if not isinstance(state, dict) or state.get('version') != cc_STATE_VERSION:
        raise cc_ConfigError(f'unsupported state version in {path}')
    if not isinstance(state.get('days'), dict):
        state['days'] = {}
    if not isinstance(state.get('pricing'), dict):
        state['pricing'] = {}
    return state

def cc_save_state(path: Path, state: dict[str, Any], now: dt.datetime) -> None:
    state['version'] = cc_STATE_VERSION
    state['updatedAt'] = tm.iso_z(now)
    path.parent.mkdir(parents=True, exist_ok=True)
    (fd, temp_name) = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(state, handle, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass

def cc_collect_remote(config: dict[str, Any]) -> dict[str, Any]:
    selection = {'db_globs': config['remote_db_globs'], 'app_types': config['app_types'], 'data_sources': config['data_sources'], 'lookback_days': config['lookback_days'], 'max_rows': config['max_rows'], 'utc_offset_minutes': config['utc_offset_minutes']}
    command = 'python3 - ' + json.dumps(json.dumps(selection))
    try:
        (output, error) = sshmod.run_ssh(config, command, stdin_data=cc_REMOTE_COLLECTOR, timeout=90, default_env='CC_SWITCH_SSH_PASSWORD')
    except sshmod.SSHConfigError as exc:
        raise cc_ConfigError(str(exc)) from exc
    if error.strip():
        print(f'[cc-switch-export] remote stderr: {error.strip()[:1000]}', file=sys.stderr)
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        raise cc_ConfigError(f'invalid remote collector output: {exc}') from exc
    if not isinstance(payload, dict):
        raise cc_ConfigError('remote collector output must be a JSON object')
    return payload

def cc_aggregate_rows(rows: Iterable[dict[str, Any]], config: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    days: dict[str, dict[str, Any]] = {}
    stats = {'rows': 0, 'included': 0, 'excluded': 0, 'unknown': 0, 'ignored': 0, 'legacy_skipped': 0, 'excluded_tokens': 0, 'included_tokens': 0, 'legacy_tokens': 0}
    provider_since = config.get('provider_since') or {}
    for row in rows:
        if not isinstance(row, dict):
            stats['ignored'] += 1
            continue
        stats['rows'] += 1
        provider_name = str(row.get('provider_name') or '').strip()
        provider_id = str(row.get('provider_id') or '').strip()
        provider_key = provider_name or provider_id
        if cc_provider_matches(provider_name, config['exclude_provider_names']):
            stats['excluded'] += 1
            stats['excluded_tokens'] += cc_row_total_tokens(row)
            continue
        if not provider_key:
            stats['unknown'] += 1
            if config['unknown_provider_policy'] == 'exclude':
                stats['excluded_tokens'] += cc_row_total_tokens(row)
                continue
        day = str(row.get('day') or '').strip()
        if not day:
            stats['ignored'] += 1
            continue
        since_day = provider_since.get(provider_key.casefold())
        if since_day and day < since_day:
            stats['legacy_skipped'] += 1
            stats['legacy_tokens'] += cc_row_total_tokens(row)
            continue
        period = days.setdefault(day, tm.empty_period())
        if cc_add_cc_record(period, row, config):
            stats['included'] += 1
            stats['included_tokens'] += cc_row_total_tokens(row)
        else:
            stats['ignored'] += 1
    return (days, stats)

def cc_collect_model_totals(state: dict[str, Any]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for period in state['days'].values():
        for (model, tokens) in period.get('models', {}).items():
            totals[str(model)] = totals.get(str(model), 0) + int(tokens)
    return totals

def cc_aggregate_days(days: dict[str, dict[str, Any]], predicate: Any=None) -> dict[str, Any]:
    result = tm.empty_period()
    for (day, period) in days.items():
        if predicate is not None and (not predicate(day)):
            continue
        tm.add_period(result, period)
    return result

def cc_build_payload(state: dict[str, Any], config: dict[str, Any], now: dt.datetime, rates_by_model: dict[str, dict[str, float]] | None=None) -> dict[str, Any]:
    offset = int(config['utc_offset_minutes'])
    windows = tm.period_windows(now, offset, str(config['time_zone_name']))
    days = state['days']
    today_key = windows['today']['key']
    month_prefix = windows['month']['key']
    today_period = days.get(today_key, tm.empty_period())
    month_period = cc_aggregate_days(days, lambda day: day.startswith(month_prefix))
    all_time = cc_aggregate_days(days)
    labels = config.get('client_labels') or {}
    clients = sorted({tm.display_client(client, labels) for client in all_time.get('clients', {})})
    payload = {'deviceId': config['device_id'], 'hostname': str(config.get('hostname') or config.get('ssh_host') or socket.gethostname()), 'platform': 'linux-x86_64', 'agentVersion': '1.0.0', 'agentRuntime': 'cc-switch-ssh-collector', 'updatedAt': tm.iso_z(now), 'trackedClients': clients, 'clientStatus': {client: 'active' for client in clients}, 'projectsEnabled': False, 'historyAvailable': True, 'history': tm.build_history(days, windows, int(config['history_daily_max_days']), rates_by_model, labels), 'periodWindows': windows, 'periods': {'today': tm.period_to_payload(today_period, rates_by_model, labels), 'month': tm.period_to_payload(month_period, rates_by_model, labels), 'allTime': tm.period_to_payload(all_time, rates_by_model, labels)}}
    return tm.fit_payload(payload, int(config['payload_max_bytes']))

def cc_run_cycle(config: dict[str, Any], args: argparse.Namespace) -> int:
    state_path = Path(config['state_file'])
    if args.rebuild:
        previous = cc_load_state(state_path) if state_path.exists() else cc_empty_state()
        state = cc_empty_state()
        state['pricing'] = previous.get('pricing', {})
    else:
        state = cc_load_state(state_path)
    previous_days = state.get('days') or {}
    remote = cc_collect_remote(config)
    files = remote.get('files') or []
    errors = remote.get('errors') or []
    remote_rows = remote.get('rows') or []
    if errors:
        for item in errors:
            print(f"[cc-switch-export] remote error {item.get('path')}: {item.get('error')}", file=sys.stderr)
    if not remote_rows and previous_days and (not config['allow_empty_snapshot']):
        raise cc_ConfigError('remote query returned no rows while prior state has data; set allow_empty_snapshot=true only after confirming the database is empty')
    (days, stats) = cc_aggregate_rows(remote_rows, config)
    state['days'] = days
    now = dt.datetime.now(dt.timezone.utc)
    model_totals = cc_collect_model_totals(state)
    models_by_volume = [model for (model, _) in sorted(model_totals.items(), key=lambda item: (-item[1], item[0]))]
    provider = tm.PricingProvider(config, state.setdefault('pricing', {}), now, log_prefix='[cc-switch-export]')
    rates_by_model = provider.resolve_models(models_by_volume, model_totals)
    payload = cc_build_payload(state, config, now, rates_by_model)
    commit = not (args.dry_run or args.print_payload)
    if commit:
        cc_save_state(state_path, state, now)
    totals = payload['periods']['allTime']
    if args.print_payload:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"[cc-switch-export] files={len(files)} remote_rows={stats['rows']} included={stats['included']} excluded={stats['excluded']} unknown={stats['unknown']} ignored={stats['ignored']} legacy_skipped={stats['legacy_skipped']} includedTokens={stats['included_tokens']} excludedTokens={stats['excluded_tokens']} legacyTokens={stats['legacy_tokens']} clients={len(payload['trackedClients'])} allTimeTokens={totals['totalTokens']} allTimeCostUsd={totals['costUsd']:.6f}", flush=True)
    if args.dry_run or args.print_payload:
        return 0
    secret = tm.read_secret(config)
    result = tm.push_with_retry(config, payload, secret)
    print(f"[cc-switch-export] pushed device={result.get('deviceId', config['device_id'])} bytes={tm.payload_size(payload)}", flush=True)
    return 0

def cc_main(argv: list[str] | None=None) -> int:
    args = cc_parse_args(argv)
    try:
        config = cc_load_config(args)
    except cc_ConfigError as exc:
        print(f'[cc-switch-export] error: {exc}', file=sys.stderr)
        return 2
    lock_handle = None
    try:
        if not (args.dry_run or args.print_payload):
            lock_handle = tm.acquire_lock(Path(config['state_file']))
        if args.reset_state:
            state_path = Path(config['state_file'])
            try:
                state_path.unlink()
            except FileNotFoundError:
                pass
            print(f'[cc-switch-export] reset state {state_path}', flush=True)
            return 0
        while True:
            try:
                cc_run_cycle(config, args)
            except tm.PushAuthError as exc:
                print(f'[cc-switch-export] error: {exc}', file=sys.stderr)
                return 3
            except (cc_ConfigError, tm.PushPayloadError, tm.PushRetryError, OSError) as exc:
                print(f'[cc-switch-export] error: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(int(config['interval_seconds']))
    except KeyboardInterrupt:
        return 0
    finally:
        if lock_handle is not None:
            lock_handle.close()

# ===== deepseek_harness_token_monitor_exporter.py =====
import argparse
import copy
import datetime as dt
import fnmatch
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable
dsh_SCRIPT_DIR = Path(__file__).resolve().parent
dsh_REPO_ROOT = dsh_SCRIPT_DIR.parent
dsh_DEFAULT_CONFIG_PATH = dsh_SCRIPT_DIR / 'deepseek_harness_token_monitor_exporter.json'
dsh_DEFAULT_STATE_FILE = dsh_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'deepseek-harness-token-monitor-state.json'
dsh_DEFAULT_PRICING_BINARY = dsh_REPO_ROOT.parent / 'Token Monitor' / 'resources' / 'app.asar.unpacked' / 'node_modules' / '@tokscale' / 'cli-win32-x64-msvc' / 'bin' / 'tokscale.exe'
dsh_STATE_VERSION = 1
dsh_DEFAULT_CONFIG: dict[str, Any] = {'ssh_host': '192.0.2.10', 'ssh_port': 22, 'ssh_user': 'your-user', 'ssh_password': '', 'ssh_password_env': 'DSH_SSH_PASSWORD', 'ssh_key_file': '', 'ssh_timeout_seconds': 10, 'remote_globs': ['/home/your-user/.dsh/storages/session_projcache/sessions/session-*.json'], 'max_files': 10000, 'exclude_provider_names': ['wb2api', 'wb2api-*'], 'unknown_provider_policy': 'exclude', 'session_reset_policy': 'ignore', 'client_id': 'dsh', 'client_labels': {'deepseek-harness': 'dsh', 'deepseekharness': 'dsh', 'dsh': 'dsh'}, 'allow_empty_snapshot': False, 'hub_url': 'http://127.0.0.1:17321', 'state_file': str(dsh_DEFAULT_STATE_FILE), 'secret_file': '%APPDATA%\\Token Monitor\\credentials.json', 'device_id': 'local-deepseek-harness', 'hostname': 'localhost', 'interval_seconds': 60, 'utc_offset_minutes': 480, 'time_zone_name': 'Asia/Shanghai', 'history_daily_max_days': 370, 'payload_max_bytes': 900000, 'http_timeout_seconds': 15, 'retry_attempts': 5, 'pricing_binary': str(dsh_DEFAULT_PRICING_BINARY), 'pricing_cache_ttl_seconds': 86400, 'pricing_failure_cache_ttl_seconds': 300, 'pricing_timeout_seconds': 12, 'pricing_min_model_tokens': 0, 'pricing_max_lookups_per_run': 8, 'pricing_concurrency': 6, 'pricing_offline': True}
dsh_REMOTE_COLLECTOR = '\nimport glob\nimport hashlib\nimport json\nimport os\nimport sys\n\nselection = json.loads(sys.argv[1])\npaths = []\nfor pattern in selection.get("globs") or []:\n    paths.extend(sorted(glob.glob(pattern, recursive=True)))\npaths = sorted({path for path in paths if os.path.isfile(path)})\nmax_files = max(1, int(selection.get("max_files") or 10000))\npaths = paths[:max_files]\n\ndef value(rows, key):\n    item = rows.get(key)\n    if not isinstance(item, dict):\n        return None\n    return item.get("val")\n\ndef selection_value(value):\n    if not isinstance(value, dict):\n        return "", ""\n    provider = (\n        value.get("provider")\n        or value.get("providerId")\n        or value.get("provider_id")\n        or value.get("providerName")\n        or ""\n    )\n    model = (\n        value.get("model")\n        or value.get("modelId")\n        or value.get("model_id")\n        or value.get("modelName")\n        or ""\n    )\n    return str(provider), str(model)\n\nrecords = []\nfiles = []\nerrors = []\nfor path in paths:\n    info = {"path": path, "bytes": 0, "session_id": "", "fingerprint": ""}\n    try:\n        raw = open(path, "rb").read()\n        info["bytes"] = len(raw)\n        info["fingerprint"] = hashlib.sha256(raw).hexdigest()\n        obj = json.loads(raw.decode("utf-8-sig"))\n        record = obj.get("record") if isinstance(obj, dict) else None\n        if not isinstance(record, dict):\n            raise RuntimeError("record is missing")\n        identity = record.get("identity") or {}\n        rows = record.get("rows") or {}\n        token_usage = value(rows, "tokenUsage") or {}\n        totals = token_usage.get("totals") if isinstance(token_usage, dict) else {}\n        totals = totals if isinstance(totals, dict) else {}\n        stats = value(rows, "sessionStats") or {}\n        stats = stats if isinstance(stats, dict) else {}\n        metadata = value(rows, "sessionListMetadata") or {}\n        metadata = metadata if isinstance(metadata, dict) else {}\n        time_context = value(rows, "timeContext") or {}\n        time_context = time_context if isinstance(time_context, dict) else {}\n        model_selection = value(rows, "modelSelection") or {}\n        model_selection = model_selection if isinstance(model_selection, dict) else {}\n        provider, model = selection_value(model_selection.get("lastUsed"))\n        if not provider and not model:\n            provider, model = selection_value(model_selection.get("pending"))\n        fallback_id = os.path.basename(path)\n        if fallback_id.endswith(".json"):\n            fallback_id = fallback_id[:-5]\n        if fallback_id.startswith("session-"):\n            fallback_id = fallback_id[8:]\n        session_id = str(\n            identity.get("sessionId")\n            or identity.get("session_id")\n            or fallback_id\n        )\n        info["session_id"] = session_id\n        records.append({\n            "id": session_id,\n            "path": path,\n            "fingerprint": info["fingerprint"],\n            "mtime_ms": int(os.path.getmtime(path) * 1000),\n            "created_at_ms": int(identity.get("createdAt") or 0),\n            "last_prompt_at": (\n                metadata.get("lastPromptAt")\n                or time_context.get("lastMessageTime")\n                or None\n            ),\n            "provider": provider,\n            "model": model,\n            "totals": {\n                "uncached_input": int(totals.get("uncachedInputTokens") or 0),\n                "output": int(totals.get("outputTokens") or 0),\n                "cache_read": int(totals.get("cacheReadTokens") or 0),\n                "cache_write": int(totals.get("cacheWriteTokens") or 0),\n            },\n            "turns": int(stats.get("turns") or 0),\n            "steps": int(stats.get("steps") or 0),\n            "llm_ms": int(stats.get("llmMs") or 0),\n            "decode_ms": int(stats.get("decodeMs") or 0),\n        })\n    except Exception as exc:\n        errors.append({"path": path, "error": str(exc)})\n    files.append(info)\n\nprint(json.dumps({"records": records, "files": files, "errors": errors}, ensure_ascii=True))\n'

dsh_DEFAULT_CONFIG['remote_globs'] = [
    '/home/your-user/.dsh/sessions/*/*/session*.jsonl*',
    '/home/your-user/.dsh/storages/session_projcache/sessions/session-*.json',
]

dsh_REMOTE_TRANSCRIPT_COLLECTOR = r'''
import glob
import hashlib
import json
import os
import subprocess
import sys

selection = json.loads(sys.argv[1])
paths = []
for pattern in selection.get("globs") or []:
    paths.extend(sorted(glob.glob(pattern, recursive=True)))
paths = sorted({path for path in paths if os.path.isfile(path)})
max_files = max(1, int(selection.get("max_files") or 10000))
paths = paths[:max_files]

records = []
events = []
files = []
errors = []

def value(rows, key):
    item = rows.get(key)
    if not isinstance(item, dict):
        return None
    return item.get("val")

def selection_value(value):
    if not isinstance(value, dict):
        return "", ""
    provider = (
        value.get("provider")
        or value.get("providerId")
        or value.get("provider_id")
        or value.get("providerName")
        or ""
    )
    model = (
        value.get("model")
        or value.get("modelId")
        or value.get("model_id")
        or value.get("modelName")
        or ""
    )
    return str(provider), str(model)

def decode_session_file(path):
    raw = open(path, "rb").read()
    if not path.endswith(".jsonl.zstd"):
        return raw.decode("utf-8-sig")
    try:
        import zstandard as zstd
        dctx = zstd.ZstdDecompressor()
        with open(path, "rb") as handle:
            try:
                reader = dctx.stream_reader(handle, read_across_frames=True)
            except TypeError:
                reader = dctx.stream_reader(handle)
            return reader.read().decode("utf-8")
    except Exception:
        pass
    for command in (["zstd", "-dc", path], ["zstdcat", path]):
        try:
            result = subprocess.run(command, capture_output=True, timeout=30)
        except Exception:
            continue
        if result.stdout:
            return result.stdout.decode("utf-8", "replace")
    node = r"""
const fs = require('fs');
const zlib = require('zlib');
process.stdout.write(zlib.zstdDecompressSync(fs.readFileSync(process.argv[1])));
"""
    try:
        result = subprocess.run(
            ["node", "-e", node, path],
            capture_output=True,
            timeout=30,
        )
        if result.stdout:
            return result.stdout.decode("utf-8", "replace")
    except Exception:
        pass
    raise RuntimeError("zstd decoder unavailable")

def last_stream_usage(stream):
    if not isinstance(stream, list):
        return None
    for item in reversed(stream):
        if not isinstance(item, dict):
            continue
        usage = item.get("chunk", {}).get("usage")
        if isinstance(usage, dict):
            return usage
    return None

def usage_tokens(usage):
    if not isinstance(usage, dict):
        return None
    tokens = {
        "uncached_input": int(usage.get("inputTokens") or 0),
        "output": int(usage.get("outputTokens") or 0),
        "cache_read": int(usage.get("cacheReadTokens") or 0),
        "cache_write": int(usage.get("cacheWriteTokens") or 0),
    }
    total = sum(max(0, int(value)) for value in tokens.values())
    return tokens if total > 0 else None

def parse_transcript(path, text):
    parsed = []
    for line in str(text or "").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except Exception:
            continue
        if isinstance(record, dict):
            parsed.append(record)
    header = next((item for item in parsed if item.get("type") == "session"), None)
    session_id = str(
        header.get("id")
        if isinstance(header, dict) and header.get("id")
        else os.path.basename(os.path.dirname(path))
    )
    inherited_cut = None
    if isinstance(header, dict) and header.get("seedLength") is not None:
        try:
            inherited_cut = int(header.get("seedLength"))
        except Exception:
            inherited_cut = None
    if inherited_cut is None and isinstance(header, dict) and header.get("isSeeded") is True:
        for item in parsed:
            if item.get("type") == "session/end-seed" and item.get("data", {}).get("inherited") is True:
                try:
                    inherited_cut = int(item.get("seq"))
                except Exception:
                    pass
    seen = set()
    for record in parsed:
        event_type = record.get("type")
        if event_type == "session":
            continue
        seq = record.get("seq")
        if inherited_cut is not None and isinstance(seq, (int, float)) and seq < inherited_cut:
            continue
        if event_type not in ("assistant/message", "assistant/attempt", "compaction/summary"):
            continue
        try:
            timestamp = int(record.get("time") or 0)
        except Exception:
            timestamp = 0
        if timestamp <= 0:
            continue
        data = record.get("data") or {}
        if not isinstance(data, dict):
            data = {}
        usage = data.get("usage") if isinstance(data, dict) else None
        if not isinstance(usage, dict):
            usage = last_stream_usage(data.get("stream") if isinstance(data, dict) else None)
        tokens = usage_tokens(usage)
        if not tokens:
            continue
        source = data.get("message", {}).get("source") if isinstance(data.get("message"), dict) else {}
        if not isinstance(source, dict):
            source = {}
        provider = str(source.get("provider") or data.get("provider") or "")
        model = str(source.get("model") or data.get("model") or "")
        message = data.get("message") if isinstance(data.get("message"), dict) else {}
        message_id = str(message.get("id") or "").strip()
        identity = "msg:" + message_id if message_id else ("seq:" + str(seq) if seq is not None else "session:" + session_id)
        key = "|".join([
            session_id, event_type, identity, str(timestamp), provider, model,
            str(tokens["uncached_input"]), str(tokens["output"]),
            str(tokens["cache_read"]), str(tokens["cache_write"]),
        ])
        if key in seen:
            continue
        seen.add(key)
        events.append({
            "id": key,
            "session_id": session_id,
            "timestamp": timestamp,
            "provider": provider,
            "model": model,
            "tokens": tokens,
            "event_type": event_type,
        })

for path in paths:
    info = {"path": path, "bytes": 0, "kind": "transcript", "events": 0, "records": 0}
    try:
        info["bytes"] = os.path.getsize(path)
        if path.endswith(".json") and not path.endswith(".jsonl"):
            raw = open(path, "rb").read()
            obj = json.loads(raw.decode("utf-8-sig"))
            record = obj.get("record") if isinstance(obj, dict) else None
            if not isinstance(record, dict):
                raise RuntimeError("record is missing")
            identity = record.get("identity") or {}
            rows = record.get("rows") or {}
            token_usage = value(rows, "tokenUsage") or {}
            totals = token_usage.get("totals") if isinstance(token_usage, dict) else {}
            totals = totals if isinstance(totals, dict) else {}
            stats = value(rows, "sessionStats") or {}
            stats = stats if isinstance(stats, dict) else {}
            metadata = value(rows, "sessionListMetadata") or {}
            metadata = metadata if isinstance(metadata, dict) else {}
            model_selection = value(rows, "modelSelection") or {}
            model_selection = model_selection if isinstance(model_selection, dict) else {}
            provider, model = selection_value(model_selection.get("lastUsed"))
            if not provider and not model:
                provider, model = selection_value(model_selection.get("pending"))
            fallback_id = os.path.basename(path)
            if fallback_id.endswith(".json"):
                fallback_id = fallback_id[:-5]
            if fallback_id.startswith("session-"):
                fallback_id = fallback_id[8:]
            records.append({
                "id": str(identity.get("sessionId") or identity.get("session_id") or fallback_id),
                "path": path,
                "fingerprint": hashlib.sha256(raw).hexdigest(),
                "mtime_ms": int(os.path.getmtime(path) * 1000),
                "created_at_ms": int(identity.get("createdAt") or 0),
                "last_prompt_at": metadata.get("lastPromptAt"),
                "provider": provider,
                "model": model,
                "totals": {
                    "uncached_input": int(totals.get("uncachedInputTokens") or 0),
                    "output": int(totals.get("outputTokens") or 0),
                    "cache_read": int(totals.get("cacheReadTokens") or 0),
                    "cache_write": int(totals.get("cacheWriteTokens") or 0),
                },
                "turns": int(stats.get("turns") or 0),
                "steps": int(stats.get("steps") or 0),
                "llm_ms": int(stats.get("llmMs") or 0),
                "decode_ms": int(stats.get("decodeMs") or 0),
            })
            info["kind"] = "legacy-cache"
            info["records"] = 1
        else:
            text = decode_session_file(path)
            before = len(events)
            parse_transcript(path, text)
            info["events"] = len(events) - before
    except Exception as exc:
        errors.append({"path": path, "error": str(exc)})
    files.append(info)

print(json.dumps({"records": records, "events": events, "files": files, "errors": errors}, ensure_ascii=True))
'''

class dsh_ConfigError(RuntimeError):
    pass

def dsh_parse_args(argv: list[str] | None=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Collect DeepSeekHarness session usage over SSH and push to Token Monitor.')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state-file', type=Path)
    parser.add_argument('--ssh-host')
    parser.add_argument('--ssh-port', type=int)
    parser.add_argument('--ssh-user')
    parser.add_argument('--ssh-password')
    parser.add_argument('--ssh-timeout', type=int)
    parser.add_argument('--ssh-key-file', type=Path)
    parser.add_argument('--hub-url')
    parser.add_argument('--secret-file', type=Path)
    parser.add_argument('--device-id')
    parser.add_argument('--interval', type=int)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--print-payload', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--reset-state', action='store_true')
    parser.add_argument('--no-pricing', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    return parser.parse_args(argv)

def dsh_deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for (key, value) in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = dsh_deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result

def dsh_resolve_path(value: Any, base: Path) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value or '')))
    path = Path(expanded)
    return path if path.is_absolute() else (base / path).resolve()

def dsh_resolve_optional_path(value: Any, base: Path) -> Path | None:
    if value in (None, ''):
        return None
    return dsh_resolve_path(value, base)

def dsh_load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_path = args.config
    if config_path is None and dsh_DEFAULT_CONFIG_PATH.exists():
        config_path = dsh_DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise dsh_ConfigError(f'config file does not exist: {config_path}')
        try:
            raw = json.loads(config_path.read_text(encoding='utf-8-sig'))
        except (OSError, json.JSONDecodeError) as exc:
            raise dsh_ConfigError(f'read config {config_path}: {exc}') from exc
        if not isinstance(raw, dict):
            raise dsh_ConfigError('config root must be a JSON object')
        base_dir = config_path.parent
        config = dsh_deep_merge(dsh_DEFAULT_CONFIG, raw)
    else:
        base_dir = dsh_SCRIPT_DIR
        config = copy.deepcopy(dsh_DEFAULT_CONFIG)
    cli_base = Path.cwd()
    if args.state_file:
        config['state_file'] = str(dsh_resolve_path(args.state_file, cli_base))
    if args.ssh_host:
        config['ssh_host'] = args.ssh_host
    if args.ssh_port is not None:
        config['ssh_port'] = args.ssh_port
    if args.ssh_user:
        config['ssh_user'] = args.ssh_user
    if args.ssh_password is not None:
        config['ssh_password'] = args.ssh_password
    if args.ssh_timeout is not None:
        config['ssh_timeout_seconds'] = args.ssh_timeout
    if args.ssh_key_file:
        config['ssh_key_file'] = str(dsh_resolve_path(args.ssh_key_file, cli_base))
    if args.hub_url:
        config['hub_url'] = args.hub_url
    if args.secret_file:
        config['secret_file'] = str(dsh_resolve_path(args.secret_file, cli_base))
    if args.device_id:
        config['device_id'] = args.device_id
    if args.interval is not None:
        config['interval_seconds'] = args.interval
    if args.no_pricing:
        config['pricing_binary'] = ''
    config['state_file'] = str(dsh_resolve_path(config['state_file'], base_dir))
    config['secret_file'] = dsh_resolve_optional_path(config.get('secret_file'), base_dir)
    config['ssh_key_file'] = dsh_resolve_optional_path(config.get('ssh_key_file'), base_dir)
    config['pricing_binary'] = dsh_resolve_optional_path(config.get('pricing_binary'), base_dir)
    config['hub_url'] = str(config.get('hub_url') or dsh_DEFAULT_CONFIG['hub_url']).rstrip('/')
    config['device_id'] = tm.sanitize_client_name(config.get('device_id')) or 'local-deepseek-harness'
    config['client_id'] = tm.sanitize_client_name(config.get('client_id')) or 'dsh'
    config['ssh_host'] = str(config.get('ssh_host') or '').strip()
    config['ssh_user'] = str(config.get('ssh_user') or '').strip()
    config['ssh_port'] = max(1, int(config.get('ssh_port') or 22))
    config['ssh_timeout_seconds'] = max(1, int(config.get('ssh_timeout_seconds') or 10))
    config['interval_seconds'] = max(1, int(config.get('interval_seconds') or 60))
    config['utc_offset_minutes'] = int(config.get('utc_offset_minutes') or 0)
    config['time_zone_name'] = str(config.get('time_zone_name') or 'UTC+08:00')
    config['max_files'] = max(1, int(config.get('max_files') or 10000))
    config['history_daily_max_days'] = max(1, int(config.get('history_daily_max_days') or 370))
    config['payload_max_bytes'] = max(1024, int(config.get('payload_max_bytes') or 900000))
    config['http_timeout_seconds'] = max(1, int(config.get('http_timeout_seconds') or 15))
    config['retry_attempts'] = max(1, int(config.get('retry_attempts') or 5))
    config['pricing_cache_ttl_seconds'] = max(0, int(config.get('pricing_cache_ttl_seconds') or 0))
    config['pricing_failure_cache_ttl_seconds'] = max(0, int(config.get('pricing_failure_cache_ttl_seconds') or 0))
    config['pricing_timeout_seconds'] = max(1, int(config.get('pricing_timeout_seconds') or 12))
    config['pricing_min_model_tokens'] = max(0, int(config.get('pricing_min_model_tokens') or 0))
    config['pricing_max_lookups_per_run'] = max(0, int(config.get('pricing_max_lookups_per_run') or 0))
    config['pricing_concurrency'] = max(1, int(config.get('pricing_concurrency') or 6))
    config['pricing_offline'] = config.get('pricing_offline') is not False
    config['allow_empty_snapshot'] = bool(config.get('allow_empty_snapshot'))
    config['unknown_provider_policy'] = str(config.get('unknown_provider_policy') or 'exclude').strip().lower()
    if config['unknown_provider_policy'] not in {'exclude', 'include'}:
        raise dsh_ConfigError('unknown_provider_policy must be include or exclude')
    config['session_reset_policy'] = str(config.get('session_reset_policy') or 'ignore').strip().lower()
    if config['session_reset_policy'] not in {'ignore', 'add_current'}:
        raise dsh_ConfigError('session_reset_policy must be ignore or add_current')
    if not config['ssh_host']:
        raise dsh_ConfigError('ssh_host is required')
    if not config['ssh_user']:
        raise dsh_ConfigError('ssh_user is required')
    if not isinstance(config.get('remote_globs'), list) or not config['remote_globs']:
        raise dsh_ConfigError('remote_globs must be a non-empty JSON array')
    if not isinstance(config.get('exclude_provider_names'), list):
        raise dsh_ConfigError('exclude_provider_names must be a JSON array')
    if not isinstance(config.get('client_labels'), dict):
        raise dsh_ConfigError('client_labels must be a JSON object')
    config['client_labels'] = {str(key).strip(): str(value).strip() for (key, value) in config['client_labels'].items() if str(key).strip() and str(value).strip()}
    config['verbose'] = bool(args.verbose)
    return config

def dsh_provider_matches(provider_name: str, patterns: Iterable[str]) -> bool:
    value = str(provider_name or '').strip().casefold()
    if not value:
        return False
    for pattern in patterns:
        candidate = str(pattern or '').strip().casefold()
        if not candidate:
            continue
        if value == candidate or fnmatch.fnmatchcase(value, candidate):
            return True
    return False

def dsh_normalize_model(value: Any) -> str:
    model = str(value or '').strip().lower()
    if ':' in model:
        stripped = model.split(':', 1)[1].strip()
        if stripped:
            model = stripped
    return model or 'unknown'

def dsh_normalize_session_id(value: Any) -> str:
    session_id = str(value or '').strip()
    if session_id.startswith('session-'):
        session_id = session_id[8:]
    return session_id

def dsh_parse_time_value(value: Any, offset_minutes: int) -> dt.datetime | None:
    if isinstance(value, (int, float)):
        number = float(value)
        if number <= 0:
            return None
        seconds = number / 1000.0 if number > 10000000000 else number
        return dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc)
    text = str(value or '').strip()
    if not text:
        return None
    if text.replace('.', '', 1).isdigit():
        return dsh_parse_time_value(float(text), offset_minutes)
    return tm.parse_log_time(text, offset_minutes)

def dsh_session_timestamp(record: dict[str, Any], offset_minutes: int) -> dt.datetime:
    for key in ('last_prompt_at', 'mtime_ms', 'created_at_ms'):
        parsed = dsh_parse_time_value(record.get(key), offset_minutes)
        if parsed is not None:
            return parsed
    return dt.datetime.now(dt.timezone.utc)

def dsh_normalized_totals(value: Any) -> dict[str, int]:
    raw = value if isinstance(value, dict) else {}
    return {'uncached_input': max(0, int(raw.get('uncached_input') or 0)), 'output': max(0, int(raw.get('output') or 0)), 'cache_read': max(0, int(raw.get('cache_read') or 0)), 'cache_write': max(0, int(raw.get('cache_write') or 0))}

def dsh_total_tokens(totals: dict[str, int]) -> int:
    return int(totals.get('uncached_input', 0)) + int(totals.get('cache_read', 0)) + int(totals.get('cache_write', 0)) + int(totals.get('output', 0))

def dsh_delta_totals(current: dict[str, int], previous: dict[str, int]) -> dict[str, int]:
    return {key: max(0, int(current.get(key, 0)) - int(previous.get(key, 0))) for key in ('uncached_input', 'output', 'cache_read', 'cache_write')}

def dsh_add_dsh_delta(period: dict[str, Any], delta: dict[str, int], record: dict[str, Any], config: dict[str, Any], message_count: int, duration_ms: int) -> bool:
    input_tokens = int(delta.get('uncached_input', 0)) + int(delta.get('cache_read', 0)) + int(delta.get('cache_write', 0))
    output = int(delta.get('output', 0))
    total = input_tokens + output
    if total <= 0:
        return False
    cache_read = min(input_tokens, int(delta.get('cache_read', 0)))
    cache_write = min(input_tokens - cache_read, int(delta.get('cache_write', 0)))
    model = dsh_normalize_model(record.get('model'))
    client = config['client_id']
    period['totalTokens'] += total
    period['cacheReadTokens'] += cache_read
    period['cacheWriteTokens'] += cache_write
    period['outputTokens'] += output
    period['timedTokens'] += total
    period['timedOutputTokens'] += output
    period['timedDurationMs'] += max(0, duration_ms)
    period['messageCount'] += max(1, message_count)
    tm.add_number_map(period['clients'], {client: total})
    tm.add_number_map(period['clientMessages'], {client: max(1, message_count)})
    tm.add_number_map(period['clientCacheReads'], {client: cache_read})
    tm.add_number_map(period['clientCacheWrites'], {client: cache_write})
    tm.add_number_map(period['clientOutputs'], {client: output})
    tm.add_number_map(period['models'], {model: total})
    tm.add_number_map(period['modelCacheReads'], {model: cache_read})
    tm.add_number_map(period['modelCacheWrites'], {model: cache_write})
    tm.add_number_map(period['modelOutputs'], {model: output})
    tm.add_number_map(period['clientModels'].setdefault(client, {}), {model: total})
    return True

def dsh_empty_state() -> dict[str, Any]:
    return {'version': dsh_STATE_VERSION, 'sessions': {}, 'seen_events': {}, 'event_sessions': {}, 'days': {}, 'pricing': {}, 'updatedAt': ''}

def dsh_load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return dsh_empty_state()
    try:
        state = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise dsh_ConfigError(f'read state {path}: {exc}') from exc
    if not isinstance(state, dict) or state.get('version') != dsh_STATE_VERSION:
        raise dsh_ConfigError(f'unsupported state version in {path}')
    if not isinstance(state.get('sessions'), dict):
        state['sessions'] = {}
    if not isinstance(state.get('seen_events'), dict):
        state['seen_events'] = {}
    if not isinstance(state.get('event_sessions'), dict):
        state['event_sessions'] = {}
    if not isinstance(state.get('days'), dict):
        state['days'] = {}
    if not isinstance(state.get('pricing'), dict):
        state['pricing'] = {}
    return state

def dsh_save_state(path: Path, state: dict[str, Any], now: dt.datetime) -> None:
    state['version'] = dsh_STATE_VERSION
    state['updatedAt'] = tm.iso_z(now)
    path.parent.mkdir(parents=True, exist_ok=True)
    (fd, temp_name) = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(state, handle, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass

def dsh_collect_remote(config: dict[str, Any]) -> dict[str, Any]:
    selection = {'globs': config['remote_globs'], 'max_files': config['max_files']}
    command = 'python3 - ' + json.dumps(json.dumps(selection))
    try:
        (output, error) = sshmod.run_ssh(config, command, stdin_data=dsh_REMOTE_TRANSCRIPT_COLLECTOR, timeout=90, default_env='DSH_SSH_PASSWORD')
    except sshmod.SSHConfigError as exc:
        raise dsh_ConfigError(str(exc)) from exc
    if error.strip():
        print(f'[deepseek-harness-export] remote stderr: {error.strip()[:1000]}', file=sys.stderr)
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        raise dsh_ConfigError(f'invalid remote collector output: {exc}') from exc
    if not isinstance(payload, dict):
        raise dsh_ConfigError('remote collector output must be a JSON object')
    return payload

def dsh_ingest_records(state: dict[str, Any], records: Iterable[dict[str, Any]], config: dict[str, Any], now: dt.datetime) -> dict[str, int]:
    stats = {'records': 0, 'new': 0, 'unchanged': 0, 'ignored': 0, 'event_covered': 0, 'excluded': 0, 'unknown': 0, 'resets': 0, 'provider_changes': 0, 'tokens': 0}
    sessions = state['sessions']
    days = state['days']
    event_sessions = state.setdefault('event_sessions', {})
    offset = int(config['utc_offset_minutes'])
    for record in records:
        if not isinstance(record, dict):
            stats['ignored'] += 1
            continue
        stats['records'] += 1
        session_id = str(record.get('id') or '').strip()
        if not session_id:
            stats['ignored'] += 1
            continue
        if dsh_normalize_session_id(session_id) in event_sessions:
            stats['event_covered'] += 1
            continue
        current_totals = dsh_normalized_totals(record.get('totals'))
        current_provider = str(record.get('provider') or '').strip()
        current_model = dsh_normalize_model(record.get('model'))
        fingerprint = str(record.get('fingerprint') or '')
        previous = sessions.get(session_id)
        previous_totals = dsh_normalized_totals(previous.get('totals')) if isinstance(previous, dict) else {}
        previous_provider = str(previous.get('provider') or '').strip() if isinstance(previous, dict) else ''
        previous_model = str(previous.get('model') or '') if isinstance(previous, dict) else ''
        if isinstance(previous, dict) and fingerprint and (fingerprint == str(previous.get('fingerprint') or '')) and (current_provider == previous_provider) and (current_model == previous_model):
            stats['unchanged'] += 1
            continue
        provider_excluded = dsh_provider_matches(current_provider, config['exclude_provider_names'])
        provider_unknown = not current_provider
        included = not provider_excluded and (not (provider_unknown and config['unknown_provider_policy'] == 'exclude'))
        reset = bool(previous_totals) and any((int(current_totals.get(key, 0)) < int(previous_totals.get(key, 0)) for key in current_totals))
        if previous_totals and (not reset):
            delta = dsh_delta_totals(current_totals, previous_totals)
        elif reset:
            stats['resets'] += 1
            delta = dict(current_totals) if config['session_reset_policy'] == 'add_current' else {key: 0 for key in current_totals}
        else:
            delta = dict(current_totals)
        if previous_provider and current_provider and (previous_provider != current_provider):
            stats['provider_changes'] += 1
        if provider_excluded:
            stats['excluded'] += 1
        elif provider_unknown and config['unknown_provider_policy'] == 'exclude':
            stats['unknown'] += 1
        if included and dsh_total_tokens(delta) > 0:
            timestamp = dsh_session_timestamp(record, offset)
            day = tm.local_date_key(timestamp, offset)
            period = days.setdefault(day, tm.empty_period())
            previous_turns = int(previous.get('turns') or 0) if isinstance(previous, dict) else 0
            previous_llm_ms = int(previous.get('llm_ms') or 0) if isinstance(previous, dict) else 0
            turns_delta = max(0, int(record.get('turns') or 0) - previous_turns)
            if reset:
                turns_delta = max(0, int(record.get('turns') or 0))
            llm_delta = max(0, int(record.get('llm_ms') or 0) - previous_llm_ms)
            if reset:
                llm_delta = max(0, int(record.get('llm_ms') or 0))
            if dsh_add_dsh_delta(period, delta, record, config, max(1, turns_delta), llm_delta):
                stats['new'] += 1
                stats['tokens'] += dsh_total_tokens(delta)
        sessions[session_id] = {'fingerprint': fingerprint, 'totals': current_totals, 'provider': current_provider, 'model': current_model, 'turns': int(record.get('turns') or 0), 'steps': int(record.get('steps') or 0), 'llm_ms': int(record.get('llm_ms') or 0), 'decode_ms': int(record.get('decode_ms') or 0), 'last_prompt_at': record.get('last_prompt_at'), 'last_seen_at': tm.iso_z(now)}
    return stats


def dsh_ingest_events(state: dict[str, Any], events: Iterable[dict[str, Any]], config: dict[str, Any], now: dt.datetime) -> dict[str, int]:
    stats = {'records': 0, 'new': 0, 'unchanged': 0, 'ignored': 0, 'event_covered': 0, 'excluded': 0, 'unknown': 0, 'resets': 0, 'provider_changes': 0, 'tokens': 0}
    seen = state.setdefault('seen_events', {})
    event_sessions = state.setdefault('event_sessions', {})
    days = state['days']
    offset = int(config['utc_offset_minutes'])
    for event in events:
        if not isinstance(event, dict):
            stats['ignored'] += 1
            continue
        stats['records'] += 1
        event_id = str(event.get('id') or '').strip()
        if not event_id:
            stats['ignored'] += 1
            continue
        session_id = dsh_normalize_session_id(
            event.get('session_id')
            or (event_id.split('|', 1)[0] if '|' in event_id else '')
        )
        provider = str(event.get('provider') or '').strip()
        provider_excluded = dsh_provider_matches(provider, config['exclude_provider_names'])
        provider_unknown = not provider
        if event_id in seen:
            if session_id and not provider_excluded and not (provider_unknown and config['unknown_provider_policy'] == 'exclude'):
                event_sessions[session_id] = str(seen.get(event_id) or tm.iso_z(now))
            stats['ignored'] += 1
            continue
        if provider_excluded:
            stats['excluded'] += 1
            seen[event_id] = tm.iso_z(now)
            continue
        if provider_unknown and config['unknown_provider_policy'] == 'exclude':
            stats['unknown'] += 1
            seen[event_id] = tm.iso_z(now)
            continue
        timestamp = dsh_parse_time_value(event.get('timestamp'), offset)
        if timestamp is None:
            stats['ignored'] += 1
            continue
        tokens = dsh_normalized_totals(event.get('tokens'))
        if dsh_total_tokens(tokens) <= 0:
            stats['ignored'] += 1
            seen[event_id] = tm.iso_z(now)
            continue
        day = tm.local_date_key(timestamp, offset)
        period = days.setdefault(day, tm.empty_period())
        if dsh_add_dsh_delta(period, tokens, event, config, 1, 0):
            stats['new'] += 1
            stats['tokens'] += dsh_total_tokens(tokens)
            seen[event_id] = tm.iso_z(now)
            if session_id:
                event_sessions[session_id] = tm.iso_z(now)
        else:
            stats['ignored'] += 1
    return stats


def dsh_ingest_bundle(
    state: dict[str, Any],
    records: Iterable[dict[str, Any]],
    events: Iterable[dict[str, Any]],
    config: dict[str, Any],
    now: dt.datetime,
) -> tuple[dict[str, int], dict[str, int]]:
    event_stats = dsh_ingest_events(state, events, config, now)
    record_stats = dsh_ingest_records(state, records, config, now)
    combined = dict(record_stats)
    for key, value in event_stats.items():
        combined[key] = combined.get(key, 0) + int(value)
    return combined, event_stats


def dsh_collect_model_totals(state: dict[str, Any]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for period in state['days'].values():
        for (model, tokens) in period.get('models', {}).items():
            totals[str(model)] = totals.get(str(model), 0) + int(tokens)
    return totals

def dsh_aggregate_days(days: dict[str, dict[str, Any]], predicate: Any=None) -> dict[str, Any]:
    result = tm.empty_period()
    for (day, period) in days.items():
        if predicate is not None and (not predicate(day)):
            continue
        tm.add_period(result, period)
    return result

def dsh_build_payload(state: dict[str, Any], config: dict[str, Any], now: dt.datetime, rates_by_model: dict[str, dict[str, float]] | None=None) -> dict[str, Any]:
    offset = int(config['utc_offset_minutes'])
    windows = tm.period_windows(now, offset, str(config['time_zone_name']))
    days = state['days']
    today_key = windows['today']['key']
    month_prefix = windows['month']['key']
    today_period = days.get(today_key, tm.empty_period())
    month_period = dsh_aggregate_days(days, lambda day: day.startswith(month_prefix))
    all_time = dsh_aggregate_days(days)
    labels = config.get('client_labels') or {}
    clients = sorted({tm.display_client(client, labels) for client in all_time.get('clients', {})})
    payload = {'deviceId': config['device_id'], 'hostname': str(config.get('hostname') or config.get('ssh_host') or socket.gethostname()), 'platform': 'linux-x86_64', 'agentVersion': '1.0.0', 'agentRuntime': 'deepseek-harness-ssh-collector', 'updatedAt': tm.iso_z(now), 'trackedClients': clients, 'clientStatus': {client: 'active' for client in clients}, 'projectsEnabled': False, 'historyAvailable': True, 'history': tm.build_history(days, windows, int(config['history_daily_max_days']), rates_by_model, labels), 'periodWindows': windows, 'periods': {'today': tm.period_to_payload(today_period, rates_by_model, labels), 'month': tm.period_to_payload(month_period, rates_by_model, labels), 'allTime': tm.period_to_payload(all_time, rates_by_model, labels)}}
    return tm.fit_payload(payload, int(config['payload_max_bytes']))

def dsh_run_cycle(config: dict[str, Any], args: argparse.Namespace) -> int:
    state_path = Path(config['state_file'])
    if args.rebuild:
        previous = dsh_load_state(state_path) if state_path.exists() else dsh_empty_state()
        state = dsh_empty_state()
        state['pricing'] = previous.get('pricing', {})
    else:
        state = dsh_load_state(state_path)
    remote = dsh_collect_remote(config)
    files = remote.get('files') or []
    errors = remote.get('errors') or []
    if errors:
        for item in errors:
            print(f"[deepseek-harness-export] remote error {item.get('path')}: {item.get('error')}", file=sys.stderr)
    records = remote.get('records') or []
    events = remote.get('events') or []
    if not records and not events and not state['days'] and (not config['allow_empty_snapshot']):
        raise dsh_ConfigError('remote collector returned no records or events while local state is empty; set allow_empty_snapshot=true after confirming the source is really empty')
    now = dt.datetime.now(dt.timezone.utc)
    stats, event_stats = dsh_ingest_bundle(state, records, events, config, now)
    model_totals = dsh_collect_model_totals(state)
    models_by_volume = [model for (model, _) in sorted(model_totals.items(), key=lambda item: (-item[1], item[0]))]
    provider = tm.PricingProvider(config, state.setdefault('pricing', {}), now, log_prefix='[deepseek-harness-export]')
    rates_by_model = provider.resolve_models(models_by_volume, model_totals)
    payload = dsh_build_payload(state, config, now, rates_by_model)
    commit = not (args.dry_run or args.print_payload)
    if commit:
        dsh_save_state(state_path, state, now)
    totals = payload['periods']['allTime']
    if args.print_payload:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"[deepseek-harness-export] files={len(files)} records={stats['records']} events={event_stats['records']} new={stats['new']} unchanged={stats['unchanged']} event_covered={stats.get('event_covered', 0)} excluded={stats['excluded']} unknown={stats['unknown']} resets={stats['resets']} provider_changes={stats['provider_changes']} newTokens={stats['tokens']} clients={len(payload['trackedClients'])} allTimeTokens={totals['totalTokens']} allTimeCostUsd={totals['costUsd']:.6f}", flush=True)
    if args.dry_run or args.print_payload:
        return 0
    secret = tm.read_secret(config)
    result = tm.push_with_retry(config, payload, secret)
    print(f"[deepseek-harness-export] pushed device={result.get('deviceId', config['device_id'])} bytes={tm.payload_size(payload)}", flush=True)
    return 0

def dsh_main(argv: list[str] | None=None) -> int:
    args = dsh_parse_args(argv)
    try:
        config = dsh_load_config(args)
    except dsh_ConfigError as exc:
        print(f'[deepseek-harness-export] error: {exc}', file=sys.stderr)
        return 2
    lock_handle = None
    try:
        if not (args.dry_run or args.print_payload):
            lock_handle = tm.acquire_lock(Path(config['state_file']))
        if args.reset_state:
            state_path = Path(config['state_file'])
            try:
                state_path.unlink()
            except FileNotFoundError:
                pass
            print(f'[deepseek-harness-export] reset state {state_path}', flush=True)
            return 0
        while True:
            try:
                dsh_run_cycle(config, args)
            except tm.PushAuthError as exc:
                print(f'[deepseek-harness-export] error: {exc}', file=sys.stderr)
                return 3
            except (dsh_ConfigError, tm.PushPayloadError, tm.PushRetryError, OSError) as exc:
                print(f'[deepseek-harness-export] error: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(int(config['interval_seconds']))
    except KeyboardInterrupt:
        return 0
    finally:
        if lock_handle is not None:
            lock_handle.close()

# ===== ghoul_token_monitor_exporter.py =====
ghoul_SCRIPT_DIR = Path(__file__).resolve().parent
ghoul_REPO_ROOT = ghoul_SCRIPT_DIR.parent
ghoul_DEFAULT_CONFIG_PATH = ghoul_SCRIPT_DIR / 'ghoul_token_monitor_exporter.json'
ghoul_DEFAULT_STATE_FILE = ghoul_REPO_ROOT.parent / 'wb2api-panel-windows-amd64' / 'data' / 'ghoul-token-monitor-state.json'
ghoul_DEFAULT_PRICING_BINARY = ghoul_REPO_ROOT.parent / 'Token Monitor' / 'resources' / 'app.asar.unpacked' / 'node_modules' / '@tokscale' / 'cli-win32-x64-msvc' / 'bin' / 'tokscale.exe'
ghoul_STATE_VERSION = 1
ghoul_DEFAULT_CONFIG: dict[str, Any] = {
    'ssh_host': '192.0.2.10',
    'ssh_port': 22,
    'ssh_user': 'your-user',
    'ssh_password': '',
    'ssh_password_env': 'GHOUL_SSH_PASSWORD',
    'ssh_key_file': '',
    'ssh_timeout_seconds': 10,
    'remote_dir': '/home/kali/Desktop/Ghoul',
    'databases': [
        {
            'name': 'bench',
            'container': 'ghoul-bench-postgres-1',
            'user': 'bench',
            'database': 'ghoul_bench',
            'client_id': 'ghoul-test',
            'since': '',
            'max_rows': 50000,
            'enabled': True,
            'optional': True,
        },
        {
            'name': 'production',
            'container': 'ghoul-db-postgres-1',
            'user': 'ghoul',
            'database': 'ghoul',
            'client_id': 'ghoul',
            'since': '2026-12-09T16:00:00Z',
            'max_rows': 50000,
            'enabled': True,
            'optional': False,
        },
    ],
    'max_rows': 50000,
    'hub_url': 'http://127.0.0.1:17321',
    'state_file': str(ghoul_DEFAULT_STATE_FILE),
    'secret_file': '%APPDATA%\\Token Monitor\\credentials.json',
    'device_id': 'kali-ghoul',
    'hostname': 'kali',
    'gateway_enabled': True,
    'gateway_log_glob': str(ghoul_REPO_ROOT / 'data' / 'request-logs' / 'requests-*.jsonl'),
    'gateway_client_ips': ['10.28.0.131'],
    # Ghoul uses Go-http-client/6.9; ARTEX keeps Go-http-client/1.1.
    'gateway_user_agents': ['Go-http-client/6.9'],
    # Empty = collect every model used by the matched Ghoul client, so model
    # switches (cn:hy4flash-free -> hy4.1-flash -> ...) never drop usage.
    'gateway_models': [],
    'gateway_client_id': 'ghoul-test',
    'client_labels': {
        'ghoul': 'Ghoul',
        'ghoul-test': 'Ghoul Test',
    },
    'interval_seconds': 60,
    'utc_offset_minutes': 480,
    'time_zone_name': 'Asia/Shanghai',
    'history_daily_max_days': 370,
    'payload_max_bytes': 900000,
    'http_timeout_seconds': 15,
    'retry_attempts': 5,
    'pricing_binary': str(ghoul_DEFAULT_PRICING_BINARY),
    'pricing_cache_ttl_seconds': 86400,
    'pricing_failure_cache_ttl_seconds': 300,
    'pricing_timeout_seconds': 12,
    'pricing_min_model_tokens': 0,
    'pricing_max_lookups_per_run': 8,
    'pricing_concurrency': 6,
    'pricing_offline': True,
}


class ghoul_ConfigError(RuntimeError):
    pass


def ghoul_parse_args(argv: list[str] | None=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Collect Ghoul llm_usage rows over SSH and push to Token Monitor.')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--state-file', type=Path)
    parser.add_argument('--ssh-host')
    parser.add_argument('--ssh-port', type=int)
    parser.add_argument('--ssh-user')
    parser.add_argument('--ssh-password')
    parser.add_argument('--ssh-timeout', type=int)
    parser.add_argument('--ssh-key-file', type=Path)
    parser.add_argument('--hub-url')
    parser.add_argument('--secret-file', type=Path)
    parser.add_argument('--device-id')
    parser.add_argument('--interval', type=int)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--print-payload', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--reset-state', action='store_true')
    parser.add_argument('--no-pricing', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    return parser.parse_args(argv)


def ghoul_resolve_path(value: Any, base: Path) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value or '')))
    path = Path(expanded)
    return path if path.is_absolute() else (base / path).resolve()


def ghoul_resolve_optional_path(value: Any, base: Path) -> Path | None:
    if value in (None, ''):
        return None
    return ghoul_resolve_path(value, base)


def ghoul_normalize_database(
    value: Any,
    index: int,
    config: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ghoul_ConfigError(f'databases[{index}] must be a JSON object')
    name = str(value.get('name') or f'db{index + 1}').strip().lower()
    container = str(value.get('container') or '').strip()
    user = str(value.get('user') or '').strip()
    database = str(value.get('database') or '').strip()
    if not name or not container or not user or not database:
        raise ghoul_ConfigError(f'databases[{index}] requires name, container, user and database')
    since = str(value.get('since') or '').strip()
    if since:
        instant = tm.parse_log_time(since, int(config['utc_offset_minutes']))
        if instant is None:
            raise ghoul_ConfigError(f'databases[{index}].since is not a valid timestamp: {since}')
        since = instant.strftime('%Y-%m-%dT%H:%M:%SZ')
    return {
        'name': name,
        'container': container,
        'user': user,
        'database': database,
        'client_id': tm.sanitize_client_name(value.get('client_id') or config.get('client_id') or 'ghoul') or 'ghoul',
        'since': since,
        'max_rows': max(1, int(value.get('max_rows') or config.get('max_rows') or 50000)),
        'enabled': value.get('enabled') is not False,
        'optional': value.get('optional') is True,
    }


def ghoul_load_config(args: argparse.Namespace) -> dict[str, Any]:
    config_path = args.config
    if config_path is None and ghoul_DEFAULT_CONFIG_PATH.exists():
        config_path = ghoul_DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise ghoul_ConfigError(f'config file does not exist: {config_path}')
        try:
            raw = json.loads(config_path.read_text(encoding='utf-8-sig'))
        except (OSError, json.JSONDecodeError) as exc:
            raise ghoul_ConfigError(f'read config {config_path}: {exc}') from exc
        if not isinstance(raw, dict):
            raise ghoul_ConfigError('config root must be a JSON object')
        base_dir = config_path.parent
        config = ua_deep_merge(ghoul_DEFAULT_CONFIG, raw)
    else:
        base_dir = ghoul_SCRIPT_DIR
        config = copy.deepcopy(ghoul_DEFAULT_CONFIG)
    cli_base = Path.cwd()
    if args.state_file:
        config['state_file'] = str(ghoul_resolve_path(args.state_file, cli_base))
    if args.ssh_host:
        config['ssh_host'] = args.ssh_host
    if args.ssh_port is not None:
        config['ssh_port'] = args.ssh_port
    if args.ssh_user:
        config['ssh_user'] = args.ssh_user
    if args.ssh_password is not None:
        config['ssh_password'] = args.ssh_password
    if args.ssh_timeout is not None:
        config['ssh_timeout_seconds'] = args.ssh_timeout
    if args.ssh_key_file:
        config['ssh_key_file'] = str(ghoul_resolve_path(args.ssh_key_file, cli_base))
    if args.hub_url:
        config['hub_url'] = args.hub_url
    if args.secret_file:
        config['secret_file'] = str(ghoul_resolve_path(args.secret_file, cli_base))
    if args.device_id:
        config['device_id'] = args.device_id
    if args.interval is not None:
        config['interval_seconds'] = args.interval
    if args.no_pricing:
        config['pricing_binary'] = ''
    config['state_file'] = str(ghoul_resolve_path(config['state_file'], base_dir))
    config['secret_file'] = ghoul_resolve_optional_path(config.get('secret_file'), base_dir)
    config['ssh_key_file'] = ghoul_resolve_optional_path(config.get('ssh_key_file'), base_dir)
    config['pricing_binary'] = ghoul_resolve_optional_path(config.get('pricing_binary'), base_dir)
    gateway_log_glob = str(config.get('gateway_log_glob') or '').strip()
    config['gateway_log_glob'] = (
        str(ghoul_resolve_path(gateway_log_glob, base_dir))
        if gateway_log_glob
        else ''
    )
    config['gateway_enabled'] = config.get('gateway_enabled') is not False
    for key in ('gateway_client_ips', 'gateway_user_agents', 'gateway_models'):
        if not isinstance(config.get(key), list):
            raise ghoul_ConfigError(f'{key} must be a JSON array')
        config[key] = [str(value).strip() for value in config[key] if str(value).strip()]
    config['gateway_client_id'] = (
        tm.sanitize_client_name(config.get('gateway_client_id'))
        or 'ghoul-test'
    )
    config['hub_url'] = str(config.get('hub_url') or ghoul_DEFAULT_CONFIG['hub_url']).rstrip('/')
    config['device_id'] = tm.sanitize_client_name(config.get('device_id')) or 'kali-ghoul'
    if not isinstance(config.get('client_labels'), dict):
        raise ghoul_ConfigError('client_labels must be a JSON object')
    config['client_labels'] = {
        str(key).strip(): str(value).strip()
        for (key, value) in config['client_labels'].items()
        if str(key).strip() and str(value).strip()
    }
    config['ssh_host'] = str(config.get('ssh_host') or '').strip()
    config['ssh_user'] = str(config.get('ssh_user') or '').strip()
    config['remote_dir'] = str(config.get('remote_dir') or '').strip()
    config['ssh_port'] = max(1, int(config.get('ssh_port') or 22))
    config['ssh_timeout_seconds'] = max(1, int(config.get('ssh_timeout_seconds') or 10))
    config['interval_seconds'] = max(1, int(config.get('interval_seconds') or 60))
    config['utc_offset_minutes'] = int(config.get('utc_offset_minutes') or 0)
    config['time_zone_name'] = str(config.get('time_zone_name') or 'UTC+08:00')
    config['history_daily_max_days'] = max(1, int(config.get('history_daily_max_days') or 370))
    config['payload_max_bytes'] = max(1024, int(config.get('payload_max_bytes') or 900000))
    config['http_timeout_seconds'] = max(1, int(config.get('http_timeout_seconds') or 15))
    config['retry_attempts'] = max(1, int(config.get('retry_attempts') or 5))
    config['pricing_cache_ttl_seconds'] = max(0, int(config.get('pricing_cache_ttl_seconds') or 0))
    config['pricing_failure_cache_ttl_seconds'] = max(0, int(config.get('pricing_failure_cache_ttl_seconds') or 0))
    config['pricing_timeout_seconds'] = max(1, int(config.get('pricing_timeout_seconds') or 12))
    config['pricing_min_model_tokens'] = max(0, int(config.get('pricing_min_model_tokens') or 0))
    config['pricing_max_lookups_per_run'] = max(0, int(config.get('pricing_max_lookups_per_run') or 0))
    config['pricing_concurrency'] = max(1, int(config.get('pricing_concurrency') or 6))
    config['pricing_offline'] = config.get('pricing_offline') is not False
    if not config['ssh_host']:
        raise ghoul_ConfigError('ssh_host is required')
    if not config['ssh_user']:
        raise ghoul_ConfigError('ssh_user is required')
    if not config['remote_dir']:
        raise ghoul_ConfigError('remote_dir is required')
    if not isinstance(config.get('databases'), list) or not config['databases']:
        raise ghoul_ConfigError('databases must be a non-empty JSON array')
    config['databases'] = [
        ghoul_normalize_database(value, index, config)
        for (index, value) in enumerate(config['databases'])
    ]
    if not any(item['enabled'] for item in config['databases']):
        raise ghoul_ConfigError('at least one Ghoul database must be enabled')
    return config


def ghoul_sql_literal(value: Any) -> str:
    return "'" + str(value or '').replace("'", "''") + "'"


def ghoul_query_sql(database: dict[str, Any], last_id: int) -> str:
    filters = [f'u.id > {int(last_id)}']
    since = str(database.get('since') or '').strip()
    if since:
        filters.append(f'u.ts >= {ghoul_sql_literal(since)}::timestamptz')
    limit = max(1, int(database.get('max_rows') or 50000))
    return f"""
SELECT json_build_object(
  'id', u.id,
  'ts', to_char(u.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'task_id', COALESCE(u.task_id, ''),
  'exploration_id', COALESCE(u.exploration_id, 0),
  'worker', COALESCE(u.worker, ''),
  'model', COALESCE(u.model, ''),
  'profile_name', COALESCE(u.profile_name, ''),
  'latency_ms', COALESCE(u.latency_ms, 0),
  'input_tokens', COALESCE(u.input_tokens, 0),
  'output_tokens', COALESCE(u.output_tokens, 0),
  'cache_read', COALESCE(u.cache_read, 0),
  'cache_write', COALESCE(u.cache_write, 0),
  'status', COALESCE(u.status, '')
)::text
FROM llm_usage u
WHERE {' AND '.join(filters)}
ORDER BY u.id
LIMIT {limit};
"""


def ghoul_collect_database(
    config: dict[str, Any],
    database: dict[str, Any],
    last_id: int,
) -> list[dict[str, Any]]:
    sql = ghoul_query_sql(database, last_id)
    command = (
        f"cd {shlex.quote(str(config['remote_dir']))} && "
        f"docker exec {shlex.quote(str(database['container']))} "
        f"psql -U {shlex.quote(str(database['user']))} "
        f"-d {shlex.quote(str(database['database']))} "
        f"-At -c {shlex.quote(sql.strip())}"
    )
    try:
        (output, error) = sshmod.run_ssh(
            config,
            command,
            timeout=90,
            default_env='GHOUL_SSH_PASSWORD',
        )
    except sshmod.SSHConfigError as exc:
        raise ghoul_ConfigError(str(exc)) from exc
    if error.strip() and not database.get('optional'):
        print(
            f"[ghoul-export] {database['name']} remote stderr: {error.strip()[:1000]}",
            file=sys.stderr,
        )
    rows: list[dict[str, Any]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ghoul_ConfigError(
                f"invalid {database['name']} JSON row: {exc}: {line[:200]}"
            ) from exc
        if isinstance(parsed, dict):
            rows.append(parsed)
    if error.strip() and not rows:
        if database.get('optional') and 'No such container' in error:
            raise ghoul_ConfigError(
                f"container {database['container']} not found"
            )
        raise ghoul_ConfigError(
            f"{database['name']} query failed: {error.strip()[:500]}"
        )
    return rows


def ghoul_normalize_model(value: Any) -> str:
    return str(value or '').strip().lower() or 'unknown'


def ghoul_compile_gateway_model_filters(
    values: Iterable[Any],
) -> list[tuple[str, bool]]:
    filters: list[tuple[str, bool]] = []
    for value in values:
        pattern = str(value or '').strip().lower()
        if not pattern:
            continue
        # A pattern without a realm prefix matches the model name after
        # "cn:"/"global:"; an explicit prefix restricts the match to that realm.
        filters.append((pattern, ':' in pattern))
    return filters


def ghoul_gateway_model_matches(
    model: Any,
    filters: list[tuple[str, bool]],
) -> bool:
    if not filters:
        return True
    name = str(model or '').strip().lower()
    if not name:
        return False
    base = name.split(':', 1)[1] if ':' in name else name
    for (pattern, has_realm) in filters:
        target = name if has_realm else base
        if fnmatch.fnmatchcase(target, pattern):
            return True
    return False


def ghoul_add_record(
    period: dict[str, Any],
    row: dict[str, Any],
    client: str,
) -> bool:
    input_tokens = max(0, int(row.get('input_tokens') or 0))
    output_tokens = max(0, int(row.get('output_tokens') or 0))
    # Ghoul stores total prompt tokens in input_tokens; cache fields are subsets.
    cache_read = min(input_tokens, max(0, int(row.get('cache_read') or 0)))
    cache_write = min(
        input_tokens - cache_read,
        max(0, int(row.get('cache_write') or 0)),
    )
    total = input_tokens + output_tokens
    if total <= 0:
        return False
    model = ghoul_normalize_model(row.get('model'))
    duration_ms = max(0, int(row.get('latency_ms') or 0))
    period['totalTokens'] += total
    period['cacheReadTokens'] += cache_read
    period['cacheWriteTokens'] += cache_write
    period['outputTokens'] += output_tokens
    period['timedTokens'] += total
    period['timedOutputTokens'] += output_tokens
    period['timedDurationMs'] += duration_ms
    period['messageCount'] += 1
    tm.add_number_map(period['clients'], {client: total})
    tm.add_number_map(period['clientMessages'], {client: 1})
    tm.add_number_map(period['clientCacheReads'], {client: cache_read})
    tm.add_number_map(period['clientCacheWrites'], {client: cache_write})
    tm.add_number_map(period['clientOutputs'], {client: output_tokens})
    tm.add_number_map(period['models'], {model: total})
    tm.add_number_map(period['modelCacheReads'], {model: cache_read})
    tm.add_number_map(period['modelCacheWrites'], {model: cache_write})
    tm.add_number_map(period['modelOutputs'], {model: output_tokens})
    tm.add_number_map(period['clientModels'].setdefault(client, {}), {model: total})
    return True


def ghoul_empty_state() -> dict[str, Any]:
    return {
        'version': ghoul_STATE_VERSION,
        'databases': {},
        'days': {},
        'pricing': {},
        'updatedAt': '',
    }


def ghoul_load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return ghoul_empty_state()
    try:
        state = json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, json.JSONDecodeError) as exc:
        raise ghoul_ConfigError(f'read state {path}: {exc}') from exc
    if not isinstance(state, dict) or state.get('version') != ghoul_STATE_VERSION:
        raise ghoul_ConfigError(f'unsupported state version in {path}')
    if not isinstance(state.get('databases'), dict):
        state['databases'] = {}
    if not isinstance(state.get('days'), dict):
        state['days'] = {}
    if not isinstance(state.get('pricing'), dict):
        state['pricing'] = {}
    return state


def ghoul_save_state(path: Path, state: dict[str, Any], now: dt.datetime) -> None:
    state['version'] = ghoul_STATE_VERSION
    state['updatedAt'] = tm.iso_z(now)
    path.parent.mkdir(parents=True, exist_ok=True)
    (fd, temp_name) = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
            json.dump(state, handle, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def ghoul_ingest_rows(
    state: dict[str, Any],
    rows: Iterable[dict[str, Any]],
    database: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, int]:
    stats = {'rows': 0, 'new': 0, 'ignored': 0, 'bad_time': 0, 'max_id': 0}
    db_state = state['databases'].setdefault(
        str(database['name']),
        {'last_id': 0},
    )
    last_id = int(db_state.get('last_id') or 0)
    stats['max_id'] = last_id
    days = state['days']
    client = str(database['client_id'])
    offset = int(config['utc_offset_minutes'])
    for row in rows:
        if not isinstance(row, dict):
            stats['ignored'] += 1
            continue
        stats['rows'] += 1
        try:
            row_id = int(row.get('id') or 0)
        except (TypeError, ValueError):
            stats['ignored'] += 1
            continue
        if row_id <= last_id:
            stats['ignored'] += 1
            continue
        stats['max_id'] = max(stats['max_id'], row_id)
        instant = tm.parse_log_time(row.get('ts'), offset)
        if instant is None:
            stats['bad_time'] += 1
            continue
        day = tm.local_date_key(instant, offset)
        period = days.setdefault(day, tm.empty_period())
        if not ghoul_add_record(period, row, client):
            stats['ignored'] += 1
            continue
        stats['new'] += 1
    db_state['last_id'] = max(last_id, int(stats['max_id']))
    return stats


def ghoul_collect_model_totals(state: dict[str, Any]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for period in state['days'].values():
        for (model, tokens) in period.get('models', {}).items():
            totals[str(model)] = totals.get(str(model), 0) + int(tokens)
    return totals


def ghoul_gateway_days(
    config: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    stats = {
        'files': 0,
        'rows': 0,
        'matched': 0,
        'accepted': 0,
        'duplicates': 0,
        'ignored': 0,
    }
    pattern = str(config.get('gateway_log_glob') or '').strip()
    if not config.get('gateway_enabled', True) or not pattern:
        return ({}, stats)
    client_ips = {str(value) for value in config.get('gateway_client_ips') or []}
    user_agents = {str(value) for value in config.get('gateway_user_agents') or []}
    model_filters = ghoul_compile_gateway_model_filters(
        config.get('gateway_models') or []
    )
    client = str(config.get('gateway_client_id') or 'ghoul-test')
    offset = int(config['utc_offset_minutes'])
    days: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for path_text in sorted(glob.glob(pattern)):
        path = Path(path_text)
        if not path.is_file():
            continue
        stats['files'] += 1
        try:
            handle = path.open('r', encoding='utf-8', errors='replace')
        except OSError:
            continue
        with handle:
            for line_no, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                stats['rows'] += 1
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    stats['ignored'] += 1
                    continue
                if not isinstance(row, dict):
                    stats['ignored'] += 1
                    continue
                client_ip = str(row.get('client_ip') or '')
                user_agent = str(row.get('user_agent') or '')
                model = str(row.get('model') or '').strip()
                if (
                    client_ip not in client_ips
                    or user_agent not in user_agents
                    or not ghoul_gateway_model_matches(model, model_filters)
                ):
                    continue
                stats['matched'] += 1
                request_id = str(row.get('request_id') or f'{path.name}:{line_no}')
                if request_id in seen:
                    stats['duplicates'] += 1
                    continue
                seen.add(request_id)
                total = max(0, int(row.get('total_tokens') or 0))
                if total <= 0:
                    stats['ignored'] += 1
                    continue
                instant = tm.parse_log_time(row.get('time'), offset)
                if instant is None:
                    stats['ignored'] += 1
                    continue
                completion = min(total, max(0, int(row.get('completion_tokens') or 0)))
                prompt = max(0, total - completion)
                cache_read = min(
                    prompt,
                    max(0, int(row.get('cache_hit_tokens') or 0)),
                )
                normalized = {
                    'input_tokens': prompt,
                    'output_tokens': completion,
                    'cache_read': cache_read,
                    'cache_write': 0,
                    'model': model.lower(),
                    'latency_ms': max(0, int(row.get('duration_ms') or 0)),
                }
                day = tm.local_date_key(instant, offset)
                period = days.setdefault(day, tm.empty_period())
                if ghoul_add_record(period, normalized, client):
                    stats['accepted'] += 1
                else:
                    stats['ignored'] += 1
    return (days, stats)


def ghoul_reconcile_gateway_days(
    state: dict[str, Any],
    gateway_days: dict[str, dict[str, Any]],
    client: str,
) -> dict[str, int]:
    stats = {
        'days': 0,
        'added_days': 0,
        'replaced_days': 0,
        'added_tokens': 0,
        'gateway_tokens': 0,
    }
    for (day, incoming) in sorted(gateway_days.items()):
        incoming_total = int((incoming.get('clients') or {}).get(client, 0))
        if incoming_total <= 0:
            continue
        stats['days'] += 1
        stats['gateway_tokens'] += incoming_total
        current = state['days'].get(day)
        if not isinstance(current, dict):
            state['days'][day] = copy.deepcopy(incoming)
            stats['added_days'] += 1
            stats['added_tokens'] += incoming_total
            continue
        current_clients = current.get('clients') or {}
        current_total = int(current_clients.get(client, 0))
        other_clients = {
            name
            for (name, value) in current_clients.items()
            if name != client and int(value or 0) > 0
        }
        if not other_clients:
            if incoming_total > current_total or int(current.get('totalTokens', 0)) <= 0:
                state['days'][day] = copy.deepcopy(incoming)
                stats['replaced_days'] += 1
                stats['added_tokens'] += max(0, incoming_total - current_total)
            continue
        delta_total = max(0, incoming_total - current_total)
        if delta_total <= 0:
            continue

        def client_delta(map_key: str) -> int:
            old = int((current.get(map_key) or {}).get(client, 0))
            new = int((incoming.get(map_key) or {}).get(client, 0))
            return max(0, new - old)

        delta_messages = client_delta('clientMessages')
        delta_cache_read = client_delta('clientCacheReads')
        delta_cache_write = client_delta('clientCacheWrites')
        delta_output = client_delta('clientOutputs')
        current['totalTokens'] = int(current.get('totalTokens', 0)) + delta_total
        current['cacheReadTokens'] = int(current.get('cacheReadTokens', 0)) + delta_cache_read
        current['cacheWriteTokens'] = int(current.get('cacheWriteTokens', 0)) + delta_cache_write
        current['outputTokens'] = int(current.get('outputTokens', 0)) + delta_output
        current['timedTokens'] = int(current.get('timedTokens', 0)) + delta_total
        current['timedOutputTokens'] = int(current.get('timedOutputTokens', 0)) + delta_output
        current['messageCount'] = int(current.get('messageCount', 0)) + delta_messages
        tm.add_number_map(current.setdefault('clients', {}), {client: delta_total})
        tm.add_number_map(current.setdefault('clientMessages', {}), {client: delta_messages})
        tm.add_number_map(current.setdefault('clientCacheReads', {}), {client: delta_cache_read})
        tm.add_number_map(current.setdefault('clientCacheWrites', {}), {client: delta_cache_write})
        tm.add_number_map(current.setdefault('clientOutputs', {}), {client: delta_output})
        old_models = (current.get('clientModels') or {}).get(client, {})
        new_models = (incoming.get('clientModels') or {}).get(client, {})
        for (model, new_value) in new_models.items():
            model_delta = max(0, int(new_value) - int(old_models.get(model, 0)))
            if model_delta <= 0:
                continue
            tm.add_number_map(current.setdefault('models', {}), {model: model_delta})
            tm.add_number_map(
                current.setdefault('clientModels', {}).setdefault(client, {}),
                {model: model_delta},
            )
            model_total = max(1, int(new_value))
            model_cache = int((incoming.get('modelCacheReads') or {}).get(model, 0))
            model_output = int((incoming.get('modelOutputs') or {}).get(model, 0))
            cache_delta = int(round(model_cache * model_delta / model_total))
            output_delta = int(round(model_output * model_delta / model_total))
            if cache_delta:
                tm.add_number_map(
                    current.setdefault('modelCacheReads', {}),
                    {model: cache_delta},
                )
            if output_delta:
                tm.add_number_map(
                    current.setdefault('modelOutputs', {}),
                    {model: output_delta},
                )
        stats['added_tokens'] += delta_total
    return stats


def ghoul_aggregate_days(
    days: dict[str, dict[str, Any]],
    predicate: Any=None,
) -> dict[str, Any]:
    result = tm.empty_period()
    for (day, period) in days.items():
        if predicate is not None and (not predicate(day)):
            continue
        tm.add_period(result, period)
    return result


def ghoul_build_payload(
    state: dict[str, Any],
    config: dict[str, Any],
    now: dt.datetime,
    rates_by_model: dict[str, dict[str, float]] | None=None,
) -> dict[str, Any]:
    offset = int(config['utc_offset_minutes'])
    windows = tm.period_windows(now, offset, str(config['time_zone_name']))
    days = state['days']
    today_key = windows['today']['key']
    month_prefix = windows['month']['key']
    today_period = days.get(today_key, tm.empty_period())
    month_period = ghoul_aggregate_days(days, lambda day: day.startswith(month_prefix))
    all_time = ghoul_aggregate_days(days)
    labels = config.get('client_labels') or {}
    clients = sorted({tm.display_client(client, labels) for client in all_time.get('clients', {})})
    payload = {
        'deviceId': config['device_id'],
        'hostname': str(config.get('hostname') or config.get('ssh_host') or socket.gethostname()),
        'platform': 'linux-x86_64',
        'agentVersion': '1.0.0',
        'agentRuntime': 'ghoul-ssh-collector',
        'updatedAt': tm.iso_z(now),
        'trackedClients': clients,
        'clientStatus': {client: 'active' for client in clients},
        'projectsEnabled': False,
        'historyAvailable': True,
        'history': tm.build_history(
            days,
            windows,
            int(config['history_daily_max_days']),
            rates_by_model,
            labels,
        ),
        'periodWindows': windows,
        'periods': {
            'today': tm.period_to_payload(today_period, rates_by_model, labels),
            'month': tm.period_to_payload(month_period, rates_by_model, labels),
            'allTime': tm.period_to_payload(all_time, rates_by_model, labels),
        },
    }
    return tm.fit_payload(payload, int(config['payload_max_bytes']))


def ghoul_run_cycle(config: dict[str, Any], args: argparse.Namespace) -> int:
    state_path = Path(config['state_file'])
    if args.rebuild:
        previous = ghoul_load_state(state_path) if state_path.exists() else ghoul_empty_state()
        state = ghoul_empty_state()
        state['pricing'] = previous.get('pricing', {})
    else:
        state = ghoul_load_state(state_path)
    database_stats: list[dict[str, Any]] = []
    for database in config['databases']:
        if not database.get('enabled', True):
            continue
        db_state = state['databases'].get(str(database['name']), {})
        last_id = int(db_state.get('last_id') or 0) if isinstance(db_state, dict) else 0
        try:
            rows = ghoul_collect_database(config, database, last_id)
        except ghoul_ConfigError as exc:
            if not database.get('optional'):
                raise
            if args.verbose:
                print(
                    f"[ghoul-export] database {database['name']} skipped: {exc}",
                    file=sys.stderr,
                )
            database_stats.append({
                'name': database['name'],
                'client_id': database['client_id'],
                'rows': 0,
                'new': 0,
                'ignored': 0,
                'bad_time': 0,
                'max_id': last_id,
                'skipped': True,
            })
            continue
        stats = ghoul_ingest_rows(state, rows, database, config)
        database_stats.append({
            'name': database['name'],
            'client_id': database['client_id'],
            **stats,
        })
    (gateway_days, gateway_stats) = ghoul_gateway_days(config)
    gateway_reconcile = ghoul_reconcile_gateway_days(
        state,
        gateway_days,
        str(config['gateway_client_id']),
    )
    now = dt.datetime.now(dt.timezone.utc)
    model_totals = ghoul_collect_model_totals(state)
    models_by_volume = [
        model
        for (model, _) in sorted(
            model_totals.items(),
            key=lambda item: (-item[1], item[0]),
        )
    ]
    provider = tm.PricingProvider(
        config,
        state.setdefault('pricing', {}),
        now,
        log_prefix='[ghoul-export]',
    )
    rates_by_model = provider.resolve_models(models_by_volume, model_totals)
    payload = ghoul_build_payload(state, config, now, rates_by_model)
    commit = not (args.dry_run or args.print_payload)
    if commit:
        ghoul_save_state(state_path, state, now)
    totals = payload['periods']['allTime']
    if args.print_payload:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        rows = sum(int(item.get('rows') or 0) for item in database_stats)
        new = sum(int(item.get('new') or 0) for item in database_stats)
        ignored = sum(int(item.get('ignored') or 0) for item in database_stats)
        bad_time = sum(int(item.get('bad_time') or 0) for item in database_stats)
        skipped = sum(1 for item in database_stats if item.get('skipped'))
        print(
            f"[ghoul-export] databases={len(database_stats)} rows={rows} new={new} "
            f"ignored={ignored} bad_time={bad_time} skipped={skipped} "
            f"gateway_days={gateway_reconcile['days']} "
            f"gateway_added={gateway_reconcile['added_tokens']} "
            f"clients={len(payload['trackedClients'])} "
            f"allTimeTokens={totals['totalTokens']} allTimeCostUsd={totals['costUsd']:.6f}",
            flush=True,
        )
        if args.verbose:
            print(
                f"[ghoul-export] gateway files={gateway_stats['files']} "
                f"rows={gateway_stats['rows']} matched={gateway_stats['matched']} "
                f"accepted={gateway_stats['accepted']} "
                f"duplicates={gateway_stats['duplicates']} "
                f"reconciled_days={gateway_reconcile['days']} "
                f"replaced_days={gateway_reconcile['replaced_days']} "
                f"added_days={gateway_reconcile['added_days']} "
                f"added_tokens={gateway_reconcile['added_tokens']}",
                flush=True,
            )
            for item in database_stats:
                status = ' skipped' if item.get('skipped') else ''
                print(
                    f"[ghoul-export] database {item['name']} client={item['client_id']}{status} "
                    f"rows={item['rows']} new={item['new']} ignored={item['ignored']} "
                    f"bad_time={item['bad_time']} last_id={item['max_id']}",
                    flush=True,
                )
    if args.dry_run or args.print_payload:
        return 0
    secret = tm.read_secret(config)
    result = tm.push_with_retry(config, payload, secret)
    print(
        f"[ghoul-export] pushed device={result.get('deviceId', config['device_id'])} "
        f"bytes={tm.payload_size(payload)}",
        flush=True,
    )
    return 0


def ghoul_main(argv: list[str] | None=None) -> int:
    args = ghoul_parse_args(argv)
    try:
        config = ghoul_load_config(args)
    except ghoul_ConfigError as exc:
        print(f'[ghoul-export] error: {exc}', file=sys.stderr)
        return 2
    lock_handle = None
    try:
        if not (args.dry_run or args.print_payload):
            lock_handle = tm.acquire_lock(Path(config['state_file']))
        if args.reset_state:
            state_path = Path(config['state_file'])
            try:
                state_path.unlink()
            except FileNotFoundError:
                pass
            print(f'[ghoul-export] reset state {state_path}', flush=True)
            return 0
        while True:
            try:
                ghoul_run_cycle(config, args)
            except tm.PushAuthError as exc:
                print(f'[ghoul-export] error: {exc}', file=sys.stderr)
                return 3
            except (ghoul_ConfigError, tm.PushPayloadError, tm.PushRetryError, OSError) as exc:
                print(f'[ghoul-export] error: {exc}', file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(int(config['interval_seconds']))
    except KeyboardInterrupt:
        return 0
    finally:
        if lock_handle is not None:
            lock_handle.close()

# ===== token_monitor_ssh.py =====
import os
from typing import Any

class ssh_SSHConfigError(RuntimeError):
    pass

def ssh_ssh_password(config: dict[str, Any], default_env: str='') -> str:
    value = str(config.get('ssh_password') or '')
    if value:
        return value
    env_name = str(config.get('ssh_password_env') or default_env)
    return os.environ.get(env_name, '').strip() if env_name else ''

def ssh_connect_ssh(config: dict[str, Any], default_env: str='') -> Any:
    try:
        import paramiko
    except ImportError as exc:
        raise ssh_SSHConfigError('paramiko is required for SSH collection') from exc
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict[str, Any] = {'hostname': config['ssh_host'], 'port': int(config['ssh_port']), 'username': config['ssh_user'], 'timeout': int(config['ssh_timeout_seconds']), 'banner_timeout': int(config['ssh_timeout_seconds']), 'auth_timeout': int(config['ssh_timeout_seconds']), 'look_for_keys': not bool(config.get('ssh_key_file')), 'allow_agent': False}
    if config.get('ssh_key_file'):
        kwargs['key_filename'] = str(config['ssh_key_file'])
        password = ssh_ssh_password(config, default_env)
        if password:
            kwargs['passphrase'] = password
    else:
        password = ssh_ssh_password(config, default_env)
        if not password:
            env_name = str(config.get('ssh_password_env') or default_env)
            raise ssh_SSHConfigError('SSH password is empty; set config.ssh_password' + (f' or env {env_name}' if env_name else ''))
        kwargs['password'] = password
    try:
        client.connect(**kwargs)
    except Exception as exc:
        client.close()
        raise ssh_SSHConfigError(f"connect {config['ssh_user']}@{config['ssh_host']}:{config['ssh_port']}: {exc}") from exc
    return client

def ssh_run_ssh(config: dict[str, Any], command: str, *, stdin_data: str | bytes | None=None, timeout: int=60, default_env: str='') -> tuple[str, str]:
    client = ssh_connect_ssh(config, default_env)
    try:
        (stdin, stdout, stderr) = client.exec_command(command, timeout=timeout)
        if stdin_data is not None:
            if isinstance(stdin_data, str):
                stdin.write(stdin_data)
            else:
                stdin.write(stdin_data)
            stdin.flush()
            stdin.channel.shutdown_write()
        output = stdout.read().decode('utf-8', 'replace')
        error = stderr.read().decode('utf-8', 'replace')
    finally:
        client.close()
    return (output, error)

# ===== unified collector runtime =====
from types import SimpleNamespace


SCRIPT_DIR = ua_SCRIPT_DIR


tm = SimpleNamespace(
    acquire_lock=ua_acquire_lock,
    add_number_map=ua_add_number_map,
    add_period=ua_add_period,
    build_history=ua_build_history,
    display_client=ua_display_client,
    empty_period=ua_empty_period,
    fit_payload=ua_fit_payload,
    iso_z=ua_iso_z,
    local_date_key=ua_local_date_key,
    parse_log_time=ua_parse_log_time,
    payload_size=ua_payload_size,
    period_to_payload=ua_period_to_payload,
    period_windows=ua_period_windows,
    push_with_retry=ua_push_with_retry,
    read_secret=ua_read_secret,
    relabel_nested_number_map=ua_relabel_nested_number_map,
    relabel_number_map=ua_relabel_number_map,
    sanitize_client_name=ua_sanitize_client_name,
    PricingProvider=ua_PricingProvider,
    PushAuthError=ua_PushAuthError,
    PushPayloadError=ua_PushPayloadError,
    PushRetryError=ua_PushRetryError,
)

sshmod = SimpleNamespace(
    SSHConfigError=ssh_SSHConfigError,
    connect_ssh=ssh_connect_ssh,
    run_ssh=ssh_run_ssh,
    ssh_password=ssh_ssh_password,
)

SOURCE_PREFIX = {
    "wb2api": "ua_",
    "cc_switch": "cc_",
}

SOURCE_LABELS = {
    "wb2api": "wb2api",
    "cc_switch": "cc-switch",
}

UNIFIED_DEFAULT_CONFIG = {
    "interval_seconds": 60,
    "ssh_profiles": {
        "example": {
            "host": "192.0.2.10",
            "port": 22,
            "user": "your-user",
            "password": "",
            "timeout_seconds": 10,
        }
    },
    "sources": {
        "wb2api": {
            **copy.deepcopy(ua_DEFAULT_CONFIG),
            "enabled": True,
        },
        "cc_switch": {
            **copy.deepcopy(cc_DEFAULT_CONFIG),
            "enabled": True,
            "ssh_profile": "example",
        },
    },
}

DEFAULT_CONFIG_PATH = SCRIPT_DIR / "token_monitor_collector.json"
SOURCE_PATH_KEYS = (
    "state_file",
    "secret_file",
    "pricing_binary",
    "ssh_key_file",
    "log_glob",
    "log_dir",
    "gateway_log_glob",
)


def _resolve_config_path(value: Any, base: Path) -> str:
    if value in (None, ""):
        return ""
    expanded = os.path.expandvars(os.path.expanduser(str(value)))
    path = Path(expanded)
    if not path.is_absolute():
        path = base / path
    return str(path.resolve())


def _apply_ssh_profile(source_config: dict[str, Any], profile: Any) -> None:
    if not isinstance(profile, dict):
        return
    if profile.get("host"):
        source_config["ssh_host"] = str(profile["host"])
    if profile.get("port") is not None:
        source_config["ssh_port"] = int(profile["port"])
    if profile.get("user"):
        source_config["ssh_user"] = str(profile["user"])
    if profile.get("password") is not None:
        source_config["ssh_password"] = str(profile["password"])
    if profile.get("timeout_seconds") is not None:
        source_config["ssh_timeout_seconds"] = int(profile["timeout_seconds"])
    if profile.get("key_file"):
        source_config["ssh_key_file"] = str(profile["key_file"])


def _normalize_source_config(
    name: str,
    source_config: dict[str, Any],
    config: dict[str, Any],
    base_dir: Path,
) -> dict[str, Any]:
    out = copy.deepcopy(source_config)
    profile_name = str(out.get("ssh_profile") or "").strip()
    if profile_name:
        profile = config.get("ssh_profiles", {}).get(profile_name)
        if not isinstance(profile, dict):
            raise ValueError(f"unknown SSH profile for {name}: {profile_name}")
        _apply_ssh_profile(out, profile)
    for key in SOURCE_PATH_KEYS:
        if key in out:
            out[key] = _resolve_config_path(out[key], base_dir)
    return out


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the unified Token Monitor collector set."
    )
    parser.add_argument(
        "--config",
        type=Path,
        help=f"collector config path (default: {DEFAULT_CONFIG_PATH} when it exists)",
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--source",
        action="append",
        help="source name or comma-separated names; may be repeated",
    )
    source_group.add_argument(
        "--all",
        action="store_true",
        help="run every configured source once, including disabled sources",
    )
    parser.add_argument("--once", action="store_true", help="run one cycle and exit")
    parser.add_argument("--interval", type=int, help="loop interval in seconds")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--print-payload", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--reset-state", action="store_true")
    parser.add_argument("--no-pricing", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--list-sources", action="store_true")
    args = parser.parse_args(argv)
    if args.all:
        args.once = True
    return args


def _load_config(args: argparse.Namespace) -> tuple[dict[str, Any], Path]:
    config_path = args.config
    if config_path is None and DEFAULT_CONFIG_PATH.exists():
        config_path = DEFAULT_CONFIG_PATH
    if config_path is not None:
        config_path = config_path.expanduser().resolve()
        if not config_path.exists():
            raise ValueError(f"config file does not exist: {config_path}")
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"read config {config_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("config root must be a JSON object")
        base_dir = config_path.parent
        config = ua_deep_merge(UNIFIED_DEFAULT_CONFIG, raw)
    else:
        base_dir = SCRIPT_DIR
        config = copy.deepcopy(UNIFIED_DEFAULT_CONFIG)

    if args.interval is not None:
        config["interval_seconds"] = args.interval
    config["interval_seconds"] = max(1, int(config.get("interval_seconds") or 60))
    if not isinstance(config.get("ssh_profiles"), dict):
        raise ValueError("ssh_profiles must be a JSON object")
    if not isinstance(config.get("sources"), dict):
        raise ValueError("sources must be a JSON object")
    for name in config["sources"]:
        if name not in SOURCE_PREFIX:
            raise ValueError(f"unknown source in config: {name}")
    for name, source_config in config["sources"].items():
        if not isinstance(source_config, dict):
            raise ValueError(f"source config for {name} must be a JSON object")
        config["sources"][name] = _normalize_source_config(
            name,
            source_config,
            config,
            base_dir,
        )
    return config, base_dir


def _selected_sources(
    args: argparse.Namespace,
    config: dict[str, Any],
) -> list[str]:
    if args.all:
        return list(config["sources"])
    requested: list[str] = []
    for item in args.source or []:
        requested.extend(part.strip() for part in str(item).split(",") if part.strip())
    if requested:
        unknown = [name for name in requested if name not in SOURCE_PREFIX]
        if unknown:
            raise ValueError("unknown source(s): " + ", ".join(unknown))
        return requested
    return [
        name
        for name, spec in config["sources"].items()
        if isinstance(spec, dict) and spec.get("enabled", True)
    ]


def _source_cli_args(args: argparse.Namespace) -> list[str]:
    out = ["--once"]
    if args.dry_run:
        out.append("--dry-run")
    if args.print_payload:
        out.append("--print-payload")
    if args.rebuild:
        out.append("--rebuild")
    if args.reset_state:
        out.append("--reset-state")
    if args.no_pricing:
        out.append("--no-pricing")
    if args.verbose:
        out.append("--verbose")
    return out


def _run_embedded_source(
    name: str,
    source_config: dict[str, Any],
    args: argparse.Namespace,
) -> int:
    prefix = SOURCE_PREFIX[name]
    default_name = prefix + "DEFAULT_CONFIG"
    path_name = prefix + "DEFAULT_CONFIG_PATH"
    main_name = prefix + "main"
    old_default = globals()[default_name]
    old_path = globals()[path_name]
    globals()[default_name] = ua_deep_merge(old_default, source_config)
    globals()[path_name] = Path("__embedded_source_config__.json")
    try:
        return int(globals()[main_name](_source_cli_args(args)))
    finally:
        globals()[default_name] = old_default
        globals()[path_name] = old_path


def _run_sources(
    names: list[str],
    config: dict[str, Any],
    args: argparse.Namespace,
) -> int:
    failures: list[tuple[str, str]] = []
    for name in names:
        spec = config["sources"].get(name)
        if not isinstance(spec, dict):
            failures.append((name, "source config is missing"))
            continue
        if not spec.get("enabled", True) and not args.source and not args.all:
            continue
        try:
            code = _run_embedded_source(name, spec, args)
        except Exception as exc:
            failures.append((name, f"{type(exc).__name__}: {exc}"))
            continue
        if code != 0:
            failures.append((name, f"exit code {code}"))

    if not args.print_payload:
        summary = " ".join(
            f"{name}={'failed' if any(item[0] == name for item in failures) else 'ok'}"
            for name in names
        )
        print(f"[collector] {summary}", flush=True)
    if failures:
        for name, reason in failures:
            print(f"[collector] {name}: {reason}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.list_sources:
        print("\n".join(SOURCE_PREFIX))
        return 0
    try:
        config, _ = _load_config(args)
        names = _selected_sources(args, config)
    except ValueError as exc:
        print(f"[collector] error: {exc}", file=sys.stderr)
        return 2

    try:
        while True:
            code = _run_sources(names, config, args)
            if args.once or args.reset_state:
                return code
            time.sleep(int(config["interval_seconds"]))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
