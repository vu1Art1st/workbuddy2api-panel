#!/usr/bin/env python3

from __future__ import annotations

import datetime as dt
import unittest

import normalize_token_monitor_history as normalizer
import token_monitor_collector as collector


class UnifiedCollectorTest(unittest.TestCase):
    def test_default_config_contains_all_sources(self) -> None:
        self.assertEqual(
            set(collector.UNIFIED_DEFAULT_CONFIG["sources"]),
            set(collector.SOURCE_PREFIX),
        )
        self.assertEqual(
            collector.UNIFIED_DEFAULT_CONFIG["sources"]["deepseek_harness"]["client_id"],
            "dsh",
        )

    def test_client_labels_merge_artex_keys(self) -> None:
        merged = collector.tm.relabel_number_map(
            {"go-http-client": 70, "artex": 30},
            {"go-http-client": "ARTEX", "artex": "ARTEX"},
        )
        self.assertEqual(merged, {"ARTEX": 100})

    def test_cc_switch_excludes_wb2api_and_keeps_semantics(self) -> None:
        config = {
            "client_prefix": "cc-switch",
            "client_labels": {},
            "exclude_provider_names": ["wb2api", "wb2api-*"],
            "unknown_provider_policy": "exclude",
        }
        rows = [
            {
                "day": "2026-11-20",
                "app_type": "claude",
                "provider_id": "totokens",
                "provider_name": "ToTOkens",
                "model": "claude-sonnet-5",
                "input_token_semantics": 1,
                "request_count": 1,
                "input_tokens": 1000,
                "output_tokens": 100,
                "cache_read_tokens": 800,
                "cache_creation_tokens": 20,
                "latency_ms": 100,
            },
            {
                "day": "2026-11-20",
                "app_type": "claude",
                "provider_id": "wb2api",
                "provider_name": "wb2api",
                "model": "claude-sonnet-5",
                "input_token_semantics": 1,
                "request_count": 1,
                "input_tokens": 500,
                "output_tokens": 50,
                "cache_read_tokens": 0,
                "cache_creation_tokens": 0,
                "latency_ms": 100,
            },
        ]
        days, stats = collector.cc_aggregate_rows(rows, config)
        self.assertEqual(stats["included"], 1)
        self.assertEqual(stats["excluded"], 1)
        self.assertEqual(days["2026-11-20"]["totalTokens"], 1100)

    def test_deepseek_harness_delta_and_wb2api_exclusion(self) -> None:
        config = {
            "client_id": "dsh",
            "client_labels": {"deepseek-harness": "dsh"},
            "exclude_provider_names": ["wb2api", "wb2api-*"],
            "unknown_provider_policy": "exclude",
            "session_reset_policy": "ignore",
            "utc_offset_minutes": 480,
        }
        state = collector.dsh_empty_state()
        now = dt.datetime(2026, 11, 20, 2, tzinfo=dt.timezone.utc)
        record = {
            "id": "s1",
            "provider": "ToTOkens",
            "model": "deepseek-v4.1-flash",
            "fingerprint": "fp1",
            "last_prompt_at": "2026-11-20T10:00:00+08:00",
            "totals": {
                "uncached_input": 100,
                "cache_read": 40,
                "cache_write": 10,
                "output": 20,
            },
            "turns": 1,
            "llm_ms": 100,
        }
        first = collector.dsh_ingest_records(state, [record], config, now)
        self.assertEqual(first["new"], 1)
        self.assertEqual(state["days"]["2026-11-20"]["clients"], {"dsh": 170})

        excluded = dict(record)
        excluded["provider"] = "wb2api"
        excluded["fingerprint"] = "fp2"
        excluded["totals"] = {
            "uncached_input": 200,
            "cache_read": 40,
            "cache_write": 10,
            "output": 20,
        }
        second = collector.dsh_ingest_records(state, [excluded], config, now)
        self.assertEqual(second["excluded"], 1)
        self.assertEqual(state["days"]["2026-11-20"]["totalTokens"], 170)

    def test_deepseek_harness_transcript_events_are_deduplicated(self) -> None:
        config = {
            "client_id": "dsh",
            "client_labels": {"dsh": "dsh"},
            "exclude_provider_names": ["wb2api", "wb2api-*"],
            "unknown_provider_policy": "exclude",
            "session_reset_policy": "ignore",
            "utc_offset_minutes": 480,
        }
        state = collector.dsh_empty_state()
        now = dt.datetime(2026, 12, 3, 2, tzinfo=dt.timezone.utc)
        event = {
            "id": "event-1",
            "timestamp": 1796263200000,
            "provider": "ecloud",
            "model": "deepseek-v4.1-flash",
            "tokens": {
                "uncached_input": 100,
                "cache_read": 40,
                "cache_write": 10,
                "output": 20,
            },
        }
        first = collector.dsh_ingest_events(state, [event], config, now)
        self.assertEqual(first["new"], 1)
        self.assertEqual(state["days"]["2026-12-03"]["clients"], {"dsh": 170})
        second = collector.dsh_ingest_events(state, [event], config, now)
        self.assertEqual(second["ignored"], 1)
        self.assertEqual(state["days"]["2026-12-03"]["totalTokens"], 170)

    def test_shared_ssh_profile_overrides_source_config(self) -> None:
        config = {
            "ssh_profiles": {
                "example": {
                    "host": "192.0.2.10",
                    "port": 2222,
                    "user": "your-user",
                    "password": "secret",
                    "timeout_seconds": 15,
                }
            }
        }
        source = {
            "ssh_profile": "example",
            "ssh_host": "old",
            "state_file": "state.json",
        }
        normalized = collector._normalize_source_config(
            "cobble",
            source,
            config,
            collector.SCRIPT_DIR,
        )
        self.assertEqual(normalized["ssh_host"], "192.0.2.10")
        self.assertEqual(normalized["ssh_port"], 2222)
        self.assertEqual(normalized["ssh_user"], "your-user")
        self.assertTrue(normalized["state_file"].endswith("state.json"))

    def test_history_normalizer_maps_official_dsh_client(self) -> None:
        device = {
            "trackedClients": ["deepseekharness"],
            "periods": {
                "allTime": {
                    "totalTokens": 46911007,
                    "clients": {"deepseekharness": 46911007},
                }
            },
            "history": {"daily": [], "monthly": []},
        }
        normalized = normalizer.normalize_device(
            device,
            normalizer.DEFAULT_DEVICE_MAPPINGS["local-deepseek-harness"],
        )
        self.assertEqual(normalized["trackedClients"], ["dsh"])
        self.assertEqual(
            normalized["periods"]["allTime"]["clients"],
            {"dsh": 46911007},
        )


if __name__ == "__main__":
    unittest.main()
