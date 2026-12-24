#!/usr/bin/env python3

from __future__ import annotations

import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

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
        self.assertIn("Token Monitor", str(collector.ua_DEFAULT_PRICING_BINARY))

    def test_all_flag_selects_every_source_and_implies_once(self) -> None:
        args = collector._parse_args(["--all"])
        self.assertTrue(args.all)
        self.assertTrue(args.once)
        config = {
            "sources": {
                "wb2api": {"enabled": True},
                "cobble": {"enabled": False},
                "ghoul": {"enabled": False},
            }
        }
        self.assertEqual(
            collector._selected_sources(args, config),
            ["wb2api", "cobble", "ghoul"],
        )

    def test_all_flag_conflicts_with_source(self) -> None:
        with self.assertRaises(SystemExit):
            collector._parse_args(["--all", "--source", "wb2api"])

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

    def test_cc_switch_single_client_and_provider_since(self) -> None:
        config = {
            "client_prefix": "cc-switch",
            "client_id": "claude",
            "client_labels": {"claude": "Claude"},
            "exclude_provider_names": [],
            "unknown_provider_policy": "exclude",
            "provider_since": {"wb2api": "2026-12-01"},
        }
        base = {
            "app_type": "claude",
            "request_count": 1,
            "input_token_semantics": 2,
        }
        rows = [
            {
                **base,
                "day": "2026-11-17",
                "provider_id": "wb2api",
                "provider_name": "wb2api",
                "model": "deepseek-v4.1-flash",
                "input_tokens": 223718,
                "output_tokens": 51713,
                "cache_read_tokens": 3525248,
                "cache_creation_tokens": 0,
            },
            {
                **base,
                "day": "2026-11-18",
                "provider_id": "mobile",
                "provider_name": "移动",
                "model": "deepseek-v4.1-flash",
                "input_tokens": 957919,
                "output_tokens": 345790,
                "cache_read_tokens": 137206528,
                "cache_creation_tokens": 0,
            },
            {
                **base,
                "day": "2026-12-15",
                "provider_id": "wb2api",
                "provider_name": "wb2api",
                "model": "deepseek-v4.1-flash",
                "input_tokens": 448982,
                "output_tokens": 59907,
                "cache_read_tokens": 8802816,
                "cache_creation_tokens": 0,
            },
        ]
        days, stats = collector.cc_aggregate_rows(rows, config)
        self.assertEqual(stats["included"], 2)
        self.assertEqual(stats["legacy_skipped"], 1)
        self.assertEqual(stats["legacy_tokens"], 3800679)
        self.assertNotIn("2026-11-17", days)
        self.assertEqual(days["2026-11-18"]["clients"], {"claude": 138510237})
        self.assertEqual(days["2026-12-15"]["clients"], {"claude": 9311705})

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

    def test_deepseek_harness_events_take_precedence_over_snapshots(self) -> None:
        config = {
            "client_id": "dsh",
            "client_labels": {"dsh": "dsh"},
            "exclude_provider_names": ["wb2api", "wb2api-*"],
            "unknown_provider_policy": "exclude",
            "session_reset_policy": "ignore",
            "utc_offset_minutes": 480,
        }
        state = collector.dsh_empty_state()
        now = dt.datetime(2026, 12, 20, 15, tzinfo=dt.timezone.utc)
        event = {
            "id": "session-s1|assistant/message|msg:1|1797775200000|ecloud|deepseek-v4.1-flash|100|20|40|10",
            "session_id": "session-s1",
            "timestamp": 1797775200000,
            "provider": "ecloud",
            "model": "deepseek-v4.1-flash",
            "tokens": {
                "uncached_input": 100,
                "cache_read": 40,
                "cache_write": 10,
                "output": 20,
            },
        }
        record = {
            "id": "s1",
            "provider": "ecloud",
            "model": "deepseek-v4.1-flash",
            "fingerprint": "fp1",
            "last_prompt_at": "2026-12-20T23:00:00+08:00",
            "totals": {
                "uncached_input": 100,
                "cache_read": 40,
                "cache_write": 10,
                "output": 20,
            },
            "turns": 1,
            "llm_ms": 100,
        }
        stats, event_stats = collector.dsh_ingest_bundle(
            state,
            [record],
            [event],
            config,
            now,
        )
        self.assertEqual(event_stats["new"], 1)
        self.assertEqual(stats["event_covered"], 1)
        self.assertEqual(stats["tokens"], 170)
        self.assertEqual(state["days"]["2026-12-20"]["totalTokens"], 170)
        self.assertEqual(state["sessions"], {})
        self.assertEqual(state["event_sessions"], {"s1": "2026-12-20T15:00:00Z"})

    def test_ghoul_defaults_split_test_and_production_usage(self) -> None:
        databases = {
            item["name"]: item
            for item in collector.ghoul_DEFAULT_CONFIG["databases"]
        }
        self.assertEqual(databases["bench"]["client_id"], "ghoul-test")
        self.assertTrue(databases["bench"]["optional"])
        self.assertEqual(databases["production"]["client_id"], "ghoul")
        self.assertFalse(databases["production"]["optional"])
        self.assertEqual(
            databases["production"]["since"],
            "2026-12-09T16:00:00Z",
        )
        sql = collector.ghoul_query_sql(databases["production"], 42)
        self.assertIn("u.id > 42", sql)
        self.assertIn("u.ts >= '2026-12-09T16:00:00Z'::timestamptz", sql)

    def test_ghoul_ingest_counts_cache_components_and_keeps_db_ids_separate(
        self,
    ) -> None:
        config = {"utc_offset_minutes": 480}
        state = collector.ghoul_empty_state()
        bench = {"name": "bench", "client_id": "ghoul-test"}
        production = {"name": "production", "client_id": "ghoul"}
        bench_row = {
            "id": 1,
            "ts": "2026-12-04T04:39:28.339Z",
            "model": "cn:hy4flash-free",
            "input_tokens": 100,
            "output_tokens": 20,
            "cache_read": 40,
            "cache_write": 5,
            "latency_ms": 10,
        }
        first = collector.ghoul_ingest_rows(state, [bench_row], bench, config)
        self.assertEqual(first["new"], 1)
        period = state["days"]["2026-12-04"]
        self.assertEqual(period["totalTokens"], 120)
        self.assertEqual(period["cacheReadTokens"], 40)
        self.assertEqual(period["cacheWriteTokens"], 5)
        self.assertEqual(period["outputTokens"], 20)
        self.assertEqual(period["clients"], {"ghoul-test": 120})
        self.assertEqual(
            period["clientModels"]["ghoul-test"],
            {"cn:hy4flash-free": 120},
        )
        self.assertEqual(state["databases"]["bench"]["last_id"], 1)

        duplicate = collector.ghoul_ingest_rows(
            state,
            [bench_row],
            bench,
            config,
        )
        self.assertEqual(duplicate["ignored"], 1)

        production_row = {
            **bench_row,
            "id": 1,
            "ts": "2026-12-10T00:00:00Z",
            "model": "deepseek-v4.1-flash",
        }
        second = collector.ghoul_ingest_rows(
            state,
            [production_row],
            production,
            config,
        )
        self.assertEqual(second["new"], 1)
        self.assertEqual(state["databases"]["production"]["last_id"], 1)
        self.assertEqual(state["days"]["2026-12-10"]["clients"], {"ghoul": 120})
        self.assertEqual(
            state["days"]["2026-12-04"]["totalTokens"]
            + state["days"]["2026-12-10"]["totalTokens"],
            240,
        )

    def test_ghoul_prompt_tokens_include_cache_read(self) -> None:
        state = collector.ghoul_empty_state()
        config = {"utc_offset_minutes": 480}
        database = {"name": "bench", "client_id": "ghoul-test"}
        row = {
            "id": 1,
            "ts": "2026-12-13T02:14:30.191Z",
            "model": "cn:hy4flash-free",
            "input_tokens": 16892878,
            "output_tokens": 472028,
            "cache_read": 15596352,
            "cache_write": 0,
        }
        collector.ghoul_ingest_rows(state, [row], database, config)
        period = state["days"]["2026-12-13"]
        self.assertEqual(period["totalTokens"], 17364906)
        self.assertEqual(period["cacheReadTokens"], 15596352)

    def test_ghoul_gateway_fallback_reconciles_hy4flash_usage(self) -> None:
        config = {
            "gateway_enabled": True,
            "gateway_client_ips": ["10.28.0.131"],
            "gateway_user_agents": ["Go-http-client/1.1"],
            "gateway_models": ["cn:hy4flash-free"],
            "gateway_client_id": "ghoul-test",
            "utc_offset_minutes": 480,
        }
        rows = [
            {
                "time": "2026-12-20T10:00:00+08:00",
                "request_id": "req-1",
                "client_ip": "10.28.0.131",
                "user_agent": "Go-http-client/1.1",
                "model": "cn:hy4flash-free",
                "total_tokens": 100,
                "completion_tokens": 20,
                "cache_hit_tokens": 60,
                "duration_ms": 1000,
            },
            {
                "time": "2026-12-20T10:01:00+08:00",
                "request_id": "req-2",
                "client_ip": "10.28.0.131",
                "user_agent": "Go-http-client/1.1",
                "model": "cn:hy4flash-free",
                "total_tokens": 30,
                "completion_tokens": 10,
                "cache_hit_tokens": 20,
                "duration_ms": 500,
            },
            {
                "time": "2026-12-20T10:02:00+08:00",
                "request_id": "req-3",
                "client_ip": "127.0.0.1",
                "user_agent": "Codex Desktop/1.0",
                "model": "cn:hy4flash-free",
                "total_tokens": 999,
                "completion_tokens": 100,
                "cache_hit_tokens": 0,
                "duration_ms": 100,
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requests-2026-12-20.jsonl"
            path.write_text(
                "\n".join(json.dumps(row) for row in rows),
                encoding="utf-8",
            )
            config["gateway_log_glob"] = str(Path(tmp) / "requests-*.jsonl")
            days, stats = collector.ghoul_gateway_days(config)
        self.assertEqual(stats["matched"], 2)
        self.assertEqual(stats["accepted"], 2)
        self.assertEqual(days["2026-12-20"]["totalTokens"], 130)
        self.assertEqual(days["2026-12-20"]["cacheReadTokens"], 80)
        self.assertEqual(days["2026-12-20"]["outputTokens"], 30)

        state = collector.ghoul_empty_state()
        existing = collector.tm.empty_period()
        collector.ghoul_add_record(
            existing,
            {
                "input_tokens": 80,
                "output_tokens": 20,
                "cache_read": 60,
                "cache_write": 0,
                "model": "cn:hy4flash-free",
            },
            "ghoul-test",
        )
        state["days"]["2026-12-20"] = existing
        reconciled = collector.ghoul_reconcile_gateway_days(
            state,
            days,
            "ghoul-test",
        )
        self.assertEqual(reconciled["replaced_days"], 1)
        self.assertEqual(reconciled["added_tokens"], 30)
        self.assertEqual(state["days"]["2026-12-20"]["totalTokens"], 130)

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
        self.assertIn(
            "kali-deepseek-harness",
            normalizer.DEFAULT_DEVICE_MAPPINGS,
        )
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
