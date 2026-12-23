"""Backward-compatible wrapper delegating to core.traffic_fix."""

from __future__ import annotations

from core.traffic_fix import RULE_PREFIX, TrafficFixManager, cleanup_orphan_rules

LeakProtectionManager = TrafficFixManager

__all__ = ["RULE_PREFIX", "LeakProtectionManager", "TrafficFixManager", "cleanup_orphan_rules"]
