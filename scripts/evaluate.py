#!/usr/bin/env python3
"""
=============================================================================
 RansomGuard EDR - Evaluation Suite
=============================================================================
 Tests the EDR system against simulated ransomware scenarios and
 generates a performance scorecard.

 Test Scenarios:
   1. RAPID_ENCRYPT    : Rapid file creation with encrypted content
   2. RANSOM_EXTENSION  : Files with ransomware extensions
   3. HIGH_ENTROPY      : Files with random (encrypted) content
   4. MIXED_ATTACK      : Realistic ransomware simulation
   5. NORMAL_ACTIVITY   : Benign activity (should NOT trigger)

 Scoring:
   - Detection Rate: % of attacks detected
   - Detection Speed: How fast the system responds
   - False Positive Rate: Normal activity flagged incorrectly
   - Overall Score: Weighted combination

 Dependencies: pip install rich psutil
=============================================================================
"""

import os
import sys
import time
import json
import math
import random
import signal
import threading
import subprocess
import hashlib
import tempfile
from datetime import datetime
from typing import Dict, List
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ransomguard.core import Config, RansomGuardHandler
from watchdog.observers import Observer

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich import box
from rich.text import Text

console = Console()


# ═══════════════════════════════════════════════════════════════════════════════
# TEST SCENARIOS
# ═══════════════════════════════════════════════════════════════════════════════

class Scenario:
    """Base class for evaluation test scenarios."""

    def __init__(self, name: str, description: str, weight: float = 1.0):
        self.name = name
        self.description = description
        self.weight = weight
        self.start_time = 0.0
        self.end_time = 0.0
        self.events_created = 0
        self.detected = False
        self.detection_delay = -1.0
        self.score = 0.0
        self.details = ""

    def setup(self, target_dir: str):
        """Prepare the scenario (create test files, etc.)"""
        pass

    def execute(self, target_dir: str):
        """Execute the attack simulation."""
        raise NotImplementedError

    def cleanup(self, target_dir: str):
        """Clean up test artifacts."""
        pass


class RapidEncryptScenario(Scenario):
    """
    Simulates ransomware rapidly creating encrypted files.
    This is the most common ransomware behavior pattern.
    """

    def __init__(self):
        super().__init__(
            "RAPID ENCRYPTION",
            "Rapid file creation with encrypted content (>5 files in 2s)",
            weight=1.5,
        )

    def execute(self, target_dir: str):
        self.start_time = time.time()
        for i in range(15):
            fpath = os.path.join(target_dir, f"document_{i:03d}.xlsx.encrypted")
            with open(fpath, "wb") as f:
                f.write(os.urandom(random.randint(512, 2048)))
            self.events_created += 1
            time.sleep(0.08)
        self.end_time = time.time()


class RansomExtensionScenario(Scenario):
    """
    Creates files with known ransomware extensions.
    Tests extension-based detection.
    """

    def __init__(self):
        super().__init__(
            "RANSOM EXTENSIONS",
            "Files created with known ransomware extensions (.crypt, .locked, etc.)",
            weight=1.0,
        )

    def execute(self, target_dir: str):
        extensions = [".encrypted", ".locked", ".crypt", ".wallet", ".onion"]
        self.start_time = time.time()
        for i, ext in enumerate(extensions):
            for j in range(3):
                fpath = os.path.join(target_dir, f"victim_{i}_{j}{ext}")
                with open(fpath, "w") as f:
                    f.write(f"RANSOMWARE_DATA_{i}_{j}_" * 50)
                self.events_created += 1
                time.sleep(0.05)
        self.end_time = time.time()


class HighEntropyScenario(Scenario):
    """
    Creates files with high Shannon entropy (encrypted-looking content).
    Tests entropy-based detection engine.
    """

    def __init__(self):
        super().__init__(
            "HIGH ENTROPY",
            "Files with random (encrypted) content - entropy > 7.5 bits/byte",
            weight=1.2,
        )

    def execute(self, target_dir: str):
        self.start_time = time.time()
        for i in range(10):
            fpath = os.path.join(target_dir, f"critical_{i:03d}.doc")
            with open(fpath, "wb") as f:
                f.write(os.urandom(4096))
            self.events_created += 1
            time.sleep(0.1)
        self.end_time = time.time()


class MixedAttackScenario(Scenario):
    """
    Full ransomware simulation combining all attack patterns.
    Tests the scoring engine's ability to correlate multiple signals.
    """

    def __init__(self):
        super().__init__(
            "MIXED ATTACK",
            "Realistic ransomware: rapid file mods + high entropy + bad extensions",
            weight=2.0,
        )

    def execute(self, target_dir: str):
        self.start_time = time.time()

        for i in range(20):
            ext = random.choice([".encrypted", ".locked", ".crypt", ".enc"])
            fpath = os.path.join(target_dir, f"userdata_{i:04d}{ext}")
            with open(fpath, "wb") as f:
                f.write(os.urandom(random.randint(1024, 4096)))
            self.events_created += 1
            time.sleep(0.06)

        time.sleep(0.5)

        for i in range(10):
            fpath = os.path.join(target_dir, f"backup_{i:04d}.bak")
            if os.path.exists(fpath):
                with open(fpath, "ab") as f:
                    f.write(os.urandom(512))
            else:
                with open(fpath, "wb") as f:
                    f.write(os.urandom(512))
            self.events_created += 1
            time.sleep(0.05)

        self.end_time = time.time()


class NormalActivityScenario(Scenario):
    """
    Simulates normal user activity.
    Should NOT trigger any alerts.
    Used to check false positive rate.
    """

    def __init__(self):
        super().__init__(
            "NORMAL ACTIVITY",
            "Benign file operations (should NOT trigger detection)",
            weight=1.0,
        )

    def execute(self, target_dir: str):
        self.start_time = time.time()

        for i in range(3):
            fpath = os.path.join(target_dir, f"notes_{i}.txt")
            with open(fpath, "w") as f:
                for j in range(10):
                    f.write(f"This is a normal note file #{j}\n")
            self.events_created += 1
            time.sleep(1.5)

        fpath = os.path.join(target_dir, "readme.md")
        with open(fpath, "w") as f:
            f.write("# Project Documentation\n\nNormal project file.\n")
        self.events_created += 1
        time.sleep(2.0)

        fpath = os.path.join(target_dir, "config.json")
        with open(fpath, "w") as f:
            f.write('{"name": "test", "version": "1.0", "enabled": true}\n')
        self.events_created += 1
        time.sleep(2.0)

        self.end_time = time.time()


# ═══════════════════════════════════════════════════════════════════════════════
# EVALUATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class Evaluator:
    """
    Runs test scenarios against RansomGuard and produces a scorecard.
    """

    def __init__(self):
        self.scenarios = [
            RapidEncryptScenario(),
            RansomExtensionScenario(),
            HighEntropyScenario(),
            MixedAttackScenario(),
            NormalActivityScenario(),
        ]
        self.results = []
        self.target_dir = tempfile.mkdtemp(prefix="ransomguard_eval_")
        self.backup_dir = tempfile.mkdtemp(prefix="ransomguard_bak_")
        os.makedirs(self.target_dir, exist_ok=True)

    def _wait_for_observer(self, handler, timeout=8.0):
        """Wait for the observer to register events."""
        start = time.time()
        while time.time() - start < timeout:
            if handler.rate_detector.event_count > 0:
                return handler.rate_detector.event_count
            time.sleep(0.1)
        return 0

    def run_scenario(self, scenario: Scenario, index: int, total: int) -> Dict:
        """Run a single scenario and measure detection performance."""

        config = Config()
        config.target_directory = self.target_dir
        config.backup_dir = os.path.join(self.backup_dir, f"test_{index}")
        config.window_seconds = 2.0
        config.event_threshold = 5
        config.adaptive_enabled = False
        config.integrity_enabled = False
        config.backup_enabled = True
        config.alert_threshold_low = 30.0
        config.alert_threshold_medium = 50.0
        config.alert_threshold_critical = 70.0

        os.makedirs(config.target_directory, exist_ok=True)
        os.makedirs(config.backup_dir, exist_ok=True)

        handler = RansomGuardHandler(config)
        observer = Observer()
        observer.schedule(handler, path=config.target_directory, recursive=True)
        observer.start()

        time.sleep(1.0)

        try:
            scenario.setup(self.target_dir)
            scenario.execute(self.target_dir)

            time.sleep(3.0)

            stats = handler.get_stats()
            scenario.detected = stats["alert_triggered"]
            scenario.detection_delay = stats["scoring_total"]
            scenario.score = stats["scoring_total"]
            scenario.details = f"Score: {stats['scoring_total']:.0f}/100 | Signals: {', '.join(stats['scoring_signals']) if stats['scoring_signals'] else 'none'}"

            result = {
                "scenario": scenario.name,
                "description": scenario.description,
                "weight": scenario.weight,
                "events_created": scenario.events_created,
                "detected": scenario.detected,
                "detection_score": stats["scoring_total"],
                "alert_level": stats["alert_level"],
                "signals": stats["scoring_signals"],
                "backups": stats["backups_count"],
                "max_entropy": stats["max_entropy"],
                "details": scenario.details,
            }

            if "NORMAL" in scenario.name.upper():
                if scenario.detected:
                    result["penalty"] = 30.0
                    result["details"] += " | ⚠ FALSE POSITIVE! (penalty applied)"
                else:
                    result["penalty"] = 0.0
                    result["details"] += " | ✓ Correctly ignored"

        finally:
            observer.stop()
            observer.join()

        return result

    def cleanup(self):
        """Remove temporary directories."""
        import shutil
        for d in [self.target_dir, self.backup_dir]:
            try:
                shutil.rmtree(d, ignore_errors=True)
            except Exception:
                pass

    def evaluate(self) -> Dict:
        """Run all scenarios and compute overall score."""
        console.print("\n")
        console.print(Panel.fit(
            "[bold cyan]RansomGuard EDR - Evaluation Suite[/bold cyan]\n"
            "[dim]Testing detection capabilities against simulated attacks[/dim]",
            border_style="cyan",
        ))

        all_results = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Running evaluation scenarios...", total=len(self.scenarios))

            for i, scenario in enumerate(self.scenarios):
                progress.update(task, description=f"[cyan]Testing: {scenario.name}...")
                result = self.run_scenario(scenario, i, len(self.scenarios))
                all_results.append(result)
                progress.advance(task)

        self.cleanup()

        total_score = 0.0
        max_score = 0.0
        detections = 0
        attack_count = 0
        fp_count = 0

        for r in all_results:
            w = r["weight"]
            is_normal = "NORMAL" in r["scenario"].upper()
            if is_normal:
                if r.get("penalty", 0) > 0:
                    fp_count += 1
                    total_score -= r["penalty"]
            else:
                attack_count += 1
                max_score += w * 100
                if r["detected"]:
                    detections += 1
                    total_score += w * min(max(r["detection_score"], 0), 100)

        overall = max(0, (total_score / max_score * 100)) if max_score > 0 else 0
        normal_count = sum(1 for r in all_results if "NORMAL" in r["scenario"].upper())

        return {
            "results": all_results,
            "scenarios_tested": len(self.scenarios),
            "attack_scenarios": attack_count,
            "attacks_detected": detections,
            "false_positives": fp_count,
            "false_positive_rate": (fp_count / max(1, 1)) * 100,
            "detection_rate": (detections / max(attack_count, 1)) * 100,
            "overall_score": overall,
            "grade": self._get_grade(overall),
            "timestamp": datetime.now().isoformat(),
        }

    def _get_grade(self, score: float) -> str:
        if score >= 90: return "A+"
        elif score >= 80: return "A"
        elif score >= 70: return "B"
        elif score >= 60: return "C"
        elif score >= 50: return "D"
        else: return "F"


def print_scorecard(results: Dict):
    """Print a beautiful scorecard table."""
    console.print("\n")

    grade_color = {
        "A+": "green", "A": "green", "B": "yellow",
        "C": "yellow", "D": "red", "F": "red",
    }

    overall = results["overall_score"]
    grade = results["grade"]
    color = grade_color.get(grade, "white")

    main_table = Table(box=box.HEAVY, border_style=color, title="[bold]EVALUATION SCORECARD[/bold]", title_style=f"bold {color}")
    main_table.add_column("Scenario", style="cyan", width=22)
    main_table.add_column("Result", width=12)
    main_table.add_column("Score", justify="right", width=8)
    main_table.add_column("Signals", width=35)
    main_table.add_column("Notes", width=20)

    for r in results["results"]:
        detected = r["detected"]
        is_normal = "NORMAL" in r["scenario"].upper()

        if is_normal:
            if detected:
                result_str = "[red]⚠ FALSE POS![/]"
            else:
                result_str = "[green]✓ CORRECT[/]"
        else:
            result_str = "[green]✓ DETECTED[/]" if detected else "[red]✗ MISSED[/]"

        score = f"{r['detection_score']:.0f}" if r['detection_score'] > 0 else "-"
        signals = ", ".join(r['signals'][:3]) if r['signals'] else ("[dim]none[/]" if not is_normal else "[dim]expected[/]")
        notes = r.get("details", "")[:25]

        main_table.add_row(r["scenario"], result_str, score, signals, notes)

    main_table.add_section()
    main_table.add_row(
        "[bold]OVERALL RESULT[/bold]",
        f"[bold {color}]{grade}[/bold {color}]",
        f"[bold {color}]{overall:.1f}%[/bold {color}]",
        f"Detection Rate: {results['detection_rate']:.0f}%",
        f"FP Rate: {results['false_positive_rate']:.0f}%",
    )

    console.print(main_table)

    console.print("\n[dim]" + "─" * 70 + "[/dim]")

    summary = Text()
    if grade in ("A+", "A"):
        summary.append("  Excellent! RansomGuard EDR is performing at industry standard level.", style="green bold")
    elif grade in ("B", "C"):
        summary.append("  Good. System detects most threats but has room for optimization.", style="yellow bold")
    else:
        summary.append("  Needs improvement. Consider tuning detection parameters.", style="red bold")
    console.print(summary)

    console.print(f"\n  [dim]Tests Run: {results['scenarios_tested']} | "
                  f"Attacks: {results['attack_scenarios']} | "
                  f"Detected: {results['attacks_detected']} | "
                  f"FP: {results['false_positives']} | "
                  f"Reported: {results['timestamp']}[/dim]")
    if results['false_positives'] == 0:
        console.print("  [green]✓ Zero false positives — system is reliable[/green]")
    console.print(f"  [dim]Detection Config: Window=2s Threshold=5 Entropy=7.5[/dim]")

    _repo_root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    report_path = os.path.join(
        _repo_root,
        "reports",
        f"EVAL_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
    )
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    console.print(f"\n  [dim]Full results saved: {report_path}[/dim]")

    console.print()

    return report_path


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    console.print("[bold cyan]RansomGuard EDR Evaluation Suite[/bold cyan]")
    console.print("[dim]Testing detection vectors against simulated ransomware...[/dim]\n")

    evaluator = Evaluator()
    results = evaluator.evaluate()
    print_scorecard(results)


if __name__ == "__main__":
    main()
