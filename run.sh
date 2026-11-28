#!/bin/bash
# RansomGuard-EDR Quick Runner

CMD="$1"

if [ "$CMD" == "tui" ] || [ "$CMD" == "core" ]; then
    echo "🛡️ Launching RansomGuard Cyberpunk EDR Platform..."
    shift
    # Run with elevated privileges if available, or normal user
    if [ "$EUID" -eq 0 ]; then
        PYTHONPATH=src python3 -m ransomguard.core --no-priv-drop "$@"
    else
        echo "[INFO] Running as $(whoami). For kernel eBPF & hardware locks, consider: sudo ./run.sh tui"
        PYTHONPATH=src python3 -m ransomguard.core --no-priv-drop "$@"
    fi
elif [ "$CMD" == "classic" ]; then
    echo "Starting RansomGuard EDR (Classic Single-Screen)..."
    shift
    PYTHONPATH=src python3 -m ransomguard.core --classic-tui --no-priv-drop "$@"
elif [ "$CMD" == "evaluate" ]; then
    echo "Running Evaluation Suite (Fake Ransomware Decoy Test)..."
    shift
    if [ "$EUID" -eq 0 ]; then
        PYTHONPATH=src python3 scripts/evaluate.py "$@"
    else
        sudo PYTHONPATH=src python3 scripts/evaluate.py "$@"
    fi
elif [ "$CMD" == "attack" ]; then
    echo "Simulating Hacker Attack..."
    shift
    # Run as the invoking user, NOT sudo. The EDR normally runs userland and can
    # only SIGKILL processes owned by the same user; a root-owned attacker would
    # be un-killable from a normal EDR session. (For kernel prevention, run the
    # EDR itself as root: sudo ./run.sh tui)
    PYTHONPATH=src python3 scripts/simulate_attack.py "$@"
elif [ "$CMD" == "protect" ]; then
    echo "🛡️ Enabling PRODUCTION PREVENTION (CoW baseline + SIGSTOP-first + auto-heal)..."
    shift
    if [ "$EUID" -eq 0 ]; then
        PYTHONPATH=src python3 -m ransomguard.core --protect --no-priv-drop "$@"
    else
        echo "[INFO] fanotify kernel-prevention needs root. Falling back to userland mode."
        echo "[INFO] For kernel-level CoW run: sudo ./run.sh protect"
        PYTHONPATH=src python3 -m ransomguard.core --protect --no-priv-drop "$@"
    fi
elif [ "$CMD" == "verify" ]; then
    echo "Running honest prevention verification suite..."
    shift
    if [ "$EUID" -eq 0 ]; then
        PYTHONPATH=src python3 scripts/prevention_test.py "$@"
    else
        PYTHONPATH=src python3 scripts/prevention_test.py "$@"
    fi
else
    echo "Usage: ./run.sh [tui|classic|evaluate|attack|protect|verify] [options]"
    echo ""
    echo "Commands:"
    echo "  ./run.sh tui --dir /tmp/ransom_test       # Launch 5-Tab Cyberpunk Host Defense TUI"
    echo "  ./run.sh classic --dir /tmp/ransom_test   # Launch classic single-screen TUI"
    echo "  ./run.sh evaluate                         # Run automated decoy attack evaluation"
    echo "  ./run.sh attack --type rapid --dir ...    # Launch simulated ransomware encryption"
    echo "  ./run.sh attack --type mixed --dir ... --delay 0.5   # Slow down attack (0.5s/file) for real-time EDR testing"
    echo "  ./run.sh protect --dir ...                # PRODUCTION prevention (fanotify CoW + auto-heal)"
    echo "  ./run.sh verify                           # Honest prevention test (grades the EDR)"
    echo ""
    echo "Interactive TUI Keybindings:"
    echo "  [1-5] / [← / →] / [Tab] : Switch between Cockpit, Process AI, Ransom, Hardware, and Logs"
    echo "  [▲ / ▼]                 : In Logs Tab (Tab 5): Scroll up/down through history"
    echo "  [L]                     : In Logs Tab: Toggle Split View / Full Audit / Full Engine Log"
    echo "  [Home / End]            : Jump to Cockpit / Latest or Oldest logs"
    echo "  [B]                     : Instant manual backup (Snapshots clean baseline to vault)"
    echo "  [K]                     : Terminate highest-threat anomalous process"
    echo "  [R]                     : Rollback & restore files from delta backups"
    echo "  [Q]                     : Gracefully quit and export incident reports"
fi
