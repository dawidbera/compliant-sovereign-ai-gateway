Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 680
Set Padding 20
Set Theme "Catppuccin Mocha"

Type "# Sovereign AI & Vision Gateway: Policy, Privacy & Inference Demo"
Enter
Sleep 600ms

Type "opa test policies/opa -v"
Enter
Sleep 1800ms

Type "kyverno test policies/kyverno"
Enter
Sleep 2200ms

Type ".venv/bin/python benchmarks/run_benchmark.py --dry-run"
Enter
Sleep 2200ms

Type ".venv/bin/pytest -q"
Enter
Sleep 5000ms
