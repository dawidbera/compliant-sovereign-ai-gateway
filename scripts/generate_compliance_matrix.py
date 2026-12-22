"""Generate docs/compliance-matrix.md from OPA and Kyverno policy metadata."""

from pathlib import Path

from services.gateway.opa_client import build_compliance_report


def render_compliance_matrix() -> str:
    """Render a Markdown compliance matrix from live OPA and Kyverno policy files."""
    report = build_compliance_report(framework="all")
    lines = [
        "# Compliance Control Matrix",
        "",
        "> [!NOTE]",
        "> Auto-generated from `policies/opa/*.rego` and `policies/kyverno/*.yaml`.",
        "",
        f"- **Generated At (UTC):** `{report.generated_at}`",
        f"- **OPA Policies Loaded:** `{report.opa_policies_loaded}`",
        f"- **Kyverno Policies Loaded:** `{report.kyverno_policies_loaded}`",
        f"- **Control Pass Rate:** `{report.pass_rate * 100:.0f}%`",
        "",
        "| Control ID | Framework | Source | Description | Status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for ctrl in report.controls:
        lines.append(
            f"| `{ctrl.control_id}` | {ctrl.framework} | `{ctrl.source}` "
            f"| {ctrl.title} | ✅ {ctrl.status} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    """Write compliance matrix Markdown to docs/compliance-matrix.md."""
    output_path = Path("docs/compliance-matrix.md")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_compliance_matrix(), encoding="utf-8")
    print(f"Wrote {output_path}")


if __name__ == "__main__":
    main()
