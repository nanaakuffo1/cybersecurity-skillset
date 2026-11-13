"""Command line entry point.

    python -m iam_audit --evidence sample_data/2026_Q4 --config config/audit_config.yaml --out reports/sample/IAM_Access_Audit_Report.xlsx
"""
import argparse, collections

from .checks import Auditor
from .loaders import load_config, load_evidence
from .report import build


def main(argv=None):
    ap = argparse.ArgumentParser(description="Quarterly IAM access audit: Entra ID + AWS IAM evidence to an Excel report")
    ap.add_argument("--evidence", required=True, help="folder with the quarter's evidence files")
    ap.add_argument("--config", default="config/audit_config.yaml")
    ap.add_argument("--out", default="reports/IAM_Access_Audit_Report.xlsx")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    ev = load_evidence(args.evidence, cfg)
    aud = Auditor(ev, cfg).run()
    path = build(aud, cfg, args.out, args.evidence)
    c = collections.Counter(f.status for f in aud.findings)
    print(f"{len(aud.findings)} findings: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    for x in ev.aws:
        if x.missing: print(f"  warning: {x.name} missing {', '.join(x.missing)}")
    print(f"Report written to {path}")


if __name__ == "__main__":
    main()
