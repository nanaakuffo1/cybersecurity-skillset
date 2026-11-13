# Cybersecurity Skillset

A portfolio of hands-on cybersecurity, GRC, and cloud security projects. Each project lives in its own self-contained folder with its own README, code, docs, and dependencies.

## Projects

| Project | Domain | Description |
|---|---|---|
| [cloud-iam-access-audit](./cloud-iam-access-audit) | Identity & Access Management | Quarterly AWS + Microsoft Entra ID access review: evidence collection scripts, automated control checks, and an Excel audit report. |

## Repo layout

```
cybersecurity-skillset/
├── README.md                    ← this index
├── cloud-iam-access-audit/      ← one folder per project
│   ├── README.md
│   └── ...
└── <next-project>/
```

## Adding a new project

1. Create a new top-level folder in kebab-case (e.g. `vendor-risk-assessment/`).
2. Give it its own `README.md` (purpose, how to run, controls/frameworks covered) and its own `requirements.txt` or equivalent.
3. Add a `.gitignore` inside the folder if it handles evidence or client data. **Only synthetic sample data belongs in this repo.**
4. Add a row to the Projects table above.
