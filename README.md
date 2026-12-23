# CloudGuard — AWS Cloud Security Audit

An AWS cloud security assessment and misconfiguration
remediation project developed by Ayesha Patra.

## Overview

CloudGuard combines automated ScoutSuite security
assessments with independent AWS CLI verification
and an interactive Streamlit dashboard.

## Features

- AWS IAM, S3 and EC2 security assessment
- Automated ScoutSuite scanning
- Before-and-after audit comparison
- Interactive service and severity filters
- Remediation evidence and recommendations
- Downloadable sanitized security findings

## Architecture

AWS Sandbox → ScoutSuite → Python Data Extraction
→ Sanitized Audit Data → Streamlit Dashboard

## Security Assessment

| Control | Verification |
|---|---|
| Excessive IAM permissions | AdministratorAccess removed |
| S3 public access protection | All four protections enabled |
| Unrestricted SSH | No public inbound IP ranges found in Mumbai |

## Technology Stack

AWS, AWS CLI, ScoutSuite, Boto3, Python,
Pandas, Plotly, Streamlit and GitHub.

## Run Locally

    pip install -r requirements.txt
    streamlit run app.py

## Security and Privacy

The public dashboard uses sanitized audit snapshots.
No AWS credentials or raw security reports are published.

## Limitations

The dashboard is snapshot-based, not a live AWS scanner.
Aggregate ScoutSuite findings did not demonstrate a
confirmed reduction. IAM and S3 remediations were
independently verified using AWS CLI.

The original insecure security group's deletion or
original region could not be independently confirmed.

## Author

Ayesha Patra

## Live Demo

[Launch CloudGuard Dashboard](https://cloudguard-aws-audit.streamlit.app/)
