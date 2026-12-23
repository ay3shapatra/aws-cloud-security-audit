import json
from pathlib import Path
import pandas as pd
import streamlit as st
import plotly.express as px

st.set_page_config(
    page_title="CloudGuard | AWS Security Audit",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.block-container {
    padding-top: 2rem;
    max-width: 1250px;
}
[data-testid="stMetric"] {
    border: 1px solid #334155;
    padding: 18px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

data = json.loads(
    Path("data/audit_summary.json").read_text()
)

before = pd.DataFrame(data["before"])
after = pd.DataFrame(data["after"])

st.sidebar.title("CloudGuard")
st.sidebar.caption("AWS Security Posture Assessment")

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Security Findings",
        "Remediation",
        "Architecture",
        "About Project"
    ]
)

st.sidebar.divider()
st.sidebar.markdown("**Audit scope**")
st.sidebar.write("AWS IAM, S3 and EC2")
st.sidebar.write("Region: Mumbai (ap-south-1)")
st.sidebar.caption("Offline audit snapshot")

before_count = int((before["flagged_items"] > 0).sum())
after_count = int((after["flagged_items"] > 0).sum())

if page == "Overview":

    st.title("🛡️ CloudGuard")
    st.subheader("AWS Cloud Security Audit Dashboard")
    st.caption(
        "Automated assessment, risk analysis and "
        "configuration remediation"
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Services Assessed", 3)
    c2.metric("Initial Flagged Rules", before_count)
    c3.metric("Final Flagged Rules", after_count)
    c4.metric("Verified Remediations", "2/3")

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Before vs After Audit")

        comparison = pd.concat([
            before.assign(Stage="Before"),
            after.assign(Stage="After")
        ])

        comparison = comparison[
            comparison["flagged_items"] > 0
        ]

        counts = comparison.groupby(
            ["service", "Stage"]
        ).size().reset_index(name="Flagged Rules")

        fig = px.bar(
            counts,
            x="service",
            y="Flagged Rules",
            color="Stage",
            barmode="group",
            color_discrete_map={
                "Before": "#ef4444",
                "After": "#22c55e"
            }
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Final Findings by Severity")

        active = after[after["flagged_items"] > 0]

        severity = active.groupby(
            "severity"
        ).size().reset_index(name="Count")

        fig = px.pie(
            severity,
            names="severity",
            values="Count",
            hole=0.55
        )

        st.plotly_chart(fig, use_container_width=True)

    st.info(
        "ScoutSuite aggregate counts may remain unchanged "
        "even when individual configurations improve. "
        "Targeted remediation is independently verified "
        "using AWS CLI."
    )

elif page == "Security Findings":

    st.title("Security Findings")

    stage = st.radio(
        "Audit snapshot",
        ["Before", "After"],
        horizontal=True
    )

    df = before.copy() if stage == "Before" else after.copy()

    services = st.multiselect(
        "Filter by AWS service",
        sorted(df["service"].unique()),
        default=sorted(df["service"].unique())
    )

    severities = st.multiselect(
        "Filter by scanner severity",
        sorted(df["severity"].unique()),
        default=sorted(df["severity"].unique())
    )

    flagged_only = st.checkbox(
        "Show flagged rules only",
        value=True
    )

    df = df[
        df["service"].isin(services) &
        df["severity"].isin(severities)
    ]

    if flagged_only:
        df = df[df["flagged_items"] > 0]

    st.metric("Matching Rules", len(df))

    st.dataframe(
        df[["service", "title", "severity", "flagged_items"]],
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Download sanitized findings",
        df.to_csv(index=False),
        "security_findings.csv",
        "text/csv"
    )

elif page == "Remediation":

    st.title("Remediation and Verification")

    evidence = pd.DataFrame([
        {
            "Service": "IAM",
            "Control": "Excessive administrative permissions",
            "Action": "Remove AdministratorAccess",
            "Evidence": "AttachedPolicies: []",
            "Status": "Verified"
        },
        {
            "Service": "S3",
            "Control": "Public access protection disabled",
            "Action": "Enable all four protections",
            "Evidence": "All four settings returned true",
            "Status": "Verified"
        },
        {
            "Service": "EC2",
            "Control": "Unrestricted SSH",
            "Action": "Remove insecure inbound access",
            "Evidence": "No public inbound IP ranges in Mumbai",
            "Status": "Current state verified"
        }
    ])

    st.dataframe(
        evidence,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("S3 Protection Improvement")

    protection = pd.DataFrame({
        "Stage": ["Before", "After"],
        "Enabled Controls": [0, 4]
    })

    st.plotly_chart(
        px.bar(
            protection,
            x="Stage",
            y="Enabled Controls",
            color="Stage",
            range_y=[0, 4],
            text_auto=True,
            color_discrete_map={
                "Before": "#ef4444",
                "After": "#22c55e"
            }
        ),
        use_container_width=True
    )

    st.subheader("Recommendations")

    st.markdown("""
    - Enforce least-privilege IAM policies.
    - Prefer temporary credentials over permanent access keys.
    - Enable S3 Block Public Access.
    - Restrict inbound network access.
    - Perform periodic cloud security assessments.
    - Review remaining findings and scanner permission errors.
    """)

    st.warning(
        "The original insecure security group was not found "
        "in Mumbai during verification. Its deletion or "
        "original region could not be independently confirmed."
    )

elif page == "Architecture":

    st.title("System Architecture")

    st.graphviz_chart("""
    digraph {
        rankdir=TB;
        node [shape=box, style=rounded];
        "AWS Sandbox" -> "IAM";
        "AWS Sandbox" -> "S3";
        "AWS Sandbox" -> "EC2 / VPC";
        "IAM" -> "ScoutSuite";
        "S3" -> "ScoutSuite";
        "EC2 / VPC" -> "ScoutSuite";
        "ScoutSuite" -> "Python Data Extraction";
        "AWS CLI Verification" -> "Remediation Evidence";
        "Python Data Extraction" -> "Sanitized Audit Data";
        "Sanitized Audit Data" -> "Streamlit Dashboard";
        "Remediation Evidence" -> "Streamlit Dashboard";
        "Streamlit Dashboard" -> "Public Deployment";
    }
    """)

    st.subheader("Security Design")

    st.write(
        "The public application consumes sanitized audit "
        "snapshots. It does not store AWS credentials or "
        "provide visitors access to the AWS environment."
    )

elif page == "About Project":

    st.title("About the Project")

    st.markdown("""
    ### AWS Cloud Security Audit and Misconfiguration Remediation

    **Developed by Ayesha Patra**

    This project demonstrates automated cloud security
    assessment and configuration verification in a
    controlled AWS sandbox.

    ### Technology Stack

    AWS IAM, S3, EC2, VPC, AWS CLI, ScoutSuite,
    Boto3, Python, Pandas, Plotly and Streamlit.

    ### Security Principles

    - Least privilege
    - Separation of duties
    - Defense in depth
    - Attack surface reduction
    - Independent security verification

    ### Limitations

    This dashboard presents historical audit snapshots,
    not continuous monitoring. Scanner findings are
    limited to the configured audit scope and available
    permissions. Flagged rules are not necessarily
    distinct exploitable vulnerabilities.
    """)

st.divider()
st.caption(
    "CloudGuard | AWS Security Audit Project | Ayesha Patra"
)
