//! DriftGuard rules engine — deterministic security rule catalog.
//!
//! Scope: Terraform rules ([`evaluate_terraform`]), IAM policy rules
//! ([`evaluate_iam`]), and Dockerfile rules ([`evaluate_dockerfile`]).
//! [`RULE_IDS`] enumerates the full 18-rule catalog.
//!
//! Findings are sorted deterministically by `(rule_id, file, line, resource)`
//! with missing file/line values sorting first.

use crate::dockerfile::DockerInstruction;
use crate::hcl::{AttributeValue, ResourceBlock};
use crate::iam::IamStatement;
use crate::model::{Finding, Severity};

/// Every rule ID in the DriftGuard catalog, in ascending order.
pub const RULE_IDS: &[&str] = &[
    "DG001", "DG002", "DG003", "DG004", "DG005", "DG006", "DG007", "DG008", "DG009", "DG010",
    "DG011", "DG012", "DG013", "DG014", "DG015", "DG016", "DG017", "DG018",
];

/// ACL values that expose an S3 bucket to the public internet.
const PUBLIC_ACL_VALUES: [&str; 2] = ["public-read", "public-read-write"];

/// CIDR that means "every IPv4 address".
const OPEN_CIDR: &str = "0.0.0.0/0";

/// Case-insensitive markers that indicate a secret embedded in `user_data`.
const SECRET_MARKERS: [&str; 5] = ["password", "secret", "token", "api_key", "private key"];

// Remediations, verbatim from the rule catalog.
const REMEDIATION_DG001: &str = "Set acl = \"private\"; use bucket policies for controlled access";
const REMEDIATION_DG002: &str = "Set publicly_accessible = false; use VPC security groups";
const REMEDIATION_INGRESS: &str = "Restrict to specific CIDR or security group reference";
const REMEDIATION_DG005: &str = "Scope Action and Resource to least privilege";
const REMEDIATION_DG008: &str = "Set encrypted = true; use KMS key";
const REMEDIATION_DG009: &str = "Set storage_encrypted = true; specify kms_key_id";
const REMEDIATION_DG010: &str = "Remove public ACL; use bucket policy";
const REMEDIATION_DG011: &str = "Restrict egress to required destinations";
const REMEDIATION_DG012: &str = "Use AWS Secrets Manager / SSM Parameter Store";
const REMEDIATION_DG016: &str = "Scope Action to required permissions";
const REMEDIATION_DG017: &str =
    "Add server_side_encryption_configuration with SSEAlgorithm = \"AES256\" or aws:kms";
const REMEDIATION_DG018: &str = "Set publicly_accessible = false";

// Dockerfile remediations, verbatim from the rule catalog.
const REMEDIATION_DG006: &str = "Add USER <nonroot> after package installs";
const REMEDIATION_DG007: &str =
    "Use COPY with --chown; inject secrets at runtime via env/secret manager";
const REMEDIATION_DG013: &str = "Use build args + runtime injection; never bake secrets";
const REMEDIATION_DG014: &str = "Pin to explicit digest or semver tag";
const REMEDIATION_DG015: &str = "Use multi-stage builds; drop privileges; clean apt cache";

/// Case-insensitive markers that flag an `ADD` source as a secret file; a
/// source ending in `.key` is also flagged.
const ADD_SECRET_MARKERS: [&str; 5] = ["secret", "id_rsa", ".pem", ".env", "token"];

/// Case-insensitive `KEY=` assignments that embed a secret in an `ENV` value.
const ENV_SECRET_KEYS: [&str; 7] = [
    "password=",
    "passwd=",
    "secret=",
    "token=",
    "api_key=",
    "apikey=",
    "access_key=",
];

/// Case-insensitive markers that flag a `RUN` as a package installation
/// (`apt-get install`, `apt install`, `apk add`, `yum install`).
const PACKAGE_INSTALL_MARKERS: [&str; 4] =
    ["apt-get install", "apt install", "apk add", "yum install"];

/// Evaluate all Terraform rules against parsed `resource`/`data` blocks.
///
/// Returns findings sorted by `(rule_id, file, line, resource)`.
pub fn evaluate_terraform(resources: &[ResourceBlock]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for block in resources {
        match block.resource_type.as_str() {
            "aws_s3_bucket" => {
                check_dg001_public_bucket(block, &mut findings);
                check_dg017_unencrypted_bucket(block, &mut findings);
            }
            "aws_s3_bucket_acl" => check_dg010_public_acl(block, &mut findings),
            "aws_db_instance" => {
                check_dg002_public_rds(block, &mut findings);
                check_dg009_unencrypted_rds(block, &mut findings);
                check_dg018_rds_public_flag(block, &mut findings);
            }
            "aws_security_group" => {
                check_dg003_ssh_ingress(block, &mut findings);
                check_dg004_rdp_ingress(block, &mut findings);
                check_dg011_open_egress(block, &mut findings);
            }
            "aws_ebs_volume" => check_dg008_ebs_volume(block, &mut findings),
            "aws_instance" => {
                check_dg008_instance_ebs(block, &mut findings);
                check_dg012_user_data_secrets(block, &mut findings);
            }
            "aws_launch_template" => check_dg012_user_data_secrets(block, &mut findings),
            _ => {}
        }
    }
    sort_findings(&mut findings);
    findings
}

/// Build a finding anchored to a Terraform resource block.
fn tf_finding(
    block: &ResourceBlock,
    rule_id: &str,
    severity: Severity,
    message: String,
    remediation: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        message,
        resource: block.address.as_ref().to_string(),
        file: Some(block.location.file.clone()),
        line: Some(block.location.line),
        remediation: remediation.to_string(),
    }
}

/// DG001 - Public S3 Bucket: public `acl`, or a `grant` to AllUsers.
fn check_dg001_public_bucket(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if let Some(acl) = block.attributes.get("acl").and_then(as_str_value) {
        if PUBLIC_ACL_VALUES.contains(&acl) {
            out.push(tf_finding(
                block,
                "DG001",
                Severity::High,
                format!("S3 bucket {} has {acl} ACL", block.address),
                REMEDIATION_DG001,
            ));
        }
    }
    let Some(grants) = block.attributes.get("grant") else {
        return;
    };
    for grant in block_entries(grants) {
        let Some(uri) = map_get(grant, "uri").and_then(as_str_value) else {
            continue;
        };
        if uri.contains("AllUsers") {
            out.push(tf_finding(
                block,
                "DG001",
                Severity::High,
                format!("S3 bucket {} grants access to AllUsers", block.address),
                REMEDIATION_DG001,
            ));
        }
    }
}

/// DG017 - Unencrypted S3 Bucket: no `server_side_encryption_configuration`.
fn check_dg017_unencrypted_bucket(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if block
        .attributes
        .contains_key("server_side_encryption_configuration")
    {
        return;
    }
    out.push(tf_finding(
        block,
        "DG017",
        Severity::Medium,
        format!(
            "S3 bucket {} has no server-side encryption configuration",
            block.address
        ),
        REMEDIATION_DG017,
    ));
}

/// DG010 - Public ACL on an `aws_s3_bucket_acl` resource.
fn check_dg010_public_acl(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if let Some(acl) = block.attributes.get("acl").and_then(as_str_value) {
        if PUBLIC_ACL_VALUES.contains(&acl) {
            out.push(tf_finding(
                block,
                "DG010",
                Severity::High,
                format!("S3 bucket ACL {} has {acl} ACL", block.address),
                REMEDIATION_DG010,
            ));
        }
    }
}

/// DG002 - Public RDS Instance: `publicly_accessible = true`.
fn check_dg002_public_rds(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if !is_flag_true(block.attributes.get("publicly_accessible")) {
        return;
    }
    out.push(tf_finding(
        block,
        "DG002",
        Severity::High,
        format!("RDS instance {} is publicly accessible", block.address),
        REMEDIATION_DG002,
    ));
}

/// DG009 - Unencrypted RDS Instance: `storage_encrypted` is not true.
fn check_dg009_unencrypted_rds(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if is_flag_true(block.attributes.get("storage_encrypted")) {
        return;
    }
    out.push(tf_finding(
        block,
        "DG009",
        Severity::Medium,
        format!(
            "RDS instance {} does not have storage encryption enabled",
            block.address
        ),
        REMEDIATION_DG009,
    ));
}

/// DG018 - RDS Publicly Accessible Flag (distinct ID from DG002).
fn check_dg018_rds_public_flag(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if !is_flag_true(block.attributes.get("publicly_accessible")) {
        return;
    }
    out.push(tf_finding(
        block,
        "DG018",
        Severity::High,
        format!(
            "RDS instance {} has publicly_accessible enabled",
            block.address
        ),
        REMEDIATION_DG018,
    ));
}

/// DG003 / DG004 - SSH (22) / RDP (3389) ingress open to 0.0.0.0/0 over TCP.
fn check_ingress_open_port(
    block: &ResourceBlock,
    out: &mut Vec<Finding>,
    port: f64,
    rule_id: &str,
    service: &str,
) {
    let Some(ingress) = block.attributes.get("ingress") else {
        return;
    };
    for entry in block_entries(ingress) {
        if map_get(entry, "from_port").and_then(as_port) != Some(port) {
            continue;
        }
        if map_get(entry, "to_port").and_then(as_port) != Some(port) {
            continue;
        }
        let is_tcp = map_get(entry, "protocol")
            .and_then(as_str_value)
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("tcp"));
        if !is_tcp {
            continue;
        }
        if !map_get(entry, "cidr_blocks").is_some_and(contains_open_cidr) {
            continue;
        }
        out.push(tf_finding(
            block,
            rule_id,
            Severity::Critical,
            format!(
                "Security group {} allows {service} (port {port}) ingress from {OPEN_CIDR}",
                block.address
            ),
            REMEDIATION_INGRESS,
        ));
    }
}

/// DG003 - SSH Ingress 0.0.0.0/0 (port 22/tcp).
fn check_dg003_ssh_ingress(block: &ResourceBlock, out: &mut Vec<Finding>) {
    check_ingress_open_port(block, out, 22.0, "DG003", "SSH");
}

/// DG004 - RDP Ingress 0.0.0.0/0 (port 3389/tcp).
fn check_dg004_rdp_ingress(block: &ResourceBlock, out: &mut Vec<Finding>) {
    check_ingress_open_port(block, out, 3389.0, "DG004", "RDP");
}

/// DG011 - Open Egress: egress to 0.0.0.0/0 unless protocol is "-1".
fn check_dg011_open_egress(block: &ResourceBlock, out: &mut Vec<Finding>) {
    let Some(egress) = block.attributes.get("egress") else {
        return;
    };
    for entry in block_entries(egress) {
        if !map_get(entry, "cidr_blocks").is_some_and(contains_open_cidr) {
            continue;
        }
        let all_traffic = map_get(entry, "protocol")
            .and_then(as_str_value)
            .is_some_and(|protocol| protocol == "-1");
        if all_traffic {
            continue;
        }
        out.push(tf_finding(
            block,
            "DG011",
            Severity::Medium,
            format!(
                "Security group {} allows unrestricted egress to {OPEN_CIDR}",
                block.address
            ),
            REMEDIATION_DG011,
        ));
    }
}

/// DG008 - Unencrypted standalone EBS volume (`encrypted` is not true).
fn check_dg008_ebs_volume(block: &ResourceBlock, out: &mut Vec<Finding>) {
    if is_flag_true(block.attributes.get("encrypted")) {
        return;
    }
    out.push(tf_finding(
        block,
        "DG008",
        Severity::Medium,
        format!("EBS volume {} is not encrypted", block.address),
        REMEDIATION_DG008,
    ));
}

/// DG008 - `aws_instance` `ebs_block_device` without `encrypted = true`.
fn check_dg008_instance_ebs(block: &ResourceBlock, out: &mut Vec<Finding>) {
    let Some(devices) = block.attributes.get("ebs_block_device") else {
        return;
    };
    for device in block_entries(devices) {
        if is_flag_true(map_get(device, "encrypted")) {
            continue;
        }
        out.push(tf_finding(
            block,
            "DG008",
            Severity::Medium,
            format!("ebs_block_device on {} is not encrypted", block.address),
            REMEDIATION_DG008,
        ));
    }
}

/// DG012 - Secrets in `user_data` (password/secret/token/api_key/PRIVATE KEY,
/// case-insensitive).
fn check_dg012_user_data_secrets(block: &ResourceBlock, out: &mut Vec<Finding>) {
    let Some(user_data) = block.attributes.get("user_data") else {
        return;
    };
    let Some(text) = raw_text(user_data) else {
        return;
    };
    let lowered = text.to_ascii_lowercase();
    if !SECRET_MARKERS.iter().any(|marker| lowered.contains(marker)) {
        return;
    }
    out.push(tf_finding(
        block,
        "DG012",
        Severity::Critical,
        format!("user_data on {} contains an embedded secret", block.address),
        REMEDIATION_DG012,
    ));
}

/// Evaluate IAM rules (DG005, DG016) against parsed policy statements.
///
/// IAM JSON carries no line information, so findings carry `file` and
/// `line: None`; the `resource` field identifies the statement by its `Sid`
/// or by its positional label (`Statement[0]`).
pub fn evaluate_iam(statements: &[IamStatement], file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (index, statement) in statements.iter().enumerate() {
        if !statement.effect.eq_ignore_ascii_case("allow") {
            continue;
        }
        let action_wildcard = statement.actions.iter().any(|action| action == "*");
        if !action_wildcard {
            continue;
        }
        let resource_wildcard = statement.resources.iter().any(|resource| resource == "*");
        let label = statement_label(statement, index);
        if resource_wildcard {
            findings.push(iam_finding(
                "DG005",
                Severity::Critical,
                format!("IAM statement {label} allows wildcard action on all resources"),
                label,
                file,
                REMEDIATION_DG005,
            ));
        } else {
            findings.push(iam_finding(
                "DG016",
                Severity::High,
                format!("IAM statement {label} allows wildcard action on scoped resources"),
                label,
                file,
                REMEDIATION_DG016,
            ));
        }
    }
    sort_findings(&mut findings);
    findings
}

/// Build a finding for an IAM statement (no line information available).
fn iam_finding(
    rule_id: &str,
    severity: Severity,
    message: String,
    resource: String,
    file: &str,
    remediation: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        message,
        resource,
        file: Some(file.to_string()),
        line: None,
        remediation: remediation.to_string(),
    }
}

/// Stable label for a statement: its `Sid`, else its positional index.
fn statement_label(statement: &IamStatement, index: usize) -> String {
    match &statement.sid {
        Some(sid) => sid.clone(),
        None => format!("Statement[{index}]"),
    }
}

// ---------------------------------------------------------------------------
// Dockerfile rules (DG006, DG007, DG013-DG015).
// ---------------------------------------------------------------------------

/// Evaluate all Dockerfile rules against parsed instructions.
///
/// Returns findings sorted by `(rule_id, file, line, resource)`.
pub fn evaluate_dockerfile(instructions: &[DockerInstruction], file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    check_dg006_user_root(instructions, file, &mut findings);
    check_dg007_add_secrets(instructions, file, &mut findings);
    check_dg013_env_secrets(instructions, file, &mut findings);
    check_dg014_latest_tag(instructions, file, &mut findings);
    check_dg015_privileged(instructions, file, &mut findings);
    sort_findings(&mut findings);
    findings
}

/// Build a finding anchored to a Dockerfile instruction; the resource is the
/// Dockerfile itself (`dockerfile:<file>`).
fn docker_finding(
    instruction: &DockerInstruction,
    rule_id: &str,
    severity: Severity,
    message: String,
    file: &str,
    remediation: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        message,
        resource: format!("dockerfile:{file}"),
        file: Some(file.to_string()),
        line: Some(instruction.line),
        remediation: remediation.to_string(),
    }
}

/// DG006 - Docker USER root: every explicit `USER root`/`USER 0` is flagged;
/// a Dockerfile with instructions but no `USER` at all runs as implicit root
/// and is flagged once at its first instruction.
fn check_dg006_user_root(instructions: &[DockerInstruction], file: &str, out: &mut Vec<Finding>) {
    let mut saw_user = false;
    for instruction in instructions {
        if instruction.instruction != "USER" {
            continue;
        }
        saw_user = true;
        if !is_root_user(&instruction.args) {
            continue;
        }
        out.push(docker_finding(
            instruction,
            "DG006",
            Severity::High,
            format!(
                "USER {} at line {} runs the image as root",
                instruction.args.trim(),
                instruction.line
            ),
            file,
            REMEDIATION_DG006,
        ));
    }
    if saw_user {
        return;
    }
    let Some(first) = instructions.first() else {
        return;
    };
    out.push(docker_finding(
        first,
        "DG006",
        Severity::High,
        format!(
            "No USER instruction: image implicitly runs as root (first instruction at line {})",
            first.line
        ),
        file,
        REMEDIATION_DG006,
    ));
}

/// DG007 - Docker ADD Secrets: an `ADD` whose build-context sources look like
/// secret files. `COPY` is out of scope and remote (`http://`/`https://`)
/// sources are not build-context files. One finding per `ADD` instruction.
fn check_dg007_add_secrets(instructions: &[DockerInstruction], file: &str, out: &mut Vec<Finding>) {
    for instruction in instructions {
        if instruction.instruction != "ADD" {
            continue;
        }
        let tokens: Vec<&str> = instruction.args.split_whitespace().collect();
        // Everything before the final token is a source; a one-token `ADD`
        // has no destination, so that token is treated as the source.
        let source_end = if tokens.len() > 1 {
            tokens.len() - 1
        } else {
            tokens.len()
        };
        for source in &tokens[..source_end] {
            if is_remote_url(source) || !is_secret_like_path(source) {
                continue;
            }
            out.push(docker_finding(
                instruction,
                "DG007",
                Severity::High,
                format!(
                    "ADD {source} at line {} copies a likely secret into the image",
                    instruction.line
                ),
                file,
                REMEDIATION_DG007,
            ));
            break;
        }
    }
}

/// DG013 - Secrets in ENV: an `ENV` instruction whose assignments name a
/// secret-like key (`password=`, `token=`, ...), case-insensitive.
fn check_dg013_env_secrets(instructions: &[DockerInstruction], file: &str, out: &mut Vec<Finding>) {
    for instruction in instructions {
        if instruction.instruction != "ENV" {
            continue;
        }
        let lowered = instruction.args.to_ascii_lowercase();
        if !ENV_SECRET_KEYS.iter().any(|key| lowered.contains(key)) {
            continue;
        }
        out.push(docker_finding(
            instruction,
            "DG013",
            Severity::High,
            format!(
                "ENV at line {} embeds a secret-like variable in the image",
                instruction.line
            ),
            file,
            REMEDIATION_DG013,
        ));
    }
}

/// DG014 - Latest Image Tag: a `FROM` pinned to `:latest` or with no tag at
/// all (implicit latest). Digest-pinned references are immutable, and the
/// empty `scratch` base is not a mutable registry image, so both are exempt
/// (this exemption for `scratch` is a documented choice).
fn check_dg014_latest_tag(instructions: &[DockerInstruction], file: &str, out: &mut Vec<Finding>) {
    for instruction in instructions {
        if instruction.instruction != "FROM" {
            continue;
        }
        let Some(image) = from_image_ref(&instruction.args) else {
            continue;
        };
        if image.eq_ignore_ascii_case("scratch") || image.contains('@') {
            continue;
        }
        // Compare against the last path segment so a registry port
        // (`registry:5000/image`) is not mistaken for a tag.
        let last_segment = image.rsplit('/').next().unwrap_or(image);
        let Some((_, tag)) = last_segment.split_once(':') else {
            out.push(docker_finding(
                instruction,
                "DG014",
                Severity::Medium,
                format!(
                    "FROM {image} at line {} has no explicit image tag (implicit latest)",
                    instruction.line
                ),
                file,
                REMEDIATION_DG014,
            ));
            continue;
        };
        if !tag.eq_ignore_ascii_case("latest") {
            continue;
        }
        out.push(docker_finding(
            instruction,
            "DG014",
            Severity::Medium,
            format!(
                "FROM {image} at line {} uses the mutable 'latest' tag",
                instruction.line
            ),
            file,
            REMEDIATION_DG014,
        ));
    }
}

/// DG015 - Privileged Dockerfile Patterns: a `RUN` that installs packages
/// while the effective user is root, with no later `USER` dropping to a
/// non-root user. Implicit root (no `USER` yet) counts as running as root.
fn check_dg015_privileged(instructions: &[DockerInstruction], file: &str, out: &mut Vec<Finding>) {
    let mut effective_user_root = true;
    for instruction in instructions {
        if instruction.instruction == "USER" {
            effective_user_root = is_root_user(&instruction.args);
            continue;
        }
        if instruction.instruction != "RUN" || !effective_user_root {
            continue;
        }
        let lowered = instruction.args.to_ascii_lowercase();
        if !PACKAGE_INSTALL_MARKERS
            .iter()
            .any(|marker| lowered.contains(marker))
        {
            continue;
        }
        if drops_privileges_after(instructions, instruction.line) {
            continue;
        }
        out.push(docker_finding(
            instruction,
            "DG015",
            Severity::Medium,
            format!(
                "RUN at line {} installs packages as root without dropping privileges",
                instruction.line
            ),
            file,
            REMEDIATION_DG015,
        ));
    }
}

/// Whether a `USER` argument names root (`root` or `0`, optionally with a
/// `:group` suffix).
fn is_root_user(args: &str) -> bool {
    let user = args.trim().split(':').next().unwrap_or("");
    user.eq_ignore_ascii_case("root") || user == "0"
}

/// Whether a build-context path looks like a secret file (case-insensitive).
fn is_secret_like_path(source: &str) -> bool {
    let lowered = source.to_ascii_lowercase();
    ADD_SECRET_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
        || lowered.ends_with(".key")
}

/// Whether a source is a remote URL rather than a build-context file.
fn is_remote_url(source: &str) -> bool {
    source.starts_with("http://") || source.starts_with("https://")
}

/// The image reference from `FROM` args: skips `--flag` options and takes the
/// first remaining token (the optional `AS <name>` stage alias comes later).
fn from_image_ref(args: &str) -> Option<&str> {
    args.split_whitespace()
        .find(|token| !token.starts_with("--"))
}

/// Whether any `USER` instruction after `line` switches to a non-root user.
fn drops_privileges_after(instructions: &[DockerInstruction], line: u32) -> bool {
    instructions.iter().any(|instruction| {
        instruction.line > line
            && instruction.instruction == "USER"
            && !is_root_user(&instruction.args)
    })
}

/// Sort findings by `(rule_id, file, line, resource)`; missing file/line sort
/// first (`unwrap_or_default` semantics, fully deterministic).
fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| {
                a.file
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.file.as_deref().unwrap_or(""))
            })
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.resource.cmp(&b.resource))
    });
}

// ---------------------------------------------------------------------------
// Attribute helpers (`AttributeValue` exposes no methods of its own).
// ---------------------------------------------------------------------------

/// String content of a plain (non-interpolated) string value.
fn as_str_value(value: &AttributeValue) -> Option<&str> {
    match value {
        AttributeValue::String(s) => Some(s),
        _ => None,
    }
}

/// Raw text of a string or opaque (interpolated/expression) value.
fn raw_text(value: &AttributeValue) -> Option<&str> {
    match value {
        AttributeValue::String(s) | AttributeValue::Opaque(s) => Some(s),
        _ => None,
    }
}

/// Boolean content of a bool literal, or of a `"true"`/`"false"` string.
fn as_bool_value(value: &AttributeValue) -> Option<bool> {
    match value {
        AttributeValue::Bool(b) => Some(*b),
        AttributeValue::String(s) | AttributeValue::Opaque(s) => {
            match s.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Numeric content of a number literal or numeric string (for ports).
fn as_port(value: &AttributeValue) -> Option<f64> {
    match value {
        AttributeValue::Number(n) => Some(*n),
        AttributeValue::String(s) | AttributeValue::Opaque(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// True only when the attribute is present and explicitly `true`.
fn is_flag_true(value: Option<&AttributeValue>) -> bool {
    value.and_then(as_bool_value) == Some(true)
}

/// Look up `key` in a map value.
fn map_get<'a>(value: &'a AttributeValue, key: &str) -> Option<&'a AttributeValue> {
    match value {
        AttributeValue::Map(entries) => entries.get(key),
        _ => None,
    }
}

/// Entries of a nested block value: a single map, or a list of maps.
fn block_entries(value: &AttributeValue) -> Vec<&AttributeValue> {
    match value {
        AttributeValue::Map(_) => vec![value],
        AttributeValue::List(items) => items.iter().collect(),
        _ => Vec::new(),
    }
}

/// Flatten scalar values (strings, numbers, bools) out of a value tree.
fn strings_in(value: &AttributeValue, out: &mut Vec<String>) {
    match value {
        AttributeValue::String(s) | AttributeValue::Opaque(s) => out.push(s.clone()),
        AttributeValue::Number(n) => out.push(n.to_string()),
        AttributeValue::Bool(b) => out.push(b.to_string()),
        AttributeValue::List(items) => {
            for item in items {
                strings_in(item, out);
            }
        }
        AttributeValue::Map(_) => {}
    }
}

/// Whether the value contains `0.0.0.0/0` among its strings.
fn contains_open_cidr(value: &AttributeValue) -> bool {
    let mut strings = Vec::new();
    strings_in(value, &mut strings);
    strings.iter().any(|s| s.trim() == OPEN_CIDR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dockerfile::parse_dockerfile;
    use crate::hcl::parse_hcl;
    use crate::iam::parse_iam_policy;

    /// Parse a fixture and run the Terraform evaluator on it.
    fn eval_tf(input: &str) -> Vec<Finding> {
        let doc = parse_hcl(input, "main.tf").expect("fixture must parse");
        evaluate_terraform(&doc.resources)
    }

    /// Parse a Dockerfile fixture and run the Docker evaluator on it.
    fn eval_docker(input: &str) -> Vec<Finding> {
        let doc = parse_dockerfile(input, "Dockerfile").expect("fixture must parse");
        evaluate_dockerfile(&doc.instructions, "Dockerfile")
    }

    /// All findings carrying `rule_id`, in output order.
    fn with_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
        findings
            .iter()
            .filter(|finding| finding.rule_id == rule_id)
            .collect()
    }

    #[test]
    fn dg001_public_s3_bucket_acl() {
        let findings = eval_tf(
            r#"resource "aws_s3_bucket" "b" {
  acl = "public-read"
}"#,
        );
        let hits = with_rule(&findings, "DG001");
        assert_eq!(hits.len(), 1);
        let finding = hits[0];
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.resource, "aws_s3_bucket.b");
        assert_eq!(finding.file.as_deref(), Some("main.tf"));
        assert_eq!(finding.line, Some(1));
    }

    #[test]
    fn dg001_public_s3_bucket_grant() {
        let findings = eval_tf(
            r#"resource "aws_s3_bucket" "g" {
  grant {
    uri = "http://acs.amazonaws.com/groups/global/AllUsers"
  }
}"#,
        );
        let hits = with_rule(&findings, "DG001");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].resource, "aws_s3_bucket.g");
    }

    #[test]
    fn dg002_public_rds() {
        let findings = eval_tf(
            r#"resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = true
}"#,
        );
        let hits = with_rule(&findings, "DG002");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].resource, "aws_db_instance.db");
        assert_eq!(hits[0].line, Some(1));
    }

    #[test]
    fn dg003_ssh_ingress_zero() {
        let findings = eval_tf(
            r#"resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}"#,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG003");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].resource, "aws_security_group.sg");
    }

    #[test]
    fn dg004_rdp_ingress_zero() {
        let findings = eval_tf(
            r#"resource "aws_security_group" "sg" {
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}"#,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG004");
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn dg005_iam_wildcard_action_resource() {
        let input = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;
        let doc = parse_iam_policy(input, "policy.json").expect("policy must parse");
        let findings = evaluate_iam(&doc.statements, "policy.json");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG005");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].file.as_deref(), Some("policy.json"));
        assert_eq!(findings[0].line, None);
        assert_eq!(findings[0].resource, "Statement[0]");
    }

    #[test]
    fn dg008_unencrypted_ebs() {
        let findings = eval_tf(
            r#"resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 100
}"#,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG008");
        assert_eq!(findings[0].severity, Severity::Medium);

        let encrypted = eval_tf(
            r#"resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
}"#,
        );
        assert!(encrypted.is_empty());

        let instance = eval_tf(
            r#"resource "aws_instance" "i" {
  ami = "ami-0123456789abcdef0"
  ebs_block_device {
    device_name = "/dev/sda1"
  }
}"#,
        );
        let hits = with_rule(&instance, "DG008");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].resource, "aws_instance.i");
    }

    #[test]
    fn dg009_unencrypted_rds() {
        let findings = eval_tf(
            r#"resource "aws_db_instance" "db" {
  publicly_accessible = false
}"#,
        );
        let hits = with_rule(&findings, "DG009");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
        assert!(with_rule(&findings, "DG002").is_empty());
        assert!(with_rule(&findings, "DG018").is_empty());
    }

    #[test]
    fn dg010_public_s3_acl_resource() {
        let findings = eval_tf(
            r#"resource "aws_s3_bucket_acl" "acl" {
  bucket = aws_s3_bucket.b.id
  acl    = "public-read"
}"#,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG010");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].resource, "aws_s3_bucket_acl.acl");
    }

    #[test]
    fn dg011_open_egress() {
        let open = eval_tf(
            r#"resource "aws_security_group" "sg" {
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}"#,
        );
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].rule_id, "DG011");
        assert_eq!(open[0].severity, Severity::Medium);

        let all_traffic = eval_tf(
            r#"resource "aws_security_group" "sg" {
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}"#,
        );
        assert!(
            all_traffic.is_empty(),
            "protocol \"-1\" must not trigger DG011"
        );
    }

    #[test]
    fn dg012_secrets_in_userdata() {
        let findings = eval_tf(
            r#"resource "aws_instance" "i" {
  ami = "ami-0123456789abcdef0"
  user_data = <<-EOF
    #!/bin/bash
    export password=secret123
  EOF
}"#,
        );
        let hits = with_rule(&findings, "DG012");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Critical);
        assert_eq!(hits[0].resource, "aws_instance.i");

        let template = eval_tf(
            r#"resource "aws_launch_template" "lt" {
  user_data = "token=abcdef123456"
}"#,
        );
        let hits = with_rule(&template, "DG012");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].resource, "aws_launch_template.lt");
    }

    #[test]
    fn dg016_iam_action_star_resource_scoped() {
        let input = r#"{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["*"],"Resource":["arn:aws:s3:::bucket"]},
        {"Effect":"Deny","Action":["*"],"Resource":["*"]}
    ]}"#;
        let doc = parse_iam_policy(input, "policy.json").expect("policy must parse");
        let findings = evaluate_iam(&doc.statements, "policy.json");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG016");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(with_rule(&findings, "DG005").is_empty());
    }

    #[test]
    fn dg017_unencrypted_s3_bucket() {
        let findings = eval_tf(
            r#"resource "aws_s3_bucket" "b" {
  bucket = "app-data"
  acl    = "private"
}"#,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "DG017");
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn dg018_rds_public_flag() {
        let findings = eval_tf(
            r#"resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = true
}"#,
        );
        let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rule_ids, vec!["DG002", "DG018"]);
        let hits = with_rule(&findings, "DG018");
        assert_eq!(hits[0].severity, Severity::High);
    }

    #[test]
    fn public_unencrypted_rds_yields_dg002_dg009_dg018() {
        let findings = eval_tf(
            r#"resource "aws_db_instance" "db" {
  publicly_accessible = true
}"#,
        );
        let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rule_ids, vec!["DG002", "DG009", "DG018"]);
    }

    #[test]
    fn findings_sorted_by_rule_id_then_file_then_line() {
        assert_eq!(RULE_IDS.len(), 18);

        let doc_b = parse_hcl(
            r#"resource "aws_db_instance" "db" {
  publicly_accessible = true
}"#,
            "b.tf",
        )
        .expect("fixture must parse");
        let doc_a = parse_hcl(
            r#"resource "aws_s3_bucket" "z" {
  acl = "public-read"
}"#,
            "a.tf",
        )
        .expect("fixture must parse");

        // Feed the later file's resources first so production order differs
        // from the required output order.
        let mut resources = doc_b.resources.clone();
        resources.extend(doc_a.resources.clone());
        let findings = evaluate_terraform(&resources);

        let keys: Vec<(&str, &str, u32)> = findings
            .iter()
            .map(|f| {
                (
                    f.rule_id.as_str(),
                    f.file.as_deref().unwrap_or(""),
                    f.line.unwrap_or(0),
                )
            })
            .collect();
        assert_eq!(
            keys,
            vec![
                ("DG001", "a.tf", 1),
                ("DG002", "b.tf", 1),
                ("DG009", "b.tf", 1),
                ("DG017", "a.tf", 1),
                ("DG018", "b.tf", 1),
            ]
        );
    }

    #[test]
    fn clean_resources_produce_no_findings() {
        let tf = r#"resource "aws_s3_bucket" "safe" {
  bucket = "safe-bucket"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_db_instance" "safe" {
  publicly_accessible = false
  storage_encrypted   = true
}

resource "aws_security_group" "safe" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_ebs_volume" "safe" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
}

resource "aws_instance" "safe" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  user_data = <<-EOF
    #!/bin/bash
    systemctl start app
  EOF
}"#;
        let doc = parse_hcl(tf, "main.tf").expect("fixture must parse");
        assert!(evaluate_terraform(&doc.resources).is_empty());

        let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}"#;
        let iam_doc = parse_iam_policy(policy, "policy.json").expect("policy must parse");
        assert!(evaluate_iam(&iam_doc.statements, "policy.json").is_empty());
    }

    #[test]
    fn dg006_docker_user_root() {
        let findings = eval_docker("FROM ubuntu:20.04\nUSER root\nCMD [\"bash\"]");
        let hits = with_rule(&findings, "DG006");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].line, Some(2));
        assert_eq!(hits[0].file.as_deref(), Some("Dockerfile"));
        assert_eq!(hits[0].resource, "dockerfile:Dockerfile");
        assert!(hits[0].message.contains("USER root"));
        assert!(hits[0].message.contains("line 2"));

        // `USER 0` is the numeric form of root.
        let numeric = eval_docker("FROM ubuntu:20.04\nUSER 0\nCMD [\"bash\"]");
        assert_eq!(with_rule(&numeric, "DG006").len(), 1);
    }

    #[test]
    fn dg006_implicit_root_no_user_instruction() {
        let findings = eval_docker("FROM ubuntu:20.04\nRUN apt-get update");
        let hits = with_rule(&findings, "DG006");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        // Implicit root is flagged at the first instruction's line.
        assert_eq!(hits[0].line, Some(1));
        assert!(hits[0].message.contains("implicitly"));
    }

    #[test]
    fn dg006_no_finding_when_nonroot_user() {
        let findings = eval_docker("FROM ubuntu:20.04\nUSER appuser");
        assert!(findings.is_empty());
    }

    #[test]
    fn dg007_docker_add_secrets() {
        let findings = eval_docker("FROM alpine\nADD id_rsa /root/.ssh/");
        let hits = with_rule(&findings, "DG007");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].line, Some(2));
        assert_eq!(hits[0].resource, "dockerfile:Dockerfile");
        assert!(hits[0].message.contains("ADD"));
        assert!(hits[0].message.contains("id_rsa"));

        // COPY is out of scope for DG007.
        let copy = eval_docker("FROM alpine:3.19\nCOPY id_rsa /root/.ssh/");
        assert!(with_rule(&copy, "DG007").is_empty());

        // Remote URLs are not build-context files.
        let remote = eval_docker("FROM alpine:3.19\nADD https://example.com/x /dest");
        assert!(with_rule(&remote, "DG007").is_empty());
    }

    #[test]
    fn dg013_secrets_in_env() {
        let findings = eval_docker("FROM alpine\nENV PASSWORD=secret123");
        let hits = with_rule(&findings, "DG013");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].line, Some(2));
        assert_eq!(hits[0].resource, "dockerfile:Dockerfile");

        // Benign variables do not trigger DG013.
        let benign = eval_docker("FROM alpine:3.19\nENV FOO=bar");
        assert!(with_rule(&benign, "DG013").is_empty());
    }

    #[test]
    fn dg014_latest_image_tag() {
        // Explicit `:latest` tag.
        let latest = eval_docker("FROM ubuntu:latest");
        let hits = with_rule(&latest, "DG014");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
        assert_eq!(hits[0].line, Some(1));

        // No tag at all (implicit latest).
        let untagged = eval_docker("FROM nginx");
        let hits = with_rule(&untagged, "DG014");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);

        // Pinned semver tag: no finding.
        let pinned = eval_docker("FROM ubuntu:20.04");
        assert!(with_rule(&pinned, "DG014").is_empty());

        // Digest-pinned reference: no finding.
        let digest = eval_docker("FROM nginx@sha256:aaaa");
        assert!(with_rule(&digest, "DG014").is_empty());

        // `scratch` is the empty base, not a mutable registry image: no
        // finding (documented choice).
        let scratch = eval_docker("FROM scratch");
        assert!(with_rule(&scratch, "DG014").is_empty());
    }

    #[test]
    fn dg015_privileged_patterns() {
        // Root installs packages and privileges are never dropped.
        let findings = eval_docker("FROM ubuntu:20.04\nUSER root\nRUN apt-get install -y curl");
        let hits = with_rule(&findings, "DG015");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Medium);
        assert_eq!(hits[0].line, Some(3));

        // Privileges dropped to a non-root user afterwards: no finding.
        let dropped =
            eval_docker("FROM ubuntu:20.04\nUSER root\nRUN apt-get install -y curl\nUSER appuser");
        assert!(with_rule(&dropped, "DG015").is_empty());

        // Implicit root counts as running as root (documented behavior).
        let implicit = eval_docker("FROM ubuntu:20.04\nRUN apt-get install -y curl");
        let hits = with_rule(&implicit, "DG015");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, Some(2));
    }

    #[test]
    fn docker_findings_sorted() {
        let input = "FROM alpine\nUSER root\nENV TOKEN=abc123\nADD secret.txt /app/\nRUN apk add --no-cache curl";
        let findings = eval_docker(input);
        assert!(findings.len() >= 3);
        let keys: Vec<(&str, &str, u32)> = findings
            .iter()
            .map(|f| {
                (
                    f.rule_id.as_str(),
                    f.file.as_deref().unwrap_or(""),
                    f.line.unwrap_or(0),
                )
            })
            .collect();
        assert_eq!(
            keys,
            vec![
                ("DG006", "Dockerfile", 2),
                ("DG007", "Dockerfile", 4),
                ("DG013", "Dockerfile", 3),
                ("DG014", "Dockerfile", 1),
                ("DG015", "Dockerfile", 5),
            ]
        );
    }

    #[test]
    fn all_18_rule_ids_present() {
        assert_eq!(RULE_IDS.len(), 18);
        let mut seen = std::collections::BTreeSet::new();
        for id in RULE_IDS {
            assert_eq!(id.len(), 5, "{id} must match ^DG\\d{{3}}$");
            assert!(id.starts_with("DG"), "{id} must match ^DG\\d{{3}}$");
            assert!(
                id[2..].bytes().all(|byte| byte.is_ascii_digit()),
                "{id} must match ^DG\\d{{3}}$"
            );
            seen.insert(*id);
        }
        assert_eq!(seen.len(), 18, "rule IDs must be unique");
        for number in 1..=18u32 {
            let expected = format!("DG{number:03}");
            assert!(
                RULE_IDS.contains(&expected.as_str()),
                "catalog is missing {expected}"
            );
        }
    }

    #[test]
    fn clean_dockerfile_no_findings() {
        let input = "FROM ubuntu:20.04\nRUN apt-get update && rm -rf /var/lib/apt/lists/*\nUSER appuser\nCOPY . /app";
        let findings = eval_docker(input);
        assert!(findings.is_empty());
    }
}
