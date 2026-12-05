import { describe, expect, test } from "bun:test";
import {
  EMPTY_FILTER,
  filterFindings,
  locationLabel,
  sortFindings,
  type FindingSortKey,
  type SortDirection,
} from "../findings";
import type { Finding, Severity } from "../types";

let counter = 0;

function make(
  rule_id: string,
  severity: Severity,
  overrides: Partial<Finding> = {},
): Finding {
  counter += 1;
  return {
    rule_id,
    severity,
    message: `${rule_id} message`,
    resource: `resource.${counter}`,
    file: "main.tf",
    line: 1,
    remediation: "apply the documented hardening",
    ...overrides,
  };
}

const FIXTURES: Finding[] = [
  make("DG001", "High", {
    message: "Public S3 bucket",
    resource: "aws_s3_bucket.public",
    file: "s3-public.tf",
    line: 5,
    remediation: "set the bucket ACL to private",
  }),
  make("DG001", "High", {
    message: "Public S3 bucket ACL",
    resource: "aws_s3_bucket.public2",
    file: "s3-acl-public.tf",
    line: 12,
    remediation: "set the bucket ACL to private",
  }),
  make("DG003", "Critical", {
    message: "SSH ingress open to 0.0.0.0/0",
    resource: "aws_security_group.ssh",
    file: "sg-ssh-world.tf",
    line: 3,
    remediation: "restrict the ingress CIDR",
  }),
  make("DG008", "Medium", {
    message: "Unencrypted EBS volume",
    resource: "aws_ebs_volume.data",
    file: "ebs-unencrypted.tf",
    line: null,
    remediation: "enable encrypted = true",
  }),
  make("DG006", "High", {
    message: "Dockerfile runs as root",
    resource: "Dockerfile.user_root",
    file: "Dockerfile",
    line: 2,
    remediation: "add a non-root USER",
  }),
  make("DG014", "Medium", {
    message: "Latest image tag",
    resource: "Dockerfile.latest",
    file: null,
    line: null,
    remediation: "pin an immutable image digest",
  }),
];

describe("locationLabel", () => {
  test("renders file:line when both are present", () => {
    expect(locationLabel(FIXTURES[0])).toBe("s3-public.tf:5");
  });

  test("renders the file alone when the line is null", () => {
    expect(locationLabel(FIXTURES[3])).toBe("ebs-unencrypted.tf");
  });

  test("falls back to a dash when the file is null", () => {
    expect(locationLabel(FIXTURES[5])).toBe("—");
  });
});

describe("filterFindings", () => {
  test("an empty filter is the identity", () => {
    expect(filterFindings(FIXTURES, EMPTY_FILTER)).toEqual(FIXTURES);
    expect(filterFindings(FIXTURES, {})).toEqual(FIXTURES);
    expect(filterFindings(FIXTURES)).toEqual(FIXTURES);
  });

  test("the filter never mutates or reorders the input", () => {
    const before = FIXTURES.map((entry) => entry.rule_id);
    filterFindings(FIXTURES, { severities: ["High"] });
    expect(FIXTURES.map((entry) => entry.rule_id)).toEqual(before);
  });

  test("filters by severity", () => {
    expect(filterFindings(FIXTURES, { severities: ["Critical"] })).toHaveLength(1);
    expect(
      filterFindings(FIXTURES, { severities: ["High"] }).map((f) => f.rule_id),
    ).toEqual(["DG001", "DG001", "DG006"]);
    expect(
      filterFindings(FIXTURES, { severities: ["High", "Medium"] }),
    ).toHaveLength(5);
  });

  test("an empty severity list means 'all severities'", () => {
    expect(filterFindings(FIXTURES, { severities: [] })).toHaveLength(
      FIXTURES.length,
    );
    expect(filterFindings(FIXTURES, { severities: null })).toHaveLength(
      FIXTURES.length,
    );
  });

  test("filters by rule id case-insensitively", () => {
    expect(
      filterFindings(FIXTURES, { ruleId: "dg001" }).map((f) => f.rule_id),
    ).toEqual(["DG001", "DG001"]);
    // Rule matching is a substring match, so "dg0" catches every rule id.
    expect(filterFindings(FIXTURES, { ruleId: "dg0" })).toHaveLength(
      FIXTURES.length,
    );
    expect(filterFindings(FIXTURES, { ruleId: "  DG003  " })).toHaveLength(1);
    expect(filterFindings(FIXTURES, { ruleId: "dg999" })).toHaveLength(0);
  });

  test("filters by file (and file:line) case-insensitively", () => {
    // Only DG006 has a file: DG014's file is null.
    expect(filterFindings(FIXTURES, { file: "dockerfile" })).toHaveLength(1);
    expect(
      filterFindings(FIXTURES, { file: "dockerfile" }).map((f) => f.rule_id),
    ).toEqual(["DG006"]);
    expect(filterFindings(FIXTURES, { file: "S3-Public.tf:5" })).toHaveLength(1);
    expect(filterFindings(FIXTURES, { file: "Dockerfile:2" })).toHaveLength(1);
    expect(filterFindings(FIXTURES, { file: "nope.tf" })).toHaveLength(0);
  });

  test("searches free text across rule, severity, resource, file and message", () => {
    expect(filterFindings(FIXTURES, { text: "s3_bucket" })).toHaveLength(2);
    expect(filterFindings(FIXTURES, { text: "CRITICAL" })).toHaveLength(1);
    expect(filterFindings(FIXTURES, { text: "ssh-World" })).toHaveLength(1);
    expect(
      filterFindings(FIXTURES, { text: "ingress CIDR" }),
    ).toHaveLength(1); // matches the remediation text
    expect(filterFindings(FIXTURES, { text: "  ssh  " })).toHaveLength(1); // trimmed
  });

  test("combines filters with AND", () => {
    const result = filterFindings(FIXTURES, {
      severities: ["High"],
      ruleId: "dg001",
      file: "s3",
    });
    expect(result).toHaveLength(2);

    expect(
      filterFindings(FIXTURES, {
        severities: ["Medium"],
        ruleId: "dg001",
      }),
    ).toHaveLength(0);
  });

  test("conflicting filters return an empty list", () => {
    expect(
      filterFindings(FIXTURES, { severities: ["Critical"], ruleId: "DG001" }),
    ).toEqual([]);
  });
});

describe("sortFindings", () => {
  test("sorts by severity ascending (most severe first) and descending", () => {
    const asc = sortFindings(FIXTURES, "severity", "asc");
    expect(asc.map((f) => f.severity)).toEqual([
      "Critical",
      "High",
      "High",
      "High",
      "Medium",
      "Medium",
    ]);

    const desc = sortFindings(FIXTURES, "severity", "desc");
    expect(desc.map((f) => f.severity)).toEqual([
      "Medium",
      "Medium",
      "High",
      "High",
      "High",
      "Critical",
    ]);
  });

  test("defaults to ascending", () => {
    expect(sortFindings(FIXTURES, "severity")).toEqual(
      sortFindings(FIXTURES, "severity", "asc"),
    );
  });

  test("sorts by rule id", () => {
    expect(sortFindings(FIXTURES, "rule").map((f) => f.rule_id)).toEqual([
      "DG001",
      "DG001",
      "DG003",
      "DG006",
      "DG008",
      "DG014",
    ]);
  });

  test("sorts by file with null files last", () => {
    const sorted = sortFindings(FIXTURES, "file");
    const files = sorted.map((f) => f.file);
    expect(files[files.length - 1]).toBeNull();
    expect(files.slice(0, 5)).toEqual([
      "Dockerfile",
      "ebs-unencrypted.tf",
      "s3-acl-public.tf",
      "s3-public.tf",
      "sg-ssh-world.tf",
    ]);
  });

  test("sorts by resource, message and remediation", () => {
    expect(sortFindings(FIXTURES, "resource").map((f) => f.resource)).toEqual(
      [...FIXTURES.map((f) => f.resource)].sort(),
    );
    expect(sortFindings(FIXTURES, "message")[0]?.message).toBe(
      "Dockerfile runs as root",
    );
    expect(
      sortFindings(FIXTURES, "remediation").map((f) => f.remediation),
    ).toEqual([
      "add a non-root USER",
      "enable encrypted = true",
      "pin an immutable image digest",
      "restrict the ingress CIDR",
      "set the bucket ACL to private",
      "set the bucket ACL to private",
    ]);
  });

  test("sorting does not mutate the input", () => {
    const before = FIXTURES.map((f) => f.rule_id);
    sortFindings(FIXTURES, "rule", "desc");
    expect(FIXTURES.map((f) => f.rule_id)).toEqual(before);
  });

  test("tie-breaks make the output independent of input order", () => {
    const keys: FindingSortKey[] = [
      "severity",
      "rule",
      "resource",
      "file",
      "message",
      "remediation",
    ];
    const directions: SortDirection[] = ["asc", "desc"];

    for (const key of keys) {
      for (const direction of directions) {
        const reference = JSON.stringify(sortFindings(FIXTURES, key, direction));
        const shuffled = sortFindings([...FIXTURES].reverse(), key, direction);
        expect(JSON.stringify(shuffled)).toBe(reference);
      }
    }
  });

  test("sorts an empty list and a single-element list", () => {
    expect(sortFindings([], "severity")).toEqual([]);
    expect(sortFindings([FIXTURES[0]], "severity")).toEqual([FIXTURES[0]]);
  });
});

describe("filter then sort", () => {
  test("composition is stable and counts stay consistent", () => {
    const filtered = filterFindings(FIXTURES, { severities: ["High", "Medium"] });
    const sorted = sortFindings(filtered, "severity", "asc");

    expect(sorted).toHaveLength(5);
    expect(sorted.map((f) => f.severity)).toEqual([
      "High",
      "High",
      "High",
      "Medium",
      "Medium",
    ]);
    // Repeated application yields byte-identical output.
    expect(
      JSON.stringify(
        sortFindings(filterFindings(FIXTURES, { severities: ["High", "Medium"] }), "severity", "asc"),
      ),
    ).toBe(JSON.stringify(sorted));
  });

  test("a filter that excludes everything sorts to an empty list", () => {
    expect(
      sortFindings(filterFindings(FIXTURES, { text: "nonexistent" }), "severity"),
    ).toEqual([]);
  });
});