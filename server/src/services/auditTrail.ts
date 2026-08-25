import { createHash } from "crypto";
import fs from "fs";
import path from "path";

export interface AuditRecord {
  id: string;
  timestamp: string;
  actor: string;
  intent: string;
  target: string;
  result: "success" | "failure";
  correlationId: string;
  hash: string;
  previousHash: string;
}

const AUDIT_FILE = path.join(process.cwd(), "audit.log");
let lastHash = "0".repeat(64);

function hashRecord(record: Omit<AuditRecord, "hash" | "previousHash">): string {
  const data = JSON.stringify(record);
  return createHash("sha256").update(data + lastHash).digest("hex");
}

export function appendAudit(record: Omit<AuditRecord, "hash" | "previousHash">) {
  const fullRecord: AuditRecord = {
    ...record,
    previousHash: lastHash,
    hash: ""
  };
  fullRecord.hash = hashRecord(fullRecord);
  lastHash = fullRecord.hash;
  fs.appendFileSync(AUDIT_FILE, JSON.stringify(fullRecord) + "\n");
  return fullRecord;
}

export function verifyAudit(): { valid: boolean; errors: string[] } {
  const lines = fs.readFileSync(AUDIT_FILE, "utf-8").trim().split("\n").filter(Boolean);
  let prev = "0".repeat(64);
  const errors: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const record: AuditRecord = JSON.parse(lines[i]);
    if (record.previousHash !== prev) {
      errors.push(`Line ${i + 1}: hash chain broken (prev mismatch)`);
    }
    const computed = hashRecord({ ...record, hash: "", previousHash: prev });
    if (computed !== record.hash) {
      errors.push(`Line ${i + 1}: record hash mismatch`);
    }
    prev = record.hash;
  }
  return { valid: errors.length === 0, errors };
}
