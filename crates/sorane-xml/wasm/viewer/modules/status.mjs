// SPDX-License-Identifier: MIT OR Apache-2.0

export const severityOrder = { "": 0, ok: 1, warn: 2, bad: 3 };

export const detailsStates = {
  "": { label: "詳細" },
  ok: {
    label: "詳細",
    title: "電子署名の検証に成功しました（詳細を表示）",
    ariaLabel: "詳細（署名検証済み）",
  },
  warn: {
    label: "問題点の表示",
    title: "署名検証またはセキュリティ監査に確認が必要な項目があります",
    ariaLabel: "問題点の表示（確認が必要）",
  },
  bad: {
    label: "問題点の表示",
    title: "電子署名の検証に失敗しました（改ざんまたは無効な証明書の可能性があります）",
    ariaLabel: "問題点の表示（真正性の検証に失敗）",
  },
};

export function worseStatus(a, b) {
  return severityOrder[b] > severityOrder[a] ? b : a;
}

export function checkStatus(check) {
  if (check?.status === "match") return "ok";
  if (check?.status === "mismatch") return "bad";
  return "warn";
}

export function timestampStatus(stamp, standalone) {
  if (stamp.check?.status === "mismatch") return "bad";
  if (stamp.certificate_path?.status === "rejected" || stamp.certificate_path?.revocation === "revoked") {
    return "bad";
  }
  if (stamp.check?.status !== "match") return "warn";
  if (standalone) {
    return stamp.certificate_path?.status === "validated" && stamp.certificate_path?.revocation === "good"
      ? "ok"
      : "warn";
  }
  return "ok";
}

export function signerStatus(signature) {
  if (signature.signer_trust === "rejected" || signature.certificate_path?.revocation === "revoked") {
    return "bad";
  }
  return signature.signer_trust === "path_validated" ? "ok" : "warn";
}

export function xmlSignatureStatus(signature) {
  let status = checkStatus(signature.signature_value);
  if (!signature.references?.length) {
    status = worseStatus(status, "warn");
  } else {
    for (const ref of signature.references) status = worseStatus(status, checkStatus(ref.digest));
  }
  if (signature.xades_signer_certificate) {
    status = worseStatus(status, checkStatus(signature.xades_signer_certificate));
  }
  status = worseStatus(status, signerStatus(signature));
  for (const stamp of signature.timestamps ?? []) {
    status = worseStatus(status, timestampStatus(stamp, false));
  }
  return status;
}

export function pdfSignatureStatus(signature) {
  let status = checkStatus(signature.check);
  if (signature.coverage !== "current_revision") status = worseStatus(status, "warn");
  if (signature.document_timestamp) {
    status = worseStatus(status, signature.timestamp ? timestampStatus(signature.timestamp, true) : "warn");
  } else {
    status = worseStatus(status, signerStatus(signature));
    if (signature.timestamp) status = worseStatus(status, timestampStatus(signature.timestamp, false));
  }
  return status;
}

export function securityAuditStatus(audit) {
  if (!audit || audit.safe) return "";
  // Security audit findings are surfaced as caution ("warn", yellow); red ("bad") is reserved
  // strictly for authenticity / tampering / signature verification failures.
  return "warn";
}

export function verificationStatus(result) {
  let status = "";
  if (result.verificationError) {
    status = "bad";
  } else if (result.verificationSkipped) {
    status = "warn";
  } else if (result.kind === "zip") {
    const xmlSigs = (result.report?.sources ?? []).flatMap((source) => source.signatures ?? []);
    const pdfSources = result.report?.pdf_sources ?? [];
    const pdfSigs = pdfSources.flatMap((source) => source.signatures ?? []);
    const hasPdfError = pdfSources.some((source) => Boolean(source.error));
    if (xmlSigs.length || pdfSigs.length || hasPdfError) {
      status = hasPdfError ? "bad" : "ok";
      for (const signature of xmlSigs) {
        status = worseStatus(status, xmlSignatureStatus(signature));
      }
      for (const signature of pdfSigs) {
        status = worseStatus(status, pdfSignatureStatus(signature));
      }
    }
  } else {
    const signatures = result.report ?? [];
    if (signatures.length) {
      status = "ok";
      for (const signature of signatures) {
        status = worseStatus(status, result.kind === "pdf" ? pdfSignatureStatus(signature) : xmlSignatureStatus(signature));
      }
    }
  }
  const audit = result.securityAudit ?? result.preview?.security_audit;
  if (audit && !audit.safe) {
    status = worseStatus(status, securityAuditStatus(audit));
  }
  return status;
}
