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
    const hasTargetInfo = signature.references.some((ref) => ref.target?.kind);
    if (hasTargetInfo) {
      const coversWholeOrBody = signature.covers_issued_body === true
        || signature.references.some(
          (ref) => ref.digest?.status === "match" && ref.target?.kind === "document",
        );
      if (!coversWholeOrBody) {
        status = worseStatus(status, "warn");
      }
    }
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
  if (signature.post_signature_update === "content_modified") {
    status = worseStatus(status, "bad");
  } else if (signature.post_signature_update === "unknown") {
    status = worseStatus(status, "warn");
  }
  if (signature.coverage !== "current_revision") status = worseStatus(status, "warn");
  if (signature.document_timestamp) {
    status = worseStatus(status, signature.timestamp ? timestampStatus(signature.timestamp, true) : "warn");
  } else {
    status = worseStatus(status, signerStatus(signature));
    if (signature.timestamp) status = worseStatus(status, timestampStatus(signature.timestamp, false));
  }
  return status;
}

export function asicCmsSignatureStatus(cmsSource) {
  let status = checkStatus(cmsSource.check);
  status = worseStatus(status, signerStatus(cmsSource));
  if (cmsSource.timestamp) {
    status = worseStatus(status, timestampStatus(cmsSource.timestamp, false));
  }
  return status;
}

export function asicTimestampStatus(tsSource) {
  return tsSource.evidence ? timestampStatus(tsSource.evidence, true) : "warn";
}

export function asicManifestStatus(manifest) {
  const entries = manifest?.entries ?? [];
  let status = entries.length && manifest.covered_by_signature ? "ok" : "warn";
  for (const entry of entries) {
    status = worseStatus(status, checkStatus(entry.digest));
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
    const cmsSources = result.report?.cms_sources ?? [];
    const tsSources = result.report?.timestamp_sources ?? [];
    const manifests = result.report?.manifests ?? [];
    const hasPdfError = pdfSources.some((source) => Boolean(source.error));
    if (xmlSigs.length || pdfSigs.length || cmsSources.length || tsSources.length || manifests.length || hasPdfError) {
      status = hasPdfError ? "bad" : "ok";
      for (const signature of xmlSigs) {
        status = worseStatus(status, xmlSignatureStatus(signature));
      }
      for (const signature of pdfSigs) {
        status = worseStatus(status, pdfSignatureStatus(signature));
      }
      for (const cms of cmsSources) {
        status = worseStatus(status, asicCmsSignatureStatus(cms));
      }
      for (const ts of tsSources) {
        status = worseStatus(status, asicTimestampStatus(ts));
      }
      for (const manifest of manifests) {
        status = worseStatus(status, asicManifestStatus(manifest));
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

export function evaluatePresentationCoverage({
  kind,
  report,
  selectedDoc = null,
  selectedAttachment = null,
  showStructuredView = false,
} = {}) {
  const codes = [];
  const messages = [];
  let canToggleStructured = false;

  if (!report) {
    return { level: "", codes, messages, canToggleStructured };
  }

  if (kind === "xml") {
    const sigs = Array.isArray(report) ? report : [];
    if (sigs.length > 0) {
      const coversWholeOrBody = sigs.some((sig) =>
        sig.signature_value?.status === "match"
        && sig.xades_signer_certificate?.status !== "mismatch"
        && (sig.covers_issued_body === true
          || (sig.references ?? []).some(
            (ref) => ref.digest?.status === "match" && ref.target?.kind === "document",
          )),
      );
      if (!coversWholeOrBody) {
        codes.push("partial_xml_signature");
        messages.push(
          "このXMLの電子署名は文書全体ではなく一部要素のみを対象としています。署名対象外の要素が混在していないか、詳細パネルの「参照先とダイジェスト」を確認してください。",
        );
      }
      if (selectedDoc?.rendered_via_xslt) {
        canToggleStructured = Boolean(selectedDoc.structured_html);
        if (!showStructuredView) {
          codes.push("unsigned_external_xsl");
          messages.push(
            `表示中の書式は署名対象外のスタイルシート（${selectedDoc.stylesheet_used || "XSL"}）で描画されています。原本内容と相違がないか構造化ビューでも確認できます。`,
          );
        }
      }
    }
  } else if (kind === "zip") {
    const covered = new Set(report.covered_entries ?? []);
    const signedXmlSources = new Set(
      (report.sources ?? [])
        .filter((src) => (src.signatures ?? []).some((sig) =>
          sig.signature_value?.status === "match"
          && sig.xades_signer_certificate?.status !== "mismatch"
          && (sig.references?.length ?? 0) > 0
          && (sig.references ?? []).every((ref) => ref.digest?.status === "match"),
        ))
        .map((src) => src.name),
    );
    const signedPdfSources = new Set(
      (report.pdf_sources ?? [])
        .filter((src) => !src.error && (src.signatures ?? []).some((sig) =>
          sig.check?.status === "match"
          && sig.post_signature_update !== "content_modified"
          && sig.coverage !== "unverified",
        ))
        .map((src) => src.name),
    );
    const hasAnySignature = (report.sources ?? []).some((src) => (src.signatures ?? []).length > 0)
      || (report.cms_sources ?? []).length > 0
      || (report.timestamp_sources ?? []).length > 0
      || (report.pdf_sources ?? []).some((src) => (src.signatures ?? []).length > 0);

    if (hasAnySignature) {
      if (selectedAttachment?.path) {
        if (!covered.has(selectedAttachment.path) && !signedPdfSources.has(selectedAttachment.path)) {
          codes.push("uncovered_zip_entry");
          messages.push(
            `現在表示中の添付ファイル「${selectedAttachment.path}」は電子署名の対象範囲外（未署名）です。`,
          );
        }
      } else if (selectedDoc?.path) {
        if (!covered.has(selectedDoc.path) && !signedXmlSources.has(selectedDoc.path)) {
          codes.push("uncovered_zip_entry");
          messages.push(
            `現在表示中の文書「${selectedDoc.path}」は電子署名の対象範囲外（未署名）です。`,
          );
        }
        if (selectedDoc.rendered_via_xslt && (!selectedDoc.stylesheet_used || !covered.has(selectedDoc.stylesheet_used))) {
          canToggleStructured = Boolean(selectedDoc.structured_html);
          if (!showStructuredView) {
            codes.push("unsigned_xslt_stylesheet");
            messages.push(
              `このプレビューは未署名のXSLTスタイルシート（${selectedDoc.stylesheet_used || "XSL"}）で描画されています。表示偽装を避けるため、必要に応じてXML由来の構造化ビューと照合してください。`,
            );
          }
        }
      }
    }
  }

  return {
    level: codes.length ? "warn" : "",
    codes,
    messages,
    canToggleStructured,
  };
}
