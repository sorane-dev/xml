// SPDX-License-Identifier: MIT OR Apache-2.0
// Optional entry point. The standard viewer does not import this module.

import { createViewerToolContext } from "./viewer.mjs";
import { $ } from "./modules/dom.mjs";
import { registerWebMcpTools } from "./modules/webmcp.mjs";

const toolsContext = createViewerToolContext();
registerWebMcpTools(toolsContext);

const agentForm = $("cdr-disarm-form");
if (agentForm) {
  agentForm.setAttribute("toolname", "disarm_current_document_form");
  agentForm.setAttribute("tooldescription", "Reconstruct the current XML, SVG, or ZIP document using the selected CDR profile.");
  agentForm.setAttribute("toolautosubmit", "");
  agentForm.addEventListener("submit", (event) => {
    if (!event.agentInvoked || typeof event.respondWith !== "function") return;
    const profile = $("disarm-profile")?.value || "gov_document";
    const task = toolsContext.disarmCurrentDocument(profile).then((disarm) => ({
      ok: true,
      kind: disarm.kind,
      mime_type: disarm.mime_type,
      extension: disarm.extension,
      report: disarm.report,
    })).catch((error) => ({
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    }));
    event.respondWith(task);
  });
}
