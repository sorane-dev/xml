// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Zero-dependency, strict-CSP-safe interactive 3D PLATEAU viewer controller.
 * Renders local-metric PLATEAU scenes (LOD1 prisms + LOD2 3D surfaces + true Z
 * ground elevations) onto a 2D <canvas> with drag rotation, zoom, color modes,
 * and hover/click building attribute inspection.
 */
export function createPlateau3dController(elements, callbacks = {}) {
  const {
    panel,
    canvas,
    azimuthInput,
    azimuthLabel,
    elevationInput,
    elevationLabel,
    colorSelect,
    trueElevationCheck,
    lod2Check,
    resetButton,
    statsEl,
    inspectorEl,
    legendEl,
    viewToggleBar,
    view2dButton,
    view3dButton,
    exportSvgButton,
    exportGeojsonButton,
    exportGlbButton,
    exportObjButton,
    exportStatusEl,
  } = elements;

  const state = {
    scene: null,
    azimuthDeg: 45,
    elevationDeg: 30,
    zoom: 1,
    colorMode: "height_and_risk",
    useTrueElevation: true,
    useLod2: true,
    hoveredId: null,
    selectedId: null,
    activeView: "2d",
    projectedPolys: [],
    dragging: false,
    dragStartX: 0,
    dragStartY: 0,
    dragStartAz: 45,
    dragStartEl: 30,
  };

  function scaleRgb(rgb, factor) {
    return [
      Math.max(0, Math.min(255, Math.round(rgb[0] * factor))),
      Math.max(0, Math.min(255, Math.round(rgb[1] * factor))),
      Math.max(0, Math.min(255, Math.round(rgb[2] * factor))),
    ];
  }

  function rgbCss(rgb, alpha = 1) {
    return alpha >= 0.999
      ? `rgb(${rgb[0]},${rgb[1]},${rgb[2]})`
      : `rgba(${rgb[0]},${rgb[1]},${rgb[2]},${alpha})`;
  }

  function heightRgb(h) {
    if (h >= 100) return [30, 41, 138];
    if (h >= 60) return [30, 58, 138];
    if (h >= 30) return [29, 78, 216];
    if (h >= 12) return [96, 165, 250];
    return [203, 213, 225];
  }

  function buildingRgb(b, scene) {
    switch (state.colorMode) {
      case "height":
        return heightRgb(b.height_m);
      case "disaster_risk":
        if (b.has_landslide_risk && b.has_flood_risk) return [220, 38, 38];
        if (b.has_landslide_risk) return [234, 88, 12];
        if (b.has_flood_risk) return [245, 158, 11];
        return [148, 163, 184];
      case "usage":
        switch (b.usage_code) {
          case "401": return [37, 99, 235];
          case "402":
          case "404": return [219, 39, 119];
          case "403": return [147, 51, 234];
          case "411":
          case "412":
          case "413":
          case "414":
          case "415": return [22, 163, 74];
          case "421":
          case "422": return [13, 148, 136];
          case "431":
          case "441": return [100, 116, 139];
          default: return [148, 163, 184];
        }
      case "elevation": {
        const span = Math.max(1, (scene.max_ground_z_m || 0) - (scene.min_ground_z_m || 0));
        const t = Math.max(0, Math.min(1, ((b.base_z_m || 0) - (scene.min_ground_z_m || 0)) / span));
        return [
          Math.round(34 + t * 186),
          Math.round(150 - Math.abs(t - 0.5) * 60),
          Math.round(160 - t * 115),
        ];
      }
      default:
        if (b.has_landslide_risk) return [234, 88, 12];
        if (b.has_flood_risk) return [245, 158, 11];
        return heightRgb(b.height_m);
    }
  }

  function legendText() {
    switch (state.colorMode) {
      case "disaster_risk":
        return "赤: 土砂+浸水 / 橙: 土砂災害警戒 / 黄: 河川浸水想定 / 灰: リスク属性なし";
      case "usage":
        return "青: 業務 / 桃: 商業 / 紫: 宿泊 / 緑: 住宅 / 緑青: 官公庁・文教 / 灰: その他";
      case "elevation":
        return `地盤標高 (Z): 青緑 ${state.scene?.min_ground_z_m ?? 0}m → 橙赤 ${state.scene?.max_ground_z_m ?? 0}m`;
      case "height":
        return "建物高さ: 淡灰 <12m / 水色 12-30m / 青 30-60m / 濃青 60m+";
      default:
        return "橙: 土砂災害 / 黄: 浸水想定 / 青濃淡: 建物高さ (12m / 30m / 60m / 100m+)";
    }
  }

  function faceNormal(ring) {
    let nx = 0;
    let ny = 0;
    let nz = 0;
    for (let i = 0; i < ring.length; i++) {
      const a = ring[i];
      const b = ring[(i + 1) % ring.length];
      nx += (a[1] - b[1]) * (a[2] + b[2]);
      ny += (a[2] - b[2]) * (a[0] + b[0]);
      nz += (a[0] - b[0]) * (a[1] + b[1]);
    }
    const len = Math.hypot(nx, ny, nz);
    return len > 1e-6 ? [nx / len, ny / len, nz / len] : [0, 0, 1];
  }

  function pointInPoly2d(px, py, pts) {
    let inside = false;
    for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
      const xi = pts[i][0];
      const yi = pts[i][1];
      const xj = pts[j][0];
      const yj = pts[j][1];
      const intersect = ((yi > py) !== (yj > py))
        && (px < ((xj - xi) * (py - yi)) / (yj - yi + 1e-12) + xi);
      if (intersect) inside = !inside;
    }
    return inside;
  }

  function updateInspector(buildingId) {
    if (!inspectorEl || !state.scene) return;
    if (!buildingId) {
      inspectorEl.textContent = "建物をクリックまたはカーソルを合わせると属性（高さ・地盤標高・用途・災害リスク・LOD）を表示します。ドラッグで回転、ホイールで拡大縮小できます。";
      return;
    }
    const b = state.scene.buildings.find((item) => item.id === buildingId);
    if (!b) return;
    const parts = [];
    if (b.name) parts.push(b.name);
    parts.push(`ID: ${b.id}`);
    if (b.usage) parts.push(`用途: ${b.usage}`);
    parts.push(`高さ: ${b.height_m}m${b.storeys ? ` (${b.storeys}階)` : ""}`);
    parts.push(`地盤標高: ${b.base_z_m}m`);
    if (b.structure) parts.push(`構造: ${b.structure}`);
    if (b.lods?.length) parts.push(`LOD: ${b.lod_type || b.lods.join("/")}`);
    if (b.address) parts.push(`所在地: ${b.address}`);
    if (b.risk_summary) parts.push(`災害リスク: ${b.risk_summary}`);
    inspectorEl.textContent = parts.join("  |  ");
  }

  function render() {
    if (!canvas || !state.scene) return;
    const scene = state.scene;
    const dpr = Math.min(globalThis.devicePixelRatio || 1, 2);
    const cssW = Math.max(320, canvas.clientWidth || 760);
    const cssH = Math.max(280, canvas.clientHeight || 460);
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // Background
    ctx.fillStyle = "#eef2f6";
    ctx.fillRect(0, 0, cssW, cssH);

    const az = ((state.azimuthDeg % 360) + 360) % 360 * (Math.PI / 180);
    const el = Math.max(5, Math.min(85, state.elevationDeg)) * (Math.PI / 180);
    const sinAz = Math.sin(az);
    const cosAz = Math.cos(az);
    const sinEl = Math.sin(el);
    const cosEl = Math.cos(el);
    const viewDir = [-sinAz * cosEl, -cosAz * cosEl, sinEl];
    const sunDir = [0.45, -0.55, 0.70];

    const project = (x, y, z) => {
      const rx = x * cosAz - y * sinAz;
      const ry = x * sinAz + y * cosAz;
      return [rx, -ry * sinEl - z * cosEl, ry * cosEl - z * sinEl];
    };

    const polys = [];
    let minSx = Infinity;
    let maxSx = -Infinity;
    let minSy = Infinity;
    let maxSy = -Infinity;
    const trackBounds = (pts) => {
      for (const [px, py] of pts) {
        if (px < minSx) minSx = px;
        if (px > maxSx) maxSx = px;
        if (py < minSy) minSy = py;
        if (py > maxSy) maxSy = py;
      }
    };

    for (const b of scene.buildings) {
      const baseRgb = buildingRgb(b, scene);
      const isActive = b.id === state.selectedId || b.id === state.hoveredId;
      const drawRgb = isActive ? [14, 165, 233] : baseRgb;
      const baseZ = state.useTrueElevation ? (b.rel_base_z_m || 0) : 0;

      if (state.useLod2 && b.faces_m?.length) {
        const zShift = state.useTrueElevation ? 0 : -(b.rel_base_z_m || 0);
        for (const face of b.faces_m) {
          if (!face.ring || face.ring.length < 3) continue;
          const n = faceNormal(face.ring);
          const ndotl = Math.abs(n[0] * sunDir[0] + n[1] * sunDir[1] + n[2] * sunDir[2]);
          const shade = face.role === "roof"
            ? 0.86 + 0.22 * ndotl
            : face.role === "ground"
              ? 0.55
              : 0.58 + 0.28 * ndotl;
          const pts = [];
          let depthSum = 0;
          for (const [x, y, z] of face.ring) {
            const [sx, sy, d] = project(x, y, Math.max(0, z + zShift));
            pts.push([sx, sy]);
            depthSum += d;
          }
          trackBounds(pts);
          let depth = depthSum / face.ring.length;
          if (face.role === "roof") depth -= 0.05;
          else if (face.role === "ground") depth += 0.2;
          polys.push({
            id: b.id,
            pts,
            depth,
            fill: rgbCss(face.role === "window" ? [56, 189, 248] : scaleRgb(drawRgb, shade), 0.93),
            stroke: isActive ? "#0369a1" : "#0f172a",
            lineWidth: isActive ? 1.5 : (face.role === "roof" ? 0.8 : 0.45),
          });
        }
      } else if (b.footprint_m?.length >= 3) {
        const fp = b.footprint_m;
        const topZ = baseZ + (b.height_m || 6);

        // Ground shadow/footprint
        const basePts = [];
        let baseDepth = 0;
        for (const [x, y] of fp) {
          const [sx, sy, d] = project(x, y, baseZ);
          basePts.push([sx, sy]);
          baseDepth += d;
        }
        trackBounds(basePts);
        polys.push({
          id: b.id,
          pts: basePts,
          depth: baseDepth / fp.length + 0.5,
          fill: "rgba(148,163,184,0.35)",
          stroke: "#94a3b8",
          lineWidth: 0.5,
        });

        // Visible extruded walls (back-face culled)
        for (let i = 0; i < fp.length; i++) {
          const [x1, y1] = fp[i];
          const [x2, y2] = fp[(i + 1) % fp.length];
          const dx = x2 - x1;
          const dy = y2 - y1;
          const len = Math.hypot(dx, dy);
          if (len < 1e-4) continue;
          const nx = dy / len;
          const ny = -dx / len;
          if (nx * viewDir[0] + ny * viewDir[1] < -0.05) continue;
          const ndotl = nx * sunDir[0] + ny * sunDir[1];
          const shade = 0.55 + 0.28 * (ndotl * 0.5 + 0.5);
          const p1 = project(x1, y1, baseZ);
          const p2 = project(x2, y2, baseZ);
          const p3 = project(x2, y2, topZ);
          const p4 = project(x1, y1, topZ);
          const quad = [[p1[0], p1[1]], [p2[0], p2[1]], [p3[0], p3[1]], [p4[0], p4[1]]];
          trackBounds(quad);
          polys.push({
            id: b.id,
            pts: quad,
            depth: (p1[2] + p2[2] + p3[2] + p4[2]) * 0.25,
            fill: rgbCss(scaleRgb(drawRgb, shade), 0.91),
            stroke: isActive ? "#0369a1" : "#1e293b",
            lineWidth: isActive ? 1.2 : 0.45,
          });
        }

        // Roof polygon
        const roofPts = [];
        let roofDepth = 0;
        for (const [x, y] of fp) {
          const [sx, sy, d] = project(x, y, topZ);
          roofPts.push([sx, sy]);
          roofDepth += d;
        }
        trackBounds(roofPts);
        polys.push({
          id: b.id,
          pts: roofPts,
          depth: roofDepth / fp.length - 0.15,
          fill: rgbCss(drawRgb, 0.96),
          stroke: isActive ? "#0284c7" : "#0f172a",
          lineWidth: isActive ? 1.6 : 0.8,
        });
      }
    }

    if (!polys.length || !Number.isFinite(minSx)) return;
    polys.sort((a, b) => b.depth - a.depth);

    const spanX = Math.max(1, maxSx - minSx);
    const spanY = Math.max(1, maxSy - minSy);
    const pad = 28;
    const baseScale = Math.min((cssW - 2 * pad) / spanX, (cssH - 2 * pad) / spanY);
    const scale = baseScale * state.zoom;
    const cx = (minSx + maxSx) * 0.5;
    const cy = (minSy + maxSy) * 0.5;
    const mapPt = ([sx, sy]) => [cssW * 0.5 + (sx - cx) * scale, cssH * 0.5 + (sy - cy) * scale];

    const screenPolys = [];
    for (const poly of polys) {
      const spts = poly.pts.map(mapPt);
      ctx.beginPath();
      ctx.moveTo(spts[0][0], spts[0][1]);
      for (let i = 1; i < spts.length; i++) ctx.lineTo(spts[i][0], spts[i][1]);
      ctx.closePath();
      ctx.fillStyle = poly.fill;
      ctx.fill();
      ctx.strokeStyle = poly.stroke;
      ctx.lineWidth = poly.lineWidth;
      ctx.stroke();
      screenPolys.push({ id: poly.id, pts: spts });
    }
    state.projectedPolys = screenPolys;

    // Compass indicator (top-right)
    const compX = cssW - 34;
    const compY = 34;
    ctx.save();
    ctx.translate(compX, compY);
    ctx.beginPath();
    ctx.arc(0, 0, 18, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(255,255,255,0.88)";
    ctx.fill();
    ctx.strokeStyle = "#94a3b8";
    ctx.lineWidth = 1;
    ctx.stroke();
    // North direction projected on screen
    const nDx = -sinAz;
    const nDy = -cosAz * sinEl;
    const nLen = Math.hypot(nDx, nDy) || 1;
    const nx = (nDx / nLen) * 12;
    const ny = (nDy / nLen) * 12;
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.lineTo(nx, ny);
    ctx.strokeStyle = "#dc2626";
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = "#0f172a";
    ctx.font = "bold 9px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("N", nx * 1.25, ny * 1.25);
    ctx.restore();

    if (legendEl) legendEl.textContent = legendText();
  }

  function hitTest(clientX, clientY) {
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const px = clientX - rect.left;
    const py = clientY - rect.top;
    // Search from front-most (end of array) to back-most
    for (let i = state.projectedPolys.length - 1; i >= 0; i--) {
      const poly = state.projectedPolys[i];
      if (pointInPoly2d(px, py, poly.pts)) return poly.id;
    }
    return null;
  }

  function setViewMode(mode) {
    state.activeView = mode === "3d" ? "3d" : "2d";
    if (panel) panel.hidden = state.activeView !== "3d";
    if (view2dButton) view2dButton.setAttribute("aria-pressed", String(state.activeView === "2d"));
    if (view3dButton) view3dButton.setAttribute("aria-pressed", String(state.activeView === "3d"));
    callbacks.onViewChange?.(state.activeView);
    if (state.activeView === "3d") {
      requestAnimationFrame(() => render());
    }
  }

  function syncLabels() {
    if (azimuthInput) azimuthInput.value = String(Math.round(state.azimuthDeg));
    if (azimuthLabel) azimuthLabel.textContent = `${Math.round(state.azimuthDeg)}°`;
    if (elevationInput) elevationInput.value = String(Math.round(state.elevationDeg));
    if (elevationLabel) elevationLabel.textContent = `${Math.round(state.elevationDeg)}°`;
  }

  function currentOptions() {
    return {
      azimuth_deg: state.azimuthDeg,
      elevation_deg: state.elevationDeg,
      color_mode: state.colorMode,
      use_true_elevation: state.useTrueElevation,
      use_lod2_surfaces: state.useLod2,
      max_height_m: 600,
    };
  }

  function setScene(scene, autoOpen3d = false) {
    state.scene = scene;
    state.hoveredId = null;
    state.selectedId = null;
    state.zoom = 1;
    state.azimuthDeg = 45;
    state.elevationDeg = 30;
    syncLabels();

    const available = Boolean(scene && scene.buildings?.length);
    if (viewToggleBar) viewToggleBar.hidden = !available;
    if (!available) {
      if (panel) panel.hidden = true;
      state.activeView = "2d";
      return;
    }

    if (lod2Check) {
      lod2Check.disabled = !scene.has_lod2;
      lod2Check.checked = scene.has_lod2;
      state.useLod2 = scene.has_lod2;
    }
    if (statsEl) {
      const lod2Count = scene.buildings.filter((b) => b.faces_m?.length > 0).length;
      const elevText = scene.max_ground_z_m > scene.min_ground_z_m + 0.5
        ? ` · 地盤標高 ${scene.min_ground_z_m}〜${scene.max_ground_z_m}m`
        : "";
      const truncText = scene.truncated ? `（全${scene.total_buildings}棟から抜粋）` : "";
      statsEl.textContent = `CityGML ${scene.version} · ${scene.buildings.length}棟${truncText}${lod2Count ? ` · LOD2:${lod2Count}棟` : ""}${elevText}`;
    }
    if (exportStatusEl) exportStatusEl.textContent = "";
    updateInspector(null);
    setViewMode(autoOpen3d ? "3d" : "2d");
  }

  function clear() {
    setScene(null, false);
  }

  // Event wiring
  azimuthInput?.addEventListener("input", () => {
    state.azimuthDeg = Number(azimuthInput.value) || 0;
    syncLabels();
    render();
  });
  elevationInput?.addEventListener("input", () => {
    state.elevationDeg = Number(elevationInput.value) || 30;
    syncLabels();
    render();
  });
  colorSelect?.addEventListener("change", () => {
    state.colorMode = colorSelect.value || "height_and_risk";
    render();
  });
  trueElevationCheck?.addEventListener("change", () => {
    state.useTrueElevation = Boolean(trueElevationCheck.checked);
    render();
  });
  lod2Check?.addEventListener("change", () => {
    state.useLod2 = Boolean(lod2Check.checked);
    render();
  });
  resetButton?.addEventListener("click", () => {
    state.azimuthDeg = 45;
    state.elevationDeg = 30;
    state.zoom = 1;
    state.selectedId = null;
    syncLabels();
    updateInspector(null);
    render();
  });
  view2dButton?.addEventListener("click", () => setViewMode("2d"));
  view3dButton?.addEventListener("click", () => setViewMode("3d"));

  canvas?.addEventListener("pointerdown", (e) => {
    state.dragging = true;
    state.dragStartX = e.clientX;
    state.dragStartY = e.clientY;
    state.dragStartAz = state.azimuthDeg;
    state.dragStartEl = state.elevationDeg;
    canvas.setPointerCapture?.(e.pointerId);
  });
  canvas?.addEventListener("pointermove", (e) => {
    if (state.dragging) {
      const dx = e.clientX - state.dragStartX;
      const dy = e.clientY - state.dragStartY;
      state.azimuthDeg = ((state.dragStartAz + dx * 0.5) % 360 + 360) % 360;
      state.elevationDeg = Math.max(10, Math.min(80, state.dragStartEl + dy * 0.35));
      syncLabels();
      render();
      return;
    }
    const hit = hitTest(e.clientX, e.clientY);
    if (hit !== state.hoveredId) {
      state.hoveredId = hit;
      updateInspector(hit || state.selectedId);
      render();
    }
  });
  const endDrag = (e) => {
    if (!state.dragging) return;
    const moved = Math.hypot(e.clientX - state.dragStartX, e.clientY - state.dragStartY);
    state.dragging = false;
    if (moved < 5) {
      state.selectedId = hitTest(e.clientX, e.clientY);
      updateInspector(state.selectedId);
      render();
    }
  };
  canvas?.addEventListener("pointerup", endDrag);
  canvas?.addEventListener("pointercancel", endDrag);
  canvas?.addEventListener("wheel", (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    state.zoom = Math.max(0.5, Math.min(5, state.zoom * factor));
    render();
  }, { passive: false });

  globalThis.addEventListener?.("resize", () => {
    if (state.activeView === "3d" && state.scene) render();
  });

  exportSvgButton?.addEventListener("click", () => callbacks.onExport?.("svg", currentOptions()));
  exportGeojsonButton?.addEventListener("click", () => callbacks.onExport?.("geojson", currentOptions()));
  exportGlbButton?.addEventListener("click", () => callbacks.onExport?.("glb", currentOptions()));
  exportObjButton?.addEventListener("click", () => callbacks.onExport?.("obj", currentOptions()));

  return {
    setScene,
    clear,
    setViewMode,
    currentOptions,
    setExportStatus: (msg) => {
      if (exportStatusEl) exportStatusEl.textContent = msg;
    },
    isActive3d: () => state.activeView === "3d",
  };
}
