export interface PdfBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface PdfPageGeometry {
  mediaBox: PdfBox;
  cropBox?: PdfBox;
  rotation: 0 | 90 | 180 | 270;
}

export interface NormalizedStampBox {
  xNorm: number;
  yNorm: number;
  widthNorm: number;
  heightNorm: number;
  rotationDeg?: number;
}

export interface ViewportStampBox {
  leftPx: number;
  topPx: number;
  widthPx: number;
  heightPx: number;
}

export interface PdfUserSpaceRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

const VALID_ROTATIONS = new Set([0, 90, 180, 270]);

export function getEffectiveCropBox(geom: PdfPageGeometry): PdfBox {
  if (!VALID_ROTATIONS.has(geom.rotation)) {
    throw new Error(`UNSUPPORTED_PDF_ROTATION: ${geom.rotation}`);
  }
  const box = geom.cropBox ?? geom.mediaBox;
  if (
    !Number.isFinite(box.width) ||
    !Number.isFinite(box.height) ||
    box.width <= 0 ||
    box.height <= 0
  ) {
    throw new Error(`INVALID_PDF_PAGE_BOX: ${JSON.stringify(box)}`);
  }
  return box;
}

/** Returns rendered visual dimensions (width, height) after applying PDF page rotation. */
export function getVisualPageSize(geom: PdfPageGeometry): { width: number; height: number } {
  const box = getEffectiveCropBox(geom);
  if (geom.rotation === 90 || geom.rotation === 270) {
    return { width: box.height, height: box.width };
  }
  return { width: box.width, height: box.height };
}

export function assertValidNormalizedBox(norm: NormalizedStampBox): void {
  const vals = [norm.xNorm, norm.yNorm, norm.widthNorm, norm.heightNorm];
  if (vals.some((v) => !Number.isFinite(v))) {
    throw new Error("NON_FINITE_NORMALIZED_COORDINATES");
  }
  if (
    norm.xNorm < 0 ||
    norm.yNorm < 0 ||
    norm.widthNorm <= 0 ||
    norm.heightNorm <= 0 ||
    norm.xNorm + norm.widthNorm > 1.0001 ||
    norm.yNorm + norm.heightNorm > 1.0001
  ) {
    throw new Error(`NORMALIZED_COORDINATES_OUT_OF_BOUNDS: ${JSON.stringify(norm)}`);
  }
}

/**
 * Converts UI viewport CSS pixels (top-left origin) to page-normalized coordinates [0..1].
 */
export function viewportCssToNormalized(
  vp: ViewportStampBox,
  geom: PdfPageGeometry,
  zoom: number,
  devicePixelRatio = 1
): NormalizedStampBox {
  if (!Number.isFinite(zoom) || zoom <= 0 || !Number.isFinite(devicePixelRatio) || devicePixelRatio <= 0) {
    throw new Error("INVALID_ZOOM_OR_DPR");
  }
  const visual = getVisualPageSize(geom);
  const renderedW = visual.width * zoom;
  const renderedH = visual.height * zoom;
  const norm: NormalizedStampBox = {
    xNorm: vp.leftPx / renderedW,
    yNorm: vp.topPx / renderedH,
    widthNorm: vp.widthPx / renderedW,
    heightNorm: vp.heightPx / renderedH,
  };
  assertValidNormalizedBox(norm);
  return norm;
}

/**
 * Converts page-normalized coordinates [0..1] back to UI viewport CSS pixels (top-left origin).
 */
export function normalizedToViewportCss(
  norm: NormalizedStampBox,
  geom: PdfPageGeometry,
  zoom: number
): ViewportStampBox {
  assertValidNormalizedBox(norm);
  if (!Number.isFinite(zoom) || zoom <= 0) throw new Error("INVALID_ZOOM");
  const visual = getVisualPageSize(geom);
  const renderedW = visual.width * zoom;
  const renderedH = visual.height * zoom;
  return {
    leftPx: norm.xNorm * renderedW,
    topPx: norm.yNorm * renderedH,
    widthPx: norm.widthNorm * renderedW,
    heightPx: norm.heightNorm * renderedH,
  };
}

/**
 * Converts page-normalized coordinates (top-left visual origin) into PDF unrotated user-space coordinates
 * (bottom-left origin relative to MediaBox/CropBox), handling rotations 0 / 90 / 180 / 270 and CropBox offset.
 */
export function normalizedToPdfRect(
  norm: NormalizedStampBox,
  geom: PdfPageGeometry
): PdfUserSpaceRect {
  assertValidNormalizedBox(norm);
  const crop = getEffectiveCropBox(geom);

  // Compute corners in visual top-left space [0..visualW] x [0..visualH]
  const visual = getVisualPageSize(geom);
  const vx1 = norm.xNorm * visual.width;
  const vy1 = norm.yNorm * visual.height;
  const vx2 = (norm.xNorm + norm.widthNorm) * visual.width;
  const vy2 = (norm.yNorm + norm.heightNorm) * visual.height;

  const mapVisualPointToPdf = (vx: number, vy: number): [number, number] => {
    switch (geom.rotation) {
      case 0:
        return [crop.x + vx, crop.y + (crop.height - vy)];
      case 90:
        // Visual x goes top->bottom in unrotated y, visual y goes left->right in unrotated x
        return [crop.x + vy, crop.y + vx];
      case 180:
        return [crop.x + (crop.width - vx), crop.y + vy];
      case 270:
        return [crop.x + (crop.width - vy), crop.y + (crop.height - vx)];
    }
  };

  const p1 = mapVisualPointToPdf(vx1, vy1);
  const p2 = mapVisualPointToPdf(vx2, vy2);

  const minX = Math.min(p1[0], p2[0]);
  const maxX = Math.max(p1[0], p2[0]);
  const minY = Math.min(p1[1], p2[1]);
  const maxY = Math.max(p1[1], p2[1]);

  return {
    x: minX,
    y: minY,
    width: maxX - minX,
    height: maxY - minY,
  };
}
