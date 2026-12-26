import React, { useEffect, useRef, useState } from "react";
import * as pdfjsLib from "pdfjs-dist";
import {
  isStampLikeFieldType,
  PALETTE_ITEMS,
  renderClientStampPreviewSvg,
  SIGNER_COLORS,
  STAMP_TYPE_LABELS,
  type StampFieldType,
  type UiStampField,
} from "../../lib/stamps.ts";
import { pdfLoadErrorText } from "../../lib/pdf-load-error.ts";
import { sha256HexOf } from "../../lib/signing-check.ts";

pdfjsLib.GlobalWorkerOptions.workerSrc = "/assets/pdf.worker.min.mjs";

const PDFJS_DOC_OPTIONS = {
  cMapUrl: "/assets/pdfjs/cmaps/",
  cMapPacked: true,
  standardFontDataUrl: "/assets/pdfjs/standard_fonts/",
  wasmUrl: "/assets/pdfjs/wasm/",
} as const;

export interface EditorSignerInfo {
  id: string;
  sequence: number;
  displayName: string;
  roleLabel: string;
}

export function PdfDocumentPreview({
  pdfUrl,
  fields = [],
  currentPage: controlledPage,
  onPageChange,
  activeFieldId,
  stampedFieldIds,
  justStampedFieldId,
  onFieldClick,
  onShownSha256,
}: {
  pdfUrl: string;
  fields?: UiStampField[];
  currentPage?: number;
  onPageChange?: (page: number) => void;
  activeFieldId?: string | null;
  stampedFieldIds?: ReadonlySet<string>;
  justStampedFieldId?: string | null;
  onFieldClick?: (fieldId: string) => void;
  /** Called once the PDF is loaded, with the SHA-256 of the very bytes shown. */
  onShownSha256?: (sha256: string) => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [numPages, setNumPages] = useState(1);
  const [internalPage, setInternalPage] = useState(0);
  const currentPage = controlledPage ?? internalPage;
  const setCurrentPage = (updater: number | ((prev: number) => number)) => {
    const next = typeof updater === "function" ? updater(currentPage) : updater;
    setInternalPage(next);
    onPageChange?.(next);
  };
  const [zoom, setZoom] = useState(1.05);
  const [pagePx, setPagePx] = useState({ width: 650, height: 920 });
  const [pdfError, setPdfError] = useState("");

  useEffect(() => {
    let cancelled = false;
    let loadingTask: pdfjsLib.PDFDocumentLoadingTask | null = null;
    setPdfError("");
    const load = async () => {
      let source: { url: string; withCredentials: true } | { data: Uint8Array } = { url: pdfUrl, withCredentials: true };
      let sha256 = "";
      if (onShownSha256) {
        const res = await fetch(pdfUrl, { credentials: "include" });
        if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
        const data = new Uint8Array(await res.arrayBuffer());
        sha256 = await sha256HexOf(data); // before pdf.js, which takes the buffer away
        source = { data };
      }
      if (cancelled) return;
      loadingTask = pdfjsLib.getDocument({ ...source, ...PDFJS_DOC_OPTIONS });
      const doc = await loadingTask.promise;
      if (cancelled) return;
      setPdfDoc(doc);
      setNumPages(doc.numPages);
      onShownSha256?.(sha256);
    };
    load().catch((err: unknown) => {
      if (!cancelled) {
        setPdfDoc(null);
        setPdfError(pdfLoadErrorText(err));
      }
    });
    return () => {
      cancelled = true;
      void loadingTask?.destroy();
    };
  }, [pdfUrl]);

  useEffect(() => {
    if (!pdfDoc || !canvasRef.current) return;
    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;
    pdfDoc
      .getPage(currentPage + 1)
      .then((page) => {
        if (cancelled || !canvasRef.current) return;
        const viewport = page.getViewport({ scale: zoom });
        const canvas = canvasRef.current;
        const dpr = window.devicePixelRatio || 1;
        canvas.width = Math.floor(viewport.width * dpr);
        canvas.height = Math.floor(viewport.height * dpr);
        canvas.style.width = `${viewport.width}px`;
        canvas.style.height = `${viewport.height}px`;
        setPagePx({ width: viewport.width, height: viewport.height });
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
          renderTask = page.render({ canvasContext: ctx, viewport, canvas });
          return renderTask.promise;
        }
        return undefined;
      })
      .catch((err) => {
        const name = err instanceof Error ? err.name : "";
        if (!cancelled && name !== "RenderingCancelledException") {
          setPdfError(
            `PDFページの描画に失敗しました: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      });
    return () => {
      cancelled = true;
      renderTask?.cancel();
    };
  }, [pdfDoc, currentPage, zoom]);

  return (
    <div style={{ marginBottom: 16 }}>
      {pdfError && <div className="notice notice-error">{pdfError}</div>}
      <div
        className="card"
        style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", padding: "8px 12px", marginBottom: 8 }}
      >
        <button type="button" className="btn" disabled={currentPage <= 0} onClick={() => setCurrentPage((p) => p - 1)}>
          前ページ
        </button>
        <span>
          ページ {currentPage + 1} / {numPages}
        </span>
        <button type="button" className="btn" disabled={currentPage >= numPages - 1} onClick={() => setCurrentPage((p) => p + 1)}>
          次ページ
        </button>
        <button type="button" className="btn" onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.15).toFixed(2)))}>
          縮小
        </button>
        <span>{Math.round(zoom * 100)}%</span>
        <button type="button" className="btn" onClick={() => setZoom((z) => Math.min(2.0, +(z + 0.15).toFixed(2)))}>
          拡大
        </button>
        <a className="btn" href={pdfUrl} download>
          PDF を保存
        </a>
      </div>
      <div className="pdf-stage-wrap" style={{ maxHeight: 540, display: pdfError ? "none" : undefined }}>
        <div className="pdf-page-box" style={{ width: pagePx.width, height: pagePx.height, touchAction: "pan-x pan-y pinch-zoom" }}>
          <canvas ref={canvasRef} style={{ display: "block" }} />
          {fields
            .filter((f) => f.pageIndex === currentPage)
            .map((field) => {
              const color = field.appearanceConfig.colorHex ?? "#c82828";
              const isInteractive = Boolean(stampedFieldIds);
              const isStamped = stampedFieldIds ? stampedFieldIds.has(field.fieldId) : true;
              const isActive = activeFieldId === field.fieldId;
              const isJustStamped = justStampedFieldId === field.fieldId;

              if (isInteractive && !isStamped) {
                const promptText = isStampLikeFieldType(field.fieldType)
                  ? "ここを押して押印"
                  : field.fieldType === "checkbox"
                    ? "クリックでチェック"
                    : "クリックで記入";
                return (
                  <div
                    key={field.fieldId}
                    role="button"
                    tabIndex={0}
                    className={`stamp-slot-pending ${isActive ? "active" : ""}`}
                    style={{
                      left: `${field.xNorm * 100}%`,
                      top: `${field.yNorm * 100}%`,
                      width: `${field.widthNorm * 100}%`,
                      height: `${field.heightNorm * 100}%`,
                      borderColor: color,
                    }}
                    onClick={() => onFieldClick?.(field.fieldId)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onFieldClick?.(field.fieldId);
                      }
                    }}
                  >
                    <span
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        color,
                        lineHeight: 1.2,
                      }}
                    >
                      {STAMP_TYPE_LABELS[field.fieldType]}
                    </span>
                    <span
                      style={{
                        fontSize: 10,
                        background: color,
                        color: "#ffffff",
                        borderRadius: 4,
                        padding: "1px 5px",
                        marginTop: 2,
                        whiteSpace: "nowrap",
                      }}
                    >
                      {promptText}
                    </span>
                  </div>
                );
              }

              return (
                <div
                  key={field.fieldId}
                  className={`stamp-overlay ${isJustStamped ? "stamp-just-pressed" : ""}`}
                  style={{
                    left: `${field.xNorm * 100}%`,
                    top: `${field.yNorm * 100}%`,
                    width: `${field.widthNorm * 100}%`,
                    height: `${field.heightNorm * 100}%`,
                    transform: `rotate(${field.rotationDeg}deg)`,
                    borderColor: isActive ? color : "rgba(0,0,0,0.18)",
                    cursor: isInteractive ? "pointer" : "default",
                  }}
                  onClick={isInteractive ? () => onFieldClick?.(field.fieldId) : undefined}
                >
                  <div
                    style={{ width: "100%", height: "100%", pointerEvents: "none" }}
                    dangerouslySetInnerHTML={{ __html: renderClientStampPreviewSvg(field, color) }}
                  />
                </div>
              );
            })}
        </div>
      </div>
    </div>
  );
}

interface PdfStampEditorProps {
  pdfUrl: string;
  signers: EditorSignerInfo[];
  fields: UiStampField[];
  readOnly?: boolean;
  saveStatus: "idle" | "saving" | "saved" | "error";
  onSaveFields: (nextFields: UiStampField[]) => Promise<void>;
  onFieldsChange?: (nextFields: UiStampField[]) => void;
}

export function PdfStampEditor({
  pdfUrl,
  signers,
  fields,
  readOnly = false,
  saveStatus,
  onSaveFields,
  onFieldsChange,
}: PdfStampEditorProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const pageBoxRef = useRef<HTMLDivElement | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [numPages, setNumPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(0);
  const [zoom, setZoom] = useState(1.1);
  const [pagePx, setPagePx] = useState({ width: 650, height: 920 });
  const [localFields, setLocalFields] = useState<UiStampField[]>(fields);
  const [history, setHistory] = useState<UiStampField[][]>([]);
  const [redoStack, setRedoStack] = useState<UiStampField[][]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [pdfError, setPdfError] = useState("");
  const [activeSignerId, setActiveSignerId] = useState<string>(signers[0]?.id ?? "signer-1");
  const [dragState, setDragState] = useState<{
    mode: "move" | "resize";
    fieldId: string;
    startX: number;
    startY: number;
    origField: UiStampField;
  } | null>(null);
  const lastSyncedFieldsJsonRef = useRef<string>(JSON.stringify(fields));

  useEffect(() => {
    const nextJson = JSON.stringify(fields);
    if (nextJson !== lastSyncedFieldsJsonRef.current) {
      lastSyncedFieldsJsonRef.current = nextJson;
      setLocalFields(fields);
    }
  }, [fields]);

  useEffect(() => {
    if (signers.length > 0 && !signers.some((s) => s.id === activeSignerId)) {
      setActiveSignerId(signers[0]!.id);
    }
  }, [signers, activeSignerId]);

  useEffect(() => {
    onFieldsChange?.(localFields);
  }, [localFields, onFieldsChange]);

  useEffect(() => {
    let cancelled = false;
    setPdfError("");
    const loadingTask = pdfjsLib.getDocument({
      url: pdfUrl,
      withCredentials: true,
      ...PDFJS_DOC_OPTIONS,
    });
    loadingTask.promise
      .then((doc) => {
        if (!cancelled) {
          setPdfDoc(doc);
          setNumPages(doc.numPages);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setPdfDoc(null);
          setPdfError(
            `PDFの読み込みに失敗しました: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      });
    return () => {
      cancelled = true;
      void loadingTask.destroy();
    };
  }, [pdfUrl]);

  useEffect(() => {
    if (!pdfDoc || !canvasRef.current) return;
    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;
    pdfDoc
      .getPage(currentPage + 1)
      .then((page) => {
        if (cancelled || !canvasRef.current) return;
        const viewport = page.getViewport({ scale: zoom });
        const canvas = canvasRef.current;
        const dpr = window.devicePixelRatio || 1;
        canvas.width = Math.floor(viewport.width * dpr);
        canvas.height = Math.floor(viewport.height * dpr);
        canvas.style.width = `${viewport.width}px`;
        canvas.style.height = `${viewport.height}px`;
        setPagePx({ width: viewport.width, height: viewport.height });
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
          renderTask = page.render({ canvasContext: ctx, viewport, canvas });
          return renderTask.promise;
        }
        return undefined;
      })
      .catch((err) => {
        const name = err instanceof Error ? err.name : "";
        if (!cancelled && name !== "RenderingCancelledException") {
          setPdfError(
            `PDFページの描画に失敗しました: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      });
    return () => {
      cancelled = true;
      renderTask?.cancel();
    };
  }, [pdfDoc, currentPage, zoom]);

  const commitChange = (next: UiStampField[], pushHist = true) => {
    if (pushHist) {
      setHistory((h) => [...h.slice(-19), localFields]);
      setRedoStack([]);
    }
    setLocalFields(next);
  };

  const handleAddField = (item: (typeof PALETTE_ITEMS)[number], xNorm = 0.4, yNorm = 0.4) => {
    if (readOnly) return;
    const signer = signers.find((s) => s.id === activeSignerId) ?? signers[0];
    const newField: UiStampField = {
      fieldId: crypto.randomUUID(),
      pageIndex: currentPage,
      fieldType: item.type,
      signerId: signer?.id ?? activeSignerId,
      xNorm: Math.min(Math.max(xNorm, 0), 1 - item.w),
      yNorm: Math.min(Math.max(yNorm, 0), 1 - item.h),
      widthNorm: item.w,
      heightNorm: item.h,
      rotationDeg: 0,
      appearanceConfig: {
        colorHex:
          SIGNER_COLORS[
            Math.max(0, signers.findIndex((s) => s.id === activeSignerId)) % SIGNER_COLORS.length
          ] ?? "#c82828",
      },
    };
    const next = [...localFields, newField];
    commitChange(next);
    setSelectedId(newField.fieldId);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragState || readOnly) return;
    const dxNorm = (e.clientX - dragState.startX) / pagePx.width;
    const dyNorm = (e.clientY - dragState.startY) / pagePx.height;
    const next = localFields.map((f) => {
      if (f.fieldId !== dragState.fieldId) return f;
      if (dragState.mode === "move") {
        return {
          ...f,
          xNorm: Math.min(Math.max(dragState.origField.xNorm + dxNorm, 0), 1 - f.widthNorm),
          yNorm: Math.min(Math.max(dragState.origField.yNorm + dyNorm, 0), 1 - f.heightNorm),
        };
      }
      return {
        ...f,
        widthNorm: Math.min(Math.max(dragState.origField.widthNorm + dxNorm, 0.03), 1 - f.xNorm),
        heightNorm: Math.min(Math.max(dragState.origField.heightNorm + dyNorm, 0.03), 1 - f.yNorm),
      };
    });
    setLocalFields(next);
  };

  const onPointerUp = () => {
    if (dragState) {
      setDragState(null);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (readOnly || !selectedId) return;
    const step = e.shiftKey ? 0.02 : 0.005;
    if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) {
      e.preventDefault();
      const next = localFields.map((f) => {
        if (f.fieldId !== selectedId) return f;
        if (e.key === "ArrowLeft") return { ...f, xNorm: Math.max(0, f.xNorm - step) };
        if (e.key === "ArrowRight") return { ...f, xNorm: Math.min(1 - f.widthNorm, f.xNorm + step) };
        if (e.key === "ArrowUp") return { ...f, yNorm: Math.max(0, f.yNorm - step) };
        return { ...f, yNorm: Math.min(1 - f.heightNorm, f.yNorm + step) };
      });
      commitChange(next);
    }
  };

  const selectedField = localFields.find((f) => f.fieldId === selectedId) ?? null;

  return (
    <div>
      {pdfError && <div className="notice notice-error">{pdfError}</div>}
      <div className="card" style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", padding: "10px 14px" }}>
        <button type="button" className="btn" disabled={currentPage <= 0} onClick={() => setCurrentPage((p) => p - 1)}>
          前ページ
        </button>
        <span>
          ページ {currentPage + 1} / {numPages}
        </span>
        <button type="button" className="btn" disabled={currentPage >= numPages - 1} onClick={() => setCurrentPage((p) => p + 1)}>
          次ページ
        </button>
        <button type="button" className="btn" onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.15).toFixed(2)))}>
          縮小
        </button>
        <span>{Math.round(zoom * 100)}%</span>
        <button type="button" className="btn" onClick={() => setZoom((z) => Math.min(2.0, +(z + 0.15).toFixed(2)))}>
          拡大
        </button>
        {!readOnly && (
          <>
            <button
              type="button"
              className="btn"
              disabled={history.length === 0}
              onClick={() => {
                const prev = history[history.length - 1];
                if (prev) {
                  setRedoStack((r) => [...r, localFields]);
                  setHistory((h) => h.slice(0, -1));
                  setLocalFields(prev);
                }
              }}
            >
              元に戻す
            </button>
            <button
              type="button"
              className="btn"
              disabled={redoStack.length === 0}
              onClick={() => {
                const next = redoStack[redoStack.length - 1];
                if (next) {
                  setHistory((h) => [...h, localFields]);
                  setRedoStack((r) => r.slice(0, -1));
                  setLocalFields(next);
                }
              }}
            >
              やり直し
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={saveStatus === "saving"}
              onClick={() => void onSaveFields(localFields)}
            >
              {saveStatus === "saving" ? "保存中..." : "押印位置を保存"}
            </button>
          </>
        )}
        <span className="badge">
          {saveStatus === "saved" ? "保存済み" : saveStatus === "error" ? "保存失敗（配置保持）" : "未保存変更あり"}
        </span>
      </div>

      <div className="editor-shell">
        <aside className="editor-pane">
          <h4 style={{ marginTop: 0 }}>1. 対象署名者</h4>
          <select value={activeSignerId} onChange={(e) => setActiveSignerId(e.target.value)} disabled={readOnly}>
            {signers.map((s, idx) => (
              <option key={s.id} value={s.id}>
                #{s.sequence} {s.displayName} ({s.roleLabel}) [{SIGNER_COLORS[idx % SIGNER_COLORS.length]}]
              </option>
            ))}
          </select>

          <h4>2. 押印・入力ツール</h4>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {PALETTE_ITEMS.map((item) => (
              <button
                key={item.type}
                type="button"
                className="btn"
                disabled={readOnly}
                draggable={!readOnly}
                onDragStart={(e) => e.dataTransfer.setData("application/x-stamp-type", item.type)}
                onClick={() => handleAddField(item)}
              >
                + {item.label}
              </button>
            ))}
          </div>
          <p style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 10 }}>
            ※ 丸印などの印影は視覚表示であり、法務局届出印・実印や電子署名そのものではありません。
          </p>
        </aside>

        <section
          className="pdf-stage-wrap"
          tabIndex={0}
          onKeyDown={handleKeyDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
        >
          <div
            ref={pageBoxRef}
            className="pdf-page-box"
            style={{ width: pagePx.width, height: pagePx.height }}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              const type = e.dataTransfer.getData("application/x-stamp-type") as StampFieldType;
              const item = PALETTE_ITEMS.find((p) => p.type === type);
              if (!item || !pageBoxRef.current) return;
              const rect = pageBoxRef.current.getBoundingClientRect();
              const xNorm = (e.clientX - rect.left) / rect.width;
              const yNorm = (e.clientY - rect.top) / rect.height;
              handleAddField(item, xNorm, yNorm);
            }}
          >
            <canvas ref={canvasRef} style={{ display: "block" }} />
            {localFields
              .filter((f) => f.pageIndex === currentPage)
              .map((field) => {
                const signerIdx = Math.max(0, signers.findIndex((s) => s.id === field.signerId));
                const assignedSigner = signers.find((s) => s.id === field.signerId);
                const color = field.appearanceConfig.colorHex ?? SIGNER_COLORS[signerIdx % SIGNER_COLORS.length]!;
                const isSelected = field.fieldId === selectedId;
                const hintText = (
                  field.appearanceConfig.label ??
                  field.appearanceConfig.textValue ??
                  field.appearanceConfig.dateText ??
                  ""
                ).trim();
                return (
                  <div
                    key={field.fieldId}
                    className={`stamp-overlay ${isSelected ? "selected" : ""}`}
                    style={{
                      left: `${field.xNorm * 100}%`,
                      top: `${field.yNorm * 100}%`,
                      width: `${field.widthNorm * 100}%`,
                      height: `${field.heightNorm * 100}%`,
                      transform: `rotate(${field.rotationDeg}deg)`,
                      borderColor: color,
                      borderStyle: isSelected ? "solid" : "dashed",
                      borderWidth: 2,
                    }}
                    onPointerDown={(e) => {
                      e.stopPropagation();
                      setSelectedId(field.fieldId);
                      if (readOnly) return;
                      e.currentTarget.setPointerCapture(e.pointerId);
                      setDragState({
                        mode: "move",
                        fieldId: field.fieldId,
                        startX: e.clientX,
                        startY: e.clientY,
                        origField: { ...field },
                      });
                    }}
                  >
                    <div className="stamp-slot-editor" style={{ color }}>
                      <span style={{ fontSize: 10, fontWeight: 700, whiteSpace: "nowrap" }}>
                        #{assignedSigner?.sequence ?? signerIdx + 1} {assignedSigner?.displayName ?? "署名者"}
                      </span>
                      <span style={{ fontSize: 11, fontWeight: 600 }}>
                        [{STAMP_TYPE_LABELS[field.fieldType]}]
                      </span>
                      {hintText && (
                        <span style={{ fontSize: 10, color: "#526074", whiteSpace: "nowrap" }}>
                          ({hintText.slice(0, 10)})
                        </span>
                      )}
                    </div>
                    {!readOnly && isSelected && (
                      <div
                        className="resize-handle"
                        onPointerDown={(e) => {
                          e.stopPropagation();
                          e.currentTarget.setPointerCapture(e.pointerId);
                          setDragState({
                            mode: "resize",
                            fieldId: field.fieldId,
                            startX: e.clientX,
                            startY: e.clientY,
                            origField: { ...field },
                          });
                        }}
                      />
                    )}
                  </div>
                );
              })}
          </div>
        </section>

        <aside className="editor-pane">
          <h4 style={{ marginTop: 0 }}>フィールド位置設定</h4>
          <p style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 0 }}>
            送信側では「どこに誰が押印するか」の位置と枠種別のみを指定します。印影文字や日付の確定・押印操作は各署名者が署名画面で直接行います。
          </p>
          {!selectedField ? (
            <p style={{ fontSize: 13, color: "var(--text-muted)" }}>
              PDF上の押印・入力枠を選択してください（矢印キーで微調整可能）。
            </p>
          ) : (
            <div>
              <label>署名者</label>
              <select
                value={selectedField.signerId}
                disabled={readOnly}
                onChange={(e) =>
                  commitChange(
                    localFields.map((f) =>
                      f.fieldId === selectedField.fieldId ? { ...f, signerId: e.target.value } : f
                    )
                  )
                }
              >
                {signers.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.sequence} {s.displayName}
                  </option>
                ))}
              </select>

              <label>初期ヒントラベル（任意・署名者が変更可）</label>
              <input
                value={selectedField.appearanceConfig.label ?? ""}
                disabled={readOnly}
                onChange={(e) =>
                  commitChange(
                    localFields.map((f) =>
                      f.fieldId === selectedField.fieldId
                        ? { ...f, appearanceConfig: { ...f.appearanceConfig, label: e.target.value } }
                        : f
                    ),
                    false
                  )
                }
              />

              {(selectedField.fieldType === "date_stamp" || selectedField.fieldType === "date") && (
                <>
                  <label>日付テキスト</label>
                  <input
                    value={selectedField.appearanceConfig.dateText ?? ""}
                    disabled={readOnly}
                    onChange={(e) =>
                      commitChange(
                        localFields.map((f) =>
                          f.fieldId === selectedField.fieldId
                            ? { ...f, appearanceConfig: { ...f.appearanceConfig, dateText: e.target.value } }
                            : f
                        ),
                        false
                      )
                    }
                  />
                </>
              )}

              {selectedField.fieldType === "text" && (
                <>
                  <label>表示テキスト</label>
                  <input
                    value={selectedField.appearanceConfig.textValue ?? ""}
                    disabled={readOnly}
                    onChange={(e) =>
                      commitChange(
                        localFields.map((f) =>
                          f.fieldId === selectedField.fieldId
                            ? { ...f, appearanceConfig: { ...f.appearanceConfig, textValue: e.target.value } }
                            : f
                        ),
                        false
                      )
                    }
                  />
                </>
              )}

              {selectedField.fieldType === "checkbox" && (
                <label style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 8 }}>
                  <input
                    type="checkbox"
                    style={{ width: "auto", marginBottom: 0 }}
                    checked={Boolean(selectedField.appearanceConfig.checked)}
                    disabled={readOnly}
                    onChange={(e) =>
                      commitChange(
                        localFields.map((f) =>
                          f.fieldId === selectedField.fieldId
                            ? { ...f, appearanceConfig: { ...f.appearanceConfig, checked: e.target.checked } }
                            : f
                        ),
                        false
                      )
                    }
                  />
                  チェック済みとして描画
                </label>
              )}

              <label>回転角度 (度)</label>
              <input
                type="number"
                value={selectedField.rotationDeg}
                disabled={readOnly}
                onChange={(e) =>
                  commitChange(
                    localFields.map((f) =>
                      f.fieldId === selectedField.fieldId
                        ? { ...f, rotationDeg: Number(e.target.value) || 0 }
                        : f
                    ),
                    false
                  )
                }
              />

              <p className="mono">
                x={selectedField.xNorm.toFixed(3)}, y={selectedField.yNorm.toFixed(3)}, w=
                {selectedField.widthNorm.toFixed(3)}, h={selectedField.heightNorm.toFixed(3)}
              </p>

              {!readOnly && (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => {
                    commitChange(localFields.filter((f) => f.fieldId !== selectedField.fieldId));
                    setSelectedId(null);
                  }}
                >
                  削除
                </button>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
