import React, { useEffect, useRef, useState } from "react";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { Link, useLoaderData, useNavigate, useParams } from "react-router";
import { PdfDocumentPreview } from "../features/pdf-editor/PdfStampEditor.tsx";
import { apiFetch, refreshAuthCsrf } from "../lib/api.ts";
import {
  isStampLikeFieldType,
  renderClientStampPreviewSvg,
  renderStampSvgToPngBase64,
  STAMP_TYPE_LABELS,
  type StampFieldType,
  type UiStampField,
} from "../lib/stamps.ts";

interface SignerStampFieldDto {
  field_id: string;
  page_index: number;
  field_type: StampFieldType;
  signer_id: string;
  x_norm: number;
  y_norm: number;
  width_norm: number;
  height_norm: number;
  rotation_deg: number;
  appearance_config_json?: string;
  signer_status?: string;
}

interface SignerInviteInfo {
  contractId: string;
  signerId: string;
  title: string;
  counterpartyName: string;
  transactionDate: string;
  documentVersion: number;
  originalFilename: string;
  documentSha256: string;
  roleLabel: string;
  invitedName: string;
  invitedOrganization: string;
  identityAssuranceMethod: string;
  hasPasskey: boolean;
  stampFields?: SignerStampFieldDto[];
  notice: string;
}

function SignerStepBar({ active }: { active: 1 | 2 | 3 }) {
  const steps = ["1. 文書・押印位置の確認", "2. 本人認証・押印締結", "3. 完了"];
  return (
    <div style={{ display: "flex", gap: 8, marginBottom: 14, flexWrap: "wrap" }}>
      {steps.map((label, idx) => {
        const stepNum = idx + 1;
        const isActive = stepNum === active;
        const isDone = stepNum < active;
        return (
          <span
            key={label}
            className="badge"
            style={{
              padding: "5px 10px",
              background: isActive ? "var(--primary)" : isDone ? "#dcfce7" : "#f1f5f9",
              color: isActive ? "#ffffff" : isDone ? "#166534" : "var(--text-muted)",
            }}
          >
            {label}
          </span>
        );
      })}
    </div>
  );
}

function buildInitialOwnFields(info: SignerInviteInfo): UiStampField[] {
  const todayIso = new Date().toISOString().slice(0, 10);
  return (info.stampFields ?? [])
    .filter((f) => f.signer_id === info.signerId && f.signer_status !== "SIGNED")
    .map((f) => {
      const parsed = f.appearance_config_json
        ? (JSON.parse(f.appearance_config_json) as UiStampField["appearanceConfig"])
        : {};
      const defaultLabel =
        parsed.label?.trim() ||
        (isStampLikeFieldType(f.field_type) ? info.invitedName || "" : "");
      const defaultDate =
        parsed.dateText?.trim() ||
        (f.field_type === "date_stamp" || f.field_type === "date" ? todayIso : "");

      return {
        fieldId: f.field_id,
        pageIndex: f.page_index,
        fieldType: f.field_type,
        signerId: f.signer_id,
        xNorm: f.x_norm,
        yNorm: f.y_norm,
        widthNorm: f.width_norm,
        heightNorm: f.height_norm,
        rotationDeg: f.rotation_deg,
        appearanceConfig: {
          ...parsed,
          label: defaultLabel,
          ...(defaultDate ? { dateText: defaultDate } : {}),
        },
      };
    });
}

/** Screen 7: Accountless External Signer Landing, Self-Stamping & Identity Declaration */
export function SignerLandingPage() {
  const { token } = useParams();
  const info = useLoaderData() as SignerInviteInfo;
  const navigate = useNavigate();
  const [declaredName, setDeclaredName] = useState(info.invitedName || "");
  const [declaredOrg, setDeclaredOrg] = useState(info.invitedOrganization || "");
  const [declaredTitle, setDeclaredTitle] = useState("");
  const [editableOwnFields, setEditableOwnFields] = useState<UiStampField[]>(() =>
    buildInitialOwnFields(info)
  );
  const [stampedIds, setStampedIds] = useState<Set<string>>(() => new Set());
  const [activeFieldId, setActiveFieldId] = useState<string | null>(
    () => buildInitialOwnFields(info)[0]?.fieldId ?? null
  );
  const [justStampedFieldId, setJustStampedFieldId] = useState<string | null>(null);
  const [currentPage, setCurrentPage] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [err, setErr] = useState("");
  const animTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (animTimerRef.current) clearTimeout(animTimerRef.current);
    };
  }, []);

  const updateOwnFieldConfig = (
    fieldId: string,
    patch: Partial<UiStampField["appearanceConfig"]>
  ) => {
    setEditableOwnFields((prev) =>
      prev.map((f) =>
        f.fieldId === fieldId
          ? { ...f, appearanceConfig: { ...f.appearanceConfig, ...patch } }
          : f
      )
    );
  };

  const pressStamp = (fieldId: string) => {
    const target = editableOwnFields.find((f) => f.fieldId === fieldId);
    if (!target) return;

    const nextStamped = new Set(stampedIds);
    nextStamped.add(fieldId);
    setStampedIds(nextStamped);
    setCurrentPage(target.pageIndex);
    setJustStampedFieldId(fieldId);
    if (animTimerRef.current) clearTimeout(animTimerRef.current);
    animTimerRef.current = setTimeout(() => setJustStampedFieldId(null), 450);

    const nextPending = editableOwnFields.find((f) => !nextStamped.has(f.fieldId));
    setActiveFieldId(nextPending ? nextPending.fieldId : fieldId);
  };

  const handleFieldClickOnPdf = (fieldId: string) => {
    const target = editableOwnFields.find((f) => f.fieldId === fieldId);
    if (!target) return;
    setActiveFieldId(fieldId);
    if (target.fieldType === "checkbox") {
      updateOwnFieldConfig(fieldId, { checked: !target.appearanceConfig.checked });
      const nextStamped = new Set(stampedIds);
      nextStamped.add(fieldId);
      setStampedIds(nextStamped);
    }
  };

  const jumpToNextPending = () => {
    const nextPending = editableOwnFields.find((f) => !stampedIds.has(f.fieldId));
    if (!nextPending) return;
    setActiveFieldId(nextPending.fieldId);
    setCurrentPage(nextPending.pageIndex);
  };

  const allStamped =
    editableOwnFields.length === 0 || stampedIds.size >= editableOwnFields.length;
  const remainingCount = Math.max(0, editableOwnFields.length - stampedIds.size);
  const activeField =
    editableOwnFields.find((f) => f.fieldId === activeFieldId) ?? editableOwnFields[0] ?? null;

  const handleConfirmReview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!allStamped) {
      setErr(`未押印・未入力の枠が ${remainingCount} 箇所あります。すべて押印・入力してください。`);
      return;
    }
    setErr("");
    setSubmitting(true);
    try {
      if (editableOwnFields.length > 0) {
        const serializedFields = [];
        for (const f of editableOwnFields) {
          const color = f.appearanceConfig.colorHex ?? "#c82828";
          const renderedPngBase64 = await renderStampSvgToPngBase64(f, color);
          serializedFields.push({
            fieldId: f.fieldId,
            ...(f.appearanceConfig.label !== undefined
              ? { label: f.appearanceConfig.label }
              : {}),
            ...(f.appearanceConfig.subLabel !== undefined
              ? { subLabel: f.appearanceConfig.subLabel }
              : {}),
            ...(f.appearanceConfig.dateText !== undefined
              ? { dateText: f.appearanceConfig.dateText }
              : {}),
            ...(f.appearanceConfig.textValue !== undefined
              ? { textValue: f.appearanceConfig.textValue }
              : {}),
            ...(f.appearanceConfig.checked !== undefined
              ? { checked: f.appearanceConfig.checked }
              : {}),
            renderedPngBase64,
          });
        }

        await apiFetch(`/sign/${token}/stamps`, {
          method: "PUT",
          body: JSON.stringify({ fields: serializedFields }),
        });
      }

      await apiFetch(`/sign/${token}/identity`, {
        method: "POST",
        body: JSON.stringify({
          declaredName,
          declaredOrganization: declaredOrg,
          declaredTitle,
        }),
      });
      navigate(`/sign/${token}/auth`);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "確認登録エラー");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="container" style={{ maxWidth: 1180 }}>
      <div className="card">
        <SignerStepBar active={1} />
        <h2>文書内容の確認・ご自身での押印（アカウント登録不要）</h2>
        <p>
          契約名: <strong>{info.title}</strong> | 取引先: {info.counterpartyName} | あなたの役割: {info.roleLabel}
        </p>
        <p className="mono">
          対象文書 (v{info.documentVersion}): {info.originalFilename} | SHA-256: {info.documentSha256}
        </p>
        <div className="notice">{info.notice}</div>

        <div className={editableOwnFields.length > 0 ? "signer-stage-grid" : undefined}>
          <div>
            {activeField && (
              <div
                className="card"
                style={{
                  padding: "10px 14px",
                  marginBottom: 10,
                  background: stampedIds.has(activeField.fieldId) ? "#f0fdf4" : "#fff7f6",
                  borderColor: stampedIds.has(activeField.fieldId) ? "#86efac" : "#f3b4b4",
                  display: "flex",
                  gap: 10,
                  alignItems: "center",
                  flexWrap: "wrap",
                }}
              >
                <span className="badge">
                  選択中: {STAMP_TYPE_LABELS[activeField.fieldType]} (P.{activeField.pageIndex + 1})
                </span>
                {isStampLikeFieldType(activeField.fieldType) && (
                  <input
                    style={{ width: 180, marginBottom: 0 }}
                    placeholder="印影に表示する文字"
                    value={activeField.appearanceConfig.label ?? ""}
                    onChange={(e) =>
                      updateOwnFieldConfig(activeField.fieldId, { label: e.target.value })
                    }
                  />
                )}
                {activeField.fieldType === "text" && (
                  <input
                    style={{ width: 200, marginBottom: 0 }}
                    placeholder="記入テキスト"
                    value={activeField.appearanceConfig.textValue ?? ""}
                    onChange={(e) =>
                      updateOwnFieldConfig(activeField.fieldId, { textValue: e.target.value })
                    }
                  />
                )}
                {(activeField.fieldType === "date_stamp" || activeField.fieldType === "date") && (
                  <input
                    style={{ width: 150, marginBottom: 0 }}
                    placeholder="YYYY-MM-DD"
                    value={activeField.appearanceConfig.dateText ?? ""}
                    onChange={(e) =>
                      updateOwnFieldConfig(activeField.fieldId, { dateText: e.target.value })
                    }
                  />
                )}
                {activeField.fieldType !== "checkbox" && (
                  <button
                    type="button"
                    className="btn btn-hanko"
                    onClick={() => pressStamp(activeField.fieldId)}
                  >
                    {stampedIds.has(activeField.fieldId)
                      ? "文字を反映して押し直す"
                      : isStampLikeFieldType(activeField.fieldType)
                        ? "この位置に押印する"
                        : "記入を反映する"}
                  </button>
                )}
              </div>
            )}

            <PdfDocumentPreview
              pdfUrl={`/api/v1/sign/${token}/document`}
              fields={editableOwnFields}
              currentPage={currentPage}
              onPageChange={setCurrentPage}
              activeFieldId={activeFieldId}
              stampedFieldIds={stampedIds}
              justStampedFieldId={justStampedFieldId}
              onFieldClick={handleFieldClickOnPdf}
            />
          </div>

          {editableOwnFields.length > 0 && (
            <aside className="editor-pane">
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: 8,
                }}
              >
                <h4 style={{ margin: 0 }}>あなたの押印・入力欄</h4>
                <span className={`badge ${allStamped ? "badge-valid" : "badge-indeterminate"}`}>
                  完了 {stampedIds.size} / {editableOwnFields.length}
                </span>
              </div>
              <p style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 0 }}>
                送信者から指定された枠に、ご自身で印影文字・日付を入力し「この位置に押印する」を押してください。
              </p>

              {!allStamped && (
                <button
                  type="button"
                  className="btn"
                  style={{ width: "100%", justifyContent: "center", marginBottom: 10 }}
                  onClick={jumpToNextPending}
                >
                  次の未押印枠へ移動（残り {remainingCount} 箇所）
                </button>
              )}

              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {editableOwnFields.map((field, idx) => {
                  const color = field.appearanceConfig.colorHex ?? "#c82828";
                  const isStamped = stampedIds.has(field.fieldId);
                  const isActive = activeField?.fieldId === field.fieldId;
                  return (
                    <div
                      key={field.fieldId}
                      className="card"
                      style={{
                        padding: 12,
                        marginBottom: 0,
                        borderColor: isActive ? color : isStamped ? "#86efac" : "var(--border)",
                        background: isActive ? "#fbfdff" : "#ffffff",
                      }}
                      onClick={() => {
                        setActiveFieldId(field.fieldId);
                        setCurrentPage(field.pageIndex);
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          marginBottom: 8,
                        }}
                      >
                        <strong style={{ fontSize: 13 }}>
                          #{idx + 1} {STAMP_TYPE_LABELS[field.fieldType]} (P.{field.pageIndex + 1})
                        </strong>
                        <span className={`badge ${isStamped ? "badge-valid" : ""}`}>
                          {isStamped ? "押印済 ✓" : "未押印"}
                        </span>
                      </div>

                      <div style={{ display: "flex", gap: 10, alignItems: "center", marginBottom: 8 }}>
                        <div
                          style={{
                            width: 68,
                            height: 48,
                            flexShrink: 0,
                            border: "1px solid var(--border)",
                            borderRadius: 6,
                            padding: 2,
                            background: "#ffffff",
                          }}
                          dangerouslySetInnerHTML={{
                            __html: renderClientStampPreviewSvg(field, color),
                          }}
                        />
                        <div style={{ flex: 1, minWidth: 0 }}>
                          {isStampLikeFieldType(field.fieldType) && (
                            <>
                              <label>印影の文字</label>
                              <input
                                style={{ marginBottom: 6 }}
                                value={field.appearanceConfig.label ?? ""}
                                onChange={(e) =>
                                  updateOwnFieldConfig(field.fieldId, { label: e.target.value })
                                }
                              />
                            </>
                          )}
                          {(field.fieldType === "company_round" ||
                            field.fieldType === "title_stamp" ||
                            field.fieldType === "date_stamp") && (
                            <>
                              <label>役職・補足文字（任意）</label>
                              <input
                                style={{ marginBottom: 6 }}
                                value={field.appearanceConfig.subLabel ?? ""}
                                onChange={(e) =>
                                  updateOwnFieldConfig(field.fieldId, { subLabel: e.target.value })
                                }
                              />
                            </>
                          )}
                          {(field.fieldType === "date_stamp" || field.fieldType === "date") && (
                            <>
                              <label>日付</label>
                              <input
                                style={{ marginBottom: 6 }}
                                value={field.appearanceConfig.dateText ?? ""}
                                onChange={(e) =>
                                  updateOwnFieldConfig(field.fieldId, { dateText: e.target.value })
                                }
                              />
                            </>
                          )}
                          {field.fieldType === "text" && (
                            <>
                              <label>入力テキスト</label>
                              <input
                                style={{ marginBottom: 6 }}
                                value={field.appearanceConfig.textValue ?? ""}
                                onChange={(e) =>
                                  updateOwnFieldConfig(field.fieldId, { textValue: e.target.value })
                                }
                              />
                            </>
                          )}
                          {field.fieldType === "checkbox" && (
                            <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
                              <input
                                type="checkbox"
                                style={{ width: "auto", marginBottom: 0 }}
                                checked={Boolean(field.appearanceConfig.checked)}
                                onChange={(e) => {
                                  updateOwnFieldConfig(field.fieldId, {
                                    checked: e.target.checked,
                                  });
                                  const nextStamped = new Set(stampedIds);
                                  nextStamped.add(field.fieldId);
                                  setStampedIds(nextStamped);
                                }}
                              />
                              確認チェックを入れる
                            </label>
                          )}
                        </div>
                      </div>

                      {field.fieldType !== "checkbox" && (
                        <button
                          type="button"
                          className={`btn ${isStamped ? "" : "btn-hanko"}`}
                          style={{ width: "100%", justifyContent: "center" }}
                          onClick={(e) => {
                            e.stopPropagation();
                            pressStamp(field.fieldId);
                          }}
                        >
                          {isStamped
                            ? "文字を変更して押し直す"
                            : isStampLikeFieldType(field.fieldType)
                              ? "この位置に押印する"
                              : "記入内容を確定する"}
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            </aside>
          )}
        </div>

        {err && <div className="notice notice-error">{err}</div>}
        <form onSubmit={(e) => void handleConfirmReview(e)}>
          <h4>署名者名義の確認・申告</h4>
          <div className="grid-2">
            <div>
              <label>署名者氏名 *</label>
              <input value={declaredName} onChange={(e) => setDeclaredName(e.target.value)} required />
            </div>
            <div>
              <label>会社・組織名</label>
              <input value={declaredOrg} onChange={(e) => setDeclaredOrg(e.target.value)} />
            </div>
          </div>
          <label>役職</label>
          <input value={declaredTitle} onChange={(e) => setDeclaredTitle(e.target.value)} />
          {!allStamped && (
            <div className="notice notice-warn">
              右の押印欄（またはPDF上の赤い枠）から、残り {remainingCount} 箇所の押印・入力を完了すると次へ進めます。
            </div>
          )}
          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting || !allStamped}
          >
            {submitting ? "押印データを保存中..." : "文書内容・押印を確認し、本人認証へ進む"}
          </button>
        </form>
      </div>
    </div>
  );
}

/** Screen 8: WebAuthn Auth / TOTP Fallback & Explicit Signing Consent */
export function SignerAuthenticatePage() {
  const { token } = useParams();
  const info = useLoaderData() as SignerInviteInfo;
  const navigate = useNavigate();
  const [hasPasskey, setHasPasskey] = useState(info.hasPasskey);
  const [totpMode, setTotpMode] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const handleRegisterPasskey = async () => {
    setErr("");
    setBusy(true);
    try {
      const regOpts = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startRegistration>[0]["optionsJSON"];
      }>(`/sign/${token}/webauthn/register/options`, { method: "POST" });
      const att = await startRegistration({ optionsJSON: regOpts.options });
      await apiFetch(`/sign/${token}/webauthn/register/verify`, {
        method: "POST",
        body: JSON.stringify({ challengeId: regOpts.challengeId, response: att }),
      });
      setHasPasskey(true);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "パスキー登録に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  const handleSignWithWebAuthn = async () => {
    setErr("");
    setBusy(true);
    try {
      const intentRes = await apiFetch<{
        intentId: string;
        webauthn: {
          challengeId: string;
          options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
        };
      }>(`/sign/${token}/intent`, {
        method: "POST",
        body: JSON.stringify({ authMethod: "webauthn" }),
      });

      const assertion = await startAuthentication({ optionsJSON: intentRes.webauthn.options });
      await apiFetch(`/sign/${token}/intent/confirm`, {
        method: "POST",
        body: JSON.stringify({
          intentId: intentRes.intentId,
          webauthnChallengeId: intentRes.webauthn.challengeId,
          webauthnResponse: assertion,
        }),
      });
      const done = await apiFetch<{ signedPdfSha256: string; contractCompleted: boolean }>(
        `/sign/${token}/complete`,
        {
          method: "POST",
          body: JSON.stringify({ intentId: intentRes.intentId }),
        }
      );
      navigate(
        `/sign/${token}/completed?sha=${done.signedPdfSha256}&done=${done.contractCompleted ? "1" : "0"}&contractId=${encodeURIComponent(info.contractId)}`
      );
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "署名処理に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  const handleSignWithTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const intentRes = await apiFetch<{ intentId: string }>(`/sign/${token}/intent`, {
        method: "POST",
        body: JSON.stringify({ authMethod: "totp" }),
      });
      await apiFetch(`/sign/${token}/intent/confirm`, {
        method: "POST",
        body: JSON.stringify({ intentId: intentRes.intentId, totpCode }),
      });
      const done = await apiFetch<{ signedPdfSha256: string; contractCompleted: boolean }>(
        `/sign/${token}/complete`,
        {
          method: "POST",
          body: JSON.stringify({ intentId: intentRes.intentId }),
        }
      );
      navigate(
        `/sign/${token}/completed?sha=${done.signedPdfSha256}&done=${done.contractCompleted ? "1" : "0"}&contractId=${encodeURIComponent(info.contractId)}`
      );
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "TOTP署名処理に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card">
        <SignerStepBar active={2} />
        <h2>本人認証と明示的な署名意思確認</h2>
        <p>対象契約: <strong>{info.title}</strong></p>
        <p className="mono">署名対象文書 SHA-256: {info.documentSha256}</p>

        {err && <div className="notice notice-error">{err}</div>}

        {!hasPasskey && !totpMode && (
          <div className="notice">
            <p>初回署名のため、まずお使いの端末でパスキーを登録してください。</p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleRegisterPasskey()}>
              パスキーを登録する
            </button>
          </div>
        )}

        {hasPasskey && !totpMode && (
          <div>
            <p>以下のボタンを押すと WebAuthn 認証が起動し、上記ハッシュの文書に対する署名意思が記録・署名されます。</p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleSignWithWebAuthn()}>
              {busy ? "署名処理中..." : "この内容で押印・締結する (WebAuthn)"}
            </button>
          </div>
        )}

        <hr style={{ margin: "18px 0", border: 0, borderTop: "1px solid var(--border)" }} />
        <button type="button" className="btn" onClick={() => setTotpMode((m) => !m)}>
          管理されたTOTP代替認証を使用する
        </button>

        {totpMode && (
          <form onSubmit={(e) => void handleSignWithTotp(e)} style={{ marginTop: 12 }}>
            <div className="notice notice-warn">
              TOTP代替認証は管理された例外手段であり、証跡には「TOTP代替認証」として区別記録されます。
            </div>
            <label>6桁TOTPコード</label>
            <input value={totpCode} onChange={(e) => setTotpCode(e.target.value)} required />
            <button type="submit" className="btn btn-primary" disabled={busy}>
              この内容で押印・締結する (TOTP)
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

/** Screen 9: Signer Completed Screen */
export function SignerCompletedPage() {
  const params = new URLSearchParams(window.location.search);
  const sha = params.get("sha") ?? "-";
  const allDone = params.get("done") === "1";
  const contractId = params.get("contractId") ?? "";
  const [isOperatorSession, setIsOperatorSession] = useState(false);

  useEffect(() => {
    void refreshAuthCsrf()
      .then((res) => {
        if (res.authenticated) setIsOperatorSession(true);
      })
      .catch(() => {
        // External signers without admin session remain unauthenticated
      });
  }, []);

  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card">
        <SignerStepBar active={3} />
        <h2>署名処理が完了しました</h2>
        <p>署名済みPDFの SHA-256 ダイジェスト:</p>
        <p className="mono">{sha}</p>
        <div className="notice">
          {allDone
            ? "全署名者の締結が完了し、合意締結証明書および Evidence Package が生成されました。契約発行者から完成PDFと証跡一式を取得できます。"
            : "あなたの署名が記録されました。相手方・残りの署名者へ招待リンクを共有すると、全当事者による締結が完了します。"}
        </div>

        {isOperatorSession && (
          <div style={{ display: "flex", gap: 10, marginTop: 14, flexWrap: "wrap" }}>
            {contractId && (
              <Link to={`/contracts/${contractId}`} className="btn btn-primary">
                契約詳細へ戻る（相手方へ署名リンクを共有）
              </Link>
            )}
            <Link to="/" className="btn">
              ダッシュボードへ戻る
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}
