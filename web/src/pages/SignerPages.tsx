import React, { useEffect, useRef, useState } from "react";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { Link, useLoaderData, useNavigate, useParams } from "react-router";
import { PdfDocumentPreview } from "../features/pdf-editor/PdfStampEditor.tsx";
import { apiFetch, refreshAuthCsrf } from "../lib/api.ts";
import {
  bytesToBase64,
  derivePqConsentKey,
  signPqConsent,
  signPqEnroll,
  takePrfOutput,
  withPrfCreate,
  withPrfGet,
} from "../lib/pq-consent-key.ts";
import { localDateIso } from "../lib/dates.ts";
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
  /** none: no passkey yet; needs_pq_enroll: passkey registered but its ML-DSA key is not enrolled yet. */
  passkeyState: "none" | "needs_pq_enroll" | "ready";
  /** Set when this signer already consented with a passkey but signing has not finished yet. */
  pendingIntentId: string | null;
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
  const todayIso = localDateIso();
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

  if (info.pendingIntentId) {
    // Stamps and identity are locked after consent; go straight to finishing the signature.
    return (
      <div className="container" style={{ maxWidth: 680 }}>
        <div className="card">
          <SignerStepBar active={2} />
          <h2>締結の完了</h2>
          <p>対象契約: <strong>{info.title}</strong></p>
          <div className="notice">パスキーによる同意は記録済みです。次の画面で締結を完了してください。</div>
          <button type="button" className="btn btn-primary" onClick={() => navigate(`/sign/${token}/auth`)}>
            締結の完了へ進む
          </button>
        </div>
      </div>
    );
  }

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

interface IntentParty {
  displayName: string;
  organizationName: string;
  email: string;
  chat: { service: string; id: string } | null;
}

interface SigningIntentChallenge {
  intentId: string;
  canonicalIntentHash: string;
  /** SHA-256 of the enrolled ML-DSA public key, to catch a different passkey before signing. */
  pqPublicKeySha256: string;
  intentPayload: {
    documentSha256: string;
    contractTitle: string;
    issuer: { organizationName: string; userDisplayName: string; email: string; chat: IntentParty["chat"] };
    signer: IntentParty & { sequence: number };
    otherSigners: Array<IntentParty & { sequence: number }>;
  };
  webauthn: {
    challengeId: string;
    options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
  };
}

function PartyContact({ label, name, org, email, chat }: { label: string; name: string; org: string; email: string; chat: IntentParty["chat"] }) {
  return (
    <p style={{ margin: "4px 0" }}>
      {label}: <strong>{name}</strong>
      {org ? `（${org}）` : ""} / {email}
      {chat ? ` / ${chat.service}: ${chat.id}` : ""}
    </p>
  );
}

const PRF_UNSUPPORTED_MESSAGE =
  "この端末・ブラウザでは、耐量子の署名に必要なパスキーの機能（PRF）が使えません。Chrome・Edge、または iPhone・iPad の Safari など、対応する環境で同じリンクを開いてください。";

/** Derives the ML-DSA-65 key from the passkey PRF and registers its public key. The PRF output stays in the browser. */
async function enrollPqKey(token: string): Promise<void> {
  const opts = await apiFetch<{
    challengeId: string;
    options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
  }>(`/sign/${token}/pq/enroll/options`, { method: "POST" });
  const assertion = await startAuthentication({ optionsJSON: opts.options, overrideGetOptions: withPrfGet });
  const { response, prfOutput } = takePrfOutput(assertion);
  if (!prfOutput) throw new Error(PRF_UNSUPPORTED_MESSAGE);
  const { publicKey, secretKey } = await derivePqConsentKey(prfOutput);
  const signature = signPqEnroll(secretKey, opts.options.challenge);
  await apiFetch(`/sign/${token}/pq/enroll/verify`, {
    method: "POST",
    body: JSON.stringify({
      challengeId: opts.challengeId,
      response,
      mldsa65PublicKey: bytesToBase64(publicKey),
      mldsa65Signature: bytesToBase64(signature),
    }),
  });
}

/** Screen 8: Passkey authentication & explicit signing consent over the displayed intent */
export function SignerAuthenticatePage() {
  const { token } = useParams();
  const info = useLoaderData() as SignerInviteInfo;
  const navigate = useNavigate();
  const [passkeyState, setPasskeyState] = useState(info.passkeyState);
  const hasPasskey = passkeyState === "ready";
  const [intent, setIntent] = useState<SigningIntentChallenge | null>(null);
  const [pendingIntentId, setPendingIntentId] = useState<string | null>(info.pendingIntentId);
  const [err, setErr] = useState("");
  // Not an error: the consent is recorded and the signer only waits for the previous signer.
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const handleRegisterPasskey = async () => {
    setErr("");
    setNote("");
    setBusy(true);
    try {
      const regOpts = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startRegistration>[0]["optionsJSON"];
      }>(`/sign/${token}/webauthn/register/options`, { method: "POST" });
      const att = await startRegistration({ optionsJSON: regOpts.options, overrideCreateOptions: withPrfCreate });
      await apiFetch(`/sign/${token}/webauthn/register/verify`, {
        method: "POST",
        body: JSON.stringify({ challengeId: regOpts.challengeId, response: att }),
      });
      setPasskeyState("needs_pq_enroll");
      await enrollPqKey(token!);
      setPasskeyState("ready");
    } catch (e2) {
      const msg = e2 instanceof Error ? e2.message : "";
      setErr(
        msg.includes("SIGNER_PASSKEY_ALREADY_REGISTERED")
          ? "このメールアドレスのパスキーは登録済みです。端末を変えた場合は発行者に再設定を依頼してください。"
          : msg || "パスキー登録に失敗しました"
      );
    } finally {
      setBusy(false);
    }
  };

  const handleEnrollPqKey = async () => {
    setErr("");
    setNote("");
    setBusy(true);
    try {
      await enrollPqKey(token!);
      setPasskeyState("ready");
    } catch (e2) {
      setErr(e2 instanceof Error && e2.message ? e2.message : "耐量子の鍵の登録に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  const handlePrepareIntent = async () => {
    setErr("");
    setNote("");
    setBusy(true);
    try {
      setIntent(await apiFetch<SigningIntentChallenge>(`/sign/${token}/intent`, { method: "POST" }));
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "署名内容の準備に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  const completeSigning = async (intentId: string) => {
    const done = await apiFetch<{ signedPdfSha256: string; contractCompleted: boolean }>(`/sign/${token}/complete`, {
      method: "POST",
      body: JSON.stringify({ intentId }),
    });
    navigate(
      `/sign/${token}/completed?sha=${done.signedPdfSha256}&done=${done.contractCompleted ? "1" : "0"}&contractId=${encodeURIComponent(info.contractId)}`
    );
  };

  const showCompleteError = (e2: unknown) => {
    const msg = e2 instanceof Error ? e2.message : "";
    if (msg.includes("PRIOR_SIGNER_NOT_COMPLETED")) {
      setNote(
        "パスキーによる同意は記録しました。前の署名者の締結がまだのため、まだ締結できません。前の署名者の締結が済んだら、同じリンクを開いて「締結を完了する」を押してください。"
      );
    } else {
      setErr(`パスキーによる同意は記録しました。締結の処理が完了しなかったため、「締結を完了する」をもう一度押してください。（${msg || "署名処理に失敗しました"}）`);
    }
  };

  const handleSignWithPasskey = async () => {
    if (!intent) return;
    setErr("");
    setNote("");
    setBusy(true);
    let confirmed = false;
    try {
      const assertion = await startAuthentication({ optionsJSON: intent.webauthn.options, overrideGetOptions: withPrfGet });
      const { response, prfOutput } = takePrfOutput(assertion);
      if (!prfOutput) throw new Error(PRF_UNSUPPORTED_MESSAGE);
      const { publicKey, secretKey } = await derivePqConsentKey(prfOutput);
      const pkHash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(publicKey))))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      if (pkHash !== intent.pqPublicKeySha256) {
        secretKey.fill(0);
        throw new Error("登録したパスキーとは別のパスキーで認証しました。このメールアドレスで登録したパスキーで、もう一度お試しください。");
      }
      const mldsa65Signature = signPqConsent(secretKey, intent.canonicalIntentHash);
      await apiFetch(`/sign/${token}/intent/confirm`, {
        method: "POST",
        body: JSON.stringify({
          intentId: intent.intentId,
          webauthnChallengeId: intent.webauthn.challengeId,
          webauthnResponse: response,
          mldsa65SignatureB64: bytesToBase64(mldsa65Signature),
        }),
      });
      confirmed = true;
      await completeSigning(intent.intentId);
    } catch (e2) {
      setIntent(null);
      if (confirmed) {
        // The consent stands; only the signing step is left, and it can be retried with the same intent.
        setPendingIntentId(intent.intentId);
        showCompleteError(e2);
      } else {
        // A used or expired challenge cannot be retried; prepare a fresh intent.
        setErr(e2 instanceof Error ? e2.message : "署名処理に失敗しました");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleResume = async () => {
    if (!pendingIntentId) return;
    setErr("");
    setNote("");
    setBusy(true);
    try {
      await completeSigning(pendingIntentId);
    } catch (e2) {
      showCompleteError(e2);
    } finally {
      setBusy(false);
    }
  };

  const p = intent?.intentPayload;
  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card">
        <SignerStepBar active={2} />
        <h2>本人認証と明示的な署名意思確認</h2>
        <p>対象契約: <strong>{info.title}</strong></p>
        <p className="mono">署名対象文書 SHA-256: {info.documentSha256}</p>

        {err && <div className="notice notice-error">{err}</div>}
        {note && <div className="notice">{note}</div>}

        {pendingIntentId && (
          <div>
            <p>パスキーによる同意は記録済みです。次のボタンで押印・電子署名を行い、締結を完了します。</p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleResume()}>
              {busy ? "署名処理中..." : "締結を完了する"}
            </button>
          </div>
        )}

        {!pendingIntentId && passkeyState === "needs_pq_enroll" && (
          <div className="notice">
            <p>
              パスキーは登録済みです。署名に使う耐量子の鍵を、このパスキーから作って登録します。もう一度パスキーで認証してください。
            </p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleEnrollPqKey()}>
              耐量子の鍵を登録する
            </button>
          </div>
        )}

        {!pendingIntentId && passkeyState === "none" && (
          <div className="notice">
            <p>
              このメールアドレスで初めて署名するため、お使いの端末でパスキーを登録してください。登録したパスキーは、同じ発行者からの以後の契約でも使えます。
            </p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleRegisterPasskey()}>
              パスキーを登録する
            </button>
          </div>
        )}

        {!pendingIntentId && hasPasskey && !p && (
          <div>
            <p>次のボタンで、署名する内容（文書のハッシュ・当事者と連絡先）を表示します。</p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handlePrepareIntent()}>
              {busy ? "準備中..." : "署名する内容を確認する"}
            </button>
          </div>
        )}

        {!pendingIntentId && hasPasskey && p && (
          <div>
            <div className="card" style={{ background: "var(--surface-alt)", padding: 14 }}>
              <p style={{ marginTop: 0 }}>パスキーで、次の内容に同意して署名します。</p>
              <p className="mono">文書 SHA-256（先頭 16 文字）: {p.documentSha256.slice(0, 16)}</p>
              <PartyContact
                label="発行者"
                name={p.issuer.userDisplayName}
                org={p.issuer.organizationName}
                email={p.issuer.email}
                chat={p.issuer.chat}
              />
              <PartyContact
                label="あなた"
                name={p.signer.displayName}
                org={p.signer.organizationName}
                email={p.signer.email}
                chat={p.signer.chat}
              />
              {p.otherSigners.map((o) => (
                <PartyContact
                  key={o.sequence}
                  label={`署名者 #${o.sequence}`}
                  name={o.displayName}
                  org={o.organizationName}
                  email={o.email}
                  chat={o.chat}
                />
              ))}
            </div>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleSignWithPasskey()}>
              {busy ? "署名処理中..." : "この内容で押印・締結する（パスキー）"}
            </button>
          </div>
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
            ? "全署名者の締結が完了しました。発行者から完成 PDF と完了通知（証拠パッケージの SHA-256 を記載）が届きます。記録として保存してください。"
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
