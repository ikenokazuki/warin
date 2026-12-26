import React, { useEffect, useRef, useState } from "react";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { Link, useLoaderData, useLocation, useNavigate, useParams } from "react-router";
import type { SignerEmailState } from "../../../src/contracts/email-confirmation.ts";
import { EmailConfirmStep } from "../components/EmailConfirmStep.tsx";
import { CopyButton } from "./ContractPages.tsx";
import { PdfDocumentPreview } from "../features/pdf-editor/PdfStampEditor.tsx";
import { ApiError, apiFetch, refreshAuthCsrf } from "../lib/api.ts";
import {
  bytesToBase64,
  derivePqConsentKey,
  signPqConsent,
  signPqEnroll,
  takePrfOutput,
  withPrfCreate,
  withPrfGet,
  withoutPrfResults,
} from "../lib/pq-consent-key.ts";
import { localDateIso } from "../lib/dates.ts";
import { intentMismatch } from "../lib/signing-check.ts";
import { SignerApiError, signerFetch } from "../lib/signer-api.ts";
import { signerStatusLines, type SignerInviteStatus } from "../lib/signer-status.ts";
import { passkeySetupActions, prfReportedUnavailable, type PasskeyState } from "../lib/passkey-setup.ts";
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
  invitedEmail: string;
  identityAssuranceMethod: string;
  /** none: no passkey yet; needs_pq_enroll: passkey registered but its ML-DSA key is not enrolled yet. */
  passkeyState: PasskeyState;
  emailConfirmation: SignerEmailState;
  stampFields?: SignerStampFieldDto[];
  notice: string;
}

/** `email`: the email confirmation applies to this signer, which adds its own step between the passkey and the stamp. */
function SignerStepBar({ active, email }: { active: number; email: boolean }) {
  const steps = email
    ? ["1. 文書の確認", "2. パスキーの登録", "3. メールアドレスの確認（初回だけ）", "4. 押印・締結", "5. 完了"]
    : ["1. 文書・押印位置の確認", "2. 本人認証・押印締結", "3. 完了"];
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
/** The dashboard URL with a copy button; shown to signers who have signed. */
function DashboardUrlNote() {
  const url = `${window.location.origin}/signer`;
  return (
    <section aria-labelledby="signer-dashboard-heading" style={{ marginTop: 14 }}>
      <h3 id="signer-dashboard-heading" style={{ fontSize: 15 }}>署名した方のダッシュボード</h3>
      <p className="mono" style={{ wordBreak: "break-all" }}>{url}</p>
      <CopyButton text={url} label="URL をコピー" />
      <p style={{ fontSize: 12, color: "var(--text-muted)" }}>ブックマークしておくと、次からはここから入れます。</p>
    </section>
  );
}

/** The invite URL of a signer who already signed: status only; files need the passkey. */
function SignerStatusPage({ status }: { status: SignerInviteStatus }) {
  const { token } = useParams();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const lines = signerStatusLines(status);

  const enter = async () => {
    setBusy(true);
    setErr("");
    try {
      const opts = await signerFetch<{
        challengeId: string;
        options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
      }>(`/sign/${token}/portal/options`, { method: "POST" });
      const response = await startAuthentication({ optionsJSON: opts.options });
      await signerFetch(`/sign/${token}/portal/verify`, {
        method: "POST",
        body: JSON.stringify({ challengeId: opts.challengeId, response }),
      });
      navigate("/signer");
    } catch (e) {
      setErr(
        e instanceof SignerApiError && e.code === "NO_SIGNER_PASSKEY"
          ? "パスキーが登録されていません。発行者に再設定を依頼してください。"
          : "パスキーでの確認に失敗しました。もう一度お試しください。"
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card">
        <h2>{status.title}</h2>
        <p>{lines.own}</p>
        <p>{lines.contract}</p>
        <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void enter()}>
          パスキーでダッシュボードへ
        </button>
        {err && <div className="notice notice-error" role="alert" style={{ marginTop: 10 }}>{err}</div>}
        <DashboardUrlNote />
      </div>
    </div>
  );
}

export function SignerLandingPage() {
  const info = useLoaderData() as { mode?: string; status?: SignerInviteStatus };
  if (info.mode === "status" && info.status) return <SignerStatusPage status={info.status} />;
  return <SignerSigningPage />;
}

function SignerSigningPage() {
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
  /** SHA-256 of the PDF on the screen; null until it is shown. */
  const [shownSha256, setShownSha256] = useState<string | null>(null);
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
    if (shownSha256 !== info.documentSha256) return;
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
      navigate(`/sign/${token}/auth`, { state: { viewedSha256: shownSha256 } });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "確認登録エラー");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="container" style={{ maxWidth: 1180 }}>
      <div className="card">
        <SignerStepBar active={1} email={info.emailConfirmation.state !== "not_applicable"} />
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

            {shownSha256 !== null && shownSha256 !== info.documentSha256 && (
              <div className="notice notice-error" role="alert">
                表示した文書の SHA-256（{shownSha256}）が、署名対象の文書と違います。押印せずに、発行者に連絡してください。
              </div>
            )}
            <PdfDocumentPreview
              pdfUrl={`/api/v1/sign/${token}/document`}
              onShownSha256={setShownSha256}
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
            disabled={submitting || !allStamped || shownSha256 !== info.documentSha256}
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
  const setupActions = passkeySetupActions(passkeyState);
  const [intent, setIntent] = useState<SigningIntentChallenge | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [emailState, setEmailState] = useState<SignerEmailState>(info.emailConfirmation);
  // Confirmed before this visit (a later contract with the same passkey): the stamp step only says so.
  const [confirmedBefore, setConfirmedBefore] = useState(info.emailConfirmation.state === "confirmed");
  const emailSteps = emailState.state !== "not_applicable";
  // From the review page of this tab: what the signer was shown there. Kept over a reload, absent in another tab.
  const viewedSha256 = (useLocation().state as { viewedSha256?: unknown } | null)?.viewedSha256;

  const refreshEmailState = async () => {
    const r = await apiFetch<{ emailConfirmation: SignerEmailState }>(`/sign/${token}/email-confirmation`);
    setEmailState(r.emailConfirmation);
  };

  const handleRegisterPasskey = async () => {
    setErr("");
    setBusy(true);
    try {
      const regOpts = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startRegistration>[0]["optionsJSON"];
      }>(`/sign/${token}/webauthn/register/options`, { method: "POST" });
      const att = await startRegistration({ optionsJSON: regOpts.options, overrideCreateOptions: withPrfCreate });
      // Do not register a passkey that already says it has no PRF: it could never make the PQ key.
      if (prfReportedUnavailable(att.clientExtensionResults)) throw new Error(PRF_UNSUPPORTED_MESSAGE);
      await apiFetch(`/sign/${token}/webauthn/register/verify`, {
        method: "POST",
        body: JSON.stringify({ challengeId: regOpts.challengeId, response: withoutPrfResults(att) }),
      });
      setPasskeyState("needs_pq_enroll");
      await enrollPqKey(token!);
      setPasskeyState("ready");
      if (emailState.state === "after_passkey") await refreshEmailState();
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
    setBusy(true);
    try {
      await enrollPqKey(token!);
      setPasskeyState("ready");
      if (emailState.state === "after_passkey") await refreshEmailState();
    } catch (e2) {
      setErr(e2 instanceof Error && e2.message ? e2.message : "耐量子の鍵の登録に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  const handlePrepareIntent = async () => {
    setErr("");
    setBusy(true);
    try {
      const received = await apiFetch<SigningIntentChallenge>(`/sign/${token}/intent`, { method: "POST" });
      const mismatch = await intentMismatch(received, String(viewedSha256));
      if (mismatch) throw new Error(mismatch);
      setIntent(received);
    } catch (e2) {
      if (e2 instanceof ApiError && e2.code === "EMAIL_CONFIRMATION_REQUIRED") {
        // The confirmation is missing after all (the feature was turned on meanwhile, or the passkey changed): back to step 3.
        setConfirmedBefore(false);
        await refreshEmailState().catch(() => setErr(e2.message));
        return;
      }
      setErr(e2 instanceof Error ? e2.message : "署名内容の準備に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  const handleSignWithPasskey = async () => {
    if (!intent) return;
    setErr("");
    setBusy(true);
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
      const done = await apiFetch<{
        contractCompleted: boolean;
        finalPdfSha256?: string;
        finalizeError?: string;
        signerKeyFingerprint: string;
      }>(
        `/sign/${token}/intent/confirm`,
        {
          method: "POST",
          body: JSON.stringify({
            intentId: intent.intentId,
            webauthnChallengeId: intent.webauthn.challengeId,
            webauthnResponse: response,
            mldsa65SignatureB64: bytesToBase64(mldsa65Signature),
          }),
        }
      );
      const q = new URLSearchParams({ done: done.contractCompleted ? "1" : "0", contractId: info.contractId });
      if (done.contractCompleted && done.finalPdfSha256) q.set("sha", done.finalPdfSha256);
      if (done.finalizeError) q.set("finalize", "failed");
      // Router state, not the URL: a crafted link cannot show the signer a fake fingerprint to keep.
      navigate(`/sign/${token}/completed?${q.toString()}`, {
        state: { signerKeyFingerprint: done.signerKeyFingerprint, emailSteps },
      });
    } catch (e2) {
      // A used or expired challenge cannot be retried; prepare a fresh intent.
      setIntent(null);
      setErr(e2 instanceof Error ? e2.message : "署名処理に失敗しました");
    } finally {
      setBusy(false);
    }
  };

  if (typeof viewedSha256 !== "string") {
    return (
      <div className="container" style={{ maxWidth: 680 }}>
        <div className="card">
          <SignerStepBar active={1} email={emailSteps} />
          <h2>先に文書を確認してください</h2>
          <p>署名する文書を、この画面ではまだ表示していません。文書の内容を確認してから、本人認証へ進んでください。</p>
          <Link className="btn btn-primary" to={`/sign/${token}`}>文書の確認に戻る</Link>
        </div>
      </div>
    );
  }

  if (hasPasskey && emailState.state === "needed") {
    return (
      <div className="container" style={{ maxWidth: 1180 }}>
        <SignerStepBar active={3} email />
        <EmailConfirmStep token={token!} invitedEmail={info.invitedEmail} state={emailState} onDone={setEmailState} />
      </div>
    );
  }

  const p = intent?.intentPayload;
  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card">
        <SignerStepBar active={emailSteps && hasPasskey ? 4 : 2} email={emailSteps} />
        <h2>本人認証と明示的な署名意思確認</h2>
        <p>対象契約: <strong>{p?.contractTitle ?? info.title}</strong></p>
        <p className="mono">署名対象文書 SHA-256: {info.documentSha256}</p>

        {err && <div className="notice notice-error">{err}</div>}

        {setupActions.includes("enroll_pq") && (
          <div className="notice">
            <p>
              パスキーは登録済みです。署名に使う耐量子の鍵を、このパスキーから作って登録します。もう一度パスキーで認証してください。
            </p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleEnrollPqKey()}>
              耐量子の鍵を登録する
            </button>
            {setupActions.includes("register") && (
              <>
                <p>
                  このパスキーが手元にない場合や、この端末では耐量子の鍵を作れない場合は、対応する端末・ブラウザでパスキーを登録し直してください。前のパスキーは使えなくなります。
                </p>
                <button type="button" className="btn" disabled={busy} onClick={() => void handleRegisterPasskey()}>
                  パスキーを登録し直す
                </button>
              </>
            )}
          </div>
        )}

        {passkeyState === "none" && (
          <div className="notice">
            <p>
              このメールアドレスで初めて署名するため、お使いの端末でパスキーを登録してください。登録したパスキーは、同じ発行者からの以後の契約でも使えます。
            </p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handleRegisterPasskey()}>
              パスキーを登録する
            </button>
          </div>
        )}

        {confirmedBefore && emailState.state === "confirmed" && (
          <EmailConfirmStep token={token!} invitedEmail={info.invitedEmail} state={emailState} onDone={setEmailState} />
        )}

        {hasPasskey && !p && (
          <div>
            <p>次のボタンで、署名する内容（文書のハッシュ・当事者と連絡先）を表示します。</p>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void handlePrepareIntent()}>
              {busy ? "準備中..." : "署名する内容を確認する"}
            </button>
          </div>
        )}

        {hasPasskey && p && (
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
  const sha = params.get("sha");
  const allDone = params.get("done") === "1";
  const finalizeFailed = params.get("finalize") === "failed";
  const contractId = params.get("contractId") ?? "";
  const navState = useLocation().state as { signerKeyFingerprint?: unknown; emailSteps?: unknown } | null;
  const stateFp = navState?.signerKeyFingerprint;
  const fingerprint = typeof stateFp === "string" && /^[0-9a-f]{64}$/.test(stateFp) ? stateFp : null;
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
        <SignerStepBar active={navState?.emailSteps === true ? 5 : 3} email={navState?.emailSteps === true} />
        <h2>{finalizeFailed ? "同意を記録しました" : "署名処理が完了しました"}</h2>
        {allDone && sha && (
          <>
            <p>締結済み PDF の SHA-256 ダイジェスト:</p>
            <p className="mono">{sha}</p>
          </>
        )}
        <div className={finalizeFailed ? "notice notice-error" : "notice"}>
          {finalizeFailed
            ? "同意は記録しました。締結の処理が終わらなかったため、発行者に連絡してください。"
            : allDone
              ? "全署名者の締結が完了しました。発行者から完成 PDF と完了通知（証拠パッケージの SHA-256 を記載）が届きます。記録として保存してください。"
              : "あなたの署名が記録されました。全員の署名がそろうと締結が完了し、発行者から完成 PDF と完了通知（証拠パッケージの SHA-256 を記載）が届きます。"}
        </div>

        {fingerprint && (
          <section aria-labelledby="signer-fp-heading" style={{ marginTop: 14 }}>
            <h3 id="signer-fp-heading" style={{ fontSize: 15 }}>あなたの鍵の指紋（SHA-256）</h3>
            <p className="mono" style={{ wordBreak: "break-all" }}>{fingerprint}</p>
            <CopyButton text={fingerprint} label="指紋をコピー" />
            <p style={{ fontSize: 12, color: "var(--text-muted)" }}>
              この値を自分で控えておくと、発行者から届く完了通知に頼らずに、証拠パッケージがあなたの鍵で署名されたことを確かめられます（検証プログラムの <code>--signer-fingerprint</code>）。
            </p>
          </section>
        )}

        <DashboardUrlNote />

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
