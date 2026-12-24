import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Link, useLoaderData, useNavigate, useRevalidator } from "react-router";
import { formatJapanTime } from "../../../src/contracts/messages.ts";
import { AuditEventName } from "../components/AuditEventName.tsx";
import { BitcoinAnchorCard, type BitcoinAnchorSummaryView } from "../components/BitcoinAnchorCard.tsx";
import { PdfDocumentPreview, PdfStampEditor, type EditorSignerInfo } from "../features/pdf-editor/PdfStampEditor.tsx";
import { apiFetch, type AuthenticatedUserInfo } from "../lib/api.ts";
import { localDateIso } from "../lib/dates.ts";
import { reauthAware } from "../lib/reauth-text.ts";
import { needsFinalizeRetry } from "../lib/finalize-retry.ts";
import { ROLE_LABEL, type Role } from "../lib/roles.ts";
import type { UiStampField } from "../lib/stamps.ts";

interface ContractSummary {
  id: string;
  title: string;
  contract_number: string;
  counterparty_name: string;
  transaction_date: string;
  amount_minor: number | null;
  status: string;
  current_version: number;
  assignee?: Assignee;
}

interface Assignee { id: string; displayName: string; email: string | null; status: "active" | "disabled" }

function AssigneeName({ a }: { a: Assignee | undefined }) {
  if (!a) return <>-</>;
  return <>{a.displayName}{a.status === "disabled" && <> <span className="badge">停止中</span></>}</>;
}

type MailResult = { status: "sending" | "sent" | "failed" | "unknown"; at: string; command: string | null; response: string | null } | null;

function mailResultText(m: NonNullable<MailResult>): string {
  return m.status === "sent"
    ? `送りました（${formatJapanTime(m.at)}、中継先が受け付けました）`
    : m.status === "failed"
      ? `送れませんでした${m.response ? `: ${m.response}` : ""}`
      : m.status === "sending"
        ? "送っています"
        : "送れたか分かりません";
}

function WorkflowStepBar({ active }: { active: 1 | 2 | 3 | 4 }) {
  const steps = [
    "1. 書類・宛先設定",
    "2. 押印位置の配置",
    "3. 自社押印・署名",
    "4. 相手方共有・締結完了",
  ];
  return (
    <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap" }}>
      {steps.map((label, idx) => {
        const num = idx + 1;
        const isCurrent = num === active;
        const isDone = num < active;
        return (
          <span
            key={label}
            className="badge"
            style={{
              padding: "6px 12px",
              fontSize: 13,
              background: isCurrent ? "var(--primary)" : isDone ? "#dcfce7" : "#eef2f6",
              color: isCurrent ? "#ffffff" : isDone ? "#166534" : "var(--text-muted)",
            }}
          >
            {label}
          </span>
        );
      })}
    </div>
  );
}

/** Screen 3: Dashboard */
export function DashboardPage() {
  const data = useLoaderData() as {
    items: ContractSummary[];
    total: number;
    renewal: {
      failing: Array<{ contractId: string; title: string; failureCount: number; lastFailureCode: string | null; stopped: boolean }>;
      dueWithoutTsa: Array<{ contractId: string; title: string; dueAt: string }>;
    };
  };
  const { failing, dueWithoutTsa } = data.renewal;
  const drafts = data.items.filter((c) => c.status === "DRAFT").length;
  const waiting = data.items.filter((c) =>
    ["READY_FOR_SIGNATURE", "SIGNER_REVIEWED"].includes(c.status)
  ).length;
  const signed = data.items.filter((c) => c.status === "SIGNED").length;

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <h2 style={{ margin: 0 }}>契約ダッシュボード</h2>
        <Link to="/contracts/new" className="btn btn-primary">
          + 新規契約を作成
        </Link>
      </div>

      <div className="grid-4" style={{ marginBottom: 16 }}>
        <div className="card"><div>下書き</div><strong style={{ fontSize: 24 }}>{drafts}</strong></div>
        <div className="card"><div>署名待ち</div><strong style={{ fontSize: 24 }}>{waiting}</strong></div>
        <div className="card"><div>締結済み</div><strong style={{ fontSize: 24 }}>{signed}</strong></div>
        <div className="card"><div>総件数</div><strong style={{ fontSize: 24 }}>{data.total}</strong></div>
      </div>

      {failing.length > 0 && (
        <div className="notice notice-warn">
          <strong>取り直しに失敗している契約</strong>
          <ul>
            {failing.map((w) => (
              <li key={w.contractId}>
                <Link to={`/contracts/${w.contractId}`}>{w.title}</Link>: {w.failureCount} 回失敗（{w.lastFailureCode ?? "-"}）
                {w.stopped && "。自動の取り直しは止まっています。TSA の設定を直して保存すると再開します"}
              </li>
            ))}
          </ul>
        </div>
      )}
      {dueWithoutTsa.length > 0 && (
        <div className="notice notice-warn">
          <strong>120 日以内に取り直しが要るのに TSA が無効な契約</strong>
          <ul>
            {dueWithoutTsa.map((w) => (
              <li key={w.contractId}>
                <Link to={`/contracts/${w.contractId}`}>{w.title}</Link>: 期日 {formatJapanTime(w.dueAt)}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="card">
        <h3>最近の契約</h3>
        <table>
          <thead>
            <tr>
              <th>契約名</th>
              <th>契約番号</th>
              <th>取引先</th>
              <th>担当者</th>
              <th>取引日</th>
              <th>金額 (JPY)</th>
              <th>状態</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((c) => (
              <tr key={c.id}>
                <td>{c.title}</td>
                <td>{c.contract_number || "-"}</td>
                <td>{c.counterparty_name}</td>
                <td><AssigneeName a={c.assignee} /></td>
                <td>{c.transaction_date}</td>
                <td>{c.amount_minor !== null ? c.amount_minor.toLocaleString() : "-"}</td>
                <td><span className="badge">{c.status}</span></td>
                <td>
                  {c.status === "DRAFT" ? (
                    <Link to={`/contracts/${c.id}/edit`}>押印配置・編集</Link>
                  ) : (
                    <Link to={`/contracts/${c.id}`}>詳細・押印・共有</Link>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

interface DraftCounterparty {
  key: string;
  displayName: string;
  organizationName: string;
  emailNormalized: string;
  chatService: string;
  chatId: string;
  roleLabel: string;
  assuranceMethod: string;
  assuranceNote: string;
}

/** Chat contact is optional but must be given as a pair (service + ID). */
function chatFields(service: string, id: string): { chatService?: string; chatId?: string } | "INCOMPLETE" {
  const sv = service.trim();
  const iv = id.trim();
  if (!sv && !iv) return {};
  if (!sv || !iv) return "INCOMPLETE";
  return { chatService: sv, chatId: iv };
}

function ChatInputs(props: {
  service: string;
  id: string;
  onService: (v: string) => void;
  onId: (v: string) => void;
  label: string;
}) {
  return (
    <div className="grid-2">
      <div>
        <label>{props.label} チャットのサービス名（任意。例: Slack）</label>
        <input value={props.service} maxLength={40} onChange={(e) => props.onService(e.target.value)} />
      </div>
      <div>
        <label>{props.label} チャットの ID・名前（任意）</label>
        <input value={props.id} maxLength={120} onChange={(e) => props.onId(e.target.value)} />
      </div>
    </div>
  );
}

/** Screen 4: Create Draft Contract + Upload PDF + Configure Self & Counterparty Signers */
export function ContractCreatePage() {
  const authData = useLoaderData() as { authenticated: boolean; user?: AuthenticatedUserInfo } | undefined;
  const currentUser = authData?.user;
  const navigate = useNavigate();

  const [title, setTitle] = useState("");
  const [contractNumber, setContractNumber] = useState("");
  const [counterpartyName, setCounterpartyName] = useState("");
  const [transactionDate, setTransactionDate] = useState(() => localDateIso());
  const [amountMinor, setAmountMinor] = useState("");
  const [file, setFile] = useState<File | null>(null);

  const [includeSelf, setIncludeSelf] = useState(true);
  const [selfName, setSelfName] = useState(currentUser?.displayName ?? "");
  const [selfOrg, setSelfOrg] = useState(currentUser?.tenantName ?? "");
  const [selfEmail, setSelfEmail] = useState(currentUser?.emailNormalized ?? "");
  const [selfRoleLabel, setSelfRoleLabel] = useState("甲（自社）");
  const [senderChatService, setSenderChatService] = useState("");
  const [senderChatId, setSenderChatId] = useState("");

  const [counterparties, setCounterparties] = useState<DraftCounterparty[]>([
    {
      key: "cp-1",
      displayName: "",
      organizationName: "",
      emailNormalized: "",
      chatService: "",
      chatId: "",
      roleLabel: "乙（相手方）",
      assuranceMethod: "known_contact_verified",
      assuranceNote: "",
    },
  ]);

  const [submitting, setSubmitting] = useState(false);
  const [err, setErr] = useState("");

  const addCounterparty = () => {
    const idx = counterparties.length + 1;
    setCounterparties((prev) => [
      ...prev,
      {
        key: `cp-${Date.now()}-${idx}`,
        displayName: "",
        organizationName: "",
        emailNormalized: "",
        chatService: "",
        chatId: "",
        roleLabel: `署名者${idx + (includeSelf ? 1 : 0)}`,
        assuranceMethod: "known_contact_verified",
        assuranceNote: "",
      },
    ]);
  };

  const removeCounterparty = (key: string) => {
    setCounterparties((prev) => prev.filter((cp) => cp.key !== key));
  };

  const updateCounterparty = (key: string, patch: Partial<DraftCounterparty>) => {
    setCounterparties((prev) => prev.map((cp) => (cp.key === key ? { ...cp, ...patch } : cp)));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    if (!file) {
      setErr("PDFファイルを選択してください");
      return;
    }

    const orderedSigners: Array<Record<string, string | number>> = [];
    const issuerChat = chatFields(senderChatService, senderChatId);
    if (issuerChat === "INCOMPLETE") {
      setErr("発行者のチャットは、サービス名と ID の両方を入力してください");
      return;
    }
    const senderChat = issuerChat.chatService
      ? { senderChatService: issuerChat.chatService, senderChatId: issuerChat.chatId }
      : {};

    if (includeSelf) {
      if (!selfName.trim() || !selfEmail.trim()) {
        setErr("自社署名者名とメールアドレスを入力してください");
        return;
      }
      orderedSigners.push({
        sequence: orderedSigners.length + 1,
        roleLabel: selfRoleLabel.trim() || "甲（自社）",
        displayName: selfName.trim(),
        organizationName: selfOrg.trim(),
        emailNormalized: selfEmail.trim(),
        // The self signer is the issuer, so the issuer's chat contact applies.
        ...issuerChat,
        identityAssuranceMethod: "internal_directory_verified",
        identityAssuranceNote: "ログイン済み組織アカウントによる自社署名",
      });
    }

    for (const cp of counterparties) {
      if (!cp.displayName.trim() || !cp.emailNormalized.trim()) {
        setErr("相手方署名者名とメールアドレスを入力してください");
        return;
      }
      const chat = chatFields(cp.chatService, cp.chatId);
      if (chat === "INCOMPLETE") {
        setErr(`${cp.displayName.trim()} のチャットは、サービス名と ID の両方を入力してください`);
        return;
      }
      orderedSigners.push({
        sequence: orderedSigners.length + 1,
        roleLabel: cp.roleLabel.trim() || `署名者${orderedSigners.length + 1}`,
        displayName: cp.displayName.trim(),
        organizationName: cp.organizationName.trim(),
        emailNormalized: cp.emailNormalized.trim(),
        ...chat,
        identityAssuranceMethod: cp.assuranceMethod,
        identityAssuranceNote: cp.assuranceNote,
      });
    }

    if (orderedSigners.length === 0) {
      setErr("少なくとも1名の署名者を設定してください");
      return;
    }

    setSubmitting(true);
    try {
      const created = await apiFetch<{ contractId: string }>("/contracts", {
        method: "POST",
        body: JSON.stringify({
          title,
          contractNumber,
          counterpartyName,
          transactionDate,
          amountMinor: amountMinor ? Number.parseInt(amountMinor, 10) : null,
          ...senderChat,
        }),
      });

      const form = new FormData();
      form.append("file", file);
      await apiFetch(`/contracts/${created.contractId}/documents`, {
        method: "POST",
        body: form,
      });

      for (const s of orderedSigners) {
        await apiFetch(`/contracts/${created.contractId}/signers`, {
          method: "POST",
          body: JSON.stringify(s),
        });
      }

      navigate(`/contracts/${created.contractId}/edit`);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "作成に失敗しました");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div style={{ maxWidth: 820, margin: "0 auto" }}>
      <WorkflowStepBar active={1} />
      <div className="card">
        <h2>新規契約作成（書類アップロード・署名者の設定）</h2>
        {err && <div className="notice notice-error">{err}</div>}
        <form onSubmit={(e) => void handleSubmit(e)}>
          <label>契約タイトル *</label>
          <input value={title} onChange={(e) => setTitle(e.target.value)} required />

          <div className="grid-2">
            <div>
              <label>契約番号</label>
              <input value={contractNumber} onChange={(e) => setContractNumber(e.target.value)} />
            </div>
            <div>
              <label>取引年月日 *</label>
              <input type="date" value={transactionDate} onChange={(e) => setTransactionDate(e.target.value)} required />
            </div>
          </div>

          <div className="grid-2">
            <div>
              <label>取引先名（電帳法検索用） *</label>
              <input value={counterpartyName} onChange={(e) => setCounterpartyName(e.target.value)} required />
            </div>
            <div>
              <label>取引金額（整数・円）</label>
              <input type="number" step="1" value={amountMinor} onChange={(e) => setAmountMinor(e.target.value)} />
            </div>
          </div>

          <ChatInputs
            label="発行者の"
            service={senderChatService}
            id={senderChatId}
            onService={setSenderChatService}
            onId={setSenderChatId}
          />

          <label>契約書PDF *</label>
          <input type="file" accept="application/pdf" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />

          <hr style={{ border: 0, borderTop: "1px solid var(--border)", margin: "18px 0" }} />
          <h4 style={{ marginTop: 0 }}>署名者（順番は問わず、全員の同意で締結）</h4>

          <div className="card" style={{ background: "var(--surface-alt)", padding: 14 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: includeSelf ? 10 : 0 }}>
              <input
                type="checkbox"
                style={{ width: "auto", marginBottom: 0 }}
                checked={includeSelf}
                onChange={(e) => setIncludeSelf(e.target.checked)}
              />
              <strong>自社（自分）も最初に押印・署名する（第1署名者）</strong>
            </label>
            {includeSelf && (
              <div>
                <div className="grid-2">
                  <div>
                    <label>役割ラベル</label>
                    <input value={selfRoleLabel} onChange={(e) => setSelfRoleLabel(e.target.value)} />
                  </div>
                  <div>
                    <label>自社署名者名 *</label>
                    <input value={selfName} onChange={(e) => setSelfName(e.target.value)} required={includeSelf} />
                  </div>
                </div>
                <div className="grid-2">
                  <div>
                    <label>自社組織名</label>
                    <input value={selfOrg} onChange={(e) => setSelfOrg(e.target.value)} />
                  </div>
                  <div>
                    <label>メールアドレス *</label>
                    <input
                      type="email"
                      autoComplete="email"
                      value={selfEmail}
                      onChange={(e) => setSelfEmail(e.target.value)}
                      required={includeSelf}
                    />
                  </div>
                </div>
              </div>
            )}
          </div>

          {counterparties.map((cp, idx) => {
            const seqNum = idx + (includeSelf ? 2 : 1);
            return (
              <div key={cp.key} className="card" style={{ background: "var(--surface-alt)", padding: 14 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <strong>第{seqNum}署名者（相手方・承認者）</strong>
                  {(counterparties.length > 1 || includeSelf) && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => removeCounterparty(cp.key)}
                    >
                      削除
                    </button>
                  )}
                </div>
                <div className="grid-2">
                  <div>
                    <label>役割ラベル</label>
                    <input
                      value={cp.roleLabel}
                      onChange={(e) => updateCounterparty(cp.key, { roleLabel: e.target.value })}
                    />
                  </div>
                  <div>
                    <label>署名者名 *</label>
                    <input
                      value={cp.displayName}
                      onChange={(e) => updateCounterparty(cp.key, { displayName: e.target.value })}
                      required
                    />
                  </div>
                </div>
                <div className="grid-2">
                  <div>
                    <label>会社・組織名 *</label>
                    <input
                      value={cp.organizationName}
                      onChange={(e) => updateCounterparty(cp.key, { organizationName: e.target.value })}
                      required
                    />
                  </div>
                  <div>
                    <label>メールアドレス *</label>
                    <input
                      type="email"
                      value={cp.emailNormalized}
                      onChange={(e) => updateCounterparty(cp.key, { emailNormalized: e.target.value })}
                      required
                    />
                  </div>
                </div>
                <ChatInputs
                  label=""
                  service={cp.chatService}
                  id={cp.chatId}
                  onService={(v) => updateCounterparty(cp.key, { chatService: v })}
                  onId={(v) => updateCounterparty(cp.key, { chatId: v })}
                />
                <div className="grid-2">
                  <div>
                    <label>本人・権限確認の根拠 *</label>
                    <select
                      value={cp.assuranceMethod}
                      onChange={(e) => updateCounterparty(cp.key, { assuranceMethod: e.target.value })}
                    >
                      <option value="known_contact_verified">既知の取引先連絡先で確認</option>
                      <option value="internal_approval">社内承認・台帳確認</option>
                      <option value="out_of_band_phone">別経路（電話等）で確認</option>
                      <option value="in_person">対面・書面確認</option>
                    </select>
                  </div>
                  <div>
                    <label>確認メモ</label>
                    <input
                      value={cp.assuranceNote}
                      onChange={(e) => updateCounterparty(cp.key, { assuranceNote: e.target.value })}
                    />
                  </div>
                </div>
              </div>
            );
          })}

          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 12 }}>
            <button type="button" className="btn" onClick={addCounterparty}>
              + 相手方・署名者を追加
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "作成中..." : "作成して押印位置エディタへ進む"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

/** Screen 5: PDF Stamp Editor + Inline Signer Management + Auto-Save & Freeze */
export function ContractEditorPage() {
  const data = useLoaderData() as {
    contract: ContractSummary;
    signers: Array<{
      id: string;
      sequence: number;
      display_name: string;
      organization_name: string;
      role_label: string;
    }>;
    stampFields: Array<{
      field_id: string;
      page_index: number;
      field_type: UiStampField["fieldType"];
      signer_id: string;
      x_norm: number;
      y_norm: number;
      width_norm: number;
      height_norm: number;
      rotation_deg: number;
      appearance_config_json: string;
    }>;
  };
  const navigate = useNavigate();
  const revalidator = useRevalidator();
  const [saveStatus, setSaveStatus] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [preparing, setPreparing] = useState(false);
  const [err, setErr] = useState("");
  const [showAddSigner, setShowAddSigner] = useState(false);
  const [newRoleLabel, setNewRoleLabel] = useState("追加署名者");
  const [newName, setNewName] = useState("");
  const [newOrg, setNewOrg] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newChatService, setNewChatService] = useState("");
  const [newChatId, setNewChatId] = useState("");

  const editorSigners: EditorSignerInfo[] = data.signers.map((s) => ({
    id: s.id,
    sequence: s.sequence,
    displayName: s.display_name,
    roleLabel: s.role_label,
  }));

  const initialFields: UiStampField[] = useMemo(
    () =>
      data.stampFields.map((f) => ({
        fieldId: f.field_id,
        pageIndex: f.page_index,
        fieldType: f.field_type,
        signerId: f.signer_id,
        xNorm: f.x_norm,
        yNorm: f.y_norm,
        widthNorm: f.width_norm,
        heightNorm: f.height_norm,
        rotationDeg: f.rotation_deg,
        appearanceConfig: JSON.parse(
          f.appearance_config_json
        ) as UiStampField["appearanceConfig"],
      })),
    [data.stampFields]
  );

  const initialFieldsJson = useMemo(() => JSON.stringify(initialFields), [initialFields]);
  const lastInitialJsonRef = useRef<string>(initialFieldsJson);
  const latestFieldsRef = useRef<UiStampField[]>(initialFields);
  useEffect(() => {
    if (initialFieldsJson !== lastInitialJsonRef.current) {
      lastInitialJsonRef.current = initialFieldsJson;
      latestFieldsRef.current = initialFields;
    }
  }, [initialFields, initialFieldsJson]);

  const handleFieldsChange = useCallback(
    (nextFields: UiStampField[]) => {
      latestFieldsRef.current = nextFields;
      if (JSON.stringify(nextFields) !== initialFieldsJson) {
        setSaveStatus((s) => (s === "saved" ? "idle" : s));
      }
    },
    [initialFieldsJson]
  );

  const handleSaveFields = async (next: UiStampField[]) => {
    const payload = [...next];
    setSaveStatus("saving");
    setErr("");
    try {
      await apiFetch(`/contracts/${data.contract.id}/stamps`, {
        method: "POST",
        body: JSON.stringify({ fields: payload }),
      });
      latestFieldsRef.current = payload;
      setSaveStatus("saved");
      await revalidator.revalidate();
    } catch (e2) {
      setSaveStatus("error");
      setErr(e2 instanceof Error ? e2.message : "押印位置の保存に失敗しました");
      throw e2;
    }
  };

  const handleAddInlineSigner = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    const chat = chatFields(newChatService, newChatId);
    if (chat === "INCOMPLETE") {
      setErr("チャットは、サービス名と ID の両方を入力してください");
      return;
    }
    try {
      const nextSeq = data.signers.reduce((max, s) => Math.max(max, s.sequence), 0) + 1;
      await apiFetch(`/contracts/${data.contract.id}/signers`, {
        method: "POST",
        body: JSON.stringify({
          sequence: nextSeq,
          roleLabel: newRoleLabel.trim() || `署名者${nextSeq}`,
          displayName: newName.trim(),
          organizationName: newOrg.trim(),
          emailNormalized: newEmail.trim(),
          ...chat,
          identityAssuranceMethod: "known_contact_verified",
          identityAssuranceNote: "エディタ画面で追加",
        }),
      });
      setNewName("");
      setNewOrg("");
      setNewEmail("");
      setNewChatService("");
      setNewChatId("");
      setShowAddSigner(false);
      await revalidator.revalidate();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "署名者の追加に失敗しました");
    }
  };

  const handleRemoveSigner = async (signerId: string) => {
    setErr("");
    try {
      await apiFetch(`/contracts/${data.contract.id}/signers/${signerId}`, {
        method: "DELETE",
      });
      await revalidator.revalidate();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "署名者の削除に失敗しました");
    }
  };

  const handlePrepare = async () => {
    setErr("");
    const fieldsToSave = [...latestFieldsRef.current];
    setPreparing(true);
    try {
      // Auto-save current canvas stamp positions before freezing
      await handleSaveFields(fieldsToSave);
      await apiFetch(`/contracts/${data.contract.id}/prepare`, { method: "POST" });
      navigate(`/contracts/${data.contract.id}`);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "確定エラー");
    } finally {
      setPreparing(false);
    }
  };

  return (
    <div>
      <WorkflowStepBar active={2} />
      <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
        <div>
          <h2 style={{ margin: 0 }}>{data.contract.title} — 押印配置エディタ</h2>
          <span className="badge">{data.contract.status}</span>
        </div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          {data.contract.status === "DRAFT" && (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => setShowAddSigner((v) => !v)}
              >
                {showAddSigner ? "署名者追加を閉じる" : "+ 署名者を追加・確認"}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={preparing}
                onClick={() => void handlePrepare()}
              >
                {preparing ? "確定処理中..." : "押印位置を確定して署名フェーズへ進む"}
              </button>
            </>
          )}
        </div>
      </div>

      {err && <div className="notice notice-error">{err}</div>}

      {showAddSigner && data.contract.status === "DRAFT" && (
        <div className="card">
          <h4 style={{ marginTop: 0 }}>登録済み署名者（順番どおりに締結）</h4>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
            {data.signers.map((s) => (
              <span key={s.id} className="badge" style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
                #{s.sequence} {s.display_name} ({s.role_label})
                {data.signers.length > 1 && (
                  <button
                    type="button"
                    style={{ border: 0, background: "transparent", cursor: "pointer", padding: 0, color: "var(--danger)" }}
                    onClick={() => void handleRemoveSigner(s.id)}
                  >
                    ×
                  </button>
                )}
              </span>
            ))}
          </div>
          <form onSubmit={(e) => void handleAddInlineSigner(e)} className="grid-2">
            <div>
              <label>役割ラベル</label>
              <input value={newRoleLabel} onChange={(e) => setNewRoleLabel(e.target.value)} required />
            </div>
            <div>
              <label>署名者名 *</label>
              <input value={newName} onChange={(e) => setNewName(e.target.value)} required />
            </div>
            <div>
              <label>会社・組織名</label>
              <input value={newOrg} onChange={(e) => setNewOrg(e.target.value)} />
            </div>
            <div>
              <label>メールアドレス *</label>
              <input type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} required />
            </div>
            <div style={{ gridColumn: "1 / -1" }}>
              <ChatInputs
                label=""
                service={newChatService}
                id={newChatId}
                onService={setNewChatService}
                onId={setNewChatId}
              />
            </div>
            <div style={{ gridColumn: "1 / -1" }}>
              <button type="submit" className="btn btn-primary">
                署名者を追加する
              </button>
            </div>
          </form>
        </div>
      )}

      <PdfStampEditor
        pdfUrl={`/api/v1/contracts/${data.contract.id}/documents/${data.contract.current_version}`}
        signers={editorSigners}
        fields={initialFields}
        readOnly={data.contract.status !== "DRAFT"}
        saveStatus={saveStatus}
        onSaveFields={handleSaveFields}
        onFieldsChange={handleFieldsChange}
      />
    </div>
  );
}

/** Copies text and reports the outcome in a live region (also shown visibly). */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [status, setStatus] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copy = async () => {
    let ok = true;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      ok = false; // insecure context or permission denied: the text stays selectable below
    }
    if (timer.current) clearTimeout(timer.current);
    setStatus(ok ? "コピーしました" : "コピーできませんでした。下の文面を選択してコピーしてください");
    timer.current = setTimeout(() => setStatus(""), 2500);
  };
  return (
    <span style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
      <button type="button" className="btn" style={{ padding: "2px 8px", fontSize: 12 }} onClick={() => void copy()}>
        {label}
      </button>
      <span role="status" style={{ fontSize: 12 }}>
        {status}
      </span>
    </span>
  );
}

function CopyableText({ text, name }: { text: string; name: string }) {
  return (
    <div style={{ marginTop: 6 }}>
      <CopyButton text={text} label={`${name}をコピー`} />
      <textarea readOnly value={text} rows={Math.min(14, text.split("\n").length + 1)} aria-label={name} style={{ marginTop: 6 }} />
    </div>
  );
}

/** Issuer-side recovery: revokes every passkey of the signer's email after a native modal confirmation. */
function PasskeyResetButton({ contractId, signerId, signerName }: { contractId: string; signerId: string; signerName: string }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [result, setResult] = useState("");
  const onClose = async () => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const choice = dialog.returnValue;
    dialog.returnValue = "";
    if (choice !== "reset") return;
    try {
      const res = await apiFetch<{ revokedCredentialIds: string[] }>(
        `/contracts/${contractId}/signers/${signerId}/passkeys/reset`,
        { method: "POST" }
      );
      setResult(`パスキーを再設定しました（失効 ${res.revokedCredentialIds.length} 件）`);
    } catch (e2) {
      const msg = e2 instanceof Error ? e2.message : "";
      setResult(
        msg.includes("REAUTH_REQUIRED")
          ? "安全のため、ログインし直してから再設定してください（ログインから 5 分以内に限り再設定できます）。"
          : msg || "パスキーの再設定に失敗しました"
      );
    }
  };
  return (
    <>
      <button type="button" className="btn" onClick={() => dialogRef.current?.showModal()}>
        パスキーを再設定
      </button>
      <span role="status" style={{ fontSize: 12 }}>
        {result}
      </span>
      <dialog ref={dialogRef} aria-labelledby={titleId} onClose={() => void onClose()}>
        <h1 id={titleId} style={{ fontSize: 18 }}>{signerName} さんのパスキーを再設定しますか？</h1>
        <p>
          このメールアドレスで登録済みのパスキーをすべて失効します。相手方は次の署名のときに新しいパスキーを登録します。端末をなくした・変えたと相手方から連絡を受けたときだけ使ってください。この操作は監査ログに記録されます。
        </p>
        <form method="dialog" style={{ display: "flex", gap: 10, justifyContent: "flex-end" }}>
          <button type="submit" className="btn" value="cancel" autoFocus>
            やめる
          </button>
          <button type="submit" className="btn btn-primary" value="reset">
            再設定する
          </button>
        </form>
      </dialog>
    </>
  );
}

/** Screen 6: Contract Detail, Self-Sign Action, Invite Sharing, Stage Timeline & Downloads */
export function ContractDetailPage() {
  const data = useLoaderData() as {
    detail: {
      contract: ContractSummary;
      signers: Array<{
        id: string;
        sequence: number;
        role_label: string;
        display_name: string;
        organization_name: string;
        signer_status: string;
        signed_at: string | null;
        emailConfirmation: { status: "confirmed" | "skipped" | "not_applicable" | "pending"; label: string };
        email_normalized: string | null;
        invite: {
          channel: "email" | "link" | "in_person" | null;
          expiresAt: string | null;
          lastMail: MailResult;
        };
      }>;
      viewers: Array<{ id: string; email: string; displayName: string | null; lastMail: MailResult }>;
      mailSending?: { enabled: boolean; attachEnabled: boolean; completionResendable: boolean };
      certificates: Array<{ id: string; certificate_version: number }>;
      evidence: { id: string; manifest_sha256: string } | null;
      timestamps?: Array<{
        id: string;
        provider_id: string;
        status: string;
        gen_time: string | null;
        validation_result: string;
        failure_code: string | null;
        attempt_count: number;
        created_at: string;
        tsa_kind: string | null;
        tsa_display_name: string | null;
        accredited_service_name: string | null;
      }>;
      docTimestamp?: { genTime: string; label: string; revocationStatus: "included" | "missing" } | null;
      latestDocTimestamp?: { versionNo: number; genTime: string } | null;
      bitcoinAnchor?: BitcoinAnchorSummaryView | null;
    };
    stages: {
      events: Array<{
        sequence: number;
        event_type: string;
        actor_role: string;
        auth_method: string;
        created_at: string;
        time_source: string;
      }>;
    };
    user?: AuthenticatedUserInfo;
  };

  const navigate = useNavigate();
  const revalidator = useRevalidator();
  const isOwnerOrAdmin = data.user?.role === "owner" || data.user?.role === "admin";
  const [inviteUrls, setInviteUrls] = useState<Record<string, string>>({});
  const [inviteMessages, setInviteMessages] = useState<Record<string, string>>({});
  const [completionNotice, setCompletionNotice] = useState("");
  const [viewerNotice, setViewerNotice] = useState<{ text: string; to: string[] } | null>(null);
  const [users, setUsers] = useState<Array<{ id: string; displayName: string; role: string; status: string }> | null>(null);
  const [pickUser, setPickUser] = useState("");
  const [viewerEmail, setViewerEmail] = useState("");
  const [viewerName, setViewerName] = useState("");
  const [peopleErr, setPeopleErr] = useState("");
  const [peopleBusy, setPeopleBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busySignerId, setBusySignerId] = useState<string | null>(null);
  const [finalizing, setFinalizing] = useState(false);
  const [mailBusy, setMailBusy] = useState(false);
  const [mailNote, setMailNote] = useState("");
  const [err, setErr] = useState("");
  const [showPdf, setShowPdf] = useState(false);
  const { contract, signers, viewers, mailSending, certificates, evidence, timestamps, docTimestamp, latestDocTimestamp, bitcoinAnchor } = data.detail;
  const pdfUrl = `/api/v1/contracts/${contract.id}/documents/${contract.current_version}`;

  // Fetched ahead of the click so the copy button writes inside the user gesture.
  useEffect(() => {
    if (!evidence) return;
    void apiFetch<{ message: string; viewerText: string | null; viewerRecipients: string[] }>(`/contracts/${contract.id}/completion-notice`)
      .then((r) => {
        setCompletionNotice(r.message);
        setViewerNotice(r.viewerText ? { text: r.viewerText, to: r.viewerRecipients } : null);
      })
      .catch(() => {
        setCompletionNotice("");
        setViewerNotice(null);
      });
  }, [contract.id, evidence]);

  const isAuditor = data.user?.role === "auditor";
  const viewersEditable = ["DRAFT", "READY_FOR_SIGNATURE", "SIGNER_REVIEWED"].includes(contract.status);
  const assigneeDisabled = contract.assignee?.status === "disabled";

  const loadUsers = async () => {
    setPeopleErr("");
    try {
      const r = await apiFetch<{ users: NonNullable<typeof users> }>("/users");
      const list = r.users.filter((u) => u.status === "active" && ["owner", "admin", "operator"].includes(u.role));
      setUsers(list);
      setPickUser(list.find((u) => u.id !== contract.assignee?.id)?.id ?? "");
    } catch (e) {
      setPeopleErr(reauthAware(e, "ユーザーを読み込めませんでした"));
    }
  };
  // Runs one assignee/viewer change, then reloads the page data.
  const changePeople = async (fn: () => Promise<unknown>, fallback: string) => {
    setPeopleErr("");
    setPeopleBusy(true);
    try {
      await fn();
      setUsers(null);
      revalidator.revalidate();
    } catch (e) {
      setPeopleErr(reauthAware(e, fallback));
    } finally {
      setPeopleBusy(false);
    }
  };

  const mailOn = mailSending?.enabled === true;
  const contractOpen = !["SIGNED", "CANCELLED", "SUPERSEDED"].includes(contract.status);
  const anyBusy = mailBusy || busySignerId !== null;
  const isOpenSigner = (s: { signer_status: string }) => !["SIGNED", "DECLINED", "REVOKED"].includes(s.signer_status);
  const uninvitedByMail = signers.filter((s) => isOpenSigner(s) && !!s.email_normalized && s.invite.channel === null);
  const nextSigner = signers.find((s) => s.signer_status !== "SIGNED") ?? null;
  const needsFinalize = needsFinalizeRetry(
    contract.status,
    signers.map((s) => s.signer_status),
    !!evidence
  );

  const handleFinalize = async () => {
    setErr("");
    setFinalizing(true);
    try {
      await apiFetch(`/contracts/${contract.id}/finalize`, { method: "POST" });
      revalidator.revalidate();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "締結の処理に失敗しました");
    } finally {
      setFinalizing(false);
    }
  };
  const activeStep: 3 | 4 =
    contract.status === "SIGNED" ? 4 : nextSigner && nextSigner.sequence === 1 ? 3 : 4;

  const copyText = async (signerId: string, text: string) => {
    try {
      await navigator.clipboard?.writeText(text);
      setCopiedId(signerId);
      setTimeout(() => setCopiedId((cur) => (cur === signerId ? null : cur)), 2500);
    } catch {
      // Clipboard may be unavailable outside user gesture
    }
  };

  // A new invite revokes the link shown before, so drop it from the row.
  const forgetLinks = (ids: string[]) => {
    const drop = <T,>(prev: Record<string, T>) => Object.fromEntries(Object.entries(prev).filter(([k]) => !ids.includes(k)));
    setInviteUrls(drop);
    setInviteMessages(drop);
  };

  const handleIssueInvite = async (contractSignerId: string, copyToClipboard = true) => {
    setErr("");
    setBusySignerId(contractSignerId);
    try {
      const res = await apiFetch<{ signUrl: string; inviteMessage: string }>(`/contracts/${contract.id}/invites`, {
        method: "POST",
        body: JSON.stringify({ contractSignerId, deliveryChannel: "link" }),
      });
      forgetLinks([contractSignerId]);
      setInviteUrls((prev) => ({ ...prev, [contractSignerId]: res.signUrl }));
      setInviteMessages((prev) => ({ ...prev, [contractSignerId]: res.inviteMessage }));
      if (copyToClipboard) {
        await copyText(contractSignerId, res.signUrl);
      }
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "招待発行エラー");
    } finally {
      setBusySignerId(null);
      revalidator.revalidate();
    }
  };

  const LINK_REVOKE_NOTICE = "前に送ったリンクは使えなくなります。";
  const confirmRevoke = (s: { signer_status: string; invite: { channel: string | null } }, tail: string) =>
    !mailOn || s.invite.channel === null || !isOpenSigner(s) || window.confirm(`${LINK_REVOKE_NOTICE}${tail}`);

  const runMail = async (signerId: string | null, f: () => Promise<void>) => {
    setErr("");
    setMailNote("");
    setBusySignerId(signerId);
    setMailBusy(true);
    try {
      await f();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "メールの送信に失敗しました");
    } finally {
      setBusySignerId(null);
      setMailBusy(false);
      revalidator.revalidate();
    }
  };
  const post = <T,>(path: string, body?: unknown) =>
    apiFetch<T>(`/contracts/${contract.id}${path}`, { method: "POST", ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });

  const handleSendMail = (s: (typeof signers)[number]) => {
    if (!confirmRevoke(s, "もう一度メールで送ります。")) return;
    void runMail(s.id, async () => {
      await post("/invites", { contractSignerId: s.id, deliveryChannel: "email" });
      forgetLinks([s.id]);
    });
  };
  const handleMailUninvited = () =>
    void runMail(null, async () => {
      const r = await post<{ results: Array<{ contractSignerId: string; ok: boolean }> }>("/invites/email-uninvited");
      forgetLinks(r.results.map((x) => x.contractSignerId));
      const ng = r.results.filter((x) => !x.ok).length;
      setMailNote(ng === 0 ? `${r.results.length} 人にメールを送りました。` : `${r.results.length} 人中 ${ng} 人には送れませんでした。署名者の表で確かめてください。`);
    });
  const handleResendCompletion = () =>
    void runMail(null, async () => {
      const r = await post<{ results: Array<{ ok: boolean }> }>("/mail/completion");
      const ng = r.results.filter((x) => !x.ok).length;
      setMailNote(ng === 0 ? "締結完了のメールを送り直しました。" : `${ng} 件は送れませんでした。`);
    });

  const handleSignNow = async (contractSignerId: string) => {
    setErr("");
    setBusySignerId(contractSignerId);
    try {
      const res = await apiFetch<{ signUrl: string }>(`/contracts/${contract.id}/invites`, {
        method: "POST",
        body: JSON.stringify({ contractSignerId, deliveryChannel: "in_person" }),
      });
      forgetLinks([contractSignerId]);
      const parsedUrl = new URL(res.signUrl, window.location.origin);
      navigate(parsedUrl.pathname);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "署名画面の起動エラー");
      setBusySignerId(null);
    }
  };

  return (
    <div>
      <WorkflowStepBar active={activeStep} />

      <div className="card">
        <h2>{contract.title}</h2>
        <p>
          取引先: <strong>{contract.counterparty_name}</strong> | 取引日: {contract.transaction_date} | ステータス:{" "}
          <span className="badge">{contract.status}</span>
        </p>
        <p>
          担当者: <strong><AssigneeName a={contract.assignee} /></strong>
          {isOwnerOrAdmin && users === null && (
            <>{" "}<button type="button" className="btn" onClick={() => void loadUsers()}>担当を変える</button></>
          )}
        </p>
        {assigneeDisabled && <div className="notice notice-warn">担当者が停止中です。担当を変えてください</div>}
        {isOwnerOrAdmin && users !== null && (
          <p style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <select aria-label="新しい担当者" value={pickUser} onChange={(e) => setPickUser(e.target.value)}>
              {users.filter((u) => u.id !== contract.assignee?.id).map((u) => (
                <option key={u.id} value={u.id}>{u.displayName}（{ROLE_LABEL[u.role as Role] ?? u.role}）</option>
              ))}
            </select>
            <button
              type="button"
              className="btn btn-primary"
              disabled={peopleBusy || !pickUser}
              onClick={() => void changePeople(() => apiFetch(`/contracts/${contract.id}/assignee`, { method: "PUT", body: JSON.stringify({ userId: pickUser }) }), "担当を変えられませんでした")}
            >
              変える
            </button>
            <button type="button" className="btn" onClick={() => setUsers(null)}>やめる</button>
          </p>
        )}
        {peopleErr && <div className="notice notice-error">{peopleErr}</div>}
        {err && <div className="notice notice-error">{err}</div>}
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          {contract.status === "DRAFT" && (
            <Link to={`/contracts/${contract.id}/editor`} className="btn btn-primary">
              押印配置エディタを開く
            </Link>
          )}
          <button type="button" className="btn" aria-expanded={showPdf} onClick={() => setShowPdf((v) => !v)}>
            {showPdf ? "PDF を閉じる" : "PDF を見る"}
          </button>
          <a className="btn" href={pdfUrl} download>
            PDF を保存
          </a>
          {certificates.length > 0 && (
            <Link to={`/contracts/${contract.id}/certificate`} className="btn btn-primary">
              合意締結証明書を見る
            </Link>
          )}
          {evidence && (
            <a className="btn btn-primary" href={`/api/v1/contracts/${contract.id}/evidence`}>
              Evidence Package (ZIP) ダウンロード
            </a>
          )}
        </div>
        {showPdf && (
          <div style={{ marginTop: 12 }}>
            <PdfDocumentPreview pdfUrl={pdfUrl} />
          </div>
        )}
        {completionNotice && (
          <div style={{ marginTop: 12 }}>
            <p style={{ marginBottom: 0 }}>
              相手方には、完成 PDF を添付して次の文面を送ってください（証拠パッケージの ZIP は送りません）。
            </p>
            <CopyableText text={completionNotice} name="完了通知の文面" />
          </div>
        )}
        {viewerNotice && contract.status === "SIGNED" && !mailOn && (
          <div style={{ marginTop: 12 }}>
            <p style={{ marginBottom: 0 }}>受取人に送る文面です（宛先: {viewerNotice.to.join("、")}）。完成 PDF を添付して送ってください。</p>
            <CopyableText text={viewerNotice.text} name="受取人に送る文面" />
          </div>
        )}
      </div>

      {needsFinalize && (
        <div className="card" style={{ borderColor: "var(--primary)", borderWidth: 2 }}>
          <h3 style={{ marginTop: 0 }}>締結の処理が終わっていません</h3>
          <p>全員の同意は記録されています。最終 PDF と証拠パッケージを作り直します。</p>
          {isOwnerOrAdmin ? (
            <button type="button" className="btn btn-primary" disabled={finalizing} onClick={() => void handleFinalize()}>
              {finalizing ? "処理中..." : "締結の処理をやり直す"}
            </button>
          ) : (
            <p>オーナーか管理者に、締結の処理のやり直しを依頼してください。</p>
          )}
        </div>
      )}

      {mailOn && contractOpen && uninvitedByMail.length > 0 && (
        <div className="card" style={{ borderColor: "var(--primary)", borderWidth: 2 }}>
          <button type="button" className="btn btn-primary" disabled={mailBusy} onClick={handleMailUninvited}>
            {mailBusy ? "送っています..." : `まだ招待していない人にメールで送る（${uninvitedByMail.length} 人）`}
          </button>
          <p style={{ marginBottom: 0 }}>誰かが署名すると、まだ招待していない人には自動でメールが届きます</p>
        </div>
      )}

      {!mailOn && contract.status !== "SIGNED" && contract.status !== "CANCELLED" && nextSigner && (
        <div className="card" style={{ borderColor: "var(--primary)", borderWidth: 2 }}>
          <h3 style={{ marginTop: 0 }}>次のアクション（未署名の署名者 #{nextSigner.sequence}）</h3>
          <p>
            未署名の署名者: <strong>#{nextSigner.sequence} {nextSigner.display_name}</strong>
            {nextSigner.organization_name ? ` (${nextSigner.organization_name})` : ""} [{nextSigner.role_label}]
          </p>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busySignerId === nextSigner.id}
              onClick={() => void handleSignNow(nextSigner.id)}
            >
              {busySignerId === nextSigner.id ? "準備中..." : "この画面から今すぐ押印・署名する（自社・手元押印）"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={busySignerId === nextSigner.id}
              onClick={() => void handleIssueInvite(nextSigner.id, true)}
            >
              {copiedId === nextSigner.id
                ? "署名依頼リンクをコピーしました"
                : "署名依頼リンクを発行・コピー（相手方へ送付）"}
            </button>
          </div>
          {inviteUrls[nextSigner.id] && (
            <div className="mono" style={{ marginTop: 10, padding: 8, background: "var(--surface-alt)", borderRadius: 6 }}>
              <a href={inviteUrls[nextSigner.id]}>{inviteUrls[nextSigner.id]}</a>
            </div>
          )}
          {inviteMessages[nextSigner.id] && (
            <CopyableText text={inviteMessages[nextSigner.id]!} name="招待文" />
          )}
        </div>
      )}

      <div className="card">
        <h3>署名者・招待リンク共有</h3>
        <div style={{ overflowX: "auto" }}>
        <table>
          <thead>
            <tr>
              <th>番号</th>
              <th style={{ minWidth: 140 }}>氏名 / 組織 / 役割</th>
              <th>状態</th>
              <th>締結時刻</th>
              <th>メールアドレスの確認</th>
              <th style={{ minWidth: 150 }}>招待の届け方</th>
              <th style={{ minWidth: 190 }}>操作 / 招待リンク</th>
            </tr>
          </thead>
          <tbody>
            {signers.map((s) => {
              return (
                <tr key={s.id}>
                  <td>#{s.sequence}</td>
                  <td>
                    {s.display_name} {s.organization_name ? `(${s.organization_name})` : ""} [{s.role_label}]
                  </td>
                  <td>
                    <span className="badge">
                      {s.signer_status === "SIGNED" ? "署名済み" : s.signer_status === "DECLINED" ? "辞退" : "未署名"}
                    </span>
                  </td>
                  <td>{s.signed_at ?? "-"}</td>
                  <td>
                    <span className={`badge ${s.emailConfirmation.status === "confirmed" ? "badge-valid" : s.emailConfirmation.status === "skipped" ? "badge-indeterminate" : ""}`}>
                      {s.emailConfirmation.label}
                    </span>
                  </td>
                  <td>
                    {s.invite.channel ? { email: "メールで送付", link: "発行者がリンクを取り出した", in_person: "手元押印" }[s.invite.channel] : "-"}
                    {s.invite.channel && isOpenSigner(s) && s.invite.expiresAt && Date.parse(s.invite.expiresAt) < Date.now() && (
                      <div style={{ fontSize: 13 }}>期限切れ</div>
                    )}
                    {s.invite.lastMail && (
                      <div style={{ fontSize: 13 }}>
                        {mailResultText(s.invite.lastMail)}
                      </div>
                    )}
                  </td>
                  <td>
                    {mailOn && contractOpen && s.signer_status !== "SIGNED" && (
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {isOpenSigner(s) && s.email_normalized && (
                          <button type="button" className="btn btn-primary" disabled={anyBusy} onClick={() => handleSendMail(s)}>
                            {s.invite.channel === null ? "メールで送る" : "もう一度送る"}
                          </button>
                        )}
                        {isOpenSigner(s) && (
                          <>
                        <button
                          type="button"
                          className="btn"
                          disabled={anyBusy}
                          onClick={() => {
                            if (confirmRevoke(s, "リンクを表示したことは記録に残ります。")) void handleIssueInvite(s.id, false);
                          }}
                        >
                          リンクを表示
                        </button>
                        <button
                          type="button"
                          className="btn"
                          disabled={anyBusy}
                          onClick={() => {
                            if (confirmRevoke(s, "手元で押印したことは記録に残ります。")) void handleSignNow(s.id);
                          }}
                        >
                          この画面で押印する（手元押印）
                        </button>
                          </>
                        )}
                        {isOwnerOrAdmin && s.signer_status !== "SIGNED" && (
                          <PasskeyResetButton contractId={contract.id} signerId={s.id} signerName={s.display_name} />
                        )}
                      </div>
                    )}
                    {!mailOn && s.signer_status !== "SIGNED" && (
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={busySignerId === s.id}
                          onClick={() => void handleSignNow(s.id)}
                        >
                          今すぐ押印・署名
                        </button>
                        <button
                          type="button"
                          className="btn"
                          disabled={busySignerId === s.id}
                          onClick={() => void handleIssueInvite(s.id, true)}
                        >
                          {copiedId === s.id ? "コピー済み" : "招待リンク発行・コピー"}
                        </button>
                        {isOwnerOrAdmin && (
                          <PasskeyResetButton contractId={contract.id} signerId={s.id} signerName={s.display_name} />
                        )}
                      </div>
                    )}
                    {inviteUrls[s.id] && (
                      <div className="mono" style={{ marginTop: 6 }}>
                        <a href={inviteUrls[s.id]}>{inviteUrls[s.id]}</a>{" "}
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "2px 8px", fontSize: 12 }}
                          onClick={() => void copyText(s.id, inviteUrls[s.id]!)}
                        >
                          {copiedId === s.id ? "コピー済み" : "URLコピー"}
                        </button>{" "}
                        <a
                          href={`mailto:?subject=${encodeURIComponent(contract.title)}&body=${encodeURIComponent(inviteMessages[s.id] ?? inviteUrls[s.id]!)}`}
                        >
                          [メール作成]
                        </a>
                        {inviteMessages[s.id] && <CopyableText text={inviteMessages[s.id]!} name="招待文" />}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        {mailNote && <div className="notice" role="status">{mailNote}</div>}
        {mailOn && contract.status === "SIGNED" && mailSending?.completionResendable && (
          <p>
            <button type="button" className="btn" disabled={mailBusy} onClick={handleResendCompletion}>
              締結完了のメールをもう一度送る
            </button>
          </p>
        )}
      </div>

      <div className="card">
        <h3>受取人（閲覧のみ）</h3>
        <p>署名には加わらず、締結が完了したときに完成 PDF の送付先になる人です。</p>
        {viewers.length === 0 ? <p>受取人はいません。</p> : (
          <table>
            <thead><tr><th>メールアドレス</th><th>名前</th><th>締結完了のメール</th>{!isAuditor && viewersEditable && <th>操作</th>}</tr></thead>
            <tbody>
              {viewers.map((v) => (
                <tr key={v.id}>
                  <td>{v.email}</td>
                  <td>{v.displayName ?? "-"}</td>
                  <td>{v.lastMail ? mailResultText(v.lastMail) : "-"}</td>
                  {!isAuditor && viewersEditable && (
                    <td>
                      <button type="button" className="btn" disabled={peopleBusy} onClick={() => void changePeople(() => apiFetch(`/contracts/${contract.id}/viewers/${v.id}`, { method: "DELETE" }), "外せませんでした")}>
                        外す
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {!isAuditor && viewersEditable && (
          <form
            style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}
            onSubmit={(e) => {
              e.preventDefault();
              void changePeople(async () => {
                await apiFetch(`/contracts/${contract.id}/viewers`, {
                  method: "POST",
                  body: JSON.stringify({ email: viewerEmail.trim(), displayName: viewerName.trim() || null }),
                });
                setViewerEmail("");
                setViewerName("");
              }, "受取人を追加できませんでした");
            }}
          >
            <input type="email" required aria-label="受取人のメールアドレス" placeholder="mail@example.jp" value={viewerEmail} onChange={(e) => setViewerEmail(e.target.value)} />
            <input aria-label="受取人の名前（任意）" placeholder="名前（任意）" value={viewerName} onChange={(e) => setViewerName(e.target.value)} />
            <button type="submit" className="btn" disabled={peopleBusy}>受取人を追加</button>
          </form>
        )}
        {peopleErr && <div className="notice notice-error">{peopleErr}</div>}
      </div>

      {latestDocTimestamp && (
        <div className="card">
          <h3>完成 PDF の時刻証明</h3>
          <p>完成 PDF は締結時の PDF の後ろに時刻証明を足したものです。</p>
          {docTimestamp && (
            <p>
              締結時の文書タイムスタンプ: {formatJapanTime(docTimestamp.genTime)}・{docTimestamp.label}・
              {docTimestamp.revocationStatus === "missing" ? "失効の情報なし" : "失効の情報を含めた"}
            </p>
          )}
          <p>
            最新の版（版 {latestDocTimestamp.versionNo}）の時刻: {formatJapanTime(latestDocTimestamp.genTime)}
          </p>
        </div>
      )}

      {(timestamps?.length ?? 0) > 0 && (
        <div className="card">
          <h3>第三者タイムスタンプ (TSA) 記録</h3>
          <table>
            <thead>
              <tr>
                <th>プロバイダ</th>
                <th>状態</th>
                <th>TSA時刻 (genTime)</th>
                <th>締結時の判定</th>
                <th>検証 / エラー詳細</th>
                <th>試行回数</th>
              </tr>
            </thead>
            <tbody>
              {(timestamps ?? []).map((ts) => (
                <tr key={ts.id}>
                  <td>{ts.provider_id}</td>
                  <td>
                    <span
                      className={`badge ${
                        ts.status === "attached"
                          ? "badge-valid"
                          : ts.status === "failed" || ts.status === "verification_failed"
                            ? "badge-invalid"
                            : "badge-indeterminate"
                      }`}
                    >
                      {ts.status}
                    </span>
                  </td>
                  <td className="mono">{ts.gen_time ?? "-"}</td>
                  <td>
                    {ts.status !== "attached"
                      ? "-"
                      : ts.accredited_service_name
                        ? `総務大臣の認定を受けた時刻認証業務（${ts.accredited_service_name}）によるタイムスタンプ`
                        : `認定でない TSA${ts.tsa_display_name ? `: ${ts.tsa_display_name}` : ""}`}
                  </td>
                  <td className="mono">
                    {ts.validation_result}
                    {ts.failure_code ? ` (${ts.failure_code})` : ""}
                  </td>
                  <td>{ts.attempt_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {bitcoinAnchor && <BitcoinAnchorCard contractId={contract.id} anchor={bitcoinAnchor} />}

      <div className="card">
        <h3>監査記録（{data.stages.events.length}件）</h3>
        <table>
          <thead>
            <tr>
              <th>Seq</th>
              <th>イベント種別</th>
              <th>役割 / 認証</th>
              <th>サーバー記録時刻</th>
            </tr>
          </thead>
          <tbody>
            {data.stages.events.map((ev) => (
              <tr key={ev.sequence}>
                <td>{ev.sequence}</td>
                <td><AuditEventName type={ev.event_type} /></td>
                <td>{ev.actor_role} ({ev.auth_method})</td>
                <td className="mono">{ev.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
