import React from "react";
import { createBrowserRouter, redirect } from "react-router";
import { AppLayout, RouteErrorBoundary } from "../components/Layout.tsx";
import { ApiError, apiFetch, refreshAuthCsrf } from "../lib/api.ts";
import {
  AdminSettingsPage,
  AuditLogPage,
  CompletionCertificatePage,
  SearchPage,
  VerifyPage,
} from "../pages/ComplianceAndAdminPages.tsx";
import {
  ContractCreatePage,
  ContractDetailPage,
  ContractEditorPage,
  DashboardPage,
} from "../pages/ContractPages.tsx";
import { JoinPage } from "../pages/JoinPage.tsx";
import { SignerPortalPage } from "../pages/SignerPortalPage.tsx";
import { LoginPage, SetupPage } from "../pages/SetupAndAuthPages.tsx";
import {
  SignerAuthenticatePage,
  SignerCompletedPage,
  SignerLandingPage,
} from "../pages/SignerPages.tsx";

async function requireSessionOrRedirect() {
  const sys = await apiFetch<{ initialized: boolean; setupResumable: boolean }>("/system/status");
  if (!sys.initialized) throw redirect("/setup");
  const auth = await refreshAuthCsrf();
  // Before the first admin passkey nobody can log in: send them to resume setup with the token.
  if (!auth.authenticated) throw redirect(sys.setupResumable ? "/setup" : "/login");
  return auth;
}

export const router = createBrowserRouter([
  {
    path: "/setup",
    ErrorBoundary: RouteErrorBoundary,
    loader: async () => {
      const [status, auth] = await Promise.all([apiFetch<Record<string, unknown>>("/system/status"), refreshAuthCsrf()]);
      return { ...status, authenticated: auth.authenticated };
    },
    Component: SetupPage,
  },
  {
    path: "/login",
    ErrorBoundary: RouteErrorBoundary,
    loader: async () => {
      const sys = await apiFetch<{ initialized: boolean; setupResumable: boolean }>("/system/status");
      if (!sys.initialized) throw redirect("/setup");
      // Re-login with a live session (asked for before sensitive changes) needs that session's CSRF token.
      const auth = await refreshAuthCsrf();
      if (sys.setupResumable && !auth.authenticated) throw redirect("/setup");
      return null;
    },
    Component: LoginPage,
  },
  {
    path: "/join/:token",
    ErrorBoundary: RouteErrorBoundary,
    Component: JoinPage,
  },
  {
    path: "/sign/:token",
    ErrorBoundary: RouteErrorBoundary,
    loader: async ({ params }) => apiFetch(`/sign/${params["token"]}`),
    Component: SignerLandingPage,
  },
  {
    path: "/sign/:token/auth",
    ErrorBoundary: RouteErrorBoundary,
    loader: async ({ params }) => apiFetch(`/sign/${params["token"]}`),
    Component: SignerAuthenticatePage,
  },
  {
    path: "/signer",
    ErrorBoundary: RouteErrorBoundary,
    Component: SignerPortalPage,
  },
  {
    path: "/sign/:token/completed",
    ErrorBoundary: RouteErrorBoundary,
    Component: SignerCompletedPage,
  },
  {
    path: "/",
    Component: AppLayout,
    ErrorBoundary: RouteErrorBoundary,
    children: [
      {
        index: true,
        loader: async () => {
          await requireSessionOrRedirect();
          const [contracts, renewal] = await Promise.all([apiFetch<object>("/contracts"), apiFetch("/timestamps/renewal-status")]);
          return { ...contracts, renewal };
        },
        Component: DashboardPage,
      },
      {
        path: "contracts/new",
        loader: async () => requireSessionOrRedirect(),
        Component: ContractCreatePage,
      },
      {
        path: "contracts/:id/edit",
        loader: async ({ params }) => {
          await requireSessionOrRedirect();
          return apiFetch(`/contracts/${params["id"]}`);
        },
        Component: ContractEditorPage,
      },
      {
        path: "contracts/:id",
        loader: async ({ params }) => {
          const auth = await requireSessionOrRedirect();
          const [detail, stages] = await Promise.all([
            apiFetch(`/contracts/${params["id"]}`),
            apiFetch(`/contracts/${params["id"]}/stages`),
          ]);
          return { detail, stages, user: auth.user };
        },
        Component: ContractDetailPage,
      },
      {
        path: "contracts/:id/certificate",
        loader: async ({ params }) => {
          await requireSessionOrRedirect();
          const [cert, history] = await Promise.all([
            apiFetch(`/contracts/${params["id"]}/completion-certificate?format=json`),
            apiFetch(`/contracts/${params["id"]}/completion-certificate?format=history`),
          ]);
          return { contractId: params["id"], cert, history };
        },
        Component: CompletionCertificatePage,
      },
      {
        path: "search",
        loader: async () => {
          await requireSessionOrRedirect();
          return apiFetch("/contracts");
        },
        Component: SearchPage,
      },
      {
        path: "audit",
        loader: async () => {
          await requireSessionOrRedirect();
          return apiFetch("/audit/events");
        },
        Component: AuditLogPage,
      },
      {
        path: "admin/settings",
        loader: async () => {
          await requireSessionOrRedirect();
          // Only owner/admin may read this one; the page stays usable for the other roles.
          const emailConfirm = apiFetch("/settings/email-confirmation").catch((e: unknown) => {
            if (e instanceof ApiError && e.status === 403) return null;
            throw e;
          });
          const [tsa, bitcoin, email] = await Promise.all([apiFetch("/settings/timestamp"), apiFetch("/settings/bitcoin-anchor"), emailConfirm]);
          return { tsa, bitcoin, email };
        },
        Component: AdminSettingsPage,
      },
      {
        path: "verify",
        loader: async () => {
          await requireSessionOrRedirect();
          return apiFetch("/verify/settings");
        },
        Component: VerifyPage,
      },
    ],
  },
]);
