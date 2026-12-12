import React from "react";
import { createRoot } from "react-dom/client";
import {
  createBrowserRouter,
  RouterProvider,
  Outlet,
  Link,
  useLoaderData,
  useRouteError,
  Form,
  useActionData,
} from "react-router";

function Layout() {
  return (
    <div>
      <nav>
        <Link to="/">Dashboard</Link> | <Link to="/contracts/1">Contract 1</Link>
      </nav>
      <main>
        <Outlet />
      </main>
    </div>
  );
}

function ErrorBoundary() {
  const err = useRouteError() as Error;
  return <div role="alert">Error: {err?.message ?? "Unknown error"}</div>;
}

function Dashboard() {
  const data = useLoaderData() as { items: Array<{ id: string; title: string }> };
  const actionResult = useActionData() as { created?: string } | undefined;
  return (
    <div>
      <h1>Contracts ({data.items.length})</h1>
      <Form method="post">
        <input name="title" defaultValue="NDA" />
        <button type="submit">Create</button>
      </Form>
      {actionResult?.created ? <p>Created: {actionResult.created}</p> : null}
    </div>
  );
}

function ContractDetail() {
  const data = useLoaderData() as { id: string };
  return <div>Contract Detail {data.id}</div>;
}

export const router = createBrowserRouter([
  {
    path: "/",
    Component: Layout,
    ErrorBoundary,
    children: [
      {
        index: true,
        loader: async () => {
          const res = await fetch("/api/v1/contracts");
          return res.json();
        },
        action: async ({ request }) => {
          const form = await request.formData();
          const title = String(form.get("title") ?? "");
          const res = await fetch("/api/v1/contracts", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ title }),
          });
          const body = (await res.json()) as { id: string };
          return { created: body.id };
        },
        Component: Dashboard,
      },
      {
        path: "contracts/:id",
        loader: async ({ params }) => ({ id: params.id ?? "" }),
        Component: ContractDetail,
      },
    ],
  },
]);

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(<RouterProvider router={router} />);
}
