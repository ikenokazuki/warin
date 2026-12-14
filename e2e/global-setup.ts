import { startContainer } from "./container.ts";

export default async function globalSetup(): Promise<void> {
  await startContainer();
}
