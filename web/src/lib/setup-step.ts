export type SetupStep = "org" | "resume" | "passkey";

/** The first step of the setup page: the organization form, resuming with the token, or the passkey. */
export function initialSetupStep(s: { initialized: boolean; setupResumable: boolean; authenticated: boolean }): SetupStep {
  if (!s.initialized) return "org";
  if (s.setupResumable && !s.authenticated) return "resume";
  return "passkey";
}
