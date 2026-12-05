// Railway Infrastructure as Code for the Knuckles service.
//
// Replaces the deprecated railway.toml. Preview with `railway config plan`
// and apply with `railway config apply` (needs `npm install --no-save railway`).
//
// Variable *values* never live here: every runtime variable is declared with
// preserve() so IaC keeps the value set in Railway instead of deleting it.
// Add any new variable to VARIABLES, or the next apply will remove it.
import {
  defineRailway,
  github,
  preserve,
  project,
  service,
} from "railway/iac";

// This repository manages only its own resources in the environment.
export const partial = "mellow-compassion";

const VARIABLES = [
  "DATABASE_URL",
  "DEBUG",
  "KNUCKLES_ACCESS_TOKEN_TTL_SECONDS",
  "KNUCKLES_ADMIN_TOKEN",
  "KNUCKLES_ALLOW_ENV_TENANT_FALLBACK",
  "KNUCKLES_BASE_URL",
  "KNUCKLES_JWT_KEY_ID",
  "KNUCKLES_JWT_PRIVATE_KEY",
  "KNUCKLES_REFRESH_TOKEN_TTL_SECONDS",
  "KNUCKLES_SECRETS_KEY",
  "KNUCKLES_STATE_SECRET",
  "MAGIC_LINK_TTL_SECONDS",
] as const;

export default defineRailway(() => {
  const knuckles = service("mellow-compassion", {
    source: github("gsooter/knuckles", { branch: "main", checkSuites: true }),
    // The Dockerfile's CMD (scripts/start.sh) runs migrations, then gunicorn.
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    deploy: {
      healthcheckPath: "/health",
      healthcheckTimeout: 30,
      restartPolicyType: "ON_FAILURE",
      restartPolicyMaxRetries: 5,
    },
    variables: Object.fromEntries(VARIABLES.map((name) => [name, preserve()])),
  });
  return project("courteous-respect", { resources: [knuckles] });
});
