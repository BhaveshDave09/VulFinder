export interface FrontendEnv {
  appName: string;
  apiBaseUrl: string;
}

const DEFAULT_API_BASE_URL = "http://localhost:8000/api/v1";

export const env: FrontendEnv = {
  appName: process.env.NEXT_PUBLIC_APP_NAME?.trim() || "VulFinder",
  apiBaseUrl: (process.env.NEXT_PUBLIC_API_BASE_URL?.trim() || DEFAULT_API_BASE_URL).replace(
    /\/+$/,
    "",
  ),
};
