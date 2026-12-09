/// <reference types="vite/client" />

/**
 * Environment variables consumed by the admin portal.
 *
 * Set them in `.env.local` (Vite) for local development.
 */
interface ImportMetaEnv {
  /** Base URL of the admin API. Defaults to the same-origin /v1/admin. */
  readonly VITE_API_BASE_URL?: string;
  /** Public gRPC address put into join codes (defaults to the page host). */
  readonly VITE_GRPC_PUBLIC_ADDR?: string;
  /** Dev-server proxy target for the control-plane gateway. */
  readonly VITE_API_PROXY?: string;
  /** OIDC provider issuer base, e.g. https://idp.example.com/realms/example. */
  readonly VITE_OIDC_AUTHORITY?: string;
  /** OIDC client identifier (public SPA client). */
  readonly VITE_OIDC_CLIENT_ID?: string;
  /** OIDC redirect URI registered with the provider. Defaults to /auth/callback. */
  readonly VITE_OIDC_REDIRECT_URI?: string;
  /** Space-delimited OIDC scopes. Defaults to "openid profile email". */
  readonly VITE_OIDC_SCOPES?: string;
  /** Optional OIDC audience parameter. */
  readonly VITE_OIDC_AUDIENCE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
