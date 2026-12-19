export interface PublishedBundleManifest {
  readonly url: string | null;
  readonly expectedSha256: string | null;
  readonly runId: string | null;
  readonly commit: string | null;
}

/**
 * Build-time pointer to the sealed CI evidence bundle.
 * Updated by `scripts/stage-bundle.mjs` before a production deploy.
 * Never embeds synthetic sample data in production source.
 */
export const PUBLISHED_BUNDLE: PublishedBundleManifest = {
  url: "/bundles/clausegate-197276cc214537f1.v1.json",
  expectedSha256: "197276cc214537f171d6a4a1f8d4cc9ee13538a6efba5088f23ef599c42d163e",
  runId: "50411439386",
  commit: "a0429ca239bde4630a7a50f319aba422e3ec637f",
};
