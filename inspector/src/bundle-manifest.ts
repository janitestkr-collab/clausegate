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
  url: "/bundles/clausegate-39bff2da45256082.v1.json",
  expectedSha256: "39bff2da45256082d28b2ec896b4a8eef9eb8302ad503afb8f228caaa715f672",
  runId: "50390839285",
  commit: "e5b9c36cfe3428be288c420b3ed50fdd562d16ff",
};
