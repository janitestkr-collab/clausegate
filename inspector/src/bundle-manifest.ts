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
  url: "/bundles/clausegate-7a308ce48e8da123.v1.json",
  expectedSha256: "7a308ce48e8da1236db1b15ebb9548d36fe735befccfbb306812961bd96bcac1",
  runId: "50380694667",
  commit: "e5cfd956aff452053711081638a3c0ed154631ac",
};
