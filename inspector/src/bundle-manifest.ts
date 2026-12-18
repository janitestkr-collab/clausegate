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
  url: "/bundles/clausegate-85be8bf01b33998a.v1.json",
  expectedSha256: "85be8bf01b33998a9a8f0acdabb075172f0850eb1c563d7768509931241aa116",
  runId: "50399011237",
  commit: "95b8210df3f3e67e3df327890f661b12e6a6dad4",
};
