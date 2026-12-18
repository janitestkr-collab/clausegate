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
  url: "/bundles/clausegate-b83366b94e345317.v1.json",
  expectedSha256: "b83366b94e3453175333687aa6a0d2d47d545e790e8a7a3ee74a4e15b893e282",
  runId: "50338164187",
  commit: "893c103cdf237c279fa54f91903323c851ea9f81",
};
