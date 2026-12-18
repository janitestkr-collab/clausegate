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
  url: "/bundles/clausegate-41900798c38178fd.v1.json",
  expectedSha256: "41900798c38178fdb7990aab91254ef23a573dee49e1b8db0262850a3e9a905f",
  runId: "50370286957",
  commit: "14f4dbb9ffa92648926819f07c2caa309acc1c01",
};
