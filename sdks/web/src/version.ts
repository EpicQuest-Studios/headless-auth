import manifest from "../package.json" with { type: "json" };

/** The version of this SDK. It should be the same as the server's. */
export const SDK_VERSION: string = manifest.version;
