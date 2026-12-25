export const GITHUB_OWNER = "MagainBoss";
export const GITHUB_REPO = "workbuddy-switch";
export const GITHUB_REPOSITORY_URL = `https://github.com/${GITHUB_OWNER}/${GITHUB_REPO}`;
export const GITHUB_RELEASE_URL = `${GITHUB_REPOSITORY_URL}/releases/latest`;

/** 通过 Tauri opener 打开 Release 页面。 */
export async function openReleaseUrl(url = GITHUB_RELEASE_URL): Promise<void> {
  const { openUrl } = await import("@tauri-apps/plugin-opener");
  await openUrl(url);
}
