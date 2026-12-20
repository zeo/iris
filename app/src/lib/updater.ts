import { invoke, openUrl } from "./host";

interface Update {
  version: string;
}

export const checkForUpdate = () => invoke<Update | null>("check_installer_update");

export const installUpdate = () => invoke<void>("install_installer_update");

export const openUpdateReleases = () => openUrl("https://github.com/zeo/iris/releases/latest");
