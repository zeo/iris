import { Show } from "solid-js";
import { Icon } from "./Icon";
import { createAppIcon } from "../lib/icons";

// the app's real exe icon, falling back to a generic mark until (or unless) it
// resolves. sizing comes from the enclosing .app-ico box.
export function AppIcon(props: { path: string; size?: number }) {
  // request out of the render body so the ipc call isn't a render side effect
  const icon = createAppIcon(() => props.path);
  return (
    <span class="app-ico">
      <Show when={icon()} fallback={<Icon name="globe" size={props.size ?? 11} />}>
        {(src) => <img src={src()} alt="" />}
      </Show>
    </span>
  );
}
