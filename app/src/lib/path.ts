// path helpers shared across the tabs. one source of truth so the basename and
// the platform-correct comparison key don't drift between copies.

// the last path segment (the exe name), or the whole path for an empty leaf
export function fileName(path: string): string {
  // No split array per label. Only slashes after the last backslash matter.
  let start = 0;
  let next: number;
  while ((next = path.indexOf("\\", start)) !== -1) start = next + 1;
  while ((next = path.indexOf("/", start)) !== -1) start = next + 1;
  return path.slice(start) || path;
}

// a stable key for comparing app paths: Windows paths are case-insensitive, so
// fold them; everything else is compared verbatim
export function pathKey(path: string): string {
  return navigator.userAgent.includes("Windows") ? path.toLowerCase() : path;
}
