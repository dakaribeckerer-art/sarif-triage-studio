import { realpathSync, statSync } from "node:fs";
import path from "node:path";
import type { PathMappingConfig } from "./types.js";

const sourceRoot = /^%SRCROOT%(?=\/|$)\/?/i;
const ciRoot = /^\/(?:home\/runner\/work\/[^/]+\/[^/]+|github\/workspace|workspace|builds\/[^/]+\/[^/]+|opt\/atlassian\/pipelines\/agent\/build)(?=\/|$)\/?/;
const driveLetter = /^\/?[a-z]:(?=\/|$)/i;

function uriPath(uri: string): string {
  let value = uri.replaceAll("\\", "/");
  if (/^file:/i.test(value)) {
    value = value.slice(5).split(/[?#]/, 1)[0] ?? "";
    value = value.replace(/^\/\/localhost(?=\/|$)/i, "");
    value = value.replace(/^\/\/(?=\/|[a-z]:\/)/i, "");
  }
  if (value.includes("%")) {
    value = value.split("/").map((segment) => {
      try {
        return decodeURIComponent(segment);
      } catch {
        return segment;
      }
    }).join("/");
  }
  return value.replaceAll("\\", "/").replace(/\/{2,}/g, "/")
    .replace(/^(?:\.\/)+/, "").replace(/^\/([a-z]:)(?=\/|$)/i, "$1");
}

function stripRoot(value: string, customRootPaths: readonly string[]): string | undefined {
  let matchedLength = -1;
  const candidate = value.replace(/^\//, "");
  for (const rootPath of customRootPaths) {
    const root = uriPath(rootPath).replace(/^\/|\/$/g, "");
    if (!root || root.length <= matchedLength) continue;
    const prefix = candidate.slice(0, root.length);
    const matches = driveLetter.test(root) ? prefix.toLowerCase() === root.toLowerCase() : prefix === root;
    if (matches && (candidate.length === root.length || candidate[root.length] === "/")) {
      matchedLength = root.length;
    }
  }
  if (matchedLength >= 0) return candidate.slice(matchedLength + 1);

  const marker = candidate.match(sourceRoot);
  if (marker) return candidate.slice(marker[0].length);
  const ci = value.match(ciRoot);
  if (ci) return value.slice(ci[0].length);
  return undefined;
}

function clampToRoot(value: string): string {
  const parts: string[] = [];
  for (const part of value.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part);
  }
  return parts.join("/");
}

export function normalizeSarifUri(
  rawUri: string,
  uriBaseId?: string,
  originalUriBaseIds?: Record<string, string>,
  customRootPaths: string[] = [],
): string {
  const value = uriPath(rawUri);
  const stripped = stripRoot(value, customRootPaths);
  if (stripped !== undefined) return clampToRoot(stripped);

  const baseUri = uriBaseId && originalUriBaseIds && Object.hasOwn(originalUriBaseIds, uriBaseId)
    ? originalUriBaseIds[uriBaseId] : undefined;
  if (baseUri) {
    const base = uriPath(baseUri);
    if (!value.startsWith("/") && !driveLetter.test(value)) {
      const combined = `${base.replace(/\/$/, "")}/${value}`;
      const relativePath = stripRoot(combined, customRootPaths);
      if (relativePath !== undefined) return clampToRoot(relativePath);
      if (!base.startsWith("/") && !driveLetter.test(base)) return clampToRoot(combined);
    } else if (base.startsWith("/") || driveLetter.test(base)) {
      const remainder = stripRoot(value, [baseUri]);
      if (remainder !== undefined) return clampToRoot(remainder);
    }
  }

  return clampToRoot(value.replace(driveLetter, ""));
}

export function resolveWorkspaceFilePath(normPath: string, config: PathMappingConfig): string | null {
  const value = normPath.replaceAll("\\", "/");
  const relativePath = clampToRoot(value.replace(driveLetter, ""));
  if (!relativePath || relativePath.includes("\0")) return null;

  let workspaceRoot: string;
  try {
    workspaceRoot = realpathSync(config.workspaceRoot);
  } catch {
    return null;
  }

  const parts = relativePath.split("/");
  for (let offset = 0; offset < parts.length; offset++) {
    const candidate = path.join(workspaceRoot, parts.slice(offset).join(path.sep));
    try {
      const realPath = realpathSync(candidate);
      const fromRoot = path.relative(workspaceRoot, realPath);
      if (fromRoot === ".." || fromRoot.startsWith(`..${path.sep}`) || path.isAbsolute(fromRoot)) {
        return null;
      }
      if (statSync(realPath).isFile()) return realPath;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") return null;
    }
  }
  return null;
}
