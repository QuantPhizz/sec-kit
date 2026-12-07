/** Shorten a long POSIX or Windows path, keeping the tail readable. */
export function shortenPath(path: string, limit = 52): string {
  if (path.length <= limit) return path;
  const tail = path.slice(-(limit - 1));
  const boundary = tail.search(/[\\/]/);
  const trimmed = boundary >= 0 ? tail.slice(boundary + 1) : tail;
  return `…/${trimmed}`;
}
