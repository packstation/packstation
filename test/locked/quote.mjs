// Has one finding on purpose, to see whether code scanning can comment on a locked pull request.
export function quote(name) {
  return "'" + name.replace("'", "\\'") + "'";
}
// Second run, unlocked.
