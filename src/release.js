// The release this page was built as (build.mjs), and whether this copy is a frozen one:
// each release is also kept unchanged at docs/vN/ (DESIGN.md section 5.1).
/* global __RELEASE__ */
export const RELEASE = __RELEASE__;

export function releaseNote() {
  const frozen = /\/v(\d+)\/[^/]*$/.exec(location.pathname);
  return frozen
    ? `Release ${RELEASE}, the frozen copy: these files never change.`
    : `Release ${RELEASE}. Each release is also kept unchanged in v${RELEASE}/ (the frozen copy).`;
}
