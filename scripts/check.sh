#!/usr/bin/env bash
# The fast checks that define done: the same gates the required CI jobs run.
#   bash scripts/check.sh              # everything
#   bash scripts/check.sh python       # pytest (job "Python (report email)")
#   bash scripts/check.sh scanner      # fmt, validate and the required terraform test (job "Terraform (scanner)")
#   bash scripts/check.sh bootstrap    # fmt and validate; also org-roles (jobs "Terraform (<stack>)")
# Needs on PATH: python3 with requirements/dev.txt installed, and terraform 1.11 or later
# (CI pins 1.15.9). terraform init downloads the AWS provider; nothing calls AWS
# (the tests plan with dummy credentials).
# Quiet on success; prints each failing check's output, then the list of failures, and exits 1.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

failed=()
run() { # name command...: run a check, keep its output only if it fails
  local name=$1 out
  shift
  if ! out=$("$@" 2>&1); then
    printf '== %s\n%s\n' "${name}" "${out}"
    failed+=("${name}")
    return 1
  fi
}

stack() { # name [test]: fmt, init without a backend, validate, and optionally terraform test
  local dir=terraform/$1
  [ -d "${dir}" ] || { echo "no such stack: ${dir}"; return 1; }
  terraform -chdir="${dir}" fmt -check -recursive &&
    terraform -chdir="${dir}" init -backend=false -input=false -no-color &&
    terraform -chdir="${dir}" validate -no-color &&
    if [ "${2:-}" = test ]; then
      # Required, not skipped when missing: deleting the tests must fail the check.
      compgen -G "${dir}/tests/*.tftest.hcl" >/dev/null || { echo "no tests in ${dir}/tests"; return 1; }
      local out
      out=$(terraform -chdir="${dir}" test -no-color 2>&1) || { echo "${out}"; return 1; }
      # A test file with no run blocks passes with "0 passed"; that must fail too.
      grep -Eq 'Success! [1-9][0-9]* passed' <<<"${out}" || { echo "${out}"; echo "no terraform tests ran in ${dir}"; return 1; }
    fi
}

parts=("$@")
[ ${#parts[@]} -eq 0 ] && parts=(python bootstrap scanner org-roles)
for part in "${parts[@]}"; do
  case "${part}" in
    python) run "pytest" python3 -m pytest tests -q -p no:cacheprovider ;;
    bootstrap | org-roles) run "terraform (${part})" stack "${part}" ;;
    scanner) run "terraform (scanner)" stack scanner test ;; # only stack with tests: the IAM trust and policy checks
    *)
      echo "unknown part: ${part} (use python, bootstrap, scanner or org-roles)" >&2
      exit 2
      ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  printf '\nChecks failed:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
